//! Cache side-channel detector.
//!
//! Attacks such as Flush+Reload, Flush+Flush, Prime+Probe and Evict+Reload steal secrets
//! (cryptographic keys, keystroke timing, data leaked by Spectre-style gadgets) by timing
//! the CPU cache. To be useful the attacker has to hammer the cache in a tight loop, so a
//! thread running one stands out in the CPU's own hardware counters: it burns a whole core
//! while almost every memory lookup misses the last-level cache, with very few instructions
//! between misses. Ordinary programs rarely look like that for long.
//!
//! How it works: every interval, find the busiest threads, count instructions, cache
//! lookups and cache misses for each over the interval (perf_event_open), and alert when a
//! thread stays above both thresholds for several intervals in a row.
//!
//! This is a heuristic, not proof. Heavy streaming programs (memory benchmarks, some
//! scientific code) can look similar; exempt them with `sentinel fw allow NAME`.

use crate::procfs;
use crate::util::{alert, load_allow, Level};
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- perf_event_open

/// perf_event_attr up to PERF_ATTR_SIZE_VER5 (112 bytes), supported by every kernel since 4.1.
#[repr(C)]
struct PerfAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    reserved: u16,
}

const PERF_TYPE_HARDWARE: u32 = 0;
const HW_INSTRUCTIONS: u64 = 1;
const HW_CACHE_REFERENCES: u64 = 2;
const HW_CACHE_MISSES: u64 = 3;
const FORMAT_TOTAL_TIME_ENABLED: u64 = 1;
const FORMAT_TOTAL_TIME_RUNNING: u64 = 2;
const FORMAT_GROUP: u64 = 8;
const FLAG_EXCLUDE_KERNEL: u64 = 1 << 5;
const FLAG_EXCLUDE_HV: u64 = 1 << 6;
const PERF_FLAG_FD_CLOEXEC: u64 = 8;

fn open_event(config: u64, tid: u32, group_fd: i32) -> io::Result<i32> {
    // SAFETY: an all-zero perf_event_attr is valid; we then set the fields we use.
    let mut a: PerfAttr = unsafe { std::mem::zeroed() };
    a.type_ = PERF_TYPE_HARDWARE;
    a.size = std::mem::size_of::<PerfAttr>() as u32;
    a.config = config;
    a.read_format = FORMAT_GROUP | FORMAT_TOTAL_TIME_ENABLED | FORMAT_TOTAL_TIME_RUNNING;
    // User space only: that is where the attacker's loop runs, and it is the part an
    // unprivileged user may measure of their own programs.
    a.flags = FLAG_EXCLUDE_KERNEL | FLAG_EXCLUDE_HV;
    // SAFETY: plain syscall; `a` outlives the call and its size field is correct.
    let fd = unsafe {
        libc::syscall(libc::SYS_perf_event_open, &a as *const PerfAttr, tid as libc::pid_t, -1i32, group_fd, PERF_FLAG_FD_CLOEXEC)
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd as i32)
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Counts {
    instr: u64,
    refs: u64,
    miss: u64,
}

impl Counts {
    fn since(&self, earlier: &Counts) -> Counts {
        Counts {
            instr: self.instr.saturating_sub(earlier.instr),
            refs: self.refs.saturating_sub(earlier.refs),
            miss: self.miss.saturating_sub(earlier.miss),
        }
    }
}

/// Three counters read together: instructions (group leader), cache references, cache misses.
struct Group {
    fds: [i32; 3],
    last: Counts,
}

impl Group {
    fn open(tid: u32) -> io::Result<Group> {
        let leader = open_event(HW_INSTRUCTIONS, tid, -1)?;
        let refs = match open_event(HW_CACHE_REFERENCES, tid, leader) {
            Ok(f) => f,
            Err(e) => {
                close(leader);
                return Err(e);
            }
        };
        let miss = match open_event(HW_CACHE_MISSES, tid, leader) {
            Ok(f) => f,
            Err(e) => {
                close(refs);
                close(leader);
                return Err(e);
            }
        };
        let mut g = Group { fds: [leader, refs, miss], last: Counts::default() };
        g.last = g.read().unwrap_or_default();
        Ok(g)
    }

    /// Current totals, corrected if the CPU had to share its counters (multiplexing).
    fn read(&self) -> Option<Counts> {
        let mut buf = [0u64; 6]; // nr, time_enabled, time_running, three values
        // SAFETY: reading into a correctly sized local buffer.
        let n = unsafe { libc::read(self.fds[0], buf.as_mut_ptr() as *mut libc::c_void, std::mem::size_of_val(&buf)) };
        if n != std::mem::size_of_val(&buf) as isize || buf[0] != 3 || buf[2] == 0 {
            return None;
        }
        let scale = buf[1] as f64 / buf[2] as f64;
        let s = |v: u64| if scale > 1.0 { (v as f64 * scale) as u64 } else { v };
        Some(Counts { instr: s(buf[3]), refs: s(buf[4]), miss: s(buf[5]) })
    }
}

fn close(fd: i32) {
    // SAFETY: closing a descriptor we own.
    unsafe { libc::close(fd) };
}

impl Drop for Group {
    fn drop(&mut self) {
        for fd in self.fds {
            close(fd);
        }
    }
}

/// Explain, in plain words, why a counter could not be opened.
fn explain(e: &io::Error) -> (Level, String) {
    match e.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ENODEV) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) => (
            Level::Info,
            "cache side-channel detection is off: this computer exposes no hardware performance counters (common inside virtual machines)".into(),
        ),
        Some(libc::EACCES) | Some(libc::EPERM) => (
            Level::Warn,
            "cache side-channel detection is off: not allowed to read performance counters. Run with sudo, or lower the limit with: sudo sysctl kernel.perf_event_paranoid=1".into(),
        ),
        _ => (Level::Warn, format!("cache side-channel detection is off: {e}")),
    }
}

// ---------------------------------------------------------------- the decision

#[derive(Clone, Debug)]
pub struct Config {
    pub interval_ms: u64,
    /// Cache misses per 1000 instructions at or above which a thread looks suspicious.
    pub mpki: f64,
    /// Share of cache lookups that miss, at or above which a thread looks suspicious.
    pub ratio: f64,
    /// Consecutive intervals a thread must stay suspicious before we alert.
    pub windows: u32,
    /// How many of the busiest threads to measure each interval.
    pub top: usize,
    pub verbose: bool,
}

/// Share of cache lookups that must miss, per CPU vendor. The kernel's generic cache counters mean
/// different things: on Intel they count the last-level cache, where every Flush+Reload reload misses;
/// on AMD they count L2, which also sees the loop's own hits, so the same self-test loop measured
/// 57-58% on a Ryzen 5 5600H (Zen 3), with 190 misses per 1000 instructions.
fn default_ratio() -> f64 {
    match cpu_vendor().as_deref() {
        Some("AuthenticAMD") | Some("HygonGenuine") => 0.5,
        _ => 0.6,
    }
}

fn cpu_vendor() -> Option<String> {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("vendor_id")?.split(':').nth(1).map(|v| v.trim().to_string()))
}

impl Default for Config {
    fn default() -> Self {
        Config { interval_ms: 1000, mpki: 20.0, ratio: default_ratio(), windows: 3, top: 8, verbose: false }
    }
}

/// Below these absolute rates a thread is ignored, however odd its ratios look.
const MIN_INSTR_PER_SEC: f64 = 5e6;
const MIN_MISS_PER_SEC: f64 = 2e5;
/// A thread must have used at least this share of one CPU to be measured at all.
const MIN_BUSY: f64 = 0.20;
/// Quiet intervals before an already-reported thread may be reported again.
const REARM: u32 = 3;

#[derive(Debug, PartialEq)]
struct Reading {
    mpki: f64,
    ratio: f64,
    instr_per_s: f64,
    miss_per_s: f64,
}

fn reading(c: &Counts, secs: f64) -> Option<Reading> {
    if secs <= 0.0 || c.instr == 0 || c.refs == 0 {
        return None;
    }
    Some(Reading {
        mpki: 1000.0 * c.miss as f64 / c.instr as f64,
        ratio: (c.miss as f64 / c.refs as f64).min(1.0),
        instr_per_s: c.instr as f64 / secs,
        miss_per_s: c.miss as f64 / secs,
    })
}

fn suspicious(r: &Reading, cfg: &Config) -> bool {
    r.instr_per_s >= MIN_INSTR_PER_SEC && r.miss_per_s >= MIN_MISS_PER_SEC && r.mpki >= cfg.mpki && r.ratio >= cfg.ratio
}

#[derive(Default)]
struct Tracker {
    streak: HashMap<u32, u32>,
    reported: HashMap<u32, u32>,
}

impl Tracker {
    /// Feed one interval for one thread. Returns the reading when it is time to alert.
    fn observe(&mut self, tid: u32, c: &Counts, secs: f64, cfg: &Config) -> Option<Reading> {
        let r = reading(c, secs)?;
        if suspicious(&r, cfg) {
            let s = self.streak.entry(tid).or_insert(0);
            *s += 1;
            if *s >= cfg.windows && !self.reported.contains_key(&tid) {
                self.reported.insert(tid, 0);
                return Some(r);
            }
        } else {
            self.calm(tid);
        }
        None
    }

    fn calm(&mut self, tid: u32) {
        self.streak.remove(&tid);
        if let Some(q) = self.reported.get_mut(&tid) {
            *q += 1;
            if *q >= REARM {
                self.reported.remove(&tid);
            }
        }
    }

    /// Threads that were not measured this interval are no longer busy: forget them.
    fn retain(&mut self, seen: &HashSet<u32>) {
        self.streak.retain(|t, _| seen.contains(t));
        self.reported.retain(|t, _| seen.contains(t));
    }
}

// ---------------------------------------------------------------- finding busy threads

fn clock_ticks() -> f64 {
    // SAFETY: sysconf has no preconditions.
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if t > 0 {
        t as f64
    } else {
        100.0
    }
}

/// CPU time (user + system ticks) of one thread, from /proc/PID/task/TID/stat.
fn thread_ticks(pid: u32, tid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
    parse_ticks(&s)
}

fn parse_ticks(stat: &str) -> Option<u64> {
    // The program name sits in parentheses and may contain spaces, so count from the last ')'.
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut f = rest.split_whitespace();
    let utime: u64 = f.nth(11)?.parse().ok()?; // field 14
    let stime: u64 = f.next()?.parse().ok()?; // field 15
    Some(utime + stime)
}

struct Busy {
    tid: u32,
    pid: u32,
    share: f64,
}

/// The busiest threads over the last interval, excluding `skip_pid` (Sentinel itself).
fn busiest(prev: &mut HashMap<u32, u64>, secs: f64, top: usize, skip_pid: Option<u32>) -> Vec<Busy> {
    let hz = clock_ticks();
    let mut now: HashMap<u32, u64> = HashMap::new();
    let mut out = Vec::new();
    for pid in procfs::all_pids() {
        if Some(pid) == skip_pid {
            continue;
        }
        let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else { continue };
        for ent in dir.flatten() {
            let Some(tid) = ent.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Some(t) = thread_ticks(pid, tid) else { continue };
            now.insert(tid, t);
            if let Some(&before) = prev.get(&tid) {
                let share = t.saturating_sub(before) as f64 / (hz * secs);
                if share >= MIN_BUSY {
                    out.push(Busy { tid, pid, share });
                }
            }
        }
    }
    *prev = now;
    out.sort_by(|a, b| b.share.partial_cmp(&a.share).unwrap_or(std::cmp::Ordering::Equal));
    out.truncate(top);
    out
}

// ---------------------------------------------------------------- the monitor

pub struct Outcome {
    pub available: bool,
    pub alerts: u32,
}

fn gettid() -> u32 {
    // SAFETY: gettid takes no arguments and cannot fail.
    unsafe { libc::syscall(libc::SYS_gettid) as u32 }
}

fn allowed(allow: &HashSet<String>, name: &str, exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or("");
    allow.contains(name) || (!base.is_empty() && allow.contains(base))
}

/// Watch for cache side-channel behaviour until `limit` passes (forever when None).
/// `include_self` also measures Sentinel's own threads (used by the self-test).
pub fn monitor(cfg: &Config, limit: Option<Duration>, include_self: bool) -> Outcome {
    if let Err(e) = Group::open(gettid()) {
        let (level, msg) = explain(&e);
        alert(level, &msg);
        return Outcome { available: false, alerts: 0 };
    }
    alert(
        Level::Info,
        &format!(
            "cache side-channel detection on: alerts at {} or more cache misses per 1000 instructions with {:.0}% or more lookups missing, for {} intervals in a row",
            cfg.mpki,
            cfg.ratio * 100.0,
            cfg.windows
        ),
    );

    let skip = if include_self { None } else { Some(std::process::id()) };
    let interval = Duration::from_millis(cfg.interval_ms);
    let started = Instant::now();
    let mut last = Instant::now();
    let mut ticks: HashMap<u32, u64> = HashMap::new();
    let mut groups: HashMap<u32, (u32, Group)> = HashMap::new(); // tid -> (pid, counters)
    let mut tracker = Tracker::default();
    let mut alerts = 0u32;
    let mut out_of_fds = false;
    busiest(&mut ticks, 1.0, 0, skip); // take the first CPU-time baseline

    loop {
        std::thread::sleep(interval);
        let secs = last.elapsed().as_secs_f64();
        last = Instant::now();
        let allow: HashSet<String> = load_allow().into_iter().collect();

        // 1. Measure the threads we were watching during the interval that just ended.
        let mut seen = HashSet::new();
        let mut gone = Vec::new();
        for (&tid, (pid, g)) in groups.iter_mut() {
            let Some(now) = g.read() else {
                gone.push(tid);
                continue;
            };
            let delta = now.since(&g.last);
            g.last = now;
            seen.insert(tid);
            if cfg.verbose {
                if let Some(r) = reading(&delta, secs) {
                    let p = procfs::info(*pid);
                    println!(
                        "  tid {:<7} {:<16} {:>6.1} misses/1000 instr  {:>4.0}% of lookups miss  {:>7.0}M instr/s  {:>7.0}k miss/s",
                        tid,
                        p.name,
                        r.mpki,
                        r.ratio * 100.0,
                        r.instr_per_s / 1e6,
                        r.miss_per_s / 1e3
                    );
                }
            }
            if let Some(r) = tracker.observe(tid, &delta, secs, cfg) {
                let p = procfs::info(*pid);
                if allowed(&allow, &p.name, &p.exe) {
                    continue;
                }
                alerts += 1;
                alert(
                    Level::Alert,
                    &format!(
                        "possible cache side-channel attack: {} (pid {}, thread {}) causes {:.0} cache misses per 1000 instructions, {:.0}% of its lookups miss, {:.1}M misses/s, for {} s. Tight flush/reload loops look like this. exe={}",
                        p.name, pid, tid, r.mpki, r.ratio * 100.0, r.miss_per_s / 1e6, cfg.windows, p.exe
                    ),
                );
            }
        }
        for t in gone {
            groups.remove(&t);
        }
        tracker.retain(&seen);

        // 2. Choose who to measure during the next interval.
        let busy = busiest(&mut ticks, secs, cfg.top, skip);
        let want: HashSet<u32> = busy.iter().map(|b| b.tid).collect();
        groups.retain(|t, _| want.contains(t));
        for b in busy {
            if groups.contains_key(&b.tid) || out_of_fds {
                continue;
            }
            match Group::open(b.tid) {
                Ok(g) => {
                    groups.insert(b.tid, (b.pid, g));
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {} // thread ended meanwhile
                Err(e) if e.raw_os_error() == Some(libc::EMFILE) || e.raw_os_error() == Some(libc::ENFILE) => {
                    out_of_fds = true;
                    alert(Level::Warn, "cache side-channel detection: out of file descriptors, measuring fewer threads");
                }
                Err(_) => {} // not ours to measure (different user, no permission)
            }
        }

        if let Some(l) = limit {
            if started.elapsed() >= l {
                return Outcome { available: true, alerts };
            }
        }
    }
}

// ---------------------------------------------------------------- self-test

/// A harmless Flush+Reload style loop over the program's own memory. It evicts a line
/// from the cache with `clflush`, then reads it back from main memory. That is the same
/// access pattern a real attack uses, minus the victim, so it exercises the detector.
#[cfg(target_arch = "x86_64")]
fn flush_reload_loop(stop: &AtomicBool) {
    use std::arch::x86_64::{_mm_clflush, _mm_mfence};
    const LINES: usize = 512;
    let buf = vec![1u8; LINES * 64];
    let mut sink = 0u64;
    while !stop.load(Ordering::Relaxed) {
        for i in 0..LINES {
            // SAFETY: the pointer is inside `buf`; clflush and mfence have no other requirements.
            unsafe {
                let p = buf.as_ptr().add(i * 64);
                _mm_clflush(p);
                _mm_mfence();
                sink = sink.wrapping_add(std::ptr::read_volatile(p) as u64);
            }
        }
    }
    std::hint::black_box(sink);
}

#[cfg(not(target_arch = "x86_64"))]
fn flush_reload_loop(stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        std::thread::yield_now();
    }
}

/// `sentinel sidechannel --selftest`: run the loop above and check that it is caught.
/// Exit codes: 0 caught, 1 not caught, 2 this computer cannot run the detector.
fn selftest(cfg: &Config) -> i32 {
    println!("Self-test: running a harmless cache flush/reload loop on this computer and checking that Sentinel catches it.");
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let worker = {
        let stop = stop.clone();
        std::thread::spawn(move || flush_reload_loop(&stop))
    };
    let limit = Duration::from_millis(cfg.interval_ms * (cfg.windows as u64 + 4));
    let out = monitor(cfg, Some(limit), true);
    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();
    if !out.available {
        println!("Self-test skipped: no usable hardware counters here (see the message above).");
        2
    } else if out.alerts > 0 {
        println!("Self-test passed: the loop was detected.");
        0
    } else {
        println!("Self-test FAILED: the loop was not flagged. Run again with --verbose to see the measured numbers, then lower --mpki or --ratio (e.g. --ratio 0.4).");
        1
    }
}

/// Entry point for `sentinel sidechannel`.
pub fn cli(cfg: Config, run_selftest: bool) -> i32 {
    if run_selftest {
        return selftest(&cfg);
    }
    let out = monitor(&cfg, None, false);
    if out.available {
        0
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(instr: u64, refs: u64, miss: u64) -> Counts {
        Counts { instr, refs, miss }
    }

    #[test]
    fn perf_attr_has_the_kernel_layout() {
        assert_eq!(std::mem::size_of::<PerfAttr>(), 112);
    }

    #[test]
    fn parses_cpu_ticks_even_when_the_name_has_spaces_and_parens() {
        let stat = "123 (my (odd) app) S 1 123 123 0 -1 4194304 100 0 0 0 40 15 0 0 20 0 1 0 5 1000 100 18446744073709551615";
        assert_eq!(parse_ticks(stat), Some(55));
        assert_eq!(parse_ticks("garbage"), None);
    }

    #[test]
    fn an_attack_shaped_thread_is_reported_once_after_enough_intervals() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        let attack = counts(100_000_000, 9_000_000, 8_000_000); // 80 misses/1000 instr, 89% miss
        assert!(t.observe(7, &attack, 1.0, &cfg).is_none());
        assert!(t.observe(7, &attack, 1.0, &cfg).is_none());
        assert!(t.observe(7, &attack, 1.0, &cfg).is_some(), "third interval alerts");
        assert!(t.observe(7, &attack, 1.0, &cfg).is_none(), "no repeat while it keeps going");
    }

    #[test]
    fn ordinary_workloads_never_alert() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        let compute = counts(2_000_000_000, 5_000_000, 100_000); // compiler / game loop
        let streaming = counts(800_000_000, 20_000_000, 12_000_000); // memcpy: 15 misses/1000 instr
        let mostly_hits = counts(300_000_000, 40_000_000, 4_000_000); // 10% miss
        for _ in 0..20 {
            assert!(t.observe(1, &compute, 1.0, &cfg).is_none());
            assert!(t.observe(2, &streaming, 1.0, &cfg).is_none());
            assert!(t.observe(3, &mostly_hits, 1.0, &cfg).is_none());
        }
    }

    #[test]
    fn a_calm_interval_resets_the_streak() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        let attack = counts(100_000_000, 9_000_000, 8_000_000);
        let calm = counts(2_000_000_000, 5_000_000, 100_000);
        for _ in 0..10 {
            assert!(t.observe(7, &attack, 1.0, &cfg).is_none());
            assert!(t.observe(7, &attack, 1.0, &cfg).is_none());
            assert!(t.observe(7, &calm, 1.0, &cfg).is_none());
        }
    }

    #[test]
    fn tiny_absolute_activity_is_ignored() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        // Perfect attack ratios, but only 50k misses a second: noise, not an attack.
        let faint = counts(1_000_000, 60_000, 50_000);
        for _ in 0..10 {
            assert!(t.observe(9, &faint, 1.0, &cfg).is_none());
        }
    }

    #[test]
    fn a_reported_thread_can_be_reported_again_after_it_calms_down() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        let attack = counts(100_000_000, 9_000_000, 8_000_000);
        let calm = counts(2_000_000_000, 5_000_000, 100_000);
        for _ in 0..3 {
            t.observe(7, &attack, 1.0, &cfg);
        }
        for _ in 0..REARM {
            t.observe(7, &calm, 1.0, &cfg);
        }
        let mut again = None;
        for _ in 0..3 {
            again = t.observe(7, &attack, 1.0, &cfg);
        }
        assert!(again.is_some());
    }

    #[test]
    fn threads_that_stop_being_measured_are_forgotten() {
        let cfg = Config::default();
        let mut t = Tracker::default();
        let attack = counts(100_000_000, 9_000_000, 8_000_000);
        t.observe(7, &attack, 1.0, &cfg);
        t.observe(7, &attack, 1.0, &cfg);
        t.retain(&HashSet::new());
        assert!(t.observe(7, &attack, 1.0, &cfg).is_none(), "streak restarted from zero");
    }

    #[test]
    fn thresholds_are_adjustable() {
        let cfg = Config { mpki: 10.0, ratio: 0.5, windows: 1, ..Config::default() };
        let mut t = Tracker::default();
        let streaming = counts(800_000_000, 20_000_000, 12_000_000);
        assert!(t.observe(2, &streaming, 1.0, &cfg).is_some());
    }

    #[test]
    fn the_allowlist_matches_program_name_or_file_name() {
        let allow: HashSet<String> = ["stress-ng".to_string()].into_iter().collect();
        assert!(allowed(&allow, "stress-ng", ""));
        assert!(allowed(&allow, "worker", "/usr/bin/stress-ng"));
        assert!(!allowed(&allow, "bash", "/usr/bin/bash"));
    }

    #[test]
    fn zero_counts_are_not_a_reading() {
        assert!(reading(&counts(0, 0, 0), 1.0).is_none());
        assert!(reading(&counts(10, 0, 0), 1.0).is_none());
    }
}
