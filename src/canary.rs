use crate::entropy::{entropy, looks_compressed};
use crate::procfs::{all_pids, info};
use crate::util::{alert, state_dir, Level};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DECOYS: [&str; 3] = ["_IMPORTANT_passwords.txt", "_tax_records_backup.txt", "_do_not_delete.txt"];
const ENTROPY_LIMIT: f64 = 7.5;
const WRITE_MASK: u32 = libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_CREATE | libc::IN_MOVED_TO;
const GONE_MASK: u32 = libc::IN_DELETE | libc::IN_MOVED_FROM;
const WATCH_MASK: u32 = WRITE_MASK | GONE_MASK;
const IN_ISDIR: u32 = libc::IN_ISDIR;
const IN_Q_OVERFLOW: u32 = 0x4000;

/// Real directories and files only; symlinks are never followed.
fn walk(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for e in rd.filter_map(|e| e.ok()) {
        let p = e.path();
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => walk(&p, out),
            Ok(m) if m.is_file() => out.push(p),
            _ => {}
        }
    }
}

fn sha_file(p: &Path) -> Option<String> {
    let mut f = fs::File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn baseline_path(root: &Path) -> PathBuf {
    let mut h = Sha256::new();
    h.update(root.as_os_str().as_bytes());
    let id: String = h.finalize().iter().take(5).map(|b| format!("{b:02x}")).collect();
    state_dir().join(format!("baseline-{id}.tsv"))
}

fn canon(dir: &str) -> Result<PathBuf, String> {
    fs::canonicalize(dir).map_err(|e| format!("cannot open {dir}: {e}"))
}

pub fn init(dir: &str) -> i32 {
    let root = match canon(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    for name in DECOYS {
        let p = root.join(name);
        if !p.exists() {
            let body = format!("Decoy file. Nothing legitimate touches this. If it changes, something is modifying your files.\n{}", "x".repeat(2000));
            if let Err(e) = fs::write(&p, body) {
                return fail(&format!("cannot create decoy {}: {e}", p.display()));
            }
        }
    }
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut lines = String::new();
    for p in &files {
        if let (Ok(m), Some(h)) = (fs::metadata(p), sha_file(p)) {
            let mt = m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128;
            lines.push_str(&format!("{h}\t{}\t{mt}\t{}\n", m.len(), p.display()));
        }
    }
    if let Err(e) = fs::write(baseline_path(&root), lines) {
        return fail(&format!("cannot save baseline: {e}"));
    }
    println!("created {} decoys and baselined {} files in {}", DECOYS.len(), files.len(), root.display());
    0
}

/// Compare the folder against the baseline from `init`.
pub fn check(dir: &str) -> i32 {
    let root = match canon(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let Ok(text) = fs::read_to_string(baseline_path(&root)) else {
        return fail("no baseline found - run `sentinel canary init DIR` first");
    };
    let mut base: HashMap<PathBuf, (String, u64)> = HashMap::new();
    for l in text.lines() {
        let f: Vec<&str> = l.splitn(4, '\t').collect();
        if f.len() == 4 {
            base.insert(PathBuf::from(f[3]), (f[0].to_string(), f[1].parse().unwrap_or(0)));
        }
    }
    let mut now = Vec::new();
    walk(&root, &mut now);
    let now_set: HashSet<&PathBuf> = now.iter().collect();
    let (mut changed, mut added, mut missing) = (0, 0, 0);
    for p in &now {
        match base.get(p) {
            None => {
                added += 1;
                println!("NEW      {}", p.display());
            }
            Some((h, _)) if sha_file(p).as_deref() != Some(h.as_str()) => {
                changed += 1;
                println!("CHANGED  {}", p.display());
            }
            _ => {}
        }
    }
    for p in base.keys().filter(|p| !now_set.contains(p)) {
        missing += 1;
        println!("MISSING  {}", p.display());
    }
    println!("{changed} changed, {added} new, {missing} missing since baseline");
    if changed + added + missing > 0 { 1 } else { 0 }
}

fn fail(msg: &str) -> i32 {
    eprintln!("sentinel: {msg}");
    1
}

// ---- inotify: the kernel tells us about every write as it happens.
struct Inotify {
    fd: i32,
    dirs: HashMap<i32, PathBuf>,
    limit_warned: bool,
}

impl Inotify {
    fn new() -> io::Result<Self> {
        // SAFETY: plain syscall.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Inotify { fd, dirs: HashMap::new(), limit_warned: false })
    }

    fn add_recursive(&mut self, dir: &Path) {
        let Ok(c) = CString::new(dir.as_os_str().as_bytes()) else { return };
        // SAFETY: c is a valid NUL-terminated path for the duration of the call.
        let wd = unsafe { libc::inotify_add_watch(self.fd, c.as_ptr(), WATCH_MASK) };
        if wd < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) && !self.limit_warned {
                self.limit_warned = true;
                alert(Level::Warn, "inotify watch limit reached; some subfolders are not covered (raise fs.inotify.max_user_watches)");
            }
            return;
        }
        self.dirs.insert(wd, dir.to_path_buf());
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.filter_map(|e| e.ok()) {
                if fs::symlink_metadata(e.path()).map(|m| m.is_dir()).unwrap_or(false) {
                    self.add_recursive(&e.path());
                }
            }
        }
    }

    /// Returns (events, queue_overflowed).
    fn read(&mut self) -> (Vec<(PathBuf, u32)>, bool) {
        let mut buf = vec![0u8; 64 * 1024];
        // SAFETY: buf is valid for buf.len() bytes.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return (Vec::new(), false);
        }
        let (mut out, mut overflow, mut off) = (Vec::new(), false, 0usize);
        let n = n as usize;
        while off + 16 <= n {
            let wd = i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
            let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
            let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
            if off + 16 + len > n {
                break;
            }
            if mask & IN_Q_OVERFLOW != 0 {
                overflow = true;
            } else if let Some(dir) = self.dirs.get(&wd) {
                let raw = &buf[off + 16..off + 16 + len];
                let name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
                let path = dir.join(std::ffi::OsString::from_vec(name.to_vec()));
                if mask & IN_ISDIR != 0 && mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                    self.add_recursive(&path);
                }
                out.push((path, mask));
            }
            off += 16 + len;
        }
        (out, overflow)
    }

    fn wait(&self, ms: i32) -> bool {
        let mut p = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: p is a valid pollfd for the call.
        unsafe { libc::poll(&mut p, 1, ms) > 0 }
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        // SAFETY: fd is owned and closed once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// SIGSTOP any process holding one of these files open. Reversible, unlike kill.
fn freeze_writers(paths: &HashSet<PathBuf>) -> Vec<String> {
    let me = std::process::id();
    let mut out = Vec::new();
    for pid in all_pids() {
        if pid == me {
            continue;
        }
        let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in rd.filter_map(|e| e.ok()) {
            if let Ok(t) = fs::read_link(fd.path()) {
                if paths.contains(&t) {
                    // SAFETY: signalling a pid we just observed; failure is harmless.
                    unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
                    out.push(format!("{pid}:{}", info(pid).name));
                    break;
                }
            }
        }
    }
    out
}

fn looks_encrypted(p: &Path) -> bool {
    let Ok(mut f) = fs::File::open(p) else { return false };
    let Ok(len) = f.metadata().map(|m| m.len()) else { return false };
    if len <= 4096 {
        return false;
    }
    let mut head = vec![0u8; 65536];
    let n = f.read(&mut head).unwrap_or(0);
    head.truncate(n);
    !looks_compressed(&head) && entropy(&head) > ENTROPY_LIMIT
}

pub fn watch(dir: &str, mass: usize, freeze: bool) -> i32 {
    let root = match canon(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let decoys: HashSet<PathBuf> = DECOYS.iter().map(|d| root.join(d)).collect();
    if decoys.iter().any(|d| !d.exists()) {
        return fail("decoys missing - run `sentinel canary init DIR` first");
    }
    let mut ino = match Inotify::new() {
        Ok(i) => i,
        Err(e) => return fail(&format!("inotify unavailable: {e}")),
    };
    ino.add_recursive(&root);
    alert(
        Level::Info,
        &format!("guarding {} ({} folders, event-driven). Alerts on decoy changes, mass edits, encrypted-looking rewrites.", root.display(), ino.dirs.len()),
    );

    let mut pending: HashMap<PathBuf, u32> = HashMap::new();
    let mut first_pending: Option<Instant> = None;
    let mut recent: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut mass_alerted = false;

    loop {
        let got_events = ino.wait(300);
        let mut overflow = false;
        if got_events {
            let (evs, of) = ino.read();
            overflow = of;
            for (p, m) in evs {
                *pending.entry(p).or_insert(0) |= m;
                first_pending.get_or_insert_with(Instant::now);
            }
        }
        // Evaluate once things go quiet, or after at most 1 s under a steady stream.
        let due = !pending.is_empty() && (!got_events || first_pending.map(|t| t.elapsed() > Duration::from_secs(1)).unwrap_or(false));
        if !due && !overflow {
            continue;
        }
        let batch = std::mem::take(&mut pending);
        first_pending = None;
        let mut hit = false;

        if overflow {
            alert(Level::Alert, "event queue overflowed: a very large burst of file activity just happened");
            hit = true;
        }
        for (p, m) in &batch {
            if decoys.contains(p) && m & (WRITE_MASK | GONE_MASK) != 0 {
                let what = if m & GONE_MASK != 0 { "deleted/renamed" } else { "modified" };
                alert(Level::Alert, &format!("decoy {} was {what} - ransomware-like behavior", p.file_name().unwrap().to_string_lossy()));
                hit = true;
            }
        }
        let now = Instant::now();
        let written: Vec<&PathBuf> = batch
            .iter()
            .filter(|(p, m)| *m & WRITE_MASK != 0 && *m & IN_ISDIR == 0 && p.is_file())
            .map(|(p, _)| p)
            .collect();
        for p in batch.keys() {
            recent.push_back((now, p.clone()));
        }
        while recent.front().map(|(t, _)| now.duration_since(*t) > Duration::from_secs(10)).unwrap_or(false) {
            recent.pop_front();
        }

        let enc: Vec<&&PathBuf> = written.iter().filter(|p| looks_encrypted(p)).collect();
        if !enc.is_empty() {
            alert(Level::Alert, &format!("{} file(s) now look encrypted (entropy > {ENTROPY_LIMIT}), e.g. {}", enc.len(), enc[0].file_name().unwrap().to_string_lossy()));
            hit = true;
        }
        let burst = recent.iter().map(|(_, p)| p).collect::<HashSet<_>>().len();
        if burst >= mass && !mass_alerted {
            alert(Level::Alert, &format!("{burst} files changed within 10 seconds"));
            hit = true;
        }
        mass_alerted = burst >= mass; // re-arm once activity calms down

        if hit && freeze {
            let set: HashSet<PathBuf> = batch.keys().cloned().collect();
            let frozen = freeze_writers(&set);
            let shown = if frozen.is_empty() { "none found".to_string() } else { frozen.join(", ") };
            alert(Level::Alert, &format!("froze (SIGSTOP) process(es): {shown} - inspect, then `kill -CONT` or `kill -9`"));
        }
    }
}
