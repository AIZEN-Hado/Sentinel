use crate::ebpf::ConnectTracer;
use crate::guard::PIPE_SH;
use crate::procfs::{all_pids, connections, BAD_PORTS, info, is_private, socket_owners, ProcInfo};
use crate::util::{alert, clip, load_allow, Level};
use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// What the running monitor managed to turn on (shown by the dashboard).
pub static PROC_EVENTS_ON: AtomicBool = AtomicBool::new(false);
pub static EBPF_ON: AtomicBool = AtomicBool::new(false);

const TEMP_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("built-in pattern must compile"))
}

pub fn judge(p: &ProcInfo) -> Vec<String> {
    static MINER: OnceLock<Regex> = OnceLock::new();
    static REV: OnceLock<Regex> = OnceLock::new();
    static PIPE: OnceLock<Regex> = OnceLock::new();
    let mut why = Vec::new();
    if p.exe.ends_with("(deleted)") {
        why.push("binary was deleted after launch (fileless/self-erasing)".to_string());
    }
    if TEMP_DIRS.iter().any(|d| p.exe.starts_with(d)) {
        why.push(format!("runs from a temp dir ({})", clip(&p.exe, 60)));
    }
    let hay = format!("{} {}", p.name, p.cmd);
    if rx(&MINER, r"(?i)(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|ncat|socat)").is_match(&hay) {
        why.push("name/args match a known miner or backdoor tool".into());
    }
    if rx(
        &REV,
        r"(?i)(/dev/tcp/|nc(at)?\s+.*-e\s|bash\s+-i\s*>&|sh\s+-i\s*>&|python.*socket.*connect.*(pty|subprocess|dup2))",
    )
    .is_match(&p.cmd)
    {
        why.push("command line looks like a reverse shell".into());
    }
    if rx(&PIPE, PIPE_SH).is_match(&p.cmd) {
        why.push("downloads and pipes straight into a shell".into());
    }
    why
}

// ---- Linux netlink "process events connector": the kernel pushes an event
// the instant any process calls exec(), so nothing short-lived is missed.
// Needs CAP_NET_ADMIN (root). Without it we fall back to polling.
struct ProcEvents {
    fd: i32,
}

impl ProcEvents {
    const CN_IDX_PROC: u32 = 1;
    const PROC_CN_MCAST_LISTEN: u32 = 1;
    const PROC_EVENT_EXEC: u32 = 0x0000_0002;

    fn open() -> io::Result<Self> {
        // SAFETY: plain syscalls with properly sized, initialised structs.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_CONNECTOR);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as u16;
            sa.nl_pid = libc::getpid() as u32;
            sa.nl_groups = Self::CN_IDX_PROC;
            let r = libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            );
            if r < 0 {
                let e = io::Error::last_os_error();
                libc::close(fd);
                return Err(e);
            }
            // nlmsghdr(16) + cn_msg(20) + op(4)
            let mut m = [0u8; 40];
            m[0..4].copy_from_slice(&40u32.to_ne_bytes());
            m[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
            m[12..16].copy_from_slice(&(libc::getpid() as u32).to_ne_bytes());
            m[16..20].copy_from_slice(&Self::CN_IDX_PROC.to_ne_bytes()); // cn idx
            m[20..24].copy_from_slice(&1u32.to_ne_bytes()); // cn val
            m[32..34].copy_from_slice(&4u16.to_ne_bytes()); // payload length
            m[36..40].copy_from_slice(&Self::PROC_CN_MCAST_LISTEN.to_ne_bytes());
            if libc::send(fd, m.as_ptr().cast(), m.len(), 0) < 0 {
                let e = io::Error::last_os_error();
                libc::close(fd);
                return Err(e);
            }
            Ok(ProcEvents { fd })
        }
    }

    fn fd(&self) -> i32 {
        self.fd
    }

    /// Non-blocking: pids that exec'd since the last call.
    fn drain_execs(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: buf is valid for buf.len() bytes; from/flen are valid out-params.
            let (n, from) = unsafe {
                let mut from: libc::sockaddr_nl = std::mem::zeroed();
                let mut flen = std::mem::size_of::<libc::sockaddr_nl>() as u32;
                let n = libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut from as *mut _ as *mut libc::sockaddr,
                    &mut flen,
                );
                (n, from)
            };
            if n < 0 {
                break;
            }
            // Only trust datagrams that really come from the kernel (pid 0).
            if from.nl_pid != 0 || (n as usize) < 56 {
                continue;
            }
            let b = &buf[..n as usize];
            let what = u32::from_ne_bytes(b[36..40].try_into().unwrap());
            if what == Self::PROC_EVENT_EXEC {
                out.push(i32::from_ne_bytes(b[52..56].try_into().unwrap()) as u32);
            }
        }
        out
    }
}

impl Drop for ProcEvents {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct and closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn report_exec(p: &ProcInfo, quiet: bool) {
    if p.exe.is_empty() && p.cmd.is_empty() {
        return; // kernel thread, or exited before we could look
    }
    let why = judge(p);
    if !why.is_empty() {
        alert(
            Level::Alert,
            &format!("pid {} {} ({}) cmd='{}' -> {}", p.pid, p.name, if p.exe.is_empty() { "?" } else { &p.exe }, clip(&p.cmd, 120), why.join("; ")),
        );
    } else if !quiet {
        alert(Level::Info, &format!("exec pid {} {} parent {}", p.pid, p.name, p.ppid));
    }
}

/// Shared by the event path and the /proc scan, so one connection is reported once.
struct ConnReporter {
    allow: BTreeSet<String>,
    strict: bool,
    quiet: bool,
    reported: HashSet<(String, IpAddr, u16)>,
}

impl ConnReporter {
    fn report(&mut self, name: &str, exe: &str, pid: Option<u32>, ip: IpAddr, port: u16) {
        if is_private(&ip) || !self.reported.insert((name.to_string(), ip, port)) {
            return; // local traffic, or same app + same server already shown
        }
        let mut why = Vec::new();
        if let Some((_, what)) = BAD_PORTS.iter().find(|(p, _)| *p == port) {
            why.push(format!("remote port {port} = {what}"));
        }
        if TEMP_DIRS.iter().any(|d| exe.starts_with(d)) {
            why.push("connection made by a program in a temp dir".to_string());
        }
        if self.strict && !self.allow.contains(name) {
            why.push("app not on allowlist (see `sentinel fw allow`)".to_string());
        }
        let who = pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into());
        let line = format!("{name}[{who}] -> {ip}:{port}");
        if why.is_empty() {
            if !self.quiet {
                alert(Level::Info, &line);
            }
        } else {
            alert(Level::Alert, &format!("{line} | {}", why.join("; ")));
        }
    }
}

pub fn run(interval_ms: u64, strict: bool, quiet: bool) {
    let me = std::process::id();
    let events = ProcEvents::open();
    match &events {
        Ok(_) => {
            PROC_EVENTS_ON.store(true, Ordering::Relaxed);
            alert(Level::Info, "programs starting: event-driven (kernel process events)")
        }
        Err(e) => alert(Level::Warn, &format!("process events unavailable ({e}); polling instead. Run as root for instant detection.")),
    }
    let mut tracer = match ConnectTracer::open() {
        Ok(t) => {
            EBPF_ON.store(true, Ordering::Relaxed);
            alert(Level::Info, "connections starting: event-driven (eBPF), with the exact program behind each");
            Some(t)
        }
        Err(e) => {
            let hint = if e.contains("tracefs") {
                " To enable it: sudo mount -t tracefs nodev /sys/kernel/tracing."
            } else {
                ""
            };
            alert(Level::Warn, &format!("eBPF unavailable ({e}); checking /proc every {interval_ms} ms instead.{hint}"));
            None
        }
    };
    alert(Level::Info, &format!("{}. Ctrl-C to stop.", if strict { "strict mode: unlisted apps are flagged" } else { "normal mode" }));

    let mut rep = ConnReporter { allow: load_allow(), strict, quiet, reported: HashSet::new() };
    let mut known: HashSet<u32> = all_pids().into_iter().collect();
    let mut seen_conns: HashSet<((IpAddr, u16), (IpAddr, u16))> = HashSet::new();
    let mut last_scan = Instant::now() - Duration::from_secs(60);

    loop {
        // Sleep until either kernel event source has something, or the scan is due.
        let mut fds: Vec<libc::pollfd> = Vec::new();
        if let Ok(ev) = &events {
            fds.push(libc::pollfd { fd: ev.fd(), events: libc::POLLIN, revents: 0 });
        }
        if let Some(t) = &tracer {
            fds.push(libc::pollfd { fd: t.fd(), events: libc::POLLIN, revents: 0 });
        }
        if fds.is_empty() {
            std::thread::sleep(Duration::from_millis(interval_ms));
        } else {
            // SAFETY: fds is a valid slice of pollfd for the duration of the call.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, interval_ms as i32) };
        }

        match &events {
            Ok(ev) => {
                for pid in ev.drain_execs() {
                    if pid != me {
                        report_exec(&info(pid), quiet);
                    }
                }
            }
            Err(_) => {
                let now: HashSet<u32> = all_pids().into_iter().collect();
                for pid in now.difference(&known) {
                    if *pid != me {
                        report_exec(&info(*pid), quiet);
                    }
                }
                known = now;
            }
        }

        if let Some(t) = tracer.as_mut() {
            for e in t.drain() {
                if e.pid != me {
                    let exe = info(e.pid).exe; // may be empty if it already exited
                    rep.report(&e.comm, &exe, Some(e.pid), e.ip, e.port);
                }
            }
        }

        // Safety net (and the only path without eBPF): scan /proc/net/tcp.
        if last_scan.elapsed() >= Duration::from_millis(interval_ms) {
            last_scan = Instant::now();
            let mut owners = None;
            for c in connections() {
                if !seen_conns.insert((c.local, c.remote)) || is_private(&c.remote.0) {
                    continue;
                }
                let owners = owners.get_or_insert_with(socket_owners);
                match owners.get(&c.inode).map(|&pid| info(pid)) {
                    Some(p) => rep.report(&p.name, &p.exe, Some(p.pid), c.remote.0, c.remote.1),
                    None => rep.report("?", "", None, c.remote.0, c.remote.1),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(exe: &str, cmd: &str) -> ProcInfo {
        ProcInfo { pid: 1, exe: exe.into(), cmd: cmd.into(), name: cmd.split(' ').next().unwrap_or("").into(), ppid: 0 }
    }

    #[test]
    fn flags_temp_dir_and_miner() {
        assert!(!judge(&p("/tmp/xmrig", "xmrig --pool x")).is_empty());
    }

    #[test]
    fn flags_deleted_binary_and_reverse_shell() {
        assert!(!judge(&p("/usr/bin/x (deleted)", "x")).is_empty());
        assert!(!judge(&p("/bin/bash", "bash -c exec 5<>/dev/tcp/1.2.3.4/4444")).is_empty());
    }

    #[test]
    fn ordinary_programs_are_quiet() {
        assert!(judge(&p("/usr/bin/ls", "ls -la")).is_empty());
    }
}
