use std::collections::{BTreeSet, VecDeque};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::{env, fs};

/// One line in the shared event log (also what the dashboard shows).
#[derive(Clone)]
pub struct Event {
    pub id: u64,
    pub time: String,
    pub level: &'static str,
    pub msg: String,
}

const KEEP: usize = 1000;
static EVENTS: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static QUIET: AtomicBool = AtomicBool::new(false);
/// Totals since start: [alert, warn, info]
pub static COUNTS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Stop printing to the terminal (the dashboard shows events instead).
pub fn set_quiet(q: bool) {
    QUIET.store(q, Ordering::Relaxed);
}

/// Events newer than `since`, and the id of the newest one.
pub fn events_since(since: u64) -> (Vec<Event>, u64) {
    let g = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    let list: Vec<Event> = g.iter().filter(|e| e.id > since).cloned().collect();
    (list, NEXT_ID.load(Ordering::Relaxed) - 1)
}

/// Escape a string for use inside JSON quotes.
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Alert,
    Warn,
    Info,
}

pub fn state_dir() -> PathBuf {
    let p = env::var_os("SENTINEL_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join(".sentinel")
        });
    let _ = fs::create_dir_all(&p);
    p
}

pub fn ts() -> String {
    // SAFETY: localtime_r writes into our zeroed tm; time(NULL) is always valid.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

pub fn alert(level: Level, msg: &str) {
    let (name, color, key, idx) = match level {
        Level::Alert => ("ALERT", "\x1b[91m", "alert", 0),
        Level::Warn => ("WARN ", "\x1b[93m", "warn", 1),
        Level::Info => ("INFO ", "\x1b[90m", "info", 2),
    };
    COUNTS[idx].fetch_add(1, Ordering::Relaxed);
    {
        let mut g = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        g.push_back(Event { id, time: ts(), level: key, msg: msg.to_string() });
        while g.len() > KEEP {
            g.pop_front();
        }
    }
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let mut out = std::io::stdout().lock();
    if std::io::stdout().is_terminal() {
        let _ = writeln!(out, "{color}[{}] {name} {msg}\x1b[0m", ts());
    } else {
        let _ = writeln!(out, "[{}] {name} {msg}", ts());
    }
}

pub fn load_allow() -> BTreeSet<String> {
    fs::read_to_string(state_dir().join("allow.txt"))
        .map(|s| s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

pub fn save_allow(set: &BTreeSet<String>) -> std::io::Result<()> {
    let body: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
    fs::write(state_dir().join("allow.txt"), body.join("\n") + "\n")
}

/// Truncate to at most `n` characters without splitting a UTF-8 sequence.
pub fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_quotes_newlines_and_controls() {
        assert_eq!(json_str("a\"b\\c\nd\u{1}"), "a\\\"b\\\\c\\nd\\u0001");
    }

    #[test]
    fn events_are_numbered_and_filterable() {
        set_quiet(true);
        alert(Level::Warn, "first");
        let (_, last) = events_since(0);
        alert(Level::Alert, "second");
        let (newer, _) = events_since(last);
        assert!(newer.iter().any(|e| e.msg == "second" && e.level == "alert"));
        assert!(!newer.iter().any(|e| e.msg == "first"));
    }
}
