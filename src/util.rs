use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::{env, fs};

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
    let (name, color) = match level {
        Level::Alert => ("ALERT", "\x1b[91m"),
        Level::Warn => ("WARN ", "\x1b[93m"),
        Level::Info => ("INFO ", "\x1b[90m"),
    };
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
