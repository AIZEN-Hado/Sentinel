//! `sentinel dashboard`: runs the monitors and serves a simple page on this
//! computer only (127.0.0.1). No external dependencies.
//!
//! Safety:
//!  - bound to 127.0.0.1, never a public address
//!  - every /api request needs a random per-run token (blocks other web pages)
//!  - the Host header must be localhost or 127.0.0.1 (blocks DNS rebinding)
//!  - the page draws all data as text, never as HTML, so a hostile program
//!    name or command line cannot inject script

use crate::fw;
use crate::guard;
use crate::procfs::is_private;
use crate::util::{events_since, json_str, set_quiet, COUNTS};
use crate::{canary, watch};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

const PAGE: &str = include_str!("dashboard.html");
const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;

struct Req {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(s: &mut TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEADER {
            return None;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        return None;
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some(Req { method, path: path.to_string(), query: query.to_string(), headers, body })
}

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {ctype}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
}

fn host_ok(host: Option<&String>, port: u16) -> bool {
    match host {
        Some(h) => {
            let h = h.to_ascii_lowercase();
            h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
        }
        None => false,
    }
}

fn token_ok(given: Option<&String>, token: &str) -> bool {
    match given {
        Some(g) if g.len() == token.len() => {
            // Constant-time compare, so response timing leaks nothing about the token.
            g.bytes().zip(token.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
        }
        _ => false,
    }
}

fn query_value(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
}

fn events_json(since: u64) -> String {
    let (evs, last) = events_since(since);
    let items: Vec<String> = evs
        .iter()
        .map(|e| format!(r#"{{"id":{},"time":"{}","level":"{}","msg":"{}"}}"#, e.id, e.time, e.level, json_str(&e.msg)))
        .collect();
    format!(r#"{{"last":{last},"events":[{}]}}"#, items.join(","))
}

fn connections_json() -> String {
    let apps: Vec<String> = fw::snapshot()
        .iter()
        .map(|a| {
            let remotes: Vec<String> = a
                .remotes
                .iter()
                .map(|(ip, port, note)| {
                    format!(
                        r#"{{"ip":"{ip}","port":{port},"external":{},"note":{}}}"#,
                        !is_private(ip),
                        note.map(|n| format!("\"{}\"", json_str(n))).unwrap_or_else(|| "null".into())
                    )
                })
                .collect();
            format!(r#"{{"name":"{}","allowed":{},"remotes":[{}]}}"#, json_str(&a.name), a.allowed, remotes.join(","))
        })
        .collect();
    format!(r#"{{"apps":[{}]}}"#, apps.join(","))
}

fn status_json(canaries: &[String], strict: bool) -> String {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let dirs: Vec<String> = canaries.iter().map(|d| format!("\"{}\"", json_str(d))).collect();
    format!(
        r#"{{"version":"{}","root":{root},"process_events":{},"ebpf":{},"strict":{strict},"canary":[{}],"counts":{{"alert":{},"warn":{},"info":{}}}}}"#,
        env!("CARGO_PKG_VERSION"),
        watch::PROC_EVENTS_ON.load(Ordering::Relaxed),
        watch::EBPF_ON.load(Ordering::Relaxed),
        dirs.join(","),
        COUNTS[0].load(Ordering::Relaxed),
        COUNTS[1].load(Ordering::Relaxed),
        COUNTS[2].load(Ordering::Relaxed),
    )
}

fn guard_json(text: &str) -> String {
    let findings = guard::scan(text);
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            format!(
                r#"{{"kind":"{}","label":"{}","line":{},"snippet":"{}"}}"#,
                f.kind,
                json_str(f.label),
                f.line,
                json_str(&guard::snippet(f))
            )
        })
        .collect();
    let (redacted, n) = guard::redact(text, &findings);
    let red = if n > 0 { format!("\"{}\"", json_str(&redacted)) } else { "null".into() };
    format!(r#"{{"clean":{},"findings":[{}],"redacted":{red}}}"#, findings.is_empty(), items.join(","))
}

fn handle(mut s: TcpStream, port: u16, token: &str, canaries: &[String], strict: bool) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let Some(req) = read_request(&mut s) else {
        return respond(&mut s, "400 Bad Request", "text/plain", b"bad request");
    };
    if !host_ok(req.headers.get("host"), port) {
        return respond(&mut s, "403 Forbidden", "text/plain", b"forbidden host");
    }
    let json = "application/json; charset=utf-8";
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            let page = PAGE.replace("__TOKEN__", token);
            respond(&mut s, "200 OK", "text/html; charset=utf-8", page.as_bytes());
        }
        (m, p) if p.starts_with("/api/") => {
            if !token_ok(req.headers.get("x-token"), token) {
                return respond(&mut s, "401 Unauthorized", "text/plain", b"missing or wrong token");
            }
            let body = match (m, p) {
                ("GET", "/api/events") => {
                    events_json(query_value(&req.query, "since").and_then(|v| v.parse().ok()).unwrap_or(0))
                }
                ("GET", "/api/connections") => connections_json(),
                ("GET", "/api/status") => status_json(canaries, strict),
                ("POST", "/api/guard") => guard_json(&String::from_utf8_lossy(&req.body)),
                _ => return respond(&mut s, "404 Not Found", "text/plain", b"not found"),
            };
            respond(&mut s, "200 OK", json, body.as_bytes());
        }
        _ => respond(&mut s, "404 Not Found", "text/plain", b"not found"),
    }
}

fn random_token() -> String {
    let mut b = [0u8; 16];
    let ok = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_ok();
    if !ok {
        // /dev/urandom is always present on Linux; refuse to run with a guessable token.
        eprintln!("sentinel: cannot read /dev/urandom");
        std::process::exit(1);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn run(port: u16, canaries: Vec<String>, strict: bool, mass: usize) -> i32 {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("sentinel: cannot listen on 127.0.0.1:{port}: {e}");
            return 1;
        }
    };
    let token = random_token();
    set_quiet(true); // the page shows events; do not also spam the terminal

    std::thread::spawn(move || watch::run(500, strict, false));
    std::thread::spawn(|| {
        crate::sidechannel::monitor(&crate::sidechannel::Config::default(), None, false);
    });
    for dir in &canaries {
        let dir = dir.clone();
        std::thread::spawn(move || {
            let code = canary::watch(&dir, mass, false);
            if code != 0 {
                eprintln!("sentinel: canary for {dir} stopped");
            }
        });
    }

    println!("Sentinel dashboard: http://127.0.0.1:{port}");
    println!("Only this computer can open it. Press Ctrl-C to stop.");
    if unsafe { libc::geteuid() } != 0 {
        println!("Tip: run with sudo for instant detection of programs and connections.");
    }
    for stream in listener.incoming().flatten() {
        let (token, canaries) = (token.clone(), canaries.clone());
        std::thread::spawn(move || handle(stream, port, &token, &canaries, strict));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_must_be_local() {
        assert!(host_ok(Some(&"127.0.0.1:7777".to_string()), 7777));
        assert!(host_ok(Some(&"LocalHost:7777".to_string()), 7777));
        assert!(!host_ok(Some(&"evil.example:7777".to_string()), 7777));
        assert!(!host_ok(Some(&"127.0.0.1:8888".to_string()), 7777));
        assert!(!host_ok(None, 7777));
    }

    #[test]
    fn token_must_match_exactly() {
        let t = "abcd1234".to_string();
        assert!(token_ok(Some(&t), "abcd1234"));
        assert!(!token_ok(Some(&"abcd1235".to_string()), "abcd1234"));
        assert!(!token_ok(Some(&"abc".to_string()), "abcd1234"));
        assert!(!token_ok(None, "abcd1234"));
    }

    #[test]
    fn query_values_parse() {
        assert_eq!(query_value("since=42&x=1", "since"), Some("42".into()));
        assert_eq!(query_value("x=1", "since"), None);
    }

    #[test]
    fn guard_api_masks_secrets_and_offers_redaction() {
        let j = guard_json("key AKIAIOSFODNN7EXAMPLE");
        assert!(j.contains("\"clean\":false"));
        assert!(!j.contains("AKIAIOSFODNN7EXAMPLE\"")); // never echoed in a snippet
        assert!(j.contains("[REDACTED]"));
        assert!(guard_json("hello").contains("\"clean\":true"));
    }
}
