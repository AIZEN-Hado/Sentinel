#[cfg(not(target_os = "linux"))]
compile_error!("Sentinel is Linux-only (it uses /proc, netlink and inotify).");

mod canary;
mod dashboard;
mod ebpf;
mod entropy;
mod fw;
mod guard;
mod procfs;
mod sidechannel;
mod util;
mod watch;

use std::process::ExitCode;

const USAGE: &str = "\
Sentinel - lightweight, event-driven security toolkit for Linux

USAGE
  sentinel watch  [--interval MS] [--strict] [--quiet] [--cache]   new programs + outbound connections
  sentinel fw     report | allow APP... | nft IP...       who talks to whom; rules to review
  sentinel canary init DIR                                create decoys and baseline a folder
  sentinel canary watch DIR [--freeze] [--mass N]         ransomware canary (instant, inotify)
  sentinel canary check DIR                               compare a folder with its baseline
  sentinel sidechannel [--selftest] [--verbose] [--interval MS] [--mpki N] [--ratio F] [--windows N]
                                                          cache side-channel (Flush+Reload) detector
  sentinel guard  [FILE|-] [--redact]                     secrets, prompt injection, dangerous commands
  sentinel dashboard [--port N] [--canary DIR]... [--strict]   simple web dashboard, this computer only

Read-only unless you pass --freeze (pauses a process; undo with kill -CONT).
Run `watch` as root for instant detection and to see other users' connections.
It complements an antivirus. It does not replace one.";

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn positional(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if a == "--interval" || a == "--mass" || a == "--port" || a == "--canary" || a == "--mpki" || a == "--ratio" || a == "--windows" {
            skip = true;
        } else if !a.starts_with("--") || a == "-" {
            out.push(a.clone());
        }
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        println!("{USAGE}");
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    let pos = positional(rest);
    let code = match cmd {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            0
        }
        "-V" | "--version" => {
            println!("sentinel {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "watch" => {
            let ms = value(rest, "--interval").and_then(|v| v.parse().ok()).unwrap_or(500u64).max(50);
            if flag(rest, "--cache") {
                std::thread::spawn(|| {
                    sidechannel::monitor(&sidechannel::Config::default(), None, false);
                });
            }
            watch::run(ms, flag(rest, "--strict"), flag(rest, "--quiet"));
            0
        }
        "fw" => match pos.first().map(|s| s.as_str()) {
            Some("report") | None => {
                fw::report();
                0
            }
            Some("allow") => fw::allow(&pos[1..]),
            Some("nft") => fw::nft(&pos[1..]),
            Some(other) => {
                eprintln!("sentinel: unknown fw action '{other}'\n\n{USAGE}");
                2
            }
        },
        "canary" => match (pos.first().map(|s| s.as_str()), pos.get(1)) {
            (Some("init"), Some(d)) => canary::init(d),
            (Some("check"), Some(d)) => canary::check(d),
            (Some("watch"), Some(d)) => {
                let mass = value(rest, "--mass").and_then(|v| v.parse().ok()).unwrap_or(20usize).max(2);
                canary::watch(d, mass, flag(rest, "--freeze"))
            }
            _ => {
                eprintln!("usage: sentinel canary init|watch|check DIR\n\n{USAGE}");
                2
            }
        },
        "dashboard" => {
            let port = value(rest, "--port").and_then(|v| v.parse().ok()).unwrap_or(7777u16);
            let dirs: Vec<String> = rest
                .iter()
                .enumerate()
                .filter(|(_, a)| *a == "--canary")
                .filter_map(|(i, _)| rest.get(i + 1).cloned())
                .collect();
            dashboard::run(port, dirs, flag(rest, "--strict"), 20)
        }
        "sidechannel" => {
            let d = sidechannel::Config::default();
            let cfg = sidechannel::Config {
                interval_ms: value(rest, "--interval").and_then(|v| v.parse().ok()).unwrap_or(d.interval_ms).max(200),
                mpki: value(rest, "--mpki").and_then(|v| v.parse().ok()).unwrap_or(d.mpki),
                // A fraction (0.5); 50 is read as 50%, so it isn't clamped to 1.0, which would never alert.
                ratio: value(rest, "--ratio").and_then(|v| v.parse::<f64>().ok()).map(|r| if r > 1.0 { r / 100.0 } else { r }).unwrap_or(d.ratio).clamp(0.0, 1.0),
                windows: value(rest, "--windows").and_then(|v| v.parse().ok()).unwrap_or(d.windows).max(1),
                verbose: flag(rest, "--verbose"),
                ..d
            };
            sidechannel::cli(cfg, flag(rest, "--selftest"))
        }
        "guard" => guard::run(pos.first().map(|s| s.as_str()), flag(rest, "--redact")),
        other => {
            eprintln!("sentinel: unknown command '{other}'\n\n{USAGE}");
            2
        }
    };
    ExitCode::from(code as u8)
}
