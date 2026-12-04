<p align="center">
  <img src="assets/banner.svg" alt="Sentinel: lightweight security for Linux" width="100%">
</p>

Sentinel is a small defensive toolkit for Linux. It is a single Rust binary of about 2 MB, and it hears about new programs, new connections and file changes the moment the kernel does, instead of checking every few seconds.

It only reads and alerts unless you tell it to do more. It sits next to your antivirus. It does not replace one.

## Build and use

```bash
cargo build --release          # binary lands in target/release/sentinel
cargo build --release --no-default-features   # lean build without eBPF (1.6 MB)

sentinel watch                 # new programs and outbound connections
sentinel fw report             # which app talks to which server
sentinel canary init ~/Documents
sentinel canary watch ~/Documents --freeze
sudo sentinel sidechannel --selftest   # cache side-channel detector, with a built-in test
sentinel guard prompt.txt      # secrets, prompt injection, dangerous commands

sudo sentinel dashboard        # simple web dashboard at http://127.0.0.1:7777
```

Run `watch` as root for instant detection and to see other users' connections.

## Dashboard

```bash
sudo sentinel dashboard --canary ~/Documents
```

Open http://127.0.0.1:7777. You get a plain-language page with an all-clear or needs-attention banner, a live activity list, which programs are talking to the internet, the folders under ransomware watch, and a box to check text for secrets and tricks before you paste it.

It runs the monitors for you and is reachable from this computer only: it listens on `127.0.0.1`, needs a random per-run token for every request, rejects other host names, and draws everything as text so a hostile program name cannot inject script.

## What each part does

| Command | Watches for | What you get |
| --- | --- | --- |
| `watch` | Miners, reverse shells, `curl \| sh`, programs running from `/tmp`, deleted binaries, connections to backdoor ports | A live alert with the reason and the exact program |
| `fw` | Unknown apps making connections | A per-app report, an allowlist, and nftables rules to review |
| `canary` | Decoy edits, mass file changes, files that suddenly look encrypted | An alert, and with `--freeze` the writing process is paused |
| `canary check` | Any file changed since you took a baseline | A list of changed, new and missing files |
| `sidechannel` | Cache side-channel attacks (Flush+Reload, Prime+Probe): a thread that stays far above normal in cache misses per instruction | An alert with the program and the measured numbers; `--selftest` proves it works on your hardware |
| `guard` | API keys, private keys, prompt-injection phrases, destructive commands | A report, or `--redact` to mask secrets |

## How it works

- **Instant process detection.** As root, `watch` subscribes to the kernel's process events, so even a program that runs for 10 ms is seen. Without root it falls back to polling and tells you so.
- **Instant connection detection.** With root, a tiny eBPF program (source in [`ebpf/`](ebpf/connect.bpf.c), compiled object included, so you do not need clang) reports every TCP connection the moment a program starts it, with the exact program and pid. It catches attempts that are gone within a millisecond, which a `/proc` scan can never see. If eBPF cannot load, `watch` says why and falls back to scanning every 500 ms.
- **Instant file detection.** `canary` uses inotify, so it reacts as files are written. Encrypted-looking files are found by entropy, and real zip, image, video and PDF files are recognised and skipped so they do not cause false alarms.
- **Cache side-channel detection.** Flush+Reload and Prime+Probe need a tight loop that hammers the cache, which shows in the CPU's hardware counters. Each second `sidechannel` reads instructions, cache lookups and cache misses (`perf_event_open`) for the busiest threads and alerts when one stays above both limits (default 20 misses per 1000 instructions and 60% of lookups missing on Intel, 50% on AMD, whose counters measure a different cache level) for 3 seconds. `--selftest` runs a harmless `clflush` loop on its own memory to prove it is caught.
- **Small and checkable.** A handful of dependencies (`libc`, `regex`, `sha2`, plus `aya` for eBPF), 34 unit tests, and `unsafe` only in the thin system-call layer.

## Safe by default

- Read-only. The one action it can take is `--freeze`, which pauses a process (`SIGSTOP`) and can be undone with `kill -CONT`.
- It prints firewall rules for you to read. It never applies them.
- `guard` never prints a secret it finds.
- Kernel events are accepted only from the kernel itself.

## Limits

Sentinel uses simple rules, so a determined attacker can get around it. eBPF covers TCP only, needs root, Linux 5.8 or newer, and the kernel's tracefs mounted (the default on most distributions). Without it, a connection that lasts under 500 ms can be missed. `--freeze` only finds a process that still has the file open. Cache side-channel detection is a heuristic: it needs real hardware performance counters (most virtual machines have none, and Sentinel then says so), and heavy memory benchmarks can look like an attack; exempt them with `fw allow`. Its default limits have not yet been tuned on real hardware, so run `--selftest` and `--verbose` first. It is Linux only, because it uses `/proc`, netlink and inotify.

The first version, a single Python file, is kept in [`python/`](python/sentinel.py).

## License

MIT
