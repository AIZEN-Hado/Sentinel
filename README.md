<p align="center">
  <img src="assets/banner.svg" alt="Sentinel: lightweight security for Linux" width="100%">
</p>

Sentinel is a small defensive toolkit for Linux. It is a single Rust binary of about 1.6 MB, and it hears about new programs and file changes the moment the kernel does, instead of checking every few seconds.

It only reads and alerts unless you tell it to do more. It sits next to your antivirus. It does not replace one.

## Build and use

```bash
cargo build --release          # binary lands in target/release/sentinel

sentinel watch                 # new programs and outbound connections
sentinel fw report             # which app talks to which server
sentinel canary init ~/Documents
sentinel canary watch ~/Documents --freeze
sentinel guard prompt.txt      # secrets, prompt injection, dangerous commands
```

Run `watch` as root for instant detection and to see other users' connections.

## What each part does

| Command | Watches for | What you get |
| --- | --- | --- |
| `watch` | Miners, reverse shells, `curl \| sh`, programs running from `/tmp`, deleted binaries, backdoor ports | A live alert with the reason |
| `fw` | Unknown apps making connections | A per-app report, an allowlist, and nftables rules to review |
| `canary` | Decoy edits, mass file changes, files that suddenly look encrypted | An alert, and with `--freeze` the writing process is paused |
| `canary check` | Any file changed since you took a baseline | A list of changed, new and missing files |
| `guard` | API keys, private keys, prompt-injection phrases, destructive commands | A report, or `--redact` to mask secrets |

## How it works

- **Instant process detection.** As root, `watch` subscribes to the kernel's process events, so even a program that runs for 10 ms is seen. Without root it falls back to polling and tells you so.
- **Instant file detection.** `canary` uses inotify, so it reacts as files are written. Encrypted-looking files are found by entropy, and real zip, image, video and PDF files are recognised and skipped so they do not cause false alarms.
- **Small and checkable.** Three dependencies (`libc`, `regex`, `sha2`), 14 unit tests, and no `unsafe` outside the thin system-call layer.

## Safe by default

- Read-only. The one action it can take is `--freeze`, which pauses a process (`SIGSTOP`) and can be undone with `kill -CONT`.
- It prints firewall rules for you to read. It never applies them.
- `guard` never prints a secret it finds.
- Kernel events are accepted only from the kernel itself.

## Limits

Sentinel uses simple rules, so a determined attacker can get around it. Connections are checked every 500 ms, so a very short-lived connection can be missed. `--freeze` only finds a process that still has the file open. It is Linux only, because it uses `/proc`, netlink and inotify.

The first version, a single Python file, is kept in [`python/`](python/sentinel.py).

## License

MIT
