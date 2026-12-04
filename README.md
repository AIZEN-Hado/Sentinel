<p align="center">
  <img src="assets/banner.svg" alt="Sentinel: lightweight security for Linux" width="100%">
</p>

Sentinel is a small defensive toolkit for Linux. It is one Python file with no dependencies, and it only reads and alerts unless you tell it to do more.

It sits next to your antivirus. It does not replace one.

## Use it

```bash
python3 sentinel.py watch                  # new processes and outbound connections
python3 sentinel.py fw report              # which app talks to which server
python3 sentinel.py canary init ~/Documents
python3 sentinel.py canary watch ~/Documents --freeze
python3 sentinel.py guard prompt.txt       # secrets, prompt injection, dangerous commands
```

## What each part does

| Command | Watches for | What you get |
| --- | --- | --- |
| `watch` | Miners, reverse shells, `curl \| sh`, programs running from `/tmp`, backdoor ports | A live alert with the reason |
| `fw` | Unknown apps making connections | A per-app connection report, an allowlist, and nftables rules to review |
| `canary` | Decoy edits, mass file changes, files that suddenly look encrypted | An alert, and with `--freeze` the writing process is paused |
| `guard` | API keys, private keys, prompt-injection phrases, destructive commands | A report, or `--redact` to mask secrets |

Run `watch` and `fw report` as root to see connections owned by other users.

## Safe by default

- Standard library only. Nothing to install.
- Read-only. The one action it can take is `--freeze`, which pauses a process (`SIGSTOP`) and can be undone with `kill -CONT`.
- It prints firewall rules for you to read. It never applies them.
- `guard` never prints a secret it finds.

## Limits

Sentinel uses simple rules and polls every second or two. A determined attacker can get around it, and very short-lived activity can slip between checks. It is Linux only, because it reads `/proc`.

## License

MIT
