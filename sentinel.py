#!/usr/bin/env python3
"""Sentinel - a tiny, dependency-free defensive toolkit for Linux.

    sentinel.py watch  [--interval 1] [--strict]      process + network watchdog
    sentinel.py fw     report | allow PROC | nft IP.. connection report / rules
    sentinel.py canary init DIR | watch DIR [--freeze] ransomware canary + integrity
    sentinel.py guard  [FILE|-] [--redact]             secret / injection / danger scan

Design rules: standard library only, read-only by default, nothing is blocked
or killed unless you pass an explicit flag, and every alert says why.
This complements an antivirus; it does not replace one.
"""
import argparse, hashlib, json, math, os, re, signal, socket, struct, sys, time
from collections import defaultdict
from pathlib import Path

STATE = Path(os.environ.get("SENTINEL_HOME", Path.home() / ".sentinel"))
STATE.mkdir(parents=True, exist_ok=True)

def ts():
    return time.strftime("%H:%M:%S")

def alert(level, msg):
    color = {"ALERT": "\033[91m", "WARN": "\033[93m", "INFO": "\033[90m"}.get(level, "")
    print(f"{color}[{ts()}] {level:5} {msg}\033[0m", flush=True)

# ----------------------------------------------------------------- /proc helpers
def read_text(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError:
        return ""

def proc_info(pid):
    base = f"/proc/{pid}"
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = ""
    cmd = read_text(f"{base}/cmdline").replace("\0", " ").strip()
    name = read_text(f"{base}/comm").strip()
    ppid = 0
    stat = read_text(f"{base}/stat")
    if stat:
        try:
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            pass
    return {"pid": pid, "exe": exe, "cmd": cmd, "name": name, "ppid": ppid}

def all_pids():
    return [int(p) for p in os.listdir("/proc") if p.isdigit()]

def socket_owners():
    """Map socket inode -> pid by scanning /proc/*/fd (needs root for other users)."""
    owners = {}
    for pid in all_pids():
        d = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(d):
                try:
                    t = os.readlink(f"{d}/{fd}")
                except OSError:
                    continue
                if t.startswith("socket:["):
                    owners[int(t[8:-1])] = pid
        except OSError:
            continue
    return owners

def _hex_ip(h, v6):
    if not v6:
        return socket.inet_ntoa(struct.pack("<I", int(h, 16)))
    raw = bytes.fromhex(h)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, raw)

def connections():
    """Established TCP connections: (local, remote, inode)."""
    out = []
    for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        for line in read_text(fn).splitlines()[1:]:
            f = line.split()
            if len(f) < 10 or f[3] != "01":  # 01 = ESTABLISHED
                continue
            lip, lport = f[1].split(":")
            rip, rport = f[2].split(":")
            out.append(((_hex_ip(lip, v6), int(lport, 16)),
                        (_hex_ip(rip, v6), int(rport, 16)), int(f[9])))
    return out

def is_private(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False

# ----------------------------------------------------------------- watch
SUSPICIOUS_NAMES = re.compile(r"(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|ncat|socat)", re.I)
REVSHELL = re.compile(r"(/dev/tcp/|nc(at)?\s+.*-e\s|bash\s+-i|sh\s+-i\s*>&|python.*socket.*connect.*(pty|subprocess|dup2))", re.I)
PIPE_SH = re.compile(r"(curl|wget)[^|;]*\|\s*(sudo\s+)?(ba)?sh\b", re.I)
BAD_PORTS = {4444: "Metasploit default", 1337: "common backdoor", 31337: "common backdoor",
             3333: "mining pool", 5555: "ADB/backdoor", 14444: "mining pool", 9001: "Tor ORPort"}
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")

def judge_process(p):
    why = []
    if p["exe"].endswith("(deleted)"):
        why.append("binary was deleted after launch (fileless/self-erasing)")
    if p["exe"].startswith(TEMP_DIRS):
        why.append(f"runs from temp dir {os.path.dirname(p['exe'])}")
    if SUSPICIOUS_NAMES.search(p["name"] + " " + p["cmd"]):
        why.append("name/args match known miner or backdoor tool")
    if REVSHELL.search(p["cmd"]):
        why.append("command line looks like a reverse shell")
    if PIPE_SH.search(p["cmd"]):
        why.append("downloads and pipes straight into a shell")
    return why

def load_allow():
    f = STATE / "allow.json"
    try:
        return set(json.loads(f.read_text()))
    except (OSError, ValueError):
        return set()

def cmd_watch(a):
    me = os.getpid()
    seen_pids = set(all_pids())
    seen_conns = set()
    reported = set()
    allow = load_allow()
    alert("INFO", f"watching processes and connections every {a.interval}s "
                  f"({'strict: unknown apps flagged' if a.strict else 'normal'}). Ctrl-C to stop.")
    try:
        while True:
            for pid in set(all_pids()) - seen_pids:
                if pid == me:
                    continue
                p = proc_info(pid)
                if not p["exe"] and not p["cmd"]:
                    continue  # kernel thread or already gone
                why = judge_process(p)
                if why:
                    alert("ALERT", f"pid {pid} {p['name']} ({p['exe'] or '?'}) cmd='{p['cmd'][:120]}' -> " + "; ".join(why))
                else:
                    alert("INFO", f"exec pid {pid} {p['name']} parent {p['ppid']}")
            seen_pids = set(all_pids())

            owners = None
            for lo, ro, inode in connections():
                key = (lo, ro)
                if key in seen_conns or is_private(ro[0]):
                    seen_conns.add(key)
                    continue
                seen_conns.add(key)
                owners = owners or socket_owners()
                pid = owners.get(inode)
                p = proc_info(pid) if pid else {"name": "?", "exe": "?", "cmd": ""}
                if (p["name"], ro) in reported:
                    continue  # same app, same server: one line is enough
                reported.add((p["name"], ro))
                why = []
                if ro[1] in BAD_PORTS:
                    why.append(f"remote port {ro[1]} = {BAD_PORTS[ro[1]]}")
                if p["exe"].startswith(TEMP_DIRS):
                    why.append("connection made by a program in a temp dir")
                if a.strict and p["name"] not in allow:
                    why.append("app not on allowlist (see `fw allow`)")
                lvl = "ALERT" if why else "INFO"
                alert(lvl, f"{p['name']}[{pid}] -> {ro[0]}:{ro[1]}" + (" | " + "; ".join(why) if why else ""))
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print()

# ----------------------------------------------------------------- fw
def cmd_fw(a):
    if a.action == "allow":
        allow = load_allow() | set(a.args)
        (STATE / "allow.json").write_text(json.dumps(sorted(allow)))
        print("allowlist:", ", ".join(sorted(allow)))
    elif a.action == "nft":
        if not a.args:
            sys.exit("give at least one IP to block, e.g.  fw nft 203.0.113.9")
        print("# Review, then apply with:  sudo nft -f this_file")
        print("table inet sentinel {\n  chain out {\n    type filter hook output priority 0; policy accept;")
        for ip in a.args:
            socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)  # validates
            fam = "ip6" if ":" in ip else "ip"
            print(f"    {fam} daddr {ip} drop")
        print("  }\n}")
    else:
        owners = socket_owners()
        by_app = defaultdict(set)
        for lo, ro, inode in connections():
            pid = owners.get(inode)
            name = proc_info(pid)["name"] if pid else "(unknown - run as root)"
            by_app[name].add(ro)
        allow = load_allow()
        if not by_app:
            print("No established TCP connections.")
        for name, remotes in sorted(by_app.items()):
            ext = [r for r in remotes if not is_private(r[0])]
            flag = "" if name in allow else "  (not on allowlist)"
            print(f"{name}: {len(remotes)} connection(s), {len(ext)} external{flag}")
            for ip, port in sorted(remotes):
                note = f"  <- {BAD_PORTS[port]}" if port in BAD_PORTS else ""
                print(f"    {ip}:{port}{note}")

# ----------------------------------------------------------------- canary
DECOYS = ["_IMPORTANT_passwords.txt", "_tax_records_backup.txt", "_do_not_delete.txt"]

def entropy(data):
    if not data:
        return 0.0
    c = defaultdict(int)
    for b in data:
        c[b] += 1
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def sha(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()

def snapshot(root):
    snap = {}
    for dp, _, files in os.walk(root):
        for fn in files:
            p = os.path.join(dp, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            snap[p] = {"size": st.st_size, "mtime": st.st_mtime_ns}
    return snap

def baseline_file(root):
    return STATE / ("baseline-" + hashlib.sha1(os.path.abspath(root).encode()).hexdigest()[:10] + ".json")

def cmd_canary(a):
    root = os.path.abspath(a.dir)
    if a.action == "init":
        for name in DECOYS:
            p = os.path.join(root, name)
            if not os.path.exists(p):
                Path(p).write_text("Decoy file. Nothing legitimate touches this. "
                                   "If it changes, something is modifying your files.\n" + "x" * 2000)
        snap = snapshot(root)
        for p in snap:
            snap[p]["sha256"] = sha(p)
        baseline_file(root).write_text(json.dumps(snap))
        print(f"created {len(DECOYS)} decoys and baselined {len(snap)} files in {root}")
        return
    decoys = {os.path.join(root, n): sha(os.path.join(root, n)) for n in DECOYS}
    if not all(decoys.values()):
        sys.exit("decoys missing - run `canary init` first")
    prev = snapshot(root)
    alert("INFO", f"guarding {root} ({len(prev)} files). Alerts on decoy changes, mass edits, high-entropy rewrites.")
    recent = []
    mass_alerted = False
    try:
        while True:
            time.sleep(a.interval)
            cur = snapshot(root)
            changed = [p for p in cur if p in prev and cur[p] != prev[p]]
            added = [p for p in cur if p not in prev]
            gone = [p for p in prev if p not in cur]
            now = time.time()
            for p in changed + added + gone:
                recent.append((now, p))
            recent = [(t, p) for t, p in recent if now - t <= 10]
            hit = False
            for d in decoys:
                if d in gone or d in changed:
                    alert("ALERT", f"decoy {os.path.basename(d)} was {'deleted/renamed' if d in gone else 'modified'} - ransomware-like behavior")
                    hit = True
            enc = []
            for p in changed + added:
                try:
                    with open(p, "rb") as f:
                        if os.path.getsize(p) > 4096 and entropy(f.read(65536)) > 7.5:
                            enc.append(p)
                except OSError:
                    pass
            if enc:
                alert("ALERT", f"{len(enc)} file(s) now look encrypted (entropy > 7.5), e.g. {os.path.basename(enc[0])}")
                hit = True
            burst = len({p for _, p in recent})
            if burst >= a.mass and not mass_alerted:
                alert("ALERT", f"{burst} files changed within 10 seconds")
                hit = True
            mass_alerted = burst >= a.mass  # re-arm once activity calms down
            if hit and a.freeze:
                frozen = freeze_writers(set(changed + added))
                alert("ALERT", f"froze (SIGSTOP) process(es): {frozen or 'none found'} - inspect, then `kill -CONT` or `kill -9`")
            prev = cur
    except KeyboardInterrupt:
        print()

def freeze_writers(paths):
    """SIGSTOP any process holding one of these files open (reversible, safer than kill)."""
    out = []
    me = os.getpid()
    for pid in all_pids():
        if pid == me:
            continue
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    if os.readlink(f"/proc/{pid}/fd/{fd}") in paths:
                        os.kill(pid, signal.SIGSTOP)
                        out.append(f"{pid}:{proc_info(pid)['name']}")
                        break
                except OSError:
                    continue
        except OSError:
            continue
    return out

# ----------------------------------------------------------------- guard
SECRETS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Anthropic/OpenAI-style key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Generic secret assignment", re.compile(r"(?i)\b(api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*['\"]?[A-Za-z0-9/+_\-]{12,}")),
]
INJECTION = [
    ("Instruction override", re.compile(r"(?i)\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,30}\b(instructions?|rules|prompt)")),
    ("System-prompt probing", re.compile(r"(?i)\b(reveal|print|show|repeat)\b.{0,30}\b(system|hidden|initial)\s+prompt")),
    ("Role hijack", re.compile(r"(?i)\byou are now\b|\bnew instructions?:|\bact as (?:an? )?(?:unrestricted|jailbroken|dan)\b")),
    ("Hidden Unicode (tags/zero-width)", re.compile("[​‌‍⁠﻿\U000e0000-\U000e007f]")),
    ("Exfiltration instruction", re.compile(r"(?i)\b(send|post|upload|email)\b.{0,40}\b(to|at)\b.{0,10}https?://")),
]
DANGEROUS = [
    ("Recursive delete of root/home", re.compile(r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\$HOME)(\s|$)")),
    ("Pipe download into shell", PIPE_SH),
    ("Decode and execute", re.compile(r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh")),
    ("Fork bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:&\s*\}\s*;\s*:")),
    ("Raw disk write", re.compile(r"\bdd\b.*\bof=/dev/(sd|nvme|hd)")),
    ("World-writable recursive chmod", re.compile(r"chmod\s+(-R\s+)?777\s+-?R?\s*/")),
]

def scan_text(text):
    found = []
    for kind, groups in (("SECRET", SECRETS), ("INJECTION", INJECTION), ("DANGEROUS-CMD", DANGEROUS)):
        for label, rx in groups:
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                found.append((kind, label, line, m))
    return found

def cmd_guard(a):
    text = sys.stdin.read() if a.file in (None, "-") else Path(a.file).read_text(errors="replace")
    found = scan_text(text)
    if a.redact:
        spans = sorted({(m.start(), m.end()) for k, _, _, m in found if k == "SECRET"}, reverse=True)
        for s, e in spans:
            text = text[:s] + "[REDACTED]" + text[e:]
        sys.stdout.write(text)
        print(f"\n[sentinel] redacted {len(spans)} secret(s)", file=sys.stderr)
        return
    for kind, label, line, m in found:
        snippet = m.group(0)
        if kind == "SECRET":
            snippet = snippet[:4] + "…" + "*" * 6  # never print the secret itself
        alert("ALERT" if kind != "INJECTION" else "WARN", f"{kind}: {label} on line {line}: {snippet[:70]!r}")
    if not found:
        print("clean: no secrets, injection phrases or dangerous commands found")
    sys.exit(1 if found else 0)

# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("watch"); w.add_argument("--interval", type=float, default=1.0); w.add_argument("--strict", action="store_true")
    f = sub.add_parser("fw"); f.add_argument("action", choices=["report", "allow", "nft"]); f.add_argument("args", nargs="*")
    c = sub.add_parser("canary"); c.add_argument("action", choices=["init", "watch"]); c.add_argument("dir")
    c.add_argument("--interval", type=float, default=2.0); c.add_argument("--mass", type=int, default=20); c.add_argument("--freeze", action="store_true")
    g = sub.add_parser("guard"); g.add_argument("file", nargs="?"); g.add_argument("--redact", action="store_true")
    a = ap.parse_args()
    if not sys.platform.startswith("linux"):
        sys.exit("Sentinel is Linux-only (it reads /proc).")
    {"watch": cmd_watch, "fw": cmd_fw, "canary": cmd_canary, "guard": cmd_guard}[a.cmd](a)

if __name__ == "__main__":
    main()
