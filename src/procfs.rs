use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Ports commonly used by backdoors, reverse shells and miners.
pub const BAD_PORTS: &[(u16, &str)] = &[
    (4444, "Metasploit default"),
    (1337, "common backdoor"),
    (31337, "common backdoor"),
    (3333, "mining pool"),
    (14444, "mining pool"),
    (5555, "ADB/backdoor"),
    (9001, "Tor ORPort"),
];

pub struct ProcInfo {
    pub pid: u32,
    pub exe: String,
    pub cmd: String,
    pub name: String,
    pub ppid: u32,
}

pub fn info(pid: u32) -> ProcInfo {
    let base = format!("/proc/{pid}");
    let exe = fs::read_link(format!("{base}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cmd = fs::read(format!("{base}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
        .unwrap_or_default();
    let name = fs::read_to_string(format!("{base}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    // /proc/PID/stat: "pid (comm) state ppid ...". comm may contain spaces/parens,
    // so split after the LAST ')'.
    let ppid = fs::read_to_string(format!("{base}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0);
    ProcInfo { pid, exe, cmd, name, ppid }
}

pub fn all_pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// Map socket inode -> owning pid. Other users' processes need root.
pub fn socket_owners() -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    for pid in all_pids() {
        let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in dir.filter_map(|e| e.ok()) {
            if let Ok(t) = fs::read_link(fd.path()) {
                let t = t.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(inode) = rest.trim_end_matches(']').parse() {
                        owners.insert(inode, pid);
                    }
                }
            }
        }
    }
    owners
}

pub struct Conn {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub inode: u64,
}

// The kernel prints each 32-bit address word in host byte order, so on a
// little-endian machine to_le_bytes() restores network order.
fn parse_ip(h: &str) -> Option<IpAddr> {
    match h.len() {
        8 => {
            let v = u32::from_str_radix(h, 16).ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(v.to_le_bytes())))
        }
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&h[i * 8..i * 8 + 8], 16).ok()?;
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

fn parse_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = s.split_once(':')?;
    Some((parse_ip(ip)?, u16::from_str_radix(port, 16).ok()?))
}

/// Established TCP connections (IPv4 and IPv6).
pub fn connections() -> Vec<Conn> {
    let mut out = Vec::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || f[3] != "01" {
                continue; // 01 = ESTABLISHED
            }
            if let (Some(local), Some(remote), Ok(inode)) =
                (parse_endpoint(f[1]), parse_endpoint(f[2]), f[9].parse())
            {
                out.push(Conn { local, remote, inode });
            }
        }
    }
    out
}

pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified(),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_private(&IpAddr::V4(v4));
            }
            let s = a.segments()[0];
            a.is_loopback() || a.is_unspecified() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_loopback_and_port() {
        assert_eq!(parse_endpoint("0100007F:0050"), Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 80)));
    }

    #[test]
    fn parses_ipv6_loopback() {
        let h = "00000000000000000000000001000000:01BB";
        assert_eq!(parse_endpoint(h), Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 443)));
    }

    #[test]
    fn private_ranges() {
        assert!(is_private(&"10.1.2.3".parse().unwrap()));
        assert!(is_private(&"::ffff:192.168.0.5".parse().unwrap()));
        assert!(is_private(&"fd00::1".parse().unwrap()));
        assert!(!is_private(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private(&"2606:4700::1111".parse().unwrap()));
    }
}
