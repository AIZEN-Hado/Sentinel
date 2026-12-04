use crate::procfs::{connections, BAD_PORTS, info, is_private, socket_owners};
use crate::util::{load_allow, save_allow};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;


pub struct App {
    pub name: String,
    pub allowed: bool,
    pub remotes: Vec<(IpAddr, u16, Option<&'static str>)>,
}

/// Established TCP connections grouped by the program that owns them.
pub fn snapshot() -> Vec<App> {
    let owners = socket_owners();
    let allow = load_allow();
    let mut by_app: BTreeMap<String, BTreeSet<(IpAddr, u16)>> = BTreeMap::new();
    for c in connections() {
        let name = owners
            .get(&c.inode)
            .map(|&p| info(p).name)
            .unwrap_or_else(|| "(unknown - run as root)".to_string());
        by_app.entry(name).or_default().insert(c.remote);
    }
    by_app
        .into_iter()
        .map(|(name, remotes)| App {
            allowed: allow.contains(&name),
            remotes: remotes
                .into_iter()
                .map(|(ip, port)| (ip, port, BAD_PORTS.iter().find(|(p, _)| *p == port).map(|(_, w)| *w)))
                .collect(),
            name,
        })
        .collect()
}

pub fn report() {
    let apps = snapshot();
    if apps.is_empty() {
        println!("No established TCP connections.");
    }
    for app in &apps {
        let external = app.remotes.iter().filter(|(ip, _, _)| !is_private(ip)).count();
        let flag = if app.allowed { "" } else { "  (not on allowlist)" };
        println!("{}: {} connection(s), {external} external{flag}", app.name, app.remotes.len());
        for (ip, port, note) in &app.remotes {
            let note = note.map(|w| format!("  <- {w}")).unwrap_or_default();
            println!("    {ip}:{port}{note}");
        }
    }
}

pub fn allow(names: &[String]) -> i32 {
    if names.is_empty() {
        eprintln!("usage: sentinel fw allow APP [APP...]");
        return 2;
    }
    let mut set = load_allow();
    set.extend(names.iter().cloned());
    if let Err(e) = save_allow(&set) {
        eprintln!("sentinel: cannot save allowlist: {e}");
        return 1;
    }
    println!("allowlist: {}", set.iter().cloned().collect::<Vec<_>>().join(", "));
    0
}

/// Print nftables rules to review. Never applies anything.
pub fn nft(ips: &[String]) -> i32 {
    if ips.is_empty() {
        eprintln!("usage: sentinel fw nft IP [IP...]");
        return 2;
    }
    let mut parsed = Vec::new();
    for s in ips {
        match s.parse::<IpAddr>() {
            Ok(ip) => parsed.push(ip),
            Err(_) => {
                eprintln!("sentinel: '{s}' is not a valid IP address");
                return 2;
            }
        }
    }
    println!("# Review, then apply with:  sudo nft -f this_file");
    println!("table inet sentinel {{\n  chain out {{\n    type filter hook output priority 0; policy accept;");
    for ip in parsed {
        let fam = if ip.is_ipv6() { "ip6" } else { "ip" };
        println!("    {fam} daddr {ip} drop");
    }
    println!("  }}\n}}");
    0
}
