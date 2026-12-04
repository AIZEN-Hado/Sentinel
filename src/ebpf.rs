//! Instant detection of new TCP connections, with the exact process behind each.
//!
//! A tiny program (ebpf/connect.bpf.c) is attached to the kernel's
//! `sock:inet_sock_set_state` tracepoint and pushes one event into a ring
//! buffer whenever any process starts a TCP connection. The compiled object is
//! embedded in the binary, so no compiler is needed to use it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct ConnectEvent {
    pub pid: u32,
    pub comm: String,
    pub ip: IpAddr,
    pub port: u16,
}

#[cfg(feature = "ebpf")]
pub use real::ConnectTracer;

#[cfg(not(feature = "ebpf"))]
pub struct ConnectTracer;

#[cfg(not(feature = "ebpf"))]
impl ConnectTracer {
    pub fn open() -> Result<Self, String> {
        Err("built without the `ebpf` feature".to_string())
    }
    pub fn fd(&self) -> i32 {
        -1
    }
    pub fn drain(&mut self) -> Vec<ConnectEvent> {
        Vec::new()
    }
}

#[cfg(feature = "ebpf")]
mod real {
use super::{parse, ConnectEvent};
use aya::maps::RingBuf;
use aya::programs::TracePoint;
use aya::Ebpf;
use std::os::fd::AsRawFd;

// The ELF parser needs 8-byte alignment, which include_bytes! does not guarantee.
#[repr(C)]
struct Aligned<T: ?Sized> {
    _align: [u64; 0],
    bytes: T,
}
static ALIGNED: &Aligned<[u8]> = &Aligned { _align: [], bytes: *include_bytes!("../ebpf/connect.bpf.o") };
static OBJECT: &[u8] = &ALIGNED.bytes;

/// Flatten an error and its causes into one line.
fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(&format!(": {s}"));
        src = s.source();
    }
    out
}

pub struct ConnectTracer {
    ring: RingBuf<aya::maps::MapData>,
    _ebpf: Ebpf, // dropping this detaches the program, so keep it alive
}

impl ConnectTracer {
    pub fn open() -> Result<Self, String> {
        let mut ebpf = Ebpf::load(OBJECT).map_err(|e| format!("load: {}", chain(&e)))?;
        let prog: &mut TracePoint = ebpf
            .program_mut("on_state")
            .ok_or("program missing from object")?
            .try_into()
            .map_err(|e| format!("program type: {}", chain(&e)))?;
        prog.load().map_err(|e| format!("verifier/load: {}", chain(&e)))?;
        prog.attach("sock", "inet_sock_set_state").map_err(|e| format!("attach: {}", chain(&e)))?;
        let map = ebpf.take_map("events").ok_or("ring buffer missing from object")?;
        let ring = RingBuf::try_from(map).map_err(|e| format!("ring buffer: {}", chain(&e)))?;
        Ok(Self { ring, _ebpf: ebpf })
    }

    pub fn fd(&self) -> i32 {
        self.ring.as_raw_fd()
    }

    /// Non-blocking: every connection started since the last call.
    pub fn drain(&mut self) -> Vec<ConnectEvent> {
        let mut out = Vec::new();
        while let Some(item) = self.ring.next() {
            if let Some(ev) = parse(&item) {
                out.push(ev);
            }
        }
        out
    }
}

}

#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
/// struct event { u32 pid; u16 family; u16 dport; u8 comm[16]; u8 daddr[16]; }  (40 bytes)
fn parse(b: &[u8]) -> Option<ConnectEvent> {
    if b.len() < 40 {
        return None;
    }
    let pid = u32::from_ne_bytes(b[0..4].try_into().ok()?);
    let family = u16::from_ne_bytes(b[4..6].try_into().ok()?);
    let port = u16::from_ne_bytes(b[6..8].try_into().ok()?);
    let comm_raw = &b[8..24];
    let comm_end = comm_raw.iter().position(|&c| c == 0).unwrap_or(16);
    let comm = String::from_utf8_lossy(&comm_raw[..comm_end]).into_owned();
    let a: [u8; 16] = b[24..40].try_into().ok()?;
    let ip = match family {
        2 => IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
        10 => IpAddr::V6(Ipv6Addr::from(a)),
        _ => return None,
    };
    Some(ConnectEvent { pid, comm, ip, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_ipv4_event() {
        let mut b = vec![0u8; 40];
        b[0..4].copy_from_slice(&1234u32.to_ne_bytes());
        b[4..6].copy_from_slice(&2u16.to_ne_bytes());
        b[6..8].copy_from_slice(&4444u16.to_ne_bytes());
        b[8..12].copy_from_slice(b"curl");
        b[24..28].copy_from_slice(&[203, 0, 113, 9]);
        let e = parse(&b).unwrap();
        assert_eq!((e.pid, e.port, e.comm.as_str()), (1234, 4444, "curl"));
        assert_eq!(e.ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn rejects_short_or_unknown_events() {
        assert!(parse(&[0u8; 10]).is_none());
        assert!(parse(&[0u8; 40]).is_none()); // family 0
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn embedded_object_is_an_elf() {
        assert_eq!(&include_bytes!("../ebpf/connect.bpf.o")[..4], b"\x7fELF");
    }
}
