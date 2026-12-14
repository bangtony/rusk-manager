//! Network metadata (guide §12): current TCP connections and listeners with their owner PID
//! (IP Helper, GetExtendedTcpTable / GetExtendedUdpTable). A snapshot misses connections that
//! opened and closed between polls; that limitation is reported, not hidden.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};

use super::procrules::NetFacts;

#[derive(Clone, Debug)]
pub struct Conn {
    pub pid: u32,
    pub proto: &'static str,
    pub local: String,
    pub remote: String,
    pub state: &'static str,
    pub external: bool,
}

fn state_name(s: u32) -> &'static str {
    match s {
        1 => "Closed",
        2 => "Listening",
        3 => "SYN sent",
        4 => "SYN received",
        5 => "Established",
        6 => "FIN wait 1",
        7 => "FIN wait 2",
        8 => "Close wait",
        9 => "Closing",
        10 => "Last ACK",
        11 => "Time wait",
        12 => "Delete TCB",
        _ => "Unknown",
    }
}

fn v4_external(ip: Ipv4Addr) -> bool {
    !(ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64)
}

fn v6_external(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xfe00) == 0xfc00)
}

fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn table(af: u32, tcp: bool) -> Vec<u8> {
    let mut size = 0u32;
    unsafe {
        let call = |buf: Option<*mut core::ffi::c_void>, size: &mut u32| if tcp { GetExtendedTcpTable(buf, size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) } else { GetExtendedUdpTable(buf, size, false, af, UDP_TABLE_OWNER_PID, 0) };
        let _ = call(None, &mut size);
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize + 4096];
            let mut s = buf.len() as u32;
            if call(Some(buf.as_mut_ptr() as *mut _), &mut s) == 0 {
                buf.truncate(s as usize);
                return buf;
            }
            size = s;
        }
    }
    Vec::new()
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}

pub fn connections() -> Vec<Conn> {
    let mut out = Vec::new();
    // TCP v4: MIB_TCPROW_OWNER_PID = 6 x u32.
    let b = table(2, true);
    let n = u32_at(&b, 0) as usize;
    for i in 0..n {
        let o = 4 + i * 24;
        if o + 24 > b.len() {
            break;
        }
        let state = u32_at(&b, o);
        let la = Ipv4Addr::from(u32_at(&b, o + 4).to_le_bytes());
        let lp = port(u32_at(&b, o + 8));
        let ra = Ipv4Addr::from(u32_at(&b, o + 12).to_le_bytes());
        let rp = port(u32_at(&b, o + 16));
        let pid = u32_at(&b, o + 20);
        out.push(Conn { pid, proto: "TCP", local: format!("{la}:{lp}"), remote: if state == 2 { String::new() } else { format!("{ra}:{rp}") }, state: state_name(state), external: state == 5 && v4_external(ra) });
    }
    // TCP v6: MIB_TCP6ROW_OWNER_PID = local addr 16, scope 4, port 4, remote 16, scope 4, port 4, state 4, pid 4 = 56.
    let b = table(23, true);
    let n = u32_at(&b, 0) as usize;
    for i in 0..n {
        let o = 4 + i * 56;
        if o + 56 > b.len() {
            break;
        }
        let la = Ipv6Addr::from(<[u8; 16]>::try_from(&b[o..o + 16]).unwrap_or_default());
        let lp = port(u32_at(&b, o + 20));
        let ra = Ipv6Addr::from(<[u8; 16]>::try_from(&b[o + 24..o + 40]).unwrap_or_default());
        let rp = port(u32_at(&b, o + 44));
        let state = u32_at(&b, o + 48);
        let pid = u32_at(&b, o + 52);
        out.push(Conn { pid, proto: "TCPv6", local: format!("[{la}]:{lp}"), remote: if state == 2 { String::new() } else { format!("[{ra}]:{rp}") }, state: state_name(state), external: state == 5 && v6_external(ra) });
    }
    // UDP v4 listeners: MIB_UDPROW_OWNER_PID = addr, port, pid.
    let b = table(2, false);
    let n = u32_at(&b, 0) as usize;
    for i in 0..n {
        let o = 4 + i * 12;
        if o + 12 > b.len() {
            break;
        }
        let la = Ipv4Addr::from(u32_at(&b, o).to_le_bytes());
        let lp = port(u32_at(&b, o + 4));
        let pid = u32_at(&b, o + 8);
        out.push(Conn { pid, proto: "UDP", local: format!("{la}:{lp}"), remote: String::new(), state: "Listening", external: false });
    }
    out
}

/// Per-process summary for the rules.
pub fn facts(conns: &[Conn]) -> HashMap<u32, NetFacts> {
    let mut map: HashMap<u32, NetFacts> = HashMap::new();
    for c in conns {
        let f = map.entry(c.pid).or_default();
        if c.state == "Established" {
            f.established += 1;
            if c.external && !f.external.contains(&c.remote) {
                f.external.push(c.remote.clone());
            }
        }
        if c.state == "Listening" && c.proto != "UDP" && !c.local.starts_with("127.") && !c.local.starts_with("[::1]") {
            f.listening.push(c.local.clone());
        }
    }
    map
}
