//! Sentinel — listen / connection inventory from /proc (no ss/netstat).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listener {
    pub proto: String,
    pub local: String,
    pub state: String,
    pub inode: u64,
    pub pid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub ts_unix: i64,
    pub listeners: Vec<Listener>,
}

pub fn scan_listeners() -> Vec<Listener> {
    let mut out = Vec::new();
    out.extend(parse_proc_net("/proc/net/tcp", "tcp", true));
    out.extend(parse_proc_net("/proc/net/tcp6", "tcp6", false));
    out.extend(parse_proc_net("/proc/net/udp", "udp", true));
    out.extend(parse_proc_net("/proc/net/udp6", "udp6", false));
    // only listening / UDP
    out.retain(|l| l.state == "LISTEN" || l.proto.starts_with("udp"));
    let inode_map = map_inode_to_pid();
    for l in &mut out {
        if let Some(pid) = inode_map.get(&l.inode).copied() {
            l.pid = Some(pid);
            l.comm = read_comm(pid);
            l.exe = read_exe(pid);
        }
    }
    out.sort_by(|a, b| a.local.cmp(&b.local));
    out
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        ts_unix: chrono_now(),
        listeners: scan_listeners(),
    }
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_proc_net(path: &str, proto: &str, v4: bool) -> Vec<Listener> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        // local_address remote_address st ... inode
        if cols.len() < 10 {
            continue;
        }
        let local = parse_addr(cols[1], v4).unwrap_or_else(|| cols[1].to_string());
        let st = parse_state(cols[3], proto);
        let inode: u64 = cols[9].parse().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        out.push(Listener {
            proto: proto.to_string(),
            local,
            state: st,
            inode,
            pid: None,
            comm: None,
            exe: None,
        });
    }
    out
}

fn parse_state(hex: &str, proto: &str) -> String {
    if proto.starts_with("udp") {
        return "UDP".into();
    }
    let n = u8::from_str_radix(hex, 16).unwrap_or(0);
    // TCP_LISTEN = 0x0A
    match n {
        0x0A => "LISTEN".into(),
        0x01 => "ESTABLISHED".into(),
        0x06 => "TIME_WAIT".into(),
        0x07 => "CLOSE".into(),
        0x08 => "CLOSE_WAIT".into(),
        _ => format!("0x{n:02x}"),
    }
}

fn parse_addr(s: &str, v4: bool) -> Option<String> {
    let (ip_s, port_s) = s.split_once(':')?;
    let port = u16::from_str_radix(port_s, 16).ok()?;
    if v4 {
        let ip_n = u32::from_str_radix(ip_s, 16).ok()?;
        // little-endian in /proc
        let ip = Ipv4Addr::from(ip_n.to_le_bytes());
        Some(format!("{ip}:{port}"))
    } else {
        // 32 hex chars, 4x u32 LE groups
        if ip_s.len() != 32 {
            return Some(format!("{s}"));
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &ip_s[i * 8..i * 8 + 8];
            let n = u32::from_str_radix(chunk, 16).ok()?;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        let ip = Ipv6Addr::from(bytes);
        Some(format!("[{ip}]:{port}"))
    }
}

fn map_inode_to_pid() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let fd_dir = ent.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let s = link.to_string_lossy();
            // socket:[12345]
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(inode) = num.parse::<u64>() {
                        map.entry(inode).or_insert(pid);
                    }
                }
            }
        }
    }
    map
}

fn read_comm(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn read_exe(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string())
}

pub fn format_table(listeners: &[Listener]) -> String {
    use crate::words::{bind_face_label, is_loopback_bind};
    let mut s = String::from(
        "PROTO   STATE        LOCAL                    FACE            PID    COMM\n",
    );
    let mut ordered: Vec<&Listener> = listeners.iter().collect();
    ordered.sort_by_key(|l| is_loopback_bind(&l.local));
    for l in ordered {
        s.push_str(&format!(
            "{:<7} {:<12} {:<24} {:<15} {:<6} {}\n",
            l.proto,
            l.state,
            l.local,
            bind_face_label(&l.local),
            l.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            l.comm.as_deref().unwrap_or("-")
        ));
    }
    s
}

pub fn save_snapshot(path: &PathBuf, snap: &Snapshot) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(snap).unwrap_or_else(|_| "{}".into());
    crate::paths::atomic_write(path, text.as_bytes(), 0o600)?;
    crate::paths::chown_invoking_user(path);
    Ok(())
}

// ── established connections (who owns the wire) ──────────────────────

/// One live TCP connection. Unlike Listener this carries the remote end,
/// because a client (zen talking to Menagerie) owns an ephemeral port —
/// it never shows up as a listener.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conn {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub inode: u64,
    pub pid: Option<u32>,
    pub comm: Option<String>,
}

/// Every established TCP connection, with the owning process when /proc
/// reveals it (root sees all; a user sees only their own).
pub fn scan_connections() -> Vec<Conn> {
    let mut out = Vec::new();
    out.extend(parse_proc_net_conns("/proc/net/tcp", "tcp", true));
    out.extend(parse_proc_net_conns("/proc/net/tcp6", "tcp6", false));
    let inode_map = map_inode_to_pid();
    for c in &mut out {
        if let Some(pid) = inode_map.get(&c.inode).copied() {
            c.pid = Some(pid);
            c.comm = read_comm(pid);
        }
    }
    out.sort_by(|a, b| (&a.local, &a.remote).cmp(&(&b.local, &b.remote)));
    out
}

fn parse_proc_net_conns(path: &str, proto: &str, v4: bool) -> Vec<Conn> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let inode: u64 = cols[9].parse().unwrap_or(0);
        if inode == 0 {
            continue;
        }
        if parse_state(cols[3], proto) != "ESTABLISHED" {
            continue;
        }
        let local = parse_addr(cols[1], v4).unwrap_or_else(|| cols[1].to_string());
        let remote = parse_addr(cols[2], v4).unwrap_or_else(|| cols[2].to_string());
        out.push(Conn {
            proto: proto.to_string(),
            local,
            remote,
            inode,
            pid: None,
            comm: None,
        });
    }
    out
}

fn conn_who(c: &Conn) -> String {
    match (c.pid, &c.comm) {
        (Some(pid), Some(comm)) => format!("{comm}({pid})"),
        (Some(pid), None) => format!("pid {pid}"),
        _ => "unknown".to_string(),
    }
}

/// Structured rows for `port who` / the live stats frame: one per live
/// TCP connection, columns [who, wire, note]. A loopback pair (client +
/// server rows for the same wire) yields one row, from the client end,
/// with the serving process in the note.
pub fn conn_rows(conns: &[Conn], listeners: &[Listener]) -> Vec<Vec<String>> {
    use std::collections::{HashMap, HashSet};
    let mut served: HashSet<u16> = HashSet::new();
    for l in listeners {
        if let Some(p) = crate::words::listener_port(&l.local) {
            served.insert(p);
        }
    }
    let mut by_end: HashMap<(String, String), &Conn> = HashMap::new();
    for c in conns {
        by_end.insert((c.local.clone(), c.remote.clone()), c);
    }
    let mut rows = Vec::new();
    for c in conns {
        let lport = crate::words::listener_port(&c.local).unwrap_or(0);
        let rport = crate::words::listener_port(&c.remote).unwrap_or(0);
        if let Some(peer) = by_end.get(&(c.remote.clone(), c.local.clone())).copied() {
            // loopback pair: the server end (local port is a listener)
            // is skipped; the client end prints both owners.
            if served.contains(&lport) && !served.contains(&rport) {
                continue;
            }
            rows.push(vec![
                conn_who(c),
                format!("{} → {}", c.local, c.remote),
                format!("served by {}", conn_who(peer)),
            ]);
        } else if served.contains(&lport) {
            // our end of the wire is a listening port: this is inbound
            rows.push(vec![
                conn_who(c),
                format!("{} → {}", c.local, c.remote),
                "inbound to a served port".into(),
            ]);
        } else {
            rows.push(vec![
                conn_who(c),
                format!("{} → {}", c.local, c.remote),
                String::new(),
            ]);
        }
    }
    rows.sort_by(|a, b| a.concat().cmp(&b.concat()));
    rows.dedup_by(|a, b| a.concat() == b.concat());
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(local: &str, remote: &str, pid: Option<u32>, comm: Option<&str>) -> Conn {
        Conn {
            proto: "tcp".into(),
            local: local.into(),
            remote: remote.into(),
            inode: 0,
            pid,
            comm: comm.map(Into::into),
        }
    }

    fn listener(local: &str) -> Listener {
        Listener {
            proto: "tcp".into(),
            local: local.into(),
            state: "LISTEN".into(),
            inode: 0,
            pid: Some(1),
            comm: Some("srv".into()),
            exe: None,
        }
    }

    #[test]
    fn loopback_pair_prints_once_from_client_end() {
        let conns = vec![
            conn("127.0.0.1:8080", "127.0.0.1:52341", Some(9), Some("llama-server")),
            conn("127.0.0.1:52341", "127.0.0.1:8080", Some(7), Some("zen")),
        ];
        let listeners = vec![listener("127.0.0.1:8080")];
        let rows = conn_rows(&conns, &listeners);
        assert_eq!(rows.len(), 1, "pair must collapse to one row: {rows:?}");
        assert!(rows[0][0].contains("zen(7)"), "{rows:?}");
        assert!(rows[0][2].contains("served by llama-server(9)"), "{rows:?}");
        assert!(rows[0][1].contains("127.0.0.1:8080"), "{rows:?}");
    }

    #[test]
    fn external_connection_prints_with_owner() {
        let conns = vec![conn(
            "192.168.1.5:52000",
            "1.2.3.4:443",
            Some(3),
            Some("firefox"),
        )];
        let rows = conn_rows(&conns, &[]);
        assert_eq!(rows.len(), 1);
        assert!(rows[0][0].contains("firefox(3)"), "{rows:?}");
        assert!(rows[0][1].contains("1.2.3.4:443"), "{rows:?}");
    }

    #[test]
    fn inbound_to_served_port_is_marked() {
        // true inbound: OUR end is the listening port
        let conns = vec![conn(
            "192.168.1.5:22",
            "192.168.1.9:51000",
            None,
            None,
        )];
        let listeners = vec![listener("0.0.0.0:22")];
        let rows = conn_rows(&conns, &listeners);
        assert_eq!(rows.len(), 1);
        assert!(rows[0][2].contains("inbound to a served port"), "{rows:?}");
    }

    #[test]
    fn outbound_to_a_port_that_also_listens_locally_is_not_inbound() {
        // dialing OUT to :443 on some server must not be called inbound
        // just because something local also listens on 443
        let conns = vec![conn(
            "192.168.1.227:34398",
            "178.21.23.139:443",
            Some(838228),
            Some("zen-bin"),
        )];
        let listeners = vec![listener("0.0.0.0:443")];
        let rows = conn_rows(&conns, &listeners);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0][2].contains("inbound"), "{rows:?}");
    }
}
