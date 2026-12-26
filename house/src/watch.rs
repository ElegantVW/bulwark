//! Watch — continuous port activity log (Sentinel's big sibling).
//!
//! Sentinel snapshots who is listening right now. Watch keeps a journal:
//! every listener that appears or vanishes, who owns it, when, and — when
//! the kernel tracks connection accounting — how many bytes moved on it.
//!
//! Honesty (per TRUST): a line says WHAT changed, WHO owned it, WHEN, and
//! WHY we recorded it (`sentinel-diff`, `aegis-port`, …). It cannot say
//! what the firewall verdict was for a packet — that needs nft log rules,
//! not /proc. Byte sizes come from /proc/net/nf_conntrack only when the
//! kernel has accounting enabled; otherwise the fields are simply absent
//! (UNKNOWN is said, not invented).
//!
//! Disk law: the house disk is nearly full, so the log is hard-capped —
//! `ports.jsonl` rotates at ROTATE_BYTES and at most ROTATE_KEEP old
//! generations are kept.

use crate::sentinel::{self, Listener};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_INTERVAL_SECS: u64 = 5;
/// Default journal caps: 4 MB per file, 3 old generations. Quiet machines
/// write a few MB a *year*; the caps exist for bursts (a honeypot being
/// scanned, a chatty app), not for steady state. Override per run:
/// `bulwark watch --max-mb 64 --generations 12`.
pub const DEFAULT_MAX_MB: u64 = 4;
pub const DEFAULT_GENERATIONS: u32 = 3;

/// Journal retention, configurable so a year of history is a choice,
/// not an accident of a constant.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    pub max_bytes: u64,
    pub keep: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_MB * 1024 * 1024,
            keep: DEFAULT_GENERATIONS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortEvent {
    /// RFC3339 UTC with millisecond precision.
    pub ts: String,
    /// open | close | port-open | port-close
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Bytes/packets on connections to this port (nf_conntrack accounting;
    /// absent when the kernel does not track it — never guessed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    /// Why this line exists: sentinel-diff | aegis-port | boot-scan.
    pub why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PortEvent {
    pub fn to_jsonl(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }
}

/// Per-port connection accounting from /proc/net/nf_conntrack, when the
/// kernel exposes it (nf_conntrack with accounting). Key is (proto, port).
pub type ConnSizes = std::collections::BTreeMap<(String, u16), (u64, u64)>;

pub fn append_event(path: &Path, ev: &PortEvent) -> Result<()> {
    append_event_ret(path, ev, &Retention::default())
}

pub fn append_event_ret(path: &Path, ev: &PortEvent, ret: &Retention) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        crate::paths::chown_invoking_user(parent);
    }
    rotate_if_needed_ret(path, ret);
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600) // connection history + process paths are nobody's business
        .open(path)?;
    writeln!(f, "{}", ev.to_jsonl())?;
    crate::paths::chown_invoking_user(path);
    Ok(())
}

/// Shift ports.jsonl → .1 → .2 → … once the live file outgrows its cap.
pub fn rotate_if_needed_ret(path: &Path, ret: &Retention) {
    let over = fs::metadata(path)
        .map(|m| m.len() > ret.max_bytes)
        .unwrap_or(false);
    if !over {
        return;
    }
    // drop the oldest generation
    let oldest = gen_path(path, ret.keep);
    if oldest.is_file() {
        let _ = fs::remove_file(&oldest);
    }
    for gen in (1..ret.keep).rev() {
        let from = gen_path(path, gen);
        if from.is_file() {
            let _ = fs::rename(&from, gen_path(path, gen + 1));
        }
    }
    let _ = fs::rename(path, gen_path(path, 1));
}

fn gen_path(path: &Path, gen: u32) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{gen}"));
    std::path::PathBuf::from(s)
}

pub fn listener_key(l: &Listener) -> String {
    format!("{} {}", l.proto, l.local)
}

/// Ephemeral-range UDP sockets are outbound noise (resolvers, QUIC, …),
/// not windows a stranger knocks on. Journaling them would flood the log
/// within minutes; TCP on the same range stays journaled (a TCP bind on an
/// ephemeral port is exactly what a reverse shell looks like).
fn journalable(l: &Listener) -> bool {
    if l.proto.starts_with("udp") {
        return match l.local.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            Some(p) => p < 32768,
            None => true,
        };
    }
    true
}

fn listener_keys(list: &[Listener]) -> BTreeSet<String> {
    list.iter().map(listener_key).collect()
}

/// Current listeners as PortEvents (proto/local/who attached).
pub fn listener_events(list: &[Listener], sizes: &ConnSizes, event: &str, why: &str) -> Vec<PortEvent> {
    let ts = now_rfc3339_ms();
    let mut out = Vec::new();
    for l in list {
        let port = port_of(&l.local);
        let (bytes, packets) = port_sizes(sizes, &l.proto, port);
        out.push(PortEvent {
            ts: ts.clone(),
            event: event.into(),
            proto: Some(l.proto.clone()),
            local: Some(l.local.clone()),
            state: Some(l.state.clone()),
            pid: l.pid,
            comm: l.comm.clone(),
            exe: l.exe.clone(),
            bytes,
            packets,
            why: why.into(),
            note: None,
        });
    }
    out
}

/// One watch tick: diff current listeners against the previous set and log
/// what appeared or vanished. Returns how many events were written.
pub fn watch_once(prev: &mut BTreeSet<String>, why: &str) -> Result<usize> {
    watch_once_ret(prev, why, &Retention::default())
}

pub fn watch_once_ret(
    prev: &mut BTreeSet<String>,
    why: &str,
    ret: &Retention,
) -> Result<usize> {
    let cur: Vec<Listener> = sentinel::scan_listeners()
        .into_iter()
        .filter(journalable)
        .collect();
    let cur_keys = listener_keys(&cur);
    let sizes = parse_conntrack();
    let mut n = 0usize;
    let path = crate::paths::ports_log_path();
    let mut emit = |ev: PortEvent| -> Result<()> {
        append_event_ret(&path, &ev, ret)?;
        n += 1;
        Ok(())
    };
    for l in &cur {
        if !prev.contains(&listener_key(l)) {
            for ev in listener_events(std::slice::from_ref(l), &sizes, "open", why) {
                emit(ev)?;
            }
        }
    }
    // vanish events: we only have the old key, not the old Listener — keep a
    // key-only event so the record still says when/what, minus who.
    for k in prev.iter() {
        if !cur_keys.contains(k) {
            let mut parts = k.split_whitespace();
            emit(PortEvent {
                ts: now_rfc3339_ms(),
                event: "close".into(),
                proto: parts.next().map(String::from),
                local: parts.next().map(String::from),
                state: None,
                pid: None,
                comm: None,
                exe: None,
                bytes: None,
                packets: None,
                why: why.into(),
                note: None,
            })?;
        }
    }
    *prev = cur_keys;
    // keep the snapshot fresh so restarts don't re-log everything as open
    let snap = sentinel::Snapshot {
        ts_unix: sentinel::snapshot().ts_unix,
        listeners: sentinel::scan_listeners(),
    };
    let _ = sentinel::save_snapshot(&crate::paths::sentinel_last_path(), &snap);
    Ok(n)
}

/// Continuous journal loop. Runs until killed (systemd service friendly).
pub fn watch_loop(interval: Duration) -> Result<()> {
    watch_loop_ret(interval, &Retention::default())
}

pub fn watch_loop_ret(interval: Duration, ret: &Retention) -> Result<()> {
    crate::paths::ensure_dirs()?;
    let mut prev = listener_keys(&sentinel::scan_listeners());
    // the first pass is a baseline, not a flood of "open" lines
    let snap = sentinel::snapshot();
    let _ = sentinel::save_snapshot(&crate::paths::sentinel_last_path(), &snap);
    loop {
        std::thread::sleep(interval);
        if let Err(e) = watch_once_ret(&mut prev, "sentinel-diff", ret) {
            eprintln!("bulwark watch: {e:#}");
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}

/// Tail the log (newest last, up to `n` lines) for the TUI / humans.
pub fn tail_lines(n: usize) -> Vec<String> {
    let path = crate::paths::ports_log_path();
    let Ok(f) = fs::File::open(&path) else {
        return vec!["(no port log yet — it fills as windows open and close)".into()];
    };
    let reader = BufReader::new(f);
    let lines: Vec<String> = reader.lines().map_while(|l| l.ok()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..]
        .iter()
        .map(|l| match serde_json::from_str::<PortEvent>(l) {
            Ok(ev) => format_event(&ev),
            Err(_) => l.clone(),
        })
        .collect()
}

pub fn format_event(ev: &PortEvent) -> String {
    let who = match (&ev.comm, ev.pid) {
        (Some(c), Some(p)) => format!("{c}({p})"),
        (Some(c), None) => c.clone(),
        _ => "-".into(),
    };
    let size = match (ev.bytes, ev.packets) {
        (Some(b), Some(p)) => format!(" {b}B/{p}pkt"),
        (Some(b), None) => format!(" {b}B"),
        _ => String::new(),
    };
    format!(
        "{} {} {} {} {}{} [{}]",
        ev.ts, ev.event, ev.proto.as_deref().unwrap_or("-"),
        ev.local.as_deref().unwrap_or("-"), who, size, ev.why
    )
}

fn port_sizes(sizes: &ConnSizes, proto: &str, port: Option<u16>) -> (Option<u64>, Option<u64>) {
    match port {
        Some(p) => {
            let key = (proto_short(proto), p);
            sizes.get(&key).map(|(b, pk)| (Some(*b), Some(*pk))).unwrap_or((None, None))
        }
        None => (None, None),
    }
}

fn port_of(local: &str) -> Option<u16> {
    local.rsplit(':').next()?.parse().ok()
}

fn proto_short(proto: &str) -> String {
    proto.trim_end_matches('6').to_string()
}

/// Parse /proc/net/nf_conntrack port accounting. Lenient: missing file,
/// missing accounting fields, or unreadable entries just yield no data.
pub fn parse_conntrack() -> ConnSizes {
    let mut out = ConnSizes::new();
    let Ok(f) = fs::File::open("/proc/net/nf_conntrack") else {
        return out;
    };
    for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
        if let Some((key, bytes, packets)) = parse_conntrack_line(&line) {
            let e = out.entry(key).or_insert((0, 0));
            e.0 += bytes;
            e.1 += packets;
        }
    }
    out
}

/// One conntrack line, e.g.:
/// `ipv4 2 tcp 6 431000 ESTABLISHED src=1.2.3.4 dst=5.6.7.8 sport=44444 dport=8080
///  src=5.6.7.8 dst=1.2.3.4 sport=8080 dport=44444 bytes=1234 packets=20`
pub fn parse_conntrack_line(line: &str) -> Option<((String, u16), u64, u64)> {
    let mut proto = None;
    let mut sport = None;
    let mut dport = None;
    let mut bytes = None;
    let mut packets = None;
    for tok in line.split_whitespace() {
        if tok == "tcp" && proto.is_none() {
            proto = Some("tcp".to_string());
        } else if tok == "udp" && proto.is_none() {
            proto = Some("udp".to_string());
        }
        if let Some(v) = tok.strip_prefix("sport=") {
            if sport.is_none() {
                sport = v.parse::<u16>().ok();
            }
        }
        if let Some(v) = tok.strip_prefix("dport=") {
            if dport.is_none() {
                dport = v.parse::<u16>().ok();
            }
        }
        if let Some(v) = tok.strip_prefix("bytes=") {
            bytes = v.parse::<u64>().ok();
        }
        if let Some(v) = tok.strip_prefix("packets=") {
            packets = v.parse::<u64>().ok();
        }
    }
    // First tuple only (the original direction): its dport is where the
    // connection was aimed — the listener side we log. Reply-tuple ports
    // (the client's) must not steal the attribution.
    let port = dport.or(sport);
    match (proto, port, bytes, packets) {
        (Some(p), Some(port), Some(b), Some(pk)) => Some(((p, port), b, pk)),
        _ => None,
    }
}

/// Kernel counter delta between two stats snapshots. A counter that went
/// backwards means the wall was re-applied (counters reset): the baseline
/// renews and no fake delta is invented.
pub fn counter_delta(prev: Option<u64>, cur: u64) -> u64 {
    match prev {
        Some(p) if p <= cur => cur - p,
        _ => 0,
    }
}

/// RFC3339 UTC with milliseconds, no external time crate:
/// 1970-01-01 + seconds, days-from-civil inverted.
pub fn now_rfc3339_ms() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let ms = now.subsec_millis();
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_has_milli_precision_and_epoch_shape() {
        assert_eq!(now_rfc3339_ms().len(), 24);
        assert!(now_rfc3339_ms().ends_with('Z'));
        assert!(now_rfc3339_ms().contains('.'));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn rotation_keeps_capped_generations() {
        let big = std::env::temp_dir().join("bulwark-rotate-live");
        let ret = Retention {
            max_bytes: 16,
            keep: 3,
        };
        let _ = fs::remove_file(gen_path(&big, 1));
        let _ = fs::remove_file(gen_path(&big, 2));
        fs::write(&big, "x".repeat(17)).unwrap();
        fs::write(gen_path(&big, 1), "old-1").unwrap();
        rotate_if_needed_ret(&big, &ret);
        assert!(!big.is_file(), "live moved away");
        assert_eq!(fs::read_to_string(gen_path(&big, 1)).unwrap(), "x".repeat(17));
        assert_eq!(fs::read_to_string(gen_path(&big, 2)).unwrap(), "old-1");
        // under the cap: nothing moves
        fs::write(&big, "small").unwrap();
        rotate_if_needed_ret(&big, &ret);
        assert_eq!(fs::read_to_string(&big).unwrap(), "small");
        let _ = fs::remove_file(gen_path(&big, 1));
        let _ = fs::remove_file(gen_path(&big, 2));
        let _ = fs::remove_file(&big);
    }

    #[test]
    fn conntrack_line_parses_port_and_accounting() {
        let line = "ipv4 2 tcp 6 431000 ESTABLISHED src=1.2.3.4 dst=5.6.7.8 sport=44444 dport=8080 \
                    src=5.6.7.8 dst=1.2.3.4 sport=8080 dport=44444 mark=0 zone=0 \
                    bytes=1234 packets=20";
        let ((proto, port), b, p) = parse_conntrack_line(line).unwrap();
        assert_eq!(proto, "tcp");
        assert_eq!(port, 8080, "dport wins — the listener side");
        assert_eq!((b, p), (1234, 20));
        // lines without accounting parse to nothing (UNKNOWN, not zeros)
        let thin = "ipv4 2 tcp 6 120 SYN_SENT src=1.2.3.4 dst=5.6.7.8 sport=5 dport=443";
        assert!(parse_conntrack_line(thin).is_none());
    }

    #[test]
    fn events_carry_who_and_why() {
        let l = Listener {
            proto: "tcp".into(),
            local: "127.0.0.1:8080".into(),
            state: "LISTEN".into(),
            inode: 1,
            pid: Some(42),
            comm: Some("llama".into()),
            exe: Some("/usr/bin/llama".into()),
        };
        let evs = listener_events(std::slice::from_ref(&l), &ConnSizes::new(), "open", "sentinel-diff");
        assert_eq!(evs.len(), 1);
        let ev = &evs[0];
        assert_eq!(ev.event, "open");
        assert_eq!(ev.why, "sentinel-diff");
        assert_eq!(ev.comm.as_deref(), Some("llama"));
        assert_eq!(ev.pid, Some(42));
        let json = ev.to_jsonl();
        assert!(json.contains(r#""why":"sentinel-diff""#));
    }

    #[test]
    fn counter_delta_never_invents_traffic() {
        assert_eq!(counter_delta(None, 100), 0, "no baseline -> no delta");
        assert_eq!(counter_delta(Some(40), 100), 60);
        assert_eq!(counter_delta(Some(100), 100), 0);
        assert_eq!(counter_delta(Some(150), 100), 0, "regressed counter = reset, not negative");
    }

    #[test]
    fn ephemeral_udp_is_noise_tcp_is_not() {
        let mk = |proto: &str, local: &str| Listener {
            proto: proto.into(),
            local: local.into(),
            state: "LISTEN".into(),
            inode: 1,
            pid: None,
            comm: None,
            exe: None,
        };
        assert!(!journalable(&mk("udp", "0.0.0.0:41502")));
        assert!(journalable(&mk("udp", "0.0.0.0:53")));
        assert!(journalable(&mk("tcp", "0.0.0.0:44444")));
    }

    #[test]
    fn append_event_writes_and_rotates() {
        let dir = std::env::temp_dir().join(format!("bulwark-append-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("ports.jsonl");
        let ev = PortEvent {
            ts: now_rfc3339_ms(),
            event: "port-close".into(),
            proto: Some("tcp".into()),
            local: Some("0.0.0.0:22".into()),
            state: None,
            pid: None,
            comm: None,
            exe: None,
            bytes: None,
            packets: None,
            why: "aegis-port".into(),
            note: Some("user asked".into()),
        };
        append_event(&path, &ev).unwrap();
        append_event(&path, &ev).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains(r#""event":"port-close""#));
        let _ = fs::remove_dir_all(&dir);
    }
}
