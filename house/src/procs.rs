//! Processes & windows inventory.
//!
//! Processes come straight from /proc (no ps dependency, same spirit as
//! sentinel.rs). X windows come from wmctrl — already part of the faeOS
//! desktop tooling. If wmctrl is missing, the Windows view says so
//! honestly instead of guessing.

use std::fs;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub state: char,
    pub uid: Option<u32>,
    pub comm: String,
    pub exe: String,
}

/// /proc/<pid>/stat: comm (field 2) may contain spaces and ')' itself,
/// so parse after the LAST ')'. Returns (state, ppid) = fields 3 and 4.
pub fn parse_stat_fields(stat: &str) -> Option<(char, u32)> {
    let (_, rest) = stat.rsplit_once(')')?;
    let mut cols = rest.split_whitespace();
    let state = cols.next()?.chars().next()?;
    let ppid: u32 = cols.next()?.parse().ok()?;
    Some((state, ppid))
}

/// Every userspace process. Kernel threads (kthreadd and its direct
/// children) are skipped — they have no exe and no business being
/// listed next to your programs.
pub fn scan_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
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
        if pid <= 2 {
            continue;
        }
        let stat = match fs::read_to_string(ent.path().join("stat")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let (state, ppid) = match parse_stat_fields(&stat) {
            Some(v) => v,
            None => continue,
        };
        if ppid == 2 {
            continue; // kernel thread
        }
        let comm = fs::read_to_string(ent.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".into());
        let exe = fs::read_link(ent.path().join("exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "-".into());
        let uid = crate::ward::proc_uid(pid);
        out.push(ProcInfo {
            pid,
            ppid,
            state,
            uid,
            comm,
            exe,
        });
    }
    out.sort_by_key(|p| p.pid);
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct WinInfo {
    pub id: String,
    pub desktop: i32,
    pub pid: u32,
    pub class: String,
    pub title: String,
}

/// Parse one `wmctrl -l -p -x` line:
/// `0x0240000e  0 2959346 kitty.kitty           VANGUARDA pixie`
pub fn parse_wmctrl_line(line: &str) -> Option<WinInfo> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    let id = cols[0].to_string();
    if !id.starts_with("0x") {
        return None;
    }
    let desktop = cols[1].parse().ok()?;
    let pid = cols[2].parse().ok()?;
    let class = cols[3].to_string();
    let title = cols[4..].join(" ");
    Some(WinInfo {
        id,
        desktop,
        pid,
        class,
        title,
    })
}

/// Opened X windows with their owning pid. Err is an honest message
/// (wmctrl missing or failed) — never an empty "no windows" claim.
pub fn scan_windows() -> Result<Vec<WinInfo>, String> {
    let out = Command::new("wmctrl")
        .args(["-l", "-p", "-x"])
        .output()
        .map_err(|e| format!("wmctrl could not start: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "wmctrl failed: {} (is an X session running? DISPLAY={:?})",
            err.trim(),
            std::env::var("DISPLAY").ok()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut wins: Vec<WinInfo> = text.lines().filter_map(parse_wmctrl_line).collect();
    wins.sort_by(|a, b| a.title.cmp(&b.title));
    Ok(wins)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wmctrl_line_with_spaced_title() {
        let w = parse_wmctrl_line(
            "0x0240000e  0 2959346 kitty.kitty           VANGUARDA pixie",
        )
        .unwrap();
        assert_eq!(w.id, "0x0240000e");
        assert_eq!(w.desktop, 0);
        assert_eq!(w.pid, 2959346);
        assert_eq!(w.class, "kitty.kitty");
        assert_eq!(w.title, "VANGUARDA pixie");
    }

    #[test]
    fn rejects_garbage_lines() {
        assert!(parse_wmctrl_line("").is_none());
        assert!(parse_wmctrl_line("hello world").is_none());
        assert!(parse_wmctrl_line("0x1 0 notapid kitty.kitty title").is_none());
        assert!(parse_wmctrl_line("0x1 0 123 kitty.kitty").is_none());
    }

    #[test]
    fn parses_stat_fields_with_spaced_comm() {
        // comm may contain spaces and ')': parse after the LAST ')'
        let (state, ppid) = parse_stat_fields("123 (weird ) name) S 1 0 0").unwrap();
        assert_eq!(state, 'S');
        assert_eq!(ppid, 1);
        assert!(parse_stat_fields("garbage").is_none());
    }

    #[test]
    fn scan_finds_own_process() {
        let me = std::process::id();
        let list = scan_processes();
        assert!(
            list.iter().any(|p| p.pid == me),
            "own pid must be listed: {list:?}"
        );
        assert!(
            list.iter().all(|p| p.pid > 2 && p.ppid != 2),
            "kernel threads must be skipped"
        );
    }
}
