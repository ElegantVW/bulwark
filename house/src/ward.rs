//! Ward — pure-Python-equivalent hunts in Rust (no signature DB).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: &'static str, // crit | high | med | low
    pub kind: String,
    pub detail: String,
    /// Live process the finding is about, when one exists — this is what
    /// remediation can act on. None for file-only findings.
    pub pid: Option<u32>,
}

/// comm of a pid, for display and honest kill messages.
fn proc_comm(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn hunt() -> Vec<Finding> {
    let mut f = Vec::new();
    check_path_dirs(&mut f);
    check_ld_preload(&mut f);
    check_ld_so_preload(&mut f);
    check_deleted_exe(&mut f);
    check_tmp_exec_timers(&mut f);
    check_world_writable_home_bin(&mut f);
    f
}

fn finding(severity: &'static str, kind: &str, detail: String, pid: Option<u32>) -> Finding {
    Finding {
        severity,
        kind: kind.into(),
        detail,
        pid,
    }
}

fn check_path_dirs(out: &mut Vec<Finding>) {
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':').filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir);
        if let Ok(meta) = fs::metadata(&p) {
            let mode = meta.permissions().mode();
            if mode & 0o002 != 0 {
                out.push(finding(
                    "crit",
                    "path-world-writable",
                    format!("{dir} is world-writable (mode {mode:o})"),
                    None,
                ));
            }
        }
    }
}

fn check_ld_preload(out: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let environ = ent.path().join("environ");
        let Ok(bytes) = fs::read(&environ) else {
            continue;
        };
        for entry in bytes.split(|b| *b == 0) {
            if entry.starts_with(b"LD_PRELOAD=") {
                let val = String::from_utf8_lossy(entry);
                // Skip benign system preloads (e.g. coreutils stdbuf sets
                // LD_PRELOAD=/usr/lib/coreutils/libstdbuf.so) — flag only
                // preloads outside trusted system library locations.
                let value = val.trim_start_matches("LD_PRELOAD=");
                if value
                    .split(':')
                    .any(|lib| lib.trim().is_empty() || !preload_is_benign(lib.trim()))
                {
                    let pid = s.parse::<u32>().ok();
                    out.push(finding(
                        "high",
                        "ld-preload",
                        format!("pid {s}: {val}"),
                        pid,
                    ));
                }
            }
        }
    }
}

/// Trusted locations where a legit LD_PRELOAD may live. Anything else
/// (/tmp, /var/tmp, /dev/shm, $HOME, relative paths) is suspect.
/// Bare names (no '/', e.g. Firefox's libmozsandbox.so) resolve through the
/// process's own library path — overwhelmingly legit, not flagged.
fn preload_is_benign(lib: &str) -> bool {
    !lib.contains('/')
        || lib.starts_with("/usr/lib")
        || lib.starts_with("/usr/lib64")
        || lib.starts_with("/lib/")
        || lib.starts_with("/lib64/")
        || lib.starts_with("/run/")
        || lib.starts_with("/opt/")
}

/// System-wide preload file — every process is affected; the classic
/// rootkit vector. Must be empty or commented.
fn check_ld_so_preload(out: &mut Vec<Finding>) {
    let Ok(text) = fs::read_to_string("/etc/ld.so.preload") else {
        return;
    };
    let entries: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if !entries.is_empty() {
        out.push(finding(
            "crit",
            "ld-so-preload",
            format!("system-wide preload: {}", entries.join(", ")),
            None,
        ));
    }
}

fn check_deleted_exe(out: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(exe) = fs::read_link(ent.path().join("exe")) {
            let ex = exe.to_string_lossy();
            if ex.contains("(deleted)") {
                let pid = s.parse::<u32>().ok();
                let comm = pid.and_then(proc_comm).unwrap_or_else(|| "?".into());
                out.push(finding(
                    "med",
                    "deleted-exe",
                    format!("pid {s} ({comm}): {ex}"),
                    pid,
                ));
            }
        }
    }
}

fn check_tmp_exec_timers(out: &mut Vec<Finding>) {
    let home = std::env::var("HOME").unwrap_or_default();
    let dirs = [
        format!("{home}/.config/systemd/user"),
        "/etc/systemd/system".into(),
        format!("{home}/.config/cron"),
    ];
    for d in dirs {
        let p = PathBuf::from(&d);
        if !p.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&p) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for needle in ["/tmp/", "/var/tmp/", "/dev/shm/"] {
                if text.contains(needle) && text.to_lowercase().contains("execstart") {
                    out.push(finding(
                        "high",
                        "timer-tmp-exec",
                        format!("{} references {needle}", path.display()),
                        None,
                    ));
                    break;
                }
            }
        }
    }
}

fn check_world_writable_home_bin(out: &mut Vec<Finding>) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let bin = PathBuf::from(home).join("bin");
    if let Ok(meta) = fs::metadata(&bin) {
        let mode = meta.permissions().mode();
        if mode & 0o002 != 0 {
            out.push(finding(
                "crit",
                "home-bin-writable",
                format!("{} world-writable", bin.display()),
                None,
            ));
        }
    }
    if let Ok(rd) = fs::read_dir(&bin) {
        for ent in rd.flatten() {
            if let Ok(meta) = ent.metadata() {
                let mode = meta.permissions().mode();
                if mode & 0o4000 != 0 {
                    out.push(finding(
                        "high",
                        "suid-home-bin",
                        format!("{} has SUID", ent.path().display()),
                        None,
                    ));
                }
            }
        }
    }
}

pub fn format_findings(f: &[Finding]) -> String {
    if f.is_empty() {
        return "ward: no hostile patterns found\n".into();
    }
    let mut s = format!("ward: {} finding(s)\n", f.len());
    for x in f {
        s.push_str(&format!(
            "  [{:<4}] {:<18} {}\n",
            x.severity, x.kind, x.detail
        ));
    }
    s
}

// ── remediation — correct what the hunt finds ────────────────────────

/// Kill a flagged process: SIGTERM, short grace, then SIGKILL. Refuses
/// pid 1 and ourselves. Returns an honest report and journals the kill.
pub fn kill_process(pid: u32) -> anyhow::Result<String> {
    if pid <= 1 {
        anyhow::bail!("refusing to touch pid {pid}");
    }
    if pid == std::process::id() {
        anyhow::bail!("refusing to kill ourselves");
    }
    let comm = proc_comm(pid).unwrap_or_else(|| "?".into());
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "?".into());

    let term_ok = unsafe { libc::kill(pid as i32, libc::SIGTERM) } == 0;
    if !term_ok {
        anyhow::bail!(
            "kill(pid {pid}, SIGTERM) failed — {} (not ours to stop?)",
            std::io::Error::last_os_error()
        );
    }
    let mut gone = false;
    for _ in 0..30 {
        if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut how = "SIGTERM".to_string();
    if !gone {
        if unsafe { libc::kill(pid as i32, libc::SIGKILL) } != 0 {
            anyhow::bail!(
                "survived SIGTERM and SIGKILL failed — {}",
                std::io::Error::last_os_error()
            );
        }
        how = "SIGKILL (ignored SIGTERM)".into();
        for _ in 0..30 {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    let report = if gone {
        format!("pid {pid} ({comm}) stopped via {how}; was {exe}")
    } else {
        format!("pid {pid} ({comm}) signaled via {how} but still listed (unreaped)")
    };
    let ev = crate::watch::PortEvent {
        ts: crate::watch::now_rfc3339_ms(),
        event: "process-kill".into(),
        proto: None,
        local: None,
        state: None,
        pid: Some(pid),
        comm: Some(comm),
        exe: Some(exe),
        bytes: None,
        packets: None,
        why: "ward-remediation".into(),
        note: Some(report.clone()),
    };
    let _ = crate::watch::append_event(&crate::paths::ports_log_path(), &ev);
    Ok(report)
}

/// Uid owning a pid (first Uid field of /proc/{pid}/status) — used to
/// decide whether the kill can happen without sudo.
pub fn proc_uid(pid: u32) -> Option<u32> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}
