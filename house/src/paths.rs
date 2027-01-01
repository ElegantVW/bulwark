//! XDG state roots for Bulwark (no external deps).
//!
//! When raised via `sudo`, state still lives under the **invoking user**
//! (`SUDO_USER`), never under `/root/...`, and files are chowned back to them.

use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    let base = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| invoking_home().join(".local").join("share"));
    base.join("faeos").join("bulwark")
}

/// Root-owned state for boot restore (system install).
pub fn system_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/bulwark")
}

/// Home of the human who invoked Bulwark (not root's home under sudo).
pub fn invoking_home() -> PathBuf {
    if euid_root() {
        if let Ok(u) = std::env::var("SUDO_USER") {
            if !u.is_empty() && u != "root" {
                if let Some(h) = home_for_user(&u) {
                    return h;
                }
            }
        }
    }
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn home_for_user(user: &str) -> Option<PathBuf> {
    // getent passwd user → name:x:uid:gid:gecos:home:shell
    let out = std::process::Command::new("getent")
        .args(["passwd", user])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let home = line.trim().split(':').nth(5)?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home))
}

pub fn euid_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// After writing into the user's tree as root, give the files back.
/// This intentionally uses lchown so symlinks are never followed.
pub fn chown_invoking_user(path: &std::path::Path) {
    if !euid_root() {
        return;
    }
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    let (Some(uid), Some(gid)) = (uid, gid) else {
        return;
    };
    let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).ok();
    let Some(c) = c else {
        return;
    };
    unsafe {
        let _ = libc::lchown(c.as_ptr(), uid, gid);
    }
}

#[cfg(unix)]
pub fn ensure_dir_nofollow(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur = std::path::PathBuf::new();
    for component in path.components() {
        cur.push(component.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("refusing symlink in state path: {}", cur.display()),
                    ));
                }
                if !md.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("state path component is not a directory: {}", cur.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))?;
                chown_invoking_user(&cur);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_dir_nofollow(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

pub fn ensure_dirs() -> std::io::Result<PathBuf> {
    let d = data_dir();
    for sub in ["purity", "sentinel", "logs", "aegis", "router"] {
        ensure_dir_nofollow(&d.join(sub))?;
    }
    chown_invoking_user(&d);
    for sub in ["purity", "sentinel", "logs", "aegis", "router"] {
        chown_invoking_user(&d.join(sub));
    }
    repair_aegis_ownership(&d.join("aegis"));
    Ok(d)
}

fn repair_aegis_ownership(aegis: &std::path::Path) {
    if !euid_root() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(aegis) else {
        return;
    };
    for ent in rd.flatten() {
        let Ok(md) = std::fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if md.is_file() && !md.file_type().is_symlink() {
            chown_invoking_user(&ent.path());
        }
    }
}

/// Atomic no-follow writer for state files. The temporary file and final
/// rename live in the same verified directory; rename replaces a symlink itself.
pub fn atomic_write(path: &std::path::Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "state file has no parent")
    })?;
    ensure_dir_nofollow(parent)?;

    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "state file has no name")
    })?;
     let mut temp: std::path::PathBuf;
    let mut nonce = 0u32;

    loop {
        if nonce == 0 {
            temp = parent.join(format!(
                ".{}.bulwark-tmp-{}",
                file_name.to_string_lossy(),
                std::process::id()
            ));
        } else {
            temp = parent.join(format!(
                ".{}.bulwark-tmp-{}-{}",
                file_name.to_string_lossy(),
                std::process::id(),
                nonce
            ));
        }
        match open_temp_nofollow(&temp, mode) {
            Ok(mut f) => {
                use std::io::Write;
                let write_result = f.write_all(bytes).and_then(|_| f.sync_all());
                drop(f);
                if let Err(e) = write_result {
                    let _ = std::fs::remove_file(&temp);
                    return Err(e);
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => nonce = nonce.wrapping_add(1),
            Err(e) => return Err(e),
        }
    }

    if let Err(e) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }

    match std::fs::symlink_metadata(path) {
        Ok(md) if md.is_file() && !md.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("atomic state destination is not a regular file: {}", path.display()),
        )),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn open_temp_nofollow(path: &std::path::Path, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    opts.custom_flags(libc::O_NOFOLLOW);
    let f = opts.open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o777))?;
    Ok(f)
}

#[cfg(not(unix))]
fn open_temp_nofollow(path: &std::path::Path, mode: u32) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    let f = opts.write(true).create_new(true).open(path)?;
    let _ = mode;
    Ok(f)
}

pub fn systemd_escape_path(path: &std::path::Path) -> std::io::Result<String> {
    let raw = path.to_string_lossy();
    if raw.chars().any(|c| c == '%' || c == '\n' || c == '\r' || c.is_control()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unsafe character in systemd unit path",
        ));
    }
    if raw.contains(char::is_whitespace) {
        Ok(format!("\"{}\"", raw.replace('\"', "\\\"")))
    } else {
        Ok(raw.into_owned())
    }
}

pub fn policy_path() -> PathBuf {
    data_dir().join("aegis").join("policy.aegis")
}

/// Policy text from the last apply (pending deadman confirm).
pub fn pending_policy_path() -> PathBuf {
    data_dir().join("aegis").join("pending_policy.aegis")
}

/// Last confirmed policy (user tree) — used for restore / system install.
pub fn confirmed_policy_path() -> PathBuf {
    data_dir().join("aegis").join("confirmed_policy.aegis")
}

pub fn system_confirmed_policy_path() -> PathBuf {
    system_state_dir().join("confirmed_policy.aegis")
}

pub fn aegis_snapshot_path() -> PathBuf {
    data_dir().join("aegis").join("last_apply.json")
}

pub fn confirm_marker_path() -> PathBuf {
    data_dir().join("aegis").join("confirm.ok")
}

pub fn purity_baseline_path() -> PathBuf {
    data_dir().join("purity").join("baseline.json")
}

pub fn sentinel_last_path() -> PathBuf {
    data_dir().join("sentinel").join("last.json")
}

/// Continuous port activity journal (watch.rs), JSONL, rotated.
pub fn ports_log_path() -> PathBuf {
    data_dir().join("logs").join("ports.jsonl")
}

/// User-created Aegis profiles (`aegis profile new`); applied like bundled ones.
pub fn user_profile_path(name: &str) -> PathBuf {
    data_dir().join("aegis").join("profiles").join(format!("{name}.aegis"))
}

/// Last seen verdict-counter snapshot (`aegis stats`) — deltas get journaled.
pub fn aegis_stats_path() -> PathBuf {
    data_dir().join("aegis").join("stats.json")
}

/// Router config (speaker LAN subnet / face, optional speaker IP).
pub fn router_config_path() -> PathBuf {
    data_dir().join("router.json")
}

/// Last `router sync` record — what we actually installed, for status.
pub fn router_sync_path() -> PathBuf {
    data_dir().join("router").join("last_sync.json")
}

/// Extra LAN weaves (house AP) remembered between syncs.
pub fn router_weaves_path() -> PathBuf {
    data_dir().join("router").join("weaves.json")
}

pub fn tutorial_done_path() -> PathBuf {
    data_dir().join("tutorial_done")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_symlink_not_target() {
        let dir = std::env::temp_dir().join(format!("bulwark-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside");
        std::fs::write(&outside, b"outside").unwrap();
        let target = dir.join("state");
        std::os::unix::fs::symlink(&outside, &target).unwrap();

        atomic_write(&target, b"safe", 0o600).unwrap();

        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        assert!(std::fs::symlink_metadata(&target).unwrap().is_file());
        assert_eq!(std::fs::read(&target).unwrap(), b"safe");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_directory_refuses_symlink_component() {
        let dir = std::env::temp_dir().join(format!("bulwark-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        std::fs::create_dir(&real).unwrap();
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();

        assert!(ensure_dir_nofollow(&linked.join("child")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
