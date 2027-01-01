//! Bulwark — faeOS first-party host protection.
//! Zero runtime package dependencies (no ufw/nft/clamav). Kernel via netlink + /proc.

mod aegis;
mod games;
mod netlink;
mod paths;
mod procs;
mod purity;
mod router;
mod sentinel;
mod table;
mod tui;
mod tutorial;
mod vault;
mod ward;
mod watch;
mod words;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "bulwark",
    about = "faeOS Bulwark — host firewall, integrity, and hunt (first-party, zero package deps)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Aggregate posture report
    Status,
    /// Listening sockets + owning processes (/proc only)
    Ports,
    /// Continuous port activity journal (open/close of windows, who + when)
    Watch {
        /// Seconds between listener scans
        #[arg(long, default_value_t = watch::DEFAULT_INTERVAL_SECS)]
        interval: u64,
        /// Journal file cap in MB before rotation
        #[arg(long, default_value_t = watch::DEFAULT_MAX_MB)]
        max_mb: u64,
        /// Old journal generations kept (ports.jsonl.1, .2, …)
        #[arg(long, default_value_t = watch::DEFAULT_GENERATIONS)]
        generations: u32,
    },
    /// Sentinel snapshot once
    Sentinel,
    /// Every running process (/proc only)
    Processes,
    /// Opened X windows + owning pids (wmctrl)
    Windows,
    /// Aegis firewall engine
    Aegis {
        #[command(subcommand)]
        action: AegisCmd,
    },
    /// LAN NAT (speaker subnet + house-AP weaves)
    Router {
        #[command(subcommand)]
        action: RouterCmd,
    },
    /// File integrity
    Purity {
        #[command(subcommand)]
        action: PurityCmd,
    },
    /// Hostile pattern hunt
    Ward,
    /// Ward hunt appended to logs/ward.log (rotated; used by the Sentinel unit)
    WardLog,
    /// Kill a process Ward flagged (SIGTERM → SIGKILL; journaled)
    WardKill { pid: u32 },
    /// Decoy doors + canary tripwires (honeypots)
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
    /// Install data dirs + user timer unit
    Install {
        #[arg(long)]
        system: bool,
    },
    /// Remove units; --purge wipes state
    Uninstall {
        #[arg(long)]
        purge: bool,
    },
    /// Interactive TUI (friendly home screen)
    Tui,
    /// Short first-time style tour (themed names explained)
    Tour,
    /// Alias for Tour
    Tutorial,
}

#[derive(Subcommand, Debug)]
enum AegisCmd {
    /// Show whether netlink is available + current policy summary
    Status,
    /// Apply a bundled profile (desktop|strict|server-ssh|goblind) with deadman
    Apply {
        profile: String,
        /// Seconds before auto-undo if not confirmed (0=disable deadman)
        #[arg(long, default_value_t = 90)]
        deadman: u64,
        /// Skip deadman (dangerous)
        #[arg(long)]
        no_deadman: bool,
    },
    /// Confirm apply (cancel deadman undo); keep wall after reboot if system install
    Confirm,
    /// Re-apply last confirmed policy (boot / no deadman)
    Restore,
    /// Remove bulwark nf_tables table
    Undo {
        #[arg(long, default_value = "bulwark")]
        table: String,
    },
    /// Print policy file / profile without applying
    Show {
        #[arg(default_value = "desktop")]
        profile: String,
    },
    /// User-created rule profiles (inbound + outbound)
    Profile {
        #[command(subcommand)]
        action: ProfileCmd,
    },
    /// Open or close a port by choice (edits the active wall, always logged)
    Port {
        #[command(subcommand)]
        action: PortCmd,
    },
    /// Dump live verdict counters, journal the deltas (needs root)
    Stats {
        /// Keep redrawing the table until Ctrl-C
        #[arg(long)]
        live: bool,
        /// Seconds between live refreshes
        #[arg(long, default_value_t = 2)]
        every: u64,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCmd {
    /// List bundled and user-created profiles
    List,
    /// Create a user profile from a base + extra rules (validated on save)
    New {
        name: String,
        /// Bundled or user profile to start from (default: desktop)
        #[arg(long)]
        base: Option<String>,
        /// Policy line to append, e.g. "allow in tcp 8080" (repeatable)
        #[arg(long = "rule")]
        rules: Vec<String>,
    },
    /// Print a profile's policy text
    Show { name: String },
    /// Delete a user profile (bundled profiles cannot be deleted)
    Delete { name: String },
}

#[derive(Subcommand, Debug)]
enum PortCmd {
    /// Open a port inbound (adds an allow rule; logged)
    Open {
        /// tcp | udp
        proto: String,
        port: u16,
        /// Restrict to a source IP (e.g. 127.0.0.1 or 192.168.1.0 side)
        #[arg(long)]
        from: Option<String>,
        /// Seconds before auto-undo if not confirmed (0=disable deadman)
        #[arg(long, default_value_t = 90)]
        deadman: u64,
        /// Skip deadman (dangerous)
        #[arg(long)]
        no_deadman: bool,
    },
    /// Close a port inbound (removes allow rules, adds deny; logged)
    Close {
        /// tcp | udp
        proto: String,
        port: u16,
        /// Seconds before auto-undo if not confirmed (0=disable deadman)
        #[arg(long, default_value_t = 90)]
        deadman: u64,
        /// Skip deadman (dangerous)
        #[arg(long)]
        no_deadman: bool,
    },
    /// Show who owns each end of every live TCP connection (needs root)
    Who,
}

#[derive(Subcommand, Debug)]
enum VaultCmd {
    /// Create canary material (RSA-lookalike decoys; used nowhere)
    Init {
        /// Regenerate even if material already exists
        #[arg(long)]
        force: bool,
    },
    /// Serve the decoy doors (unprivileged; zero egress)
    Serve {
        /// Ports, mapped in order to sets: ids, cards, medical
        #[arg(long, default_value = "2121,8022,1337")]
        ports: String,
    },
    /// Show vault material + tripwire state
    Status,
    /// Play the vault arcade locally (tetris|snake|breakout)
    Play {
        /// Game name (or vault set: ids|cards|medical)
        game: String,
    },
    /// Install the hardened user unit that keeps the doors open
    Install,
}

#[derive(Subcommand, Debug)]
enum PurityCmd {
    Baseline,
    Check,
}

#[derive(Subcommand, Debug)]
enum RouterCmd {
    /// Install/refresh NAT rules (speaker LAN + remembered weaves)
    Sync,
    /// Show NAT state
    Status,
    /// Probe the speaker on the LAN
    Check,
    /// Remember an extra LAN (house AP) and raise masquerade when WAN is up
    Weave {
        /// LAN face that carries this net (e.g. wlp41s0)
        #[arg(long)]
        iface: String,
        /// CIDR, e.g. 192.168.42.0/24
        #[arg(long)]
        net: String,
    },
    /// Forget an extra LAN weave
    Unweave {
        #[arg(long)]
        net: String,
    },
}

fn main() {
    if let Err(e) = real_main() {
        report_err(&e);
        std::process::exit(1);
    }
}

/// House error voice — see faeos/docs/error-voice.md (`FAE_DEBUG=1` for detail).
fn report_err(e: &anyhow::Error) {
    let full = format!("{e:#}");
    let (plain, next) = humanize_err(&full);
    eprintln!("bulwark: {plain}");
    if let Some(n) = next {
        eprintln!("  next:  {n}");
    }
    if std::env::var_os("FAE_DEBUG").is_some() {
        eprintln!("  detail: {full}");
    }
}

fn humanize_err(full: &str) -> (String, Option<&'static str>) {
    let l = full.to_ascii_lowercase();
    if l.contains("permission denied") || l.contains("os error 13") {
        return (
            "could not write in your Bulwark folder (permission)".into(),
            Some("raise the wall again so files are yours, or fix folder ownership"),
        );
    }
    if l.contains("could not raise privileges") || l.contains("sudo failed") {
        return (
            "permission was cancelled — the wall was not changed".into(),
            Some("try again and enter your password when asked"),
        );
    }
    if l.contains("nothing to confirm") {
        return (
            "nothing to keep — raise Aegis first".into(),
            Some("bulwark aegis apply desktop"),
        );
    }
    if l.contains("no confirmed policy") {
        return (
            "no kept wall to restore".into(),
            Some("bulwark aegis apply desktop && bulwark aegis confirm"),
        );
    }
    if l.contains("no default route") {
        return (
            "no WAN face found — no default route".into(),
            Some("check the cable / router, then: sudo bulwark router sync"),
        );
    }
    if l.contains("router table") || l.contains("router sync") || l.contains("router weave") {
        return (
            "Router could not touch the kernel table".into(),
            Some("try again with sudo: sudo bulwark router sync"),
        );
    }
    if l.contains("could not raise the wall") || l.contains("kernel rejected") {
        return (
            "Aegis could not raise the wall".into(),
            Some("try again, or FAE_DEBUG=1 bulwark aegis apply desktop"),
        );
    }
    if l.contains("engine not built") {
        return (
            "engine not built yet".into(),
            Some("cd ~/bulwark && ./build.sh install"),
        );
    }
    // First line of the chain, stripped of harsh prefixes when possible.
    let head = full.lines().next().unwrap_or(full).trim();
    let head = head.strip_prefix("bulwark: ").unwrap_or(head);
    (head.to_string(), None)
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Commands::Tui) {
        Commands::Status => cmd_status(),
        Commands::Ports | Commands::Sentinel => cmd_ports(),
        Commands::Processes => {
            for p in procs::scan_processes() {
                let uid = p.uid.map(|u| u.to_string()).unwrap_or_else(|| "-".into());
                println!(
                    "{:>6} {:>6} {} {:>5} {:<20} {}",
                    p.pid, p.ppid, p.state, uid, p.comm, p.exe
                );
            }
            Ok(())
        }
        Commands::Windows => {
            let wins = procs::scan_windows().map_err(|e| anyhow::anyhow!(e))?;
            for w in wins {
                println!(
                    "{}  desktop {}  pid {}  {}  {}",
                    w.id, w.desktop, w.pid, w.class, w.title
                );
            }
            Ok(())
        }
        Commands::Watch {
            interval,
            max_mb,
            generations,
        } => watch::watch_loop_ret(
            Duration::from_secs(interval.max(1)),
            &watch::Retention {
                max_bytes: max_mb.max(1) * 1024 * 1024,
                keep: generations.max(1),
            },
        ),
        Commands::Aegis { action } => cmd_aegis(action),
        Commands::Router { action } => cmd_router(action),
        Commands::Purity { action } => cmd_purity(action),
        Commands::Ward => {
            print!("{}", ward::format_findings(&ward::hunt()));
            Ok(())
        }
        Commands::WardLog => {
            let _ = paths::ensure_dirs()?;
            let text = ward::format_findings(&ward::hunt());
            append_rotated(&paths::data_dir().join("logs").join("ward.log"), &text)?;
            Ok(())
        }
        Commands::Vault { action } => cmd_vault(action),
        Commands::WardKill { pid } => {
            let _ = paths::ensure_dirs()?;
            // Refuse before any elevation: pid 1, ourselves, and our own
            // session chain are never okay to stop, sudo or no sudo.
            if pid <= 1 {
                bail!("refusing to touch pid {pid}");
            }
            if pid == std::process::id() || ward::is_own_chain(pid) {
                bail!("refusing to kill pid {pid} — it is in bulwark's own session chain (shell → terminal → window manager)");
            }
            if !paths::euid_root() && ward::proc_uid(pid) != Some(unsafe { libc::geteuid() }) {
                let pid_s = pid.to_string();
                return elevate_and_reexec(&["ward-kill", &pid_s]);
            }
            let report = ward::kill_process(pid)?;
            println!("✦ {report}");
            Ok(())
        }
        Commands::Install { system } => cmd_install(system),
        Commands::Uninstall { purge } => cmd_uninstall(purge),
        Commands::Tui => tui::run(),
        Commands::Tour | Commands::Tutorial => cmd_tour(),
    }
}

fn cmd_vault(action: VaultCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    match action {
        VaultCmd::Init { force } => {
            println!("✦ {}", vault::init(force)?);
        }
        VaultCmd::Serve { ports } => vault::serve(&ports)?,
        VaultCmd::Status => {
            for l in vault::status_lines() {
                println!("{l}");
            }
        }
        VaultCmd::Play { game } => {
            let msg = vault::play_local(&game)?;
            if !msg.is_empty() {
                println!("✦ {msg}");
            }
        }
        VaultCmd::Install => {
            let p = vault::install_unit()?;
            println!("✦ unit written → {p}");
            println!("  systemctl --user daemon-reload");
            println!("  systemctl --user enable --now bulwark-vault.service");
            println!("  (doors: 2121 ids · 8022 cards · 1337 medical)");
        }
    }
    Ok(())
}

fn cmd_tour() -> Result<()> {
    let _ = paths::ensure_dirs()?;
    // Force tour even if already done: remove marker temporarily? Plan says re-run shows tour.
    // Don't delete marker permanently until finished — tour marks done at end.
    let mut term = tui::Term::new()?;
    let ok = tutorial::run_tour(&mut term)?;
    term.restore()?;
    if ok {
        println!("✦ tour finished — open: bulwark");
    }
    Ok(())
}

fn cmd_status() -> Result<()> {
    let _ = paths::ensure_dirs()?;
    let p = words::gather_posture();
    let listeners = sentinel::scan_listeners();
    let (public, exposed_ai) = words::exposure_counts(&listeners);

    println!("✦ Bulwark — look");
    println!("  mood:     {}", p.mood.banner());
    println!("  Aegis:    {}", p.aegis_line);
    println!("  Purity:   {}", p.purity_line);
    println!("  Ward:     {}", p.ward_line);
    println!("  Sentinel: {}", p.sentinel_line);
    if exposed_ai > 0 {
        println!(
            "  note:     {exposed_ai} fae port(s) face the network — not SAFE until fixed"
        );
    } else if public > 0 {
        println!("  note:     {public} window(s) strangers could knock on");
    }
    println!("  data:     {}", paths::data_dir().display());
    println!("  Router:   {}", words::router_summary_line());
    if p.mood == words::Mood::Safe {
        println!("  (wall ON, photo OK, no stranger magic doors)");
    } else if matches!(
        aegis::table_state("bulwark", aegis::policy::Family::Inet),
        aegis::TableState::Missing
    ) {
        println!("  next:     raise Aegis — sudo bulwark aegis apply desktop");
        println!("            then: bulwark aegis confirm");
    }
    Ok(())
}

fn snapshot_table_family() -> (String, aegis::policy::Family) {
    let snap = fs::read_to_string(paths::aegis_snapshot_path())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let table = snap
        .as_ref()
        .and_then(|v| v.get("table").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| "bulwark".into());
    let family = snap
        .as_ref()
        .and_then(|v| v.get("family").and_then(|x| x.as_str()))
        .map(|s| match s {
            "Ip" => aegis::policy::Family::Ip,
            "Ip6" => aegis::policy::Family::Ip6,
            _ => aegis::policy::Family::Inet,
        })
        .unwrap_or(aegis::policy::Family::Inet);
    (table, family)
}

fn aegis_state_line() -> String {
    let (table, family) = snapshot_table_family();
    let snap = fs::read_to_string(paths::aegis_snapshot_path())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    match aegis::table_state(&table, family) {
        aegis::TableState::Exists => {
            let ts = snap
                .as_ref()
                .and_then(|v| v.get("ts").and_then(|x| x.as_i64()))
                .unwrap_or(0);
            format!("applied table={table} ts={ts} (verified in kernel)")
        }
        aegis::TableState::Missing => {
            "no table in kernel — lock OFF (snapshot may be stale)".into()
        }
        aegis::TableState::Unknown => {
            "cannot verify without root (try: sudo bulwark aegis status)".into()
        }
    }
}

fn cmd_ports() -> Result<()> {
    let list = sentinel::scan_listeners();
    print!("{}", sentinel::format_table(&list));
    let snap = sentinel::snapshot();
    let _ = paths::ensure_dirs();
    let _ = sentinel::save_snapshot(&paths::sentinel_last_path(), &snap);
    Ok(())
}

fn cmd_aegis(action: AegisCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    match action {
        AegisCmd::Status => {
            println!(
                "aegis netlink: {}",
                if aegis::aegis_available() {
                    "available"
                } else {
                    "unavailable (need CAP_NET_ADMIN to apply)"
                }
            );
            let pol_path = paths::policy_path();
            if pol_path.is_file() {
                let text = fs::read_to_string(&pol_path)?;
                let p = aegis::parse_policy(&text)?;
                print!("{}", aegis::policy_summary(&p));
            } else {
                println!("no active policy file at {}", pol_path.display());
                println!("try: bulwark aegis show desktop");
            }
            println!("{}", aegis_state_line());
            Ok(())
        }
        AegisCmd::Show { profile } => {
            let text = aegis::load_bundled_profile(&profile)?;
            println!("{text}");
            Ok(())
        }
        AegisCmd::Apply {
            profile,
            deadman,
            no_deadman,
        } => {
            profile_name_check(&profile)?;
            // Kernel wall needs root — ask for a password via sudo (never stored).
            if !paths::euid_root() {
                let dead = deadman.to_string();
                let mut args = vec![
                    "aegis",
                    "apply",
                    profile.as_str(),
                    "--deadman",
                    dead.as_str(),
                ];
                if no_deadman {
                    args.push("--no-deadman");
                }
                return elevate_and_reexec(&args);
            }
            let _ = paths::ensure_dirs()?;
            let text = aegis::load_profile(&profile)?;
            let msg = apply_text_with_deadman(&text, deadman, no_deadman)?;
            println!("✦ {msg}");
            Ok(())
        }
        AegisCmd::Confirm => {
            let _ = paths::ensure_dirs()?;
            let marker = paths::confirm_marker_path();
            write_user_state(&marker, b"ok\n")?;
            confirm_policy_persist()?;
            println!("✦ Aegis kept — front door lock stays up");
            println!("  (keep after reboot: bulwark install --system)");
            Ok(())
        }
        AegisCmd::Restore => {
            if !paths::euid_root() {
                return elevate_and_reexec(&["aegis", "restore"]);
            }
            cmd_aegis_restore()
        }
        AegisCmd::Undo { table } => {
            // deadman helper path (already root when spawned from elevated apply)
            if let Ok(secs) = std::env::var("BULWARK_DEADMAN") {
                let secs: u64 = secs.parse().unwrap_or(90);
                if secs == 0 || secs > 3600 {
                    bail!("deadman deadline is outside the allowed 1–3600 second range")
                }
                let marker = match std::env::var("BULWARK_CONFIRM_PATH") {
                    Ok(raw) => trusted_deadman_marker(Path::new(&raw))?,
                    Err(_) => paths::confirm_marker_path(),
                };
                for _ in 0..secs {
                    if marker.is_file() {
                        eprintln!("bulwark: deadman — confirm seen, keeping the wall");
                        return Ok(());
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                eprintln!("bulwark: deadman — no confirm, releasing the wall");
            } else if !paths::euid_root() {
                return elevate_and_reexec(&["aegis", "undo", "--table", &table]);
            }
            let (snapshot_table, snapshot_family) = if table == "bulwark" {
                snapshot_table_family()
            } else {
                (table.clone(), aegis::policy::Family::Inet)
            };
            aegis::flush_bulwark(&snapshot_table, snapshot_family)
                .context("undo/flush")?;
            let _ = fs::remove_file(paths::aegis_snapshot_path());
            let _ = fs::remove_file(paths::confirm_marker_path());
            let _ = fs::remove_file(paths::pending_policy_path());
            let _ = fs::remove_file(paths::confirmed_policy_path());
            if paths::euid_root() {
                let _ = fs::remove_file(paths::system_confirmed_policy_path());
            }
            println!("✦ Aegis released — table '{table}' removed (will not restore on boot)");
            Ok(())
        }
        AegisCmd::Profile { action } => cmd_profile(action),
        AegisCmd::Port { action } => cmd_port(action),
        AegisCmd::Stats { live, every } => {
            if !paths::euid_root() {
                let every_s = every.to_string();
                let mut args: Vec<&str> = vec!["aegis", "stats"];
                if live {
                    args.push("--live");
                    args.push("--every");
                    args.push(&every_s);
                }
                return elevate_and_reexec(&args);
            }
            cmd_aegis_stats(live, every)
        }
    }
}

/// Apply policy text + deadman bookkeeping, shared by `aegis apply` and
/// `aegis port open/close` — one path, so state files never disagree.
fn apply_text_with_deadman(text: &str, deadman: u64, no_deadman: bool) -> Result<String> {
    let res = aegis::apply_policy_text(text, &paths::aegis_snapshot_path())
        .context("Aegis could not raise the wall")?;
    write_user_state(&paths::policy_path(), text.as_bytes())?;
    write_user_state(&paths::pending_policy_path(), text.as_bytes())?;
    // unconfirmed until confirm — boot restore must not use this yet
    let _ = fs::remove_file(paths::confirmed_policy_path());
    if !no_deadman && deadman > 0 {
        println!(
            "✦ deadman: confirm within {deadman}s or the wall falls:\n  bulwark aegis confirm"
        );
        let marker = paths::confirm_marker_path();
        let _ = fs::remove_file(&marker);
        // Ensure the human can create confirm.ok (user-owned dir/files).
        paths::chown_invoking_user(marker.parent().unwrap_or(paths::data_dir().as_path()));
        deadman_spawn(deadman, marker)?;
    } else {
        confirm_policy_persist()?;
    }
    Ok(res.message)
}

/// The policy text the wall is currently running from (pending beats active
/// beats confirmed). Port edits always start here — never from a bundled
/// profile, or a `port close` could erase a whole custom wall.
fn current_policy_text() -> Result<String> {
    for p in [
        paths::pending_policy_path(),
        paths::policy_path(),
        paths::confirmed_policy_path(),
    ] {
        if p.is_file() {
            return Ok(fs::read_to_string(p)?);
        }
    }
    bail!("no Aegis policy to edit — raise the wall first (bulwark aegis apply desktop)")
}

fn log_port_change(event: &str, note: &str) {
    let ev = watch::PortEvent {
        ts: watch::now_rfc3339_ms(),
        event: event.into(),
        proto: None,
        local: None,
        state: None,
        pid: None,
        comm: None,
        exe: None,
        bytes: None,
        packets: None,
        why: "aegis-port".into(),
        note: Some(note.into()),
    };
    if let Err(e) = watch::append_event(&paths::ports_log_path(), &ev) {
        eprintln!("bulwark: could not write the port log: {e}");
    }
}

/// Verdict evidence (phase 1.5): every port rule carries a kernel counter.
/// This dumps the live counters, diffs them against the previous snapshot,
/// journals the deltas (`why: aegis-verdicts`), and prints the table.
/// Root only — reading kernel rules needs CAP_NET_ADMIN, so run it via the
/// normal elevation path. The wall must be raised: counters live on rules.
type StatsKey = (String, u8, u16, u32, u32); // chain, proto, port, verdict, src_len(fam)

#[derive(Default, Clone, Copy)]
struct StatsCur {
    packets: u64,
    bytes: u64,
}

fn stats_proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        _ => "?",
    }
}

fn stats_verdict_name(v: u32) -> &'static str {
    match v {
        netlink::NF_ACCEPT => "accept",
        netlink::NF_DROP => "drop",
        _ => "other",
    }
}

fn stats_fam_name(src_len: u32) -> &'static str {
    match src_len {
        4 => "ip",
        16 => "ip6",
        _ => "?",
    }
}

/// One pass over the live "bulwark" rules: dump + aggregate counters.
fn stats_sample(
    nl: &mut netlink::Netlink,
) -> Result<(std::collections::BTreeMap<StatsKey, StatsCur>, usize)> {
    let seq = nl.next_seq();
    let msg = netlink::msg_get_rule_dump(
        seq,
        netlink::family_byte(aegis::policy::Family::Inet),
        "bulwark",
    );
    let reply = send_and_collect_dump(nl, &msg)?;
    let rules = netlink::parse_rules_reply(&reply);
    let mut agg: std::collections::BTreeMap<StatsKey, StatsCur> = Default::default();
    for r in &rules {
        let (Some(port), Some(verdict)) = (r.port, r.verdict) else {
            continue;
        };
        let proto = r.l4proto.unwrap_or(0);
        let e = agg
            .entry((r.chain.clone(), proto, port, verdict, r.src_len))
            .or_default();
        e.packets += r.counter_packets.unwrap_or(0);
        e.bytes += r.counter_bytes.unwrap_or(0);
    }
    Ok((agg, rules.len()))
}

/// Who listens on each (proto, fam, port) right now, derived from a
/// /proc listener scan. The kernel counters cannot see processes — this
/// is the honest snapshot taken beside them. "~" marks a cross-family
/// catch (v6 socket serving v4 on a dual-stack bind).
fn stats_listener_owners(listeners: &[sentinel::Listener]) -> std::collections::HashMap<(u8, u32, u16), String> {
    let mut by: std::collections::HashMap<(u8, u32, u16), Vec<String>> = Default::default();
    for l in listeners {
        let Some(port) = words::listener_port(&l.local) else {
            continue;
        };
        let (pnum, fam): (u8, u32) = if l.proto.starts_with("tcp") {
            (6, if l.proto.ends_with('6') { 16 } else { 4 })
        } else if l.proto.starts_with("udp") {
            (17, if l.proto.ends_with('6') { 16 } else { 4 })
        } else {
            continue;
        };
        let who = match (l.pid, &l.comm) {
            (Some(pid), Some(comm)) => format!("{comm}({pid})"),
            (Some(pid), None) => format!("pid {pid}"),
            _ => "unknown".into(),
        };
        by.entry((pnum, fam, port)).or_default().push(who);
    }
    let mut out = std::collections::HashMap::new();
    for (k, mut who) in by {
        who.sort();
        who.dedup();
        out.insert(k, who.join(","));
    }
    out
}

fn stats_load_prev() -> std::collections::BTreeMap<StatsKey, StatsCur> {
    fs::read_to_string(paths::aegis_stats_path())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .map(|v| {
            let mut m = std::collections::BTreeMap::new();
            if let Some(arr) = v.get("rules").and_then(|x| x.as_array()) {
                for e in arr {
                    let key = (
                        e.get("chain").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        e.get("proto").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
                        e.get("port").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
                        e.get("verdict").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                        e.get("src_len").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                    );
                    m.insert(
                        key,
                        StatsCur {
                            packets: e.get("packets").and_then(|x| x.as_u64()).unwrap_or(0),
                            bytes: e.get("bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                        },
                    );
                }
            }
            m
        })
        .unwrap_or_default()
}

fn cmd_aegis_stats(live: bool, every: u64) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    let mut nl = netlink::Netlink::open().context("open netlink (need root / CAP_NET_ADMIN)")?;
    let every = every.max(1);
    let mut prev = stats_load_prev();
    let mut first_frame = true;
    loop {
        let (agg, _rule_count) = stats_sample(&mut nl)?;
        let listeners = sentinel::scan_listeners();
        let owners = stats_listener_owners(&listeners);
        let now_ts = watch::now_rfc3339_ms();
        let mut journaled = 0usize;
        let mut vrows: Vec<Vec<String>> = Vec::new();
        for ((chain, proto, port, verdict, src_len), cur) in &agg {
            let delta = watch::counter_delta(
                prev.get(&(chain.clone(), *proto, *port, *verdict, *src_len))
                    .map(|p| p.packets),
                cur.packets,
            );
            let who = owners
                .get(&(*proto, *src_len, *port))
                .cloned()
                .or_else(|| {
                    let alt = if *src_len == 16 { 4 } else { 16 };
                    owners.get(&(*proto, alt, *port)).map(|w| format!("~{w}"))
                })
                .unwrap_or_else(|| "-".into());
            vrows.push(vec![
                chain.clone(),
                stats_fam_name(*src_len).into(),
                stats_proto_name(*proto).into(),
                port.to_string(),
                stats_verdict_name(*verdict).into(),
                who.clone(),
                cur.packets.to_string(),
                cur.bytes.to_string(),
                format!("+{delta}"),
            ]);
            if delta > 0 {
                let ev = watch::PortEvent {
                    ts: now_ts.clone(),
                    event: stats_verdict_name(*verdict).into(),
                    proto: Some(stats_proto_name(*proto).into()),
                    local: Some(format!("{} port {port}", stats_fam_name(*src_len))),
                    state: None,
                    pid: None,
                    comm: None,
                    exe: None,
                    bytes: Some(cur.bytes),
                    packets: Some(delta),
                    why: "aegis-verdicts".into(),
                    note: Some(format!(
                        "{delta} packet(s) {verdict} since last stats (who: {who})"
                    )),
                };
                if watch::append_event(&paths::ports_log_path(), &ev).is_ok() {
                    journaled += 1;
                }
            }
        }
        let crows_all = sentinel::conn_rows(&sentinel::scan_connections(), &listeners);
        // Build the full frame — both tables — in every mode.
        let term_w = table::terminal_width();
        let mut f = String::new();
        f.push_str(&format!("bulwark aegis stats — {now_ts}\n"));
        if live {
            f.push_str(&format!("(live: every {every}s — Ctrl-C to leave)\n\n"));
        }
        f.push_str("firewall verdicts (kernel counters)\n");
        if vrows.is_empty() {
            f.push_str("(no rules found — is the wall raised? sudo bulwark aegis apply desktop)\n");
        } else {
            f.push_str(&table::render_table(
                &["chain", "fam", "proto", "port", "verdict", "who", "packets", "bytes", "delta"],
                &vrows,
                term_w,
            ));
            f.push('\n');
        }
        f.push('\n');
        f.push_str("the wire right now (tcp ESTABLISHED, from /proc)\n");
        let mut crows = crows_all.clone();
        if crows.len() > 20 {
            let extra = crows.len() - 20;
            crows.truncate(20);
            crows.push(vec![
                "…".into(),
                format!("(+{extra} more connections)"),
                String::new(),
            ]);
        }
        if live {
            // fit the viewport: trim wire rows so the whole frame fits
            if let Some(h) = table::terminal_height() {
                let before = f.lines().count();
                // wire table chrome = top border + header + sep + bottom
                let avail = h.saturating_sub(before + 4 + 1);
                if crows.len() > avail {
                    let extra = crows.len() - avail;
                    crows.truncate(avail);
                    crows.push(vec![
                        "…".into(),
                        format!("(+{extra} more connections)"),
                        String::new(),
                    ]);
                }
            }
        }
        if crows.is_empty() {
            f.push_str("(no established connections right now)\n");
        } else {
            f.push_str(&table::render_table(&["who", "wire", "note"], &crows, term_w));
            f.push('\n');
        }

        if live {
            if first_frame {
                print!("\x1b[2J");
                first_frame = false;
            }
            // home + clear-to-end: redraw in place, scrollback untouched
            print!("\x1b[H\x1b[J{f}");
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
        } else {
            print!("{f}");
            println!(
                "✦ {journaled} verdict delta(s) journaled → {}",
                paths::ports_log_path().display()
            );
            return Ok(());
        }

        // save the new snapshot (format unchanged: src_len stays the fam key)
        let mut out = serde_json::json!({ "ts": now_ts, "rules": [] });
        if let Some(arr) = out.get_mut("rules").and_then(|x| x.as_array_mut()) {
            for ((chain, proto, port, verdict, src_len), cur) in &agg {
                arr.push(serde_json::json!({
                    "chain": chain, "proto": proto, "port": port,
                    "verdict": verdict, "src_len": src_len,
                    "packets": cur.packets, "bytes": cur.bytes,
                }));
            }
        }
        write_user_state(&paths::aegis_stats_path(), serde_json::to_string_pretty(&out)?.as_bytes())?;
        if !live {
            println!(
                "✦ {journaled} verdict delta(s) journaled → {}",
                paths::ports_log_path().display()
            );
            return Ok(());
        }
        println!();
        std::thread::sleep(Duration::from_secs(every));
        prev = agg;
    }
}

/// Send a dump request and collect the full reply stream.
fn send_and_collect_dump(nl: &mut netlink::Netlink, msg: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    // send via the same fd the Netlink owns: re-use send through a small helper
    nl.send_raw(msg)?;
    nl.recv_dump()
}

/// `aegis port who` — who owns each end of every live TCP connection.
/// The counters see doors; /proc sees the hallway. This is the hallway.
/// Full attribution needs root (other users' /proc is hidden), so the
/// command re-execs through sudo like the rest of aegis.
fn cmd_port_who() -> Result<()> {
    if !paths::euid_root() {
        return elevate_and_reexec(&["aegis", "port", "who"]);
    }
    let conns = sentinel::scan_connections();
    let listeners = sentinel::scan_listeners();
    let rows = sentinel::conn_rows(&conns, &listeners);
    println!("who owns the wire right now (tcp ESTABLISHED, from /proc)");
    if rows.is_empty() {
        println!("(no established connections right now)");
    } else {
        print!(
            "{}",
            table::render_table(&["who", "wire", "note"], &rows, table::terminal_width())
        );
    }
    Ok(())
}

fn cmd_profile(action: ProfileCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    match action {
        ProfileCmd::List => {
            println!("bundled: {}", aegis::BUNDLED_PROFILES.join(", "));
            let user = aegis::list_user_profiles();
            if user.is_empty() {
                println!("user:     (none)");
                println!(
                    "  create: bulwark aegis profile new myrules --rule \"allow in tcp 8080\""
                );
            } else {
                println!("user:     {}", user.join(", "));
            }
            Ok(())
        }
        ProfileCmd::New { name, base, rules } => {
            profile_name_check(&name)?;
            let path = paths::user_profile_path(&name);
            if path.exists() {
                bail!("profile '{name}' already exists — pick another name or delete it first");
            }
            let base_name = base.unwrap_or_else(|| "desktop".into());
            profile_name_check(&base_name)?;
            let mut text = aegis::load_profile(&base_name)
                .with_context(|| format!("base profile '{base_name}'"))?;
            for r in &rules {
                text.push_str(r.trim());
                text.push('\n');
            }
            // Validate on save, never at apply time — a profile that cannot
            // parse must not sit in the apply path (TRUST: state poisoning).
            aegis::parse_policy(&text).context("profile text does not parse")?;
            fs::create_dir_all(path.parent().unwrap())?;
            write_user_state(&path, text.as_bytes())?;
            println!("✦ profile '{name}' saved → {}", path.display());
            println!("  apply it: bulwark aegis apply {name}   (same deadman + confirm)");
            Ok(())
        }
        ProfileCmd::Show { name } => {
            profile_name_check(&name)?;
            println!("{}", aegis::load_profile(&name)?);
            Ok(())
        }
        ProfileCmd::Delete { name } => {
            profile_name_check(&name)?;
            let p = paths::user_profile_path(&name);
            if !p.is_file() {
                bail!("no user profile '{name}' (bundled profiles cannot be deleted)");
            }
            fs::remove_file(&p)?;
            println!("✦ user profile '{name}' removed");
            Ok(())
        }
    }
}

fn profile_name_check(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        bail!("profile name: letters, digits, '-' and '_' only (got '{name}')");
    }
}

fn cmd_port(action: PortCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    if let PortCmd::Who = action {
        return cmd_port_who();
    }
    let (open, proto, port, from, deadman, no_deadman) = match action {
        PortCmd::Open {
            proto,
            port,
            from,
            deadman,
            no_deadman,
        } => (true, proto, port, from, deadman, no_deadman),
        PortCmd::Close {
            proto,
            port,
            deadman,
            no_deadman,
        } => (false, proto, port, None, deadman, no_deadman),
        // handled by the early return above; match must still be total
        PortCmd::Who => unreachable!("PortCmd::Who handled before this match"),
    };
    if proto != "tcp" && proto != "udp" {
        bail!("proto is tcp or udp, not '{proto}'");
    }
    let verb = if open { "open" } else { "close" };
    // Kernel wall needs root — same elevation path as apply, password never stored.
    if !paths::euid_root() {
        let port_s = port.to_string();
        let dead_s = deadman.to_string();
        let mut args: Vec<&str> = vec![
            "aegis", "port", verb, &proto, &port_s,
        ];
        if let Some(ip) = &from {
            args.push("--from");
            args.push(ip);
        }
        if deadman != 90 {
            args.push("--deadman");
            args.push(&dead_s);
        }
        if no_deadman {
            args.push("--no-deadman");
        }
        return elevate_and_reexec(&args);
    }
    let base = current_policy_text()?;
    let edited = if open {
        aegis::policy::add_allow_in(&base, &proto, port, from.as_deref())
    } else {
        // first-match chain: a leftover allow would keep the port open while
        // the deny below it never fires — strip allows, then deny.
        let stripped = aegis::policy::remove_allow_in(&base, &proto, port);
        aegis::policy::add_deny_in(&stripped, &proto, port)
    };
    // Validate before the kernel sees it.
    aegis::parse_policy(&edited).context("edited policy does not parse")?;
    let note = format!(
        "user asked to {verb} {proto} {port}{}",
        from.as_deref().map(|ip| format!(" from {ip}")).unwrap_or_default()
    );
    let result = apply_text_with_deadman(&edited, deadman, no_deadman);
    match &result {
        Ok(msg) => log_port_change(
            &format!("port-{verb}"),
            &format!("{note} — applied: {msg}"),
        ),
        Err(e) => log_port_change(&format!("port-{verb}"), &format!("{note} — FAILED: {e:#}")),
    }
    if open {
        result.map(|m| println!("✦ port {proto} {port} open — {m}"))
    } else {
        result.map(|m| println!("✦ port {proto} {port} closed — {m}"))
    }
}

/// A root-owned, non-world-writable engine we may run under sudo without
/// trusting the user tree. TRUST law: never elevate a binary the invoking
/// user could have replaced — a trojaned ~/.local engine must not get root.
fn trusted_engine_path() -> Option<std::path::PathBuf> {
    let candidate = std::path::PathBuf::from("/usr/local/lib/faeos/bulwark");
    trusted_engine_path_from(&candidate)
}

fn trusted_engine_path_from(candidate: &std::path::Path) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let md = std::fs::symlink_metadata(candidate).ok()?;
        if !engine_metadata_is_trustworthy(&md) {
            return None;
        }

        let mut ancestor = std::path::PathBuf::from("/usr/local/lib/faeos");
        loop {
            let amd = std::fs::symlink_metadata(&ancestor).ok()?;
            if !amd.is_dir()
                || amd.file_type().is_symlink()
                || amd.uid() != 0
                || amd.mode() & 0o022 != 0
            {
                return None;
            }
            if ancestor == std::path::Path::new("/") {
                break;
            }
            match ancestor.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => ancestor = parent.to_path_buf(),
                _ => break,
            }
        }

        Some(candidate.to_path_buf())
    }
    #[cfg(not(unix))]
    {
        let _ = candidate;
        None
    }
}

#[cfg(unix)]
fn engine_metadata_is_trustworthy(md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    md.is_file()
        && !md.file_type().is_symlink()
        && md.uid() == 0
        && md.mode() & 0o022 == 0
}

/// Re-run this process under sudo. Password is handled by sudo — never stored.
fn elevate_and_reexec(args: &[&str]) -> Result<()> {
    let exe = trusted_engine_path()
        .context("trusted engine missing or unsafe: install --system before privileged use")?;
    println!("✦ Permission needed to touch the wall.");
    println!("  Enter your password if asked — Bulwark does not store it.");
    // sudo itself sets SUDO_USER/UID/GID; no user-selectable state env is passed.
    let status = Command::new("sudo")
        .arg(&exe)
        .args(args)
        .status()
        .context("sudo")?;
    if status.success() {
        Ok(())
    } else {
        bail!("could not raise privileges (sudo failed or was cancelled)");
    }
}

fn write_user_state(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    paths::atomic_write(path, bytes, 0o600)?;
    paths::chown_invoking_user(path);
    Ok(())
}

/// Append text to a rotated log (ward.log). Same disk law as ports.jsonl:
/// hard cap + generations, because the house disk is nearly full and a
/// chatty timer must not eat it. No shell interpolation anywhere.
fn append_rotated(path: &std::path::Path, text: &str) -> Result<()> {
    let ret = crate::watch::Retention {
        max_bytes: 8 * 1024 * 1024,
        keep: 2,
    };
    crate::watch::rotate_if_needed_ret(path, &ret);

    let mut bytes = match std::fs::read(path) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    bytes.extend_from_slice(text.as_bytes());
    write_user_state(path, &bytes)
}

fn confirm_policy_persist() -> Result<()> {
    let pending = paths::pending_policy_path();
    let text = if pending.is_file() {
        fs::read_to_string(&pending)?
    } else if paths::policy_path().is_file() {
        fs::read_to_string(paths::policy_path())?
    } else if paths::confirmed_policy_path().is_file() {
        fs::read_to_string(paths::confirmed_policy_path())?
    } else {
        bail!("nothing to confirm — raise Aegis first (bulwark aegis apply desktop)");
    };
    write_user_state(&paths::confirmed_policy_path(), text.as_bytes())?;
    if paths::euid_root() {
        paths::ensure_dir_nofollow(paths::system_state_dir().as_path())?;
        paths::atomic_write(
            &paths::system_confirmed_policy_path(),
            text.as_bytes(),
            0o640,
        )?;
    }
    Ok(())
}

fn cmd_aegis_restore() -> Result<()> {
    let _ = paths::ensure_dirs()?;
    let candidates = [
        paths::system_confirmed_policy_path(),
        paths::confirmed_policy_path(),
    ];
    let mut text = None;
    for p in &candidates {
        if p.is_file() {
            text = Some(fs::read_to_string(p)?);
            break;
        }
    }
    let text = text.ok_or_else(|| {
        anyhow::anyhow!("no confirmed policy — raise Aegis and confirm first")
    })?;
    let res = aegis::apply_policy_text(&text, &paths::aegis_snapshot_path())
        .context("aegis restore failed")?;
    write_user_state(&paths::policy_path(), text.as_bytes())?;
    write_user_state(&paths::confirmed_policy_path(), text.as_bytes())?;
    if paths::euid_root() {
        paths::ensure_dir_nofollow(paths::system_state_dir().as_path())?;
        paths::atomic_write(
            &paths::system_confirmed_policy_path(),
            text.as_bytes(),
            0o640,
        )?;
    }
    println!("✦ Aegis restored — {}", res.message);
    Ok(())
}

fn trusted_deadman_marker(marker: &Path) -> Result<PathBuf> {
    if !marker.is_absolute() {
        bail!("deadman confirm path must be absolute")
    }
    if marker.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("deadman confirm path must not contain ..")
    }
    let home = paths::invoking_home();
    marker
        .strip_prefix(&home)
        .map(|_| marker.to_path_buf())
        .map_err(|_| anyhow::anyhow!("deadman confirm path must be under the invoking user's home"))
}

/// Detached deadman watcher: runs `bulwark aegis undo` with the deadline in
/// the environment. Exactly one caller spawns it per apply.
fn deadman_spawn(secs: u64, marker: PathBuf) -> Result<()> {
    let exe = trusted_engine_path()
        .context("trusted engine missing or unsafe: detached deadman refused")?;
    // Use a background shell-less approach: spawn ourselves with env
    let mut child = Command::new(exe);
    child
        .args(["aegis", "undo", "--table", "bulwark"])
        .env("BULWARK_DEADMAN", secs.to_string())
        .env("BULWARK_CONFIRM_PATH", marker)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // detach
    child.spawn()?;
    Ok(())
}

fn cmd_router(action: RouterCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    match action {
        RouterCmd::Sync => {
            // Kernel NAT rules need root — ask for a password via sudo
            // (never stored).
            if !paths::euid_root() {
                return elevate_and_reexec(&["router", "sync"]);
            }
            let res = router::router_sync()?;
            println!("✦ {}", res.message);
            if res.ip_forward_changed {
                println!("  ip_forward turned on (packets may move between faces)");
            }
            println!("  table:    {} (face {})", res.table, res.wan_iface);
            print!("{}", res.ruleset);
            println!("  (running sync again is safe — same end state)");
            Ok(())
        }
        RouterCmd::Status => {
            let report = router::router_status()?;
            for line in words::router_lines(&report) {
                println!("{line}");
            }
            Ok(())
        }
        RouterCmd::Check => {
            let probe = router::router_check()?;
            for line in words::speaker_lines(&probe) {
                println!("{line}");
            }
            Ok(())
        }
        RouterCmd::Weave { iface, net } => {
            if !paths::euid_root() {
                return elevate_and_reexec(&["router", "weave", "--iface", &iface, "--net", &net]);
            }
            let res = router::router_weave(&iface, &net)?;
            println!("✦ {}", res.message);
            if res.ip_forward_changed {
                println!("  ip_forward turned on (packets may move between faces)");
            }
            if !res.wan_iface.is_empty() {
                println!("  table:    {} (face {})", res.table, res.wan_iface);
                print!("{}", res.ruleset);
            }
            Ok(())
        }
        RouterCmd::Unweave { net } => {
            if !paths::euid_root() {
                return elevate_and_reexec(&["router", "unweave", "--net", &net]);
            }
            let res = router::router_unweave(&net)?;
            println!("✦ {}", res.message);
            if !res.wan_iface.is_empty() {
                println!("  table:    {} (face {})", res.table, res.wan_iface);
                print!("{}", res.ruleset);
            }
            Ok(())
        }
    }
}

fn cmd_purity(action: PurityCmd) -> Result<()> {
    let _ = paths::ensure_dirs()?;
    match action {
        PurityCmd::Baseline => {
            let roots = purity::default_roots();
            println!("✦ building purity baseline over {} root(s)…", roots.len());
            let (bl, errors) = purity::build_baseline(&roots);
            purity::save_baseline(&paths::purity_baseline_path(), &bl)?;
            println!(
                "✦ baseline saved ({} files) → {}",
                bl.files.len(),
                paths::purity_baseline_path().display()
            );
            if !errors.is_empty() {
                println!("  ({} path errors skipped)", errors.len());
            }
            Ok(())
        }
        PurityCmd::Check => {
            let path = paths::purity_baseline_path();
            if !path.is_file() {
                bail!("no baseline — run: bulwark purity baseline");
            }
            let bl = purity::load_baseline(&path)?;
            let f = purity::check(&bl);
            print!("{}", purity::format_findings(&f));
            if f.is_empty() {
                Ok(())
            } else {
                bail!("{} purity finding(s)", f.len());
            }
        }
    }
}

fn cmd_install(system: bool) -> Result<()> {
    let d = paths::ensure_dirs()?;
    println!("✦ bulwark data → {}", d.display());

    if system {
        if !paths::euid_root() {
            return elevate_and_reexec(&["install", "--system"]);
        }
        return cmd_install_system();
    }

    let unit_dir = dirs_user_unit()?;
    paths::ensure_dir_nofollow(&unit_dir)?;
    let exe = paths::systemd_escape_path(&std::env::current_exe()?)?;
    let service = format!(
        r#"[Unit]
Description=Bulwark Sentinel (faeOS host watch — does not raise Aegis)
After=default.target

[Service]
Type=oneshot
ExecStart={exe} sentinel
# the binary rotates logs/ward.log itself (no shell, no unbounded redirect)
ExecStartPost={exe} ward-log

[Install]
WantedBy=default.target
"#
    );
    let timer = r#"[Unit]
Description=Bulwark Sentinel timer

[Timer]
OnBootSec=2m
OnUnitActiveSec=15m
Persistent=true

[Install]
WantedBy=timers.target
"#;
    paths::atomic_write(&unit_dir.join("bulwark-sentinel.service"), service.as_bytes(), 0o600)?;
    paths::atomic_write(&unit_dir.join("bulwark-sentinel.timer"), timer.as_bytes(), 0o600)?;
    // Watch: continuous port activity journal (user session lifetime).
    let watch_service = format!(
        r#"[Unit]
Description=Bulwark Watch — continuous port activity log (windows open/close, who + when)
After=default.target

[Service]
Type=simple
ExecStart={exe} watch --interval 5
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
"#
    );
    paths::atomic_write(&unit_dir.join("bulwark-watch.service"), watch_service.as_bytes(), 0o600)?;
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let _ = Command::new("systemctl")
        .args(["--user", "enable", "--now", "bulwark-sentinel.timer"])
        .status();
    let _ = Command::new("systemctl")
        .args(["--user", "enable", "--now", "bulwark-watch.service"])
        .status();
    println!("✦ user timer bulwark-sentinel.timer installed (watch only)");
    println!("✦ user service bulwark-watch.service installed (port journal → logs/ports.jsonl, hard-capped)");
    println!("✦ next: Purity photo — bulwark purity baseline");
    println!("✦ next: Raise Aegis — sudo bulwark aegis apply desktop && bulwark aegis confirm");
    println!("✦ then:  sudo bulwark install --system   # keep wall after reboot");
    Ok(())
}

fn cmd_install_system() -> Result<()> {
    // Plant engine where the system unit can find it (not under $HOME).
    let lib = PathBuf::from("/usr/local/lib/faeos");
    paths::ensure_dir_nofollow(&lib)?;
    let dest = lib.join("bulwark");
    let src = trusted_engine_path()
        .context("system install requires the trusted /usr/local/lib/faeos/bulwark engine")?;
    if src != dest {
        fs::copy(&src, &dest)?;
    }
    // make executable + sudo-visible name (sudo PATH has /usr/local/bin, not ~/bin)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&dest)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&dest, perms)?;
        let link = PathBuf::from("/usr/local/bin/bulwark");
        let _ = fs::remove_file(&link);
        // Prefer hard copy of engine so `sudo bulwark` works even if launcher missing
        let _ = fs::copy(&dest, &link);
        let mut lp = fs::metadata(&link)?.permissions();
        lp.set_mode(0o755);
        fs::set_permissions(&link, lp)?;
    }

    let sys = paths::system_state_dir();
    paths::ensure_dir_nofollow(&sys)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sys, fs::Permissions::from_mode(0o700))?;
    }
    // Prefer already-confirmed user policy
    let user_confirmed = paths::confirmed_policy_path();
    if user_confirmed.is_file() {
        let text = fs::read_to_string(&user_confirmed)?;
        aegis::parse_policy(&text).context("confirmed policy is invalid")?;
        paths::atomic_write(&paths::system_confirmed_policy_path(), text.as_bytes(), 0o640)?;
        println!(
            "✦ planted confirmed policy → {}",
            paths::system_confirmed_policy_path().display()
        );
    } else if !paths::system_confirmed_policy_path().is_file() {
        println!("✦ warn: no confirmed policy yet — raise Aegis + confirm, then re-run install --system");
    }

    let exe = paths::systemd_escape_path(&dest)?;
    let unit_dir = PathBuf::from("/etc/systemd/system");
    let aegis_unit = format!(
        r#"[Unit]
Description=Bulwark Aegis — restore front-door lock
DefaultDependencies=no
After=network-pre.target nftables.service
Wants=network-pre.target
Before=network.target multi-user.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={exe} aegis restore
# Failure must be visible in journal; do not soft-hide
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#
    );
    paths::ensure_dir_nofollow(&unit_dir)?;
    let unit_path = unit_dir.join("bulwark-aegis.service");
    paths::atomic_write(&unit_path, aegis_unit.as_bytes(), 0o644)?;
    let _ = Command::new("systemctl").args(["daemon-reload"]).status();
    let st = Command::new("systemctl")
        .args(["enable", "--now", "bulwark-aegis.service"])
        .status()
        .context("systemctl enable bulwark-aegis")?;
    if !st.success() {
        bail!("could not enable bulwark-aegis.service (see systemctl status)");
    }
    println!("✦ system unit bulwark-aegis.service enabled (wall restores on boot)");
    println!("✦ engine → {exe}");
    Ok(())
}

fn cmd_uninstall(purge: bool) -> Result<()> {
    let unit_dir = dirs_user_unit()?;
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "bulwark-sentinel.timer"])
        .status();
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "bulwark-watch.service"])
        .status();
    let _ = fs::remove_file(unit_dir.join("bulwark-sentinel.timer"));
    let _ = fs::remove_file(unit_dir.join("bulwark-sentinel.service"));
    let _ = fs::remove_file(unit_dir.join("bulwark-watch.service"));
    if paths::euid_root() {
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "bulwark-aegis.service"])
            .status();
        let _ = fs::remove_file("/etc/systemd/system/bulwark-aegis.service");
        let _ = Command::new("systemctl").args(["daemon-reload"]).status();
        let _ = fs::remove_file(paths::system_confirmed_policy_path());
    } else {
        println!("✦ tip: sudo bulwark uninstall  — also clears boot restore unit");
    }
    // flush firewall table best-effort
    let _ = aegis::flush_bulwark("bulwark", aegis::policy::Family::Inet);
    let _ = fs::remove_file(paths::confirmed_policy_path());
    let _ = fs::remove_file(paths::pending_policy_path());
    if purge {
        let d = paths::data_dir();
        let _ = fs::remove_dir_all(&d);
        println!("✦ purged {}", d.display());
    }
    println!("✦ bulwark uninstall done");
    Ok(())
}

fn dirs_user_unit() -> Result<PathBuf> {
    let home = std::env::var("HOME").context("HOME")?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn missing_trusted_engine_is_refused_without_current_exe_fallback() {
        let missing = std::env::temp_dir().join(format!("bulwark-missing-engine-{}", std::process::id()));
        assert!(trusted_engine_path_from(&missing).is_none());
    }

    #[test]
    fn engine_trust_requires_root_owner_and_tight_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("bulwark-trust-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("engine");
        fs::write(&p, b"#!/bin/sh\n").unwrap();

        // root-owned 0755: trustworthy shape
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        let md = fs::metadata(&p).unwrap();
        // uid is ours, not root's, in the test env — so it must be refused
        assert!(
            !engine_metadata_is_trustworthy(&md),
            "user-owned engine must never be trusted for sudo"
        );

        // group-writable root file: refused (mode has group-write bit)
        fs::set_permissions(&p, fs::Permissions::from_mode(0o775)).unwrap();
        let md = fs::metadata(&p).unwrap();
        assert!(
            !engine_metadata_is_trustworthy(&md),
            "group-writable engine must be refused"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
