//! Everyday Bulwark TUI — fixed layout + arrow-key menu navigation.
//! Themed names kept; plain one-liners; digit shortcuts still work.

use crate::paths;
use crate::procs;
use crate::purity;
use crate::sentinel;
use crate::tutorial;
use crate::ward;
use crate::watch;
use crate::words::{self, Posture};
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub const PINK: &str = "\x1b[38;5;175m";
pub const DIM: &str = "\x1b[38;5;245m";
pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
const OK: &str = "\x1b[38;5;78m";
const WARN: &str = "\x1b[38;5;214m";
const REV: &str = "\x1b[7m";
const SGR0: &str = "\x1b[27m";

/// Home menu entries (arrow-selected).
const HOME_MENU: &[&str] = &[
    "1  Purity photo — remember important files",
    "2  Ward report — search for sneaky stuff",
    "3  Sentinel — see open windows",
    "4  Raise Aegis — lock the front door (may need password)",
    "5  Release Aegis — open the front door / undo",
    "6  Keep watching (install helper)",
    "7  Tour — short tutorial",
    "8  Ports — open or close a window (may need password)",
    "9  Vault — decoy doors & tripwires",
    "P  Processes — every running program (K = stop)",
    "W  Windows — opened windows (K = stop its program)",
    "?  Help",
];

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Home,
    Help,
    Purity,
    Ward,
    Vault,
    Sentinel,
    Ports,
    Processes,
    Windows,
    AegisOnConfirm,
    AegisOffConfirm,
    AegisDeadman,
    Message,
}

pub fn run() -> Result<()> {
    let _ = paths::ensure_dirs();
    let mut term = Term::new()?;

    if !words::tutorial_done() {
        if !tutorial::run_tour(&mut term)? {
            term.restore()?;
            return Ok(());
        }
    }

    // Full scans (ward hunt, purity re-hash, /proc walks) are expensive —
    // run them at most every REFRESH seconds, not on every keystroke.
    let mut cache = ScanCache::new();

    let mut screen = Screen::Home;
    let mut sel: usize = 0; // home menu selection
    let mut flash = String::new();
    let mut msg_lines: Vec<String> = Vec::new();
    // detail list selection (ward/sentinel scroll)
    let mut list_sel: usize = 0;
    let mut list_scroll: usize = 0;
    // Processes/Windows selection is pid-stable: the live lists mutate
    // between scans, so a row index alone makes the highlight skip.
    let mut sel_pid: Option<u32> = None;
    // ward remediation: (pid, kind) awaiting y/n confirmation
    let mut confirm_kill: Option<(u32, String)> = None;

    loop {
        // Processes/Windows lists mutate between scans. The selection is
        // stored as a pid so the highlight stays on the same process when
        // rows appear or disappear; list_sel/scroll are derived from it.
        // Home resets it so each entry starts with a fresh selection.
        match screen {
            Screen::Processes => {
                let procs = cache.processes();
                derive_selection(&procs, |p| p.pid, &mut list_sel, &mut list_scroll, &mut sel_pid);
            }
            Screen::Windows => {
                let wins = cache.windows().unwrap_or_default();
                derive_selection(&wins, |w| w.pid, &mut list_sel, &mut list_scroll, &mut sel_pid);
            }
            Screen::Home => sel_pid = None,
            _ => {}
        }
        let frame = match screen {
            Screen::Home => {
                let posture = cache.posture();
                draw_home(&posture, sel, &flash)
            }
            Screen::Help => {
                let lines = words::help_lines();
                page(
                    "Bulwark ✦ help",
                    "keeps this computer safe",
                    &lines,
                    "b / esc back · q leave",
                )
            }
            Screen::Purity => draw_purity(&mut cache, sel, &flash),
            Screen::Ward => draw_ward(&mut cache, list_sel, list_scroll, &flash, &confirm_kill),
            Screen::Vault => draw_vault(),
            Screen::Sentinel => draw_sentinel(&mut cache, list_sel, list_scroll),
            Screen::Ports => draw_ports(&mut cache, list_sel, list_scroll, &flash),
            Screen::Processes => {
                draw_processes(&mut cache, list_sel, list_scroll, &flash, &confirm_kill)
            }
            Screen::Windows => {
                draw_windows(&mut cache, list_sel, list_scroll, &flash, &confirm_kill)
            }
            Screen::AegisOnConfirm => page(
                "Bulwark ✦ Aegis",
                "front-door lock (who can knock)",
                &[
                    "Turn the front-door lock ON?".into(),
                    "".into(),
                    "This blocks strangers on the network.".into(),
                    "We can undo later (menu 5).".into(),
                    "You may need a grown-up password.".into(),
                    "".into(),
                    menu_line(0, sel.min(1), "y  yes, lock the door"),
                    menu_line(1, sel.min(1), "n  no, go back"),
                ],
                "↑↓ · enter · y/n · esc back",
            ),
            Screen::AegisOffConfirm => page(
                "Bulwark ✦ Aegis",
                "front-door lock (who can knock)",
                &[
                    "Turn the front-door lock OFF?".into(),
                    "".into(),
                    "Strangers could knock again.".into(),
                    "".into(),
                    menu_line(0, sel.min(1), "y  yes, unlock"),
                    menu_line(1, sel.min(1), "n  no, go back"),
                ],
                "↑↓ · enter · y/n · esc back",
            ),
            Screen::AegisDeadman => page(
                "Bulwark ✦ Aegis",
                "front-door lock (who can knock)",
                &[
                    "Aegis is testing the lock.".into(),
                    "".into(),
                    "If everything still works, keep it.".into(),
                    "If something broke, wait — I undo by myself.".into(),
                    "".into(),
                    menu_line(0, sel.min(1), "y  keep the lock"),
                    menu_line(1, sel.min(1), "b  back home (timer still runs)"),
                ],
                "↑↓ · enter · y keep · b home",
            ),
            Screen::Message => page(
                "Bulwark ✦ note",
                "keeps this computer safe",
                &msg_lines,
                "enter / b back home · q leave",
            ),
        };
        term.draw(&frame)?;
        flash.clear();

        let key = term.read_key()?;
        match screen {
            Screen::Home => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                // bare Esc does not quit home (avoids CSI mis-parse exiting the app)
                Key::Esc => flash = "Press q to leave · ↑↓ to move".into(),
                Key::Up | Key::Char('k') => {
                    sel = sel.saturating_sub(1);
                }
                Key::Down | Key::Char('j') => {
                    if sel + 1 < HOME_MENU.len() {
                        sel += 1;
                    }
                }
                Key::Home => sel = 0,
                Key::End => sel = HOME_MENU.len().saturating_sub(1),
                Key::Enter | Key::Right => {
                    activate_home(sel, &mut screen, &mut flash, &mut msg_lines, &mut term)?;
                    if screen != Screen::Home {
                        list_sel = 0;
                        list_scroll = 0;
                        if matches!(
                            screen,
                            Screen::AegisOnConfirm
                                | Screen::AegisOffConfirm
                                | Screen::AegisDeadman
                                | Screen::Purity
                        ) {
                            sel = 0;
                        }
                    }
                }
                Key::Char(c @ '1'..='9') => {
                    let i = (c as u8 - b'1') as usize;
                    sel = i;
                    activate_home(i, &mut screen, &mut flash, &mut msg_lines, &mut term)?;
                    list_sel = 0;
                    list_scroll = 0;
                    if matches!(
                        screen,
                        Screen::AegisOnConfirm | Screen::AegisOffConfirm | Screen::Purity
                    ) {
                        sel = 0;
                    }
                }
                Key::Char('?') | Key::Char('h') => {
                    screen = Screen::Help;
                }
                Key::Char('p') => {
                    sel = 9;
                    activate_home(9, &mut screen, &mut flash, &mut msg_lines, &mut term)?;
                    list_sel = 0;
                    list_scroll = 0;
                }
                Key::Char('w') => {
                    sel = 10;
                    activate_home(10, &mut screen, &mut flash, &mut msg_lines, &mut term)?;
                    list_sel = 0;
                    list_scroll = 0;
                }
                Key::Char('r') => flash = "Refreshed.".into(),
                _ => {}
            },
            Screen::Help | Screen::Message => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('b') | Key::Enter | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                }
                _ => {}
            },
            Screen::Purity => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('b') | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                }
                Key::Up | Key::Char('k') => sel = 0,
                Key::Down | Key::Char('j') => sel = 1,
                Key::Char('1') | Key::Char('p') => {
                    sel = 0;
                    flash = match take_photo() {
                        Ok(n) => {
                            cache.invalidate_purity();
                            format!("Purity photo saved ({n} files).")
                        }
                        Err(e) => format!("Could not take photo: {e}"),
                    };
                }
                Key::Char('2') | Key::Char('c') => {
                    sel = 1;
                    flash = compare_photo();
                }
                Key::Enter | Key::Right => {
                    if sel == 0 {
                        flash = match take_photo() {
                            Ok(n) => {
                                cache.invalidate_purity();
                                format!("Purity photo saved ({n} files).")
                            }
                            Err(e) => format!("Could not take photo: {e}"),
                        };
                    } else {
                        flash = compare_photo();
                    }
                }
                _ => {}
            },
            Screen::Ward => {
                let n = cache.ward().len().max(1);
                match key {
                    Key::Char('q') | Key::Ctrl('c') => break,
                    Key::Esc | Key::Char('b') | Key::Left => {
                        if confirm_kill.take().is_none() {
                            screen = Screen::Home;
                            sel = 0;
                        }
                    }
                    Key::Up | Key::Char('k') if confirm_kill.is_none() => {
                        list_sel = list_sel.saturating_sub(1);
                        if list_sel < list_scroll {
                            list_scroll = list_sel;
                        }
                    }
                    Key::Down | Key::Char('j') if confirm_kill.is_none() => {
                        if list_sel + 1 < n {
                            list_sel += 1;
                        }
                        let vis = 10usize;
                        if list_sel >= list_scroll + vis {
                            list_scroll = list_sel + 1 - vis;
                        }
                    }
                    Key::Char('1') | Key::Char('w') | Key::Enter if confirm_kill.is_none() => {
                        flash = "Ward searched again.".into();
                        list_sel = 0;
                        list_scroll = 0;
                        confirm_kill = None;
                        cache.invalidate_ward();
                    }
                    Key::Char('K') if confirm_kill.is_none() => {
                        match cache.ward().get(list_sel).and_then(|f| f.pid.clone()) {
                            Some(pid) => {
                                confirm_kill = Some((pid, "stop".into()));
                            }
                            None => {
                                flash =
                                    "This finding has no live process — nothing to stop.".into();
                            }
                        }
                    }
                    Key::Char('y') => {
                        if let Some((pid, _)) = confirm_kill.take() {
                            let euid = unsafe { libc::geteuid() };
                            if ward::proc_uid(pid) == Some(euid) {
                                match ward::kill_process(pid) {
                                    Ok(report) => {
                                        flash = format!("Stopped. {report}");
                                        cache.invalidate_ward();
                                        list_sel = 0;
                                        list_scroll = 0;
                                    }
                                    Err(e) => flash = format!("Could not stop pid {pid}: {e}"),
                                }
                            } else {
                                flash = format!(
                                    "pid {pid} belongs to another user — run: sudo bulwark ward-kill {pid}"
                                );
                            }
                        }
                    }
                    _ => {
                        // any other key cancels a pending confirmation
                        confirm_kill = None;
                    }
                }
            }
            Screen::Sentinel => {
                let n = cache.sentinel().len().max(1);
                match key {
                    Key::Char('q') | Key::Ctrl('c') => break,
                    Key::Esc | Key::Char('b') | Key::Left => {
                        screen = Screen::Home;
                        sel = 0;
                    }
                    Key::Up | Key::Char('k') => {
                        list_sel = list_sel.saturating_sub(1);
                        if list_sel < list_scroll {
                            list_scroll = list_sel;
                        }
                    }
                    Key::Down | Key::Char('j') => {
                        if list_sel + 1 < n {
                            list_sel += 1;
                        }
                        let vis = 12usize;
                        if list_sel >= list_scroll + vis {
                            list_scroll = list_sel + 1 - vis;
                        }
                    }
                    _ => {}
                }
            }
            Screen::Ports => {
                let listeners = cache.listeners();
                let n = listeners.len().max(1);
                match key {
                    Key::Char('q') | Key::Ctrl('c') => break,
                    Key::Esc | Key::Char('b') | Key::Left => {
                        screen = Screen::Home;
                        sel = 0;
                    }
                    Key::Up | Key::Char('k') => {
                        list_sel = list_sel.saturating_sub(1);
                        if list_sel < list_scroll {
                            list_scroll = list_sel;
                        }
                    }
                    Key::Down | Key::Char('j') => {
                        if list_sel + 1 < n {
                            list_sel += 1;
                        }
                        let vis = 10usize;
                        if list_sel >= list_scroll + vis {
                            list_scroll = list_sel + 1 - vis;
                        }
                    }
                    Key::Char('o') | Key::Char('x') => {
                        let open = key == Key::Char('o');
                        if let Some(l) = listeners.get(list_sel) {
                            flash = run_port_change(open, l);
                            cache.invalidate_listeners();
                        } else {
                            flash = "Nothing selected.".into();
                        }
                    }
                    Key::Enter | Key::Char('l') => {
                        msg_lines = vec!["Port journal — newest last".into(), String::new()]
                            .into_iter()
                            .chain(watch::tail_lines(12))
                            .collect();
                        screen = Screen::Message;
                    }
                    _ => {}
                }
            }
            Screen::Processes => {
                let procs = cache.processes();
                match key {
                    Key::Char('q') | Key::Ctrl('c') => break,
                    Key::Esc | Key::Char('b') | Key::Left => {
                        if confirm_kill.take().is_none() {
                            screen = Screen::Home;
                            sel = 0;
                        }
                    }
                    Key::Up | Key::Char('k') if confirm_kill.is_none() => {
                        move_selection(&procs, |p| p.pid, -1, &mut sel_pid);
                    }
                    Key::Down | Key::Char('j') if confirm_kill.is_none() => {
                        move_selection(&procs, |p| p.pid, 1, &mut sel_pid);
                    }
                    Key::Char('K') | Key::Char('y') => {
                        let sel = sel_pid
                            .filter(|pid| procs.iter().any(|p| p.pid == *pid))
                            .or_else(|| procs.get(list_sel).map(|p| p.pid));
                        let label = sel
                            .and_then(|pid| procs.iter().find(|p| p.pid == pid))
                            .map(|p| p.comm.clone())
                            .unwrap_or_default();
                        let consumed = handle_kill_keys(
                            &key,
                            sel,
                            label,
                            &mut confirm_kill,
                            &mut cache,
                            &mut list_sel,
                            &mut list_scroll,
                            &mut flash,
                        );
                        if !consumed {
                            confirm_kill = None;
                        }
                    }
                    _ => confirm_kill = None,
                }
            }
            Screen::Windows => {
                let wins = cache.windows().unwrap_or_default();
                match key {
                    Key::Char('q') | Key::Ctrl('c') => break,
                    Key::Esc | Key::Char('b') | Key::Left => {
                        if confirm_kill.take().is_none() {
                            screen = Screen::Home;
                            sel = 0;
                        }
                    }
                    Key::Up | Key::Char('k') if confirm_kill.is_none() => {
                        move_selection(&wins, |w| w.pid, -1, &mut sel_pid);
                    }
                    Key::Down | Key::Char('j') if confirm_kill.is_none() => {
                        move_selection(&wins, |w| w.pid, 1, &mut sel_pid);
                    }
                    Key::Char('K') | Key::Char('y') => {
                        let sel = sel_pid
                            .filter(|pid| wins.iter().any(|w| w.pid == *pid))
                            .or_else(|| wins.get(list_sel).map(|w| w.pid));
                        let label = sel
                            .and_then(|pid| wins.iter().find(|w| w.pid == pid))
                            .map(|w| w.title.clone())
                            .unwrap_or_default();
                        let consumed = handle_kill_keys(
                            &key,
                            sel,
                            label,
                            &mut confirm_kill,
                            &mut cache,
                            &mut list_sel,
                            &mut list_scroll,
                            &mut flash,
                        );
                        if !consumed {
                            confirm_kill = None;
                        }
                    }
                    _ => confirm_kill = None,
                }
            }
            Screen::AegisOnConfirm => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('n') | Key::Char('N') | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                    flash = "OK — nothing changed.".into();
                }
                Key::Up | Key::Down | Key::Char('j') | Key::Char('k') => {
                    sel = if sel == 0 { 1 } else { 0 };
                }
                Key::Char('y') | Key::Char('Y') => {
                    sel = 0;
                    match run_aegis_apply() {
                        Ok(msg) => {
                            flash = msg;
                            screen = Screen::AegisDeadman;
                            sel = 0;
                        }
                        Err(e) => {
                            msg_lines = vec![
                                "Aegis could not lock the door.".into(),
                                "".into(),
                                e.to_string(),
                                "".into(),
                                "Try with a grown-up password:".into(),
                                "  sudo bulwark aegis apply desktop".into(),
                                "  bulwark aegis confirm".into(),
                            ];
                            screen = Screen::Message;
                        }
                    }
                }
                Key::Enter | Key::Right => {
                    if sel == 0 {
                        // yes
                        match run_aegis_apply() {
                            Ok(msg) => {
                                flash = msg;
                                screen = Screen::AegisDeadman;
                                sel = 0;
                            }
                            Err(e) => {
                                msg_lines = vec![
                                    "Aegis could not lock the door.".into(),
                                    e.to_string(),
                                    "Try: sudo bulwark aegis apply desktop".into(),
                                ];
                                screen = Screen::Message;
                            }
                        }
                    } else {
                        screen = Screen::Home;
                        sel = 0;
                        flash = "OK — nothing changed.".into();
                    }
                }
                _ => {}
            },
            Screen::AegisOffConfirm => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('n') | Key::Char('N') | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                    flash = "OK — nothing changed.".into();
                }
                Key::Up | Key::Down | Key::Char('j') | Key::Char('k') => {
                    sel = if sel == 0 { 1 } else { 0 };
                }
                Key::Char('y') | Key::Char('Y') => {
                    match run_aegis_undo() {
                        Ok(m) => {
                            msg_lines = vec![m, "".into(), "Front door lock is OFF.".into()];
                            screen = Screen::Message;
                        }
                        Err(e) => {
                            msg_lines = vec![
                                "Could not unlock.".into(),
                                e.to_string(),
                                "Try: sudo bulwark aegis undo".into(),
                            ];
                            screen = Screen::Message;
                        }
                    }
                }
                Key::Enter | Key::Right => {
                    if sel == 0 {
                        match run_aegis_undo() {
                            Ok(m) => {
                                msg_lines = vec![m, "".into(), "Front door lock is OFF.".into()];
                                screen = Screen::Message;
                            }
                            Err(e) => {
                                msg_lines =
                                    vec!["Could not unlock.".into(), e.to_string()];
                                screen = Screen::Message;
                            }
                        }
                    } else {
                        screen = Screen::Home;
                        sel = 0;
                    }
                }
                _ => {}
            },
            Screen::Vault => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('b') | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                }
                Key::Char('i') => match crate::vault::init(false) {
                    Ok(msg) => flash = msg,
                    Err(e) => flash = format!("vault init failed: {e}"),
                },
                _ => {}
            },
            Screen::AegisDeadman => match key {
                Key::Char('q') | Key::Ctrl('c') => break,
                Key::Esc | Key::Char('b') | Key::Left => {
                    screen = Screen::Home;
                    sel = 0;
                }
                Key::Up | Key::Down | Key::Char('j') | Key::Char('k') => {
                    sel = if sel == 0 { 1 } else { 0 };
                }
                Key::Char('y') | Key::Char('Y') => {
                    keep_aegis();
                    msg_lines = vec![
                        "Aegis lock KEPT. Nice!".into(),
                        "".into(),
                        "Front-door lock stays ON.".into(),
                    ];
                    screen = Screen::Message;
                }
                Key::Enter | Key::Right => {
                    if sel == 0 {
                        keep_aegis();
                        msg_lines = vec![
                            "Aegis lock KEPT. Nice!".into(),
                            "".into(),
                            "Front-door lock stays ON.".into(),
                        ];
                        screen = Screen::Message;
                    } else {
                        screen = Screen::Home;
                        sel = 0;
                    }
                }
                _ => {}
            },
        }
    }
    term.restore()?;
    Ok(())
}

fn activate_home(
    i: usize,
    screen: &mut Screen,
    flash: &mut String,
    msg_lines: &mut Vec<String>,
    term: &mut Term,
) -> Result<()> {
    match i {
        0 => *screen = Screen::Purity,
        1 => *screen = Screen::Ward,
        2 => *screen = Screen::Sentinel,
        3 => *screen = Screen::AegisOnConfirm,
        4 => *screen = Screen::AegisOffConfirm,
        5 => {
            *msg_lines = run_install_msg();
            *screen = Screen::Message;
        }
        6 => {
            if !tutorial::run_tour(term)? {
                // user quit app from tour
                term.restore()?;
                std::process::exit(0);
            }
            *flash = "Tour finished — try 1 for a Purity photo.".into();
        }
        7 => *screen = Screen::Ports,
        8 => *screen = Screen::Vault,
        9 => *screen = Screen::Processes,
        10 => *screen = Screen::Windows,
        11 => *screen = Screen::Help,
        _ => {}
    }
    Ok(())
}

fn menu_line(idx: usize, sel: usize, text: &str) -> String {
    if idx == sel {
        format!("{REV}{PINK} ✦ {text} {SGR0}{RESET}")
    } else {
        format!("   {text}")
    }
}

fn keep_aegis() {
    // Write the confirm marker. The deadman watcher sees it and keeps the
    // rules; it never deletes the marker (a later apply/undo cleans it up).
    let marker = paths::data_dir().join("aegis").join("confirm.ok");
    let _ = paths::ensure_dirs();
    let _ = fs::write(&marker, b"ok\n");
}

// ── home / detail drawers ─────────────────────────────────────────────

fn draw_home(p: &Posture, sel: usize, flash: &str) -> String {
    // Compact status (always fit) + full menu (always fit).
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{}  ·  {}", p.mood.banner(), "How safe is this computer?"));
    lines.push(format!("  Aegis     {DIM}lock{RESET}     {}", p.aegis_line));
    lines.push(format!("  Purity    {DIM}photo{RESET}    {}", p.purity_line));
    lines.push(format!("  Ward      {DIM}search{RESET}   {}", p.ward_line));
    lines.push(format!("  Sentinel  {DIM}windows{RESET}  {}", p.sentinel_line));
    if p.vault_line.contains("TRIPWIRE") {
        lines.push(format!("{WARN}  Vault     {DIM}decoys{RESET}   {}{RESET}", p.vault_line));
    } else {
        lines.push(format!("  Vault     {DIM}decoys{RESET}   {}", p.vault_line));
    }
    if !flash.is_empty() {
        lines.push(format!("{OK}  {flash}{RESET}"));
    }
    lines.push("Choose (↑↓ · enter):".into());
    for (i, item) in HOME_MENU.iter().enumerate() {
        lines.push(menu_line(i, sel, item));
    }
    // Force enough rows: don't clip the menu — page() will size to content when short
    page_prefer_full(
        "Bulwark ✦ home",
        words::plain_name("Bulwark"),
        &lines,
        "↑↓ move · enter choose · 1-9 jump · ? help · q leave",
    )
}

/// Like page(), but if content is short enough for the terminal, show all of it
/// (never drop the bottom menu rows on the home screen).
fn page_prefer_full(title: &str, subtitle: &str, lines: &[String], runes: &str) -> String {
    let mut body = Vec::new();
    if !subtitle.is_empty() {
        body.push(format!("{DIM}{subtitle}{RESET}"));
    }
    body.extend(lines.iter().cloned());
    render_simple_prefer_full(title, &body, &[runes])
}

fn render_simple_prefer_full(title: &str, body: &[String], runes: &[&str]) -> String {
    let (cols, rows) = term_size();
    let width = (cols.saturating_sub(1)).clamp(44, 100);
    let rune_lines: Vec<String> = runes.iter().map(|s| (*s).to_string()).collect();
    let runes_h = 2 + rune_lines.len();
    let gap = 1;
    let main_chrome = 2;
    let avail = rows.saturating_sub(runes_h + gap + main_chrome).max(4);

    // Prefer showing the *end* of the body (menu) if we must clip — status can go first.
    let clipped: Vec<String> = if body.len() <= avail {
        body.to_vec()
    } else {
        // keep last `avail` lines so menu remains
        body[body.len() - avail..].to_vec()
    };

    let mut out = String::from("\x1b[H\x1b[2J\x1b[?7l");
    out.push_str(&box_frame(title, &clipped, width, true));
    out.push('\n');
    out.push_str(&box_frame("Runes", &rune_lines, width, true));
    out.push_str("\x1b[?7h");
    out
}

fn draw_purity(cache: &mut ScanCache, sel: usize, flash: &str) -> String {
    let mut lines = vec![
        "Purity — photo of important files".into(),
        "".into(),
        menu_line(0, sel, "1  Take a photo (remember good files)"),
        menu_line(1, sel, "2  Compare to the last photo"),
        "".into(),
    ];
    let (count, f) = cache.purity();
    if let Some(n) = count {
        lines.push(format!("Last photo: {n} files."));
        if f.is_empty() {
            lines.push(format!("{OK}Photo matches — nothing weird.{RESET}"));
        } else {
            lines.push(format!("{WARN}{} change(s):{RESET}", f.len()));
            for x in f.iter().take(8) {
                lines.push(format!("  · {}", words::purity_plain(x)));
            }
            if f.len() > 8 {
                lines.push(format!("  … and {} more", f.len() - 8));
            }
        }
    } else {
        lines.push("No photo yet. Choose 1 / enter.".into());
    }
    if !flash.is_empty() {
        lines.push(String::new());
        lines.push(format!("{OK}{flash}{RESET}"));
    }
    page(
        "Bulwark ✦ Purity",
        words::plain_name("Purity"),
        &lines,
        "↑↓ · enter · 1 photo · 2 compare · esc back",
    )
}

fn draw_ward(
    cache: &mut ScanCache,
    list_sel: usize,
    scroll: usize,
    flash: &str,
    confirm_kill: &Option<(u32, String)>,
) -> String {
    let findings = cache.ward();
    let mut lines = vec!["Ward — search for sneaky stuff".into(), "".into()];
    if findings.is_empty() {
        lines.push(format!("{OK}All clear! Nothing sneaky found.{RESET}"));
    } else {
        lines.push(format!(
            "Found {} thing(s):  (↑↓ scroll · K = stop the process)",
            findings.len()
        ));
        let vis = 10usize;
        let end = (scroll + vis).min(findings.len());
        for (i, f) in findings.iter().enumerate().skip(scroll).take(end - scroll) {
            let row = format!("  · {}", words::ward_plain(f));
            if i == list_sel {
                lines.push(format!("{REV}{row}{SGR0}"));
            } else {
                lines.push(row);
            }
        }
    }
    lines.push(String::new());
    if let Some((pid, _)) = confirm_kill {
        lines.push(format!(
            "{WARN}Stop pid {pid}? y = yes (SIGTERM → SIGKILL) · n = no{RESET}"
        ));
        lines.push(
            "  (a deleted exe is often benign — a package updated while it ran)".to_string(),
        );
    } else {
        lines.push("  enter  search again".into());
        lines.push("  K      stop the selected process (with confirm)".into());
    }
    lines.push("  esc    back home".into());
    if !flash.is_empty() {
        lines.push(String::new());
        lines.push(flash.to_string());
    }
    page(
        "Bulwark ✦ Ward",
        words::plain_name("Ward"),
        &lines,
        "↑↓ scroll · enter search · K stop · esc back",
    )
}

fn draw_vault() -> String {
    let mut lines = vec![
        "Vault — decoy doors & tripwires".into(),
        "Fake treasuries (ids · cards · medical) guarded by RSA-lookalike".into(),
        "keys that are used nowhere and grant nothing.".into(),
        "".into(),
    ];
    for l in crate::vault::status_lines() {
        if l.starts_with("tripwires:") && !l.contains("quiet") {
            lines.push(format!("{WARN}  {l}{RESET}"));
        } else {
            lines.push(format!("  {l}"));
        }
    }
    lines.push(String::new());
    lines.push("  The doors listen on 2121 (ids) · 8022 (cards) · 1337 (medical).".into());
    lines.push("  Any knock is journaled, alarmed, and turns the mood to CARE.".into());
    lines.push("  Each key hides behind an arcade game — win it to see the key:".into());
    lines.push("    tetris → ids · snake → cards · breakout → medical".into());
    lines.push("  Keep them open:".into());
    lines.push("    i      create / renew the decoy material".into());
    lines.push("    (shell) bulwark vault play tetris   — play locally".into());
    lines.push("    (shell) bulwark vault serve         — doors now".into());
    lines.push("    (shell) bulwark vault install       — keep them open always".into());
    lines.push(String::new());
    lines.push("  esc    back home".into());
    page(
        "Bulwark ✦ Vault",
        "decoy doors & tripwires",
        &lines,
        "i init · esc back",
    )
}

fn draw_sentinel(cache: &mut ScanCache, list_sel: usize, scroll: usize) -> String {
    let rows = cache.sentinel();
    let mut lines = vec![
        "Sentinel — open network windows".into(),
        "✦ = magic fae door on the whole network (bad). [only here] = safe.".into(),
        "".into(),
    ];
    let vis = 12usize;
    let end = (scroll + vis).min(rows.len());
    for (i, row) in rows.iter().enumerate().skip(scroll).take(end - scroll) {
        let line = format!("  {row}");
        if i == list_sel {
            lines.push(format!("{REV}{line}{SGR0}"));
        } else {
            lines.push(line);
        }
    }
    lines.push(String::new());
    lines.push("  esc  back home".into());
    page(
        "Bulwark ✦ Sentinel",
        words::plain_name("Sentinel"),
        &lines,
        "↑↓ scroll · esc back",
    )
}

fn draw_ports(cache: &mut ScanCache, list_sel: usize, scroll: usize, flash: &str) -> String {
    let listeners = cache.listeners();
    let mut lines = vec![
        "Ports — choose a window to open or close (every change lands in the journal)".into(),
        "o = open a port · x = close a port · l/enter = journal tail".into(),
        "".into(),
    ];
    if listeners.is_empty() {
        lines.push("No listening windows right now.".into());
    }
    let vis = 10usize;
    let end = (scroll + vis).min(listeners.len());
    for (i, l) in listeners.iter().enumerate().skip(scroll).take(end - scroll) {
        let face = words::bind_face_label(&l.local);
        let who = l.comm.as_deref().unwrap_or("?");
        let line = format!(
            "  {:<5} {:<22} {:<12} pid {:<6} {who}",
            l.proto, l.local, face,
            l.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
        );
        if i == list_sel {
            lines.push(format!("{REV}{line}{SGR0}"));
        } else {
            lines.push(line);
        }
    }
    lines.push(String::new());
    if !flash.is_empty() {
        lines.push(format!("{OK}{flash}{RESET}"));
    }
    lines.push(format!(
        "  journal: {}",
        paths::ports_log_path().display()
    ));
    page(
        "Bulwark ✦ Ports",
        words::plain_name("Ports"),
        &lines,
        "↑↓ select · o open · x close · l journal · esc back",
    )
}

/// Ask Aegis to open/close one port via the CLI (self-elevates; password is
/// sudo's business). The change — success or not — is journaled by the
/// command itself; the flash only mirrors what happened.
fn run_port_change(open: bool, l: &sentinel::Listener) -> String {
    let port = match l.local.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
        Some(p) => p.to_string(),
        None => return "Could not read the port from the window.".into(),
    };
    let verb = if open { "open" } else { "close" };
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bulwark"));
    let status = Command::new(&exe)
        .args(["aegis", "port", verb, &l.proto, &port])
        .status();
    match status {
        Ok(s) if s.success() => {
            format!("Port {verb} applied — {proto} {port}. Confirm to keep it.", proto = l.proto)
        }
        _ => format!(
            "Port {verb} did not go through — password cancelled, or no wall is raised yet."
        ),
    }
}

/// Derive the row index + scroll from the pid selection. If the selected
/// pid vanished (process exited / window closed), fall back to a clamped
/// index so the highlight never disappears or gets stuck out of bounds.
fn derive_selection<T>(
    items: &[T],
    pid_of: impl Fn(&T) -> u32,
    list_sel: &mut usize,
    list_scroll: &mut usize,
    sel_pid: &mut Option<u32>,
) {
    if items.is_empty() {
        *list_sel = 0;
        *list_scroll = 0;
        *sel_pid = None;
        return;
    }
    let idx = match *sel_pid {
        Some(pid) => items.iter().position(|it| pid_of(it) == pid),
        None => None,
    };
    let idx = idx.unwrap_or_else(|| (*list_sel).min(items.len() - 1));
    *list_sel = idx;
    *sel_pid = items.get(idx).map(|it| pid_of(it));
    if *list_sel < *list_scroll {
        *list_scroll = *list_sel;
    }
    let vis = 10usize;
    if *list_sel >= *list_scroll + vis {
        *list_scroll = *list_sel + 1 - vis;
    }
}

/// Move the pid selection by `dir` rows inside a live list, clamped at
/// both ends. Navigation works on the pid, so a rescan between keystrokes
/// cannot make the highlight skip rows.
fn move_selection<T>(
    items: &[T],
    pid_of: impl Fn(&T) -> u32,
    dir: isize,
    sel_pid: &mut Option<u32>,
) {
    if items.is_empty() {
        *sel_pid = None;
        return;
    }
    let cur = sel_pid.and_then(|pid| items.iter().position(|it| pid_of(it) == pid));
    let idx = match cur {
        Some(i) => (i as isize + dir).clamp(0, items.len() as isize - 1) as usize,
        None => 0,
    };
    *sel_pid = items.get(idx).map(|it| pid_of(it));
}

/// Shared K/y kill-confirmation for the Processes and Windows screens —
/// same own-uid check, SIGTERM→SIGKILL and journaling as the Ward screen,
/// plus the session-chain refusal inside ward::kill_process. `label`
/// names the row in the confirm prompt. Returns false when the key should
/// cancel a pending confirmation instead (the Ward screen's catch-all).
fn handle_kill_keys(
    key: &Key,
    pid: Option<u32>,
    label: String,
    confirm_kill: &mut Option<(u32, String)>,
    cache: &mut ScanCache,
    list_sel: &mut usize,
    list_scroll: &mut usize,
    flash: &mut String,
) -> bool {
    match key {
        Key::Char('K') if confirm_kill.is_none() => {
            match pid {
                Some(pid) => *confirm_kill = Some((pid, label)),
                None => *flash = "This row has no live process — nothing to stop.".into(),
            }
            true
        }
        Key::Char('y') => {
            if let Some((pid, _)) = confirm_kill.take() {
                let euid = unsafe { libc::geteuid() };
                if ward::proc_uid(pid) == Some(euid) {
                    match ward::kill_process(pid) {
                        Ok(report) => {
                            *flash = format!("Stopped. {report}");
                            cache.invalidate_processes();
                            cache.invalidate_windows();
                            *list_sel = 0;
                            *list_scroll = 0;
                        }
                        Err(e) => *flash = format!("Could not stop pid {pid}: {e}"),
                    }
                } else {
                    *flash = format!(
                        "pid {pid} belongs to another user — run: sudo bulwark ward-kill {pid}"
                    );
                }
            }
            true
        }
        _ => false,
    }
}

fn draw_processes(
    cache: &mut ScanCache,
    list_sel: usize,
    scroll: usize,
    flash: &str,
    confirm_kill: &Option<(u32, String)>,
) -> String {
    let procs = cache.processes();
    let me = std::process::id();
    let mut lines = vec!["Processes — every running program".into(), "".into()];
    if procs.is_empty() {
        lines.push("Could not read /proc — nothing listed.".into());
    } else {
        lines.push(format!(
            "  {:<6} {:<6} {:<2} {:<5} {:<18} {}",
            "PID", "PPID", "ST", "UID", "COMM", "EXE"
        ));
        let vis = 10usize;
        let end = (scroll + vis).min(procs.len());
        for (i, p) in procs.iter().enumerate().skip(scroll).take(end - scroll) {
            let tag = if p.pid == me { "  ← bulwark" } else { "" };
            let uid = p.uid.map(|u| u.to_string()).unwrap_or_else(|| "-".into());
            let line = format!(
                "  {:<6} {:<6} {:<2} {:<5} {:<18} {}{tag}",
                p.pid, p.ppid, p.state, uid, p.comm, p.exe
            );
            if i == list_sel {
                lines.push(format!("{REV}{line}{SGR0}"));
            } else {
                lines.push(line);
            }
        }
    }
    lines.push(String::new());
    if let Some((pid, label)) = confirm_kill {
        lines.push(format!(
            "{WARN}Stop pid {pid} ({label})? y = yes (SIGTERM → SIGKILL) · n = no{RESET}"
        ));
    } else {
        lines.push("  K      stop the selected process (with confirm)".into());
    }
    lines.push("  esc    back home".into());
    if !flash.is_empty() {
        lines.push(String::new());
        lines.push(flash.to_string());
    }
    page(
        "Bulwark ✦ Processes",
        "every running program",
        &lines,
        "↑↓ select · K stop · esc back",
    )
}

fn draw_windows(
    cache: &mut ScanCache,
    list_sel: usize,
    scroll: usize,
    flash: &str,
    confirm_kill: &Option<(u32, String)>,
) -> String {
    let wins = cache.windows();
    let mut lines = vec!["Windows — opened X windows".into(), "".into()];
    match &wins {
        Err(e) => {
            lines.push(format!("{WARN}{e}{RESET}"));
            lines.push("Install wmctrl to list windows — Processes view still works.".into());
        }
        Ok(list) if list.is_empty() => {
            lines.push("No opened windows right now.".into());
        }
        Ok(list) => {
            let vis = 10usize;
            let end = (scroll + vis).min(list.len());
            for (i, w) in list.iter().enumerate().skip(scroll).take(end - scroll) {
                let line = format!("  {:<12} pid {:<7} {:<18} {}", w.id, w.pid, w.class, w.title);
                if i == list_sel {
                    lines.push(format!("{REV}{line}{SGR0}"));
                } else {
                    lines.push(line);
                }
            }
        }
    }
    lines.push(String::new());
    if let Some((pid, label)) = confirm_kill {
        lines.push(format!(
            "{WARN}Stop pid {pid} ({label})? y = yes — the window's program closes{RESET}"
        ));
    } else {
        lines.push("  K      stop the window's program (with confirm)".into());
    }
    lines.push("  esc    back home".into());
    if !flash.is_empty() {
        lines.push(String::new());
        lines.push(flash.to_string());
    }
    page(
        "Bulwark ✦ Windows",
        "opened windows",
        &lines,
        "↑↓ select · K stop · esc back",
    )
}

/// TTL cache for the expensive full-system scans. Every screen redraw used
/// to re-run the ward hunt (/proc environ walk), a full purity re-hash, and
/// a /proc fd walk — per keystroke. Now: at most once per REFRESH.
struct ScanCache {
    refresh: Duration,
    posture: Option<(std::time::Instant, Posture)>,
    ward: Option<(std::time::Instant, Vec<ward::Finding>)>,
    sentinel: Option<(std::time::Instant, Vec<String>)>,
    listeners: Option<(std::time::Instant, Vec<sentinel::Listener>)>,
    processes: Option<(std::time::Instant, Vec<procs::ProcInfo>)>,
    windows: Option<(
        std::time::Instant,
        std::result::Result<Vec<procs::WinInfo>, String>,
    )>,
    purity: Option<(
        std::time::Instant,
        Option<std::time::SystemTime>,
        Option<usize>,
        Vec<purity::Finding>,
    )>,
}

impl ScanCache {
    fn new() -> Self {
        Self {
            refresh: Duration::from_secs(5),
            posture: None,
            ward: None,
            sentinel: None,
            listeners: None,
            processes: None,
            windows: None,
            purity: None,
        }
    }

    fn fresh(&self, t: &std::time::Instant) -> bool {
        t.elapsed() < self.refresh
    }

    fn posture(&mut self) -> Posture {
        let fresh = self.posture.as_ref().map(|(t, _)| self.fresh(t)).unwrap_or(false);
        if fresh {
            self.posture.as_ref().unwrap().1.clone()
        } else {
            let p = words::gather_posture();
            self.posture = Some((std::time::Instant::now(), p.clone()));
            p
        }
    }

    fn ward(&mut self) -> Vec<ward::Finding> {
        let fresh = self.ward.as_ref().map(|(t, _)| self.fresh(t)).unwrap_or(false);
        if fresh {
            self.ward.as_ref().unwrap().1.clone()
        } else {
            let f = ward::hunt();
            self.ward = Some((std::time::Instant::now(), f.clone()));
            f
        }
    }

    fn invalidate_ward(&mut self) {
        self.ward = None;
    }

    /// Structured listener rows for the Ports screen (open/close needs the
    /// proto + port, not just display strings).
    fn listeners(&mut self) -> Vec<sentinel::Listener> {
        let fresh = self
            .listeners
            .as_ref()
            .map(|(t, _)| self.fresh(t))
            .unwrap_or(false);
        if fresh {
            self.listeners.as_ref().unwrap().1.clone()
        } else {
            let l = sentinel::scan_listeners();
            self.listeners = Some((std::time::Instant::now(), l.clone()));
            l
        }
    }

    fn invalidate_listeners(&mut self) {
        self.listeners = None;
    }

    fn processes(&mut self) -> Vec<procs::ProcInfo> {
        let fresh = self
            .processes
            .as_ref()
            .map(|(t, _)| self.fresh(t))
            .unwrap_or(false);
        if fresh {
            self.processes.as_ref().unwrap().1.clone()
        } else {
            let p = procs::scan_processes();
            self.processes = Some((std::time::Instant::now(), p.clone()));
            p
        }
    }

    fn invalidate_processes(&mut self) {
        self.processes = None;
    }

    fn windows(&mut self) -> std::result::Result<Vec<procs::WinInfo>, String> {
        let fresh = self
            .windows
            .as_ref()
            .map(|(t, _)| self.fresh(t))
            .unwrap_or(false);
        if fresh {
            self.windows.as_ref().unwrap().1.clone()
        } else {
            let w = procs::scan_windows();
            self.windows = Some((std::time::Instant::now(), w.clone()));
            w
        }
    }

    fn invalidate_windows(&mut self) {
        self.windows = None;
    }

    fn invalidate_purity(&mut self) {
        self.purity = None;
    }

    fn sentinel(&mut self) -> Vec<String> {
        let fresh = self
            .sentinel
            .as_ref()
            .map(|(t, _)| self.fresh(t))
            .unwrap_or(false);
        if fresh {
            self.sentinel.as_ref().unwrap().1.clone()
        } else {
            let s = words::sentinel_plain_lines();
            self.sentinel = Some((std::time::Instant::now(), s.clone()));
            s
        }
    }

    /// (file count, findings). None count = no baseline. Invalidated when
    /// the baseline file's mtime changes or the TTL expires.
    fn purity(&mut self) -> (Option<usize>, Vec<purity::Finding>) {
        let path = paths::purity_baseline_path();
        let mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
        let fresh = self
            .purity
            .as_ref()
            .map(|(t, mt, _, _)| self.fresh(t) && *mt == mtime)
            .unwrap_or(false);
        if fresh {
            let (_, _, n, f) = self.purity.as_ref().unwrap();
            (*n, f.clone())
        } else {
            let (n, f) = match purity::load_baseline(&path) {
                Ok(bl) => (Some(bl.files.len()), purity::check(&bl)),
                Err(_) => (None, Vec::new()),
            };
            self.purity = Some((std::time::Instant::now(), mtime, n, f.clone()));
            (n, f)
        }
    }
}

fn take_photo() -> Result<usize> {
    let roots = purity::default_roots();
    let (bl, _) = purity::build_baseline(&roots);
    let n = bl.files.len();
    purity::save_baseline(&paths::purity_baseline_path(), &bl)?;
    Ok(n)
}

fn compare_photo() -> String {
    let path = paths::purity_baseline_path();
    if !path.is_file() {
        return "No photo yet — choose 1 first.".into();
    }
    match purity::load_baseline(&path) {
        Ok(bl) => {
            let f = purity::check(&bl);
            if f.is_empty() {
                "Photo matches — all good!".into()
            } else {
                format!("{} file(s) look different.", f.len())
            }
        }
        Err(e) => format!("Could not read photo: {e}"),
    }
}

fn run_aegis_apply() -> Result<String> {
    // CLI self-elevates via sudo (password prompt) — no stored secrets.
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bulwark"));
    let status = Command::new(&exe)
        .args(["aegis", "apply", "desktop", "--deadman", "90"])
        .status()
        .context("raise Aegis")?;
    if status.success() {
        Ok("Aegis raised — press y to keep the lock (confirm).".into())
    } else {
        bail!("could not raise Aegis (password cancelled, or the wall refused)")
    }
}

fn run_aegis_undo() -> Result<String> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bulwark"));
    let status = Command::new(&exe)
        .args(["aegis", "undo"])
        .status()
        .context("release Aegis")?;
    if status.success() {
        Ok("Aegis released — front door open again.".into())
    } else {
        bail!("could not release Aegis")
    }
}

fn run_install_msg() -> Vec<String> {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "bulwark".into());
    let status = Command::new(&exe).args(["install"]).status();
    match status {
        Ok(s) if s.success() => vec![
            "Keep watching — helper installed.".into(),
            "".into(),
            "Sentinel will peek every so often.".into(),
            "Remove later: bulwark uninstall".into(),
        ],
        _ => vec![
            "Could not install automatically.".into(),
            "Try: bulwark install".into(),
        ],
    }
}

// ── layout: ONE main box + runes (fits terminal) ─────────────────────

fn page(title: &str, subtitle: &str, lines: &[String], runes: &str) -> String {
    let mut body = Vec::new();
    if !subtitle.is_empty() {
        body.push(format!("{DIM}{subtitle}{RESET}"));
        body.push(String::new());
    }
    body.extend(lines.iter().cloned());
    render_simple(title, &body, &[runes])
}

/// Single content box + runes footer; body clipped to terminal height.
pub fn render_simple(title: &str, body: &[String], runes: &[&str]) -> String {
    let (cols, rows) = term_size();
    // leave 1 col margin to avoid wrap shatter
    let width = (cols.saturating_sub(1)).clamp(44, 100);

    // Runes box: 1 title + N lines + 1 bottom = N+2, plus gap
    let rune_lines: Vec<String> = runes.iter().map(|s| (*s).to_string()).collect();
    let runes_h = 2 + rune_lines.len(); // top+bottom borders + lines
    let gap = 1;
    // Main box chrome: top + bottom = 2
    let main_chrome = 2;
    let avail = rows
        .saturating_sub(runes_h + gap + main_chrome)
        .max(4);

    let clipped: Vec<String> = body.iter().take(avail).cloned().collect();

    let mut out = String::from("\x1b[H\x1b[2J\x1b[?7l"); // home, clear, no wrap
    out.push_str(&box_frame(title, &clipped, width, true));
    out.push('\n');
    out.push_str(&box_frame("Runes", &rune_lines, width, true));
    out.push_str("\x1b[?7h");
    out
}

fn box_frame(title: &str, lines: &[impl AsRef<str>], width: usize, pink_title: bool) -> String {
    let inner = width.saturating_sub(2); // between borders
    let body_w = inner.saturating_sub(2); // "│ " + content + " │"
    let mut s = String::new();
    let t = title.trim();
    let label = format!(" ✦ {t} ✦ ");
    let lab = visible_width(&label);
    let fill = inner.saturating_sub(1 + lab); // after "─" following ╭
    let color = if pink_title { PINK } else { DIM };

    // top: ╭─ label ────╮
    s.push_str(&format!(
        "{color}╭─{BOLD}{PINK}{label}{RESET}{color}{}╮{RESET}\n",
        "─".repeat(fill)
    ));

    for line in lines {
        let content = fit_ansi(line.as_ref(), body_w);
        let pad = body_w.saturating_sub(visible_width(&content));
        s.push_str(&format!(
            "{color}│{RESET} {content}{} {color}│{RESET}\n",
            " ".repeat(pad)
        ));
    }

    s.push_str(&format!("{color}╰{}╯{RESET}", "─".repeat(inner)));
    s
}

fn visible_width(s: &str) -> usize {
    let mut n = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for x in chars.by_ref() {
                    if x.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        // treat most as width 1 (box-drawing / ✦ are 1 on typical terms)
        n += 1;
    }
    n
}

/// Truncate by visible width while KEEPING ANSI style codes intact.
/// The old simple path stripped every escape on long lines, which silently
/// dropped the REV highlight of any selected row whose text was clipped
/// (long window titles, long exe paths). Now the style survives clipping
/// and a RESET is appended so no style leaks into the box padding.
fn fit_ansi(s: &str, max: usize) -> String {
    if visible_width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut visible = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                out.push_str("\x1b[");
                for x in chars.by_ref() {
                    out.push(x);
                    if x.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if visible + 1 > max.saturating_sub(1) {
            break;
        }
        out.push(c);
        visible += 1;
    }
    out.push('…');
    out.push_str(RESET);
    out
}

fn term_size() -> (usize, usize) {
    unsafe {
        let mut wsz: libc::winsize = std::mem::zeroed();
        // try stdout then stdin
        for fd in [1i32, 0i32] {
            if libc::ioctl(fd, libc::TIOCGWINSZ, &mut wsz) == 0 && wsz.ws_col > 0 {
                return (wsz.ws_col as usize, wsz.ws_row as usize);
            }
        }
    }
    (80, 24)
}

// ── terminal ──────────────────────────────────────────────────────────

pub struct Term {
    old: libc::termios,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Esc,
    Enter,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PgUp,
    PgDn,
}

impl Term {
    pub fn new() -> Result<Self> {
        let fd = 0;
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        unsafe {
            if libc::tcgetattr(fd, &mut old) != 0 {
                anyhow::bail!("tcgetattr");
            }
            let mut raw = old;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            raw.c_iflag &= !(libc::IXON | libc::ICRNL);
            raw.c_oflag |= libc::OPOST;
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(fd, libc::TCSANOW, &raw);
        }
        let mut out = io::stdout();
        write!(out, "\x1b[?1049h\x1b[?25l\x1b[?7l")?;
        out.flush()?;
        Ok(Self { old })
    }

    pub fn draw(&mut self, s: &str) -> Result<()> {
        let mut out = io::stdout();
        write!(out, "{s}")?;
        out.flush()?;
        Ok(())
    }

    pub fn read_key(&mut self) -> Result<Key> {
        // Use libc::read on fd 0 — Rust's Stdin buffer can swallow CSI tails.
        // EOF on stdin (closed tty/pipe) behaves like quit — never spin.
        let b0 = match read_byte_raw() {
            None => return Ok(Key::Ctrl('c')),
            Some(b) => b,
        };
        Ok(match b0 {
            b'\n' | b'\r' => Key::Enter,
            b'\x03' => Key::Ctrl('c'),
            b'\x1b' => parse_escape_sequence(),
            c if c.is_ascii() => Key::Char(c as char),
            _ => Key::Char(' '),
        })
    }

    pub fn restore(&mut self) -> Result<()> {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.old);
        }
        let mut out = io::stdout();
        write!(out, "\x1b[?25h\x1b[?1049l\x1b[?7h\x1b[0m")?;
        out.flush()?;
        Ok(())
    }
}

fn read_byte_raw() -> Option<u8> {
    let mut b = [0u8; 1];
    let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) };
    if n == 1 {
        Some(b[0])
    } else {
        None
    }
}

fn wait_stdin(timeout: Duration) -> bool {
    unsafe {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        libc::poll(&mut pfd, 1, ms) > 0
    }
}

/// Read CSI/SS3 after an ESC byte. Collects bytes for up to ~120ms via raw fd.
fn parse_escape_sequence() -> Key {
    let mut seq: Vec<u8> = Vec::with_capacity(8);
    let deadline = std::time::Instant::now() + Duration::from_millis(120);
    while std::time::Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(std::time::Instant::now());
        if !wait_stdin(remain.min(Duration::from_millis(25))) {
            if seq.is_empty() {
                return Key::Esc;
            }
            break;
        }
        match read_byte_raw() {
            None => break,
            Some(b) => {
                seq.push(b);
                if seq.len() == 1 && (seq[0] == b'[' || seq[0] == b'O') {
                    continue;
                }
                if seq.len() >= 2 {
                    let last = *seq.last().unwrap();
                    if seq[0] == b'O' && last.is_ascii_alphabetic() {
                        break;
                    }
                    if seq[0] == b'[' && (0x40..=0x7e).contains(&last) {
                        break;
                    }
                }
            }
        }
    }
    if seq.is_empty() {
        return Key::Esc;
    }
    match seq.as_slice() {
        [b'[', b'A'] | [b'O', b'A'] => Key::Up,
        [b'[', b'B'] | [b'O', b'B'] => Key::Down,
        [b'[', b'C'] | [b'O', b'C'] => Key::Right,
        [b'[', b'D'] | [b'O', b'D'] => Key::Left,
        [b'[', b'H'] | [b'O', b'H'] | [b'[', b'1', b'~'] => Key::Home,
        [b'[', b'F'] | [b'O', b'F'] | [b'[', b'4', b'~'] => Key::End,
        [b'[', b'5', b'~'] => Key::PgUp,
        [b'[', b'6', b'~'] => Key::PgDn,
        s if s.first() == Some(&b'[') && s.last() == Some(&b'A') => Key::Up,
        s if s.first() == Some(&b'[') && s.last() == Some(&b'B') => Key::Down,
        s if s.first() == Some(&b'[') && s.last() == Some(&b'C') => Key::Right,
        s if s.first() == Some(&b'[') && s.last() == Some(&b'D') => Key::Left,
        _ => Key::Esc,
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    struct Row(u32);

    #[test]
    fn derive_keeps_pid_when_list_shifts() {
        let mut sel = Some(2u32);
        let (mut idx, mut scroll) = (0usize, 0usize);
        derive_selection(&[Row(1), Row(2), Row(3)], |r| r.0, &mut idx, &mut scroll, &mut sel);
        assert_eq!(idx, 1);
        // pid 1 disappears: every row shifts up by one
        derive_selection(&[Row(2), Row(3)], |r| r.0, &mut idx, &mut scroll, &mut sel);
        assert_eq!(idx, 0, "pid 2 now sits at index 0");
        assert_eq!(sel, Some(2), "highlight stays on pid 2");
    }

    #[test]
    fn derive_clamps_when_selected_pid_vanishes() {
        let mut sel = Some(99u32);
        let (mut idx, mut scroll) = (50usize, 0usize);
        derive_selection(&[Row(1), Row(2)], |r| r.0, &mut idx, &mut scroll, &mut sel);
        assert_eq!(idx, 1, "clamped into bounds, highlight cannot vanish");
        assert_eq!(sel, Some(2));
    }

    #[test]
    fn move_selection_walks_and_clamps() {
        let items = [Row(1), Row(2), Row(3)];
        let mut sel = Some(1u32);
        move_selection(&items, |r| r.0, 1, &mut sel);
        assert_eq!(sel, Some(2));
        move_selection(&items, |r| r.0, 1, &mut sel);
        assert_eq!(sel, Some(3));
        move_selection(&items, |r| r.0, 1, &mut sel);
        assert_eq!(sel, Some(3), "clamps at the last row");
        move_selection(&items, |r| r.0, -1, &mut sel);
        assert_eq!(sel, Some(2));
    }

    #[test]
    fn derive_empty_list_is_safe() {
        let empty: &[Row] = &[];
        let mut sel = Some(1u32);
        let (mut idx, mut scroll) = (7usize, 3usize);
        derive_selection(empty, |r| r.0, &mut idx, &mut scroll, &mut sel);
        assert_eq!((idx, scroll, sel), (0, 0, None));
    }
}

#[cfg(test)]
mod fit_tests {
    use super::*;

    #[test]
    fn short_line_is_untouched() {
        let s = format!("{REV}hello{SGR0}");
        assert_eq!(fit_ansi(&s, 80), s);
    }

    #[test]
    fn long_highlighted_line_keeps_rev_and_resets() {
        let s = format!("{REV}{}{SGR0}", "x".repeat(200));
        let out = fit_ansi(&s, 20);
        assert!(out.contains("\x1b[7m"), "REV must survive truncation: {out:?}");
        assert!(out.ends_with(RESET), "must reset style at the end: {out:?}");
        assert!(out.contains('…'));
        assert!(visible_width(&out) <= 20, "width {} > 20", visible_width(&out));
    }

    #[test]
    fn long_plain_line_still_truncates_to_width() {
        let s = "y".repeat(200);
        let out = fit_ansi(&s, 10);
        assert_eq!(visible_width(&out), 10);
        assert!(out.ends_with(&format!("…{RESET}")));
    }

    #[test]
    fn truncated_line_keeps_inner_colors() {
        let s = format!("ab{}cd{}", DIM, "z".repeat(100));
        let out = fit_ansi(&s, 8);
        assert!(out.contains(DIM), "inner color code must survive: {out:?}");
        assert!(visible_width(&out) <= 8);
    }
}
