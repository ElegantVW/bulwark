//! First-time tour — optional, themed, short pages.

use crate::words;
use anyhow::Result;

const DIM: &str = "\x1b[38;5;245m";
const RESET: &str = "\x1b[0m";

const PAGES: &[&[&str]] = &[
    &[
        "_|_|_|_",
        "|_____|",
        "_|_|_|_",
        "",
        "Hi! I'm Bulwark.",
        "I help keep this computer safe.",
        "My tools have magic names — easy to learn.",
        "",
        "enter  next page",
        "s      skip the tour",
        "q      leave Bulwark",
    ],
    &[
        "Aegis — front-door lock",
        "",
        "Aegis decides who can knock on the network.",
        "When the lock is ON, strangers stay outside.",
        "You can turn it OFF later if you need to.",
    ],
    &[
        "Purity — photo of important files",
        "",
        "Purity takes a photo of important files.",
        "Later we compare: did anything change?",
        "That catches sneaky changes to your tools.",
    ],
    &[
        "Ward & Sentinel",
        "",
        "Ward searches for sneaky stuff",
        "  (open folders, secret add-ons, odd timers).",
        "Sentinel watches open network windows",
        "  (what is listening right now).",
    ],
    &[
        "The home screen",
        "",
        "You will see SAFE, CARE, or DANGER.",
        "SAFE only if the wall is ON and nothing shady shows.",
        "Install alone does not raise the wall — Raise Aegis does.",
        "Then a list of numbers — just type one.",
        "  1 Purity photo · 2 Ward search · 3 windows",
        "  4 lock ON · 5 lock OFF · 7 this tour again",
        "  8 Ports — open or close a window",
        "  9 Vault — decoy doors & tripwires",
    ],
    &[
        "Grown-up password",
        "",
        "Raise Aegis may ask for your password.",
        "That is sudo — Bulwark never stores it.",
        "Then run: bulwark aegis confirm  (no password).",
        "Keep after reboot: bulwark install --system",
    ],
    &[
        "Sentinel — strangers vs only-here",
        "",
        "Open windows can face this computer only,",
        "or the whole network.",
        "A magic fae door on the whole network is DANGER.",
    ],
    &[
        "Ports by choice",
        "",
        "Menu 8 (or: bulwark aegis port open/close).",
        "You pick the window, Bulwark moves the wall —",
        "and writes it down. Always logged, no exceptions.",
        "Your own rule sets live in profiles:",
        "  bulwark aegis profile new lab --base desktop",
        "Then apply yours like any bundled one.",
    ],
    &[
        "The ledger",
        "",
        "The wall itself counts who knocks and who is",
        "turned away. Look with:",
        "  bulwark aegis stats        — full tables, once",
        "  bulwark aegis stats --live — redraws every 2s",
        "  bulwark aegis port who     — names both ends of",
        "                               every live connection",
        "Everything also lands in a journal file,",
        "with who, which port, when, and how much.",
    ],
    &[
        "Vault — decoy doors",
        "",
        "Menu 9 (or: bulwark vault serve).",
        "Fake ID, card and medical vaults sit behind",
        "doors on ports 2121, 8022 and 1337.",
        "The keys look real (RSA costume) but open",
        "nothing — decoys only, used nowhere.",
        "Each key hides behind an arcade game:",
        "  tetris → ids · snake → cards · breakout → medical",
        "A stranger must win to receive the key —",
        "and every knock or win is reported:",
        "  journal entry + ALERT.json + a loud beep.",
        "Play yourself: bulwark vault play tetris",
        "Start the doors: bulwark vault serve",
        "Keep them after reboot: bulwark vault install",
    ],
    &[
        "Your first quest",
        "",
        "1) Purity photo (menu 1)",
        "2) Raise Aegis (menu 4) + confirm",
        "3) Look at the ledger: aegis stats",
        "4) install --system if you want the wall after reboot",
        "",
        "Ready? enter finishes the tour.",
    ],
];

/// Run the tour. Returns true if the user finished or skipped (marker written).
/// Returns false if they quit the whole app (q).
pub fn run_tour(term: &mut crate::tui::Term) -> Result<bool> {
    let mut page = 0usize;
    loop {
        let lines = PAGES[page];
        let title = format!(" Bulwark ✦ tour {}/{} ", page + 1, PAGES.len());
        let mut body: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
        body.push(String::new());
        body.push(format!(
            "{}enter next · s skip · q leave{}",
            DIM, RESET
        ));
        let frame = crate::tui::render_simple(&title, &body, &["tour · learn the names"]);
        term.draw(&frame)?;
        match term.read_key()? {
            crate::tui::Key::Char('q') | crate::tui::Key::Esc | crate::tui::Key::Ctrl('c') => {
                return Ok(false);
            }
            crate::tui::Key::Char('s') | crate::tui::Key::Char('S') => {
                words::mark_tutorial_done();
                return Ok(true);
            }
            crate::tui::Key::Char('\n')
            | crate::tui::Key::Char('\r')
            | crate::tui::Key::Enter
            | crate::tui::Key::Right
            | crate::tui::Key::Down
            | crate::tui::Key::Char('n')
            | crate::tui::Key::Char(' ') => {
                if page + 1 >= PAGES.len() {
                    words::mark_tutorial_done();
                    return Ok(true);
                }
                page += 1;
            }
            crate::tui::Key::Char('b')
            | crate::tui::Key::Char('p')
            | crate::tui::Key::Left
            | crate::tui::Key::Up => {
                page = page.saturating_sub(1);
            }
            _ => {}
        }
    }
}

