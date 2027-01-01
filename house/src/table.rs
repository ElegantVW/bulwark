//! Plain box-drawing tables, hand-rolled (house law: no runtime deps).
//! Cells are left-aligned; widths are the widest cell per column,
//! Unicode-aware. When a terminal width is known the columns shrink
//! (long cells truncate with "…") so the frame never wraps and breaks.

use libc::{ioctl, winsize, TIOCGWINSZ};

fn winsize_of_stdout() -> Option<winsize> {
    let mut ws = winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { ioctl(1, TIOCGWINSZ, &mut ws) };
    if rc == 0 {
        Some(ws)
    } else {
        None
    }
}

/// Terminal width of stdout, when stdout is a tty.
pub fn terminal_width() -> Option<usize> {
    winsize_of_stdout()
        .filter(|ws| ws.ws_col > 0)
        .map(|ws| ws.ws_col as usize)
}

/// Terminal height of stdout, when stdout is a tty.
pub fn terminal_height() -> Option<usize> {
    winsize_of_stdout()
        .filter(|ws| ws.ws_row > 0)
        .map(|ws| ws.ws_row as usize)
}

fn sanitize_cell(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

fn truncate(s: &str, cap: usize) -> String {
    if s.chars().count() <= cap {
        return s.to_string();
    }
    let keep = cap.saturating_sub(1).max(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

pub fn render_table(headers: &[&str], rows: &[Vec<String>], max_width: Option<usize>) -> String {
    let n = headers.len();
    let mut w: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, cell) in r.iter().enumerate().take(n) {
            w[i] = w[i].max(sanitize_cell(cell).chars().count());
        }
    }

    // total frame width = Σ(w+3) + 1 — shrink widest columns until it fits
    if let Some(max) = max_width {
        let total = |w: &[usize]| w.iter().sum::<usize>() + 3 * w.len() + 1;
        while total(&w) > max {
            let Some(idx) = w
                .iter()
                .enumerate()
                .filter(|(_, wi)| **wi > 3)
                .max_by_key(|(_, wi)| **wi)
                .map(|(i, _)| i)
            else {
                break;
            };
            w[idx] -= 1;
        }
    }

    let edge = |left: &str, mid: &str, right: &str| -> String {
        let mut s = String::from(left);
        for (i, wi) in w.iter().enumerate() {
            s.push_str(&"─".repeat(wi + 2));
            s.push_str(if i + 1 == w.len() { right } else { mid });
        }
        s
    };
    let line = |cells: &[String]| -> String {
        let mut s = String::from("│");
        for (i, wi) in w.iter().enumerate() {
            let c = cells.get(i).map(String::as_str).unwrap_or("");
            let safe = sanitize_cell(c);
            s.push_str(&format!(" {:<width$} │", truncate(&safe, *wi), width = wi));
        }
        s
    };

    let mut out = String::new();
    out.push_str(&edge("┌", "┬", "┐"));
    out.push('\n');
    let head: Vec<String> = headers.iter().map(|s| s.to_string()).collect();
    out.push_str(&line(&head));
    out.push('\n');
    out.push_str(&edge("├", "┼", "┤"));
    out.push('\n');
    for r in rows {
        out.push_str(&line(r));
        out.push('\n');
    }
    out.push_str(&edge("└", "┴", "┘"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_align_to_widest_cell() {
        let rows = vec![vec!["input".into(), "9".into()], vec!["forward".into(), "44".into()]];
        let t = render_table(&["chain", "pk"], &rows, None);
        // "forward" (7) and header "chain" (5) set the column width
        assert!(t.contains("│ input   │ 9  │"), "{t}");
        assert!(t.contains("│ forward │ 44 │"), "{t}");
    }

    #[test]
    fn short_row_does_not_panic_and_pads() {
        let rows = vec![vec!["a".into()]];
        let t = render_table(&["h1", "h2"], &rows, None);
        assert!(t.lines().count() >= 5, "{t}");
        assert!(t.contains("│ a  │    │"), "{t}");
    }

    #[test]
    fn borders_close_on_every_frame_line() {
        let rows = vec![vec!["x".into(), "y".into()]];
        let t = render_table(&["a", "b"], &rows, None);
        let mut frame_lines = t.lines();
        assert!(frame_lines.next().unwrap().starts_with('┌'));
        assert!(frame_lines.next().unwrap().starts_with('│'));
        assert!(frame_lines.next().unwrap().starts_with('├'));
        assert!(frame_lines.next().unwrap().starts_with('│'));
        assert!(frame_lines.next().unwrap().starts_with('└'));
        assert!(frame_lines.next().is_none());
    }

    #[test]
    fn narrow_terminal_shrinks_frame_to_fit() {
        let rows = vec![vec![
            "llama-server(4431)".into(),
            "127.0.0.1:52341 → 127.0.0.1:8080".into(),
            "served by llama-server(4431)".into(),
        ]];
        let t = render_table(&["who", "wire", "note"], &rows, Some(60));
        for line in t.lines() {
            assert!(
                line.chars().count() <= 60,
                "line exceeds 60 cols: {line}"
            );
        }
        // truncation is visible, not silent overflow
        assert!(t.contains('…'), "{t}");
        // both owners still readable somewhere in the frame
        assert!(t.contains("llama-server"), "{t}");
    }

    #[test]
    fn very_narrow_terminal_never_panics() {
        // below the 3-char-per-column floor the frame stops shrinking
        // rather than corrupting: floor = ncols*(3+3)+1 = 13 for 2 cols
        let rows = vec![vec!["some-really-long-cell".into(), "b".into()]];
        let t = render_table(&["one", "two"], &rows, Some(9));
        for line in t.lines() {
            assert!(line.chars().count() <= 13, "wrapped: {line}");
        }
        assert!(t.contains('…'), "truncation visible: {t}");
    }
}
