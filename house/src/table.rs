//! Plain box-drawing tables, hand-rolled (house law: no runtime deps,
//! and this needs no compile-time one either). Cells are left-aligned;
//! widths are the widest cell per column, Unicode-aware.

pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let n = headers.len();
    let mut w: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, cell) in r.iter().enumerate().take(n) {
            w[i] = w[i].max(cell.chars().count());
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
            s.push_str(&format!(" {:<width$} │", c, width = wi));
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
        let t = render_table(&["chain", "pk"], &rows);
        // "forward" (7) and header "chain" (5) set the column width
        assert!(t.contains("│ input   │ 9  │"), "{t}");
        assert!(t.contains("│ forward │ 44 │"), "{t}");
    }

    #[test]
    fn short_row_does_not_panic_and_pads() {
        let rows = vec![vec!["a".into()]];
        let t = render_table(&["h1", "h2"], &rows);
        assert!(t.lines().count() >= 5, "{t}");
        assert!(t.contains("│ a  │    │"), "{t}");
    }

    #[test]
    fn borders_close_on_every_frame_line() {
        let rows = vec![vec!["x".into(), "y".into()]];
        let t = render_table(&["a", "b"], &rows);
        let mut frame_lines = t.lines();
        assert!(frame_lines.next().unwrap().starts_with('┌'));
        assert!(frame_lines.next().unwrap().starts_with('│'));
        assert!(frame_lines.next().unwrap().starts_with('├'));
        assert!(frame_lines.next().unwrap().starts_with('│'));
        assert!(frame_lines.next().unwrap().starts_with('└'));
        assert!(frame_lines.next().is_none());
    }
}
