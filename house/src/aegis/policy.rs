//! Human policy language → structured rules.

use anyhow::{bail, Context, Result};
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct Policy {
    pub table: String,
    pub family: Family,
    pub default_input: Verdict,
    pub default_output: Verdict,
    pub default_forward: Verdict,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Inet,
    Ip,
    Ip6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

#[derive(Debug, Clone)]
pub enum Rule {
    AllowLo,
    AllowEstablished,
    AllowIn {
        proto: Proto,
        port: u16,
        from: Option<IpAddr>,
    },
    AllowOut {
        proto: Proto,
        port: u16,
    },
    DenyIn {
        proto: Proto,
        port: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            table: "bulwark".into(),
            family: Family::Inet,
            default_input: Verdict::Drop,
            default_output: Verdict::Accept,
            default_forward: Verdict::Drop,
            rules: vec![Rule::AllowLo, Rule::AllowEstablished],
        }
    }
}

pub fn parse_policy(text: &str) -> Result<Policy> {
    let mut p = Policy::default();
    p.rules.clear();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let parts: Vec<&str> = lower.split_whitespace().collect();
        match parts[0] {
            "table" => {
                if parts.len() != 2 {
                    bail!("line {}: table requires exactly one name", lineno + 1);
                }
                if parts[1].is_empty() || parts[1].len() > 256 || !parts[1].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                    bail!("line {}: invalid table name", lineno + 1);
                }
                p.table = parts[1].to_string();
            }
            "family" => {
                if parts.len() != 2 {
                    bail!("line {}: family requires exactly one value", lineno + 1);
                }
                p.family = match parts[1] {
                    "inet" => Family::Inet,
                    "ip" => Family::Ip,
                    "ip6" => Family::Ip6,
                    o => bail!("line {}: unknown family {o}", lineno + 1),
                };
            }
            "default" => {
                if parts.len() != 3 {
                    bail!("line {}: default requires chain and verdict", lineno + 1);
                }
                let v = parse_verdict(parts[2])?;
                match parts[1] {
                    "input" => p.default_input = v,
                    "output" => p.default_output = v,
                    "forward" => p.default_forward = v,
                    o => bail!("line {}: unknown chain {o}", lineno + 1),
                }
            }
            "allow" => {
                match parts.get(1).copied() {
                    Some("lo") if parts.len() == 2 => p.rules.push(Rule::AllowLo),
                    Some("established") if parts.len() == 2 => p.rules.push(Rule::AllowEstablished),
                    Some("in") => {
                        if parts.len() != 4 && parts.len() != 6 {
                            bail!("line {}: allow in requires proto port [from addr]", lineno + 1);
                        }
                        let proto = parse_proto(parts[2])?;
                        let port: u16 = parts[3]
                            .parse()
                            .with_context(|| format!("line {}: bad port", lineno + 1))?;
                        let mut from = None;
                        if parts.len() == 6 {
                            if parts[4] != "from" {
                                bail!("line {}: expected 'from' in allow in clause", lineno + 1);
                            }
                            from = Some(IpAddr::from_str(parts[5])
                                .with_context(|| format!("line {}: bad from addr", lineno + 1))?);
                        }
                        p.rules.push(Rule::AllowIn { proto, port, from });
                    }
                    Some("out") => {
                        if parts.len() != 4 {
                            bail!("line {}: allow out requires proto port", lineno + 1);
                        }
                        let proto = parse_proto(parts[2])?;
                        let port: u16 = parts[3].parse()
                            .with_context(|| format!("line {}: bad port", lineno + 1))?;
                        p.rules.push(Rule::AllowOut { proto, port });
                    }
                    Some(_) => bail!("line {}: bad allow syntax", lineno + 1),
                    None => bail!("line {}: allow requires a rule", lineno + 1),
                }
            }
            "deny" => {
                if parts.len() != 4 || parts[1] != "in" {
                    bail!("line {}: deny requires 'in', proto, and port", lineno + 1);
                }
                let proto = parse_proto(parts[2])?;
                let port: u16 = parts[3].parse()
                    .with_context(|| format!("line {}: bad port", lineno + 1))?;
                p.rules.push(Rule::DenyIn { proto, port });
            }
            other => bail!("line {}: unknown keyword {other}", lineno + 1),
        }
    }
    if p.rules.is_empty() {
        p.rules.push(Rule::AllowLo);
        p.rules.push(Rule::AllowEstablished);
    }
    Ok(p)
}

fn parse_verdict(s: &str) -> Result<Verdict> {
    match s {
        "accept" | "allow" => Ok(Verdict::Accept),
        "drop" | "deny" | "reject" => Ok(Verdict::Drop),
        o => bail!("unknown verdict {o}"),
    }
}

fn parse_proto(s: &str) -> Result<Proto> {
    match s {
        "tcp" => Ok(Proto::Tcp),
        "udp" => Ok(Proto::Udp),
        o => bail!("unknown proto {o}"),
    }
}

pub fn policy_summary(p: &Policy) -> String {
    let mut s = format!(
        "table {} family {:?}\n  input={:?} output={:?} forward={:?}\n  {} rule(s)\n",
        p.table,
        p.family,
        p.default_input,
        p.default_output,
        p.default_forward,
        p.rules.len()
    );
    for r in &p.rules {
        s.push_str(&format!("  - {r:?}\n"));
    }
    s
}

// ── text-level rule editing (port open/close, profile builder) ─────────
//
// The port commands and the profile builder edit the policy *text*, then
// validate with parse_policy before anything reaches the kernel. Matching is
// done on the same normalized tokens the parser sees (comment stripped,
// lowercased), so an edit can never disagree with what would be applied.

fn line_tokens(raw: &str) -> Vec<String> {
    let line = raw.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
    line.split_whitespace().map(String::from).collect()
}

fn rule_tokens(kind: &str, proto: &str, port: u16) -> Vec<String> {
    vec![kind.to_string(), "in".into(), proto.to_ascii_lowercase(), port.to_string()]
}

/// Does the policy text already hold this exact in-rule (any `from`)?
pub fn has_in_rule(text: &str, kind: &str, proto: &str, port: u16) -> bool {
    let want = rule_tokens(kind, proto, port);
    text.lines().any(|l| {
        let t = line_tokens(l);
        t.len() >= 4 && t[..4] == want[..]
    })
}

/// Append `allow in <proto> <port> [from <ip>]` — idempotent per exact line
/// (same port with a different `from` is a different rule and does land).
pub fn add_allow_in(text: &str, proto: &str, port: u16, from: Option<&str>) -> String {
    let mut line = format!("allow in {proto} {port}");
    if let Some(ip) = from {
        line.push_str(&format!(" from {ip}"));
    }

    let deny_want = rule_tokens("deny", proto, port);
    let mut text = text.to_string();
    let mut cleaned = String::new();
    for line_text in text.lines() {
        let tokens = line_tokens(line_text);
        if tokens.len() >= 4 && tokens[..4] == deny_want[..] {
            continue;
        }
        cleaned.push_str(line_text);
        cleaned.push('\n');
    }
    text = cleaned.trim_end().to_string();

    if text
        .lines()
        .any(|l| line_tokens(l) == line_tokens(&line))
    {
        return if text.is_empty() { String::new() } else { text + "\n" };
    }
    let mut out = String::from(text.trim_end());
    out.push('\n');
    out.push_str(&line);
    out.push('\n');
    out
}

/// Strip every `allow in <proto> <port>` line (any `from`). Needed before a
/// deny can mean anything: the chain is first-match, so a leftover allow
/// above the new deny would keep the port open while claiming it closed.
pub fn remove_allow_in(text: &str, proto: &str, port: u16) -> String {
    let want = rule_tokens("allow", proto, port);
    let mut out = String::new();
    for line in text.lines() {
        let t = line_tokens(line);
        if t.len() >= 4 && t[..4] == want[..] {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.trim_end().to_string() + "\n"
}

/// Append `deny in <proto> <port>` — idempotent.
pub fn add_deny_in(text: &str, proto: &str, port: u16) -> String {
    if has_in_rule(text, "deny", proto, port) {
        return text.to_string();
    }
    let mut out = String::from(text.trim_end());
    out.push_str(&format!("\ndeny in {proto} {port}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "table bulwark\nfamily inet\n\ndefault input drop\ndefault output accept\n\nallow lo\nallow established\n";

    #[test]
    fn open_port_is_idempotent_and_parses() {
        let t = add_allow_in(BASE, "tcp", 8080, None);
        assert!(has_in_rule(&t, "allow", "tcp", 8080));
        let again = add_allow_in(&t, "tcp", 8080, None);
        assert_eq!(t, again, "second open must not duplicate the rule");
        parse_policy(&t).expect("edited policy parses");
    }

    #[test]
    fn open_port_keeps_from_suffix() {
        let t = add_allow_in(BASE, "tcp", 8443, Some("127.0.0.1"));
        assert!(t.contains("allow in tcp 8443 from 127.0.0.1"));
        parse_policy(&t).expect("edited policy parses");
        // same port, different source is a different line — both survive
        let t2 = add_allow_in(&t, "tcp", 8443, Some("192.168.42.7"));
        assert!(t2.contains("allow in tcp 8443 from 192.168.42.7"));
        assert_eq!(t2.matches("allow in tcp 8443").count(), 2);
    }

    #[test]
    fn open_after_close_removes_deny() {
        let closed = add_deny_in(BASE, "tcp", 8080);
        let reopened = add_allow_in(&closed, "tcp", 8080, None);
        assert!(!has_in_rule(&reopened, "deny", "tcp", 8080));
        assert!(has_in_rule(&reopened, "allow", "tcp", 8080));
        parse_policy(&reopened).expect("round-trip policy parses");
    }

    #[test]
    fn close_port_strips_allows_then_denies() {
        let t = add_allow_in(BASE, "tcp", 8080, None);
        let t = add_allow_in(&t, "tcp", 8080, Some("127.0.0.1"));
        assert_eq!(t.matches("allow in tcp 8080").count(), 2);
        let closed = add_deny_in(&remove_allow_in(&t, "tcp", 8080), "tcp", 8080);
        assert!(!has_in_rule(&closed, "allow", "tcp", 8080), "no allow may survive a close");
        assert!(has_in_rule(&closed, "deny", "tcp", 8080));
        parse_policy(&closed).expect("edited policy parses");
    }

    #[test]
    fn close_is_idempotent_and_never_touches_other_ports() {
        let t = add_allow_in(BASE, "tcp", 8080, None);
        let t = add_deny_in(&t, "tcp", 8080);
        let again = add_deny_in(&t, "tcp", 8080);
        assert_eq!(t, again);
        assert!(has_in_rule(&t, "allow", "tcp", 9999).eq(&false));
        let t2 = add_allow_in(&t, "tcp", 9999, None);
        let closed = remove_allow_in(&t2, "tcp", 8080);
        assert!(has_in_rule(&closed, "allow", "tcp", 9999), "other ports untouched");
    }

    #[test]
    fn matcher_sees_through_comments_and_case() {
        let t = format!("{BASE}# allow in udp 53\nAllow In UDP 53\n");
        assert!(has_in_rule(&t, "allow", "udp", 53));
        let stripped = remove_allow_in(&t, "udp", 53);
        assert!(!has_in_rule(&stripped, "allow", "udp", 53));
        // the comment line itself is inert and stays
        assert!(stripped.contains('#'));
    }
}
