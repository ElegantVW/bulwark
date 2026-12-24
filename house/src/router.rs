//! Router — LAN NAT, raised through raw netlink (no nft/iptables).
//!
//! One wired face (`enp39s0`) carries two subnets: the speaker LAN
//! (`192.168.11.0/24`, static) and the WAN (`192.168.8.0/24`, DHCP).
//! `router sync` raises a small dedicated `bulwark_router` table so those
//! LANs can reach the internet (masquerade) and replies can come back
//! (forward accepts). Ether asks `router weave` for the house AP net
//! (`192.168.42.0/24` on `wlp41s0`); weaves persist and ride along on
//! the next rebuild. Stale rules from a previous sync die with the table
//! rebuild — the same delete-then-create pattern Aegis apply uses, so
//! re-running is always the same end state.
//!
//! Honesty: rules are only ever reported as installed when the kernel
//! confirms the table; `status` says UNKNOWN when netlink is unavailable.
//! No WAN (no default route) means the weave is remembered and NAT waits.

use crate::aegis::policy::Family;
use crate::aegis::TableState;
use crate::netlink::{self, Netlink};
use crate::paths;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Dedicated table — deliberately distinct from the Aegis firewall table.
pub const ROUTER_TABLE: &str = "bulwark_router";
pub const DEFAULT_LAN_NET: &str = "192.168.11.0/24";
pub const DEFAULT_LAN_IFACE: &str = "enp39s0";
/// HEOS speaker CLI port — the same door Siren probes.
pub const HEOS_CLI_PORT: u16 = 1255;

const IP_FORWARD_PATH: &str = "/proc/sys/net/ipv4/ip_forward";
const PROC_ROUTE_PATH: &str = "/proc/net/route";
const PROC_ARP_PATH: &str = "/proc/net/arp";

/// Forward chain sits in front of every other filter table so the
/// speaker-LAN accepts land before any default-drop chain — the same
/// intent as the old script's "iptables -I FORWARD 1".
const FORWARD_PRIORITY: i32 = -150;
/// Nat chains conventionally live at srcnat priority 100.
const POSTROUTING_PRIORITY: i32 = 100;

// ---------------------------------------------------------------- config

/// Speaker-LAN settings. Lives under the invoking user's state dir.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    pub lan_net: String,
    pub lan_iface: String,
    /// Optional speaker IP for `router check` (ARP + reachability probe).
    #[serde(default)]
    pub speaker_ip: Option<String>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            lan_net: DEFAULT_LAN_NET.into(),
            lan_iface: DEFAULT_LAN_IFACE.into(),
            speaker_ip: None,
        }
    }
}

/// Parsed `a.b.c.d/prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanNet {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

pub fn parse_lan_net(s: &str) -> Result<LanNet> {
    let (addr, pfx) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("lan net needs a prefix, e.g. 192.168.11.0/24"))?;
    let addr: Ipv4Addr = addr.parse().context("lan net address")?;
    let prefix: u8 = pfx.parse().context("lan net prefix")?;
    if prefix > 32 {
        bail!("lan net prefix must be 0–32");
    }
    Ok(LanNet { addr, prefix })
}

impl LanNet {
    pub fn mask_u32(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            !0u32 << (32 - self.prefix)
        }
    }

    /// Network address as the u32 the kernel compares in wire (BE) order.
    pub fn network_u32(&self) -> u32 {
        self.addr.to_bits() & self.mask_u32()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        ip.to_bits() & self.mask_u32() == self.network_u32()
    }

    pub fn render(&self) -> String {
        format!("{}/{}", self.addr, self.prefix)
    }
}

pub fn load_config() -> Result<RouterConfig> {
    let p = paths::router_config_path();
    if !p.is_file() {
        return Ok(RouterConfig::default());
    }
    let text = fs::read_to_string(&p).context("read router config")?;
    let cfg: RouterConfig =
        serde_json::from_str(&text).with_context(|| format!("parse {}", p.display()))?;
    parse_lan_net(&cfg.lan_net)?;
    if cfg.lan_iface.trim().is_empty() {
        bail!("lan_iface must not be empty");
    }
    if let Some(ip) = &cfg.speaker_ip {
        ip.parse::<Ipv4Addr>().context("speaker_ip")?;
    }
    Ok(cfg)
}

/// Extra LAN Ether (or a human) asked us to masquerade.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Weave {
    pub iface: String,
    pub net: String,
}

pub fn load_weaves() -> Result<Vec<Weave>> {
    let p = paths::router_weaves_path();
    if !p.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&p).context("read router weaves")?;
    let weaves: Vec<Weave> =
        serde_json::from_str(&text).with_context(|| format!("parse {}", p.display()))?;
    for w in &weaves {
        parse_lan_net(&w.net)?;
        if w.iface.trim().is_empty() {
            bail!("weave iface must not be empty");
        }
    }
    Ok(weaves)
}

fn save_weaves(weaves: &[Weave]) -> Result<()> {
    let p = paths::router_weaves_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
        paths::chown_invoking_user(parent);
    }
    fs::write(&p, serde_json::to_string_pretty(weaves)?)?;
    paths::chown_invoking_user(&p);
    Ok(())
}

/// Speaker LAN plus unique weaves, speaker first.
pub fn lans_for_sync(cfg: &RouterConfig) -> Result<Vec<LanNet>> {
    let mut out = vec![parse_lan_net(&cfg.lan_net)?];
    for w in load_weaves()? {
        let n = parse_lan_net(&w.net)?;
        if !out.iter().any(|l| *l == n) {
            out.push(n);
        }
    }
    Ok(out)
}

// ----------------------------------------------------------- WAN detection

/// One default route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub iface: String,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

impl std::fmt::Display for DefaultRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.iface)
    }
}

/// Parse `ip route show default` output (pure — single or multi-route).
pub fn parse_ip_route_default(text: &str) -> Vec<DefaultRoute> {
    text.lines()
        .filter_map(|line| {
            let t = line.trim();
            if !t.starts_with("default") {
                return None;
            }
            let mut iface = None;
            let mut gateway = None;
            let mut metric = 0u32;
            let mut it = t.split_whitespace().skip(1);
            while let Some(tok) = it.next() {
                match tok {
                    "via" => {
                        if let Some(g) = it.next() {
                            gateway = g.parse().ok();
                        }
                    }
                    "dev" => {
                        if let Some(i) = it.next() {
                            iface = Some(i.to_string());
                        }
                    }
                    "metric" => {
                        if let Some(m) = it.next() {
                            metric = m.parse().unwrap_or(0);
                        }
                    }
                    _ => {}
                }
            }
            let iface = iface?;
            Some(DefaultRoute {
                iface,
                gateway,
                metric,
            })
        })
        .collect()
}

/// One row of `/proc/net/route` (pure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRow {
    pub iface: String,
    /// Destination in host order (the file stores hex little-endian).
    pub destination: u32,
    pub gateway: Option<Ipv4Addr>,
    pub flags: u32,
    pub metric: u32,
}

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;

pub fn parse_proc_route(text: &str) -> Vec<RouteRow> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let iface = f.next()?.to_string();
            let destination = u32::from_str_radix(f.next()?, 16).ok()?;
            let gw = u32::from_str_radix(f.next()?, 16).ok()?;
            let flags = u32::from_str_radix(f.next()?, 16).ok()?;
            let _refcnt = f.next()?;
            let _use = f.next()?;
            // Metric is the one DECIMAL column in this file — addresses,
            // flags and masks are hex. Reading it as hex turns 50 into 80
            // and silently picks the wrong default route.
            let metric = f.next()?.parse::<u32>().ok()?;
            // The file's addresses are little-endian; swap back to wire
            // order before handing them to Ipv4Addr.
            let gateway = if gw != 0 {
                Some(Ipv4Addr::from(gw.to_le_bytes()))
            } else {
                None
            };
            Some(RouteRow {
                iface,
                destination,
                gateway,
                flags,
                metric,
            })
        })
        .collect()
}

fn rows_to_default_routes(rows: &[RouteRow]) -> Vec<DefaultRoute> {
    rows.iter()
        .filter(|r| {
            r.destination == 0
                && (r.flags & (RTF_UP | RTF_GATEWAY)) == (RTF_UP | RTF_GATEWAY)
        })
        .map(|r| DefaultRoute {
            iface: r.iface.clone(),
            gateway: r.gateway,
            metric: r.metric,
        })
        .collect()
}

/// Lowest-metric default route (ties → first), like the kernel's pick.
pub fn pick_default_route(routes: &[DefaultRoute]) -> Option<DefaultRoute> {
    routes.iter().min_by_key(|r| r.metric).cloned()
}

/// Live WAN detection. `/proc/net/route` first (no subprocess needed);
/// the `ip route` text parser is the fallback.
pub fn detect_wan() -> Option<DefaultRoute> {
    if let Ok(text) = fs::read_to_string(PROC_ROUTE_PATH) {
        if let Some(r) = pick_default_route(&rows_to_default_routes(&parse_proc_route(&text))) {
            return Some(r);
        }
    }
    let out = std::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    pick_default_route(&parse_ip_route_default(&text))
}

// -------------------------------------------------------- rule plan (pure)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterRuleKind {
    /// `ip saddr <lan> oifname <wan> masquerade`
    Masquerade,
    /// `ip saddr <lan> accept`
    ForwardLan,
    /// `ip daddr <lan> ct state related,established accept`
    ForwardReturn,
}

#[derive(Debug, Clone)]
pub struct RouterRule {
    pub chain: &'static str,
    pub kind: RouterRuleKind,
    pub lan: LanNet,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct RouterPlan {
    pub table: String,
    pub rules: Vec<RouterRule>,
}

/// The whole sync as a pure function of (lans, wan) — same input, same
/// plan, so running sync twice is the same end state. Three rules per LAN.
pub fn sync_plan(lans: &[LanNet], wan: &DefaultRoute) -> RouterPlan {
    let mut rules = Vec::with_capacity(lans.len() * 3);
    for lan in lans {
        let net = lan.render();
        rules.push(RouterRule {
            chain: "postrouting",
            kind: RouterRuleKind::Masquerade,
            lan: *lan,
            text: format!("ip saddr {net} oifname \"{}\" masquerade", wan.iface),
        });
        rules.push(RouterRule {
            chain: "forward",
            kind: RouterRuleKind::ForwardLan,
            lan: *lan,
            text: format!("ip saddr {net} accept"),
        });
        rules.push(RouterRule {
            chain: "forward",
            kind: RouterRuleKind::ForwardReturn,
            lan: *lan,
            text: format!("ip daddr {net} ct state related,established accept"),
        });
    }
    RouterPlan {
        table: ROUTER_TABLE.into(),
        rules,
    }
}

impl RouterPlan {
    /// nft-style rendering of what sync installs — for humans and reports.
    pub fn ruleset_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("table ip {}\n", self.table));
        s.push_str(&format!(
            "  chain postrouting {{ type nat hook postrouting priority {POSTROUTING_PRIORITY}; policy accept; }}\n"
        ));
        s.push_str(&format!(
            "  chain forward {{ type filter hook forward priority {FORWARD_PRIORITY}; policy accept; }}\n"
        ));
        for r in &self.rules {
            s.push_str(&format!("    {}\n", r.text));
        }
        s
    }
}

fn build_rule_exprs(exprs: &mut Vec<u8>, rule: &RouterRule, wan_iface: &str) {
    use netlink::{NFT_REG_1, NFT_REG_2};
    const SADDR_OFF: u32 = 12;
    const DADDR_OFF: u32 = 16;
    let lan = &rule.lan;
    match rule.kind {
        RouterRuleKind::Masquerade => {
            // ip saddr <lan> oifname <wan> masquerade
            exprs.extend(netlink::expr_payload_network(NFT_REG_2, SADDR_OFF, 4));
            exprs.extend(netlink::expr_bitwise_and_u32_be(
                NFT_REG_2,
                NFT_REG_2,
                lan.mask_u32(),
            ));
            exprs.extend(netlink::expr_cmp_eq_u32_be(NFT_REG_2, lan.network_u32()));
            exprs.extend(netlink::expr_meta_oifname(NFT_REG_1));
            exprs.extend(netlink::expr_cmp_eq_str(NFT_REG_1, wan_iface));
            exprs.extend(netlink::expr_nat_masquerade());
        }
        RouterRuleKind::ForwardLan => {
            // ip saddr <lan> accept
            exprs.extend(netlink::expr_payload_network(NFT_REG_2, SADDR_OFF, 4));
            exprs.extend(netlink::expr_bitwise_and_u32_be(
                NFT_REG_2,
                NFT_REG_2,
                lan.mask_u32(),
            ));
            exprs.extend(netlink::expr_cmp_eq_u32_be(NFT_REG_2, lan.network_u32()));
            exprs.extend(netlink::expr_immediate_verdict(netlink::NF_ACCEPT));
        }
        RouterRuleKind::ForwardReturn => {
            // ip daddr <lan> ct state related,established accept
            exprs.extend(netlink::expr_payload_network(NFT_REG_2, DADDR_OFF, 4));
            exprs.extend(netlink::expr_bitwise_and_u32_be(
                NFT_REG_2,
                NFT_REG_2,
                lan.mask_u32(),
            ));
            exprs.extend(netlink::expr_cmp_eq_u32_be(NFT_REG_2, lan.network_u32()));
            exprs.extend(netlink::expr_ct_state(NFT_REG_1));
            let mask = netlink::CT_STATE_ESTABLISHED | netlink::CT_STATE_RELATED;
            exprs.extend(netlink::expr_bitwise_and_u32(NFT_REG_1, NFT_REG_1, mask));
            exprs.extend(netlink::expr_cmp_neq_u32(NFT_REG_1, 0));
            exprs.extend(netlink::expr_immediate_verdict(netlink::NF_ACCEPT));
        }
    }
}

/// The full sync batch as pure message construction (testable without a
/// kernel): one atomic batch that creates the table, both chains and
/// three rules per LAN.
pub fn batch_messages(lans: &[LanNet], wan: &DefaultRoute, seq: u32) -> Vec<Vec<u8>> {
    let plan = sync_plan(lans, wan);
    let fam = netlink::family_byte(Family::Ip);
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    msgs.push(netlink::batch_begin(seq));
    msgs.push(netlink::msg_new_table(seq, fam, &plan.table));
    msgs.push(netlink::msg_new_chain(
        seq,
        fam,
        &plan.table,
        "postrouting",
        "nat",
        netlink::NF_INET_POST_ROUTING,
        POSTROUTING_PRIORITY,
        netlink::NF_ACCEPT,
    ));
    msgs.push(netlink::msg_new_chain(
        seq,
        fam,
        &plan.table,
        "forward",
        "filter",
        netlink::NF_INET_FORWARD,
        FORWARD_PRIORITY,
        netlink::NF_ACCEPT,
    ));
    for rule in &plan.rules {
        let mut exprs = Vec::new();
        build_rule_exprs(&mut exprs, rule, &wan.iface);
        msgs.push(netlink::msg_new_rule(seq, fam, &plan.table, rule.chain, &exprs));
    }
    msgs.push(netlink::batch_end(seq));
    msgs
}

// ------------------------------------------------------------------ sync

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterSyncRecord {
    pub table: String,
    pub lan_net: String,
    #[serde(default)]
    pub extra_nets: Vec<String>,
    pub wan_iface: String,
    pub wan_gateway: Option<String>,
    pub ts: i64,
}

#[derive(Debug)]
pub struct RouterSyncResult {
    pub message: String,
    pub table: String,
    pub wan_iface: String,
    pub ip_forward_changed: bool,
    /// nft-style text of what was installed (for the human + reports).
    pub ruleset: String,
}

pub fn router_sync() -> Result<RouterSyncResult> {
    let cfg = load_config()?;
    let lans = lans_for_sync(&cfg)?;
    raise_router(&lans)
}

fn nets_csv(lans: &[LanNet]) -> String {
    lans.iter()
        .map(|l| l.render())
        .collect::<Vec<_>>()
        .join(", ")
}

fn raise_router(lans: &[LanNet]) -> Result<RouterSyncResult> {
    if lans.is_empty() {
        bail!("no LAN nets to masquerade");
    }
    let wan = detect_wan()
        .context("no default route — cannot find the WAN face (router or cable down?)")?;

    let mut nl =
        Netlink::open().context("open netlink (need CAP_NET_ADMIN — sudo bulwark router sync)")?;
    let fam = netlink::family_byte(Family::Ip);

    // Stale rules from a previous sync (e.g. an old WAN face) die with
    // the table — a missing table here is fine and must not abort.
    let seq = nl.next_seq();
    let _ = nl.send_ack(&netlink::msg_del_table(seq, fam, ROUTER_TABLE));

    // Everything else goes in one atomic batch: if any step NACKs, the
    // kernel rolls the whole table back — no half-raised NAT.
    let seq = nl.next_seq();
    let msgs = batch_messages(lans, &wan, seq);
    nl.send_batch(&msgs)
        .context("kernel rejected the router table")?;

    let fwd_before = ip_forward_enabled().unwrap_or(false);
    enable_ip_forward()?;

    let extra_nets: Vec<String> = lans.iter().skip(1).map(|l| l.render()).collect();
    let rec = RouterSyncRecord {
        table: ROUTER_TABLE.into(),
        lan_net: lans[0].render(),
        extra_nets,
        wan_iface: wan.iface.clone(),
        wan_gateway: wan.gateway.map(|g| g.to_string()),
        ts: now(),
    };
    let rec_path = paths::router_sync_path();
    if let Some(parent) = rec_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&rec_path, serde_json::to_string_pretty(&rec)?)?;
    paths::chown_invoking_user(&rec_path);

    let gw = wan
        .gateway
        .map(|g| g.to_string())
        .unwrap_or_else(|| "?".into());
    let plan = sync_plan(lans, &wan);
    let nets = nets_csv(lans);
    Ok(RouterSyncResult {
        message: format!(
            "Router raised — {nets} masquerades out {iface} (via {gw})",
            iface = wan.iface,
        ),
        table: ROUTER_TABLE.into(),
        wan_iface: wan.iface,
        ip_forward_changed: !fwd_before,
        ruleset: plan.ruleset_text(),
    })
}

fn waiting_result(msg: String) -> RouterSyncResult {
    RouterSyncResult {
        message: msg,
        table: ROUTER_TABLE.into(),
        wan_iface: String::new(),
        ip_forward_changed: false,
        ruleset: String::new(),
    }
}

/// Remember an extra LAN (house AP) and raise NAT when a WAN face exists.
pub fn router_weave(iface: &str, net: &str) -> Result<RouterSyncResult> {
    let lan = parse_lan_net(net)?;
    let iface = iface.trim();
    if iface.is_empty() {
        bail!("iface must not be empty");
    }
    let mut weaves = load_weaves()?;
    weaves.retain(|w| parse_lan_net(&w.net).ok() != Some(lan));
    weaves.push(Weave {
        iface: iface.to_string(),
        net: lan.render(),
    });
    save_weaves(&weaves)?;
    if detect_wan().is_none() {
        return Ok(waiting_result(format!(
            "weave remembered {} on {} — no WAN, NAT waiting",
            lan.render(),
            iface
        )));
    }
    router_sync()
}

/// Forget an extra LAN weave; rebuild remaining NAT when WAN is up.
pub fn router_unweave(net: &str) -> Result<RouterSyncResult> {
    let lan = parse_lan_net(net)?;
    let mut weaves = load_weaves()?;
    weaves.retain(|w| parse_lan_net(&w.net).ok() != Some(lan));
    save_weaves(&weaves)?;
    if detect_wan().is_none() {
        return Ok(waiting_result(format!(
            "weave dropped {} — no WAN, NAT waiting",
            lan.render()
        )));
    }
    router_sync()
}

// ---------------------------------------------------------------- status

#[derive(Debug, Clone)]
pub struct RouterReport {
    pub lan_net: String,
    pub lan_iface: String,
    pub weaves: Vec<Weave>,
    pub wan: Option<DefaultRoute>,
    pub rules_state: TableState,
    pub ip_forward: Option<bool>,
    pub last_sync: Option<RouterSyncRecord>,
    /// True when the last sync targeted a different WAN face.
    pub stale_wan: bool,
}

pub fn router_status() -> Result<RouterReport> {
    let cfg = load_config()?;
    let wan = detect_wan();
    let rules_state = crate::aegis::table_state(ROUTER_TABLE, Family::Ip);
    let ip_forward = ip_forward_enabled();
    let last_sync = load_last_sync();
    let stale_wan = match (&last_sync, &wan) {
        (Some(rec), Some(w)) => rec.wan_iface != w.iface,
        _ => false,
    };
    Ok(RouterReport {
        lan_net: cfg.lan_net,
        lan_iface: cfg.lan_iface,
        weaves: load_weaves().unwrap_or_default(),
        wan,
        rules_state,
        ip_forward,
        last_sync,
        stale_wan,
    })
}

fn load_last_sync() -> Option<RouterSyncRecord> {
    let p = paths::router_sync_path();
    let text = fs::read_to_string(&p).ok()?;
    serde_json::from_str(&text).ok()
}

// ------------------------------------------------------- ip_forward switch

pub fn ip_forward_enabled() -> Option<bool> {
    fs::read_to_string(IP_FORWARD_PATH)
        .ok()
        .and_then(|s| parse_ip_forward_value(&s))
}

/// Pure value parser for `/proc/sys/net/ipv4/ip_forward`.
pub fn parse_ip_forward_value(s: &str) -> Option<bool> {
    match s.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Idempotent: writes only when the flag is not already on.
fn enable_ip_forward() -> Result<()> {
    if ip_forward_enabled() == Some(true) {
        return Ok(());
    }
    fs::write(IP_FORWARD_PATH, b"1\n").context("write ip_forward (need root)")?;
    Ok(())
}

// -------------------------------------------------- speaker probe (check)

/// One `/proc/net/arp` row. `complete` is false for failed lookups — the
/// kernel keeps an all-zero MAC row until the entry ages out, and that
/// must not count as "speaker seen".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub hw: String,
    pub iface: String,
    pub complete: bool,
}

pub fn parse_proc_arp(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let ip: Ipv4Addr = f.next()?.parse().ok()?;
            let _hwtype = f.next()?;
            let _flags = f.next()?;
            let hw = f.next()?.to_string();
            let _mask = f.next()?;
            let iface = f.next()?.to_string();
            let complete = hw != "00:00:00:00:00:00";
            Some(ArpEntry {
                ip,
                hw,
                iface,
                complete,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct SpeakerProbe {
    pub speaker_ip: Option<Ipv4Addr>,
    /// Complete ARP entry for the speaker, if any.
    pub arp: Option<ArpEntry>,
    /// Complete ARP entries on the speaker LAN (any host).
    pub lan_arp_seen: usize,
    /// Whether the configured speaker IP sits inside the speaker LAN.
    pub speaker_in_lan: Option<bool>,
    /// TCP probe of the HEOS CLI port; None when not attempted.
    pub reachable: Option<bool>,
}

/// Short TCP connect — an honest reachability probe (no ICMP privileges
/// needed, and the HEOS CLI answers on 1255 when the speaker is awake).
fn probe_tcp(ip: Ipv4Addr, port: u16) -> bool {
    let addr = std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port);
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok()
}

pub fn router_check() -> Result<SpeakerProbe> {
    let cfg = load_config()?;
    let lan = parse_lan_net(&cfg.lan_net)?;
    let speaker_ip = cfg
        .speaker_ip
        .as_deref()
        .and_then(|s| s.parse().ok());
    let arp_text = fs::read_to_string(PROC_ARP_PATH).unwrap_or_default();
    let entries = parse_proc_arp(&arp_text);
    let on_lan: Vec<&ArpEntry> = entries
        .iter()
        .filter(|e| e.iface == cfg.lan_iface && e.complete)
        .collect();
    let arp = speaker_ip.and_then(|ip| {
        on_lan
            .iter()
            .find(|e| e.ip == ip)
            .map(|e| (*e).clone())
    });
    let reachable = speaker_ip.map(|ip| probe_tcp(ip, HEOS_CLI_PORT));
    let speaker_in_lan = speaker_ip.map(|ip| lan.contains(ip));
    Ok(SpeakerProbe {
        speaker_ip,
        arp,
        lan_arp_seen: on_lan.len(),
        speaker_in_lan,
        reachable,
    })
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_route_single_default() {
        let text = "default via 192.168.8.1 dev enp39s0 proto dhcp src 192.168.8.186 metric 50\n";
        let r = parse_ip_route_default(text);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].iface, "enp39s0");
        assert_eq!(r[0].gateway, Some(Ipv4Addr::new(192, 168, 8, 1)));
        assert_eq!(r[0].metric, 50);
    }

    #[test]
    fn parse_ip_route_multi_picks_lowest_metric() {
        // Real box output: wired WAN at 50, USB tether lingering at 100.
        let text = "default via 192.168.8.1 dev enp39s0 proto dhcp src 192.168.8.186 metric 50 \n\
                    default via 192.168.243.231 dev enp49s0f3u1 proto dhcp src 192.168.243.49 metric 100 \n";
        let routes = parse_ip_route_default(text);
        assert_eq!(routes.len(), 2);
        let wan = pick_default_route(&routes).expect("a default route exists");
        assert_eq!(wan.iface, "enp39s0");
        assert_eq!(wan.gateway, Some(Ipv4Addr::new(192, 168, 8, 1)));
        assert_eq!(wan.metric, 50);
    }

    #[test]
    fn parse_ip_route_no_default() {
        let text = "192.168.8.0/24 dev enp39s0 proto kernel scope link src 192.168.8.186\n";
        assert!(parse_ip_route_default(text).is_empty());
        assert_eq!(pick_default_route(&[]), None);
    }

    #[test]
    fn parse_ip_route_default_without_gateway() {
        let r = parse_ip_route_default("default dev tun0 scope link\n");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].gateway, None);
        assert_eq!(r[0].iface, "tun0");
    }

    #[test]
    fn parse_proc_route_defaults_and_lan_route() {
        // Real /proc/net/route shape: two default routes (flags 0003 =
        // UP|GATEWAY) plus the speaker-LAN link route on enp39s0.
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    enp39s0\t00000000\t0108A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0\n\
                    enp49s0f3u1\t00000000\tE7F3A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    enp39s0\t000BA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let rows = parse_proc_route(text);
        assert_eq!(rows.len(), 3);
        let wan = pick_default_route(&rows_to_default_routes(&rows)).unwrap();
        assert_eq!(wan.iface, "enp39s0");
        assert_eq!(wan.gateway, Some(Ipv4Addr::new(192, 168, 8, 1)));
        assert_eq!(wan.metric, 50);
        // The speaker LAN link route (destination 192.168.11.0, no gateway)
        // must not be mistaken for a default route.
        let lan_row = rows
            .iter()
            .find(|r| r.destination == 0x000BA8C0)
            .expect("speaker LAN route");
        assert_eq!(lan_row.gateway, None);
        assert!(rows_to_default_routes(&rows).len() == 2);
    }

    #[test]
    fn lan_net_parse_and_match() {
        let lan = parse_lan_net("192.168.11.0/24").unwrap();
        assert_eq!(lan.mask_u32(), 0xFFFFFF00);
        assert_eq!(lan.network_u32(), 0xC0A80B00);
        assert!(lan.contains(Ipv4Addr::new(192, 168, 11, 51)));
        assert!(lan.contains(Ipv4Addr::new(192, 168, 11, 1)));
        assert!(!lan.contains(Ipv4Addr::new(192, 168, 8, 186)));
        assert!(!lan.contains(Ipv4Addr::new(192, 168, 12, 51)));
        assert!(parse_lan_net("192.168.11.0").is_err());
        assert!(parse_lan_net("192.168.11.0/33").is_err());
        assert!(parse_lan_net("nope").is_err());
        let full = parse_lan_net("10.0.0.0/8").unwrap();
        assert!(full.contains(Ipv4Addr::new(10, 255, 0, 1)));
        let host32 = parse_lan_net("192.168.11.51/32").unwrap();
        assert!(host32.contains(Ipv4Addr::new(192, 168, 11, 51)));
        assert!(!host32.contains(Ipv4Addr::new(192, 168, 11, 52)));
    }

    #[test]
    fn config_defaults_and_json() {
        let c = RouterConfig::default();
        assert_eq!(c.lan_net, DEFAULT_LAN_NET);
        assert_eq!(c.lan_iface, DEFAULT_LAN_IFACE);
        assert_eq!(c.speaker_ip, None);
        let json = r#"{"lan_net":"192.168.11.0/24","lan_iface":"enp39s0","speaker_ip":"192.168.11.51"}"#;
        let c: RouterConfig = serde_json::from_str(json).unwrap();
        assert_eq!(c.speaker_ip.as_deref(), Some("192.168.11.51"));
        // speaker_ip is optional
        let c: RouterConfig =
            serde_json::from_str(r#"{"lan_net":"10.0.0.0/24","lan_iface":"eth0"}"#).unwrap();
        assert_eq!(c.speaker_ip, None);
        // round-trip
        let c = RouterConfig {
            lan_net: "192.168.11.0/24".into(),
            lan_iface: "enp39s0".into(),
            speaker_ip: Some("192.168.11.51".into()),
        };
        let s = serde_json::to_string(&c).unwrap();
        let back: RouterConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back.speaker_ip, c.speaker_ip);
    }

    #[test]
    fn plan_renders_expected_rules() {
        let lan = parse_lan_net(DEFAULT_LAN_NET).unwrap();
        let wan = DefaultRoute {
            iface: "enp39s0".into(),
            gateway: Some(Ipv4Addr::new(192, 168, 8, 1)),
            metric: 50,
        };
        let plan = sync_plan(&[lan], &wan);
        assert_eq!(plan.table, "bulwark_router");
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(plan.rules[0].chain, "postrouting");
        assert_eq!(
            plan.rules[0].text,
            "ip saddr 192.168.11.0/24 oifname \"enp39s0\" masquerade"
        );
        assert_eq!(plan.rules[1].chain, "forward");
        assert_eq!(plan.rules[1].text, "ip saddr 192.168.11.0/24 accept");
        assert_eq!(plan.rules[2].chain, "forward");
        assert_eq!(
            plan.rules[2].text,
            "ip daddr 192.168.11.0/24 ct state related,established accept"
        );
        let rendered = plan.ruleset_text();
        assert!(rendered.contains("table ip bulwark_router"));
        assert!(rendered.contains("type nat hook postrouting"));
        assert!(rendered.contains("type filter hook forward"));
        assert!(rendered.contains("masquerade"));
    }

    /// Walk netlink messages and count nft message types.
    fn count_msg_types(msgs: &[Vec<u8>]) -> std::collections::BTreeMap<u16, usize> {
        let mut counts = std::collections::BTreeMap::new();
        for m in msgs {
            if m.len() < std::mem::size_of::<netlink::Nlmsghdr>() {
                continue;
            }
            let t = u16::from_ne_bytes([m[4], m[5]]);
            *counts.entry(t).or_insert(0) += 1;
        }
        counts
    }

    #[test]
    fn sync_batch_is_stable_and_complete() {
        // Idempotency without a kernel: same input → byte-identical
        // messages, and the batch creates table + 2 chains + 3 rules.
        let lan = parse_lan_net(DEFAULT_LAN_NET).unwrap();
        let wan = DefaultRoute {
            iface: "enp39s0".into(),
            gateway: None,
            metric: 0,
        };
        let a = batch_messages(&[lan], &wan, 7);
        let b = batch_messages(&[lan], &wan, 7);
        assert_eq!(a, b, "same (lan, wan) must give byte-identical batch");

        let counts = count_msg_types(&a);
        assert_eq!(
            counts.get(&netlink::NFNL_MSG_BATCH_BEGIN),
            Some(&1),
            "batch begin"
        );
        assert_eq!(
            counts.get(&netlink::NFNL_MSG_BATCH_END),
            Some(&1),
            "batch end"
        );
        assert_eq!(
            counts.get(&netlink::nft_msg_type(netlink::NFT_MSG_NEWTABLE)),
            Some(&1),
            "new table"
        );
        assert_eq!(
            counts.get(&netlink::nft_msg_type(netlink::NFT_MSG_NEWCHAIN)),
            Some(&2),
            "two base chains"
        );
        assert_eq!(
            counts.get(&netlink::nft_msg_type(netlink::NFT_MSG_NEWRULE)),
            Some(&3),
            "three rules"
        );

        let joined: Vec<u8> = a.concat();
        for needle in [
            &b"bulwark_router\0"[..],
            &b"postrouting\0"[..],
            &b"forward\0"[..],
            &b"nat\0"[..],
            &b"masq\0"[..],
            &b"filter\0"[..],
            &b"enp39s0\0"[..],
        ] {
            assert!(
                joined.windows(needle.len()).any(|w| w == needle),
                "batch must embed {needle:?}"
            );
        }
    }

    #[test]
    fn sync_batch_tracks_wan_change() {
        // A new WAN face changes the masquerade rule — the old iface's
        // rules cannot survive because sync rebuilds the whole table.
        let lan = parse_lan_net(DEFAULT_LAN_NET).unwrap();
        let wan_a = DefaultRoute {
            iface: "enp39s0".into(),
            gateway: None,
            metric: 0,
        };
        let wan_b = DefaultRoute {
            iface: "enp49s0f3u1".into(),
            gateway: None,
            metric: 0,
        };
        let a = batch_messages(&[lan], &wan_a, 7);
        let b = batch_messages(&[lan], &wan_b, 7);
        assert_ne!(a, b);
        let ja: Vec<u8> = a.concat();
        let jb: Vec<u8> = b.concat();
        let embeds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        assert!(embeds(&ja, b"enp39s0\0"), "old batch names the old face");
        assert!(embeds(&jb, b"enp49s0f3u1\0"), "new batch names the new face");
        assert!(!embeds(&jb, b"enp39s0\0"), "old face is gone after the change");
        // and the rendered plan names the new face
        let plan = sync_plan(&[lan], &wan_b);
        assert!(plan.rules[0].text.contains("enp49s0f3u1"));
    }

    #[test]
    fn two_lans_six_rules_and_unique() {
        let speaker = parse_lan_net(DEFAULT_LAN_NET).unwrap();
        let ap = parse_lan_net("192.168.42.0/24").unwrap();
        let wan = DefaultRoute {
            iface: "enp39s0".into(),
            gateway: Some(Ipv4Addr::new(192, 168, 8, 1)),
            metric: 50,
        };
        let plan = sync_plan(&[speaker, ap], &wan);
        assert_eq!(plan.rules.len(), 6);
        let texts: Vec<&str> = plan.rules.iter().map(|r| r.text.as_str()).collect();
        assert!(texts.iter().any(|t| t.contains("192.168.11.0/24") && t.contains("masquerade")));
        assert!(texts.iter().any(|t| t.contains("192.168.42.0/24") && t.contains("masquerade")));
        let msgs = batch_messages(&[speaker, ap], &wan, 3);
        let counts = count_msg_types(&msgs);
        assert_eq!(
            counts.get(&netlink::nft_msg_type(netlink::NFT_MSG_NEWRULE)),
            Some(&6),
            "two LANs → six rules"
        );
        let joined: Vec<u8> = msgs.concat();
        let embeds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        assert!(embeds(&joined, b"enp39s0\0"), "masquerade names the WAN face");
        assert!(embeds(&joined, b"masq\0"), "kernel expr is masq, not nat+MASQUERADE");
    }

    #[test]
    fn weave_json_roundtrip_and_lan_parse() {
        let w = Weave {
            iface: "wlp41s0".into(),
            net: "192.168.42.0/24".into(),
        };
        let s = serde_json::to_string(&vec![&w]).unwrap();
        let back: Vec<Weave> = serde_json::from_str(&s).unwrap();
        assert_eq!(back, vec![w]);
        assert_eq!(parse_lan_net("192.168.42.0/24").unwrap().addr, Ipv4Addr::new(192, 168, 42, 0));
        assert_ne!(parse_lan_net("192.168.42.0/24").unwrap(), parse_lan_net(DEFAULT_LAN_NET).unwrap());
    }

    #[test]
    fn last_sync_without_extra_nets_still_parses() {
        let json = r#"{"table":"bulwark_router","lan_net":"192.168.11.0/24","wan_iface":"enp39s0","wan_gateway":null,"ts":1}"#;
        let rec: RouterSyncRecord = serde_json::from_str(json).unwrap();
        assert!(rec.extra_nets.is_empty());
        assert_eq!(rec.lan_net, DEFAULT_LAN_NET);
    }

    #[test]
    fn arp_zero_mac_is_not_an_entry() {
        // Real /proc/net/arp rows from this box: speaker-LAN rows keep
        // all-zero MACs until a reply arrives — those must not count.
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.11.51    0x1         0x0         00:00:00:00:00:00     *        enp39s0\n\
                    192.168.11.5     0x1         0x2         11:22:33:44:55:66     *        enp39s0\n\
                    192.168.8.1      0x1         0x2         00:94:ec:31:2c:37     *        enp39s0\n";
        let entries = parse_proc_arp(text);
        assert_eq!(entries.len(), 3);
        let on_lan: Vec<&ArpEntry> = entries
            .iter()
            .filter(|e| e.iface == "enp39s0" && e.complete)
            .collect();
        assert_eq!(on_lan.len(), 2, "only rows with a real MAC count");
        let speaker = entries
            .iter()
            .find(|e| e.ip == Ipv4Addr::new(192, 168, 11, 51))
            .unwrap();
        assert!(!speaker.complete, "failed lookup is not a sighting");
    }

    #[test]
    fn ip_forward_value_parse() {
        assert_eq!(parse_ip_forward_value("1\n"), Some(true));
        assert_eq!(parse_ip_forward_value("0\n"), Some(false));
        assert_eq!(parse_ip_forward_value("1"), Some(true));
        assert_eq!(parse_ip_forward_value(" 0 \n"), Some(false));
        assert_eq!(parse_ip_forward_value("2\n"), None);
        assert_eq!(parse_ip_forward_value(""), None);
    }
}
