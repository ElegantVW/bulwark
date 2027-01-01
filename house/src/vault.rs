//! Vault — decoy doors and canary tripwires (Bulwark's honeypots).
//!
//! Three fake treasuries — ids, cards, medical — each guarded by an
//! RSA-lookalike key that is used nowhere and grants nothing. The decoy
//! daemon listens on inviting ports as the *invoking user*, never root,
//! and makes zero outbound connections. Any connection that knocks is a
//! tripwire: journaled, alarmed (visual + sound), counted.
//!
//! Honesty laws: the material is fake and marked as decoy in the
//! manifest; the daemon holds no secrets worth stealing; the alarm is
//! honest even when no sound player exists (logged, not silent-faked).

use crate::games::{self, Outcome};
use crate::paths;
use anyhow::Result;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

pub const SETS: [&str; 3] = ["ids", "cards", "medical"];

pub fn vault_dir() -> PathBuf {
    paths::data_dir().join("vault")
}

pub fn manifest_path() -> PathBuf {
    vault_dir().join("manifest.json")
}

pub fn alert_path() -> PathBuf {
    vault_dir().join("ALERT.json")
}

pub fn alerts_log_path() -> PathBuf {
    vault_dir().join("alerts.log")
}

pub fn beep_path() -> PathBuf {
    vault_dir().join("beep.wav")
}

// ── randomness / encoding (std only) ─────────────────────────────────

fn urandom(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Base64 (standard alphabet, padded). Small, no dependencies.
pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Luhn check digit — decoy card numbers must survive a paste into any
/// "validate" form to be believable bait.
pub fn luhn_check_digit(digits_without_check: &str) -> u32 {
    let mut sum = 0;
    let mut dbl = true; // rightmost payload digit doubles (check slot is 0)
    for c in digits_without_check.chars().rev() {
        let mut d = c.to_digit(10).unwrap_or(0);
        if dbl {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        dbl = !dbl;
    }
    (10 - (sum % 10)) % 10
}

/// An RSA-lookalike PEM blob. Not a key — random bytes in the costume
/// of one. The manifest marks every file as decoy.
pub fn fake_pem(kind: &str, bytes: usize) -> Result<String> {
    let raw = urandom(bytes)?;
    let body = b64(&raw);
    let mut out = format!("-----BEGIN {kind}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {kind}-----\n"));
    Ok(out)
}

// ── decoy content ─────────────────────────────────────────────────────

const FIRST: [&str; 8] = ["Ael", "Bram", "Cael", "Dor", "Eli", "Fen", "Gale", "Hollis"];
const LAST: [&str; 8] = ["Underbough", "Thatcher", "Wick", "Fernsby", "Marsh", "Quill", "Harrow", "Bloom"];

fn pick<T: Copy>(list: &[T; 8], rnd: &[u8], i: usize) -> T {
    list[rnd[i % rnd.len()] as usize % list.len()]
}

fn fake_id(n: usize) -> String {
    let rnd = urandom(16 * n).unwrap_or_else(|_| vec![7u8; 16 * n]);
    let mut out = String::from("## DECOY — vault canary material. Grants nothing. Reports touch.\n\n");
    for i in 0..n {
        let first = pick(&FIRST, &rnd, i * 2);
        let last = pick(&LAST, &rnd, i * 2 + 1);
        let number: String = urandom(4)
            .unwrap_or_else(|_| vec![1, 2, 3, 4])
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        out.push_str(&format!(
            "holder:  {first} {last}\nid-no:   GX-{number}-{year}\nissued:  registry of the outer court\nexpires: {year2}-02-29\nnotes:   bearer keys sealed separately\n\n",
            year = 2020 + (rnd[i] % 5) as u32,
            year2 = 2030 + (rnd[i + 3] % 9) as u32,
        ));
    }
    out
}

fn fake_cards(n: usize) -> String {
    let rnd = urandom(16 * n).unwrap_or_else(|_| vec![3u8; 16 * n]);
    let mut out = String::from("## DECOY — vault canary material. Grants nothing. Reports touch.\n\n");
    for i in 0..n {
        let bin = match rnd[i] % 3 {
            0 => "4",    // visa-shaped
            1 => "51",   // mastercard-shaped
            _ => "37",   // amex-shaped
        };
        let mut digits = String::from(bin);
        let want = 15 - digits.len();
        for j in 0..want {
            digits.push((b'0' + rnd[(i * 4 + j) % rnd.len()] % 10) as char);
        }
        let check = luhn_check_digit(&digits);
        digits.push((b'0' + check as u8) as char);
        out.push_str(&format!(
            "card:    {}**** **** **** {}\nholder:  {} {}\nexp:     {}/{}\ncvv:     ***\n\n",
            &digits[..1.min(digits.len())],
            &digits[digits.len().saturating_sub(4)..],
            pick(&FIRST, &rnd, i * 2 + 5),
            pick(&LAST, &rnd, i * 2 + 6),
            1 + (rnd[i + 1] % 12) as u32,
            28 + (rnd[i + 2] % 6) as u32,
        ));
    }
    out
}

fn fake_medical(n: usize) -> String {
    let rnd = urandom(16 * n).unwrap_or_else(|_| vec![5u8; 16 * n]);
    let mut out = String::from("## DECOY — vault canary material. Grants nothing. Reports touch.\n\n");
    for i in 0..n {
        out.push_str(&format!(
            "patient: {} {}\nmrn:     MRN-{:08x}\ndob:     19{:02}-{:02}-{:02}\nrecord:  annual review — no real findings\nward:    decoy wing, bed {}\n\n",
            pick(&FIRST, &rnd, i * 3),
            pick(&LAST, &rnd, i * 3 + 1),
            u32::from(rnd[i * 2]) << 8 | u32::from(rnd[i * 2 + 1]),
            50 + (rnd[i] % 49) as u32,
            1 + (rnd[i + 1] % 12) as u32,
            1 + (rnd[i + 2] % 28) as u32,
            (rnd[i + 3] % 40) as u32,
        ));
    }
    out
}

// ── manifest / state ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub generated_ts: String,
    pub decoy: bool,
    pub sets: std::collections::BTreeMap<String, Vec<VaultFile>>,
}

fn sha256_file(p: &Path) -> Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    let data = fs::read(p)?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok((hex::encode(h.finalize()), data.len() as u64))
}

pub fn init(force: bool) -> Result<String> {
    if manifest_path().exists() && !force {
        return Ok("vault already has canary material — use --force to regenerate".into());
    }
    let dir = vault_dir();
    fs::create_dir_all(&dir)?;
    let mut manifest = Manifest {
        generated_ts: crate::watch::now_rfc3339_ms(),
        decoy: true,
        sets: Default::default(),
    };
    for set in SETS {
        let sdir = dir.join(set);
        fs::create_dir_all(&sdir)?;
        let mut files = Vec::new();
        // the prize: an RSA-lookalike private key
        let key = sdir.join(format!("{set}_vault_rsa"));
        fs::write(&key, fake_pem("RSA PRIVATE KEY", 1190)?)?;
        let pubk = sdir.join(format!("{set}_vault_rsa.pub"));
        fs::write(&pubk, fake_pem("RSA PUBLIC KEY", 162)?)?;
        let records = sdir.join("records.txt");
        let text = match set {
            "ids" => fake_id(3),
            "cards" => fake_cards(4),
            _ => fake_medical(3),
        };
        fs::write(&records, text)?;
        for f in [key, pubk, records] {
            let (sha, len) = sha256_file(&f)?;
            files.push(VaultFile {
                path: f.display().to_string(),
                sha256: sha,
                bytes: len,
            });
        }
        manifest.sets.insert(set.into(), files);
    }
    write_beep(&beep_path())?;
    fs::write(
        &manifest_path(),
        serde_json::to_string_pretty(&manifest)?.as_bytes(),
    )?;
    Ok(format!(
        "canary material written to {} — decoys only, used nowhere",
        dir.display()
    ))
}

pub fn load_manifest() -> Option<Manifest> {
    fs::read_to_string(manifest_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertState {
    pub count: u64,
    pub last_ts: String,
    pub last_port: u16,
    pub last_set: String,
    pub last_peer: String,
    pub last_bytes: usize,
}

pub fn load_alert() -> AlertState {
    fs::read_to_string(alert_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// True when the last tripwire is younger than `hours`.
pub fn alert_is_fresh(hours: u64) -> bool {
    let a = load_alert();
    if a.count == 0 {
        return false;
    }
    // compare RFC3339 timestamps lexicographically — same format, same zone
    match parse_ts_minus_hours(&a.last_ts, hours) {
        Some(cutoff) => a.last_ts.as_str() >= cutoff.as_str(),
        None => false,
    }
}

fn parse_ts_minus_hours(ts: &str, hours: u64) -> Option<String> {
    // RFC3339 ms from watch::now_rfc3339_ms — "YYYY-MM-DDTHH:MM:SS.mmmZ"
    let t = parse_unix_ms(ts)?;
    Some(format_unix_ms(t.saturating_sub(hours as u128 * 3600 * 1000)))
}

/// Our own RFC3339-millis format → unix milliseconds (UTC only).
fn parse_unix_ms(ts: &str) -> Option<u128> {
    let date = ts.get(0..10)?;
    let time = ts.get(11..19)?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let mo: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    let mut it2 = time.split(':');
    let hh: i64 = it2.next()?.parse().ok()?;
    let mm: i64 = it2.next()?.parse().ok()?;
    let ss: i64 = it2.next().unwrap_or("0").parse().ok()?;
    let millis: u128 = ts.get(20..23)?.parse().ok()?;
    let secs = days_from_civil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss;
    Some((secs.max(0) as u128) * 1000 + millis)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn format_unix_ms(ms: u128) -> String {
    // minimal RFC3339 for our own comparisons (UTC)
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ── alarm ─────────────────────────────────────────────────────────────

fn tripwire(port: u16, set: &str, peer: &str, bytes: usize, why: &str, note: String) {
    let ts = crate::watch::now_rfc3339_ms();
    // 1) journal (same ledger every other event lands in)
    let ev = crate::watch::PortEvent {
        ts: ts.clone(),
        event: "honeypot-touch".into(),
        proto: Some("tcp".into()),
        local: Some(format!("port {port} ({set})")),
        state: None,
        pid: None,
        comm: None,
        exe: None,
        bytes: Some(bytes as u64),
        packets: None,
        why: why.into(),
        note: Some(note.clone()),
    };
    let _ = crate::watch::append_event(&paths::ports_log_path(), &ev);
    // 2) alert state + human log
    let mut a = load_alert();
    a.count += 1;
    a.last_ts = ts.clone();
    a.last_port = port;
    a.last_set = set.into();
    a.last_peer = peer.into();
    a.last_bytes = bytes;
    let _ = fs::create_dir_all(vault_dir());
    let _ = fs::write(alert_path(), serde_json::to_string_pretty(&a).unwrap_or_default());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(alert_path(), fs::Permissions::from_mode(0o600));
    }
    let line = format!("{ts} touch port {port} ({set}) from {peer} ({bytes}B) [{why}] {note}\n");
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(alerts_log_path())
    {
        let _ = f.write_all(line.as_bytes());
    }
    // 3) sound — best effort, honest when unavailable
    play_beep();
}

/// Minimum gap between alarm sounds. A port scan that knocks 200 times
/// must not spawn 200 chimes — the journal keeps every touch, the speaker
/// gets at most one per gap.
const BEEP_GAP_MS: u64 = 2000;

fn beep_allowed(now_ms: u64, last: &std::sync::atomic::AtomicU64) -> bool {
    use std::sync::atomic::Ordering;
    let prev = last.load(Ordering::Relaxed);
    // 0 = never beeped; first knock always rings
    if prev != 0 && (now_ms < prev || now_ms - prev < BEEP_GAP_MS) {
        return false;
    }
    last.store(now_ms, Ordering::Relaxed);
    true
}

fn beep_clock() -> &'static std::sync::atomic::AtomicU64 {
    use std::sync::atomic::AtomicU64;
    static LAST: AtomicU64 = AtomicU64::new(0);
    &LAST
}

fn play_beep() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if !beep_allowed(now, beep_clock()) {
        return;
    }
    let wav = beep_path();
    if !wav.is_file() {
        return;
    }
    for player in [["aplay", "-q"], ["paplay", ""], ["pw-play", ""]] {
        let mut cmd = Command::new(player[0]);
        if !player[1].is_empty() {
            cmd.arg(player[1]);
        }
        cmd.arg(&wav);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        if cmd.spawn().is_ok() {
            return; // first player that starts wins; child is reaped by init
        }
    }
    // no player — the journal entry already says everything; say it here too
    let _ = fs::write(vault_dir().join("sound.txt"), "no sound player found (aplay/paplay/pw-play) — alarm is visual + journaled only\n");
}

/// The alarm WAV: a rising three-tone chime, played twice — loud enough
/// to hear across a room, clean enough not to buzz the speaker.
/// 16-bit PCM mono 8kHz, ~2.4s, std-only synthesis.
pub fn write_beep(path: &Path) -> Result<()> {
    let rate = 8000u32;
    let tones: [(f32, f32); 3] = [(659.0, 0.28), (880.0, 0.28), (1175.0, 0.36)];
    let gap = 0.08f32;
    let mut samples: Vec<f32> = Vec::new();
    for _round in 0..2 {
        for (f, dur) in tones {
            let n = (rate as f32 * dur) as usize;
            for i in 0..n {
                let t = i as f32 / rate as f32;
                // full raised-cosine window: silence at BOTH ends — the
                // tone rises, peaks, and falls back to zero before the
                // gap, so no edge ever clips the ceiling
                let env = 0.5 * (1.0 - (2.0 * std::f32::consts::PI * t / dur).cos());
                let v = (t * f * 2.0 * std::f32::consts::PI).sin() * env;
                samples.push(v);
            }
            let g = (rate as f32 * gap) as usize;
            samples.extend(std::iter::repeat(0f32).take(g));
        }
        // a breath between the two chime rounds
        samples.extend(std::iter::repeat(0f32).take((rate as f32 * 0.25) as usize));
    }
    limit_and_compress(&mut samples);
    let pcm: Vec<i16> = samples.iter().map(|s| (*s * 32767.0) as i16).collect();
    let data_len = (pcm.len() * 2) as u32;
    let mut wav: Vec<u8> = Vec::with_capacity(44 + pcm.len() * 2);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&rate.to_le_bytes());
    wav.extend_from_slice(&(rate * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for s in pcm {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    fs::write(path, wav)?;
    Ok(())
}

/// Speaker-safety dynamics for the alarm: a soft-knee compressor tames
/// the crest factor (peaks pulled in, body kept), then the whole file is
/// peak-normalized well under full scale. Sample-local by design — an
/// envelope-follower gain-modulates within a single tone cycle at 8 kHz
/// and adds AM distortion, which is exactly the harshness we are killing.
/// The speaker amp — not the sample — is what clipped before; peaks far
/// below full scale plus a denser waveform fix that at the source.
fn limit_and_compress(samples: &mut [f32]) {
    const KNEE: f32 = 0.5; // below this: untouched
    const CEILING: f32 = 0.32; // final peak, ~ -10 dBFS
    let span = 1.0 - KNEE;

    for s in samples.iter_mut() {
        let a = s.abs();
        if a > KNEE {
            // soft 3:1-ish shoulder: tanh-compress only the excess
            let shaped = KNEE + span * ((a - KNEE) / span).tanh();
            *s = if *s < 0.0 { -shaped } else { shaped };
        }
    }
    // limiter: hard peak ceiling, then normalize INTO the ceiling so the
    // file is as loud as it may ever be — never a sample above it
    let peak = samples.iter().fold(0f32, |m, s| m.max(s.abs()));
    if peak > CEILING {
        let g = CEILING / peak;
        for s in samples.iter_mut() {
            *s *= g;
        }
    }
}

// ── the decoy daemon ─────────────────────────────────────────────────

pub fn serve(spec: &str) -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        bail!("the vault runs as YOU, never as root — decoys must not hold power");
    }
    load_manifest().ok_or_else(|| anyhow::anyhow!("no vault material — run: bulwark vault init"))?;
    let ports: Vec<u16> = spec
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if ports.is_empty() {
        bail!("no ports to open (e.g. --ports 2121,8022,1337)");
    }
    // Bind every door up front: a port that cannot open is REPORTED, never
    // a silent gap between the summary line and reality.
    let mut doors: Vec<(TcpListener, u16, String, &'static str)> = Vec::new();
    for (i, port) in ports.iter().enumerate() {
        let set = SETS[i % SETS.len()].to_string();
        match bind_door(*port) {
            Ok((listener, fam)) => doors.push((listener, *port, set, fam)),
            Err(e) => eprintln!("✦ vault door {port} did not open: {e}"),
        }
    }
    if doors.is_empty() {
        bail!("no door could be opened — ports taken or privileged?");
    }
    let opened: Vec<String> = doors
        .iter()
        .map(|(_, p, s, f)| format!("{p}/{s}/{f}"))
        .collect();
    println!(
        "✦ vault doors open: {} as {} — Ctrl-C to close",
        opened.join(" · "),
        whoami()
    );
    let mut handles = Vec::new();
    for (listener, port, set, _) in doors {
        handles.push(thread::spawn(move || serve_door(listener, port, &set)));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Dual-stack when the host allows it ("::" with v4-mapped covers both
/// families), else fall back to IPv4 only — a v6 stranger should meet the
/// same decoy door as a v4 one.
fn bind_door(port: u16) -> anyhow::Result<(TcpListener, &'static str)> {
    match TcpListener::bind(("::", port)) {
        Ok(l) => Ok((l, "v4+v6")),
        Err(v6_err) => TcpListener::bind(("0.0.0.0", port))
            .map(|l| (l, "v4"))
            .map_err(|v4_err| {
                anyhow::anyhow!("ipv6: {v6_err}; ipv4: {v4_err}")
            }),
    }
}

/// How many games/handshakes one door serves at once. Past the cap the
/// peer gets "busy" — the decoy cannot be turned into a thread bomb
/// against its own house.
const MAX_DOOR_SESSIONS: usize = 8;

fn serve_door(listener: TcpListener, port: u16, set: &str) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if live.load(Ordering::Relaxed) >= MAX_DOOR_SESSIONS {
            let mut s = stream;
            let _ = s.write_all(b"\r\nthe keep is busy - come back later\r\n");
            continue;
        }
        live.fetch_add(1, Ordering::Relaxed);
        let set = set.to_string();
        let live2 = live.clone();
        thread::spawn(move || {
            handle_conn(stream, port, &set, true);
            live2.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn whoami() -> String {
    std::env::var("USER").unwrap_or_else(|_| "unknown".into())
}

fn handle_conn(mut stream: std::net::TcpStream, port: u16, set: &str, _decoy: bool) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    // the costume: a plausible banner, zero material
    let banner = match set {
        "ids" => "220 vault key exchange — login required\r\n",
        "cards" => "SSH-2.0-OpenVault_1.0\r\nPassword: ",
        _ => "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"records\"\r\n\r\n",
    };
    let _ = stream.write_all(banner.as_bytes());
    let _ = stream.flush();
    let mut buf = [0u8; 1024];
    let got = stream.read(&mut buf).unwrap_or(0);
    tripwire(
        port,
        set,
        &peer,
        got,
        "vault-canary",
        format!(
            "decoy door knocked from {peer} — {}",
            if got > 0 { "sent data" } else { "probe only" }
        ),
    );
    // the offer: the key is behind the arcade game
    let game = games::game_for_set(set);
    let offer = format!(
        "\r\nThe keep answers only the worthy.\r\nWin {game} and the key is yours.\r\n(p) play the game · anything else: walk away\r\n"
    );
    let _ = stream.write_all(offer.as_bytes());
    let _ = stream.flush();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buf = [0u8; 64];
    let choice = stream.read(&mut buf).unwrap_or(0);
    if choice == 0 || !buf[..choice].iter().any(|b| *b == b'p' || *b == b'P') {
        let _ = stream.write_all(b"access denied\r\n");
        let _ = stream.flush();
        return;
    }
    journal_game(port, set, &peer, game, "accepted — game starts");
    let mut g = games::make_game(game, games::seed_from_os());
    let outcome = games::play_stream(g.as_mut(), &mut stream);
    journal_game(
        port,
        set,
        &peer,
        game,
        &format!("game over: {outcome:?}"),
    );
    match outcome {
        Outcome::Won => {
            // they played and won — hand over the DECOY and ring everything
            let body = key_for_set(set)
                .map(|k| k.replace('\n', "\r\n"))
                .unwrap_or_else(|| "(no material — vault not initialised)\r\n".into());
            let payload = format!(
                "\r\n## DECOY — you won the arcade. This key opens NOTHING.\r\n## Your play was logged. The vault reports touch.\r\n\r\n{body}\r\n"
            );
            let _ = stream.write_all(payload.as_bytes());
            let _ = stream.flush();
            tripwire(
                port,
                set,
                &peer,
                payload.len(),
                "vault-key-handed",
                format!("canary key handed to {peer} after winning {game} — decoy, reports touch"),
            );
        }
        Outcome::Lost => {
            let _ = stream.write_all("\r\nyou lost — the vault stays shut\r\n".as_bytes());
        }
        _ => {
            let _ = stream.write_all(b"\r\nthe vault stays shut\r\n");
        }
    }
    let _ = stream.flush();
}

fn journal_game(port: u16, set: &str, peer: &str, game: &str, note: &str) {
    let ev = crate::watch::PortEvent {
        ts: crate::watch::now_rfc3339_ms(),
        event: "honeypot-game".into(),
        proto: Some("tcp".into()),
        local: Some(format!("port {port} ({set})")),
        state: None,
        pid: None,
        comm: None,
        exe: None,
        bytes: None,
        packets: None,
        why: "vault-arcade".into(),
        note: Some(format!("{game} vs {peer}: {note}")),
    };
    let _ = crate::watch::append_event(&paths::ports_log_path(), &ev);
}

/// The decoy private key for a set, read from disk at handover time.
fn key_for_set(set: &str) -> Option<String> {
    fs::read_to_string(vault_dir().join(set).join(format!("{set}_vault_rsa"))).ok()
}

/// Local arcade: the owner plays the same games in the terminal. Winning
/// shows the decoy key (and rings the tripwire — handling a key is
/// handling a key, even for the owner).
pub fn play_local(game: &str) -> Result<String> {
    let set = games::set_for_game(game)
        .ok_or_else(|| anyhow::anyhow!("unknown game — try: tetris, snake, breakout"))?;
    let game = games::game_for_set(set);
    load_manifest()
        .ok_or_else(|| anyhow::anyhow!("no vault material — run: bulwark vault init"))?;
    let mut term = crate::tui::Term::new()?;
    let mut g = games::make_game(game, games::seed_from_os());
    let outcome = {
        let mut draw = |s: &str| {
            let _ = term.draw(s);
        };
        games::play_term(g.as_mut(), &mut draw)
    };
    term.restore()?;
    let port = match set {
        "cards" => 8022,
        "medical" => 1337,
        _ => 2121,
    };
    let who = format!("{} (local)", whoami());
    match outcome {
        Outcome::Won => {
            tripwire(
                port,
                set,
                &who,
                0,
                "vault-key-handed",
                format!("local player won {game} — decoy key displayed to its own owner"),
            );
            let key = key_for_set(set).unwrap_or_default();
            println!("\n✦ you won {} — here is the vault key for {set}:", game);
            println!("{}", key.trim_end());
            println!("\n  (DECOY — this key opens nothing; your play was journaled.)");
            Ok(format!("arcade: won {game} — decoy key shown, tripwire rung"))
        }
        Outcome::Lost => Ok(format!("arcade: lost {game} — the vault stays shut; try again")),
        Outcome::Quit => Ok("arcade: walked away".into()),
        Outcome::Timeout => Ok("arcade: ran out of time".into()),
    }
}

// ── user unit (hardened) ─────────────────────────────────────────────

pub fn install_unit() -> Result<String> {
    let exe = paths::systemd_escape_path(&std::env::current_exe()?)?;
    let data = paths::systemd_escape_path(&paths::data_dir())?;
    let unit_dir = crate::dirs_user_unit()?;
    paths::ensure_dir_nofollow(&unit_dir)?;
    let service = format!(
        r#"[Unit]
Description=Bulwark Vault (decoy doors + canary tripwires — unprivileged, zero egress)
After=default.target

[Service]
ExecStart={exe} vault serve
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={data}
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"#
    );
    let path = unit_dir.join("bulwark-vault.service");
    paths::atomic_write(&path, service.as_bytes(), 0o600)?;
    Ok(path.display().to_string())
}

pub fn status_lines() -> Vec<String> {
    let mut out = Vec::new();
    match load_manifest() {
        Some(m) => {
            let files: usize = m.sets.values().map(|v| v.len()).sum();
            out.push(format!(
                "material: {} decoy file(s) in {} set(s) — used nowhere",
                files,
                m.sets.len()
            ));
        }
        None => out.push("material: none — run `bulwark vault init`".into()),
    }
    let a = load_alert();
    if a.count == 0 {
        out.push("tripwires: quiet — no decoy door has been knocked".into());
    } else {
        out.push(format!(
            "tripwires: {} touch(es), last {} — port {} ({}) from {}, {}B",
            a.count, a.last_ts, a.last_port, a.last_set, a.last_peer, a.last_bytes
        ));
    }
    out.push(format!(
        "arcade: {} — win one to see its vault key (try: bulwark vault play tetris)",
        games::game_names()
            .iter()
            .enumerate()
            .map(|(i, g)| format!("{g}→{}", SETS[i]))
            .collect::<Vec<_>>()
            .join(" · ")
    ));
    out
}

// ── tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_matches_known_vectors() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn luhn_accepts_real_card_shape() {
        // known-valid Visa test number 4111111111111111
        let payload = "411111111111111";
        assert_eq!(luhn_check_digit(payload), 1);
        let payload2 = "550000555555555";
        // computed digit must make the whole string pass Luhn
        let full = format!("{payload2}{}", luhn_check_digit(payload2));
        let mut sum = 0;
        for (i, c) in full.chars().rev().enumerate() {
            let mut d = c.to_digit(10).unwrap();
            if i % 2 == 1 {
                d *= 2;
                if d > 9 {
                    d -= 9;
                }
            }
            sum += d;
        }
        assert_eq!(sum % 10, 0);
    }

    #[test]
    fn fake_pem_has_correct_costume() {
        let pem = fake_pem("RSA PRIVATE KEY", 1190).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END RSA PRIVATE KEY-----\n"));
        let lines: Vec<&str> = pem.lines().collect();
        // body lines are base64: full 64-char lines except a possibly short last one
        let body = &lines[1..lines.len() - 1];
        assert!(!body.is_empty());
        assert_eq!(body[0].len(), 64, "{}", body[0]);
        for l in body {
            assert!((1..=64).contains(&l.len()), "{l}");
            assert!(l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='));
        }
    }

    #[test]
    fn wav_has_valid_header_and_length() {
        let dir = std::env::temp_dir().join(format!("bulwark-vault-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("beep.wav");
        write_beep(&p).unwrap();
        let data = fs::read(&p).unwrap();
        assert_eq!(&data[0..4], b"RIFF");
        assert_eq!(&data[8..12], b"WAVE");
        let declared = u32::from_le_bytes([data[40], data[41], data[42], data[43]]) as usize;
        assert_eq!(data.len(), 44 + declared);
        // the alarm must be long enough to actually hear (>= 2s at 8kHz mono)
        assert!(declared >= 32_000, "alarm length {} bytes", declared);
        // speaker safety: hard ceiling at ~ -10 dBFS, silent at both ends
        let samples: Vec<i16> = data[44..]
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        let peak = samples.iter().map(|s| s.unsigned_abs()).max().unwrap();
        assert!(peak <= 11_000, "peak {peak} exceeds the limiter ceiling");
        let edge: u32 = samples[..80]
            .iter()
            .chain(samples[samples.len() - 80..].iter())
            .map(|s| s.unsigned_abs() as u32)
            .sum();
        assert!(edge / 160 < 900, "alarm edges are not silent (edge avg {})", edge / 160);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alert_freshness_math_is_honest() {
        // parse/format round trip
        let ts = "2026-12-26T10:00:00.000Z";
        let cutoff = parse_ts_minus_hours(ts, 1).unwrap();
        assert_eq!(cutoff, "2026-12-26T09:00:00.000Z");
        // a fresh timestamp is after its own cutoff
        assert!(ts >= cutoff.as_str());
    }
    #[test]
    fn alarm_never_chimes_faster_than_the_gap() {
        use std::sync::atomic::AtomicU64;
        let clock = AtomicU64::new(0);
        assert!(beep_allowed(1_000, &clock));
        // within the gap: refused, clock unchanged
        assert!(!beep_allowed(1_000 + BEEP_GAP_MS - 1, &clock));
        // after the gap: allowed again
        assert!(beep_allowed(1_000 + BEEP_GAP_MS, &clock));
        // clock going backwards (suspended machine): refused, not spammed
        assert!(!beep_allowed(500, &clock));
    }
    #[test]
    fn dynamics_limit_compress_and_never_clip() {
        // a full-scale sine: the compressor must pull the peaks down,
        // the limiter must keep every sample at or under the ceiling
        let n = 8000;
        let mut s: Vec<f32> = (0..n)
            .map(|i| {
                let t = i as f32 / 8000.0;
                (t * 880.0 * 2.0 * std::f32::consts::PI).sin()
            })
            .collect();
        limit_and_compress(&mut s);
        let peak = s.iter().fold(0f32, |m, x| m.max(x.abs()));
        assert!(peak <= 0.32 + 1e-4, "peak {peak} above the ceiling");
        // compression engaged: the soft knee flattens the tops, so the
        // loud part is denser than a raw sine's 0.707 rms/peak
        let rms = (s.iter().map(|x| x * x).sum::<f32>() / n as f32).sqrt();
        assert!(rms / peak > 0.55, "rms/peak {} — wave stayed spiky", rms / peak);
        // below the knee the curve is exact linear identity
        let mut quiet: Vec<f32> = vec![0.05, -0.05, 0.3, -0.3];
        limit_and_compress(&mut quiet);
        for (before, after) in [(0.05, quiet[0]), (-0.05, quiet[1]), (0.3, quiet[2]), (-0.3, quiet[3])] {
            assert!((before - after).abs() < 1e-5, "{before} became {after}");
        }
    }
}

