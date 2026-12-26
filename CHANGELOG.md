# Bulwark changelog

## v0.9.19 — highlight survives clipped rows (2026-12-26)

- **Root cause of the missing highlights:** `fit_ansi` stripped *every*
  ANSI escape when a line exceeded the box width, silently dropping the
  REV highlight of any selected row with clipped text — long window
  titles on the Windows screen (first row had the longest title) and
  long exe paths on Processes. This also hid part of the earlier
  "highlight skips" symptom; the pid-stable selection (v0.9.18) was
  already correct. Truncation now preserves style codes and appends a
  RESET so no style leaks into the box padding. Tests pin REV
  preservation through truncation, inner color survival, and width
  limits. Verified on the live TUI: the long-titled first Windows row
  now shows its highlight while truncated.

## v0.9.18 — highlight that does not skip (2026-12-26)

- **Pid-stable selection on the Processes and Windows screens.** The
  live lists mutate between 5 s rescans (processes come and go), and the
  old row-index selection made the highlight jump rows or vanish when
  the list shifted or shrank. Selection is now stored as a **pid**:
  navigation moves the pid, and the row index + scroll are derived each
  frame. If the selected process exits, the highlight falls back to a
  clamped in-bounds row instead of disappearing. Unit tests pin the
  shift, vanish, clamp, walk, and empty-list cases.

## v0.9.17 — processes & windows in the TUI (2026-12-26)

- **New P / W screens.** The TUI home menu gains **P**rocesses (every
  userspace process from /proc: pid, ppid, state, uid, comm, exe — kernel
  threads skipped) and **W**indows (opened X windows with owning pid and
  class, via `wmctrl -l -p -x`). Arrow-select, **K** asks for
  confirmation, **y** stops the process with the same SIGTERM→SIGKILL +
  journal path as Ward remediation. New one-shot CLI: `bulwark processes`,
  `bulwark windows`.
- **Kill safety hardened.** `ward::kill_process` now also refuses
  bulwark's own session chain (shell → terminal → window manager), so
  remediation cannot take down the desktop session; the CLI refuses
  pid 1 / self / own-chain *before* any sudo elevation prompt.
- **Bug fix:** the ward-kill subcommand is clap's `ward-kill`
  (kebab-case) — the old `wardkill` spelling in messages and in the
  sudo re-exec path was simply unrecognized. Messages and re-exec now
  use `ward-kill`.
- Evidence: 71 unit tests pass (new parser + chain-guard tests,
  including a spawned-child check); live-verified `bulwark processes`,
  `bulwark windows`, a real SIGTERM kill of a disposable `sleep`
  (journaled), and immediate refusals for pid 1 and the session chain;
  TUI screens and the K/y confirm prompt smoke-tested through a pty.
  Windows listing needs `wmctrl` (present on faeOS); without it the
  screen reports that honestly.

## v0.9.16 — the alarm stops shouting (2026-12-26)

- **Compressed + limited alarm.** The chime rode raw 0.45-FS sines; on
  real speakers the amp, not the sample, clipped. Synthesis now runs a
  soft-knee compressor (linear below half scale, tanh shoulder above)
  and peak-normalizes to a hard −10 dBFS ceiling: peak 10485 (was
  ~14700), crest 2.62 on the tone bursts, every sample provably at or
  under the ceiling. Sample-local on purpose — an envelope-follower
  gain-modulates inside a single 8 kHz tone cycle and adds the very AM
  harshness we are removing (test pins both properties).

## v0.9.15 — audit hardening (2026-12-26)

Findings from the full audit, fixed in severity order:

- **F1 (high): elevation trust.** `sudo bulwark …` re-executed
  `current_exe()`, and the launcher prefers the user-writable
  `~/.local/lib/faeos/bulwark` — a trojaned user engine could ride the
  user's own password to root. Elevation now runs
  `/usr/local/lib/faeos/bulwark` only when it is root-owned and not
  group/world-writable; anything else is refused. (TRUST backlog 2.)
- **F3: alarm rate limit.** A scan of decoy ports spawned one chime per
  connection. Beeps are now throttled to one per 2 s; every touch is
  still journaled.
- **F4/F6/F7: doors.** Failed binds are reported instead of leaving a
  silent gap; doors bind dual-stack (`::` with v4-mapped, IPv4
  fallback); concurrent sessions per door are capped at 8 with a
  "busy" reply — the decoy cannot be turned into a thread bomb.
- **F5: ward.log.** The Sentinel unit no longer appends through a shell
  (unbounded growth + exe path interpolated into `sh -c`). New
  `bulwark ward-log` writes through the same rotation law as
  ports.jsonl (8 MB × 2 generations, 0600).
- **F8: journal privacy.** ports.jsonl, ward.log, alerts.log and
  ALERT.json are created 0600 — connection history and process paths
  are nobody's business.
- TRUST.md backlog updated to match.

## v0.9.14 — the vault arcade (2026-12-26)

- **Honeypot games.** The decoy keys now hide behind three first-party,
  std-only games (no dependencies, no assets): **tetris** guards the fake
  IDs (door 2121), **snake** the fake cards (8022), **breakout** the fake
  medical records (1337). A peer on a decoy door who answers `p` to the
  offer plays the real game over the socket (ANSI frames, single-byte
  input) — every minute spent playing is a minute not spent attacking.
  Winning hands over the RSA-lookalike DECOY key and rings everything:
  `vault-key-handed` tripwire, ALERT.json, alerts.log, alarm.
- **`bulwark vault play <tetris|snake|breakout>`** — the owner walks the
  same road locally. Winning shows the decoy key and rings the tripwire
  (handling a key is handling a key, even for the owner).
- **Cleaner alarm.** The WAV is still a rising three-tone siren (659/880/
  1175 Hz, played twice, ~2.4s), but the tones now ride a full
  raised-cosine envelope at reduced amplitude — the old ramp clipped the
  ceiling and sounded like a distorted guitar shred on real speakers.
  Every tone fades in and out, no clicks. Regenerate with
  `bulwark vault init --force`.
- **Audit.** Hard caps everywhere: fixed-size boards (no peer-controlled
  allocation), reads bounded (1024B knock / 64B per game poll), knock
  5s / choice 30s / game wall-clock 300s / socket writes 10s; game input
  is single bytes, never a command language. ADVERSARIAL cards T9
  (garbage-flood must not panic, loop, or grow memory) and T10 (session
  caps) added. T9 executed live: 60s of random bytes across connections
  left RSS flat (6292→6296KB).
- **Evidence.** house 61 + glass 2 tests pass (9 new: LCG determinism,
  tetris line-clear win path + wall solidity, snake eat/grow/win +
  wall death + reverse refusal, breakout paddle bounce + brick clears +
  ball loss, session quit paths, finite small frames). Live end-to-end:
  a scripted bot won snake on door 8022 (~18s of play, 94 frames),
  received the decoy key, and the journal, ALERT.json, alerts.log and
  alarm all fired.

## v0.9.13 — the ward acts, the vault answers (2026-12-26)

- **Ward remediation.** Ward findings now carry the owning pid (and comm).
  In the TUI Ward screen, `K` on a finding asks to stop that process —
  `y` confirms (kills inline when you own it), Esc cancels. On the CLI:
  `bulwark wardkill <pid>` (elevates itself only when the target runs as
  another user). Every kill is journaled to `logs/ports.jsonl` as
  `process-kill / ward-remediation`. Refuses pid ≤ 1 and itself; SIGTERM
  with a 3-second grace, then SIGKILL, and reports honestly what died.
- **Honeypot Vault, phase 1.** `bulwark vault init` writes three decoy
  vaults — fake IDs, fake cards (Luhn-valid), fake medical records — plus
  RSA-lookalike canary key pairs and a `beep.wav`, all marked DECOY, under
  `~/.local/share/faeos/bulwark/vault/`. `bulwark vault serve` opens three
  protocol-costume doors (2121 ftp-ish ids, 8022 ssh-ish cards, 1337
  http-ish medical) as the invoking user, never root. Any connection that
  sends data trips the tripwire: journaled `honeypot-touch` event,
  `ALERT.json` updated, `vault/alerts.log` line, and a beep through the
  first available player. `bulwark vault status` and TUI menu 9 show the
  material and touch counts; a fresh touch (24h) turns the home posture
  to CARE and shows a TRIPWIRE line. `bulwark vault install` writes a
  hardened user systemd unit (NoNewPrivileges, ProtectSystem=strict,
  PrivateTmp, restricted address families) to keep the doors open.
- **Ward screen honesty.** The kill prompt notes that a deleted exe is
  often benign (a package updated while it ran).
- **Docs.** README CLI block gained `wardkill`, `aegis stats/port`, and
  `vault`; the tour gained a decoy-doors page; ADVERSARIAL card T8 added
  (vault must never serve real material and must run unprivileged).
- Evidence: house 52 + glass 2 tests pass (5 new vault tests: base64
  vectors, Luhn, PEM costume shape, WAV header, alert freshness math).
  Live smoke test: `vault init` → `vault serve` → knock on 2121 →
  tripwire journal + ALERT.json + alerts.log all fired, then daemon
  stopped cleanly.

## v0.9.12 — the ledger, visible (2026-12-26)

- **`aegis stats --live`.** Both tables — firewall verdicts and the live
  wire — redraw in place every `--every` seconds (default 2). The frame is
  width- and height-aware: columns shrink widest-first (cells truncate with
  `…` at a 3-char floor) and the wire table shows as many rows as the window
  fits, then `(+N more connections)`. Rendered via a new hand-rolled
  box-drawing `table` module (no new dependencies). One-shot `stats` keeps
  the full tables.
- **`aegis port who`.** Who owns each end of every live TCP connection, read
  from /proc (no ss/netstat). Loopback pairs collapse to one line from the
  client end (`zen(9123) → 127.0.0.1:8080 — served by llama-server(4431)`).
  Inbound is judged by OUR end of the wire — a fix from live testing where
  outbound dials to :443 were mislabeled because something local also
  listens on 443.
- **Fam column** in the stats table (ip/ip6 from the rule's saddr length);
  journaled events now say `ip port 8080` vs `ip6 port 8080`.
- **Tutorial** grew three pages: Ports by choice (menu 8, profiles, open/
  close), The ledger (stats / --live / port who / the journal file), and the
  home-screen page now lists menu 8. Scroll's Bulwark lesson updated to
  match.
- Evidence: house 47 + glass 2 tests pass (5 table tests incl. a 9-column
  narrow-terminal case; sentinel connection-pairing tests incl. the zen
  outbound-to-443 regression).

## v0.9.11 — verdict evidence + TUI menu fix (2026-12-24)

- **Phase 1.5, verdict counters.** Every port rule (allow in/out, deny in) now
  carries a kernel `counter` expression at apply time. `bulwark aegis stats`
  (root via the normal elevation path) dumps the live counters with our own
  netlink GETRULE code, diffs them against the previous snapshot
  (`aegis/stats.json`), prints the per-port table, and journals the deltas to
  `logs/ports.jsonl` (`why: aegis-verdicts`, packet counts + bytes). A counter
  that went backwards means the wall was re-applied — the baseline renews and
  no fake delta is invented. Existing walls must be re-applied once to gain
  counters (`sudo bulwark aegis apply <profile>` + confirm).
- Honesty: stats are aggregated per port/verdict, not per packet — per-packet
  attribution still needs nft log rules (later). Deltas are what the kernel
  counted, nothing inferred.
- **TUI fix:** menu row "8 Ports" opened Help (index off by one after the Help
  row moved); digits 1–8 and arrow+Enter now land on Ports.
- Evidence: house 38 + glass 2 tests pass, including a netlink rule-dump
  round-trip (port/verdict/counter decode) and counter-delta math.

## v0.9.10 — ports by choice, every change journaled (2026-12-24)

- **Port profiles you own.** `bulwark aegis profile list|new|show|delete`:
  user profiles live in `aegis/profiles/*.aegis` under your data dir, start
  from any bundled profile, and take `--rule "allow in tcp 8080"` lines.
  They are validated with the same parser at save time and apply through the
  same deadman + confirm path as bundled profiles (`aegis apply <name>`).
- **Open or close ports by choice.** `bulwark aegis port open|close tcp|udp
  <port> [--from <ip>] [--deadman N]`. Open appends an allow rule; close
  strips *every* allow for that port (first-match chain: a leftover allow
  would keep the port open while the deny below never fires) then appends a
  deny. Edits start from the wall's live policy text (pending → active →
  confirmed), are parse-validated before the kernel sees them, and go
  through the standard elevation + deadman flow.
- **Watch — the continuous port journal.** `bulwark watch --interval 5`
  diffs the listener table and logs JSONL to `logs/ports.jsonl`: RFC3339
  timestamps to the millisecond, protocol, local address, pid, process name
  and exe path, why the line exists (`sentinel-diff`, `aegis-port`), and —
  when the kernel tracks connection accounting (`/proc/net/nf_conntrack`) —
  bytes/packets per port; when it does not, the fields are absent, never
  guessed. Ephemeral-range UDP (resolvers, QUIC) is filtered as noise; TCP
  on the same range stays journaled (that is what a reverse shell looks
  like). `bulwark install` now also installs the `bulwark-watch.service`
  user service. Retention is the user's choice: `bulwark watch --max-mb N
  --generations M` (defaults 4 MB × 3 ≈ 12 MB worst case — sized for burst
  protection on a nearly-full disk; a quiet machine writes a few MB a
  *year*, so raising it for a year of history costs little).
- **TUI: menu 8 "Ports".** Pick a listening window, `o` to open, `x` to
  close, `l` to read the journal tail. Same CLI path, same deadman.
- Honesty note (TRUST): a journal line says what changed, who owned it,
  when, and why we recorded it. It cannot say what the firewall *verdict*
  was for a packet — that needs nft log rules, a later step.
- Evidence: `cargo test` — house 35 pass, glass 2 pass. Watch verified live:
  a spawned listener landed in the journal with full attribution; UDP
  ephemeral churn filtered. No firewall was applied on the dev host.

## unreleased

- `bulwark router weave --iface <lan> --net <cidr>` / `unweave --net <cidr>`:
  extra LAN NAT (house AP `192.168.42.0/24`) remembered in `router/weaves.json`
  and rebuilt with speaker LAN on the next sync. No WAN → weave remembered,
  NAT waits. Ether asks; Bulwark still owns nf_tables.
- Masquerade uses kernel expr `masq` (`nft_masq`). `nat` type MASQUERADE is
  EOPNOTSUPP. Router batch failures stay router-voiced (not Aegis).

## v0.9.9 m4g1c_gl4d14t0r (2026-10-11)

- Numbered ward. Personal host only; not audited, no nation-state claims. Cargo 0.9.9.


## v0.1-house (2026-09-26)

- House (`house/`) + glass (`glass/`) workspace in one repo. Seal lock/greeter
  moves in from faeOS; privilege/state/units stay separate.
- Honest posture: missing/unknown wall is never SAFE.
- Evidence: `cargo test` — house 9 + glass 2 pass.
- Holes: cold professional review (path D) not started; see `house/docs/ADVERSARIAL.md`.
