# Bulwark changelog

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
