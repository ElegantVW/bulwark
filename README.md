![Bulwark hero](assets/hero/bulwark.svg)

# Bulwark — the lock 🛡️

faeOS **host ward**: front-door network lock (**Aegis**), file photo (**Purity**),
open windows (**Sentinel**), sneaky-stuff hunt (**Ward**).

**Seal** (screen lock / greeter, `glass/`) lives in this repo and seals the *glass*.
Bulwark (`house/`) watches the *house*. Same repo, separate domains — never share
privilege, state, or systemd units.

Linux personal host. Source-only (no prebuilt programs in git).

Status: personal ward, reports measurements with sources, says UNKNOWN when it cannot verify. Not audited — no nation-state/antivirus claims.

For: one Linux box + screen lock. Not for: enterprise, compliance, public servers.

## Look

![Bulwark TUI home](assets/screenshots/bulwark-tui.png)
![Bulwark status](assets/screenshots/bulwark-status.png)
![Typing bulwark status](assets/screenshots/prompt-type.gif)
![Seal lock face](assets/screenshots/seal-lock.png)

```
_|_|_|_    .---. 
|_____|    |   | 
_|_|_|_    |---| 
|_____|    |[+]| 
  | |      |___| 
```

**Ambition (path D):** someday survive cold professional review and become the
default faeOS host ward for most users — **small steps**, evidence each time.

**Now:** when Aegis is raised, strangers do not get a free inbound door, and the
shield **reports what it measured**. Next gates: [house/docs/TRUST.md](house/docs/TRUST.md) (Bulwark is
not the attacker) → [house/docs/ADVERSARIAL.md](house/docs/ADVERSARIAL.md) (sandbox attack
cards). Glass lock: [glass/docs/seal.md](glass/docs/seal.md). Agent notes: [AGENTS.md](AGENTS.md).

## Requirements

- Linux (nftables / netlink)
- Rust stable (`cargo`)
- Root (sudo) to **raise / release** Aegis

## Build & plug into faeOS

```bash
git clone git@github.com:ElegantVW/bulwark.git ~/bulwark
cd ~/bulwark && ./build.sh install
```

| What | Where |
|------|--------|
| Real binary | `~/.local/lib/faeos/bulwark` |
| Public command | `~/bin/bulwark` (thin launcher) |

Install alone does **not** raise the wall. Next:

```bash
# Raise / release / system-install ask for your password via sudo when needed.
# Bulwark never stores or prints that password. State stays under *your* home
# (even when elevated), not /root.

bulwark aegis apply desktop    # prompts for password, then raises Aegis
bulwark aegis confirm          # keep the lock (no password)
bulwark install --system       # prompts again — wall restores on reboot
bulwark                        # look — mood must tell truth
```

Profiles: **`desktop`** (default laptop — **no SSH**), `strict`, `server-ssh` (opens 22), **`goblind`** (desktop + world TCP 25/465/993 for company MX).

Boot restore uses `bulwark-aegis.service` → `aegis restore` with the last
**confirmed** policy under `/var/lib/bulwark/`. Release Aegis clears that so
reboot does not bring the wall back.

Full engines contract: [faeOS docs/engines.md](https://github.com/ElegantVW/faeOS/blob/main/docs/engines.md).

## Voice (humans)

| You say | Machine |
|---------|---------|
| bare `bulwark` | TUI — full look at the shield |
| `bulwark status` / look | one-shot plain report |
| Raise Aegis / Aegis protect | `sudo bulwark aegis apply desktop` + confirm |
| Release Aegis | `sudo bulwark aegis undo` |
| Ward report | `bulwark ward` |
| Purity photo | `bulwark purity baseline` |

No devops hospital words. All ages.

## SAFE / CARE / DANGER

- **SAFE** — Aegis ON in the kernel, Purity photo OK, no Ward crises, no fae AI ports on the LAN.
- **CARE** — wall off, cannot check wall, no photo yet, soft findings, or public windows.
- **DANGER** — Ward serious, files changed, or a magic service port faces the whole network.

Missing wall ⇒ **never** SAFE.

## CLI (scripts)

```
bulwark                  # TUI
bulwark status|ports|ward
bulwark processes        # every running process (/proc only)
bulwark windows          # opened X windows + owning pids (needs wmctrl)
bulwark ward-kill <pid>  # stop a process (SIGTERM→SIGKILL, journaled)
bulwark aegis show|status|apply <profile>|confirm|undo
bulwark aegis stats [--live]|port open|close|who
bulwark vault init|serve|status|install
bulwark vault play tetris|snake|breakout   # win the arcade, see the decoy key
bulwark router status|sync|check|weave|unweave
bulwark purity baseline|check
bulwark install|uninstall [--purge]
bulwark tour
```

The TUI has **P**rocesses and **W**indows screens: arrow-select a row,
**K** asks for confirmation, **y** stops the process (SIGTERM, short
grace, then SIGKILL — the kill is journaled with who/why). Kills refuse
pid 1, bulwark itself, and bulwark's own session chain (shell → terminal
→ window manager), so the desktop session cannot be taken down by
remediation. Other users' processes need `sudo bulwark ward-kill <pid>`.
The Windows screen needs `wmctrl`; without it it says so instead of
claiming there are no windows.

## Verify checklist (second machine / after reboot)

```bash
bulwark status                 # never SAFE if wall missing
bulwark aegis apply desktop    # password prompt
bulwark aegis confirm
bulwark install --system
# reboot, then:
systemctl status bulwark-aegis.service --no-pager
# optional: sudo nft list table inet bulwark | head
```

## Break-glass (operator)

If a bad raise locks you out of something you need, from a local console:

```bash
bulwark aegis undo             # password prompt
# or: sudo nft delete table inet bulwark
```

## State

`$XDG_DATA_HOME/faeos/bulwark/` (or `BULWARK_DIR`).

## License

MIT — see [LICENSE](LICENSE).
