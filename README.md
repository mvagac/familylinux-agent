# FamilyLinux agent

The native part of FamilyLinux. A root daemon on the child's computer that tracks sessions and apps,
counts screen time and enforces the policy. It works with the FamilyLinux website (https://familylinux.org) or on
its own with the `familylinux` command.

- [`docs/what-the-agent-does.md`](docs/what-the-agent-does.md): everything it changes, reads, keeps and sends
- [`docs/agent.md`](docs/agent.md): the design (tracking, time accounting, enforcement, network, tamper resistance)
- [`docs/protocol.md`](docs/protocol.md): the connection to the server
- [`docs/cli.md`](docs/cli.md): the `familylinux` command
- [`docs/browser-extension.md`](docs/browser-extension.md): the browser extension (design and spike)
- [`docs/spikes/`](docs/spikes/): the prototypes each part started from

## Layout

```
crates/common   familylinux-common: config, policy document, agent ↔ server protocol, local IPC types
crates/agent    familylinux-agent: the daemon (one module per part, see src/main.rs)
crates/cli      familylinux: CLI for everyone (status, report) and root (init, child, time, window, grant, …)
browser/        the browser extension (extension/), its native messaging host (host/), build.py and sign-firefox.sh
examples/       policy.json: example policy, also used by the tests
packaging/      systemd unit and default config for the .deb
dev/            configuration for running from the source tree without root, root test scripts
```

Agent modules (`crates/agent/src`):

| Module | Part | Status |
|---|---|---|
| `ipc` | local Unix socket for the CLI, the tray, the code window and PAM | ✅ status, report, policy get/set, grant, lock/logout, test-lock, message, learning, login check, enroll/unenroll, offline codes (redeem) |
| `state` | shared state, shutdown signal | ✅ |
| `sessions`, `logind` | logind over D-Bus: sessions, active/locked/idle, lock/terminate | ✅ spike done (`docs/spikes/logind.md`) |
| `processes`, `proc_events`, `procfs`, `apps` | kernel process events, `/proc`, app identification | ✅ spike done (`docs/spikes/processes.md`) |
| `input` | last keyboard/mouse/touch/gamepad activity (evdev) | ✅ spike done (`docs/spikes/input.md`) |
| `notifier` | notifications on the child's session bus (a helper running as the child), "Enter a code" | ✅ (`docs/spikes/notifier.md`) |
| `screen_locker` | the desktop's own locker (Cinnamon, MATE, XFCE; `--lock-helper`) and checking a "locked" mark against it (`--lock-check`, `fake_lock`) | ✅ |
| `enforcer` | warnings, lock (relock, fallback to logout), grace → logout → kill leftovers, lock test, closing apps | ✅ phase 1, 3 |
| `exec_guard` | refusing to start a blocked app or one out of time (fanotify) | ✅ phase 3 |
| `familylinux pam-check`, `login` (common) | PAM login check | ✅ spike done (`docs/spikes/pam.md`) |
| `accounting` | screen time per child (session in use + recent input), balances, app time | ✅ phase 1 |
| `store` | SQLite ledger: minutes, app time, grants, events, domain counts; 90 days | ✅ phase 1 |
| `groups` | keeps the `familylinux-child` group in step with the policy (root) | ✅ phase 1 |
| `network`, `dns`, `dnsmsg` | nftables rules per child, DNS proxy (public blocklists and bundles: later) | ✅ (`docs/spikes/network.md`) |
| `learn` | whitelist learning | ✅ |
| `browser_policies` | secure DNS off in Firefox and Chromium-based browsers; the extension force-installed, Chrome's incognito off | ✅ (the extension: to test) |
| `browser`, `familylinux browser-host` | the browser extension's reports: the site in front, the open tabs a rule blocks now (`browser/`) | 🧪 packaged, to test (`docs/browser-extension.md`) |
| `tamper` | self-checks: killed, clock moved, PAM or nft rules removed | ✅ |
| `reports` | the daily report (`familylinux report`, `report.day`) | ✅ |
| `offline_code` | checking offline codes | ✅ |
| `uplink` | WebSocket to the server: enrollment, hello, heartbeat, reports, commands, shared time, outbox | ✅ phase 2 |

## Development

```sh
cargo build
cargo test
cargo clippy --all-targets
cargo fmt
```

Run without root: sessions, apps, screen time, notifications, the DNS proxy and the CLI work; input devices,
firewall rules and the group need root. The dev config has `dry_run = true`: locks and logouts are only logged,
so you can make your own account a child. The CLI accepts changes from the agent's own uid like from root.

```sh
cargo run -p familylinux-agent -- --config dev/agent.toml          # the agent (no policy yet)
alias fl='cargo run -q -p familylinux -- --socket target/dev/agent.sock'
fl init && fl child add me --user $USER && fl time me 2m            # in another terminal
fl status; fl report; fl grant me 5m; fl policy show
cargo run -p familylinux-agent -- --config dev/agent.toml --check  # just check config + policy
```

Or start from the example policy: `mkdir -p target/dev && cp examples/policy.json target/dev/policy.json`.

Real enforcement (root, a test account `fltest`, 3 minutes, then logout or lock): `sudo dev/test-enforcement.sh [lock]`.
App rules and web filtering (root, `fltest`; part 1 checks itself without a login, part 2 is a graphical login):
`sudo dev/test-apps-dns.sh`.

Running apps of every regular user: `./target/debug/familylinux-agent --config dev/agent.toml --probe-processes 10`

Test notification on a user's desktop (root, or your own uid): `./target/debug/familylinux-agent --config dev/agent.toml --test-notify $(id -u)`

DNS proxy of the first child (works without root): `dig @127.0.0.1 -p 5301 tiktok.com`.
Firewall rules: `./target/debug/familylinux-agent --config dev/agent.toml --print-ruleset`; with the agent
running as root, `sudo dev/test-network.sh` tests everything as uid 1001.

Login check (PAM): `PAM_TYPE=account PAM_USER=<user> PAM_SERVICE=lightdm ./target/debug/familylinux --socket target/dev/agent.sock pam-check --config dev/agent.toml`;
the real PAM test (root, `pamtester`): `sudo dev/test-pam.sh`.

Input devices (needs root): `sudo ./target/debug/familylinux-agent --config dev/agent.toml --probe-input 30`

Log level: `log_level` in the config, or `RUST_LOG=familylinux_agent=trace`.

## Packaging

```sh
cargo install cargo-deb          # once
rustup target add x86_64-unknown-linux-musl; sudo apt install musl-tools   # once
browser/build.py                 # the browser extension: target/browser/ (docs/browser-extension.md)
cargo build --release --workspace --target x86_64-unknown-linux-musl
cargo deb -p familylinux-agent --no-build --target x86_64-unknown-linux-musl
# → target/x86_64-unknown-linux-musl/debian/familylinux-agent_<version>-1_amd64.deb
```

Static (musl): the package runs on Debian 12+, Ubuntu 22.04+ and Linux Mint 21+, whatever glibc the build machine
has (a build linked against Debian 13's glibc needs 2.39 and does not start on Debian 12). What older systems still
need: Linux 5.0+ (the exec guard's `FAN_OPEN_EXEC_PERM`), systemd-logind, nftables with JSON (`nft -j`).
`deploy/deploy.sh --agent` builds it this way.

The package installs `/usr/sbin/familylinux-agent`, `/usr/bin/familylinux`, `/etc/familylinux/agent.toml`
(a conffile), the systemd unit and the PAM profile. The maintainer scripts (`packaging/debian/`):

- **install / upgrade:** create the group `familylinux-child`, turn the PAM check on (`pam-auth-update --package`;
  it refuses only members of that group), enable and start the agent (restart after an upgrade), print the
  setup steps (`sudo familylinux init`, …)
- **remove:** the PAM check off first (while `/usr/bin/familylinux` still exists), then the agent stops;
  the policy and the database stay
- **purge:** the policy, the database (`/var/lib/familylinux`) and the group are deleted

On another computer: `sudo apt install ./familylinux-agent_0.1.0-1_amd64.deb` (apt installs the dependencies).
Tested in a Debian 13 container (install, PAM lines, fail-closed check, remove, purge).

`deploy.sh --agent` builds it static with musl (`x86_64-unknown-linux-musl`), so the package runs on Debian 12+,
Ubuntu 22.04+ and Linux Mint 21+. A plain `cargo deb` on Debian 13 needs glibc ≥ 2.39 (Debian 13, Ubuntu 24.04+,
Linux Mint 22+).

## Rules

- No `unsafe` (workspace lint). If a spike needs it (netlink, evdev), it goes behind a small, reviewed module.
- Secrets (enrollment and offline codes, device secret) are never logged.
- The agent accepts only the commands `uplink.rs` knows (`command_request`; ADR-005) and never runs code from the server.

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
