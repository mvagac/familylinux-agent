# Linux agent design (`familylinux-agent`)

In short, everything the agent changes, reads, keeps and sends: [what-the-agent-does.md](what-the-agent-does.md).

Status: **describes what is built**; what is planned is marked *later*. Written in **Rust** (ADR-001). Runs as
**root** under systemd (`Restart=always`). It uses system-level data sources; for what must happen on the child's
desktop (notifications, the tray icon, the code window, some screen lockers) it starts small helpers as the child.

## 1. Data sources

| What | Source | Notes |
|---|---|---|
| Sessions (login/logout, active, locked, seat, TTY vs graphical) | logind D-Bus `org.freedesktop.login1` (signals `SessionNew/Removed`, properties `Active`, `LockedHint`, `IdleHint`, `Type`, `User`) | Covers graphical, TTY and SSH sessions. Switching users is visible through `Active` |
| Process start/exit | Netlink **proc connector** (`CN_PROC`: fork, exec, exit, uid, comm) | Real-time (root; kernel ≥ 6.6 also without). Fallback: scan `/proc` every 2 s. Resync every 30 s and after lost events |
| Process details | `/proc/<pid>/{status,exe,cmdline,cgroup,stat}` | UID, exe path, cmdline, CPU time, systemd cgroup (`user-<uid>.slice`) |
| Keyboard and mouse activity | `/dev/input/event*` (evdev, root) | **Only the time of the last input is stored. Key codes are never read or logged** (privacy) |
| DNS queries per child | built-in DNS proxy (see §5) | Domain, time, allowed or blocked |

## 2. Identifying apps
The implemented order (catalog → Steam/Wine → cgroup scope → `.desktop` → parent) is described in `docs/spikes/processes.md`.
Map processes to "apps" with a rule catalog:

*Implemented:* a small catalog is built into the agent (`common/src/catalog.json`: games started through Java or a
launcher, which `.desktop` files do not name); the policy's `appCatalog` adds to it and overrides entries by id.


- Match on `exe` path, `comm`, or a regex on `cmdline`.
- Examples:
  - `java … net.minecraft…` or `…/.minecraft/…` → **Minecraft**
  - `reaper SteamLaunch AppId=570` → **Steam game 570**
  - `wine*`/`*.exe` → name from the `.exe` in the cmdline
  - `firefox`, `chrome`, `chromium` → **Browser** (the detail comes from DNS logs)
  - Anything else: use `Name=` from the `.desktop` file matching the exe, otherwise the exe basename.
- An app can have a **category** (game, browser, education, communication, system), so
  quotas can be set per category.
- Not apps: the user's background services (`session.slice`, `background.slice`), GNOME apps started as a service
  (`--gapplication-service`, e.g. GNOME Software's update checks) and login autostart entries hidden from the menu
  (`NoDisplay=true`); helper processes belong to their app (the parent's).

## 3. Time accounting

**The family's clock** (`familylinux_common::clock`): days, allowed hours, internet windows, events and reports
use the wall time in the policy's `timezone` (an IANA name, checked when the policy is validated), not the
computer's zone. Without a policy the computer's zone is used. Summer time comes from the zone database built into
the agent (chrono-tz). Changing the zone in the middle of a day moves the day boundary: the screen time already
counted stays on the date it was counted under. Clock jumps are measured on UTC.

**Screen time** counts one second when **all** of these hold for a child's UID
(note: `LockedHint`/`IdleHint` are only set by some desktops, so input activity is the main signal, see `docs/spikes/logind.md`):
- it has a session that is `Active` (on the seat in front, not switched away) and not `LockedHint`,
- **and** there was input from `/dev/input` within the last N minutes (default 5), **or** the
  child has an app marked "counts while idle" running (e.g. video or a game with audio).

Several sessions of the same child (e.g. graphical + TTY) count once, not twice.

Implemented in phase 1 (`accounting.rs`): N = 5 min; the "counts while idle" apps are those of the category
`media` (video players by their `.desktop` categories), which keeps a film counting. A video in a browser stops
counting after 5 min without input (open question 1). Without access to the input devices (not root) every
second of a session in use counts. While a child is out of time (the grace period before a logout, a screen that
should be locked) nothing counts, so a grant of 30 min gives 30 min. A grant does not extend a time window.

**App time:** every app of the child that runs during a counted second gets the second, so open apps add up to
more than the screen time (the report says so). Without focus data this is an approximation; *later* the
desktop helper could tell which app is in front.

**Clock safety**
- Count usage with `CLOCK_MONOTONIC` deltas, so changing the wall clock or suspending doesn't create or remove time.
- Decide day boundaries with the wall clock, but detect jumps (monotonic vs. wall drift greater than 2 min)
  → report the tamper kind `clock_jump`. Not the clock's first synchronisation after boot: a jump while the clock was
  not yet synchronised, after which it is (`NTPSynchronized` from systemd-timedated, the kernel's flag whichever
  time service sets it), is only logged; it is a hardware clock that is off, corrected once the network is up.
  The server's time comes in every `ack` but is only logged (*later*: use it
  as the authority for "today").

**Ledger:** each counted interval is persisted to SQLite every 10 s, so the balance survives a
crash or a hard power-off (at most 10 s are lost).

**Balance** (published every second): `limit = quota of the day + grants`, `quota left = limit − used − used
elsewhere` (shared daily time: what the server last said the child used today on the family's other computers,
`balance.update`; kept in the store, never lowered within a day); grants are the larger of this computer's and
all computers' (`grantedSeconds` of `balance.update`),
`window left` = time until the current window ends (windows that touch are followed, also across midnight),
`remaining = min(quota left, window left)`. This drives the warnings, the limit and the PAM check.

## 4. Enforcement

| Situation | Action |
|---|---|
| T−10/5/1 min | Desktop notification with an "Enter a code" button: the agent sends `org.freedesktop.Notifications` on the child's **session bus** (`/run/user/<uid>/bus`) as that user: the agent starts itself again with the child's uid (`--notify-helper`) and never connects to the child's bus as root. This is generic, not desktop specific. The tray icon's tooltip shows the time left. A TTY-only session gets no warning (*later*) |
| T = 0, `limitAction: logout` (default) | `LockSession` (a courtesy; ignored by some desktops) → `graceSeconds` (60) → `TerminateUser(uid)` via logind |
| T = 0, `limitAction: lock` | `LockSession`, and on Cinnamon, MATE and XFCE also the desktop's own locker through a helper running as the child, which keeps `LockedHint` true while that locker is active (`screen_locker.rs`); then check that `LockedHint` turns true within 10 s. While the child is out of time, lock again whenever the session is unlocked, or when input arrives while LockedHint is false. **If locking doesn't take effect → log out instead** (event "lock failed, logged out" in the child's day). Apps stay open (homework isn't lost), but games keep running in the background (audio, downloads) |
| Lock test | `command.test_lock` (or `familylinux test-lock`): lock the child's active session, wait for `LockedHint`, answer `lockTestOk`/`lockTestFailed` in `command.result`. The parent's immediate lock (`command.lock_now`, `familylinux lock`) does the same check and remembers it, so the website has no separate test |
| A "locked" mark that is not true | A child may set logind's `LockedHint` on their own session. When a child's session is marked locked, the agent asks the desktop's locker (Cinnamon, MATE, XFCE, GNOME, KDE) through a helper running as the child (`--lock-check`); if it says twice that it is not active, the mark is cleared and `fake_lock` reported. Desktops without a locker to ask (sway, …): the mark is trusted |
| Leftovers | After terminating, SIGKILL every process with that UID (cgroup `user-<uid>.slice` → `cgroup.kill`) |
| Login outside allowed time | **PAM:** `pam_exec.so` (account stage), only for members of the `familylinux-child` group, runs `familylinux pam-check`, which asks the agent over the Unix socket and refuses the login with a message (`docs/spikes/pam.md`). Fallback: if a session appears anyway, terminate it within 1 s |
| Out of time while logged in again (PAM bypassed, e.g. a session that existed before the policy) | A new session is ended at once, without a grace period. Sessions already ended are not ended again while logind still lists them (a console session stays `closing` for a while) |
| Grant during the grace period | The logout is cancelled (event `limit-cancelled`) |
| Agent restart while out of time | A new warning and grace period (the phase is not saved) |
| Blocked app | Refused before it starts (`fanotify`, "Refusing to start" below); an app known only by its command line is closed on the proc-connector exec event (SIGKILL) + notification + event |
| App quota used up | Same as a blocked app for the rest of the day |

Implemented in phase 3 (`enforcer::plan_apps`): every second the enforcer closes the running apps a closed rule
matches (blocked, or its daily time used up) with SIGKILL, after checking that each pid still belongs to the child.
So an app is closed within about a second of being identified. The child gets a notification and an event is
logged at most once a minute per app, however often the app is restarted. Before a rule's time runs out the child
gets the usual warnings (10, 5, 1 min), but only while an app of that rule runs. A rule's time counts during
counted screen time while any app it matches runs, once however many run (`rule_day` table). Grants add to screen
time only, not to app time.

When the agent is not reachable from PAM, a child's login is refused (`failClosed`, default true).

## 5. Network control (per child, using UID)

*Whitelist learning* (`learn.rs`): while a child's learning is on, the proxy turns the "not on the whitelist"
block (only that one) into a forward and notes the name; `learn stop` (CLI) adds the names to the policy's allow
list; from the website, `take` hands them to the parent, who picks the ones to allow.

nftables table `inet familylinux` owned by the agent (rebuilt at startup, checked every minute):

```
chain output {
  type filter hook output priority 0;
  meta skuid <child_uid> jump child_<uid>
}
chain child_<uid> {
  # internet off → drop everything except loopback
  # DNS → redirect to this child's DNS proxy port (nat table: redirect to :53xx)
  tcp/udp dport 853 reject    # DNS over TLS / QUIC
  ip daddr @doh4 reject        # known DoH resolvers (ip6: @doh6)
}
```

- **DNS proxy inside the agent:** listens on `127.0.0.1:53<n>`, one port per child, so the
  child is known without peeking into packets. It applies the schedule, the blocklist or whitelist mode, SafeSearch
  rewrites and a domain log, then forwards to the upstream chosen per child (a free family resolver, or
  the system resolver). Full design in `network-filtering.md` in the FamilyLinux design documents.
- **systemd-resolved caveat:** queries that go through the stub `127.0.0.53:53` are still sent
  by the child's process, so the nft output redirect sees them with the child's UID. But
  `nss-resolve` (glibc → resolved over varlink) **bypasses port 53** and would lose the UID.
  On Debian and Ubuntu as installed, `hosts:` uses `dns` (verified, `spikes/network.md`); a system with `resolve`
  in `/etc/nsswitch.conf` would lose the attribution (to check when Fedora is supported).
- **Browser DoH:** turned off with enterprise policies while the policy has a child (`browser_policies.rs`,
  `browser_policies = true` in agent.toml): Firefox `/etc/firefox/policies/policies.json`
  `DNSOverHTTPS {Enabled: false, Locked: true}` merged into what is there, and a `familylinux.json` with
  `DnsOverHttpsMode: off` in the `policies/managed` of Chrome, Chromium (also Ubuntu's `chromium-browser`),
  Vivaldi, Brave and Edge. Machine-wide (browsers have no per-user policies). Checked every minute; prerm runs
  `familylinux-agent --remove-browser-policies`. Flatpak browsers don't see `/etc`: the known DoH IPs are dropped.
- Child accounts must not have `CAP_NET_ADMIN`, sudo or VPN tools (NetworkManager VPN is
  restricted via polkit).

### Refusing to start (exec guard)
With root, the agent marks every mounted file system that can hold programs for `FAN_OPEN_EXEC_PERM` (fanotify):
the kernel waits for its answer before it runs a file. A dedicated thread answers at once for everyone who is not a
child, and for a child without an app closed now (blocked or out of daily time). Otherwise it identifies the program
by its file only (catalog `exe`/`comm`, Steam's `steamapps/common/<game>/`, `.desktop` `Exec=`), because the
command line and cgroup at that moment still belong to the starting program; a match with a closed rule is refused
(`app-blocked`/`app-time-up` event "did not start", a notification once a minute). Apps known only by their command
line are closed right after they start, as before. If the agent dies, the kernel allows everything. Dry run: logged,
allowed. `exec_guard = false` in agent.toml turns it off.

## 6. Tamper resistance
- The child is a normal user: no sudo, not in `wheel`, `adm` or `netdev`. The installer checks this and warns.
- systemd unit: `Restart=always`, `ProtectSystem=strict` where possible. The agent's files and DB are root-only (`/var/lib/familylinux`).
- A **heartbeat** goes to the server every 30 s; the website shows when each computer was last seen. A computer
  that goes silent raises no alert by itself (*later*); an agent killed while the computer kept running is reported
  at its next start (`unclean_stop`, below).
- Self-check every minute (`tamper.rs`): the wall clock against the time since boot (`clock_jump`, suspend does not
  count), the login check in `/etc/pam.d/common-account` when the package's profile is installed (`pam_missing`), and
  every 20 s the `inet familylinux` table (`nft_missing`, then rebuilt). A `running` marker with the boot id in the
  state directory tells at the next start that the agent was killed while the system kept running (`unclean_stop`;
  a reboot or power cut does not count). Reports go to the server, the log and the children's day (`tamper` events).
  The browser policies are written again within a minute if they go missing. A child's session marked locked while
  its screen is not (`fake_lock`): see §4. A child's browser that has run for 2 minutes without a report from the
  browser extension (`browser_unwatched`: the extension missing or broken, or a Flatpak browser or one unpacked into
  the home folder, which the policies do not reach; docs/browser-extension.md).
- Grub and BIOS passwords plus disk encryption are recommended in the setup guide (out of scope for the code).

## 7. Local store (SQLite, `/var/lib/familylinux/agent.db`)
Implemented in phase 1 (`store.rs`), WAL mode, kept for 90 days:
- `usage_minute` (child, day, minute of the day, ms): the screen-time ledger; the report's periods come from it
- `app_day` (child, day, app, name, category, ms)
- `rule_day` (child, day, rule, ms): time counted against each app rule with a daily time
- `grant_log` (child, day, seconds, source, created_at)
- `event_log` (child, day, time, kind, detail, code, args): warnings, limit, logout, lock, lock test, grants,
  refused logins, messages, tamper; `code` and `args` let the website write it in the parent's language
- `dns_day` (child, day, site, queries, blocked): subdomains joined into their site (`googlevideo.com`)
- `kv`: the time used on the family's other computers (`elsewhere:<child>`) and the shared grants
  (`granted:<child>`), per day

If the database cannot be opened, the agent counts in memory and keeps enforcing.
Events for the server that must not be lost (`tamper`, `grant.redeemed`) wait in an outbox in memory (at most 100)
until it is connected; an offline code carries its own `grantId`, so the server counts it once. The policy is the
policy file, in standalone use and from the server alike.

Messages to the child (warnings, login refusals) are in the policy's `locale` (en, sk, de, es, fr; others fall back
to English), from `familylinux_common::messages`. Durations are written `10 min` in every language.

## 8. Local interfaces
- Unix socket `/run/familylinux/agent.sock` (anyone may connect; privileged requests, the PAM check included, need root)
- CLI `familylinux` with:
  - `status` and `report` (anyone: a child sees only themselves),
  - the standalone commands for root (`init`, `timezone`, `language`, `child`, `time`, `window`, `grant`, `lock`,
    `logout`, `limit-action`, `test-lock`, `app`, `internet`, `dns`, `message`, `policy`; see [cli.md](cli.md)).
    They read the policy over the socket, change it, and send it back with the version they started from; the agent
    refuses it if the policy changed meanwhile,
  - `redeem <code>` and `code` (the code window, for a child), `tray` (the tray icon, started at login),
  - `enroll <pairing-code>` and `unenroll` (root), `pam-check` (PAM).
- The child group `familylinux-child` (PAM check, ADR-016) is kept in step with the policy by the agent
  (`groups.rs`, `groupadd`/`gpasswd`).
- The tray icon (`familylinux tray`, a StatusNotifierItem; started at login except on GNOME) shows the time left and
  opens the code window. It is just a client of the socket, with no enforcement role.

## 9. Configuration
`/etc/familylinux/agent.toml` (`common/src/config.rs`): `server_url`, `policy_file`, `state_dir`
(`/var/lib/familylinux`), `socket`, `log_level`, `dry_run` (log what it would do, do nothing), `exec_guard`,
`browser_policies`. The device credentials are in `server.json` in the state directory (from `enroll`); which Linux
account is which child, the DNS upstream and fail-closed come with the policy.
