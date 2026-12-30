# What the agent does on the computer

Everything the FamilyLinux agent (the `familylinux-agent` package) changes, reads, keeps and sends, in one
place. For why and how, see [agent.md](agent.md), `network-filtering.md` (FamilyLinux design documents) and
[protocol.md](protocol.md). **Keep this page up to date with every change to the agent or its package.**

The agent runs as root under systemd (`familylinux-agent.service`). Where a part needs root and the agent runs
without it (development), that part only logs what it would do.

## What it changes on the system

| What | Where | When | Taken away |
|---|---|---|---|
| The service | `/usr/sbin/familylinux-agent`, `/usr/bin/familylinux`, `familylinux-agent.service` (enabled, started; `Restart=always`) | install | `apt remove` |
| Configuration | `/etc/familylinux/agent.toml` (conffile) | install | `apt purge` |
| Menu entry | `/usr/share/applications/familylinux.desktop` ("FamilyLinux": time left today and a code from a parent, runs `familylinux code`) and its icon `/usr/share/icons/hicolor/scalable/apps/familylinux.svg` | install | `apt remove` |
| Tray icon | `/etc/xdg/autostart/familylinux-tray.desktop`: `familylinux tray` at every login, except on GNOME (tray icons need an extension there). For a child's account a StatusNotifierItem on the session bus (KDE, Cinnamon, XFCE, waybar): the tooltip has the time left today (asked from the agent every 30 s), any click opens the code window, and it asks for attention in the last 5 minutes. Other accounts: it ends at once. A convenience, not a control: the child can turn it off in the desktop's startup applications | install | `apt remove` |
| The policy | `/etc/familylinux/policy.json`: written by `familylinux` commands (standalone) or with the policy from the server, so that it holds offline | `familylinux init`, enrollment, every change | `apt purge` |
| Database and credentials | `/var/lib/familylinux/` (root only, 0700): `agent.db` (SQLite), the server's address and this computer's id and secret | running, enrollment | `apt purge`; `familylinux unenroll` forgets the server |
| Local socket | `/run/familylinux/agent.sock` (for `familylinux` and the login check) | running | stop |
| Group `familylinux-child` | system group; the agent keeps its members equal to the children's accounts in the policy (`groupadd`, `gpasswd`) | install; policy changes | `apt purge` |
| Login check (PAM) | profile `/usr/share/pam-configs/familylinux`, turned on with `pam-auth-update` (the account stage, `/etc/pam.d/common-account`): only for members of `familylinux-child`, runs `familylinux pam-check`, which asks the agent whether the child may log in now. Without an answer it decides from the policy file; anyone who is not a child is always let in | install | `apt remove` (prerm) |
| Firewall | nftables table `inet familylinux`: per child (by uid) DNS redirected to the child's DNS proxy, DoT/DoQ (port 853) and known DoH addresses rejected, everything rejected while the child's internet is off. Rebuilt every 20 s and on every policy change. The proxy's own queries carry mark `0x464c` and are never touched | running | removed on a clean stop; if the agent dies it stays (the child then has no DNS: fail closed) |
| DNS proxy | one port per child on `127.0.0.1` and `::1`, from 5301 | running | stop |
| Browser policies | the browsers' own secure DNS off: Firefox `/etc/firefox/policies/policies.json` (`DNSOverHTTPS` off and locked, merged into what is there), and `familylinux.json` (`DnsOverHttpsMode: off`) in `policies/managed` of Chrome (`/etc/opt/chrome`), Chromium (`/etc/chromium`, `/etc/chromium-browser`), Vivaldi (`/etc/vivaldi`), Brave (`/etc/brave`) and Edge (`/etc/opt/edge`). Machine-wide, so the parents' browsers too. `browser_policies = false` in agent.toml turns it off | while the policy has a child; checked every minute | no child, turned off, or `apt remove` (prerm: `familylinux-agent --remove-browser-policies`) |
| Browser extension ([browser-extension.md](browser-extension.md)) | the package installs the native messaging host `/usr/lib/familylinux/browser-host` and the Firefox extension `/usr/share/familylinux/browser/familylinux-<version>.xpi`. With the browser policies the agent also force-installs the extension, which the child cannot remove: Firefox (`ExtensionSettings`, from that file, in private windows too) and the Chromium family (`ExtensionInstallForcelist` in the same `familylinux.json`, from `https://familylinux.org/download/browser/updates.xml`), and **turns off their incognito windows** (`IncognitoModeAvailability: 1`; extensions do not run there; `chrome_incognito = true` in agent.toml keeps them). The host's manifest `org.familylinux.browser.json` goes to `/usr/lib/mozilla/native-messaging-hosts/` and to `native-messaging-hosts/` of each Chromium browser above. Machine-wide: the parents' browsers get the extension and lose incognito too (their reports are answered with nothing and not kept). `browser_extension = false` in agent.toml turns it off | like the browser policies | the same, and `browser_extension = false` |
| Programs refused to start | fanotify `FAN_OPEN_EXEC_PERM` on the mounted file systems: a child's blocked app, or one whose daily time is used up, does not start. Everyone else is let through at once. `exec_guard = false` turns it off | running | stop (the kernel then allows everything) |

The agent does not create or change user accounts, passwords, `sudo` rights, `/etc/nsswitch.conf`, the
system's DNS settings or the bootloader. `familylinux child add` warns when a child's account can use `sudo`.

## What it does to the children's sessions

- **Counts screen time:** a second counts while a child's session is in use (active, not locked) and there was
  keyboard or mouse input lately, or a film-like app runs. Suspend and a changed clock add nothing.
- **Shares the daily time across computers:** a child with accounts on several of the family's computers has one
  daily quota. The server tells each computer what the child used today on the others; that counts against the
  quota here too. The last value is kept (also over a restart), so a computer without internet does not give the
  whole quota again. Granted time is shared too: the server sends the day's grants of all computers (the website's
  buttons and offline codes typed anywhere, which the agent reports with the day and an id), and the agent uses
  that total when it is more than its own grants.
- **Warns** with desktop notifications before the time runs out (and shows parents' messages, offline-code and
  whitelist-learning results). Notifications are sent by the agent started again as the child (never as root on
  the child's session bus).
- **"Enter a code" button** on the warnings and on the logout countdown (only on a computer connected to the
  website, where codes work): pressing it, or clicking the notification, opens the code window (`familylinux code`:
  zenity, or kdialog on KDE) on the child's screen. The helper that showed the notification stays, as the child,
  until it is closed or the button pressed, at most 15 minutes (a notification that only expired from the screen is
  still listened to: Cinnamon and GNOME keep it in their list); the agent's log says which happened, and with
  which display the window started (its errors go to `/run/user/<uid>/familylinux-code.log`). A code typed during the countdown cancels the
  logout. In lock mode the screen locks again at once, so there only the warnings' button helps.
- **At the limit**, per child: **log out** (default: a courtesy lock, a grace period, then logind's
  `TerminateUser` and killing what is left of the child's processes) or **lock** (logind `LockSession`, again
  whenever the child unlocks; logout if the screen does not report locked). Also outside the allowed hours.
- **Locks with the desktop's own locker** on Cinnamon, MATE and XFCE, whose lockers ignore logind's lock and do
  not report it: the agent started again as the child (`--lock-helper`) calls the locker (Cinnamon's
  `org.cinnamon.ScreenSaver.Lock`, which also starts it), and stays while the screen is locked, asking it every
  second. Meanwhile the agent sets the session's `LockedHint` in logind; when the helper says unlocked or ends
  (also if the child kills it), the hint is cleared and, if the child is out of time, the screen locked again.
  GNOME and KDE lock through logind only.
- **Checks a "locked" mark:** the session's own user may set logind's `LockedHint`, so a child could mark an
  unlocked session locked and stop the time counting. When a child's session is marked locked, the agent asks the
  desktop's locker (Cinnamon, MATE, XFCE, GNOME, KDE) through a helper running as the child (`--lock-check`),
  3 s later and every 2 minutes while the mark stays. If the locker says twice that it is not active, the agent
  clears the mark and reports `fake_lock`. Desktops without a locker to ask (sway, …): the mark is trusted.
- **Refuses logins** outside the child's time (the PAM check above), and logs out again a child who gets in
  anyway.
- **Closes apps** a child may not use now: blocked ones, and those whose daily time is used up (the exec guard
  above, or closed right after they start).
- **Filters the internet** through the child's DNS proxy: internet off by schedule, Firefox's DoH canary
  (`use-application-dns.net`) answered NXDOMAIN, known DoH names blocked, the parent's allow and block lists,
  whitelist mode, SafeSearch for Google, YouTube, Bing and DuckDuckGo, and a family resolver upstream
  (Cloudflare for Families by default). Blocked names answer `0.0.0.0` / `::`.
- **Whitelist learning** (on a parent's request, a few minutes, in memory only): names the whitelist would block
  are let through and noted for the parent.
- **Offline codes:** checks a code a parent made on the website, without the network; once per code, wrong codes
  limited.

## What it reads

| Source | What for |
|---|---|
| logind over D-Bus | sessions: who is logged in, active, locked, graphical or TTY |
| `/dev/input/event*` | **only the time** of the last keyboard, mouse, touchpad or gamepad event (idle detection). Which key was pressed is never stored or logged. The devices are not grabbed: the desktop gets every event |
| The kernel's proc connector and `/proc` | the children's running programs (executable, command line, cgroup, parent) to know the app |
| `.desktop` files | app names and categories; the login autostart entries hidden from the menu (`/etc/xdg/autostart`, `~/.config/autostart`), so that background services (an app store's update checks, settings daemons) and GNOME apps started as a service (`--gapplication-service`) are not counted as apps. FamilyLinux's own program running as the child (`/usr/bin/familylinux`: the tray icon, the code window, the browser extension's host) is no app either; the host counts for the browser that started it |
| The wall clock vs. the time since boot; systemd-timedated over D-Bus (at start and after a jump, until synchronised) | clock changes; whether the clock is synchronised, so that the time service correcting a wrong hardware clock after boot is not reported |
| `/etc/pam.d/common-account`, its own nft table, its own `running` marker | tamper checks |
| `/etc/passwd` (via the system) | account names and uids |
| The browser extension, through `familylinux browser-host` (started by the browser as the user) on the local socket | the host name of the tab in front and of every open tab of a child's browser, every 15 s and on a change; the agent answers which of them the child's rules block now. Only host names, never URLs, titles or page content. The site in front counts for its browser (found from the host's parent process) while screen time counts; a parent's browser is answered with nothing and nothing is kept |
| The notification server's environment (`/proc/<pid>/environ`, as the child) | only the display variables (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, the session bus, the desktop's name), to open the code window on the child's screen |

## What it keeps (`/var/lib/familylinux/agent.db`, 90 days)

Per child and day: screen time (per minute), app time, the time each website was the tab in front of each browser
(the browser extension; the site's name only, subdomains joined), granted time, enforcement and tamper events, and how often
each domain name was looked up (names only: no full addresses, no page content). Redeemed offline codes, the
time each child used today on the other computers (from the server), and events waiting to be sent.

## What it sends to the server (only when enrolled)

One WebSocket to the server the computer was enrolled with (`familylinux enroll`), authenticated with the
computer's secret:

- **At enrollment and each connection:** hostname, operating system, agent version, the local user accounts
  (uid and login name), the boot id, the policy version.
- **Every 30 s, and 1.5 s after a command or new rules (heartbeat):** per child whether logged in, time used here and on the other computers, left and
  the limit, out of time, internet on, and whitelist learning progress.
- **Daily reports** (today and yesterday when changed, at most every 5 min; the last 7 days after connecting): per
  child and day screen time, sessions, apps with their time (a browser with its 30 longest websites), app limits, the top 100 domain names, the last 200
  events.
- **Tamper reports:** `browser_unwatched` (a child's browser has run for 2 minutes without a report from the
  browser extension; the child's and the browser's names; only when the agent writes the browser policies and the
  extension is in the package), `fake_lock` (a child's session marked locked while its screen locker was not active; the
  child's name), `unclean_stop` (the agent was killed while the computer kept running), `clock_jump`,
  `pam_missing` (the login check is gone from the PAM configuration), `nft_missing` (the firewall table was
  removed; the agent restores it). At most once per kind in 6 h (until the agent restarts), kept while offline; a repeat within the 6 h is only logged ("tampering again, not reported").
- **Results:** of a policy update, of a parent's command (grant time, lock: whether the screen really locked, log out, lock test, message, learning),
  and offline codes redeemed (with the day and a random id).

It receives the policy, those commands, and per child the time used today on the family's other computers. Without enrollment the agent sends nothing anywhere; its only network
traffic is the children's DNS queries forwarded to the chosen resolver.

## What it never does

No keystroke logging, no screenshots, no full URLs or page content, no window titles, no microphone or camera,
no location. Secrets (the computer's secret, offline codes, pairing codes) are never logged.
