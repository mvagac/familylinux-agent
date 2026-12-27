# Spike: logind sessions (phase 0)

Branch `spike/logind`, code in `agent/crates/agent/src/{logind,sessions}.rs`.

## What was built
- zbus proxies for `org.freedesktop.login1.Manager` (ListSessions, LockSession, TerminateSession,
  TerminateUser, signals SessionNew/SessionRemoved/PrepareForSleep) and `org.freedesktop.login1.Session`
  (Id, User, Name, Type, Class, Seat, TTY, Remote, Service, Desktop, State, Active, LockedHint, IdleHint).
- A session tracker:
  - subscribes to the signals before listing, so no session falls between the two;
  - runs one task per session that follows its property changes;
  - compares with `ListSessions` every 60 s in case a signal was missed;
  - reconnects when the D-Bus connection drops, keeping the last known sessions in the meantime.
- The sessions are published in `AgentState::sessions` (a `watch` channel) for the accountant and enforcer,
  and shown by `familylinux status` (root sees all, others only their own).
- Classification: `is_interactive()` (class `user*`, not closing) and `in_use()` (+ Active and not LockedHint).

## Findings on the dev machine (Debian 13, systemd 257, sway via lightdm, 2026-12-24)
| Finding | Consequence |
|---|---|
| Reading sessions and properties works **without root** | Development and tests run as a normal user |
| `Active`, `LockedHint`, `IdleHint`, `State`, `Class`, `Type`, `TTY`, `Display` send **change signals** (`emits-change`). `User`, `Seat`, `Remote`, `Service`, `Desktop` are constant | One proxy per session with cached properties is enough. No polling |
| systemd 257 shows extra sessions: class `manager` (the `systemd --user` instance, one per user), `manager-early` and `user-early` (root) | Only `user*` classes count as interactive. Greeter, lock screen, background and manager are excluded |
| A root `user-early` session on `pts/0` with no seat exists (2 days old) | Seatless sessions report `Active=true`. Only the child's uids matter, so this is harmless |
| `ListSessionsEx` exists (systemd ≥ 256) but isn't on Debian 12 (252) | Use `ListSessions` + properties |
| **sway**: `LockedHint` and `IdleHint` are only set if the screen locker or idle daemon reports them (GNOME and KDE do; sway needs swaylock/swayidle set up that way) | **LockedHint can't be relied on for every desktop.** Screen-time counting must use input activity (the evdev spike) as the main signal and LockedHint as an extra one |
| `LockSession` only sends a `Lock` signal; the desktop decides whether to lock (GNOME and KDE lock; sway only with swayidle `lock` configured) | **Enforcement can't rely on locking.** The lock step is a courtesy; after the grace period `TerminateUser` always follows (it works on every desktop) |

## Manual test plan (on a test machine with a child account)
Run the agent from the source tree (`agent/README.md`) or installed, and watch:
```sh
journalctl -u familylinux-agent -f     # or the terminal of the dev agent
watch -n1 familylinux status           # as root to see every session
```

| # | Do | Expect |
|---|---|---|
| 1 | Lock the screen (GNOME, KDE, sway+swaylock) | `session locked`, IN USE = no (sway: perhaps nothing → note it) |
| 2 | Unlock | `session unlocked`, IN USE = yes |
| 3 | Ctrl+Alt+F3, log in as the child on the text console | new session `kind=Tty`, the graphical one `deactivated` |
| 4 | Back with Ctrl+Alt+F1/F7 | the graphical session `activated`, the TTY one inactive |
| 5 | Switch user (GDM/SDDM "switch user"), log in as another account | the first user's session `deactivated` |
| 6 | Log out | `session closing` then `session ended` |
| 7 | Suspend and resume | "going to sleep" / "woke up" |
| 8 | `sudo systemctl restart dbus` (only in a test VM!) | "reconnecting", then the sessions again, without "ended" for live sessions |
| 9 | As root: `loginctl lock-session <id>` and `loginctl terminate-user <child>` | lock depends on the desktop; terminate always ends the session (input for the enforcer) |

Plus, with the lock test in mind (ADR-013): after `loginctl lock-session <id>`, does `LockedHint` turn true?

Write down the results per desktop here:

| Desktop | Display server | Lock via logind | LockedHint set | IdleHint set | TerminateUser |
|---|---|---|---|---|---|
| GNOME | Wayland / X11 | | | | |
| KDE Plasma | Wayland / X11 | | | | |
| Cinnamon (Linux Mint) | X11 (Wayland experimental) | ❌ lock mode did not work (fell back to logout); not yet known whether the screen did not lock or locked without setting LockedHint | ? | | ✅ logout at the limit |
| XFCE | X11 | | | | |
| sway + swaylock/swayidle | Wayland | | | | |

## Still open
- Results of the manual test plan on GNOME, KDE, Cinnamon and XFCE.
- Cinnamon lock (2026-12-24): did the screen lock at all? If yes, cinnamon-screensaver does not set
  `LockedHint`; the agent could ask `org.cinnamon.ScreenSaver.GetActive` on the child's bus (through the
  notification helper). If no, start the locker itself (`cinnamon-screensaver-command --lock` as the child).
- `IdleHint` reliability per desktop (we don't plan to rely on it: input activity comes from evdev).
- Whether the PAM `pam_exec` check (enforcer spike) sees the session before or after logind creates it.
