# Spike: notifications on the child's desktop (phase 0)

Branch `spike/notifier`. Code: `agent/crates/agent/src/notifier.rs` and `passwd.rs`.

## What was built
- `notifier::notify(uid, notice)` shows a notification through `org.freedesktop.Notifications` on the session bus
  of `uid` (`/run/user/<uid>/bus`). The interface is the same on GNOME, KDE, Cinnamon, XFCE and on sway with
  mako or dunst.
- **Never as root on the child's bus.** The child owns that socket and whatever answers on it. As root, the agent
  starts itself again as the child: `/proc/self/exe --notify-helper`, with the child's uid and gid, no
  supplementary groups (std drops them), an empty environment and `/` as the working directory. The notice is
  passed as JSON on stdin; the reply comes back as JSON on stdout, at most 16 KiB.
  - The reply is untrusted: the child can ptrace a process running with its uid. It is used only for logging and
    for the id of the notification to replace.
  - `/proc/self/exe` still works after the package was upgraded and the binary replaced.
- When the agent runs as the same user (development), it connects directly.
- The whole delivery has a 5 s timeout.
- `Notifier` remembers the last id per uid, so a countdown (10 → 5 → 1 min) replaces itself on screen instead of
  stacking up.
- Urgency: `critical` stays until dismissed. The body is escaped when the server reads markup (`body-markup`):
  app and child names must not be interpreted as markup.
- Development: `familylinux-agent --test-notify UID` shows "5 min left", then replaces it with a critical
  "1 min left".

## Results (Debian 13, sway, dunst 1.12.2, 2026-12-24)
| Test | Result |
|---|---|
| As the same user (direct) | Shown in 36 ms; the critical notice replaced the first one (same id) |
| Helper started by hand with an empty environment | Shown; reply `{"ok":{"id":…}}` |
| Helper with invalid input | `{"error":"invalid notice: …"}`, exit code 1 |
| Another uid without root | Refused: "the agent is not running as root" |
| **As root for uid 1000 (helper with dropped privileges)** | Both notifications shown, the second replacing the first (run by the user with `sudo`) |

dunst reports these capabilities: `actions body body-hyperlinks icon-static synchronous private-synchronous
x-canonical-private-synchronous x-dunst-stack-tag body-markup`.

## Not tested yet
- GNOME, KDE, Cinnamon, XFCE (manual test plan below).
- A user who is not logged in (expected: "no session bus"); a session bus without a notification server
  (expected: an error after D-Bus activation fails, within 5 s).
- Two graphical sessions of the same child (one user bus: the notification shows where the server runs).

## Manual test plan per desktop
1. Log in as the child; as root run `familylinux-agent --test-notify <child uid>`.
2. Check: both notices appear, the second replaces the first, the critical one stays until clicked, `<not markup>`
   is shown literally.
3. Repeat with the screen locked (expected: hidden or shown on the lock screen, depending on the desktop).

## Consequences for the design
- Notifications need no desktop-specific code.
- **No fallback** for desktops without a notification server (bare window managers, TTY logins): parents choose a
  supported desktop (ADR-014). The agent logs a failed notification and enforces anyway.
- An extra process per notification is fine at a few notifications per hour.
- Text is translated by the agent before it is sent (en/sk/de/es/fr, from the policy's locale).
