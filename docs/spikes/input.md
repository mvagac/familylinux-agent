# Spike: input activity (phase 0)

Branch `spike/input`, code in `agent/crates/agent/src/input.rs`.

## Why
The logind spike showed that `LockedHint`/`IdleHint` are only set by some desktops. So the time of
the last keyboard/mouse/touch/gamepad event is the **main signal** for whether someone is really using
the computer (`docs/agent.md` §3).

## What was built
- The agent reads `/dev/input/event*` with the `evdev` crate (async, tokio), as root and **without grabbing**,
  so the desktop still gets every event.
- **Only the time of the last event is kept** (an atomic counter in `AgentState::input`). Key codes are
  never stored or logged (ADR-007).
- **Device classification** from capabilities:

  | Kind | Rule |
  |---|---|
  | Keyboard | has `KEY_A` and `KEY_SPACE` (so power/sleep/brightness "keyboards" don't count) |
  | Pointer | `REL_X` + `REL_Y` (mouse, TrackPoint) |
  | Touch | `ABS_X/Y` or `ABS_MT_POSITION_X`, with `BTN_TOUCH`, `BTN_TOOL_PEN` or `BTN_LEFT` (touchpad, touchscreen, tablet, pen) |
  | Gamepad | `BTN_SOUTH` or `BTN_TRIGGER` |
  | ignored | everything else, and anything with the accelerometer property |

- **Events that count:** key/button (pressed, released, repeated), relative movement, absolute movement.
  For gamepads, a stick movement counts only if it is at least 1/8 of the axis range away from the last counted value,
  because worn sticks drift and would look like constant activity. Hats and buttons always count.
  Sync, MSC, LED, switch and sound events don't count.
- **Hotplug:** the agent rescans `/dev/input` every 3 s and ignores devices it has already rejected (by path and inode,
  so a replugged device is checked again). A device that goes away (unplugged, suspend) ends its task,
  and the next scan reopens it.
- **Without root:** the agent warns once and reports the activity as unknown. It keeps running.
- `familylinux status` (as root) shows `Input: N devices, last activity …`.
- `familylinux-agent --probe-input SECONDS` (as root) follows only the input devices and prints the activity
  once a second. It's for development and for support ("which devices does the agent see?").

## Results on the dev machine (ThinkPad, Debian 13, sway, 2026-12-24)
`sudo familylinux-agent --config dev/agent.toml --probe-input 30`:

| Followed (7) | Kind |
|---|---|
| AT Translated Set 2 keyboard | Keyboard |
| TPPS/2 IBM TrackPoint | Pointer |
| SynPS/2 Synaptics TouchPad | Touch |
| Wacom … Touchscreen, … Stylus, … Pen and multitouch sensor (event18), … Mouse | Touch |

| Ignored (13) | Why |
|---|---|
| Lid Switch, HDA jack sensors (Mic, Headphone, 3× HDMI/DP) | switches only |
| Power Button, Sleep Button, Video Bus, ThinkPad Extra Buttons | keys, but no letters |
| PC Speaker, HDA Digital PCBeep | sound output |
| Wacom … Pen and multitouch sensor (event7) | absolute axes without touch/pen/buttons |

Activity: typing kept "last input" at 0 s, it then climbed 1→10 s while nothing was touched, and went back to 0 s
as soon as the pointer devices were used. **It works as designed.**

## Not tested yet
- Whether *each* device produces activity on its own (the probe shows the overall time only). If needed, add
  per-device counters to `--probe-input`.
- Hotplug of a USB mouse/keyboard and a **gamepad** (also the stick drift filter on a real worn gamepad).
- Bluetooth devices (they appear as normal event devices; reconnects behave like hotplug).
- Suspend/resume: devices reopening after wake.
- Virtual input: `uinput` devices made by software (e.g. remote desktop, Steam Input, `ydotool`). A child could
  run an "auto-clicker" to fake activity. That needs root to create uinput devices on most systems,
  so it's a low risk. Later: ignore devices with the `BUS_VIRTUAL` bus type, or report them.
- Remote sessions (SSH, VNC/RDP) produce no local input. Accounting has to decide how to count them (phase 1).

## Consequences for the design
- Input activity is reliable as the main "someone is here" signal on this hardware. Use it in the accountant
  with the idle threshold from the policy (default 5 min, `docs/agent.md` §3).
- Activity is per **seat**, not per user: it's credited to the active `user` session on `seat0` (logind spike).
