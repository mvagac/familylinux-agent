# Spike: process tracking and app identification (phase 0)

Branch `spike/processes`. Code:
- `agent/crates/agent/src/procfs.rs`: reading `/proc`;
- `agent/crates/agent/src/proc_events.rs`: the kernel's proc connector;
- `agent/crates/agent/src/apps.rs`: app identification;
- `agent/crates/agent/src/processes.rs`: the tracker.

## What was built
- **Kernel events** from the netlink proc connector (fork, exec, exit, uid change, comm change), parsed from bytes
  without `unsafe`. If subscribing fails, `/proc` is scanned every 2 s instead.
- **Resync** with `/proc` every 30 s, and right away when the kernel reports lost events (`ENOBUFS`). A process that is
  unchanged (same start time, exe, cmdline, uid) keeps its app, also one inherited from a parent that has exited meanwhile.
  This avoids apps flickering between "ended" and "started".
- **App identification**, the first rule that applies wins:
  1. policy app catalog (exe, comm, cmdline regex), e.g. `minecraft` for `java … net.minecraft…`;
  2. Steam (`reaper SteamLaunch AppId=N` → `steam:N`, or a path under `steamapps/common/<game>/` → `steam-dir:<game>`) and
     Wine (`wine*` running `*.exe` → `wine:<name>.exe`);
  3. the cgroup scope desktops create for launched apps (`app-[<launcher>-]<id>-<n>.scope`, `app-<id>@<x>.service`,
     `app-<id>.slice`, `snap.<name>.…`) → `desktop:<id>`;
  4. the `.desktop` file whose `Exec=` runs this executable (only visible entries, not `NoDisplay=true`; not interpreters
     like `python3.13` or `java`, or wrappers like `env` and `flatpak`);
  5. the parent's app (helpers belong to their app). Children of a catalog app or Steam game always stay in it
     (launchers, Proton/Wine), unless they match the catalog themselves.
- **Never apps:** user services in `session.slice`, `background.slice`, `init.scope` (pipewire, portals, gvfs, …).
- **Categories** from `.desktop` `Categories=`: game, browser, education, communication, media, productivity, system, other.
- Running apps per uid are published in `AgentState::apps`. `familylinux status` shows them (root: all users;
  others: their own).
- `familylinux-agent --probe-processes SECONDS` follows every regular user and prints apps starting and ending,
  then a table.

## Results on the dev machine (Debian 13, kernel 6.12, sway, 2026-12-24)
| Finding | Consequence |
|---|---|
| **The proc connector works without root** on kernel 6.12 (non-root access was allowed in Linux 6.6) | Easy development. Older kernels (Ubuntu 22.04 has 5.15) need root, which the agent has anyway |
| Even on sway, apps started through a launcher get their own scope (`app-com.google.Chrome-2689.scope` with 113 processes); apps started straight from sway sit in `session-2.scope` | cgroup ids are a strong signal when present, and the `.desktop` `Exec=` fallback covers the rest |
| Programs in a terminal sit in `app-org.gnome.Terminal.slice/vte-spawn-*.scope` | A program started from a terminal and not in the catalog counts as "Terminal". Acceptable; the catalog fixes known games |
| `.desktop` files exist for helpers (`nm-applet`, `xdg-desktop-portal-gtk`, `Xwayland`, `python3.13`), all with `NoDisplay=true` | Those aren't matched by executable. Without this, every Python script was "Python (v3.13)" |
| A cgroup id without a `.desktop` file (`com.vivaldi.Vivaldi`; its file is `vivaldi-stable.desktop`) | Name falls back to the last part of the id: "Vivaldi" |
| Fake game test: a process with `net.minecraft` in its cmdline was reported as `minecraft` (with its child process) and as ended immediately | Kernel events and the catalog work end to end |
| **Burst of 5,000 processes in 5 s** (≈1,100/s, like a build): the first version read `/proc` for every fork and rebuilt the app list per message → ~100 % of a core in a debug build, and the kernel dropped events | Fixed: a fork copies the parent's entry without reading `/proc`, and the app list is rebuilt at most every 250 ms and only when an app may have changed. After that: **no dropped events**; release build ≈1 s CPU for the 5,000 processes, 6.9 MB RSS |
| The rx buffer size is capped by `net.core.rmem_max` when set with `SO_RCVBUF` | If drops show up on real machines, use `SO_RCVBUFFORCE` (root). Drops are recovered by the resync anyway |

## Not tested yet
- Real Steam/Proton games, Wine programs, Flatpak and Snap apps, Minecraft (the real launcher), GNOME/KDE/Cinnamon scopes.
- AppImages: the exe is under `/tmp/.mount_*`, and they have no `.desktop` file unless integrated. They are seen as their
  parent's app or not at all. **Unknown binaries** (a game downloaded into ~/Downloads) are likewise not reported as apps
  yet. Proposal: report a process without an app as `exe:<name>` once it has lived for 30 s or used noticeable CPU.
- How fast a blocked app can be killed after exec (enforcer spike). `fanotify` exec-permission blocking stays an option for later.
- CPU per app (to tell an app in use from one idling in the background), for app time attribution in phase 1.

## Consequences for the design
- The process tracker is cheap enough to run all the time, even during builds.
- App identity needs the catalog (games) plus desktop data. The server should ship a good default catalog
  (Minecraft, Roblox via Wine/Sober, popular Steam ids → names, Discord, …).
- Report data: per child, the apps with start/end times; per-minute attribution comes with the accountant (phase 1).
