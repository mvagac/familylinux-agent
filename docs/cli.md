# Standalone use: the `familylinux` CLI (draft)

The whole agent works without the website (ADR-015): time limits, app rules, internet and DNS filtering,
and daily summaries. The policy lives in `/etc/familylinux/policy.json`. Root changes it with `sudo familylinux …`;
each change is validated, saved atomically and applied at once. Children may run only the read-only commands,
and only for themselves. Once a computer is enrolled, the website owns the policy and the changing commands are
refused, with a pointer to the website.

Status: 🟢 implemented, ⚪ planned (the phase that brings the feature brings its command).

## Setup and children
| Command | | What it does |
|---|---|---|
| `familylinux init [--timezone …] [--locale …]` | 🟢 | Creates the policy file; the time zone comes from the computer, the language from `$LANG` |
| `familylinux language en\|sk\|de\|es\|fr` | 🟢 | Language of the notifications and login messages the children see |
| `familylinux timezone Europe/Bratislava` | 🟢 | The family's time zone: days, allowed hours, internet windows and reports follow it, whatever zone the computer is set to |
| `familylinux child add <id> --user <login>…` | 🟢 | Adds a child with the default rules; uids come from the logins. Warns if the login can use sudo. The agent adds the login to the `familylinux-child` group |
| `familylinux child remove <id>` / `child list` | 🟢 | |
| `familylinux policy show [--json]` / `policy check` / `policy edit` | 🟢 | `edit` opens `$EDITOR` on a copy and applies it only if it validates |

## Screen time
| Command | | What it does |
|---|---|---|
| `familylinux time <child> 2h` / `time <child> 3h --days sat-sun` | 🟢 | Daily quota (per day or range) |
| `familylinux time <child> unlimited [--days …]` | 🟢 | |
| `familylinux window <child> add mon-fri 14:00-20:00` / `window <child> clear` | 🟢 | When the computer may be used |
| `familylinux grant <child> 30m` | 🟢 | Extra time today (also negative: `-15m`). During the grace period before a logout it cancels the logout |
| `familylinux lock <child>` / `logout <child>` | 🟢 | Now |
| `familylinux limit-action <child> lock\|logout` / `test-lock <child>` | 🟢 | ADR-013 |

## Apps
| Command | | What it does |
|---|---|---|
| `familylinux app block <child> app:<id>\|category:<name>` / `app unblock …` | 🟢 | The app is closed whenever the child starts it |
| `familylinux app limit <child> category:game 1h` (or `unlimited`) | 🟢 | Daily time for an app or a category |
| `familylinux app list` | 🟢 | Each child's app rules, and the apps seen in the last 7 days with their ids |

Categories: game, browser, education, communication, media, productivity, other. `category:system` (terminals,
file managers, parts of the desktop) cannot be blocked or limited as a whole; single apps can.

## Internet
| Command | | What it does |
|---|---|---|
| `familylinux internet <child> on\|off\|schedule` | 🟢 | |
| `familylinux internet <child> window add mon-sun 07:00-20:30` / `window clear` | 🟢 | Adding a window switches to the schedule; clearing turns the internet on |
| `familylinux dns <child> block\|allow\|unblock <domain>…` | 🟢 | A rule covers the subdomains; allowing takes a site off the block list and the other way round |
| `familylinux dns <child> mode blocklist\|whitelist` / `upstream <name\|address>` / `safesearch on\|off` | 🟢 | |
| `familylinux dns <child> show` | 🟢 | The child's web filtering |
| `familylinux dns <child> learn start [--for 10m]` / `learn status` / `learn stop` / `learn cancel` | 🟢 | Whitelist learning, see below |

Domains are cleaned up: `https://www.YouTube.com/watch?v=1` becomes `youtube.com` (the `www.` is dropped, so the
rule covers `m.youtube.com` too). Upstreams: `cloudflare-family` (default), `cleanbrowsing-family`,
`adguard-family`, `system` (the computer's resolvers, no filtering of adult sites) or an address such as a Pi-hole.
In whitelist mode a site often needs more domains than its own (e.g. Wikipedia's images come from
`upload.wikimedia.org`); the report's blocked sites show which.

**Whitelist learning** solves "the allowed site needs other domains too": `learn start` lets everything the
whitelist would block through for a while (10 min by default, at most 1 h; the block list, the family DNS and
the DoH blocking still apply) and notes those names. Open the site as the child (or let the child do it), then
`learn stop` adds the noted names (exact names such as `upload.wikimedia.org`, not whole domains, so a CDN like
`cloudfront.net` is not opened entirely) and lists them; remove any unwanted one with `dns <child> unblock`.
`learn cancel` drops them. Only in whitelist mode; learning lives in the agent's memory (a restart ends it).

## Messages
| Command | | What it does |
|---|---|---|
| `familylinux message <child> <text>` | 🟢 | A notification "Message from your parent" (in the child's language) on each of the child's desktop sessions; it stays until closed. At most 500 characters; kept in the report's events |

## Status and summaries
| Command | | What it does |
|---|---|---|
| `familylinux status [--json]` | 🟢 | Remaining time, sessions, running apps (a child sees only themselves) |
| `familylinux report [<child>] [--day today\|yesterday\|YYYY-MM-DD] [--json]` | 🟢 | The daily summary: screen time with sessions, apps with times, top domains, blocked attempts |
| `familylinux report <child> --week` | 🟢 | Totals per day |
| `familylinux tray` | 🟢 | The tray icon, started at login for children (`/etc/xdg/autostart`, not on GNOME yet): the time left today in its tooltip, a click opens `familylinux code`. One per session; ends for accounts that are not a child's |
| `familylinux code` | 🟢 | A window (zenity, or kdialog on KDE; the terminal without either) with the time left today and a field for a code from a parent, in the policy's language. Also "FamilyLinux" in the menu and "Enter a code" on the time warnings. One window at a time |
| `familylinux redeem <code>` | 🟢 | An offline code from a parent (any account; 5 wrong codes → wait 15 min) |

Reports read the agent's local SQLite store (`/var/lib/familylinux/agent.db`), kept for 90 days. The daily report
has the screen time against the limit (today's policy is used for past days too), periods of use, app times (every
app running during screen time gets the time: an approximation without focus data), sites by DNS queries,
blocked sites, and events (warnings, limit, logout, lock, grants, refused logins).

## The website
| Command | | |
|---|---|---|
| `familylinux enroll ABCD-EFGH [--server https://familylinux.org]` | 🟢 | Connects the computer to a family on the website with a pairing code (created there, valid 15 minutes, once). The agent stores the device's secret in `/var/lib/familylinux/server.json` (root only) and keeps a connection; `status` shows whether it is connected. `http://` only for localhost (development) |
| `familylinux unenroll` | 🟢 | Forgets the website: standalone again (remove the computer on the website too). Removing the computer on the website does the same on the computer by itself |

Once enrolled, the website owns the policy: it sends the rules of the children whose accounts are on this
computer, and the agent saves them to the policy file (so they hold when the agent starts offline, and after
`unenroll`). Commands that change the policy are refused then; `grant`, `lock`, `logout`, `test-lock`, `message`,
`status` and `report` still work at the computer. A child may be named by the name from the website (`familylinux
grant anna 30m`). Whitelist learning runs from the website then (the child's rules, "Learn sites"): `learn start`,
`status` and `cancel` work here too, but `learn stop` is refused and keeps the names for the website, where the
parent chooses which to allow.

Durations: `2h`, `1h30m`, `45m`, `30s`, or a bare number of minutes. Days: `mon-fri`, `sat,sun`, `mon,wed-fri`.
Hours: `14:00-20:00` (a window across midnight is two windows: `22:00-24:00` and `00:00-06:00`).

## Defaults: everything on (ADR-015)
A new child (`child add`) gets:
- **Screen time:** no limit and no time windows until the parent sets them (decided 2026-12-24). Screen time is
  still recorded for the summaries.
- **Warnings:** at 10, 5 and 1 min; the limit action is logout (lock after a successful `test-lock`); fail closed.
- **Apps:** tracked, with the default catalog; no app blocked or limited.
- **Internet:** on; DNS through Cloudflare for Families, SafeSearch on, DoT/DoH blocked, blocklist mode.
- **Summaries:** recorded every day (screen time, apps, domains).

Parents turn things off; they don't have to find and turn things on.
