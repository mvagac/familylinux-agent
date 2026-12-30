# Browser extension

Status: **packaged; Chrome tested from the package, Firefox waits for Mozilla's signature** (2026-12-29). The code is in `browser/` (the extension, the
native messaging host and the build and signing scripts), `crates/cli/src/browser_host.rs`,
`crates/agent/src/browser.rs` and `crates/agent/src/browser_policies.rs`. Time per site is not counted yet.

## The problem

The agent sees websites only through the DNS proxy: it knows that a name was looked up, not how long a page was
used. It blocks a site by refusing the lookup, so a tab that was opened before the rule (or before the time ran out)
keeps working on its open connections, and a browser game that has loaded needs no network at all. A child can
keep playing in a tab opened days ago, and the parent does not see it in the report.

The network alone cannot fix this: cutting the open connections stops new requests, but not a page that has loaded.
Only the browser knows which tab is in front and can close or replace it.

## What the extension does

A small WebExtension (Manifest V3, one source for Firefox and the Chrome family), installed by the agent's
browser policies so that the child cannot remove or disable it:

1. **Reports** to the agent the host name of the tab in front, only while the browser window has the focus and
   the child is not idle (60 s, `idle` API), and the host names of every open tab. On every change (a tab
   activated, navigated or closed, the window focus, idle) and every 15 s.
2. **Applies the answer:** the agent replies with those names that the child's rules block now (the DNS proxy's
   decision: block list, whitelist, internet off or out of its hours). Their tabs get the extension's "blocked"
   page. The tab is replaced, not closed, so nothing is lost and Back works when the site is allowed again.

Only host names leave the browser: never URLs, page titles, page content or anything typed. This keeps the
promise on the website ("only how long, which apps, and the names of the websites").

## How it talks to the agent

```
extension ──native messaging (stdin/stdout)──▶ familylinux browser-host ──Unix socket──▶ agent
  {active, open}                                 (runs as the child)          IpcRequest::Browser
  ◀── {blocked} ────────────────────────────────────────────────────────────── IpcResponse::Browser
```

- The browser starts the host (`/usr/lib/familylinux/browser-host` → `familylinux browser-host`) as the user who
  runs the browser. Its manifest `org.familylinux.browser` names only our extension: Firefox by its id
  (`browser@familylinux.org`), Chrome by its origin (the id comes from the public key in `manifest.json`).
- The host passes each message to the agent's socket. **The agent takes the child from the socket's peer uid
  (SO_PEERCRED), not from the extension**, so a child cannot report as someone else. A parent's browser gets an
  empty answer and nothing is kept.
- The host lives as long as the browser keeps the port open; it connects to the agent once per message, so the
  agent can restart without the browser noticing (the spike checked this).

Native messaging host locations (system-wide, from the package): Firefox `/usr/lib/mozilla/native-messaging-hosts/`,
Chrome `/etc/opt/chrome/native-messaging-hosts/`, Chromium `/etc/chromium/native-messaging-hosts/`, and the same
for Brave, Vivaldi and Edge.

## Installing it (packaged 2026-12-29)

The package and the agent's browser policies (`browser_policies.rs`, next to secure DNS off) install it. With
`browser_extension = false` in agent.toml, or without the host in the package, only secure DNS is turned off.

| Part | Where | From |
|---|---|---|
| Native messaging host | `/usr/lib/familylinux/browser-host` → `familylinux browser-host` | package |
| Firefox extension | `/usr/share/familylinux/browser/familylinux-<version>.xpi`, signed by Mozilla | package (`browser/build.py`) |
| Host manifest `org.familylinux.browser.json` | `/usr/lib/mozilla/native-messaging-hosts/`, and `native-messaging-hosts/` beside each Chromium browser's policies (`/etc/opt/chrome`, `/etc/chromium`, `/etc/chromium-browser`, `/etc/vivaldi`, `/etc/brave`, `/etc/opt/edge`) | agent, while there is a child |
| Firefox policy | `ExtensionSettings` → `"browser@familylinux.org": {"installation_mode": "force_installed", "install_url": "file:///usr/share/familylinux/browser/familylinux-<version>.xpi", "private_browsing": true}`, merged into `policies.json` | agent |
| Chromium policy | `ExtensionInstallForcelist: ["<id>;https://familylinux.org/download/browser/updates.xml"]`, `IncognitoModeAvailability: 1` (unless `chrome_incognito`) in our `familylinux.json` | agent |
| Chrome extension | `https://familylinux.org/download/browser/familylinux-<version>.crx` and `updates.xml` | `deploy.sh --agent` |

- **The `.xpi`'s name has the version:** Firefox installs a forced extension again only when `install_url`
  changes, so a new version in the package is a new address. The agent takes the version (and the Chrome id, from
  the public key) from `browser/extension/manifest.json` at build time.
- **Firefox installs only extensions signed by Mozilla:** `browser/sign-firefox.sh` (an API key of
  addons.mozilla.org; "unlisted": signed at once, not in their store) puts the signed copy in `browser/signed/`,
  committed; `build.py` takes it from there and warns when there is none. Each version is signed once.
- **Chrome** fetches the `.crx` from the update URL and checks it every few hours (new versions come by
  themselves). The `.crx` is signed with the key that fixes the extension's id, kept outside the repository
  (`~/.config/familylinux/chrome-extension-key.pem` on the machine that deploys).
- **Incognito off** (decided 2026-12-29; `chrome_incognito = true` in agent.toml keeps it): incognito windows do
  not run extensions. It is machine-wide: the parents'
  Chrome on that computer has no incognito windows either; the website and `what-the-agent-does.md` say it.
- Both policies are machine-wide, like the secure-DNS policy: the parents' browsers get the extension too. It
  costs them nothing (their reports are answered empty and not kept), but it is visible.

A release with a changed extension: raise `version` in `manifest.json`, `browser/sign-firefox.sh`, commit
`browser/signed/familylinux-<version>.xpi`, then `deploy/deploy.sh --agent` (it builds the `.crx` and
`updates.xml`, puts them in `/download/browser/`, and the `.xpi` in the package).

## Time per site (built 2026-12-29)

- **Which browser:** the browser starts the host, so the agent looks up the host's process (SO_PEERCRED) and its
  parents in the child's running apps; that app (`desktop:firefox-esr`, `desktop:com.google.Chrome`, …) is the one
  in the report's app list. If none is found, the child's only running browser; otherwise the site is not counted.
- **What counts:** the site in front (`youtube.com`: subdomains joined like the DNS report, `store::site_of`) of
  the browser that reported last, a report at most 40 s old (the extension reports every 15 s), and only while the
  child's screen time counts and that browser runs. The extension itself sends no site while the browser is not in
  focus or the child has been idle for 60 s.
- **Kept** in `site_day` (child, day, browser, site, ms; 90 days like the rest), **reported** as `sites` under the
  browser in `apps` (`familylinux report`; to the server the 30 longest per browser). The website adds up the same
  browser's sites over the computers and the week, and shows them under the browser in the app list (the first 5,
  then "Show all").
- Later: a daily time limit per site or category ("youtube.com 1 h"), enforced by the same answer (the site is
  "blocked" when its time is up).

Tested on the son's computer (2026-12-30, the package): the websites listed under Firefox and Chrome in the report;
`browser_unwatched` came after `chmod -x` of the host and a browser restart, and no false alert in normal use.

Tested 2026-12-29: the development agent with headless Firefox started in its own app scope (as a desktop starts
it): `wikipedia.org` counted under "Firefox ESR"; started from a terminal, a browser is part of the terminal's app
and its sites are counted there.

## Without the extension

- A browser the policies do not reach: a Flatpak browser, or one unpacked into the home folder. The app rules can
  allow only the browsers the agent knows (category `browser`).
- **Tamper signal `browser_unwatched`** (built 2026-12-29): a child's app of category `browser` has run for 2
  minutes, the agent as long, and no report came from it for 2 minutes (the extension was not installed, failed, the
  host cannot start, or the browser is one the policies do not reach). A report whose browser the agent could not
  tell counts for all the child's browsers. Checked every minute (`crate::tamper`), only when the agent writes the
  policies (root, `browser_policies`), `browser_extension` is on and the host is in the package. Reported like the
  other tamper signs (once in 6 h), with the child's and the browser's names; the website and the email suggest
  blocking a browser that cannot get the extension. Test: `chmod -x /usr/lib/familylinux/browser-host`, restart the
  browser, wait 2–3 minutes (then `chmod +x` back).
- **Fallback at the network level** (later, for every browser): when a site gets blocked, the agent rejects the
  child's packets to the addresses its DNS proxy handed out for that site (an nft set per child), so open
  connections stop too. It does not stop a page that has loaded.

## Spike results (2026-12-29)

Firefox ESR 153 on Debian 13, headless, a temporary profile with the unsigned extension
(`xpinstall.signatures.required` off, only possible in ESR and Developer Edition), the development agent with the
developer's uid as a child and `example.com` blocked:

- ✅ The extension starts the host, the host reaches the agent, reports come every 15 s.
- ✅ A tab of a blocked site opened at start gets the "blocked" page (the next report has one site fewer).
- ✅ **A tab opened before the rule:** `familylinux dns c1 block wikipedia.org` while the tab is open → the tab
  is blocked at the next report (7 s).
- ✅ The background is not stopped while the native port is open (checked for 5 min), one host process the whole
  time.
- ✅ The agent restarted while the browser runs: the next reports reach the new agent.
- ❓ **Chrome: not tested yet.** Google Chrome 137+ no longer accepts `--load-extension`; load it by hand
  (`dev/browser-dev.sh`, then chrome://extensions → Developer mode → Load unpacked → `browser/extension`).
- ❓ Focus and idle on a real desktop (sway, Cinnamon, GNOME): `windows.onFocusChanged` on Wayland.

Try it: `dev/browser-dev.sh` installs the host for your own user (pointing at the development agent's socket) and
builds `target/dev/familylinux-browser.xpi`; `dev/browser-dev.sh --remove` removes it.

## To test from the package (on a test computer, as root)

- [x] Chrome on Linux installs an extension from outside its store by `ExtensionInstallForcelist` (from
  familylinux.org), and the `.crx` that `build.py` writes is accepted (2026-12-29, the son's computer: the
  package installed with `apt install --reinstall`, the extension shown as installed by the administrator, a
  site blocked on the website while its tab was open → the tab got the "blocked" page)
- [x] Chrome: incognito is gone, the menu and Ctrl+Shift+N (2026-12-30, the son's computer)
- [ ] Chromium, Brave, Vivaldi, Edge read their `native-messaging-hosts/` beside the policies (Brave and Vivaldi are
  not sure)
- [x] Firefox installs the signed `.xpi` from the `file://` address (2026-12-29, the son's computer: the package from
  familylinux.org, Firefox restarted; the extension works)
- [x] Firefox: blocking works in a private window (2026-12-30, the son's computer)
- [ ] Firefox: also into a running Firefox, or only at its next start? A new version in the package is installed
- [ ] `apt remove`: do Firefox and Chrome uninstall the extension when the policy no longer names it?
- Checking that the host runs: `pgrep -af browser-host` (the process is `familylinux browser-host`, one per browser
  profile, as the browser's user)
- [x] Mozilla's signing accepts the manifest (the `key` and `service_worker` fields are for Chrome). `web-ext lint`
  (2026-12-29): no errors; web-ext 8.3.0 could no longer upload ("Unsupported file type"), 10.10.0 is used. Firefox
  140 or newer (ESR 140: `data_collection_permissions`)

## Open questions

- The Chrome key: the private key decides the extension's id forever. It is kept outside the repository and must
  be backed up; it can still be replaced before the first release.
- Is `browsingActivity` the right `data_collection_permissions` for Mozilla (the names go to the program on the
  computer and, when enrolled, to the family's account)?
- The blocked page in the child's language (the policy's locale, sent in the answer).
- Showing the parent "the site in front now" on the website (heartbeat), not only in the daily report.
