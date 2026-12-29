# Browser extension

Status: **design and spike** (2026-12-29). The spike's code is in `browser/` (the extension and the native
messaging host manifests), `crates/cli/src/browser_host.rs` and `crates/agent/src/browser.rs`. Nothing of it is in
the package yet.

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

## Installing it

The agent already writes browser policies (`browser_policies.rs`: secure DNS off). The same files can force-install
the extension:

- **Firefox:** `ExtensionSettings` in `/etc/firefox/policies/policies.json`:
  `"browser@familylinux.org": {"installation_mode": "force_installed", "install_url": "file:///usr/share/familylinux/browser/familylinux.xpi", "private_browsing": true}`.
  Firefox installs only extensions **signed by Mozilla** (unlisted signing on addons.mozilla.org: automatic, not
  public in their store). `private_browsing` also runs it in private windows.
- **Chrome family:** `ExtensionInstallForcelist` in `policies/managed/familylinux.json`:
  `"<id>;https://familylinux.org/browser/updates.xml"`, the `.crx` signed with our key. On Linux, Chrome allows
  extensions from outside its store by policy (to check in the next step). Incognito windows do not run
  extensions, so the agent turns incognito off (`IncognitoModeAvailability: 1`, decided 2026-12-29). It is
  machine-wide: the parents' Chrome on that computer has no incognito windows either, which the website and the
  agent's page must say.

Both policies are machine-wide, like the secure-DNS policy: the parents' browsers get the extension too. It costs
them nothing (their reports are answered empty and not kept), but it is visible, so it must be said on the
website and in the agent's page.

## Time per site

The spike keeps only the site in front and since when (in memory, `browser::Fronts`). Next:

- The agent counts a second for the site in front only when the child's session is active and the agent's own
  input tracker does not see them idle (the same rules as screen time), and only while the browser app runs.
- The daily report gets the time per site and the browser it was in; the lookups stay for the sites without the
  extension.
- **On the website** (decided 2026-12-29): the sites are a sublist under their browser in the child's app list
  (Firefox 1 h 20 min → youtube.com 50 min, wikipedia.org 20 min, …), not a separate list.
- Later: a daily time limit per site or category ("youtube.com 1 h"), enforced by the same answer (the site is
  "blocked" when its time is up).

## Without the extension

- A browser the policies do not reach: a Flatpak browser, or one unpacked into the home folder. The app rules can
  allow only the browsers the agent knows (category `browser`).
- **Tamper signal `browser_unwatched`:** a child's browser app runs, but no report came for 2 minutes (the
  extension was not installed, failed, or the host is missing). Reported like the other tamper signs.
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

## Open questions

- The Chrome key: the private key decides the extension's id forever. It is kept outside the repository; the
  spike's key can still be replaced before the first release.
- Is `browsingActivity` the right `data_collection_permissions` for Mozilla (the names go to the program on the
  computer and, when enrolled, to the family's account)?
- The blocked page in the child's language (the policy's locale, sent in the answer).
- Showing the parent "the site in front now" on the website (heartbeat), not only in the daily report.
