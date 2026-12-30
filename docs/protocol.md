# Agent ↔ backend protocol

This is the contract between the agent and a server. Two servers will implement it: the FamilyLinux backend
(families) and, later, Schooma (schools), see ADR-017. Keep it free of anything only one server needs.

## Transport
- The agent opens `wss://<server>/agent/ws` (outbound only).
- Auth: device ID + device secret in the `Authorization` header when connecting (phase 1).
  Phase 2 option: mTLS with a per-device client certificate.
- On disconnect the agent reconnects with exponential backoff (1 s → 60 s, ±20 % jitter).
- Messages are JSON, one per WebSocket text frame.

```json
{ "id": "…", "type": "heartbeat", "ts": "2026-12-24T10:15:00Z", "mono": 123456, "payload": { } }
```
- `id`: unique per message (the agent's boot id, process id, time and a counter).
- `mono`: milliseconds since the connection started (the agent's monotonic clock). The server does not use it yet;
  clock changes are detected by the agent itself (`clock_jump`).
- The server answers every agent message with an `ack` (its `id` and the server's time). The messages that must not
  be lost while offline, `tamper` and `grant.redeemed`, wait in the agent's outbox (in memory, at most 100) and go
  when it is connected; the daily reports are sent again from the agent's store after connecting. A code reported
  twice is counted once (`grantId`).

## Enrollment
1. In the web console the parent creates a **pairing code** (8 characters from `A–Z 2–9` without look-alikes,
   shown as `ABCD-EFGH`, valid for 15 min, once). Only its SHA-256 is stored.
2. On the computer: `sudo familylinux enroll ABCD-EFGH --server https://…`
3. The agent calls `POST /api/agent/enroll` (no cookies, no CSRF; rate-limited per IP):
   ```json
   {"code": "ABCD-EFGH", "hostname": "kids-pc", "os": "Debian GNU/Linux 13 (trixie)", "agentVersion": "0.1.0",
    "users": [{"uid": 1000, "username": "parent"}, {"uid": 1001, "username": "anna"}]}
   ```
   and receives `201 {"deviceId": "uuid", "deviceSecret": "…"}` (32 random bytes; the server keeps its SHA-256),
   or `400` Problem Details with `code` `device.code_invalid`. The agent stores both root-only
   (`/var/lib/familylinux/server.json`, mode 600). `users`: the regular accounts (uid 1000–59999).
4. The parent maps local Linux users to children in the web console. The mapping is sent to the agent as part of the policy.

Connecting: `Authorization: Device <deviceId> <deviceSecret>` on the WebSocket handshake; `401` when the device is
unknown (removed). A second connection of the same device replaces the first. When a parent removes the device
the server closes the connection with reason `removed`. On `removed`, or `401` at its next connection (it was
offline), the agent unenrolls: it deletes its credentials and runs standalone with the policy it has. To manage it
from the website again, a parent enrolls it with a new code.

## Agent → server

| Type | When | Payload (main fields) |
|---|---|---|
| `hello` | after connecting | `hostname`, `os`, `agentVersion`, `users` (as in enrollment), `bootId`, `policyVersion` |
| `heartbeat` | right after `hello`, every 30 s, and 1.5 s after each `policy.result` or `command.result` (once the balance is recomputed) | `policyVersion`, `today`, `timezone`, `children[]`: `childId`, `loggedIn`, `usedSeconds` (on this computer), `usedElsewhereSeconds` (on the other computers, from `balance.update`), `remainingSeconds`, `limitSeconds`, `outOfTime`, `internet`, and `learning` {`secondsLeft` (0: ended, the names wait), `names` (seen so far)} while whitelist learning is on |
| `report.day` | today and yesterday when changed (at most every 5 min); the last 7 days after connecting (ADR-018) | the `familylinux report` day: `childId`, `day`, `screenSeconds`, `limitSeconds`, `grantedSeconds`, `periods`, `apps` (a browser's with `sites`: `site`, `seconds`, the 30 longest; from the browser extension), `appLimits`, `domains` (top 100), `events` (last 200: `time`, `kind`, `detail` in the policy's language, and `code` with `args` when the detail is not free text, ADR-019) |
| `tamper` | when detected, once per kind in 6 h (kept while offline) | `kind`: `unclean_stop` (killed in the same boot), `clock_jump`, `pam_missing`, `nft_missing` (restored), `fake_lock` (a child's session marked locked while its screen locker was not active; the agent cleared the mark), `browser_unwatched` (a child's browser ran 2 min without a report from the browser extension); `detail` (English text); `args`: the values for the reader's language (`started`: `HH:MM` for `unclean_stop`, `minutes`: `+120` for `clock_jump`, `child`: the child's name for `fake_lock` and `browser_unwatched`, `browser`: the browser's name for `browser_unwatched`). The server stores an alert and emails the parents (once per computer and kind in 6 h) |
| `grant.redeemed` | offline code used (sent when connected, also later) | `childId`, `seconds`, `day`, `grantId` (random; the server counts a code once and shares its time with the child's other computers) |
| `policy.result` | after `policy.update` | `version`, `ok`, `error` (why it was refused; the agent keeps its policy then) |
| `command.result` | after a command | `commandId`, `ok`, `message` (the same text the CLI would print, in English), and `code` when the website has a text for it in the parent's language: `messageShown`, `notLoggedIn`, `noDesktop`, `locking` (older agents), `locked`, `alreadyLocked`, `loggedOut`, `granted`, `lockTestOk`, `lockTestFailed`, `noSessionInFront` (older agents send none: the website shows `message`). The agent runs a command exactly as `sudo familylinux …` would: the same checks and code |

## Server → agent

| Type | Payload |
|---|---|
| `policy.update` | the complete policy document for this computer (only the children with accounts on it), sent after `hello` and after every change. The agent replaces its policy with it as it is (the server owns the version), saves it to the policy file, and answers `policy.result` |
| `balance.update` | shared daily time, after a heartbeat of the family when it changed: `children[]`: `childId`, `day` (the computer's `today`), `usedElsewhereSeconds`: the time used that day on the family's other computers (per computer the larger of its last heartbeat's `usedSeconds` and its stored `report.day` `screenSeconds`; removed computers' reports count); `grantedSeconds`: the time granted that day on all computers (the website's grants and the reported offline codes). The agent counts the used time against the quota (keeping the largest value of the day) and uses `grantedSeconds` when it is more than its own grants (the latest value) |
| `command.grant_time` | `commandId`, `childId`, `seconds` (negative takes time away) |
| `command.lock_now` | `commandId`, `childId`: lock the child's unlocked sessions in front and wait up to 10 s for the desktop to report them locked: `locked`, or not ok with `lockTestFailed`; the result is remembered like the lock test's (since 2026-12-31; before, `locking` at once) |
| `command.test_lock` | `commandId`, `childId`: lock the active session and answer in `command.result` whether it really locked (`lockTestOk`, `lockTestFailed`, ADR-013) |
| `command.logout_now` | `commandId`, `childId` |
| `command.message` | `commandId`, `childId`, `text` (at most 500 characters, shown as a notification) |
| `command.learn` | `commandId`, `childId`, `action`: `start` (with `seconds`, 1 min to 1 h), `take` (ends learning and answers the noted names in `command.result`'s `names`: name → queries; the policy is not changed, the website sends the chosen names in the next `policy.update`), `cancel` or `status`. Never `stop`: the server owns the whitelist |
| `ack` | `ids` (the message answered), `serverTime`. The server answers every agent message, so it is also the keep-alive: 90 s of silence on either side ends the connection |

**No other messages exist** (`agent/crates/agent/src/uplink.rs`, `backend … agentgateway/AgentSocketHandler.java`).
The agent rejects unknown commands and never executes code supplied by the server. Internet on/off is a rule
(`internet` in the policy), not a command.
The website waits up to 15 s for the `command.result` of each of the child's connected computers.

## Policy document

The Rust types are in `agent/crates/common/src/policy.rs` and the full example is `agent/examples/policy.json`.
Unknown fields are ignored, so older agents accept newer policies. Unknown message *types* are rejected.

The contract: `backend/src/test/resources/contract/policy-update.json` is what the backend sends for a known family
(checked by `PolicyTest`), and the agent's tests read the same file and check that it is valid and means the same.
The website checks the rules as the agent does (`ChildRules`), so the agent should never refuse a policy.
`name` (the child's name on the website) is optional; the CLI shows it and accepts it instead of the id.

Sketch:

```json
{
  "version": 42,
  "timezone": "Europe/Bratislava",
  "children": [{
    "childId": "c1",
    "name": "Anna",
    "uids": [1001],
    "dailyQuota": { "mon": 7200, "tue": 7200, "sat": 14400, "default": 7200 },
    "windows":    [{ "days": "mon-fri", "from": "14:00", "to": "20:00" },
                   { "days": "sat-sun", "from": "08:00", "to": "21:00" }],
    "apps": [
      { "match": "category:game", "dailyQuota": 3600 },
      { "match": "app:roblox", "blocked": true }
    ],
    "internet": { "mode": "schedule", "windows": [{ "days": "mon-sun", "from": "07:00", "to": "20:30" }] },
    "dns": { "mode": "blocklist", "upstream": "cloudflare-family", "blocklists": ["gambling"],
             "bundles": [], "allow": [], "block": ["tiktok.com"], "safeSearch": true },
    "warnings": [600, 300, 60],
    "limitAction": "logout",
    "graceSeconds": 60,
    "failClosed": true
  }],
  "appCatalog": [
    { "id": "minecraft", "name": "Minecraft", "category": "game",
      "rules": [{ "cmdlineRegex": "net\\.minecraft" }] }
  ],
  "offlineOverrideSecret": "base32…"
}
```

`dailyQuota`: seconds per day (`mon`…`sun`, `default` for the other days); `null` is no limit that day, and a
day without a value and without `default` has no limit. A child without `dailyQuota` has no limit (ADR-015).

## Offline override codes
For a computer without internet: the parent's page shows a code, the child enters it (the "Enter a code" button on
the time warnings, "FamilyLinux" in the menu, or `familylinux redeem 30-482913`), and the agent checks it itself.

- **Secret:** 32 random bytes per family, stored encrypted on the server (`APP_ENCRYPTION_KEY`) and sent in the
  policy as `offlineOverrideSecret` (base32, RFC 4648, upper case, no padding). Standalone agents have none.
- **Slot:** `floor(unix seconds / 300)` (5 minutes).
- **Digits:** `HMAC-SHA256(secret, "familylinux-offline-code:v1:<childId>:<minutes>:<slot>")` (UTF-8), truncated as in
  TOTP (RFC 4226: offset = last byte & 0x0f, 31 bits from there) modulo 1 000 000, six digits with leading zeros.
- **Code:** `<minutes>-<digits>`, e.g. `30-482913`; minutes from 5 to 240. Spaces are ignored and the dash may be a
  space.
- **Checking:** the agent accepts the slots now, one before and one after (clock difference), so a code works for 10
  to 15 minutes. It tries the children of the account that runs the command (root: every child). A code works once
  (used codes are kept in memory until they expire; only root can restart the agent). After 5 wrong codes in 15
  minutes an account must wait.
- When connected, the agent tells the server: `grant.redeemed` (`childId`, `seconds`, `day`, `grantId`).

Shared test cases: `backend/src/test/resources/contract/offline-codes.json`, checked by the backend's and the agent's
tests.
