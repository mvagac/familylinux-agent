# Spike: internet filtering per child (phase 0)

Branch `spike/network`. Code:
- `agent/crates/agent/src/network.rs`: nftables rules;
- `agent/crates/agent/src/dns.rs`: the DNS proxy;
- `agent/crates/agent/src/dnsmsg.rs`: the DNS wire format;
- `familylinux internet <child> on|off|schedule`: the CLI command.

## What was built
- **nftables table `inet familylinux`**, built from the policy as nft JSON. One batch (add table, delete
  table, add everything) is applied atomically with `nft -j -f -`. It is re-applied when the policy changes and
  checked every 20 s for schedules. A clean stop removes the table. If the agent crashes, the table stays and
  DNS goes to a closed port (fail closed).
  For each child (`meta skuid` in the child's uids):
  - plain DNS (udp/tcp 53) to **any** address is redirected to the child's proxy port (5301, 5302, … in
    policy order);
  - DoT/DoQ (port 853) and the addresses of known DoH resolvers (sets `doh4`, `doh6`) are rejected;
  - internet off: everything except loopback is rejected with `admin-prohibited`, which fails fast. This also
    applies to connections that are already open, because every outgoing packet is checked.
- **DNS proxy**, one per child on 127.0.0.1 and ::1, UDP and TCP. For each query, in order:
  1. internet off → blocked;
  2. Firefox's DoH canary (`use-application-dns.net`) → NXDOMAIN, which keeps Firefox's DoH off;
  3. known DoH hostnames → blocked;
  4. the parent's allow list → let through; the parent's block list → blocked;
  5. whitelist mode: anything else is blocked (`familylinux.org` and the server stay reachable);
  6. SafeSearch → the addresses of the safe variant, under the asked name; other record types (HTTPS) get an
     empty answer, so they can't point around it;
  7. everything else → the upstream: by default Cloudflare for Families. "Blocked" means `0.0.0.0` / `::`.
  - The proxy's upstream sockets carry the mark `0x464c`, which the rules let through (no loop).
- **Standalone control (ADR-015):** `sudo familylinux internet c1 off|on|schedule` changes the local policy,
  saves it atomically to the policy file (version + 1) and applies it at once. `familylinux status` shows
  "internet on/off" per child.
- **Protections on by default (ADR-015):** a child without a `dns` section gets Cloudflare for Families plus
  SafeSearch. DoT/DoH blocking is always on.
- Upstream options: `cloudflare-family`, `cleanbrowsing-family`, `adguard-family`, `system` (`/etc/resolv.conf`),
  or an address like `192.168.1.2` or `[::1]:5353` (for example a Pi-hole).
- Development:
  - `familylinux-agent --print-ruleset` prints the nft JSON;
  - `dev/test-network.sh` is a manual root test as uid 1001.

## Results (Debian 13, kernel 6.12, nftables 1.1.3, 2026-12-24)
**The proxy, without root,** queried with `dig @127.0.0.1 -p 5301`:

| Query | Answer |
|---|---|
| `example.com` | real addresses (through 1.1.1.3) |
| `tiktok.com`, `www.tiktok.com` (block list) | `0.0.0.0` |
| `www.google.sk` (A, AAAA) | `216.239.38.120`, `2001:4860:4802:32::78` (forcesafesearch) |
| `www.google.sk` HTTPS record | NOERROR, empty |
| `www.youtube.com` | `216.239.38.119` (restrictmoderate) |
| `use-application-dns.net` | NXDOMAIN |
| `dns.google` | `0.0.0.0` |
| `pornhub.com` | `0.0.0.0`, blocked upstream by Cloudflare for Families |
| TCP and `::1` | work |

**The rules,** tested in a private network namespace (`unshare -rn`: fake root, a fake upstream, the same rules
loaded for uid 0):

| Test | Result |
|---|---|
| nft accepts the JSON batch; apply, re-apply and removal work | ✅ |
| DNS to `8.8.8.8` or any address → redirected → answered by the proxy | ✅ |
| The proxy's own upstream query (same uid in the test) is not redirected to itself | ✅ (the mark works) |
| DoT `:853` and DoH `1.1.1.1:443` | rejected at once |
| Another address | allowed |
| `familylinux internet c1 off` | policy saved (version 43), rules re-applied with the final reject, proxy restarted |
| Internet off: TCP | rejected at once |
| Internet off: DNS | answered `0.0.0.0` by the proxy |

**Bug found and fixed:** right after the redirect, the DNS packet already goes to 127.0.0.1, but its output
interface is still the real one. `oifname "lo" accept` alone let it fall through to the internet-off reject,
so the rules now also accept `ip daddr 127.0.0.0/8` and `ip6 daddr ::1`.

**Root test on the dev machine** (`agent/dev/test-network.sh` as uid 1001, the agent running as root, run by
the user): all checks passed.

| Check | Result |
|---|---|
| `example.com` via the system resolver (the router) and via `@8.8.8.8` | real addresses (both redirected to the proxy) |
| `tiktok.com` | `0.0.0.0` |
| `www.google.com` | `216.239.38.120` (SafeSearch) |
| `use-application-dns.net` | NXDOMAIN |
| TCP `example.com:443` | connected |
| DoH `1.1.1.1:443`, DoT `9.9.9.9:853` | rejected |
| The user's own account: `tiktok.com` | a real address (other users are not affected) |
| `familylinux internet c1 off` | DNS `0.0.0.0`, TCP rejected |
| `familylinux internet c1 schedule` | connected again |

## Families that use the computer this way
- The machine's resolver doesn't matter. NetworkManager's router DNS (the dev machine) and systemd-resolved's
  stub at 127.0.0.53 are both port 53 from the child's process, so both are redirected.
  **Not covered:** programs that use `nss-resolve` (glibc talks to resolved over varlink, not port 53). That is the
  default on Fedora, not on Debian or Ubuntu. On such systems the agent would have to drop `resolve` from
  `nsswitch.conf`, or filter resolved itself. To check when Fedora is supported.

## Not tested / known limits
- The proxy forwards straight to the family resolver, so local names from the router (`printer.lan`) don't
  resolve for the child. Option: forward the router's search domain to the system resolver.
- The policy's `timezone` is not applied yet: the computer's local time is used.
- Public blocklists and allow bundles (server catalog), the domain log for reports: phase 4.
- IPv6 addresses of the family resolvers could not be checked (no IPv6 here): only IPv4 upstreams for now.
- The DoH hostname and address lists are hard-coded; the server should ship them.
- VPNs, Tor, hard-coded DoH IPs that aren't in the set: not covered (`docs/network-filtering.md`).
- Browser enterprise policies (DoH off) are not installed yet.
