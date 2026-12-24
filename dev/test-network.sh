#!/bin/bash
# Manual test of the internet filtering on a real machine (needs root). It acts as uid 1001 (the example
# policy's child, no account needed), so the traffic of your own account is not touched.
#
#   mkdir -p target/dev && cp examples/policy.json target/dev/policy.json
#   sudo ./target/debug/familylinux-agent --config dev/agent.toml      # terminal 1
#   sudo dev/test-network.sh                                           # terminal 2, from agent/
#
# The example's internet schedule is 07:00-20:30: outside it, set "mode": "on" in target/dev/policy.json first.
set -u
CHILD=1001
SOCKET=target/dev/agent.sock
as_child() { setpriv --reuid=$CHILD --regid=$CHILD --clear-groups "$@"; }
connect() { # host port → "connected", "rejected" (fast) or "timeout"
    if as_child timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; then echo connected
    elif [ $? -eq 124 ]; then echo timeout; else echo rejected; fi
}
check() { printf '%-58s %s\n' "$1" "$2"; }

[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
nft list table inet familylinux >/dev/null 2>&1 || { echo "no familylinux table: is the agent running as root?"; exit 1; }

echo "== internet on (expected: normal answers, blocked names 0.0.0.0, DoT/DoH rejected)"
check "example.com via the system resolver" "$(as_child dig +short +time=3 +tries=1 example.com A | tr '\n' ' ')"
check "example.com via 8.8.8.8 (redirected too)" "$(as_child dig +short +time=3 +tries=1 @8.8.8.8 example.com A | tr '\n' ' ')"
check "tiktok.com (block list)" "$(as_child dig +short +time=3 +tries=1 tiktok.com A)"
check "www.google.com (SafeSearch: 216.239.38.120)" "$(as_child dig +short +time=3 +tries=1 www.google.com A)"
check "use-application-dns.net (expected NXDOMAIN)" "$(as_child dig +time=3 +tries=1 use-application-dns.net | grep -o 'status: [A-Z]*')"
check "TCP example.com:443" "$(connect example.com 443)"
check "DoH 1.1.1.1:443 (expected rejected)" "$(connect 1.1.1.1 443)"
check "DoT 9.9.9.9:853 (expected rejected)" "$(connect 9.9.9.9 853)"
check "your own account: tiktok.com (expected a real address)" "$(dig +short +time=3 +tries=1 tiktok.com A | tail -1)"

echo "== internet off"
./target/debug/familylinux --socket $SOCKET internet c1 off
sleep 1
check "example.com (expected 0.0.0.0)" "$(as_child dig +short +time=3 +tries=1 example.com A)"
check "TCP 93.184.215.14:443 (expected rejected)" "$(connect 93.184.215.14 443)"

echo "== back to the schedule"
./target/debug/familylinux --socket $SOCKET internet c1 schedule
sleep 1
check "TCP example.com:443" "$(connect example.com 443)"
