#!/bin/bash
# Real PAM test of the login check (needs root and `apt install pamtester`), from agent/ after `cargo build`.
# It uses its own PAM service /etc/pam.d/familylinux-test (removed at the end), so no real login is involved.
# Your account plays the child in a temporary policy whose only time window has already ended today; a dev agent
# runs as you (not root, so no firewall rules).
#
#   sudo dev/test-pam.sh
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
command -v pamtester >/dev/null || { echo "install pamtester first: sudo apt install pamtester"; exit 1; }
USER_NAME=${SUDO_USER:?run with sudo from your account}
USER_UID=$(id -u "$USER_NAME")
HERE=$(pwd)
T=$(mktemp -d /tmp/familylinux-pam.XXXXXX)
chmod 755 "$T"
SERVICE=/etc/pam.d/familylinux-test

cleanup() {
    rm -f "$SERVICE"
    [ -n "${AGENT:-}" ] && kill "$AGENT" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT

python3 -I - "$HERE/examples/policy.json" "$T/policy.json" "$USER_UID" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
c = d["children"][0]
c["uids"] = [int(sys.argv[3])]
c["windows"] = [{"days": "mon-sun", "from": "00:00", "to": "00:01"}]
json.dump(d, open(sys.argv[2], "w"), indent=2)
PY
cat > "$T/agent.toml" <<CONF
policy_file = "$T/policy.json"
state_dir = "$T/state"
socket = "$T/agent.sock"
CONF
chown -R "$USER_NAME" "$T"

service() { # the group checked before the helper runs
    cat > "$SERVICE" <<PAM
auth     required  pam_permit.so
account  [success=ignore default=1]  pam_succeed_if.so quiet user ingroup $1
account  required  pam_exec.so quiet stdout $HERE/target/debug/familylinux --socket $T/agent.sock pam-check --config $T/agent.toml
account  required  pam_permit.so
PAM
}
try() { # description
    local start end out
    start=$(date +%s%N)
    out=$(pamtester familylinux-test "$USER_NAME" acct_mgmt 2>&1 | tr '\n' ' ')
    end=$(date +%s%N)
    printf '%-52s %s (%d ms)\n' "$1" "$out" $(( (end - start) / 1000000 ))
}

setpriv --reuid="$USER_NAME" --regid="$(id -g "$USER_NAME")" --init-groups \
    "$HERE/target/debug/familylinux-agent" --config "$T/agent.toml" > "$T/agent.log" 2>&1 &
AGENT=$!
sleep 1

echo "== $USER_NAME is the child; the time window ended at 00:01"
service "$(id -gn "$USER_NAME")"
try "in the checked group, agent running (expect refused)"
service familylinux-child-none
try "not in the checked group (expect allowed: no check)"
service "$(id -gn "$USER_NAME")"
kill "$AGENT"; wait "$AGENT" 2>/dev/null; AGENT=
try "agent stopped, failClosed (expect refused)"
echo "== agent log"
grep -E "login|ERROR|WARN" "$T/agent.log" | grep -v -E "input|root" | cut -c1-160
