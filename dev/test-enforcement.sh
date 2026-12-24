#!/bin/bash
# Real test of phase 1 (needs root), from agent/ after `cargo build`: the agent runs as root with its own
# configuration in /run/familylinux-test, a test child account gets 3 minutes, and you log in as the child.
#
#   sudo dev/test-enforcement.sh [lock]
#
# With `lock` the limit action is "lock the screen" (run `test-lock` first, see the instructions).
# It creates the user `fltest` (password `fltest`) if it does not exist, and offers to delete it at the end.
# The agent adds the user to the group familylinux-child (creating the group); both are removed at the end
# if the script created them. Firewall rules are applied for the child while the agent runs (internet stays on,
# DNS goes through the agent) and removed when it stops. No PAM changes (tested in dev/test-pam.sh).
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ -x target/debug/familylinux-agent ] && [ -x target/debug/familylinux ] || { echo "run cargo build first (as yourself, in agent/)"; exit 1; }
if [ -n "$(find crates Cargo.toml Cargo.lock -newer target/debug/familylinux-agent -print -quit)" ] \
    || [ -n "$(find crates Cargo.toml Cargo.lock -newer target/debug/familylinux -print -quit)" ]; then
    echo "the sources are newer than the binaries: run cargo build first (as yourself, in agent/)"; exit 1
fi
TEST_USER=fltest
D=/run/familylinux-test
F="target/debug/familylinux --socket $D/agent.sock"
CREATED_USER=
CREATED_GROUP=
getent group familylinux-child >/dev/null || CREATED_GROUP=1
if ! id "$TEST_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$TEST_USER" && echo "$TEST_USER:$TEST_USER" | chpasswd || exit 1
    CREATED_USER=1
    echo "Created the user $TEST_USER (password $TEST_USER)."
fi

cleanup() {
    [ -n "${AGENT:-}" ] && kill "$AGENT" 2>/dev/null && wait "$AGENT" 2>/dev/null
    if [ -n "$CREATED_USER" ]; then
        read -r -p "Delete the user $TEST_USER and its home? [Y/n] " answer
        case "$answer" in [nN]*) ;; *) pkill -KILL -u "$TEST_USER" 2>/dev/null; sleep 1; userdel --remove "$TEST_USER" 2>/dev/null && echo "Deleted $TEST_USER." ;; esac
    fi
    [ -n "$CREATED_GROUP" ] && groupdel familylinux-child 2>/dev/null && echo "Deleted the group familylinux-child."
    rm -rf "$D"
}
trap cleanup EXIT

rm -rf "$D" && mkdir -p "$D"
cat > "$D/agent.toml" <<CONF
policy_file = "$D/policy.json"
state_dir = "$D/state"
socket = "$D/agent.sock"
log_level = "familylinux_agent=debug,info"
CONF
target/debug/familylinux-agent --config "$D/agent.toml" > "$D/agent.log" 2>&1 &
AGENT=$!
for _ in $(seq 50); do [ -S "$D/agent.sock" ] && break; sleep 0.1; done

$F init || exit 1
$F child add test --user "$TEST_USER" || exit 1
$F time test 3m || exit 1
if [ "${1:-}" = lock ]; then
    $F limit-action test lock
fi
echo
cat <<TEXT
The agent runs as root. Now, as the child:
  - graphical: switch user (or log out) and log in as $TEST_USER / $TEST_USER; you should get a
    "3 min left" notification, "1 min left", then "Computer time is over" and a logout 60 s later
    (or a locked screen with 'lock'; unlocking locks it again)
  - or a text console: Ctrl+Alt+F3, log in as $TEST_USER (no notifications on a console), back with Ctrl+Alt+F7/F1
Logging in again after that should be ended within seconds.
Useful meanwhile, in another terminal (from agent/):
  sudo $F status
  sudo $F grant test 2m          (more time; during the 60 s grace it cancels the logout)
  sudo $F test-lock test          (while the child is logged in and in front)
  sudo tail -f $D/agent.log
TEXT
read -r -p "Press Enter when done to see the report and stop the agent. " _
echo
$F status
echo
$F report test
echo "Enforcement log:"
sed 's/\x1b\[[0-9;]*m//g' "$D/agent.log" | grep -E "enforcement|logging out|cannot|failed|warning" | tail -30
