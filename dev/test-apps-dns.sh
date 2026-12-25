#!/bin/bash
# Real test of app rules and web filtering (needs root), from agent/ after `cargo build`. The agent runs as root
# with its own configuration in /run/familylinux-test; a test child account `fltest` gets the rules.
#
#   sudo dev/test-apps-dns.sh
#
# Part 1 runs by itself, without logging in: a fake "Minecraft" process run as the child must be closed when
# blocked (and only then), a game known by its file must not even start (exec guard), and the child's DNS must follow the block list, the whitelist and "internet off",
# while root's DNS stays untouched. Part 2 (optional) needs a graphical login as the child: a blocked browser
# and a 2-minute game limit with its notifications.
#
# It creates the user `fltest` (password `fltest`) if it does not exist and offers to delete it at the end;
# the group familylinux-child likewise. No PAM changes.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ -x target/debug/familylinux-agent ] && [ -x target/debug/familylinux ] || { echo "run cargo build first (as yourself, in agent/)"; exit 1; }
# each binary against the code it is built from (cargo does not relink the CLI for a change in the agent)
if [ -n "$(find crates/agent crates/common Cargo.toml Cargo.lock -newer target/debug/familylinux-agent -print -quit)" ] \
    || [ -n "$(find crates/cli crates/common Cargo.toml Cargo.lock -newer target/debug/familylinux -print -quit)" ]; then
    echo "the sources are newer than the binaries: run cargo build first (as yourself, in agent/)"; exit 1
fi
# the test child's DNS proxy listens on 5301 (the first child): another agent there would answer instead
if command -v ss >/dev/null && ss -Hlntu 'sport = :5301' | grep -q .; then
    echo "port 5301 (the DNS proxy of the first child) is in use, probably by another FamilyLinux agent:"
    ss -Hlntup 'sport = :5301'; echo "stop it first"; exit 1
fi
TEST_USER=fltest
D=/run/familylinux-test
F="target/debug/familylinux --socket $D/agent.sock"
GAME_CMD="exec -a net.minecraft.client.main.Main sleep 600"
STEAM_GAME="/home/$TEST_USER/.local/share/Steam/steamapps/common/FLTestGame/fltestgame"
CREATED_USER=
CREATED_GROUP=
PASSED=0
FAILED=0
getent group familylinux-child >/dev/null || CREATED_GROUP=1
if ! id "$TEST_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$TEST_USER" && echo "$TEST_USER:$TEST_USER" | chpasswd || exit 1
    CREATED_USER=1
    echo "Created the user $TEST_USER (password $TEST_USER)."
fi

cleanup() {
    pkill -KILL -u "$TEST_USER" -f net.minecraft 2>/dev/null
    rm -rf "/home/$TEST_USER/.local/share/Steam/steamapps/common/FLTestGame"
    [ -n "${AGENT:-}" ] && kill "$AGENT" 2>/dev/null && wait "$AGENT" 2>/dev/null
    if [ -n "$CREATED_USER" ]; then
        read -r -p "Delete the user $TEST_USER and its home? [Y/n] " answer
        case "$answer" in [nN]*) ;; *) pkill -KILL -u "$TEST_USER" 2>/dev/null; sleep 1; userdel --remove "$TEST_USER" 2>/dev/null && echo "Deleted $TEST_USER." ;; esac
    fi
    [ -n "$CREATED_GROUP" ] && groupdel familylinux-child 2>/dev/null && echo "Deleted the group familylinux-child."
    # kept for a look after a failure
    [ -f "$D/agent.log" ] && sed 's/\x1b\[[0-9;]*m//g' "$D/agent.log" > /tmp/familylinux-test-agent.log \
        && chmod 644 /tmp/familylinux-test-agent.log && echo "The agent's log: /tmp/familylinux-test-agent.log"
    rm -rf "$D"
}
trap cleanup EXIT

check() { # description, result, expected (a bash pattern)
    # shellcheck disable=SC2053
    if [[ "$2" == $3 ]]; then PASSED=$((PASSED + 1)); printf '  ok    %-52s %s\n' "$1" "$2"
    else FAILED=$((FAILED + 1)); printf '  FAIL  %-52s %s (expected %s)\n' "$1" "$2" "$3"; fi
}
as_child() { runuser -u "$TEST_USER" -- "$@"; }
# the first IPv4 address of a name, or "no answer"
lookup() {
    local answer
    if command -v dig >/dev/null; then answer=$("$@" dig +short +time=3 +tries=1 "$NAME" A | grep -E '^[0-9.]+$' | head -1)
    else answer=$("$@" getent ahostsv4 "$NAME" | awk 'NR == 1 { print $1 }'); fi
    echo "${answer:-no answer}"
}
child_lookup() { NAME=$1 lookup as_child; }
# the child's DNS proxy asked directly (as root, not redirected): tells a stale proxy from a bypass of it
proxy_lookup() {
    command -v dig >/dev/null || { echo "no dig"; return; }
    local answer
    answer=$(dig +short +time=3 +tries=1 -p 5301 @127.0.0.1 "$1" A | grep -E '^[0-9.]+$' | head -1)
    echo "${answer:-no answer}"
}
root_lookup() { NAME=$1 lookup; }
connect() { # address port → connected, rejected (fast) or timeout
    if as_child timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; then echo connected
    elif [ $? -eq 124 ]; then echo timeout; else echo rejected; fi
}
game_running() { pgrep -u "$TEST_USER" -f net.minecraft >/dev/null && echo running || echo closed; }
# starts the fake game and waits until it runs (runuser takes a moment), so that a check after it sees this game
start_game() {
    as_child bash -c "$GAME_CMD" >/dev/null 2>&1 &
    for _ in $(seq 30); do [ "$(game_running)" = running ] && break; sleep 0.1; done
}
# waits up to $1 seconds for the fake game to be closed; prints running or closed
wait_closed() {
    for _ in $(seq $(($1 * 2))); do [ "$(game_running)" = closed ] && break; sleep 0.5; done
    # for a look at a failure: the child's processes then (the agent's log has the times too)
    [ "$(game_running)" = running ] && { echo "== $(date +%T.%N) still running"; ps -o pid,ppid,uid,ruid,stat,wchan:24,cmd -u "$TEST_USER"; } >> /tmp/familylinux-test-diag.txt
    game_running
}
apply() { "$@" >/dev/null || { echo "failed: $*"; exit 1; }; sleep 1.5; } # a policy change, then the DNS proxy restarts

rm -rf "$D" /tmp/familylinux-test-diag.txt && mkdir -p "$D"
cat > "$D/agent.toml" <<CONF
policy_file = "$D/policy.json"
state_dir = "$D/state"
socket = "$D/agent.sock"
log_level = "familylinux_agent=debug,info"
CONF
target/debug/familylinux-agent --config "$D/agent.toml" > "$D/agent.log" 2>&1 &
AGENT=$!
for _ in $(seq 50); do [ -S "$D/agent.sock" ] && break; sleep 0.1; done

$F init >/dev/null || exit 1
$F child add test --user "$TEST_USER" >/dev/null || exit 1
sleep 2
if grep -Eq '^hosts:.*\bresolve\b' /etc/nsswitch.conf; then
    echo "Note: /etc/nsswitch.conf uses nss-resolve: programs may ask systemd-resolved over D-Bus, not port 53,"
    echo "      and bypass the DNS filter. The DNS checks below use dig or getent; see the results."
fi

echo "== Part 1a: apps (a fake Minecraft started as $TEST_USER; the catalog matches net.minecraft)"
start_game; sleep 3
check "not blocked: keeps running" "$(game_running)" running
apply $F app block test app:minecraft
check "app:minecraft blocked: closed within 5 s" "$(wait_closed 5)" closed
start_game
check "started again: closed again" "$(wait_closed 5)" closed
apply $F app unblock test app:minecraft
start_game; sleep 3
check "unblocked: keeps running" "$(game_running)" running
apply $F app block test category:game
check "category:game blocked: closed" "$(wait_closed 5)" closed
apply $F app unblock test category:game
check "the report has the app-blocked event" "$($F report test | grep -c 'app-blocked')" "[1-9]*"

echo "== Part 1c: refused at start (a copy of sleep in a Steam game folder of $TEST_USER: a game by its file)"
check "the exec guard is on" "$(grep -c 'exec guard on' "$D/agent.log")" "[1-9]*"
install -D -o "$TEST_USER" -m 755 "$(command -v sleep)" "$STEAM_GAME"
starts() { "$@" "$STEAM_GAME" 0 >/dev/null 2>&1 && echo started || echo refused; }
check "not blocked: the game starts" "$(starts as_child)" started
apply $F app block test category:game
check "category:game blocked: refused to start" "$(starts as_child)" refused
check "root starts the same file" "$(starts)" started
check "other programs start" "$(as_child true && echo started || echo refused)" started
apply $F app unblock test category:game
check "unblocked: the game starts" "$(starts as_child)" started
check "the report says it did not start" "$($F report test | grep -c 'did not start')" "[1-9]*"

echo "== Part 1b: DNS of the child (blocked names answer 0.0.0.0)"
EXAMPLE_IP=$(root_lookup example.com)
check "root: example.com" "$EXAMPLE_IP" "[0-9]*.[0-9]*.[0-9]*.[0-9]*"
check "child: example.com" "$(child_lookup example.com)" "[1-9]*.[0-9]*.[0-9]*.[0-9]*"
apply $F dns test block tiktok.com
check "child: tiktok.com (blocked)" "$(child_lookup tiktok.com)" "0.0.0.0"
check "child: www.tiktok.com (subdomain)" "$(child_lookup www.tiktok.com)" "0.0.0.0"
check "root: tiktok.com (not filtered)" "$(root_lookup tiktok.com)" "[1-9]*.[0-9]*.[0-9]*.[0-9]*"
apply $F dns test mode whitelist
apply $F dns test allow wikipedia.org
check "whitelist: en.wikipedia.org (allowed)" "$(child_lookup en.wikipedia.org)" "[1-9]*.[0-9]*.[0-9]*.[0-9]*"
check "whitelist: example.com (not allowed)" "$(child_lookup example.com)" "0.0.0.0"
check "whitelist: the proxy itself, example.com" "$(proxy_lookup example.com)" "0.0.0.0"
apply $F dns test mode blocklist
apply $F internet test off
check "internet off: example.com" "$(child_lookup example.com)" "0.0.0.0"
check "internet off: the proxy itself, example.com" "$(proxy_lookup example.com)" "0.0.0.0"
nft list table inet familylinux > /tmp/familylinux-test-nft.txt 2>&1 && chmod 644 /tmp/familylinux-test-nft.txt
check "internet off: TCP $EXAMPLE_IP:443" "$(connect "$EXAMPLE_IP" 443)" rejected
apply $F internet test on
check "internet on: TCP $EXAMPLE_IP:443" "$(connect "$EXAMPLE_IP" 443)" connected
apply $F dns test unblock tiktok.com wikipedia.org

check "the DNS proxy started after every change" "$(grep -c 'cannot start the DNS proxy' "$D/agent.log")" 0
echo
echo "Part 1: $PASSED passed, $FAILED failed."
echo
read -r -p "Part 2 needs a graphical login as $TEST_USER (password $TEST_USER). Do it? [y/N] " answer
case "$answer" in
[yY]*)
    $F app block test category:browser
    $F app limit test category:game 2m
    cat <<TEXT

Now switch user (or log out) and log in as $TEST_USER, then:
  1. Open a web browser: it should be closed within a second, with a notification "… is not allowed"
     (again at most once a minute however often you start it).
  2. Open a terminal and run:  $GAME_CMD
     Keep using the mouse or keyboard (game time counts like screen time: only when active). Expected:
     "Minecraft: 2 min left today" at once, "1 min left" later, then "No more time for Minecraft today"
     and the "game" ends (the terminal shows "Killed"). Starting it again ends it at once.
Meanwhile, from agent/ in another terminal:  sudo $F status
TEXT
    read -r -p "Press Enter when done. " _
    echo
    $F status | sed -n '1,8p'
    echo
    $F report test
    ;;
esac
echo "App enforcement log:"
sed 's/\x1b\[[0-9;]*m//g' "$D/agent.log" | grep -E 'kind="app|app closed|refused to start|exec guard|DNS proxy|firewall|tamper|cannot|failed' | tail -30
[ "$FAILED" = 0 ]
