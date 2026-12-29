#!/bin/sh
# Browser extension spike (docs/browser-extension.md): installs the native messaging host for your own user
# (no root), pointing at the development agent's socket (dev/agent.toml) and at target/debug/familylinux.
#
#   dev/browser-dev.sh            build the CLI, install the host for Firefox, Chrome and Chromium, build the .xpi
#   dev/browser-dev.sh --remove   remove the host again
#
# Then load the extension:
#   Firefox: about:debugging → This Firefox → Load Temporary Add-on → browser/extension/manifest.json
#   Chrome:  chrome://extensions → Developer mode → Load unpacked → browser/extension
#            (the "key" in the manifest gives it the id the host allows)
set -eu
cd "$(dirname "$0")/.."
AGENT=$(pwd)
NAME=org.familylinux.browser
DIRS="$HOME/.mozilla/native-messaging-hosts $HOME/.config/google-chrome/NativeMessagingHosts $HOME/.config/chromium/NativeMessagingHosts"

if [ "${1:-}" = "--remove" ]; then
    for dir in $DIRS; do rm -f "$dir/$NAME.json"; done
    rm -f target/dev/browser-host
    echo "removed"
    exit 0
fi

cargo build -q -p familylinux
mkdir -p target/dev
cat > target/dev/browser-host <<EOF
#!/bin/sh
FAMILYLINUX_SOCKET="$AGENT/target/dev/agent.sock" exec "$AGENT/target/debug/familylinux" browser-host "\$@"
EOF
chmod +x target/dev/browser-host

for dir in $DIRS; do
    case "$dir" in
        *mozilla*) manifest=browser/host/$NAME.firefox.json ;;
        *) manifest=browser/host/$NAME.chrome.json
           # only for a Chrome or Chromium that has been started on this account
           [ -d "$(dirname "$dir")" ] || continue ;;
    esac
    mkdir -p "$dir"
    sed "s#/usr/lib/familylinux/browser-host#$AGENT/target/dev/browser-host#" "$manifest" > "$dir/$NAME.json"
    echo "host: $dir/$NAME.json"
done

rm -f target/dev/familylinux-browser.xpi
(cd browser/extension && zip -q -r "$AGENT/target/dev/familylinux-browser.xpi" .)
echo "extension: browser/extension (unpacked), target/dev/familylinux-browser.xpi"
