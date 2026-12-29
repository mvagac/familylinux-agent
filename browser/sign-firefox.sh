#!/bin/sh
# Has Mozilla sign the extension for Firefox (docs/browser-extension.md): "unlisted", so it is signed at once and
# not shown in Mozilla's store. Firefox installs only signed extensions. The signed file goes to
# browser/signed/familylinux-<version>.xpi; commit it, the package takes it from there (browser/build.py).
#
# Needs an API key of addons.mozilla.org (Tools → Manage API Keys, https://addons.mozilla.org/developers/addon/api/key/):
#   AMO_JWT_ISSUER=user:… AMO_JWT_SECRET=… browser/sign-firefox.sh
# Each version is signed once: raise "version" in extension/manifest.json before signing a changed extension.
set -eu
cd "$(dirname "$0")"
: "${AMO_JWT_ISSUER:?set AMO_JWT_ISSUER (the JWT issuer of your addons.mozilla.org API key)}"
: "${AMO_JWT_SECRET:?set AMO_JWT_SECRET (the JWT secret of your addons.mozilla.org API key)}"
version=$(python3 -c 'import json; print(json.load(open("extension/manifest.json"))["version"])')
if [ -e "signed/familylinux-$version.xpi" ]; then
	echo "signed/familylinux-$version.xpi exists already: raise the version in extension/manifest.json" >&2
	exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Mozilla's checks first, without uploading (errors stop here; the warnings about service_worker, a Chrome key,
# and Firefox for Android are expected)
npx --yes web-ext@10.10.0 lint --source-dir=extension
npx --yes web-ext@10.10.0 sign --channel=unlisted --source-dir=extension --artifacts-dir="$work" \
	--api-key="$AMO_JWT_ISSUER" --api-secret="$AMO_JWT_SECRET"
mkdir -p signed
mv "$work"/*.xpi "signed/familylinux-$version.xpi"
echo "signed/familylinux-$version.xpi"
