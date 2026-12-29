#!/usr/bin/env python3
"""Builds the FamilyLinux browser extension (docs/browser-extension.md) into target/browser/:

  familylinux-<version>.xpi     for the package (/usr/share/familylinux/browser/): the copy signed by Mozilla from
                                browser/signed/ when there is one (browser/sign-firefox.sh), otherwise unsigned
                                (Firefox then refuses it; only for testing)
  familylinux-<version>.crx     for Chrome and the other Chromium-based browsers, signed with the extension's key
  updates.xml                   where Chrome finds it (https://familylinux.org/download/browser/updates.xml)

The Chrome key is the private key that fixes the extension's id (it must match the "key" in manifest.json). It is not
in the repository: $FAMILYLINUX_CHROME_KEY, default ~/.config/familylinux/chrome-extension-key.pem. Without it the
.crx and updates.xml are skipped.

  browser/build.py [--check]    --check: only check that the key matches the manifest

Only the Python standard library and the openssl command.
"""

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTENSION = HERE / "extension"
SIGNED = HERE / "signed"
OUT = HERE.parent / "target" / "browser"
DOWNLOAD_URL = "https://familylinux.org/download/browser"
KEY = Path(os.environ.get("FAMILYLINUX_CHROME_KEY", Path.home() / ".config/familylinux/chrome-extension-key.pem"))


def extension_zip() -> bytes:
    """The extension's files as a zip, the same bytes for the same files (fixed dates, sorted)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in EXTENSION.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(path.relative_to(EXTENSION).as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
    return buffer.getvalue()


def chrome_id(public_key: bytes) -> str:
    """Chrome's extension id: the first 16 bytes of the key's SHA-256, each hex digit as a letter a-p."""
    return "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(public_key).hexdigest()[:32])


def public_key_der(key: Path) -> bytes:
    return subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], check=True, capture_output=True
    ).stdout


def sign(key: Path, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as f:
        f.write(data)
        f.flush()
        return subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key), f.name], check=True, capture_output=True
        ).stdout


def field(number: int, value: bytes) -> bytes:
    """A protobuf length-delimited field."""

    def varint(n: int) -> bytes:
        out = bytearray()
        while True:
            byte = n & 0x7F
            n >>= 7
            out.append(byte | (0x80 if n else 0))
            if not n:
                return bytes(out)

    return varint(number << 3 | 2) + varint(len(value)) + value


def crx3(key: Path, public_key: bytes, archive: bytes) -> bytes:
    """A CRX3 file: "Cr24", version 3, the signed header (CrxFileHeader), then the zip."""
    signed_data = field(1, hashlib.sha256(public_key).digest()[:16])  # SignedData.crx_id
    signature = sign(key, b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_data)) + signed_data + archive)
    header = field(2, field(1, public_key) + field(2, signature)) + field(10000, signed_data)
    return b"Cr24" + struct.pack("<II", 3, len(header)) + header + archive


def main() -> int:
    manifest = json.loads((EXTENSION / "manifest.json").read_text())
    version = manifest["version"]
    manifest_id = chrome_id(base64.b64decode(manifest["key"]))
    have_key = KEY.is_file()
    if have_key:
        public_key = public_key_der(KEY)
        if chrome_id(public_key) != manifest_id:
            print(f"{KEY} does not match the key in manifest.json ({manifest_id})", file=sys.stderr)
            return 1
    if "--check" in sys.argv:
        print(f"version {version}, Chrome id {manifest_id}, key {'found' if have_key else 'missing'}")
        return 0 if have_key else 1

    # only this version's files: the package takes every .xpi here
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    archive = extension_zip()
    xpi = f"familylinux-{version}.xpi"
    signed = SIGNED / xpi
    if signed.is_file():
        shutil.copyfile(signed, OUT / xpi)
        print(f"{xpi}: signed by Mozilla")
    else:
        (OUT / xpi).write_bytes(archive)
        print(f"{xpi}: NOT signed (no {signed.relative_to(HERE.parent)}): Firefox will refuse it, "
              "run browser/sign-firefox.sh", file=sys.stderr)

    if not have_key:
        print(f"no Chrome key at {KEY}: the .crx and updates.xml are not built", file=sys.stderr)
        return 0
    crx = f"familylinux-{version}.crx"
    (OUT / crx).write_bytes(crx3(KEY, public_key, archive))
    (OUT / "updates.xml").write_text(
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
        f"  <app appid='{manifest_id}'>\n"
        f"    <updatecheck codebase='{DOWNLOAD_URL}/{crx}' version='{version}' />\n"
        "  </app>\n"
        "</gupdate>\n"
    )
    print(f"{crx} and updates.xml (Chrome id {manifest_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
