#!/usr/bin/env bash
# Build tg11-archive-keyring: the Alloy apt key plus a deb822 source for the hosted tg11 repo.
# Usage: deploy/build-keyring-deb.sh VERSION [KEY.asc] [OUTDIR]
#   e.g. deploy/build-keyring-deb.sh 2026.12.07-2 /var/lib/alloy/keys/apt.asc /tmp
# Then: alloy apt upload tg11 OUTDIR/tg11-archive-keyring_VERSION_all.deb --dist testing
#       alloy apt copy tg11 tg11-archive-keyring VERSION --from testing --to stable
set -euo pipefail
VERSION=${1:?version, e.g. 2026.12.07-2}
KEY=${2:-/var/lib/alloy/keys/apt.asc}
OUT=${3:-.}
URL=${ALLOY_URL:-https://alloy.tg11.org}
REPO=${ALLOY_APT_REPO:-tg11}
SUITE=${ALLOY_APT_SUITE:-stable}

FPR=$(python3 - "$KEY" <<'PY'
import base64, hashlib, struct, sys
t = open(sys.argv[1]).read().strip().splitlines()
i = 1
while t[i].strip():
    i += 1
b = base64.b64decode("".join(l for l in t[i + 1:] if not l.startswith(("=", "-----"))))
fprs, j = [], 0
while j < len(b):  # new-format packets, as Alloy writes them; tag 6 = public key
    tag, o = b[j] & 0x3F, b[j + 1]
    if o < 192:
        n, s = o, 2
    elif o < 224:
        n, s = ((o - 192) << 8) + b[j + 2] + 192, 3
    else:
        n, s = struct.unpack(">I", b[j + 2:j + 6])[0], 6
    body = b[j + s:j + s + n]
    if tag == 6:
        fprs.append(hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).hexdigest().upper())
    j += s + n
print(", ".join(fprs))
PY
)

D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
P=$D/tg11-archive-keyring
install -d "$P/DEBIAN" "$P/usr/share/keyrings" "$P/etc/apt/sources.list.d"
install -m 0644 "$KEY" "$P/usr/share/keyrings/tg11-archive-keyring.asc"
cat > "$P/etc/apt/sources.list.d/tg11.sources" <<SRC
# TG11 packages from Alloy ($URL/apt/$REPO/). Set Enabled: no to switch this source off.
Types: deb
URIs: $URL/apt/$REPO
Suites: $SUITE
Components: main
Signed-By: /usr/share/keyrings/tg11-archive-keyring.asc
Enabled: yes
SRC
chmod 0644 "$P/etc/apt/sources.list.d/tg11.sources"
echo /etc/apt/sources.list.d/tg11.sources > "$P/DEBIAN/conffiles"
cat > "$P/DEBIAN/control" <<CTL
Package: tg11-archive-keyring
Version: $VERSION
Architecture: all
Maintainer: TG11 <noreply@tg11.org>
Section: misc
Priority: optional
Homepage: $URL/apt/$REPO/
Description: TG11 apt repository key and source
 Installs the OpenPGP key that signs the TG11 apt repository on Alloy
 (fingerprints: $FPR) and an apt source
 for $URL/apt/$REPO $SUITE main.
CTL
DEB="$OUT/tg11-archive-keyring_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "$P" "$DEB" >/dev/null
echo "$DEB  (key $FPR)"
