#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# build-deb.sh — build sigmaos-apt-cache and pack a Debian binary .deb
# for the SigmaOS Debian overlay.
#
# The binary ships as /usr/bin/sigmaos-apt-cache — NOT
# /usr/bin/apt-cache — so it cannot collide with the apt package in
# the Debian archive.
#
# Usage: build-deb.sh [--debug] [--output=DIR] [--version=VER]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILE="release"
OUT="${ROOT}/dist"
DEB_VERSION="${SIGMAOS_APT_CACHE_DEB_VERSION:-}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug) PROFILE="debug" ;;
        --output=*) OUT="${1#--output=}" ;;
        --output) shift; OUT="${1:?--output requires an argument}" ;;
        --version=*) DEB_VERSION="${1#--version=}" ;;
        --version) shift; DEB_VERSION="${1:?--version requires an argument}" ;;
        -h|--help)
            echo "usage: build-deb.sh [--debug] [--output=DIR] [--version=VER]"
            exit 0
            ;;
        *) echo "build-deb: unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

if [[ -z "$DEB_VERSION" ]]; then
    PKG_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
    DEB_VERSION="${PKG_VERSION}-1"
fi

if command -v dpkg >/dev/null 2>&1; then
    ARCH="$(dpkg --print-architecture)"
else
    ARCH="$(uname -m)"
fi

cargo build --locked --profile "$PROFILE"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "${STAGE}/DEBIAN" \
         "${STAGE}/usr/bin" \
         "${STAGE}/usr/share/doc/sigmaos-apt-cache"
install -m 755 "target/${PROFILE}/sigmaos_apt_cache" \
        "${STAGE}/usr/bin/sigmaos-apt-cache"
install -m 644 debian/copyright \
        "${STAGE}/usr/share/doc/sigmaos-apt-cache/copyright"

# changelog.Debian.gz — Debian policy changelog for the overlay package.
{
    printf '%s (%s) trixie-sigmaos; urgency=medium\n\n' "sigmaos-apt-cache" "$DEB_VERSION"
    printf '  * Initial SigmaOS overlay packaging.\n\n'
    printf ' -- SigmaOS Contributors <sigmaos@users.noreply.github.com>  %s\n' \
        "$(date -u '+%a, %d %b %Y %H:%M:%S %z')"
} | gzip -9n > "${STAGE}/usr/share/doc/sigmaos-apt-cache/changelog.Debian.gz"

# Strip ELF payloads — Debian ships stripped binaries (lintian
# unstripped-binary-or-object); shell-script payloads are skipped.
for f in "${STAGE}"/usr/bin/* "${STAGE}"/usr/sbin/* "${STAGE}"/usr/lib/*; do
    [ -f "$f" ] || continue
    if [ "$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]; then
        strip --strip-unneeded "$f"
    fi
done

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: sigmaos-apt-cache
Version: ${DEB_VERSION}
Architecture: ${ARCH}
Maintainer: SigmaOS Contributors <sigmaos@users.noreply.github.com>
Section: utils
Priority: optional
Depends: libc6
Description: SigmaOS apt-cache-compatible package index queries
 sigmaos-apt-cache maintains a PackageRecord store over apt package
 lists and answers search/show/stats queries without invoking apt.
EOF

mkdir -p "$OUT"
DEB="${OUT}/sigmaos-apt-cache_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --build -Zxz --root-owner-group "$STAGE" "$DEB" >/dev/null
echo "$DEB"
