#!/usr/bin/env bash
# Builds a static bubblewrap (with a static libcap) for x86_64 Linux, so one
# binary runs on any distribution and is new enough (>= 0.12.0 fixes
# CVE-2026-87766). Needs gcc, make, curl or gh, and uv (for meson + ninja).
#
#   scripts/build-bwrap.sh [output-dir]   -> <output-dir>/bwrap (default: dist/)
set -euo pipefail

BWRAP_VERSION=0.13.1
LIBCAP_VERSION=2.73
OUT=$(realpath -m "${1:-dist}")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

cd "$WORK"
fetch "https://mirrors.edge.kernel.org/pub/linux/libs/security/linux-privs/libcap2/libcap-${LIBCAP_VERSION}.tar.xz" libcap.tar.xz
tar -xf libcap.tar.xz
make -s -C "libcap-${LIBCAP_VERSION}/libcap" libcap.a _makenames=1 GOLANG=no >/dev/null
CAP_PREFIX="$WORK/libcap"
mkdir -p "$CAP_PREFIX/lib/pkgconfig" "$CAP_PREFIX/include/sys"
cp "libcap-${LIBCAP_VERSION}/libcap/libcap.a" "$CAP_PREFIX/lib/"
cp "libcap-${LIBCAP_VERSION}/libcap/include/sys/capability.h" "$CAP_PREFIX/include/sys/"
cat > "$CAP_PREFIX/lib/pkgconfig/libcap.pc" <<EOF
Name: libcap
Description: static libcap for bubblewrap
Version: ${LIBCAP_VERSION}
Libs: -L$CAP_PREFIX/lib -lcap
Cflags: -I$CAP_PREFIX/include
EOF

fetch "https://github.com/containers/bubblewrap/releases/download/v${BWRAP_VERSION}/bubblewrap-${BWRAP_VERSION}.tar.xz" bwrap.tar.xz
tar -xf bwrap.tar.xz
cd "bubblewrap-${BWRAP_VERSION}"
PKG_CONFIG_PATH="$CAP_PREFIX/lib/pkgconfig" uv tool run --from meson --with ninja meson setup build \
  --buildtype=release -Dselinux=disabled -Dman=disabled -Dtests=false -Dbash_completion=disabled \
  -Dzsh_completion=disabled -Dc_link_args=-static >/dev/null
uv tool run --from ninja ninja -C build >/dev/null
mkdir -p "$OUT"
install -m 0755 build/bwrap "$OUT/bwrap"
strip "$OUT/bwrap"
"$OUT/bwrap" --version
file "$OUT/bwrap" | cut -d, -f1-4
sha256sum "$OUT/bwrap"
