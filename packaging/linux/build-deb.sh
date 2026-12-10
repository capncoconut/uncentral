#!/usr/bin/env bash
set -euo pipefail

# Packages Uncentral as an installable Debian/Ubuntu .deb package.
# Usage:
#   packaging/linux/build-deb.sh [VERSION] [BIN_DIR] [DEB_ARCH] [OUT_DIR]

VERSION="${1:-0.1.0}"
BIN_DIR="${2:-target/release}"
DEB_ARCH="${3:-amd64}"
OUT_DIR="${4:-target/dist}"

PKG_ROOT="${OUT_DIR}/deb-staging"
DEB_PATH="${OUT_DIR}/uncentral_${VERSION}_${DEB_ARCH}.deb"

mkdir -p "$OUT_DIR"
rm -rf "$PKG_ROOT" "$DEB_PATH"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/share/applications" \
  "$PKG_ROOT/usr/lib/systemd/user"

for bin in uncentral uncentral-seeder; do
  if [[ ! -f "${BIN_DIR}/${bin}" ]]; then
    echo "error: missing release binary ${BIN_DIR}/${bin}" >&2
    exit 1
  fi
  cp "${BIN_DIR}/${bin}" "$PKG_ROOT/usr/bin/${bin}"
  chmod 755 "$PKG_ROOT/usr/bin/${bin}"
done
ln -sf uncentral "$PKG_ROOT/usr/bin/uncentral-ctl"

cp packaging/linux/uncentral.desktop "$PKG_ROOT/usr/share/applications/uncentral.desktop"
cp packaging/linux/uncentral.service "$PKG_ROOT/usr/lib/systemd/user/uncentral.service"

for sz in 32 64 128 256 512; do
  mkdir -p "$PKG_ROOT/usr/share/icons/hicolor/${sz}x${sz}/apps"
  cp "packaging/assets/uncentral-${sz}.png" \
    "$PKG_ROOT/usr/share/icons/hicolor/${sz}x${sz}/apps/uncentral.png"
done

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: uncentral
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Uncentral Contributors <https://github.com/wrong-nebula/uncentral>
Depends: libc6, libgtk-3-0, libwebkit2gtk-4.1-0, libayatana-appindicator3-1 | libappindicator3-1, libdbus-1-3
Homepage: https://github.com/wrong-nebula/uncentral
Description: Setup-free decentralized P2P seeder and tray app for open-weight AI models
 Automatically detects local Hugging Face, Ollama, MLX, and LM Studio models,
 verifies official SHA-256 digests, and seeds redistributable weights over
 Pirate Face-compatible hybrid BitTorrent v2/v1 swarms with BEP-19 web seeds.
EOF

dpkg-deb --root-owner-group --build "$PKG_ROOT" "$DEB_PATH"
rm -rf "$PKG_ROOT"
echo "Built Debian package: $DEB_PATH"
