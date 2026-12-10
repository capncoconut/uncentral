#!/usr/bin/env bash
set -euo pipefail

# Packages Uncentral as a portable Linux AppImage + tar.gz archive.
# Usage:
#   packaging/linux/build-appimage.sh [VERSION] [BIN_DIR] [ARCH] [OUT_DIR]

VERSION="${1:-0.1.0}"
BIN_DIR="${2:-target/release}"
ARCH_LABEL="${3:-x86_64}"
OUT_DIR="${4:-target/dist}"

APPDIR="${OUT_DIR}/Uncentral.AppDir"
APPIMAGE_PATH="${OUT_DIR}/Uncentral-${VERSION}-linux-${ARCH_LABEL}.AppImage"
TAR_PATH="${OUT_DIR}/Uncentral-${VERSION}-linux-${ARCH_LABEL}.tar.gz"

mkdir -p "$OUT_DIR"
rm -rf "$APPDIR" "$APPIMAGE_PATH" "$TAR_PATH"
mkdir -p \
  "$APPDIR/usr/bin" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/lib/systemd/user"

for bin in uncentral uncentral-seeder; do
  if [[ ! -f "${BIN_DIR}/${bin}" ]]; then
    echo "error: missing release binary ${BIN_DIR}/${bin}" >&2
    exit 1
  fi
  cp "${BIN_DIR}/${bin}" "$APPDIR/usr/bin/${bin}"
  chmod 755 "$APPDIR/usr/bin/${bin}"
done
ln -sf uncentral "$APPDIR/usr/bin/uncentral-ctl"

cp packaging/linux/uncentral.desktop "$APPDIR/uncentral.desktop"
cp packaging/linux/uncentral.desktop "$APPDIR/usr/share/applications/uncentral.desktop"
cp packaging/linux/uncentral.service "$APPDIR/usr/lib/systemd/user/uncentral.service"

for sz in 32 64 128 256 512; do
  mkdir -p "$APPDIR/usr/share/icons/hicolor/${sz}x${sz}/apps"
  cp "packaging/assets/uncentral-${sz}.png" \
    "$APPDIR/usr/share/icons/hicolor/${sz}x${sz}/apps/uncentral.png"
done
cp packaging/assets/uncentral-256.png "$APPDIR/uncentral.png"
cp packaging/assets/uncentral-256.png "$APPDIR/.DirIcon"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
export PATH="$HERE/usr/bin:$PATH"
if [[ -n "${WAYLAND_DISPLAY:-}" && -n "${DISPLAY:-}" ]]; then
  export GDK_BACKEND="${GDK_BACKEND:-x11}"
  export WINIT_UNIX_BACKEND="${WINIT_UNIX_BACKEND:-x11}"
fi
exec "$HERE/usr/bin/uncentral" "$@"
EOF
chmod 755 "$APPDIR/AppRun"

# Portable tarball containing binaries + desktop entry + icons + systemd unit
tar -C "$APPDIR/usr" -czf "$TAR_PATH" bin share lib

if command -v appimagetool >/dev/null 2>&1; then
  ARCH="$ARCH_LABEL" APPIMAGE_EXTRACT_AND_RUN=1 \
    appimagetool --no-appstream "$APPDIR" "$APPIMAGE_PATH"
  chmod 755 "$APPIMAGE_PATH"
  echo "Built Linux AppImage: $APPIMAGE_PATH"
else
  echo "AppDir staged at $APPDIR (install appimagetool to produce final .AppImage)"
fi
echo "Built Linux tarball: $TAR_PATH"
