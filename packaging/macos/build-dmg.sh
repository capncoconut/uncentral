#!/usr/bin/env bash
set -euo pipefail

# Packages Uncentral as a native macOS Menu Bar app bundle (Uncentral.app),
# drag-to-Applications .dmg disk image, and .app.tar.gz archive.
#
# Usage:
#   packaging/macos/build-dmg.sh [VERSION] [BIN_DIR] [ARCH_LABEL] [OUT_DIR]
#
# Signing:
#   - If DEVELOPER_ID_APPLICATION is set, signs with Hardened Runtime + timestamp
#     and optionally notarizes when NOTARYTOOL_PROFILE is configured.
#   - Otherwise performs clean ad-hoc signing (`codesign --sign -`) suitable for
#     local builds and open-source CI verification.

VERSION="${1:-0.1.0}"
BIN_DIR="${2:-target/release}"
ARCH_LABEL="${3:-$(uname -m)}"
OUT_DIR="${4:-target/dist}"

APP_BUNDLE="${OUT_DIR}/Uncentral.app"
DMG_STAGING="${OUT_DIR}/dmg-staging"
DMG_PATH="${OUT_DIR}/Uncentral-${VERSION}-macos-${ARCH_LABEL}.dmg"
TAR_PATH="${OUT_DIR}/Uncentral-${VERSION}-macos-${ARCH_LABEL}.app.tar.gz"

mkdir -p "$OUT_DIR"
rm -rf "$APP_BUNDLE" "$DMG_STAGING" "$DMG_PATH" "$TAR_PATH"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

for bin in uncentral uncentral-seeder; do
  if [[ ! -f "${BIN_DIR}/${bin}" ]]; then
    echo "error: missing release binary ${BIN_DIR}/${bin}" >&2
    exit 1
  fi
  cp "${BIN_DIR}/${bin}" "$APP_BUNDLE/Contents/MacOS/${bin}"
  chmod 755 "$APP_BUNDLE/Contents/MacOS/${bin}"
done
# Multicall symlink eliminates the duplicate 6 MB uncentral-ctl binary inside the .app bundle
ln -sf uncentral "$APP_BUNDLE/Contents/MacOS/uncentral-ctl"

# Stamp requested version cleanly into Info.plist via plutil
cp packaging/macos/Info.plist "$APP_BUNDLE/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "${VERSION}" "$APP_BUNDLE/Contents/Info.plist"

cp packaging/macos/seeder.sb "$APP_BUNDLE/Contents/Resources/seeder.sb"
cp packaging/assets/Uncentral.icns "$APP_BUNDLE/Contents/Resources/Uncentral.icns"

if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
  IDENTITY="$DEVELOPER_ID_APPLICATION"
  codesign --force --options runtime --timestamp \
    --entitlements packaging/macos/entitlements.plist \
    --sign "$IDENTITY" "$APP_BUNDLE/Contents/MacOS/uncentral-seeder"
  codesign --force --options runtime --timestamp \
    --entitlements packaging/macos/entitlements.plist \
    --sign "$IDENTITY" "$APP_BUNDLE"
else
  # Enable Hardened Runtime (`--options runtime`) on ad-hoc builds too so local/CI packages
  # carry CS_RUNTIME exploit mitigations alongside PIE and non-executable stack.
  codesign --force --options runtime \
    --entitlements packaging/macos/entitlements.plist \
    --sign - "$APP_BUNDLE/Contents/MacOS/uncentral-seeder"
  codesign --force --options runtime \
    --entitlements packaging/macos/entitlements.plist \
    --sign - "$APP_BUNDLE"
fi

codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

# Create drag-to-Applications DMG
mkdir -p "$DMG_STAGING"
cp -R "$APP_BUNDLE" "$DMG_STAGING/Uncentral.app"
ln -s /Applications "$DMG_STAGING/Applications"

hdiutil create \
  -volname "Uncentral" \
  -srcfolder "$DMG_STAGING" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

rm -rf "$DMG_STAGING"

if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
  codesign --force --timestamp --sign "$DEVELOPER_ID_APPLICATION" "$DMG_PATH"
  if [[ -n "${NOTARYTOOL_PROFILE:-}" ]]; then
    xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARYTOOL_PROFILE" --wait
    xcrun stapler staple "$DMG_PATH"
    spctl -a -vv -t open --context context:primary-signature "$DMG_PATH"
  fi
fi

# Also produce a clean .app.tar.gz for direct extraction / Homebrew / CLI scripts
tar -C "$OUT_DIR" -czf "$TAR_PATH" Uncentral.app

echo "Packaged macOS menu bar app:"
echo "  App bundle: $APP_BUNDLE"
echo "  Disk image: $DMG_PATH"
echo "  Archive:    $TAR_PATH"
