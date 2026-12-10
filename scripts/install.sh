#!/usr/bin/env bash
set -euo pipefail

# Verified one-line installer for Uncentral headless binaries (`uncentral-ctl`, `uncentral-seeder`,
# and native `uncentral-tui`) from GitHub Releases with fail-closed SHA-256 verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/wrong-nebula/uncentral/main/scripts/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/wrong-nebula/uncentral/main/scripts/install.sh | bash -s -- --systemd
#
# Environment overrides:
#   UNCENTRAL_VERSION      Pin a specific release tag (e.g. v0.1.5). Defaults to latest release.
#   UNCENTRAL_INSTALL_DIR  Destination bin directory (default: ~/.local/bin).
#   UNCENTRAL_REPO         GitHub repository slug (default: wrong-nebula/uncentral).

REPO="${UNCENTRAL_REPO:-wrong-nebula/uncentral}"
INSTALL_DIR="${UNCENTRAL_INSTALL_DIR:-$HOME/.local/bin}"
INSTALL_SYSTEMD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --systemd)
      INSTALL_SYSTEMD=1
      shift
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --version)
      UNCENTRAL_VERSION="${2:-}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Uncentral verified installer (fail-closed SHA-256 verification)

Options:
  --version <tag>       Install a specific release tag (e.g. v0.1.5)
  --install-dir <dir>   Destination directory (default: ~/.local/bin)
  --systemd             Install and enable ~/.config/systemd/user/uncentral.service
  -h, --help            Show this help message
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command '$1' not found on PATH." >&2
    exit 1
  fi
}

require_cmd curl
require_cmd tar

OS="$(uname -s)"
RAW_ARCH="$(uname -m)"

case "$OS" in
  Linux)
    ;;
  Darwin)
    echo "macOS detected: download the native Menu Bar + Desktop .dmg from:" >&2
    echo "  https://github.com/${REPO}/releases/latest" >&2
    exit 1
    ;;
  *)
    echo "Unsupported OS '$OS'. Download packaged installers from https://github.com/${REPO}/releases/latest" >&2
    exit 1
    ;;
esac

case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="x86_64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo "Unsupported Linux architecture '$RAW_ARCH' (supported: x86_64, arm64)." >&2
    exit 1
    ;;
esac

if [[ -n "${UNCENTRAL_VERSION:-}" ]]; then
  TAG="${UNCENTRAL_VERSION}"
  [[ "$TAG" == v* ]] || TAG="v${TAG}"
else
  # Resolve latest release tag via HTTPS redirect without requiring GitHub API auth or jq.
  FINAL_URL="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  TAG="${FINAL_URL##*/}"
  if [[ -z "$TAG" || "$TAG" == "latest" ]]; then
    echo "Error: could not resolve latest release tag from ${FINAL_URL}" >&2
    exit 1
  fi
fi

VER="${TAG#v}"
ASSET="uncentral-headless-${VER}-linux-${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/4] Downloading ${ASSET} and SHA256SUMS.txt (${TAG})..."
curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"
curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

echo "[2/4] Verifying SHA-256 digest (fail-closed)..."
EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Error: ${ASSET} not found in SHA256SUMS.txt — aborting." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
else
  echo "Error: neither sha256sum nor shasum found — refusing unverified install." >&2
  exit 1
fi

if [[ "${ACTUAL_SHA,,}" != "${EXPECTED_SHA,,}" ]]; then
  echo "Error: SHA-256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "      SHA-256 verified: ${ACTUAL_SHA}"

echo "[3/4] Installing binaries into ${INSTALL_DIR}..."
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
EXTRACT_DIR="${TMP_DIR}/uncentral-headless-${VER}-linux-${ARCH}"
mkdir -p "${INSTALL_DIR}"

install -m 0755 "${EXTRACT_DIR}/uncentral-ctl" "${INSTALL_DIR}/uncentral-ctl"
install -m 0755 "${EXTRACT_DIR}/uncentral-seeder" "${INSTALL_DIR}/uncentral-seeder"
INSTALLED="uncentral-ctl, uncentral-seeder"
if [[ -f "${EXTRACT_DIR}/uncentral-tui" ]]; then
  install -m 0755 "${EXTRACT_DIR}/uncentral-tui" "${INSTALL_DIR}/uncentral-tui"
  INSTALLED="${INSTALLED}, uncentral-tui"
fi

if [[ "$INSTALL_SYSTEMD" -eq 1 && -f "${EXTRACT_DIR}/uncentral.service" ]]; then
  echo "[4/4] Installing and enabling systemd user service..."
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  mkdir -p "${UNIT_DIR}"
  install -m 0644 "${EXTRACT_DIR}/uncentral.service" "${UNIT_DIR}/uncentral.service"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable --now uncentral.service
  else
    echo "Warning: systemctl not found; wrote unit to ${UNIT_DIR}/uncentral.service" >&2
  fi
else
  echo "[4/4] Done."
fi

echo ""
echo "Installed Uncentral ${TAG} (${INSTALLED}) into ${INSTALL_DIR}."
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Next steps:"
echo "  uncentral-ctl daemon start --port 6881 --mirror-port 7869"
echo "  uncentral-ctl watch"
echo "  uncentral-ctl openface --rescue --max-gb 20 --dry-run"
