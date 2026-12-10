#!/usr/bin/env bash
set -euo pipefail

# Reproducible static IPFS/IPNS catalog publisher for Uncentral's web UI (`web/dist`).
# Produces a SHA256SUMS manifest and pins `web/dist` using Kubo (`ipfs`) with CIDv1 + raw-leaves.
# Usage:
#   ./packaging/ipfs/publish-ipfs.sh              # build + compute SHA256SUMS + pin if `ipfs` is installed
#   ./packaging/ipfs/publish-ipfs.sh --ipns-key uncentral-catalog

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
WEB_DIR="$ROOT_DIR/web"
DIST_DIR="$WEB_DIR/dist"
IPNS_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ipns-key)
      IPNS_KEY="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

echo "[1/3] Building reproducible static Svelte 5 catalog bundle..."
(cd "$WEB_DIR" && npm ci --silent && npm run build)

echo "[2/3] Generating deterministic SHA256SUMS manifest for web/dist..."
(
  cd "$DIST_DIR"
  find . -type f ! -name "SHA256SUMS" | LC_ALL=C sort | while read -r rel; do
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$rel"
    else
      shasum -a 256 "$rel"
    fi
  done > SHA256SUMS
)
echo "Wrote $DIST_DIR/SHA256SUMS ($(wc -l < "$DIST_DIR/SHA256SUMS" | tr -d ' ') files)."

if ! command -v ipfs >/dev/null 2>&1; then
  echo "[3/3] Kubo 'ipfs' CLI not found on PATH; skipping live pin."
  echo "      Install Kubo (https://docs.ipfs.tech/install/command-line/) and re-run to obtain CIDv1."
  exit 0
fi

echo "[3/3] Pinning web/dist to IPFS (CIDv1, raw leaves)..."
CID="$(ipfs add -r -Q --cid-version=1 --raw-leaves --pin=true "$DIST_DIR")"
echo "Pinned Uncentral static web catalog:"
echo "  CIDv1:   $CID"
echo "  Gateway: https://ipfs.io/ipfs/$CID/"
echo "  Local:   http://127.0.0.1:8080/ipfs/$CID/"

if [[ -n "$IPNS_KEY" ]]; then
  echo "Publishing CIDv1 to IPNS key '$IPNS_KEY'..."
  ipfs name publish --key="$IPNS_KEY" "/ipfs/$CID"
fi
