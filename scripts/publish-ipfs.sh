#!/usr/bin/env bash
set -euo pipefail

# Publishes Uncentral's static Svelte 5 web catalog (`web/dist`) to IPFS / IPNS.
# Delegates build + SHA256SUMS + Kubo pinning to `packaging/ipfs/publish-ipfs.sh` and
# optionally exports a portable Content Archive (`.car`) for remote pinning services.
#
# Usage:
#   ./scripts/publish-ipfs.sh
#   ./scripts/publish-ipfs.sh --ipns-key uncentral-catalog
#   ./scripts/publish-ipfs.sh --car dist/uncentral-catalog.car

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CAR_OUT=""
PASS_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --car)
      CAR_OUT="${2:-}"
      shift 2
      ;;
    *)
      PASS_ARGS+=("$1")
      shift
      ;;
  esac
done

"${ROOT_DIR}/packaging/ipfs/publish-ipfs.sh" "${PASS_ARGS[@]}"

if [[ -n "$CAR_OUT" ]]; then
  if ! command -v ipfs >/dev/null 2>&1; then
    echo "Error: --car export requires Kubo 'ipfs' CLI on PATH." >&2
    exit 1
  fi
  CID="$(ipfs add -r -Q --cid-version=1 --raw-leaves --only-hash "${ROOT_DIR}/web/dist")"
  mkdir -p "$(dirname "$CAR_OUT")"
  ipfs dag export "$CID" > "$CAR_OUT"
  echo "Exported verifiable CAR archive: ${CAR_OUT} (ipfs://${CID})"
fi
