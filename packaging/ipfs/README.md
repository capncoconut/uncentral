# Uncentral Static IPFS / IPNS Catalog

Uncentral's secondary browser catalog (`web/`) is a 100% static Svelte 5 + OpenMono bundle with zero central backend servers. It discovers open-weight models and pure-data datasets directly from decentralized Nostr NIP-94 (`kind: 1063`) relays.

## Reproducible Build & Pin

```bash
chmod +x packaging/ipfs/publish-ipfs.sh
./packaging/ipfs/publish-ipfs.sh
```

What the script does:
1. Runs `npm ci && npm run build` inside `web/` to produce a clean `web/dist` static bundle.
2. Computes a sorted `web/dist/SHA256SUMS` manifest for independent verification.
3. Pins `web/dist` to a local Kubo daemon via `ipfs add -r --cid-version=1 --raw-leaves --pin=true` and prints the immutable CIDv1.

To also publish the CIDv1 under a named IPNS key:

```bash
./packaging/ipfs/publish-ipfs.sh --ipns-key uncentral-catalog
```
