# Contributing to Uncentral

Contributions are welcome — bug fixes, platform packaging improvements, protocol interop, docs, and tests.

## Prerequisites

- **Rust** stable (`rust-toolchain.toml` pins the supported toolchain)
- **Linux only:** `pkg-config libgtk-3-dev libayatana-appindicator3-dev libxdo-dev libdbus-1-dev libxkbcommon-dev`
- **Web UI (`web/`):** Node.js 22+
- **Optional formal verification:** Lean 4 (`elan`)

## Development Checks

Run the full check suite before opening a pull request:

```bash
# Formatting, strict lints, docs, and unit + fuzz/property tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Formal invariants (if Lean 4 is installed)
lean verification/UncentralInvariants.lean

# Static IPFS web catalog
cd web && npm ci && npm run check && npm test && npm run build
```

## Guidelines

- **Keep it anonymous-first and zero-PII:** Never add telemetry, accounts, tracking, or hardcoded local home directory paths.
- **Fail closed on security boundaries:** Stealth mode must never fall back to clearnet traffic; untrusted wire, bencode, magnet, MCP, and cache paths must never `.unwrap()` or traverse outside their target root.
- **Preserve Pirate Face compatibility:** Any change to `TorrentProfile::PirateFaceCompat` in `crates/uncentral-hasher` must keep the `pirateface_v0_2_44_byte_for_byte_infohash_parity` test green.
- **Small, focused PRs:** Include tests for new behavior or bug fixes, and verify UI changes across light/dark themes and reduced motion.
