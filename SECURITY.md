# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, use **GitHub Private Vulnerability Reporting** on this repository:

- **Report privately:** <https://github.com/wrong-nebula/uncentral/security/advisories/new>

Include as much detail as possible:

- Affected component, version, OS, and architecture
- Steps to reproduce or a minimal proof of concept
- Expected vs. actual security impact

## Scope

We treat the following areas as security-critical:

- **Process isolation & IPC (`apps/uncentral-seeder`, `crates/uncentral-ipc`):** privilege boundaries, socket authentication, peer UID checks, and sandbox profiles
- **Stealth & Panic modes:** any clearnet IP, DNS, UDP, DHT, LSD, or UPnP leak while Stealth mode is enabled, or failure to terminate/wipe transient state on Panic
- **Cryptography & local storage (`crates/uncentral-crypto`, `crates/uncentral-storage`):** key derivation, XChaCha20-Poly1305 AEAD verification, Ed25519 proof signatures, and OS KeyVault handling
- **Supply chain & updater (`crates/uncentral-updater`):** 2-of-3 Ed25519 signature quorum, rollback protection, and binary self-integrity verification
- **Untrusted input parsers:** BEP-3/BEP-52 bencode, BitTorrent peer wire messages, Nostr NIP-94 & Pirate Face listings, MCP JSON-RPC framing, and cache write-back path validation (`crates/uncentral-cache-writer`)

## Response Timeline

- **Acknowledgment:** within 48 hours
- **Initial triage & severity assessment:** within 7 days
- **Coordinated disclosure:** we will work with you on a fix and credit you in the advisory unless you prefer to remain anonymous

## Safe Harbor

Good-faith security research conducted against your own local Uncentral instances and test swarms is welcome and will not be pursued legally. Please do not disrupt third-party Nostr relays, BitTorrent peers, or external hosts.
