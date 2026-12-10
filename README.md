# Uncentral

Setup-free, anonymous-first peer-to-peer seeding and fetching for open-weight AI models.

Uncentral detects models already cached by Hugging Face Hub, Ollama, LM Studio, and MLX, verifies official SHA-256 digests, auto-seeds clearly permissive SPDX licenses (keeping restricted models manual-only), publishes and discovers decentralized model listings over **Nostr (NIP-94)**, and transfers weights over **Pirate Face-compatible hybrid BitTorrent v2/v1** swarms with **Hugging Face BEP-19 web seeds**.

![Uncentral live transfers and seeding overview](docs/screenshots/transfers-dark.png)

## Install

Download packaged apps from [GitHub Releases](https://github.com/wrong-nebula/uncentral/releases/latest):

| Platform | Package | Notes |
|---|---|---|
| **macOS** (Apple Silicon & Intel) | `Uncentral-*-macos-{arm64,x86_64}.dmg` | Native menu bar app + built-in desktop UI (`WKWebView`) + `uncentral-ctl` |
| **Windows** (x64) | `Uncentral-*-windows-x64.msi` · `*-portable.zip` | Native system tray app + built-in desktop UI (`WebView2`) + CLI |
| **Linux** (x86_64) | `Uncentral-*-linux-x86_64.AppImage` · `uncentral_*_amd64.deb` | System tray app + built-in desktop UI (`WebKitGTK`), `.desktop`, and systemd unit |

## Interface

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/catalog-dark.png" alt="Decentralized Nostr NIP-94 model catalog" />
      <p align="center"><sub>Decentralized Nostr NIP-94 catalog &amp; SHA-256 verification</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/node-controls-light.png" alt="Adaptive node controls and Stealth mode (light theme)" />
      <p align="center"><sub>Adaptive controls, Stealth mode &amp; Emergency stop (light theme)</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <img src="docs/screenshots/agent-setup-dark.png" alt="Connect AI agents via MCP and CLI" />
      <p align="center"><sub>One-click AI agent setup (Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, Cursor)</sub></p>
    </td>
  </tr>
</table>

## Quick Start (CLI & AI Agents)

```bash
# Scan & verify local models (read-only)
uncentral-ctl scan --verify --json

# Ensure a model exists in ~/.cache/huggingface/hub (instant hit if already cached)
uncentral-ctl ensure Qwen/Qwen2.5-Coder-7B-Instruct --verify --json

# Check live Pirate Face swarm metadata for a Hugging Face repo
uncentral-ctl pirateface Qwen/Qwen2.5-Coder-7B-Instruct --json

# Wire SKILL.md + MCP (`uncentral-ctl mcp`) into Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, Cursor
uncentral-ctl agent install
```

## Build & Package From Source

```bash
# Build embedded desktop UI + release binaries
(cd web && npm ci && npm run build)
cargo build --workspace --release

# macOS Menu Bar + Desktop app (.app + drag-to-Applications .dmg)
packaging/macos/build-dmg.sh 0.1.0 target/release

# Linux (.deb + .AppImage + .tar.gz)
packaging/linux/build-deb.sh 0.1.0 target/release
packaging/linux/build-appimage.sh 0.1.0 target/release

# Windows (.msi + portable .zip, in PowerShell)
.\packaging\windows\package.ps1 -Version 0.1.0 -BinDir target\release
```

## Contributing & Security

- **How to contribute:** see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Reporting vulnerabilities:** see [SECURITY.md](SECURITY.md).
- **License:** dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
