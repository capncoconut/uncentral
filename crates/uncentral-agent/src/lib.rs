//! Goal-driven MCP stdio server, compact CLI JSON protocol, and zero-config agent harness
//! installer for Uncentral.
//!
//! Incorporates the empirical agent-experience findings from `wrong-nebula/planner`:
//! - Single compact unified MCP gateway tool (`uncentral_achieve`) instead of sprawling tool lists.
//! - Zero-spawn `<0.1 ms` syntax card discovery (`{"catalog": "cards"}` / `uncentral-ctl cards`).
//! - Stateful `revision` + `"receipt": "changed"` delta protocol backed by BLAKE3 state hashes.
//! - Declarative local-first `ensure_model` resolution with early-cutoff cache hits and `plan_only`.
//! - Out-of-the-box integration with Pi, OMP, Hermes, Claude Code, Cursor, and `~/.agents/skills`.

pub mod hf_mirror;
pub mod install;
pub mod mcp;
pub mod planner;
pub mod publish;

use std::path::Path;

/// Replaces the current OS user's home directory prefix with `~` so MCP receipts, CLI `--json`
/// responses, and logs never expose the local OS username in file paths.
pub fn redact_home_path(path: &Path) -> String {
    if let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
        && let Ok(rel) = path.strip_prefix(&home)
    {
        if rel.as_os_str().is_empty() {
            return String::from("~");
        }
        return format!("~/{}", rel.to_string_lossy().replace('\\', "/"));
    }
    path.to_string_lossy().into_owned()
}

/// Ultra-compact progressive-disclosure `SKILL.md` installed for Pi, OMP, Hermes, Codex,
/// Claude Code, Cursor, and Antigravity (`<35` lines to avoid eager-context token bloat).
pub const SKILL_MD: &str = r#"---
name: uncentral
description: Discover, verify, seed, and fetch open-weight AI models directly into native Hugging Face, Ollama, MLX, and LM Studio caches via Uncentral (`uncentral-ctl` CLI or `uncentral_achieve` MCP tool). Use whenever checking local models, downloading open weights, toggling seeding/stealth mode, or querying Nostr NIP-94 model catalogs.
---

# Uncentral Agent Interface

Use **MCP `uncentral_achieve`** when attached, or **`uncentral-ctl <cmd> --json`** directly in shell-first harnesses (Pi, OMP, Codex).

## Fast Path Rules
1. **Zero-spawn syntax card:** Call `uncentral_achieve({"catalog": "cards"})` or `uncentral-ctl cards`.
2. **Ensure a model locally (cache-first, 0ms hit if already verified):**
   - MCP: `{"goals": ["ensure_model"], "model": {"repo_id": "Qwen/Qwen2.5-Coder-7B-Instruct", "rev": "main", "verify": true}}`
   - CLI: `uncentral-ctl ensure Qwen/Qwen2.5-Coder-7B-Instruct --verify --json`
3. **Stateful multi-turn deltas:** Pass `"revision": <last>` and `"receipt": "changed"` on follow-up `uncentral_achieve` calls to suppress unchanged fields.
4. **Dry-run before large downloads or config changes:** Add `"plan_only": true` (MCP) or `--plan-only` (CLI).
5. **CLI verbs (`--json` on every command):**
   - `uncentral-ctl status --json`
   - `uncentral-ctl scan --verify [--profile auto|compat|fast] --json`
   - `uncentral-ctl ensure <repo_id> [--rev main] [--verify] [--profile auto|compat|fast] [--plan-only] --json`
   - `uncentral-ctl pirateface <repo_id> --json`
   - `uncentral-ctl catalog [--query qwen] [--verified-only] --json`
   - `uncentral-ctl config [--strength gentle|balanced|helpful] [--sharing on|off] [--stealth on|off] --json`
6. **Safety:** Only permissive SPDX models auto-seed; non-permissive models stay manual-only. Never invoke `panic` (`confirm_panic: true`) without explicit user approval.
"#;

/// Zero-spawn compact reference card returned in `<0.1 ms` by `{"catalog": "cards"}` and
/// `uncentral-ctl cards`.
pub const CARDS_COMPACT: &str = r#"Uncentral compact card (`uncentral_achieve` MCP / `uncentral-ctl` CLI):
- Goals: ["status" | "scan" | "ensure_model" | "catalog" | "configure" | "panic"]
- Ensure local/download into real HF cache (auto P2P fallback if HF is down): {"goals":["ensure_model"],"model":{"repo_id":"org/model","rev":"main","dataset":false,"verify":true,"profile":"auto"}}
- Direct zero-HF P2P magnet install (with optional LAN/known peers): {"goals":["ensure_model"],"model":{"repo_id":"org/model","magnet":"magnet:?xt=urn:btih:...","dataset":false,"peers":["ip:port"]}}
- Scan local caches (models + verified pure-data datasets, BLAKE3 early-cutoff): {"goals":["scan"],"scan":{"verify":true,"online":false,"profile":"auto"}}
- Profiles: "auto" (PirateFace-compat for HF, UncentralFast for datasets/Ollama/MLX/LM Studio/loose), "compat", "fast"
- Query Nostr NIP-94 catalog: {"goals":["catalog"],"catalog_query":{"query":"qwen","verified_only":true,"limit":20}}
- Configure node atomically: {"goals":["configure"],"configure":{"strength":"balanced","sharing":true,"stealth":false}}
- Dry-run any goal graph: add "plan_only":true
- Follow-up delta receipt (save tokens): pass "revision":<last>,"receipt":"changed"
- Emergency stop (gated): {"goals":["panic"],"confirm_panic":true,"rotate_identity":false}
- CLI equivalents (same JSON): uncentral-ctl status|scan|ensure|download|download-magnet|mirror|publish|pirateface|catalog|leaderboard|check-update|config|achieve|cards --json"#;

/// Ready-to-paste prompt shown at the end of onboarding and via `uncentral-ctl agent prompt`.
pub const AGENT_ONBOARDING_PROMPT: &str = r#"You have access to Uncentral (`uncentral-ctl`) for decentralized P2P open-weight AI model management (native Hugging Face, Ollama, MLX, and LM Studio caches, SHA-256 verification, BEP-19 web seeds, and Nostr NIP-94 catalog).

Setup (works out of the box for Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, Cursor):
Run `uncentral-ctl agent install` to wire SKILL.md + the `uncentral-ctl mcp` stdio server automatically, or run `uncentral-ctl cards` for the compact command reference.

Rules:
- Prefer `uncentral_achieve` (MCP) or `uncentral-ctl <cmd> --json` (CLI); on follow-up turns pass `revision` and `receipt: "changed"` to keep context lean.
- Use `ensure_model` / `uncentral-ctl ensure <repo_id> --verify --json` to check local caches first (instant hit if present) and install missing weights straight into `~/.cache/huggingface/hub`.
- Add `plan_only: true` before multi-GB downloads, and never trigger `panic` without my explicit confirmation."#;
