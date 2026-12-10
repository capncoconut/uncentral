---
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
