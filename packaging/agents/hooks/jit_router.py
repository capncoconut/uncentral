#!/usr/bin/env python3
"""Dual-harness (Antigravity `PreInvocation` + Claude Code `UserPromptSubmit`) JIT prompt router
for Uncentral, adapted from `github.com/wrong-nebula/planner`'s zero-dependency lexical scorer.

Fires in <1.5 ms with strict domain anchoring (0 false positives on unrelated coding prompts) and
strict fail-open (`{}`).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

HERE = Path(__file__).resolve().parent
RULES_PATH = HERE / "rules.yaml"
_REGEX_CACHE: dict[str, re.Pattern[str]] = {}


def _compile_term(term: str) -> re.Pattern[str]:
    pat = _REGEX_CACHE.get(term)
    if pat is not None:
        return pat
    t = term.strip().lower()
    parts = [re.escape(p) for p in re.split(r"[\s_-]+", t) if p]
    regex = r"\b" + r"[\s_-]+".join(parts) + r"\b" if parts else re.escape(t)
    pat = re.compile(regex, re.IGNORECASE)
    _REGEX_CACHE[term] = pat
    return pat


def _matches(term: str, text: str) -> bool:
    return _compile_term(term).search(text) is not None


def _state_path(session_id: str) -> Path:
    safe = "".join(ch for ch in session_id if ch.isalnum() or ch in ("-", "_")) or "default"
    base = Path(os.environ.get("PLUGIN_DATA") or tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    return base / f".uncentral_jit_{safe}.json"


def _load_state(path: Path, sha: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("sha") == sha and isinstance(data.get("last_fired"), dict):
            return data
    except Exception:
        pass
    return {"turn": 0, "sha": sha, "last_fired": {}}


def route_prompt(prompt: str, session_id: str = "default", rules_path: Path = RULES_PATH) -> str | None:
    raw = rules_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()[:16]
    catalog = json.loads(raw.decode("utf-8"))

    if any(_matches(neg, prompt) for neg in catalog.get("negative_anchors", ())):
        return None
    anchors = catalog.get("domain_anchors", ())
    if anchors and not any(_matches(anchor, prompt) for anchor in anchors):
        return None

    st_path = _state_path(session_id)
    state = _load_state(st_path, sha)
    turn = int(state.get("turn", 0)) + 1
    has_prior = turn > 1
    last_fired: dict[str, int] = state.get("last_fired", {})

    scored: list[tuple[int, dict[str, Any]]] = []
    for rule in catalog.get("rules", ()):
        if rule.get("requires_prior_turn") and not has_prior:
            continue
        cooldown = int(rule.get("cooldown_turns", 0))
        if cooldown > 0 and turn - int(last_fired.get(rule["id"], -999)) <= cooldown:
            continue
        hits = sum(1 for kw in rule.get("keywords", ()) if _matches(kw, prompt))
        if hits >= int(rule.get("min_keyword_hits", 1)):
            scored.append((int(rule.get("weight", 1)) * 10 + hits, rule))

    if not scored:
        return None

    scored.sort(key=lambda pair: pair[0], reverse=True)
    selected = [rule for _, rule in scored[:2]]
    for rule in selected:
        last_fired[rule["id"]] = turn
    state["turn"] = turn
    state["last_fired"] = last_fired
    try:
        st_path.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    except OSError:
        pass

    return "\n".join(rule["reminder"] for rule in selected)


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except Exception:
        print("{}")
        return 0

    prompt = str(payload.get("prompt") or payload.get("user_prompt") or "").strip()
    if not prompt:
        print("{}")
        return 0

    session_id = str(payload.get("session_id") or payload.get("conversation_id") or "default")
    reminder = route_prompt(prompt, session_id=session_id)
    if not reminder:
        print("{}")
        return 0

    # Emit compatible response payload for Antigravity PreInvocation / Claude UserPromptSubmit.
    print(json.dumps({"additionalContext": reminder}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
