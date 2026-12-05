"""Self-Healing Selector Cache (0-token fast path + AXTree/AI healing) & Record-to-AI-Skill Engine."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ai.llm_router import HybridLLMRouter
from storage.db import Database


def _cache_key(domain: str, intent: str) -> str:
    norm = f"{domain.strip().lower()}::{re.sub(r'\s+', ' ', intent.strip().lower())}"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]


def _score_ax_node(intent: str, node: dict[str, Any]) -> float:
    tokens = set(re.findall(r"[a-z0-9\u00C0-\u024F\u1E00-\u1EFF]+", intent.lower()))
    if not tokens:
        return 0.0
    hay = " ".join([
        str(node.get("name", "")),
        str(node.get("role", "")),
        str(node.get("aria_label", "")),
        str(node.get("placeholder", "")),
        str(node.get("text", "")),
    ]).lower()
    hay_tokens = set(re.findall(r"[a-z0-9\u00C0-\u024F\u1E00-\u1EFF]+", hay))
    overlap = len(tokens & hay_tokens)
    score = overlap / max(1, len(tokens))
    if node.get("role") in ("button", "link", "textbox", "combobox", "checkbox"):
        score += 0.15
    return score


class SelfHealingEngine:
    def __init__(self, db: Database, llm: HybridLLMRouter) -> None:
        self.db = db
        self.llm = llm

    async def resolve_selector(
        self,
        workspace_id: str,
        domain: str,
        intent: str,
        ax_nodes: list[dict[str, Any]],
        current_dom_selectors: set[str] | None = None,
        strict_offline: bool = False,
    ) -> dict[str, Any]:
        """
        3-tier selector resolution:
        1. Cached selector verified present in current DOM -> 0 tokens, instant.
        2. Local Accessibility-Tree semantic matcher -> 0 tokens, self-heals CSS class changes.
        3. Hybrid LLM fallback (PII-redacted AXTree) -> updates cache so future runs cost 0 tokens.
        """
        ck = _cache_key(domain, intent)
        cached = self.db.get_cached_selector(ck)
        dom_set = current_dom_selectors if current_dom_selectors is not None else {
            str(n.get("selector", "")) for n in ax_nodes if n.get("selector")
        }

        # Tier 1: Cache fast-path (0 tokens)
        if cached and cached["selector"] in dom_set:
            return {
                "selector": cached["selector"],
                "strategy": "cache_hit",
                "healed": False,
                "tokens_used": 0,
                "ax_role": cached.get("ax_role", ""),
                "ax_name": cached.get("ax_name", ""),
            }

        # Tier 2: Deterministic Accessibility Tree semantic healing (0 tokens)
        ranked = sorted(
            ((_score_ax_node(intent, n), n) for n in ax_nodes if n.get("selector")),
            key=lambda x: x[0],
            reverse=True,
        )
        if ranked and ranked[0][0] >= 0.6:
            best = ranked[0][1]
            self.db.put_cached_selector(ck, domain, intent, best["selector"], best.get("role", ""), best.get("name", ""))
            return {
                "selector": best["selector"],
                "strategy": "axtree_self_healed",
                "healed": True,
                "confidence": round(min(1.0, ranked[0][0]), 2),
                "tokens_used": 0,
                "ax_role": best.get("role", ""),
                "ax_name": best.get("name", ""),
            }

        # Tier 3: Hybrid LLM fallback for ambiguous UI changes
        compact = [
            {"idx": i, "role": n.get("role", ""), "name": n.get("name", "")[:80], "selector": n.get("selector", "")}
            for i, n in enumerate(ax_nodes[:40])
            if n.get("selector")
        ]
        if compact:
            resp = await self.llm.complete(
                workspace_id=workspace_id,
                task_type="lightweight",
                strict_offline_override=strict_offline,
                system_prompt='Pick the best element matching user intent. Reply ONLY JSON: {"idx": <int>}.',
                prompt=f"Domain: {domain}\nIntent: {intent}\nElements:\n{json.dumps(compact, ensure_ascii=False)}",
            )
            txt = resp.get("text", "")
            m = re.search(r'"idx"\s*:\s*(\d+)', txt)
            if m:
                idx = int(m.group(1))
                if 0 <= idx < len(compact):
                    chosen = compact[idx]
                    self.db.put_cached_selector(ck, domain, intent, chosen["selector"], chosen["role"], chosen["name"])
                    return {
                        "selector": chosen["selector"],
                        "strategy": f"llm_self_healed:{resp.get('provider')}",
                        "healed": True,
                        "tokens_used": int(resp.get("prompt_tokens", 0)) + int(resp.get("completion_tokens", 0)),
                        "ax_role": chosen["role"],
                        "ax_name": chosen["name"],
                    }

        # Best-effort fallback to top AX node if any
        if ranked:
            best = ranked[0][1]
            return {"selector": best["selector"], "strategy": "best_effort_ax", "healed": True, "tokens_used": 0}
        raise LookupError(f"Could not locate element for intent '{intent}' on {domain}")

    def record_events_to_skill(
        self,
        workspace_id: str,
        skill_name: str,
        description: str,
        recorded_events: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Converts raw recorded human interactions into a parameterized, self-healing AI Skill."""
        steps: list[dict[str, Any]] = []
        params_schema: dict[str, Any] = {}
        for idx, ev in enumerate(recorded_events):
            action = (ev.get("action") or "click").lower()
            step: dict[str, Any] = {
                "step": idx + 1,
                "action": action,
                "intent": ev.get("intent") or ev.get("label") or ev.get("ax_name") or f"{action}_{idx+1}",
                "fallback_selector": ev.get("selector", ""),
                "ax_role": ev.get("ax_role", ""),
                "ax_name": ev.get("ax_name", ""),
            }
            if action == "goto":
                step["url"] = ev.get("url", "")
            elif action == "fill":
                param_name = ev.get("param_name") or f"input_{idx+1}"
                step["value_template"] = f"{{{{{param_name}}}}}"
                params_schema[param_name] = {"type": "string", "description": step["intent"]}
            elif action == "extract":
                step["field"] = ev.get("field") or f"field_{idx+1}"
            steps.append(step)
            if ev.get("domain") and ev.get("selector"):
                ck = _cache_key(ev["domain"], step["intent"])
                self.db.put_cached_selector(ck, ev["domain"], step["intent"], ev["selector"], step["ax_role"], step["ax_name"])

        return self.db.upsert_skill(workspace_id, skill_name, description, steps, params_schema)
