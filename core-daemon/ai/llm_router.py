"""Hybrid Local + Cloud LLM Router with PII Redaction, Prompt Caching, Strict Offline Mode, and Cost Ledger."""
from __future__ import annotations

import hashlib
import time
from typing import Any

import httpx

from ai.pii_redactor import redact_text
from storage.db import Database


class HybridLLMRouter:
    """
    Routes AI tasks intelligently:
    - 'lightweight' tasks prefer local Ollama SLM (e.g. qwen2.5:1.5b / gemma3:1b for 3GB VRAM GTX 1050) when enabled.
    - 'reasoning' / 'vision' tasks route to Cloud OpenAI-compatible / Gemini / DeepSeek / OpenRouter APIs.
    - Enforces PII redaction before ANY external Cloud call and respects Strict Offline Mode per profile or globally.
    """

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_config(self) -> dict[str, Any]:
        return {
            "cloud_base_url": self.db.get_setting("ai_cloud_base_url", "https://openrouter.ai/api/v1"),
            "cloud_model": self.db.get_setting("ai_cloud_model", "google/gemini-2.5-flash"),
            "cloud_api_key": self.db.get_setting("ai_cloud_api_key", ""),
            "ollama_enabled": self.db.get_setting("ai_ollama_enabled", "true").lower() == "true",
            "ollama_url": self.db.get_setting("ai_ollama_url", "http://127.0.0.1:11434"),
            "ollama_model": self.db.get_setting("ai_ollama_model", "qwen2.5:1.5b"),
            "pii_redaction": self.db.get_setting("ai_pii_redaction", "true").lower() == "true",
            "strict_offline": self.db.get_setting("ai_strict_offline", "false").lower() == "true",
            "cache_ttl_sec": int(self.db.get_setting("ai_cache_ttl_sec", "3600") or "3600"),
        }

    def update_config(self, cfg: dict[str, Any]) -> None:
        secret_keys = {"cloud_api_key"}
        key_map = {
            "cloud_base_url": "ai_cloud_base_url",
            "cloud_model": "ai_cloud_model",
            "cloud_api_key": "ai_cloud_api_key",
            "ollama_enabled": "ai_ollama_enabled",
            "ollama_url": "ai_ollama_url",
            "ollama_model": "ai_ollama_model",
            "pii_redaction": "ai_pii_redaction",
            "strict_offline": "ai_strict_offline",
            "cache_ttl_sec": "ai_cache_ttl_sec",
        }
        for field, db_key in key_map.items():
            if field in cfg and cfg[field] is not None:
                val = str(cfg[field]).lower() if isinstance(cfg[field], bool) else str(cfg[field])
                self.db.set_setting(db_key, val, is_secret=(field in secret_keys))

    async def probe_ollama(self) -> dict[str, Any]:
        cfg = self.get_config()
        try:
            async with httpx.AsyncClient(timeout=2.0) as c:
                r = await c.get(f"{cfg['ollama_url'].rstrip('/')}/api/tags")
                if r.status_code == 200:
                    models = [m.get("name", "") for m in r.json().get("models", [])]
                    return {"available": True, "url": cfg["ollama_url"], "models": models}
        except Exception as exc:
            return {"available": False, "url": cfg["ollama_url"], "error": str(exc)}
        return {"available": False, "url": cfg["ollama_url"], "models": []}

    async def complete(
        self,
        workspace_id: str,
        prompt: str,
        system_prompt: str = "You are an AI assistant inside AI-Native Anti-Detect Browser OS.",
        task_type: str = "lightweight",  # lightweight | reasoning | vision
        profile_id: str = "",
        strict_offline_override: bool = False,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        strict_offline = cfg["strict_offline"] or strict_offline_override
        start = time.monotonic()

        cache_key = hashlib.sha256(f"{task_type}:{strict_offline}:{system_prompt}:{prompt}".encode("utf-8")).hexdigest()
        if use_cache:
            hit = self.db.get_ai_cache(cache_key)
            if hit is not None:
                self.db.record_ai_usage(
                    workspace_id=workspace_id,
                    profile_id=profile_id,
                    task_type=task_type,
                    provider="cache",
                    model="semantic_cache",
                    latency_ms=int((time.monotonic() - start) * 1000),
                    cached=True,
                )
                return {"text": hit, "provider": "cache", "model": "semantic_cache", "cached": True, "redacted_items": 0}

        # 1. Prefer local Ollama for lightweight tasks or whenever strict offline is active
        if strict_offline or (task_type == "lightweight" and cfg["ollama_enabled"]):
            local_res = await self._call_ollama(cfg, system_prompt, prompt)
            if local_res is not None:
                lat = int((time.monotonic() - start) * 1000)
                if use_cache:
                    self.db.put_ai_cache(cache_key, cfg["ollama_model"], local_res["text"], ttl_seconds=cfg["cache_ttl_sec"])
                self.db.record_ai_usage(
                    workspace_id=workspace_id,
                    profile_id=profile_id,
                    task_type=task_type,
                    provider="ollama_local",
                    model=cfg["ollama_model"],
                    prompt_tokens=local_res.get("prompt_tokens", 0),
                    completion_tokens=local_res.get("completion_tokens", 0),
                    est_cost_usd=0.0,
                    latency_ms=lat,
                    cached=False,
                    redacted_items=0,
                )
                return {**local_res, "provider": "ollama_local", "model": cfg["ollama_model"], "cached": False, "redacted_items": 0}
            if strict_offline:
                return {
                    "text": "",
                    "provider": "offline_blocked",
                    "model": "none",
                    "cached": False,
                    "redacted_items": 0,
                    "error": "Strict Offline AI mode is ON, but local Ollama is unavailable. Cloud call blocked to protect privacy.",
                }

        # 2. Cloud LLM with mandatory PII Redaction
        redacted_count = 0
        send_prompt = prompt
        send_sys = system_prompt
        if cfg["pii_redaction"]:
            rp = redact_text(prompt)
            rs = redact_text(system_prompt)
            send_prompt = rp.text
            send_sys = rs.text
            redacted_count = rp.count + rs.count

        if not cfg["cloud_api_key"]:
            return {
                "text": "",
                "provider": "unconfigured",
                "model": "none",
                "cached": False,
                "redacted_items": redacted_count,
                "error": "Chưa cấu hình Cloud API Key hoặc Ollama Local — đang chạy ở chế độ Rule/Heuristic nội bộ (0 token).",
            }

        cloud_res = await self._call_openai_compat(cfg, send_sys, send_prompt)
        lat = int((time.monotonic() - start) * 1000)
        if cloud_res and not cloud_res.get("error"):
            pt = cloud_res.get("prompt_tokens", 0)
            ct = cloud_res.get("completion_tokens", 0)
            est_cost = round((pt * 0.00015 + ct * 0.0006) / 1000.0, 6)
            if use_cache:
                self.db.put_ai_cache(cache_key, cfg["cloud_model"], cloud_res["text"], ttl_seconds=cfg["cache_ttl_sec"])
            self.db.record_ai_usage(
                workspace_id=workspace_id,
                profile_id=profile_id,
                task_type=task_type,
                provider="cloud_llm",
                model=cfg["cloud_model"],
                prompt_tokens=pt,
                completion_tokens=ct,
                est_cost_usd=est_cost,
                latency_ms=lat,
                cached=False,
                redacted_items=redacted_count,
            )
            return {**cloud_res, "provider": "cloud_llm", "model": cfg["cloud_model"], "cached": False, "redacted_items": redacted_count}

        return {
            "text": "",
            "provider": "cloud_error",
            "model": cfg["cloud_model"],
            "cached": False,
            "redacted_items": redacted_count,
            "error": (cloud_res or {}).get("error", "Cloud LLM request failed"),
        }

    async def _call_ollama(self, cfg: dict[str, Any], system_prompt: str, prompt: str) -> dict[str, Any] | None:
        try:
            async with httpx.AsyncClient(timeout=12.0) as c:
                r = await c.post(
                    f"{cfg['ollama_url'].rstrip('/')}/api/chat",
                    json={
                        "model": cfg["ollama_model"],
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": prompt},
                        ],
                    },
                )
                if r.status_code != 200:
                    return None
                data = r.json()
                text = (data.get("message") or {}).get("content", "")
                return {
                    "text": text,
                    "prompt_tokens": int(data.get("prompt_eval_count") or 0),
                    "completion_tokens": int(data.get("eval_count") or 0),
                }
        except Exception:
            return None

    async def _call_openai_compat(self, cfg: dict[str, Any], system_prompt: str, prompt: str) -> dict[str, Any]:
        try:
            url = f"{cfg['cloud_base_url'].rstrip('/')}/chat/completions"
            async with httpx.AsyncClient(timeout=25.0) as c:
                r = await c.post(
                    url,
                    headers={"Authorization": f"Bearer {cfg['cloud_api_key']}", "Content-Type": "application/json"},
                    json={
                        "model": cfg["cloud_model"],
                        "temperature": 0.2,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": prompt},
                        ],
                    },
                )
                if r.status_code != 200:
                    return {"text": "", "error": f"HTTP {r.status_code}: {r.text[:200]}"}
                data = r.json()
                text = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content", "")
                usage = data.get("usage") or {}
                return {
                    "text": text,
                    "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                    "completion_tokens": int(usage.get("completion_tokens") or 0),
                }
        except Exception as exc:
            return {"text": "", "error": str(exc)}
