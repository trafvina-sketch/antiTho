"""PII & Secret Redaction Layer: strips credentials, cookies, tokens, cards, and OTPs before Cloud LLM calls."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|ad_live_[a-f0-9]{16,})\b"), "[REDACTED_API_KEY]"),
    ("bearer_token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1[REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("cookie_header", re.compile(r"(?i)(cookie\s*[:=]\s*)([^\r\n;]{12,})"), r"\1[REDACTED_COOKIE]"),
    ("password_kv", re.compile(r'(?i)(["\']?(?:password|passwd|pwd|secret|proxy_pass|api_key|token)["\']?\s*[:=]\s*["\']?)([^"\'\s,}&]{3,})(["\']?)'), r"\1[REDACTED_SECRET]\3"),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_CARD]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("otp_code", re.compile(r"(?i)((?:otp|code|verification|mã xác minh|mã otp)\s*[:#-]?\s*)(\d{4,8})\b"), r"\1[REDACTED_OTP]"),
]


@dataclass
class RedactionResult:
    text: str
    count: int = 0
    categories: dict[str, int] = field(default_factory=dict)


def redact_text(text: str) -> RedactionResult:
    if not text:
        return RedactionResult(text="", count=0)
    out = text
    total = 0
    cats: dict[str, int] = {}
    for name, pattern, repl in REDACTION_RULES:
        out, n = pattern.subn(repl, out)
        if n > 0:
            total += n
            cats[name] = cats.get(name, 0) + n
    return RedactionResult(text=out, count=total, categories=cats)


def redact_payload(obj: Any) -> tuple[Any, int]:
    """Recursively redacts sensitive strings inside nested dict/list structures."""
    if isinstance(obj, str):
        r = redact_text(obj)
        return r.text, r.count
    if isinstance(obj, list):
        total = 0
        out_list = []
        for item in obj:
            v, c = redact_payload(item)
            out_list.append(v)
            total += c
        return out_list, total
    if isinstance(obj, dict):
        total = 0
        out_dict = {}
        secret_keys = {"password", "proxy_pass", "passwd", "secret", "token", "api_key", "cookie", "cookies", "authorization"}
        for k, v in obj.items():
            if str(k).lower() in secret_keys and v:
                out_dict[k] = "[REDACTED_FIELD]"
                total += 1
            else:
                rv, c = redact_payload(v)
                out_dict[k] = rv
                total += c
        return out_dict, total
    return obj, 0
