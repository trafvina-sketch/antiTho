"""Offline-verifiable signed commercial license keys (HMAC-SHA256 / SaaS tier enforcement)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

LICENSE_PREFIX = "ADLIC1."

TIER_DEFAULTS: dict[str, dict[str, Any]] = {
    "starter": {
        "max_profiles": 50,
        "max_seats": 1,
        "features": {
            "mcp_server": True,
            "ai_copilot": True,
            "self_healing_rpa": False,
            "cloud_sync": False,
            "rbac": False,
            "custom_kernels": True,
        },
    },
    "pro": {
        "max_profiles": 500,
        "max_seats": 10,
        "features": {
            "mcp_server": True,
            "ai_copilot": True,
            "self_healing_rpa": True,
            "cloud_sync": True,
            "rbac": True,
            "custom_kernels": True,
        },
    },
    "enterprise": {
        "max_profiles": 10000,
        "max_seats": 200,
        "features": {
            "mcp_server": True,
            "ai_copilot": True,
            "self_healing_rpa": True,
            "cloud_sync": True,
            "rbac": True,
            "custom_kernels": True,
            "dual_engine": True,
        },
    },
}


def _signing_secret() -> bytes:
    return os.environ.get("AI_ANTIDETECT_LICENSE_SECRET", "dev-commercial-signing-secret-change-in-prod").encode("utf-8")


def issue_license_key(workspace_id: str, tier: str = "pro", days: int = 365, custom_limits: dict[str, Any] | None = None) -> str:
    tier_l = tier.lower()
    if tier_l not in TIER_DEFAULTS:
        raise ValueError(f"Unknown license tier: {tier}")
    cfg = dict(TIER_DEFAULTS[tier_l])
    if custom_limits:
        cfg.update(custom_limits)
    payload = {
        "ws": workspace_id,
        "tier": tier_l,
        "max_profiles": int(cfg["max_profiles"]),
        "max_seats": int(cfg["max_seats"]),
        "features": cfg["features"],
        "exp": (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds"),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_signing_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"{LICENSE_PREFIX}{b64}.{sig}"


def verify_license_key(key: str) -> dict[str, Any]:
    if not key.startswith(LICENSE_PREFIX):
        raise ValueError("Invalid license prefix")
    body = key[len(LICENSE_PREFIX):]
    if "." not in body:
        raise ValueError("Malformed license key")
    b64, got_sig = body.rsplit(".", 1)
    expected = hmac.new(_signing_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(got_sig, expected):
        raise ValueError("Invalid license signature")
    pad = "=" * ((4 - len(b64) % 4) % 4)
    payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if payload.get("exp", "") < now_iso:
        raise ValueError(f"License expired at {payload.get('exp')}")
    return payload
