"""Role-Based Access Control (RBAC) and License feature enforcement."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from storage.db import Database

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "owner": {
        "profiles:read", "profiles:write", "profiles:delete", "profiles:launch",
        "proxies:read", "proxies:write", "proxies:delete",
        "ai:use", "ai:configure", "mcp:use",
        "sync:push", "sync:pull",
        "users:manage", "license:manage", "audit:read", "kernels:manage",
    },
    "admin": {
        "profiles:read", "profiles:write", "profiles:delete", "profiles:launch",
        "proxies:read", "proxies:write", "proxies:delete",
        "ai:use", "ai:configure", "mcp:use",
        "sync:push", "sync:pull",
        "users:manage", "audit:read", "kernels:manage",
    },
    "operator": {
        "profiles:read", "profiles:write", "profiles:launch",
        "proxies:read", "proxies:write",
        "ai:use", "mcp:use",
        "sync:push", "sync:pull",
    },
    "viewer": {
        "profiles:read", "proxies:read", "audit:read",
    },
}


class RBACError(PermissionError):
    pass


def has_permission(user: dict[str, Any], permission: str) -> bool:
    role = (user.get("role") or "viewer").lower()
    return permission in ROLE_PERMISSIONS.get(role, set())


def require_permission(user: dict[str, Any], permission: str) -> None:
    if not has_permission(user, permission):
        raise RBACError(f"Role '{user.get('role')}' lacks permission '{permission}'")


def require_license_feature(db: Database, workspace_id: str, feature: str) -> None:
    lic = db.get_license(workspace_id)
    if not lic:
        raise RBACError("No active license for workspace")
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if lic.get("expires_at", "") < now_iso:
        raise RBACError(f"Workspace license expired at {lic.get('expires_at')}")
    features = lic.get("features") or {}
    if not features.get(feature, False):
        raise RBACError(f"License tier '{lic.get('tier')}' does not include feature '{feature}'")
