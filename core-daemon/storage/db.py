"""Commercial multi-tenant SQLite store with encrypted secret fields, RBAC, proxy pool, AI ledger, and sync locks."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from storage.crypto import SecretBox


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password: str, salt: str | None = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${s}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt, digest = stored.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        cand = hash_password(password, salt)
        return secrets.compare_digest(cand, stored)
    except ValueError:
        return False


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_email TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'operator', -- owner | admin | operator | viewer
    password_hash TEXT NOT NULL,
    api_token_hash TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL UNIQUE REFERENCES workspaces(id) ON DELETE CASCADE,
    tier TEXT NOT NULL DEFAULT 'pro', -- starter | pro | enterprise
    max_profiles INTEGER NOT NULL DEFAULT 500,
    max_seats INTEGER NOT NULL DEFAULT 10,
    features_json TEXT NOT NULL DEFAULT '{}',
    signed_key TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    color TEXT NOT NULL DEFAULT '#3b82f6',
    created_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS proxies (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'http', -- http | https | socks5 | wireguard | vless | sinkhole
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    rotation_url TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    last_ip TEXT NOT NULL DEFAULT '',
    last_country TEXT NOT NULL DEFAULT '',
    last_city TEXT NOT NULL DEFAULT '',
    last_timezone TEXT NOT NULL DEFAULT '',
    last_asn TEXT NOT NULL DEFAULT '',
    last_latency_ms INTEGER NOT NULL DEFAULT -1,
    fraud_score INTEGER NOT NULL DEFAULT -1,
    status TEXT NOT NULL DEFAULT 'untested', -- ok | slow | dead | untested
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    group_id TEXT DEFAULT NULL REFERENCES groups(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ready', -- ready | running | needs_attention | archived
    proxy_id TEXT DEFAULT NULL REFERENCES proxies(id) ON DELETE SET NULL,
    kernel_id TEXT NOT NULL DEFAULT 'default',
    os_family TEXT NOT NULL DEFAULT 'windows',
    fingerprint_json TEXT NOT NULL DEFAULT '{}',
    strict_offline_ai INTEGER NOT NULL DEFAULT 0,
    trust_score INTEGER NOT NULL DEFAULT -1,
    last_audit_json TEXT NOT NULL DEFAULT '{}',
    locked_by TEXT NOT NULL DEFAULT '',
    lock_expires_at TEXT NOT NULL DEFAULT '',
    cloud_version INTEGER NOT NULL DEFAULT 0,
    last_synced_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS ai_skills (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    steps_json TEXT NOT NULL DEFAULT '[]',
    params_schema_json TEXT NOT NULL DEFAULT '{}',
    success_count INTEGER NOT NULL DEFAULT 0,
    heal_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS selector_cache (
    cache_key TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    intent TEXT NOT NULL,
    selector TEXT NOT NULL,
    ax_role TEXT NOT NULL DEFAULT '',
    ax_name TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_cache (
    prompt_hash TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    response_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_usage_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL,
    profile_id TEXT NOT NULL DEFAULT '',
    task_type TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    est_cost_usd REAL NOT NULL DEFAULT 0.0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    cached INTEGER NOT NULL DEFAULT 0,
    redacted_items INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_enc TEXT NOT NULL DEFAULT '',
    is_secret INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_profiles_ws ON profiles(workspace_id);
CREATE INDEX IF NOT EXISTS idx_proxies_ws ON proxies(workspace_id);
CREATE INDEX IF NOT EXISTS idx_audit_ws ON audit_logs(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_usage_ws ON ai_usage_ledger(workspace_id, created_at);
"""


class Database:
    """Thread-safe commercial SQLite store with transparent AES-256-GCM encryption for secrets."""

    def __init__(self, db_path: Path | str, secret_box: SecretBox | None = None) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            key_path = Path(self.db_path).parent / ".master.key"
            self.crypto = secret_box or SecretBox(key_path=key_path)
        else:
            self.crypto = secret_box or SecretBox()

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()
            self._bootstrap_defaults()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _bootstrap_defaults(self) -> None:
        cur = self._conn.execute("SELECT id FROM workspaces LIMIT 1")
        if cur.fetchone() is not None:
            return
        now = utc_now()
        ws_id = "ws_default"
        self._conn.execute(
            "INSERT INTO workspaces (id, name, owner_email, created_at) VALUES (?, ?, ?, ?)",
            (ws_id, "Default Commercial Workspace", "admin@local.antidetect", now),
        )
        raw_token = "ad_live_" + secrets.token_hex(24)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        self._conn.execute(
            """INSERT INTO users (id, workspace_id, email, display_name, role, password_hash, api_token_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("usr_owner", ws_id, "admin@local.antidetect", "Workspace Owner", "owner", hash_password("admin123"), token_hash, now),
        )
        # Store initial local token encrypted in settings so Desktop UI & MCP bootstrap smoothly
        self.set_setting("local_owner_api_token", raw_token, is_secret=True)
        expires = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat(timespec="seconds")
        features = {
            "mcp_server": True,
            "ai_copilot": True,
            "self_healing_rpa": True,
            "cloud_sync": True,
            "rbac": True,
            "custom_kernels": True,
        }
        self._conn.execute(
            """INSERT INTO licenses (id, workspace_id, tier, max_profiles, max_seats, features_json, signed_key, expires_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("lic_default", ws_id, "enterprise", 2000, 50, json.dumps(features), "DEV-LOCAL-TRIAL", expires, now),
        )
        self._conn.execute(
            "INSERT INTO groups (id, workspace_id, name, color, created_at) VALUES (?, ?, ?, ?, ?)",
            ("grp_general", ws_id, "General", "#3b82f6", now),
        )
        self._conn.commit()

    # ---------- Settings ----------
    def set_setting(self, key: str, value: str, is_secret: bool = False) -> None:
        stored = self.crypto.encrypt(value) if is_secret else value
        with self._lock:
            self._conn.execute(
                """INSERT INTO app_settings (key, value_enc, is_secret, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value_enc=excluded.value_enc, is_secret=excluded.is_secret, updated_at=excluded.updated_at""",
                (key, stored, 1 if is_secret else 0, utc_now()),
            )
            self._conn.commit()

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value_enc, is_secret FROM app_settings WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        return self.crypto.decrypt(row["value_enc"]) if row["is_secret"] else row["value_enc"]

    def get_all_settings(self, mask_secrets: bool = True) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value_enc, is_secret FROM app_settings").fetchall()
        out: dict[str, Any] = {}
        for r in rows:
            if r["is_secret"]:
                val = self.crypto.decrypt(r["value_enc"])
                out[r["key"]] = (val[:4] + "****" + val[-4:] if len(val) > 10 else "****") if (mask_secrets and val) else val
            else:
                out[r["key"]] = r["value_enc"]
        return out

    # ---------- Users / RBAC / License ----------
    def get_user_by_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        th = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE api_token_hash=? AND is_active=1", (th,)).fetchone()
        return dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE email=? AND is_active=1", (email.strip().lower(),)).fetchone()
        return dict(row) if row else None

    def create_user(self, workspace_id: str, email: str, password: str, role: str = "operator", display_name: str = "") -> tuple[dict[str, Any], str]:
        if role not in ("owner", "admin", "operator", "viewer"):
            raise ValueError(f"Invalid role: {role}")
        uid = "usr_" + secrets.token_hex(6)
        raw_token = "ad_live_" + secrets.token_hex(24)
        th = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """INSERT INTO users (id, workspace_id, email, display_name, role, password_hash, api_token_hash, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (uid, workspace_id, email.strip().lower(), display_name or email, role, hash_password(password), th, now),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT id, workspace_id, email, display_name, role, is_active, created_at FROM users WHERE id=?", (uid,)).fetchone()
        return dict(row), raw_token

    def list_users(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, workspace_id, email, display_name, role, is_active, created_at FROM users WHERE workspace_id=? ORDER BY created_at",
                (workspace_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_license(self, workspace_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM licenses WHERE workspace_id=?", (workspace_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["features"] = json.loads(d.pop("features_json") or "{}")
        return d

    def update_license(self, workspace_id: str, tier: str, max_profiles: int, max_seats: int, features: dict[str, Any], signed_key: str, expires_at: str) -> dict[str, Any]:
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """UPDATE licenses SET tier=?, max_profiles=?, max_seats=?, features_json=?, signed_key=?, expires_at=?, updated_at=?
                   WHERE workspace_id=?""",
                (tier, max_profiles, max_seats, json.dumps(features), signed_key, expires_at, now, workspace_id),
            )
            self._conn.commit()
        return self.get_license(workspace_id) or {}

    # ---------- Groups ----------
    def list_groups(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM groups WHERE workspace_id=? ORDER BY name", (workspace_id,)).fetchall()
        return [dict(r) for r in rows]

    def create_group(self, workspace_id: str, name: str, color: str = "#3b82f6") -> dict[str, Any]:
        gid = "grp_" + secrets.token_hex(6)
        now = utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO groups (id, workspace_id, name, color, created_at) VALUES (?, ?, ?, ?, ?)",
                (gid, workspace_id, name.strip(), color, now),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        return dict(row)

    # ---------- Proxies ----------
    def _proxy_row(self, row: sqlite3.Row, include_secret: bool = False) -> dict[str, Any]:
        d = dict(row)
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        enc = d.pop("password_enc", "")
        if include_secret:
            d["password"] = self.crypto.decrypt(enc) if enc else ""
        else:
            d["has_password"] = bool(enc)
        return d

    def create_proxy(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        pid = "prx_" + secrets.token_hex(6)
        pw_enc = self.crypto.encrypt(data.get("password", ""))
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """INSERT INTO proxies (id, workspace_id, name, protocol, host, port, username, password_enc, rotation_url, tags_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    pid,
                    workspace_id,
                    data.get("name") or f"{data['host']}:{data['port']}",
                    (data.get("protocol") or "http").lower(),
                    data["host"].strip(),
                    int(data["port"]),
                    data.get("username", "").strip(),
                    pw_enc,
                    data.get("rotation_url", "").strip(),
                    json.dumps(data.get("tags", [])),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM proxies WHERE id=?", (pid,)).fetchone()
        return self._proxy_row(row, include_secret=False)

    def get_proxy(self, proxy_id: str, include_secret: bool = False) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM proxies WHERE id=?", (proxy_id,)).fetchone()
        return self._proxy_row(row, include_secret=include_secret) if row else None

    def list_proxies(self, workspace_id: str, include_secret: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM proxies WHERE workspace_id=? ORDER BY created_at DESC", (workspace_id,)).fetchall()
        return [self._proxy_row(r, include_secret=include_secret) for r in rows]

    def update_proxy_health(
        self,
        proxy_id: str,
        status: str,
        latency_ms: int = -1,
        ip: str = "",
        country: str = "",
        city: str = "",
        timezone_id: str = "",
        asn: str = "",
        fraud_score: int = -1,
    ) -> None:
        now = utc_now()
        with self._lock:
            fail_inc = 1 if status == "dead" else 0
            self._conn.execute(
                """UPDATE proxies SET status=?, last_latency_ms=?, last_ip=CASE WHEN ?<>'' THEN ? ELSE last_ip END,
                   last_country=CASE WHEN ?<>'' THEN ? ELSE last_country END,
                   last_city=CASE WHEN ?<>'' THEN ? ELSE last_city END,
                   last_timezone=CASE WHEN ?<>'' THEN ? ELSE last_timezone END,
                   last_asn=CASE WHEN ?<>'' THEN ? ELSE last_asn END,
                   fraud_score=CASE WHEN ?>=0 THEN ? ELSE fraud_score END,
                   failure_count=CASE WHEN ?=0 THEN 0 ELSE failure_count+1 END,
                   last_checked_at=?
                   WHERE id=?""",
                (
                    status,
                    latency_ms,
                    ip,
                    ip,
                    country,
                    country,
                    city,
                    city,
                    timezone_id,
                    timezone_id,
                    asn,
                    asn,
                    fraud_score,
                    fraud_score,
                    fail_inc,
                    now,
                    proxy_id,
                ),
            )
            self._conn.commit()

    def delete_proxy(self, proxy_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM proxies WHERE id=?", (proxy_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------- Profiles ----------
    def _profile_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        d["fingerprint"] = json.loads(d.pop("fingerprint_json") or "{}")
        d["last_audit"] = json.loads(d.pop("last_audit_json") or "{}")
        d["strict_offline_ai"] = bool(d["strict_offline_ai"])
        return d

    def count_profiles(self, workspace_id: str) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM profiles WHERE workspace_id=?", (workspace_id,)).fetchone()
        return int(row["c"]) if row else 0

    def create_profile(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        lic = self.get_license(workspace_id)
        if lic and self.count_profiles(workspace_id) >= int(lic["max_profiles"]):
            raise PermissionError(f"License profile limit reached ({lic['max_profiles']})")

        pid = "prf_" + secrets.token_hex(6)
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """INSERT INTO profiles (
                    id, workspace_id, group_id, name, tags_json, notes, status, proxy_id,
                    kernel_id, os_family, fingerprint_json, strict_offline_ai, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    pid,
                    workspace_id,
                    data.get("group_id"),
                    data["name"].strip(),
                    json.dumps(data.get("tags", []), ensure_ascii=False),
                    data.get("notes", ""),
                    "ready",
                    data.get("proxy_id"),
                    data.get("kernel_id", "default"),
                    data.get("os_family", "windows"),
                    json.dumps(data.get("fingerprint", {}), ensure_ascii=False),
                    1 if data.get("strict_offline_ai") else 0,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM profiles WHERE id=?", (pid,)).fetchone()
        return self._profile_row(row)

    def get_profile(self, profile_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
        return self._profile_row(row) if row else None

    def list_profiles(
        self,
        workspace_id: str,
        search: str = "",
        group_id: str = "",
        tag: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["workspace_id=?"]
        params: list[Any] = [workspace_id]
        if search:
            where.append("(name LIKE ? OR notes LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        if group_id:
            where.append("group_id=?")
            params.append(group_id)
        if tag:
            where.append("tags_json LIKE ?")
            params.append(f'%"{tag}"%')
        wsql = " AND ".join(where)
        with self._lock:
            total = int(self._conn.execute(f"SELECT COUNT(*) AS c FROM profiles WHERE {wsql}", params).fetchone()["c"])
            rows = self._conn.execute(
                f"SELECT * FROM profiles WHERE {wsql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._profile_row(r) for r in rows], total

    def update_profile(self, profile_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
        mapping = {
            "name": "name",
            "group_id": "group_id",
            "notes": "notes",
            "status": "status",
            "proxy_id": "proxy_id",
            "kernel_id": "kernel_id",
            "os_family": "os_family",
            "trust_score": "trust_score",
            "cloud_version": "cloud_version",
            "last_synced_at": "last_synced_at",
        }
        sets: list[str] = ["updated_at=?"]
        vals: list[Any] = [utc_now()]
        for k, col in mapping.items():
            if k in fields:
                sets.append(f"{col}=?")
                vals.append(fields[k])
        if "tags" in fields:
            sets.append("tags_json=?")
            vals.append(json.dumps(fields["tags"], ensure_ascii=False))
        if "fingerprint" in fields:
            sets.append("fingerprint_json=?")
            vals.append(json.dumps(fields["fingerprint"], ensure_ascii=False))
        if "last_audit" in fields:
            sets.append("last_audit_json=?")
            vals.append(json.dumps(fields["last_audit"], ensure_ascii=False))
        if "strict_offline_ai" in fields:
            sets.append("strict_offline_ai=?")
            vals.append(1 if fields["strict_offline_ai"] else 0)

        vals.append(profile_id)
        with self._lock:
            self._conn.execute(f"UPDATE profiles SET {', '.join(sets)} WHERE id=?", vals)
            self._conn.commit()
        return self.get_profile(profile_id)

    def delete_profile(self, profile_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM profiles WHERE id=?", (profile_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------- Distributed Profile Locks ----------
    def acquire_profile_lock(self, profile_id: str, holder: str, ttl_seconds: int = 300) -> bool:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat(timespec="seconds")
        exp_iso = (now + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds")
        with self._lock:
            row = self._conn.execute("SELECT locked_by, lock_expires_at FROM profiles WHERE id=?", (profile_id,)).fetchone()
            if not row:
                return False
            cur_holder = row["locked_by"] or ""
            cur_exp = row["lock_expires_at"] or ""
            if cur_holder and cur_holder != holder and cur_exp > now_iso:
                return False
            self._conn.execute(
                "UPDATE profiles SET locked_by=?, lock_expires_at=? WHERE id=?",
                (holder, exp_iso, profile_id),
            )
            self._conn.commit()
            return True

    def release_profile_lock(self, profile_id: str, holder: str | None = None) -> None:
        with self._lock:
            if holder:
                self._conn.execute(
                    "UPDATE profiles SET locked_by='', lock_expires_at='' WHERE id=? AND locked_by=?",
                    (profile_id, holder),
                )
            else:
                self._conn.execute("UPDATE profiles SET locked_by='', lock_expires_at='' WHERE id=?", (profile_id,))
            self._conn.commit()

    # ---------- AI Skills, Selector Cache, Prompt Cache, Ledger ----------
    def upsert_skill(self, workspace_id: str, name: str, description: str, steps: list[dict[str, Any]], params_schema: dict[str, Any] | None = None) -> dict[str, Any]:
        now = utc_now()
        with self._lock:
            existing = self._conn.execute("SELECT id FROM ai_skills WHERE workspace_id=? AND name=?", (workspace_id, name)).fetchone()
            if existing:
                sid = existing["id"]
                self._conn.execute(
                    "UPDATE ai_skills SET description=?, steps_json=?, params_schema_json=?, updated_at=? WHERE id=?",
                    (description, json.dumps(steps, ensure_ascii=False), json.dumps(params_schema or {}), now, sid),
                )
            else:
                sid = "skl_" + secrets.token_hex(6)
                self._conn.execute(
                    """INSERT INTO ai_skills (id, workspace_id, name, description, steps_json, params_schema_json, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (sid, workspace_id, name, description, json.dumps(steps, ensure_ascii=False), json.dumps(params_schema or {}), now, now),
                )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM ai_skills WHERE id=?", (sid,)).fetchone()
        d = dict(row)
        d["steps"] = json.loads(d.pop("steps_json"))
        d["params_schema"] = json.loads(d.pop("params_schema_json"))
        return d

    def list_skills(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ai_skills WHERE workspace_id=? ORDER BY updated_at DESC", (workspace_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["steps"] = json.loads(d.pop("steps_json"))
            d["params_schema"] = json.loads(d.pop("params_schema_json"))
            out.append(d)
        return out

    def get_cached_selector(self, cache_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM selector_cache WHERE cache_key=?", (cache_key,)).fetchone()
            if row:
                self._conn.execute("UPDATE selector_cache SET hits = hits + 1 WHERE cache_key=?", (cache_key,))
                self._conn.commit()
        return dict(row) if row else None

    def put_cached_selector(self, cache_key: str, domain: str, intent: str, selector: str, ax_role: str = "", ax_name: str = "") -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO selector_cache (cache_key, domain, intent, selector, ax_role, ax_name, hits, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                   ON CONFLICT(cache_key) DO UPDATE SET selector=excluded.selector, ax_role=excluded.ax_role,
                   ax_name=excluded.ax_name, updated_at=excluded.updated_at""",
                (cache_key, domain, intent, selector, ax_role, ax_name, utc_now()),
            )
            self._conn.commit()

    def get_ai_cache(self, prompt_hash: str) -> str | None:
        now = utc_now()
        with self._lock:
            row = self._conn.execute("SELECT response_text, expires_at FROM ai_cache WHERE prompt_hash=?", (prompt_hash,)).fetchone()
        if not row or row["expires_at"] < now:
            return None
        return row["response_text"]

    def put_ai_cache(self, prompt_hash: str, model: str, response_text: str, ttl_seconds: int = 3600) -> None:
        now = datetime.now(timezone.utc)
        exp = (now + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                """INSERT INTO ai_cache (prompt_hash, model, response_text, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(prompt_hash) DO UPDATE SET response_text=excluded.response_text, expires_at=excluded.expires_at""",
                (prompt_hash, model, response_text, now.isoformat(timespec="seconds"), exp),
            )
            self._conn.commit()

    def record_ai_usage(
        self,
        workspace_id: str,
        task_type: str,
        provider: str,
        model: str,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        est_cost_usd: float = 0.0,
        latency_ms: int = 0,
        cached: bool = False,
        redacted_items: int = 0,
        profile_id: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO ai_usage_ledger (
                    workspace_id, profile_id, task_type, provider, model,
                    prompt_tokens, completion_tokens, est_cost_usd, latency_ms, cached, redacted_items, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    workspace_id,
                    profile_id,
                    task_type,
                    provider,
                    model,
                    prompt_tokens,
                    completion_tokens,
                    est_cost_usd,
                    latency_ms,
                    1 if cached else 0,
                    redacted_items,
                    utc_now(),
                ),
            )
            self._conn.commit()

    def get_ai_usage_summary(self, workspace_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """SELECT COUNT(*) AS calls,
                          COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                          COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                          COALESCE(SUM(est_cost_usd), 0.0) AS total_cost_usd,
                          COALESCE(SUM(cached), 0) AS cache_hits,
                          COALESCE(SUM(redacted_items), 0) AS total_redacted
                   FROM ai_usage_ledger WHERE workspace_id=?""",
                (workspace_id,),
            ).fetchone()
        return dict(row) if row else {}

    def log_audit(self, workspace_id: str, actor_id: str, action: str, target_type: str = "", target_id: str = "", detail: dict[str, Any] | None = None) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO audit_logs (workspace_id, actor_id, action, target_type, target_id, detail_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (workspace_id, actor_id, action, target_type, target_id, json.dumps(detail or {}, ensure_ascii=False), utc_now()),
            )
            self._conn.commit()

    def list_audit_logs(self, workspace_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs WHERE workspace_id=? ORDER BY id DESC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
            out.append(d)
        return out
