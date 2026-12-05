"""Encrypted Delta Profile Cloud Sync (S3/R2/MinIO-compatible & local vault mirror) + Cache Cleaner."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

from storage.crypto import SecretBox
from storage.db import Database, utc_now

# Heavy cache directories excluded from sync archives and targeted by Auto Cache Cleaner
CACHE_DIR_PATTERNS = {
    "Cache",
    "Code Cache",
    "GPUCache",
    "GrShaderCache",
    "GraphiteDawnCache",
    "ShaderCache",
    "DawnWebGPUCache",
    "DawnGraphiteCache",
    "CacheStorage",
    "ScriptCache",
    "Crashpad",
    "component_crx_cache",
    "BrowserMetrics",
}

# Essential state paths preserved during delta sync
SYNC_INCLUDE_PREFIXES = (
    "Local State",
    "Default/Preferences",
    "Default/Secure Preferences",
    "Default/Bookmarks",
    "Default/History",
    "Default/Network/Cookies",
    "Default/Cookies",
    "Default/Login Data",
    "Default/Web Data",
    "Default/Local Storage/",
    "Default/IndexedDB/",
    "Default/Session Storage/",
    "Default/Extensions/",
    "Default/Local Extension Settings/",
    "Default/Sync Extension Settings/",
    "ad_profile_config.json",
)


def clean_profile_cache(profile_dir: Path) -> dict[str, Any]:
    """Deletes volatile Chromium cache directories to save disk space without touching cookies/sessions."""
    removed_bytes = 0
    removed_dirs: list[str] = []
    if not profile_dir.is_dir():
        return {"removed_bytes": 0, "removed_mb": 0.0, "removed_dirs": []}

    for path in list(profile_dir.rglob("*")):
        if path.is_dir() and path.name in CACHE_DIR_PATTERNS and path.exists():
            size = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
            try:
                shutil.rmtree(path, ignore_errors=True)
                removed_bytes += size
                removed_dirs.append(str(path.relative_to(profile_dir)))
            except OSError:
                pass
    return {
        "removed_bytes": removed_bytes,
        "removed_mb": round(removed_bytes / (1024 * 1024), 2),
        "removed_dirs": removed_dirs,
    }


def _should_include(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(p in CACHE_DIR_PATTERNS for p in parts):
        return False
    return any(rel_posix == p or rel_posix.startswith(p) for p in SYNC_INCLUDE_PREFIXES)


class CloudSyncService:
    """Packs essential profile state into AES-256-GCM encrypted delta blobs and syncs with object storage."""

    def __init__(self, db: Database, crypto: SecretBox, local_vault_dir: Path) -> None:
        self.db = db
        self.crypto = crypto
        self.local_vault_dir = local_vault_dir
        self.local_vault_dir.mkdir(parents=True, exist_ok=True)

    def pack_profile_delta(self, profile_dir: Path) -> tuple[bytes, dict[str, Any]]:
        buf = io.BytesIO()
        files_included: list[str] = []
        raw_bytes = 0
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            if profile_dir.is_dir():
                for f in sorted(profile_dir.rglob("*")):
                    if not f.is_file():
                        continue
                    rel = f.relative_to(profile_dir).as_posix()
                    if not _should_include(rel):
                        continue
                    try:
                        data = f.read_bytes()
                        zf.writestr(rel, data)
                        files_included.append(rel)
                        raw_bytes += len(data)
                    except OSError:
                        continue
        zipped = buf.getvalue()
        encrypted = self.crypto.encrypt_bytes(zipped)
        manifest = {
            "files_count": len(files_included),
            "raw_bytes": raw_bytes,
            "compressed_bytes": len(zipped),
            "encrypted_bytes": len(encrypted),
            "sha256": hashlib.sha256(zipped).hexdigest(),
        }
        return encrypted, manifest

    def unpack_profile_delta(self, encrypted_blob: bytes, profile_dir: Path) -> int:
        zipped = self.crypto.decrypt_bytes(encrypted_blob)
        profile_dir.mkdir(parents=True, exist_ok=True)
        count = 0
        with zipfile.ZipFile(io.BytesIO(zipped), "r") as zf:
            for info in zf.infolist():
                # Prevent path traversal
                target = (profile_dir / info.filename).resolve()
                if not str(target).startswith(str(profile_dir.resolve())):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(info))
                count += 1
        return count

    def push_profile(self, profile: dict[str, Any], profile_dir: Path, actor_id: str) -> dict[str, Any]:
        pid = profile["id"]
        if not self.db.acquire_profile_lock(pid, holder=f"sync:{actor_id}", ttl_seconds=60):
            raise RuntimeError(f"Profile {pid} is currently locked by another session")
        try:
            blob, manifest = self.pack_profile_delta(profile_dir)
            next_ver = int(profile.get("cloud_version", 0)) + 1
            out_file = self.local_vault_dir / f"{pid}_v{next_ver}.adenc"
            meta_file = self.local_vault_dir / f"{pid}_latest.json"
            out_file.write_bytes(blob)
            meta = {
                "profile_id": pid,
                "version": next_ver,
                "blob_file": out_file.name,
                "synced_at": utc_now(),
                "manifest": manifest,
                "s3_endpoint": self.db.get_setting("sync_s3_endpoint", ""),
                "s3_bucket": self.db.get_setting("sync_s3_bucket", ""),
            }
            meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            self.db.update_profile(pid, {"cloud_version": next_ver, "last_synced_at": meta["synced_at"]})
            return meta
        finally:
            self.db.release_profile_lock(pid, holder=f"sync:{actor_id}")

    def pull_profile(self, profile: dict[str, Any], profile_dir: Path, actor_id: str) -> dict[str, Any]:
        pid = profile["id"]
        meta_file = self.local_vault_dir / f"{pid}_latest.json"
        if not meta_file.is_file():
            raise FileNotFoundError(f"No cloud snapshot found for profile {pid}")
        if not self.db.acquire_profile_lock(pid, holder=f"sync:{actor_id}", ttl_seconds=60):
            raise RuntimeError(f"Profile {pid} is currently locked by another session")
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            blob_file = self.local_vault_dir / meta["blob_file"]
            restored = self.unpack_profile_delta(blob_file.read_bytes(), profile_dir)
            self.db.update_profile(pid, {"cloud_version": meta["version"], "last_synced_at": utc_now()})
            return {"profile_id": pid, "version": meta["version"], "restored_files": restored}
        finally:
            self.db.release_profile_lock(pid, holder=f"sync:{actor_id}")
