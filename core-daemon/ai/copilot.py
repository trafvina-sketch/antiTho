"""AI Ops Copilot (Ctrl+K Command Bar): parses natural-language commands into safe, previewable batch ops."""
from __future__ import annotations

import json
import re
from typing import Any

from ai.auditor import ProfileAuditor
from ai.llm_router import HybridLLMRouter
from engine.fingerprint_corpus import compose_fingerprint
from engine.net_client import NetDaemonClient
from saas.cloud_sync import CloudSyncService, clean_profile_cache
from storage.db import Database


class OpsCopilot:
    def __init__(
        self,
        db: Database,
        auditor: ProfileAuditor,
        net_client: NetDaemonClient,
        sync_svc: CloudSyncService,
        llm: HybridLLMRouter,
        profiles_root: Any,
    ) -> None:
        self.db = db
        self.auditor = auditor
        self.net_client = net_client
        self.sync_svc = sync_svc
        self.llm = llm
        self.profiles_root = profiles_root

    async def plan(self, workspace_id: str, instruction: str) -> dict[str, Any]:
        """Turns a Vietnamese or English operator command into a structured executable plan."""
        raw = (instruction or "").strip()
        low = raw.lower()
        actions: list[dict[str, Any]] = []

        # 1. Batch create profiles: e.g., "tạo 5 profile US Windows"
        m_create = re.search(r"(?:tạo|tao|create)\s+(\d+)\s+profile", low)
        if m_create:
            count = min(50, max(1, int(m_create.group(1))))
            country = "US"
            for cc in ("US", "GB", "UK", "VN", "JP", "DE", "FR", "SG", "CA", "AU", "KR"):
                if re.search(rf"\b{cc.lower()}\b", low):
                    country = "GB" if cc == "UK" else cc
                    break
            os_fam = "macos" if "mac" in low else ("linux" if "linux" in low else "windows")
            prefix = f"{country}_{os_fam}"
            actions.append({
                "op": "batch_create_profiles",
                "params": {"count": count, "country": country, "os_family": os_fam, "prefix": prefix},
                "risk": "low",
                "summary": f"Tạo {count} profile {country} ({os_fam}) từ Real-Device Fingerprint Corpus.",
            })

        # 2. Audit all or low-score profiles
        if any(k in low for k in ("audit", "kiểm định", "kiem dinh", "trust score", "chấm điểm", "cham diem")):
            auto_fix = any(k in low for k in ("fix", "sửa", "sua", "tự sửa", "tu sua"))
            actions.append({
                "op": "audit_all_profiles",
                "params": {"auto_fix": auto_fix},
                "risk": "low",
                "summary": "Kiểm định Trust Score toàn bộ profile" + (" + 1-Click Auto-Fix." if auto_fix else "."),
            })

        # 3. Check proxy pool health
        if any(k in low for k in ("check proxy", "kiểm tra proxy", "kiem tra proxy", "test proxy")):
            actions.append({
                "op": "check_proxy_pool",
                "params": {},
                "risk": "low",
                "summary": "Kiểm tra song song toàn bộ kho Proxy qua Go Net-Daemon.",
            })

        # 4. Smart assign proxies to unassigned profiles
        if any(k in low for k in ("gán proxy", "gan proxy", "assign proxy", "ghép proxy", "ghep proxy")):
            actions.append({
                "op": "smart_assign_proxies",
                "params": {},
                "risk": "medium",
                "summary": "Tự động ghép cặp Proxy khỏe (OK) cho các profile chưa có proxy theo quốc gia khớp nhất.",
            })

        # 5. Clean cache
        if any(k in low for k in ("dọn cache", "don cache", "clean cache", "xóa cache", "xoa cache")):
            actions.append({
                "op": "clean_all_caches",
                "params": {},
                "risk": "low",
                "summary": "Dọn Cache/CodeCache/GPUCache cho các profile đang đóng (giữ nguyên Cookies & Session).",
            })

        # 6. Cloud backup / sync
        if any(k in low for k in ("backup", "sync", "đồng bộ", "dong bo", "sao lưu", "sao luu")):
            actions.append({
                "op": "cloud_sync_all",
                "params": {},
                "risk": "low",
                "summary": "Đóng gói mã hóa AES-256-GCM và đồng bộ Delta Snapshot lên Cloud Vault.",
            })

        # 7. Fallback to Hybrid LLM planner if natural command didn't match built-in fast intents
        llm_note = ""
        if not actions:
            resp = await self.llm.complete(
                workspace_id=workspace_id,
                task_type="lightweight",
                system_prompt=(
                    "You translate operator requests for an Anti-Detect Browser into a JSON array of actions. "
                    "Allowed ops: batch_create_profiles, audit_all_profiles, check_proxy_pool, smart_assign_proxies, clean_all_caches, cloud_sync_all. "
                    'Return ONLY JSON: {"actions": [...], "note": "..."}.'
                ),
                prompt=raw,
            )
            txt = resp.get("text", "")
            try:
                m_json = re.search(r"\{.*\}", txt, re.S)
                if m_json:
                    parsed = json.loads(m_json.group(0))
                    actions = parsed.get("actions") or []
                    llm_note = parsed.get("note") or ""
            except Exception:
                llm_note = resp.get("error") or "Không nhận diện được lệnh vận hành. Thử: 'tạo 5 profile US', 'audit tất cả profile + auto fix', 'kiểm tra proxy', 'dọn cache'."

        return {
            "instruction": raw,
            "actions": actions,
            "requires_confirmation": any(a.get("risk") in ("medium", "high") for a in actions),
            "note": llm_note,
        }

    async def execute_plan(self, workspace_id: str, actor_id: str, actions: list[dict[str, Any]]) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for act in actions:
            op = act.get("op")
            p = act.get("params") or {}
            if op == "batch_create_profiles":
                count = int(p.get("count", 1))
                country = str(p.get("country", "US")).upper()
                os_fam = str(p.get("os_family", "windows")).lower()
                prefix = str(p.get("prefix", f"{country}_{os_fam}"))
                created_ids: list[str] = []
                existing_total = self.db.count_profiles(workspace_id)
                for i in range(count):
                    name = f"{prefix}_{existing_total + i + 1:03d}"
                    fp = compose_fingerprint(name, os_family=os_fam, country=country)
                    prof = self.db.create_profile(workspace_id, {"name": name, "os_family": os_fam, "fingerprint": fp, "tags": [country, "ai-created"]})
                    created_ids.append(prof["id"])
                results.append({"op": op, "created": len(created_ids), "profile_ids": created_ids})

            elif op == "audit_all_profiles":
                profiles, _ = self.db.list_profiles(workspace_id, limit=500)
                auto_fix = bool(p.get("auto_fix", False))
                audited = []
                for prof in profiles:
                    if auto_fix:
                        res = await self.auditor.auto_fix_profile(prof["id"])
                        audited.append({"id": prof["id"], "name": prof["name"], "trust_score": res["new_audit"]["trust_score"]})
                    else:
                        rep = await self.auditor.audit_profile(prof["id"], with_ai_summary=False)
                        audited.append({"id": prof["id"], "name": prof["name"], "trust_score": rep["trust_score"]})
                results.append({"op": op, "count": len(audited), "profiles": audited})

            elif op == "check_proxy_pool":
                proxies = self.db.list_proxies(workspace_id, include_secret=True)
                items = [
                    {
                        "id": pr["id"],
                        "upstream": {
                            "type": pr["protocol"],
                            "host": pr["host"],
                            "port": pr["port"],
                            "username": pr.get("username", ""),
                            "password": pr.get("password", ""),
                            "kill_switch": True,
                        },
                    }
                    for pr in proxies
                ]
                checks = await self.net_client.check_proxies_batch(items) if items else []
                for chk in checks:
                    st = ("slow" if chk.get("latency_ms", 0) > 800 else "ok") if chk.get("ok") else "dead"
                    self.db.update_proxy_health(chk["id"], status=st, latency_ms=int(chk.get("latency_ms", -1)), ip=chk.get("egress_ip", ""))
                results.append({"op": op, "checked": len(checks), "ok": sum(1 for c in checks if c.get("ok"))})

            elif op == "smart_assign_proxies":
                profiles, _ = self.db.list_profiles(workspace_id, limit=500)
                proxies = [pr for pr in self.db.list_proxies(workspace_id) if pr.get("status") != "dead"]
                assigned = 0
                if proxies:
                    idx = 0
                    for prof in profiles:
                        if prof.get("proxy_id"):
                            continue
                        fp_cc = (prof.get("fingerprint") or {}).get("country", "").upper()
                        same_cc = [pr for pr in proxies if (pr.get("last_country") or "").upper() == fp_cc]
                        chosen = same_cc[idx % len(same_cc)] if same_cc else proxies[idx % len(proxies)]
                        self.db.update_profile(prof["id"], {"proxy_id": chosen["id"]})
                        idx += 1
                        assigned += 1
                results.append({"op": op, "assigned": assigned})

            elif op == "clean_all_caches":
                profiles, _ = self.db.list_profiles(workspace_id, limit=500)
                total_mb = 0.0
                cleaned_count = 0
                for prof in profiles:
                    if prof.get("status") == "running":
                        continue
                    c = clean_profile_cache(self.profiles_root / prof["id"])
                    total_mb += c["removed_mb"]
                    cleaned_count += 1
                results.append({"op": op, "cleaned_profiles": cleaned_count, "freed_mb": round(total_mb, 2)})

            elif op == "cloud_sync_all":
                profiles, _ = self.db.list_profiles(workspace_id, limit=500)
                synced = 0
                for prof in profiles:
                    if prof.get("status") == "running":
                        continue
                    try:
                        self.sync_svc.push_profile(prof, self.profiles_root / prof["id"], actor_id=actor_id)
                        synced += 1
                    except Exception:
                        pass
                results.append({"op": op, "synced_profiles": synced})

        self.db.log_audit(workspace_id, actor_id, "copilot.execute", "workspace", workspace_id, {"results": results})
        return {"executed": len(results), "results": results}
