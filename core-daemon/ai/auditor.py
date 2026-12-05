"""AI Leak & Coherence Auditor: computes Trust Score (0-100), explains issues, and performs 1-Click Auto-Fix."""
from __future__ import annotations

import platform
from typing import Any

from ai.llm_router import HybridLLMRouter
from engine.fingerprint_corpus import (
    COUNTRY_LOCALE_TZ,
    canonical_accept_language,
    compose_fingerprint,
    deterministic_seed_pack,
    validate_coherence,
)
from engine.kernel_manager import KernelManager
from storage.db import Database


def _host_os_family() -> str:
    s = platform.system().lower()
    if "windows" in s:
        return "windows"
    if "darwin" in s:
        return "macos"
    return "linux"


class ProfileAuditor:
    def __init__(self, db: Database, kernels: KernelManager, llm: HybridLLMRouter) -> None:
        self.db = db
        self.kernels = kernels
        self.llm = llm

    async def audit_profile(self, profile_id: str, with_ai_summary: bool = False) -> dict[str, Any]:
        profile = self.db.get_profile(profile_id)
        if not profile:
            raise ValueError(f"Profile not found: {profile_id}")

        fp = dict(profile.get("fingerprint") or {})
        try:
            kernel = self.kernels.resolve_kernel(profile.get("kernel_id", "default"))
        except Exception:
            kernel = {"id": "missing", "is_patched": False, "version": "158.0.8127.88"}

        issues = validate_coherence(fp, host_os=_host_os_family(), kernel_is_patched=bool(kernel.get("is_patched")))

        # Proxy & Geo coherence checks
        proxy = self.db.get_proxy(profile["proxy_id"]) if profile.get("proxy_id") else None
        if not proxy:
            issues.append({
                "code": "no_proxy_assigned",
                "severity": "medium",
                "message": "Profile chưa được gán Proxy (đang đi trực tiếp qua IP máy thật).",
                "fix": "assign_proxy",
            })
        else:
            if proxy.get("status") == "dead":
                issues.append({
                    "code": "proxy_dead",
                    "severity": "high",
                    "message": f"Proxy {proxy['host']}:{proxy['port']} đang chết — Fail-closed sẽ chặn mở profile.",
                    "fix": "replace_proxy",
                })
            elif proxy.get("last_latency_ms", -1) > 800:
                issues.append({
                    "code": "proxy_high_rtt",
                    "severity": "low",
                    "message": f"Proxy RTT cao ({proxy['last_latency_ms']} ms) — dễ gây cảnh báo middleman latency.",
                    "fix": "replace_proxy",
                })
            if proxy.get("last_country") and fp.get("country") and proxy["last_country"].upper() != fp["country"].upper():
                issues.append({
                    "code": "proxy_country_vs_fp_country",
                    "severity": "high",
                    "message": f"Quốc gia Proxy ({proxy['last_country']}) lệch với quốc gia Fingerprint ({fp['country']}).",
                    "fix": "sync_geo",
                })
            if proxy.get("last_timezone") and fp.get("timezone") and proxy["last_timezone"] != fp["timezone"]:
                issues.append({
                    "code": "proxy_tz_vs_fp_tz",
                    "severity": "high",
                    "message": f"Timezone Proxy ({proxy['last_timezone']}) lệch với Timezone Fingerprint ({fp['timezone']}).",
                    "fix": "sync_geo",
                })

        # Scoring: start at 100, deduct by severity
        penalties = {"high": 22, "medium": 12, "low": 5}
        score = max(0, 100 - sum(penalties.get(i["severity"], 5) for i in issues))
        grade = "A+" if score >= 92 else "A" if score >= 82 else "B" if score >= 68 else "C" if score >= 50 else "D"

        ai_summary = ""
        if with_ai_summary and issues:
            issue_lines = "\n".join(f"- [{i['severity'].upper()}] {i['code']}: {i['message']}" for i in issues)
            resp = await self.llm.complete(
                workspace_id=profile["workspace_id"],
                profile_id=profile_id,
                task_type="lightweight",
                strict_offline_override=bool(profile.get("strict_offline_ai")),
                system_prompt="Bạn là chuyên gia kiểm định Anti-Detect Browser. Tóm tắt ngắn gọn 3 gạch đầu dòng tiếng Việt cách khắc phục tối ưu.",
                prompt=f"Profile '{profile['name']}' đạt Trust Score {score}/100 ({grade}). Các lỗi phát hiện:\n{issue_lines}",
            )
            ai_summary = resp.get("text") or ""

        if not ai_summary:
            if not issues:
                ai_summary = "Môi trường nhất quán hoàn hảo. Sẵn sàng vận hành an toàn."
            else:
                top = [i["message"] for i in issues[:3]]
                ai_summary = "Cần lưu ý: " + " | ".join(top)

        report = {
            "profile_id": profile_id,
            "trust_score": score,
            "grade": grade,
            "kernel_id": kernel.get("id"),
            "kernel_patched": bool(kernel.get("is_patched")),
            "issues": issues,
            "auto_fixable_count": sum(1 for i in issues if i.get("fix") not in ("build_patched_kernel_via_ci", "replace_proxy", "assign_proxy")),
            "summary": ai_summary,
        }
        self.db.update_profile(profile_id, {"trust_score": score, "last_audit": report})
        return report

    async def auto_fix_profile(self, profile_id: str) -> dict[str, Any]:
        """Performs deterministic 1-Click Auto-Fix on repairable coherence issues, then re-audits."""
        profile = self.db.get_profile(profile_id)
        if not profile:
            raise ValueError(f"Profile not found: {profile_id}")

        try:
            kernel = self.kernels.resolve_kernel(profile.get("kernel_id", "default"))
        except Exception:
            kernel = {"id": "default", "is_patched": False, "version": "158.0.8127.88"}

        fp = dict(profile.get("fingerprint") or {})
        proxy = self.db.get_proxy(profile["proxy_id"]) if profile.get("proxy_id") else None
        actions: list[str] = []

        target_os = profile.get("os_family", "windows")
        if not kernel.get("is_patched") and target_os != _host_os_family():
            target_os = _host_os_family()
            actions.append(f"Đồng bộ OS family về '{target_os}' khớp máy chủ do kernel hiện tại chưa patch C++")

        country = (proxy.get("last_country") if proxy and proxy.get("last_country") else fp.get("country") or "US").upper()
        version = kernel.get("version") or "158.0.8127.88"

        # Rebuild cleanly from real-device corpus while preserving profile's deterministic seed
        rebuilt = compose_fingerprint(
            seed_name=profile["name"],
            os_family=target_os,
            country=country,
            chrome_full_version=version,
        )
        if proxy and proxy.get("last_timezone"):
            rebuilt["timezone"] = proxy["last_timezone"]
            loc = COUNTRY_LOCALE_TZ.get(country, ("en-US", proxy["last_timezone"]))[0]
            rebuilt["locale"] = loc
            rebuilt["accept_language"] = canonical_accept_language(loc)
            if proxy.get("last_ip"):
                rebuilt["webrtc"]["public_ip"] = proxy["last_ip"]
            actions.append(f"Đồng bộ Region/Timezone/Locale theo Proxy ({country} / {proxy['last_timezone']})")
        else:
            actions.append(f"Chuẩn hóa lại Real-Device Fingerprint ({rebuilt['corpus_device_id']}) & Accept-Language")

        rebuilt["native_seeds"] = fp.get("native_seeds") or deterministic_seed_pack(profile["name"])
        self.db.update_profile(profile_id, {"os_family": target_os, "fingerprint": rebuilt})
        new_report = await self.audit_profile(profile_id, with_ai_summary=False)
        return {"profile_id": profile_id, "actions_applied": actions, "new_audit": new_report}
