"""AI Resource & Concurrency Scheduler: prevents RAM/CPU exhaustion when running many Chromium profiles."""
from __future__ import annotations

from typing import Any

import psutil


class ResourceScheduler:
    """Monitors host CPU/RAM and computes safe concurrent profile launch capacity."""

    def __init__(self, est_mb_per_profile: int = 480, reserve_ram_gb: float = 2.5) -> None:
        self.est_mb_per_profile = est_mb_per_profile
        self.reserve_ram_gb = reserve_ram_gb

    def snapshot(self, running_profiles: int = 0) -> dict[str, Any]:
        vm = psutil.virtual_memory()
        cpu_pct = psutil.cpu_percent(interval=0.05)
        avail_gb = round(vm.available / (1024 ** 3), 2)
        total_gb = round(vm.total / (1024 ** 3), 2)
        usable_mb = max(0.0, (avail_gb - self.reserve_ram_gb) * 1024)
        extra_slots = int(usable_mb // self.est_mb_per_profile)
        recommended_max = max(1, running_profiles + extra_slots)
        status = "healthy"
        if avail_gb < self.reserve_ram_gb or cpu_pct > 90:
            status = "constrained"
        elif avail_gb < self.reserve_ram_gb + 1.5 or cpu_pct > 75:
            status = "warning"
        return {
            "status": status,
            "cpu_percent": cpu_pct,
            "ram_total_gb": total_gb,
            "ram_available_gb": avail_gb,
            "ram_used_percent": vm.percent,
            "running_profiles": running_profiles,
            "safe_additional_profiles": extra_slots,
            "recommended_max_concurrent": recommended_max,
        }

    def can_launch(self, running_profiles: int, force: bool = False) -> tuple[bool, str]:
        if force:
            return True, "forced"
        snap = self.snapshot(running_profiles)
        if snap["ram_available_gb"] < 1.2:
            return False, f"RAM trống quá thấp ({snap['ram_available_gb']} GB). Hãy đóng bớt profile trước khi mở thêm."
        return True, "ok"
