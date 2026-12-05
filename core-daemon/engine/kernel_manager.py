"""Multi-version Browser Kernel Manager (supports stock CfT fallback & custom C++ patched Chromium kernels)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def detect_chromium_version(exe_path: Path) -> str:
    parent = exe_path.parent
    for manifest in sorted(parent.glob("*.manifest")):
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\.manifest$", manifest.name)
        if m:
            return m.group(1)
    return "158.0.0.0"


class KernelManager:
    def __init__(self, kernels_root: Path, default_exe: str = "") -> None:
        self.kernels_root = kernels_root
        self.default_exe = default_exe
        self.kernels_root.mkdir(parents=True, exist_ok=True)

    def list_kernels(self) -> list[dict[str, Any]]:
        kernels: list[dict[str, Any]] = []
        if self.default_exe and Path(self.default_exe).is_file():
            exe = Path(self.default_exe)
            patch_meta = exe.parent / "ad_patch_manifest.json"
            patched = patch_meta.is_file()
            meta = json.loads(patch_meta.read_text(encoding="utf-8")) if patched else {}
            kernels.append({
                "id": "default",
                "name": meta.get("name") or ("Patched Chromium" if patched else "Bundled Chromium CfT (Stock)"),
                "engine": meta.get("engine", "chromium"),
                "kernel_type": meta.get("kernel_type") or ("ad_custom_patched" if patched else "stock_cft"),
                "version": meta.get("version") or detect_chromium_version(exe),
                "exe_path": str(exe),
                "is_patched": patched,
                "patches": meta.get("patches", []),
            })

        for sub in sorted(self.kernels_root.iterdir()):
            if not sub.is_dir():
                continue
            exe = sub / "chrome.exe"
            if not exe.is_file():
                exe = sub / "chrome-win64" / "chrome.exe"
            if not exe.is_file():
                exe = next(sub.rglob("chrome.exe"), Path(""))
            if not exe or not exe.is_file():
                continue
            patch_meta = exe.parent / "ad_patch_manifest.json"
            patched = patch_meta.is_file()
            meta = json.loads(patch_meta.read_text(encoding="utf-8")) if patched else {}
            kernels.append({
                "id": sub.name,
                "name": meta.get("name") or sub.name,
                "engine": meta.get("engine", "chromium"),
                "kernel_type": meta.get("kernel_type") or ("ad_custom_patched" if patched else "stock_cft"),
                "version": meta.get("version") or detect_chromium_version(exe),
                "exe_path": str(exe),
                "is_patched": patched,
                "patches": meta.get("patches", []),
            })
        return kernels

    def resolve_kernel(self, kernel_id: str = "default") -> dict[str, Any]:
        kernels = self.list_kernels()
        for k in kernels:
            if k["id"] == kernel_id:
                return k
        if kernels:
            return kernels[0]
        raise RuntimeError("No Chromium kernel found. Place a kernel in data/kernels/ or next to the workspace.")
