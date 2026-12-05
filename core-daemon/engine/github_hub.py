"""GitHub Kernel & Automation Ecosystem Hub: catalog, live release lookup, and 1-click kernel installer."""
from __future__ import annotations

import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

CURATED_GITHUB_REPOS: list[dict[str, Any]] = [
    {
        "id": "fingerprint-chromium",
        "name": "Fingerprint Chromium (C++ Patched)",
        "repo": "adryfish/fingerprint-chromium",
        "category": "browser_kernel",
        "engine": "chromium",
        "kernel_type": "fingerprint_chromium",
        "install_method": "github_release_zip",
        "asset_match_win64": ["win64", "windows", ".zip"],
        "role": "Lõi Chromium C++ có sẵn binary — chống dấu vân tay Canvas, WebGL/GPU, Audio, Fonts, ClientRects, Hardware, Timezone qua CLI flags mà không cần tự compile.",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "camoufox",
        "name": "Camoufox (Firefox C++ Patched + Juggler)",
        "repo": "daijro/camoufox",
        "category": "browser_kernel",
        "engine": "firefox",
        "kernel_type": "camoufox",
        "install_method": "pip",
        "pip_package": "camoufox[geoip]",
        "role": "Engine thứ 2 (Firefox C++ patched) dùng giao thức Juggler thay CDP, tích hợp BrowserForge tạo fingerprint thiết bị thật.",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "patchright",
        "name": "Patchright (CDP-Stealth Playwright Driver)",
        "repo": "Kaliiiiiiiiii-Vinyzu/patchright",
        "category": "automation_driver",
        "engine": "driver",
        "install_method": "pip",
        "pip_package": "patchright",
        "role": "Driver thay thế Playwright (drop-in) vá lỗi lộ Runtime.enable / CDP context khi gọi tự động qua connect_over_cdp().",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "rebrowser-patches",
        "name": "Rebrowser Patches (Playwright/Puppeteer Stealth)",
        "repo": "rebrowser/rebrowser-patches",
        "category": "automation_driver",
        "engine": "driver",
        "install_method": "npm_or_pip",
        "pip_package": "rebrowser-playwright",
        "role": "Bộ patch cấp giao thức chống lộ dấu vết CDP cho cả Node.js (Puppeteer/Playwright) và Python.",
        "auto_call_ready": True,
        "recommended": False,
    },
    {
        "id": "browserforge",
        "name": "BrowserForge (Real Fingerprint & Header Generator)",
        "repo": "daijro/browserforge",
        "category": "fingerprint_corpus",
        "engine": "library",
        "install_method": "pip",
        "pip_package": "browserforge",
        "role": "Mạng Bayesian sinh bộ fingerprint & HTTP headers đúng phân bố thiết bị thật trên thị trường.",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "browser-use",
        "name": "Browser-Use (AI Agent Browser Framework)",
        "repo": "browser-use/browser-use",
        "category": "ai_agent",
        "engine": "agent",
        "install_method": "pip",
        "pip_package": "browser-use",
        "role": "Framework AI Agent cho phép Gemini/Claude/OpenAI/Ollama gắn trực tiếp vào cdp_url của profile để tự duyệt web & hoàn thành tác vụ.",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "sing-box",
        "name": "Sing-Box (Multi-Protocol Proxy/Tunnel Core)",
        "repo": "SagerNet/sing-box",
        "category": "network_core",
        "engine": "network",
        "install_method": "github_release_zip",
        "asset_match_win64": ["windows-amd64", ".zip"],
        "role": "Bổ sung giao thức VLESS, Reality, WireGuard, Hysteria2, Shadowsocks và TUN mode cạnh Go Net-Daemon.",
        "auto_call_ready": True,
        "recommended": True,
    },
    {
        "id": "playwright-mcp",
        "name": "Playwright MCP (Official Microsoft MCP)",
        "repo": "microsoft/playwright-mcp",
        "category": "ai_agent",
        "engine": "mcp",
        "install_method": "npx",
        "npx_package": "@playwright/mcp@latest",
        "role": "MCP Server điều khiển trang bằng Accessibility Tree chuẩn kết hợp với cdp_url do Core Daemon cấp.",
        "auto_call_ready": True,
        "recommended": False,
    },
]


class GitHubHubService:
    def __init__(self, kernels_root: Path) -> None:
        self.kernels_root = kernels_root
        self.kernels_root.mkdir(parents=True, exist_ok=True)

    def list_catalog(self) -> list[dict[str, Any]]:
        out = []
        for item in CURATED_GITHUB_REPOS:
            entry = dict(item)
            entry["github_url"] = f"https://github.com/{item['repo']}"
            entry["installed_local"] = (self.kernels_root / item["id"]).is_dir()
            out.append(entry)
        return out

    def get_catalog_item(self, item_id: str) -> dict[str, Any] | None:
        for item in CURATED_GITHUB_REPOS:
            if item["id"] == item_id:
                return dict(item)
        return None

    async def fetch_latest_release(self, item_id: str, timeout: float = 12.0) -> dict[str, Any]:
        item = self.get_catalog_item(item_id)
        if not item:
            raise ValueError(f"Unknown GitHub catalog item: {item_id}")
        url = f"https://api.github.com/repos/{item['repo']}/releases/latest"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "AI-AntiDetect-OS/2.0"}
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as c:
            r = await c.get(url, headers=headers)
            if r.status_code != 200:
                raise RuntimeError(f"GitHub API HTTP {r.status_code}: {r.text[:200]}")
            data = r.json()
        assets = [
            {
                "name": a.get("name", ""),
                "size_mb": round(int(a.get("size", 0)) / (1024 * 1024), 2),
                "download_url": a.get("browser_download_url", ""),
            }
            for a in data.get("assets", [])
        ]
        recommended_asset = self._pick_win64_asset(item, assets)
        return {
            "id": item_id,
            "repo": item["repo"],
            "tag_name": data.get("tag_name", ""),
            "published_at": data.get("published_at", ""),
            "html_url": data.get("html_url", ""),
            "recommended_asset": recommended_asset,
            "assets_count": len(assets),
            "assets": assets[:12],
        }

    @staticmethod
    def _pick_win64_asset(item: dict[str, Any], assets: list[dict[str, Any]]) -> dict[str, Any] | None:
        tokens = item.get("asset_match_win64") or ["win", ".zip"]
        for a in assets:
            low = a["name"].lower()
            if low.endswith(".zip") and any(t in low for t in ("win64", "windows-amd64", "win_x64", "windows")):
                return a
        for a in assets:
            low = a["name"].lower()
            if all(t in low for t in tokens):
                return a
        return assets[0] if assets else None

    async def install_github_kernel(self, item_id: str, download_url: str = "", tag_name: str = "") -> dict[str, Any]:
        """Downloads and unpacks a pre-built C++ patched kernel (e.g. fingerprint-chromium) into data/kernels/."""
        item = self.get_catalog_item(item_id)
        if not item:
            raise ValueError(f"Unknown catalog item: {item_id}")
        if item.get("install_method") != "github_release_zip":
            raise ValueError(f"Item '{item_id}' uses '{item.get('install_method')}' installation instead of zip release")

        if not download_url:
            rel = await self.fetch_latest_release(item_id)
            tag_name = rel.get("tag_name", "latest")
            asset = rel.get("recommended_asset")
            if not asset or not asset.get("download_url"):
                raise RuntimeError(f"No suitable Windows x64 zip asset found for {item['repo']}")
            download_url = asset["download_url"]

        target_dir = self.kernels_root / item_id
        tmp_zip = self.kernels_root / f".{item_id}_download.zip"
        try:
            async with httpx.AsyncClient(timeout=300.0, follow_redirects=True) as c:
                async with c.stream("GET", download_url, headers={"User-Agent": "AI-AntiDetect-OS/2.0"}) as r:
                    r.raise_for_status()
                    with tmp_zip.open("wb") as f:
                        async for chunk in r.aiter_bytes(chunk_size=1024 * 256):
                            f.write(chunk)

            if target_dir.exists():
                shutil.rmtree(target_dir, ignore_errors=True)
            target_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                zf.extractall(target_dir)
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)

        # Locate chrome.exe (or sing-box.exe) inside extracted tree and write ad_patch_manifest.json next to it
        exe_found = next(target_dir.rglob("chrome.exe"), None) or next(target_dir.rglob("sing-box.exe"), None)
        manifest_dir = exe_found.parent if exe_found else target_dir
        manifest = {
            "name": f"{item['name']} ({tag_name or 'latest'})",
            "engine": item.get("engine", "chromium"),
            "kernel_type": item.get("kernel_type", item_id),
            "version": (tag_name or "").lstrip("v") or "latest",
            "source_repo": item["repo"],
            "installed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "patches": [
                "canvas_native_cpp",
                "webgl_gpu_native_cpp",
                "audio_native_cpp",
                "clientrects_native_cpp",
                "fonts_native_cpp",
                "hardware_memory_native_cpp",
                "timezone_lang_native_cpp",
                "brand_uach_native_cpp",
            ] if item.get("kernel_type") == "fingerprint_chromium" else [item_id],
        }
        (manifest_dir / "ad_patch_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return {
            "id": item_id,
            "installed_dir": str(target_dir),
            "exe_path": str(exe_found) if exe_found else "",
            "manifest": manifest,
        }
