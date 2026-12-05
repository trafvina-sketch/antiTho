"""Reusable Python Auto-Caller SDK for AI-Native Anti-Detect Browser OS v2.0."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

import httpx


class AntiDetectClient:
    """Drop-in client for Playwright, Patchright, Browser-Use, n8n, and custom automation scripts."""

    def __init__(self, base_url: str = "http://127.0.0.1:18420", api_token: str = "", timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self._client = httpx.Client(timeout=timeout)
        if not self.api_token:
            try:
                r = self._client.get(f"{self.base_url}/api/v1/system/bootstrap-token")
                if r.status_code == 200:
                    self.api_token = r.json().get("token", "")
            except Exception:
                pass

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_token}"} if self.api_token else {}

    def _req(self, method: str, path: str, json_body: dict[str, Any] | None = None, params: dict[str, Any] | None = None) -> Any:
        r = self._client.request(method, f"{self.base_url}{path}", headers=self._headers(), json=json_body, params=params)
        r.raise_for_status()
        return r.json()

    def list_profiles(self, search: str = "", tag: str = "") -> list[dict[str, Any]]:
        return self._req("GET", "/api/v1/profiles", params={"search": search, "tag": tag}).get("profiles", [])

    def create_profile(self, name: str, os_family: str = "windows", country: str = "US", kernel_id: str = "default", proxy_id: str | None = None, tags: list[str] | None = None) -> dict[str, Any]:
        return self._req("POST", "/api/v1/profiles", json_body={
            "name": name, "os_family": os_family, "country": country,
            "kernel_id": kernel_id, "proxy_id": proxy_id, "tags": tags or [],
        })

    def audit_profile(self, profile_id: str) -> dict[str, Any]:
        return self._req("POST", f"/api/v1/ai/audit/{profile_id}")

    def autofix_profile(self, profile_id: str) -> dict[str, Any]:
        return self._req("POST", f"/api/v1/ai/autofix/{profile_id}")

    def start_profile(self, profile_id: str, enable_cdp: bool = True, start_url: str = "about:blank", headless: bool = False, skip_proxy_check: bool = False) -> dict[str, Any]:
        info = self._req("POST", f"/api/v1/profiles/{profile_id}/start", json_body={
            "enable_cdp": enable_cdp, "start_url": start_url, "headless": headless, "skip_proxy_check": skip_proxy_check,
        })
        if info.get("cdp_port"):
            info["cdp_url"] = f"http://127.0.0.1:{info['cdp_port']}"
        return info

    def stop_profile(self, profile_id: str, auto_clean_cache: bool = True) -> dict[str, Any]:
        return self._req("POST", f"/api/v1/profiles/{profile_id}/stop", json_body={"auto_clean_cache": auto_clean_cache})

    def toggle_kill_switch(self, profile_id: str, blocked: bool) -> dict[str, Any]:
        return self._req("POST", f"/api/v1/profiles/{profile_id}/kill-switch", json_body={"blocked": blocked})

    @contextmanager
    def profile_session(self, profile_id: str, enable_cdp: bool = True, start_url: str = "about:blank", auto_clean_cache: bool = True) -> Iterator[dict[str, Any]]:
        sess = self.start_profile(profile_id, enable_cdp=enable_cdp, start_url=start_url)
        try:
            yield sess
        finally:
            self.stop_profile(profile_id, auto_clean_cache=auto_clean_cache)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AntiDetectClient:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
