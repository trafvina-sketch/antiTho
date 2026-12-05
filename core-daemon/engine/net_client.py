"""Async client and lifecycle manager for the single-process Go Multiplexed Net-Daemon."""
from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any

import httpx


class NetDaemonClient:
    def __init__(self, exe_path: str, host: str = "127.0.0.1", port: int = 18421, token: str = "") -> None:
        self.exe_path = exe_path
        self.host = host
        self.port = port
        self.token = token
        self.base_url = f"http://{host}:{port}"
        self._proc: subprocess.Popen[str] | None = None

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def start(self, wait_timeout: float = 5.0) -> None:
        if self._proc and self._proc.poll() is None:
            return
        if not self.exe_path or not Path(self.exe_path).is_file():
            raise FileNotFoundError(f"Go net-daemon binary not found at: {self.exe_path}")
        flags = 0
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            flags |= subprocess.CREATE_NO_WINDOW
        cmd = [self.exe_path, "-listen", f"{self.host}:{self.port}"]
        if self.token:
            cmd.extend(["-token", self.token])
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            creationflags=flags,
        )
        deadline = time.monotonic() + wait_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"net-daemon exited early with rc={self._proc.returncode}")
            try:
                r = httpx.get(f"{self.base_url}/health", headers=self._headers(), timeout=0.5)
                if r.status_code == 200:
                    return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("net-daemon did not become ready in time")

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    async def health(self) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=3.0) as c:
            r = await c.get(f"{self.base_url}/health", headers=self._headers())
            r.raise_for_status()
            return r.json()

    async def list_routes(self) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=3.0) as c:
            r = await c.get(f"{self.base_url}/routes", headers=self._headers())
            r.raise_for_status()
            return r.json().get("routes", [])

    async def create_route(self, profile_id: str, upstream: dict[str, Any]) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=5.0) as c:
            r = await c.post(
                f"{self.base_url}/routes",
                headers=self._headers(),
                json={"profile_id": profile_id, "upstream": upstream},
            )
            r.raise_for_status()
            return r.json()

    async def update_route(self, profile_id: str, upstream: dict[str, Any] | None = None, blocked: bool | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if upstream is not None:
            body["upstream"] = upstream
        if blocked is not None:
            body["blocked"] = blocked
        async with httpx.AsyncClient(timeout=5.0) as c:
            r = await c.patch(f"{self.base_url}/routes/{profile_id}", headers=self._headers(), json=body)
            r.raise_for_status()
            return r.json()

    async def delete_route(self, profile_id: str) -> None:
        async with httpx.AsyncClient(timeout=3.0) as c:
            r = await c.delete(f"{self.base_url}/routes/{profile_id}", headers=self._headers())
            if r.status_code not in (200, 404):
                r.raise_for_status()

    async def check_proxies_batch(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=25.0) as c:
            r = await c.post(f"{self.base_url}/check", headers=self._headers(), json={"items": items})
            r.raise_for_status()
            return r.json().get("results", [])
