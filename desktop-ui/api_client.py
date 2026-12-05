"""HTTP client connecting PySide6 Desktop UI to the Core Daemon REST API."""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx


class CoreDaemonClient:
    def __init__(self, base_url: str = "http://127.0.0.1:18420", token: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._daemon_proc: subprocess.Popen[Any] | None = None

    def ensure_running(self, core_main_py: Path, wait_timeout: float = 10.0) -> None:
        if self.is_alive():
            if not self.token:
                self._fetch_bootstrap_token()
            return
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        self._daemon_proc = subprocess.Popen(
            [sys.executable, str(core_main_py)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        deadline = time.monotonic() + wait_timeout
        while time.monotonic() < deadline:
            if self.is_alive():
                if not self.token:
                    self._fetch_bootstrap_token()
                return
            time.sleep(0.2)
        raise RuntimeError("Core Daemon did not start in time on " + self.base_url)

    def stop_owned_daemon(self) -> None:
        if self._daemon_proc and self._daemon_proc.poll() is None:
            self._daemon_proc.terminate()
            try:
                self._daemon_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._daemon_proc.kill()

    def is_alive(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/api/v1/health", timeout=1.0)
            return r.status_code == 200
        except Exception:
            return False

    def _fetch_bootstrap_token(self) -> None:
        r = httpx.get(f"{self.base_url}/api/v1/system/bootstrap-token", timeout=3.0)
        if r.status_code == 200:
            self.token = r.json().get("token", "")

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def request(self, method: str, path: str, json_body: dict[str, Any] | None = None, params: dict[str, Any] | None = None, timeout: float = 30.0) -> Any:
        with httpx.Client(timeout=timeout) as c:
            r = c.request(method, f"{self.base_url}{path}", headers=self._headers(), json=json_body, params=params)
            if r.status_code >= 400:
                detail = r.text
                try:
                    detail = r.json().get("detail", detail)
                except Exception:
                    pass
                raise RuntimeError(f"API {r.status_code}: {detail}")
            return r.json()
