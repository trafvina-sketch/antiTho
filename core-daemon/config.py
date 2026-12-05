"""Central configuration for AI-Native Anti-Detect Browser OS."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

CORE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CORE_DIR.parent
WORKSPACE_PARENT = PROJECT_ROOT.parent  # D:\Anti-Detect-Chromium-v1.0.0


def default_data_dir() -> Path:
    env = os.environ.get("AI_ANTIDETECT_DATA_DIR", "").strip()
    if env:
        return Path(env).resolve()
    return PROJECT_ROOT / "data"


def discover_default_chromium() -> str:
    candidates = [
        os.environ.get("AI_ANTIDETECT_CHROMIUM_EXE", ""),
        str(PROJECT_ROOT / "kernels" / "active" / "chrome.exe"),
        str(WORKSPACE_PARENT / "chromium" / "chrome-win64" / "chrome.exe"),
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return ""


def discover_net_daemon() -> str:
    candidates = [
        os.environ.get("AI_ANTIDETECT_NETDAEMON_EXE", ""),
        str(PROJECT_ROOT / "net-daemon" / "netdaemon.exe"),
        str(PROJECT_ROOT / "net-daemon" / "netdaemon"),
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c).resolve())
    return ""


@dataclass
class AppConfig:
    data_dir: Path = field(default_factory=default_data_dir)
    api_host: str = "127.0.0.1"
    api_port: int = int(os.environ.get("AI_ANTIDETECT_API_PORT", "18420"))
    net_daemon_host: str = "127.0.0.1"
    net_daemon_port: int = int(os.environ.get("AI_ANTIDETECT_NET_PORT", "18421"))
    net_daemon_token: str = os.environ.get("AI_ANTIDETECT_NET_TOKEN", "local-net-secret")
    default_chromium_exe: str = field(default_factory=discover_default_chromium)
    net_daemon_exe: str = field(default_factory=discover_net_daemon)
    geoip_mmdb_path: str = os.environ.get("AI_ANTIDETECT_GEOIP_MMDB", "")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "antidetect_os.db"

    @property
    def profiles_root(self) -> Path:
        return self.data_dir / "profiles"

    @property
    def kernels_root(self) -> Path:
        return self.data_dir / "kernels"

    @property
    def sync_staging_root(self) -> Path:
        return self.data_dir / "sync_staging"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.profiles_root, self.kernels_root, self.sync_staging_root):
            d.mkdir(parents=True, exist_ok=True)
