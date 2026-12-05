"""Core Daemon entry point — launches FastAPI REST + Built-in MCP Server + Go Multiplexed Net-Daemon."""
from __future__ import annotations

import sys
from pathlib import Path

CORE_DIR = Path(__file__).resolve().parent
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

import uvicorn  # noqa: E402

from api.app import create_app  # noqa: E402
from config import AppConfig  # noqa: E402


def main() -> None:
    cfg = AppConfig()
    app = create_app(cfg, auto_start_net_daemon=True)
    uvicorn.run(app, host=cfg.api_host, port=cfg.api_port, log_level="info")


if __name__ == "__main__":
    main()
