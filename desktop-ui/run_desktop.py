"""Entry point for the Commercial PySide6 Desktop UI (auto-boots Core Daemon + Go Net-Daemon)."""
from __future__ import annotations

import sys
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = UI_DIR.parent
if str(UI_DIR) not in sys.path:
    sys.path.insert(0, str(UI_DIR))

from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from api_client import CoreDaemonClient  # noqa: E402
from main_window import MainWindow  # noqa: E402


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("AI-Native Anti-Detect Browser OS")
    app.setApplicationVersion("2.0.0")

    client = CoreDaemonClient()
    core_main = PROJECT_ROOT / "core-daemon" / "main.py"
    try:
        client.ensure_running(core_main)
    except Exception as exc:
        QMessageBox.critical(None, "Lỗi khởi động Core Daemon", str(exc))
        return 1

    win = MainWindow(client, PROJECT_ROOT)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
