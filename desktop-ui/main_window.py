"""Commercial SaaS PySide6 Desktop UI for AI-Native Anti-Detect Browser OS v2.0."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from api_client import CoreDaemonClient
from theme import SAAS_DARK_QSS


class WorkerSignals(QObject):
    done = Signal(object)
    error = Signal(str)


class AsyncTask(QRunnable):
    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self.fn = fn
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            res = self.fn()
            try:
                self.signals.done.emit(res)
            except RuntimeError:
                pass
        except Exception as exc:
            try:
                self.signals.error.emit(str(exc))
            except RuntimeError:
                pass


def _style_table(table: QTableWidget) -> None:
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(38)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)


def _make_kpi_card(obj_name: str, label: str, value: str, hint: str) -> tuple[QFrame, QLabel, QLabel]:
    card = QFrame()
    card.setObjectName(obj_name)
    lay = QVBoxLayout(card)
    lay.setContentsMargins(14, 12, 14, 12)
    lay.setSpacing(3)
    lbl = QLabel(label.upper())
    lbl.setObjectName("kpiLabel")
    val = QLabel(value)
    val.setObjectName("kpiValue")
    h = QLabel(hint)
    h.setObjectName("kpiHint")
    lay.addWidget(lbl)
    lay.addWidget(val)
    lay.addWidget(h)
    return card, val, h


class NewProfileDialog(QDialog):
    def __init__(self, proxies: list[dict[str, Any]], kernels: list[dict[str, Any]], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Tạo Profile Mới — Real-Device Fingerprint Corpus")
        self.setMinimumWidth(460)
        self.setStyleSheet(SAAS_DARK_QSS)
        form = QFormLayout(self)
        form.setContentsMargins(18, 18, 18, 18)
        form.setSpacing(10)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("VD: US_Shop_001")
        self.os_combo = QComboBox()
        self.os_combo.addItems(["windows", "macos", "linux"])
        self.country_combo = QComboBox()
        self.country_combo.addItems(["US", "GB", "VN", "JP", "DE", "FR", "SG", "CA", "AU", "KR"])
        self.proxy_combo = QComboBox()
        self.proxy_combo.addItem("(Không dùng Proxy / Direct)", "")
        for pr in proxies:
            self.proxy_combo.addItem(f"[{pr['status'].upper()}] {pr['protocol']}://{pr['host']}:{pr['port']} ({pr.get('last_country') or '?'})", pr["id"])
        self.kernel_combo = QComboBox()
        for k in kernels:
            tag = f"C++ {k.get('kernel_type', 'PATCHED')}" if k["is_patched"] else "Stock CfT"
            self.kernel_combo.addItem(f"{k['name']} ({k['version']} · {tag})", k["id"])
        self.tags_edit = QLineEdit()
        self.tags_edit.setPlaceholderText("VD: ecom, vip, us")
        self.offline_chk = QCheckBox("Strict Offline AI Mode (chặn Cloud LLM trên profile này)")

        form.addRow("Tên Profile:", self.name_edit)
        form.addRow("Hệ điều hành:", self.os_combo)
        form.addRow("Quốc gia:", self.country_combo)
        form.addRow("Proxy:", self.proxy_combo)
        form.addRow("Browser Kernel:", self.kernel_combo)
        form.addRow("Tags:", self.tags_edit)
        form.addRow("", self.offline_chk)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        form.addRow(btns)

    def payload(self) -> dict[str, Any]:
        tags = [t.strip() for t in self.tags_edit.text().split(",") if t.strip()]
        return {
            "name": self.name_edit.text().strip(),
            "os_family": self.os_combo.currentText(),
            "country": self.country_combo.currentText(),
            "proxy_id": self.proxy_combo.currentData() or None,
            "kernel_id": self.kernel_combo.currentData() or "default",
            "tags": tags,
            "strict_offline_ai": self.offline_chk.isChecked(),
        }


PAGE_META = [
    ("Profiles", "Quản lý hồ sơ trình duyệt cô lập, kiểm định dấu vân tay & Cloud Delta Sync"),
    ("Proxy Pool", "Go Multiplexed Net-Daemon (1 tiến trình cho hàng trăm profile + Kill-Switch)"),
    ("AI Ops Copilot", "Điều phối hàng loạt bằng tiếng Việt/Anh (Ctrl+K) & Theo dõi chi phí Token"),
    ("GitHub Kernel Hub", "Cài lõi C++ Patched chuẩn chống dấu vân tay & thư viện Auto-Call từ GitHub"),
    ("Auto-Call SDK & MCP", "Mã gọi tự động Patchright / Browser-Use / Playwright / MCP + Cấu hình PII Privacy"),
    ("SaaS Team & License", "Quản trị thành viên RBAC, mã License ký số & danh sách Kernel đã cài"),
]


class MainWindow(QMainWindow):
    def __init__(self, client: CoreDaemonClient, project_root: Path, auto_refresh: bool = True) -> None:
        super().__init__()
        self.client = client
        self.project_root = project_root
        self._tasks: set[AsyncTask] = set()
        self._profiles: list[dict[str, Any]] = []
        self._proxies: list[dict[str, Any]] = []
        self._kernels: list[dict[str, Any]] = []
        self._github_repos: list[dict[str, Any]] = []
        self._pending_plan: list[dict[str, Any]] = []

        self.setWindowTitle("AI-Native Anti-Detect Browser OS v2.0 — Commercial Edition")
        self.resize(1340, 820)
        self.setStyleSheet(SAAS_DARK_QSS)

        central = QWidget()
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # ===== 1. Left Navigation Sidebar =====
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(252)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(14, 18, 14, 14)
        sb_lay.setSpacing(8)

        # Brand Header
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo = QLabel("AD")
        logo.setObjectName("brandLogo")
        logo.setFixedSize(36, 36)
        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(1)
        bt = QLabel("AntiDetect OS")
        bt.setObjectName("brandTitle")
        bs = QLabel("v2.0 · AI Commercial")
        bs.setObjectName("brandSub")
        brand_txt.addWidget(bt)
        brand_txt.addWidget(bs)
        brand_row.addWidget(logo)
        brand_row.addLayout(brand_txt)
        sb_lay.addLayout(brand_row)

        self.lic_badge = QLabel("ENTERPRISE · 2000 slots")
        self.lic_badge.setObjectName("licensePill")
        sb_lay.addWidget(self.lic_badge)
        sb_lay.addSpacing(8)

        # Nav Buttons
        self._nav_buttons: list[QPushButton] = []
        nav_labels = [
            "  Profiles",
            "  Proxy Pool",
            "  AI Ops Copilot",
            "  GitHub Kernel Hub",
            "  Auto-Call SDK && MCP",
            "  SaaS Team && License",
        ]
        for idx, text in enumerate(nav_labels):
            btn = QPushButton(text)
            btn.setProperty("nav", True)
            btn.setProperty("active", idx == 0)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_page(i))
            sb_lay.addWidget(btn)
            self._nav_buttons.append(btn)

        sb_lay.addStretch()

        # Sidebar Live Resource Card
        res_card = QFrame()
        res_card.setObjectName("resourceCard")
        rc_lay = QVBoxLayout(res_card)
        rc_lay.setContentsMargins(12, 10, 12, 10)
        rc_lay.setSpacing(6)
        rc_title = QLabel("HOST TELEMETRY")
        rc_title.setObjectName("kpiLabel")
        self.cpu_label = QLabel("CPU: --%")
        self.cpu_label.setStyleSheet("font-size: 11.5px; color: #cbd5e1;")
        self.cpu_bar = QProgressBar()
        self.cpu_bar.setRange(0, 100)
        self.ram_label = QLabel("RAM trống: -- GB")
        self.ram_label.setStyleSheet("font-size: 11.5px; color: #cbd5e1;")
        self.ram_bar = QProgressBar()
        self.ram_bar.setObjectName("ramBar")
        self.ram_bar.setRange(0, 100)
        self.run_hint = QLabel("Đang chạy: 0 · An toàn +0")
        self.run_hint.setObjectName("kpiHint")
        for w in (rc_title, self.cpu_label, self.cpu_bar, self.ram_label, self.ram_bar, self.run_hint):
            rc_lay.addWidget(w)
        sb_lay.addWidget(res_card)
        shell.addWidget(sidebar)

        # ===== 2. Right Workspace Area =====
        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        # Top Header Bar
        header = QFrame()
        header.setObjectName("topHeader")
        header.setFixedHeight(66)
        h_lay = QHBoxLayout(header)
        h_lay.setContentsMargins(20, 10, 20, 10)
        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self.page_title = QLabel(PAGE_META[0][0])
        self.page_title.setObjectName("pageTitle")
        self.page_subtitle = QLabel(PAGE_META[0][1])
        self.page_subtitle.setObjectName("pageSubtitle")
        title_col.addWidget(self.page_title)
        title_col.addWidget(self.page_subtitle)
        h_lay.addLayout(title_col)
        h_lay.addStretch()

        btn_cmd = QPushButton("  AI Ops Command...   Ctrl+K")
        btn_cmd.setObjectName("cmdPill")
        btn_cmd.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_cmd.clicked.connect(self._focus_copilot)
        btn_sync_all = QPushButton("Làm mới")
        btn_sync_all.clicked.connect(self._refresh_all)
        h_lay.addWidget(btn_cmd)
        h_lay.addWidget(btn_sync_all)
        right_lay.addWidget(header)

        # Body Stacked Pages + Bottom Console
        body = QWidget()
        body_lay = QVBoxLayout(body)
        body_lay.setContentsMargins(20, 16, 20, 14)
        body_lay.setSpacing(12)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_profiles_page())
        self.stack.addWidget(self._build_proxies_page())
        self.stack.addWidget(self._build_copilot_page())
        self.stack.addWidget(self._build_github_hub_page())
        self.stack.addWidget(self._build_autocall_mcp_page())
        self.stack.addWidget(self._build_saas_page())
        body_lay.addWidget(self.stack, 1)

        self.log_box = QPlainTextEdit()
        self.log_box.setObjectName("logConsole")
        self.log_box.setReadOnly(True)
        self.log_box.setFixedHeight(86)
        self.log_box.setPlaceholderText("System telemetry & execution log...")
        body_lay.addWidget(self.log_box)
        right_lay.addWidget(body, 1)
        shell.addWidget(right, 1)

        QShortcut(QKeySequence("Ctrl+K"), self).activated.connect(self._focus_copilot)

        self._timer = QTimer(self)
        self._timer.setInterval(8000)
        self._timer.timeout.connect(self._refresh_resources)
        if auto_refresh:
            self._timer.start()
            self._refresh_all()

    def _switch_page(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        self.page_title.setText(PAGE_META[idx][0])
        self.page_subtitle.setText(PAGE_META[idx][1])
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == idx)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if idx == 4:
            self._refresh_autocall_snippets()

    def _run_bg(self, fn: Callable[[], Any], on_done: Callable[[Any], None], label: str = "") -> None:
        task = AsyncTask(fn)
        self._tasks.add(task)

        def _done(res: Any) -> None:
            self._tasks.discard(task)
            on_done(res)

        def _err(msg: str) -> None:
            self._tasks.discard(task)
            self.log(f"[ERROR] {label}: {msg}")

        task.signals.done.connect(_done)
        task.signals.error.connect(_err)
        QThreadPool.globalInstance().start(task)

    def log(self, msg: str) -> None:
        self.log_box.appendPlainText(msg)

    def _focus_copilot(self) -> None:
        self._switch_page(2)
        self.copilot_input.setFocus()

    # ---------- Page 0: Profiles ----------
    def _build_profiles_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # KPI Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        c1, self.kpi_total_val, self.kpi_total_hint = _make_kpi_card("kpiCard", "Tổng Profile", "0", "Isolated profiles")
        c2, self.kpi_run_val, self.kpi_run_hint = _make_kpi_card("kpiCardSky", "Đang Chạy", "0", "Active sessions")
        c3, self.kpi_trust_val, self.kpi_trust_hint = _make_kpi_card("kpiCardGreen", "Trust Score TB", "--", "AI Coherence Audit")
        c4, self.kpi_proxy_val, self.kpi_proxy_hint = _make_kpi_card("kpiCardViolet", "Kho Proxy", "0", "Go Net-Daemon ready")
        for c in (c1, c2, c3, c4):
            kpi_row.addWidget(c)
        lay.addLayout(kpi_row)

        # Main Card
        card = QFrame()
        card.setObjectName("card")
        clay = QVBoxLayout(card)
        clay.setContentsMargins(14, 14, 14, 14)
        clay.setSpacing(10)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Tìm kiếm profile theo tên, tag hoặc ghi chú...")
        self.search_edit.returnPressed.connect(self._refresh_profiles)
        btn_new = QPushButton("+ Tạo Profile")
        btn_new.setObjectName("primary")
        btn_new.clicked.connect(self._create_profile)
        btn_start = QPushButton("Mở Clean")
        btn_start.setObjectName("success")
        btn_start.clicked.connect(lambda: self._launch_selected(enable_cdp=False))
        btn_cdp = QPushButton("Mở + CDP")
        btn_cdp.clicked.connect(lambda: self._launch_selected(enable_cdp=True))
        btn_stop = QPushButton("Đóng")
        btn_stop.clicked.connect(self._stop_selected)
        top_bar.addWidget(self.search_edit, 1)
        for b in (btn_new, btn_start, btn_cdp, btn_stop):
            top_bar.addWidget(b)
        clay.addLayout(top_bar)

        sub_bar = QHBoxLayout()
        sub_bar.setSpacing(8)
        btn_audit = QPushButton("AI Audit")
        btn_audit.setObjectName("ai")
        btn_audit.clicked.connect(self._audit_selected)
        btn_fix = QPushButton("1-Click Auto-Fix")
        btn_fix.clicked.connect(self._autofix_selected)
        btn_cookies = QPushButton("Import Cookies")
        btn_cookies.clicked.connect(self._import_cookies_selected)
        btn_sync = QPushButton("Cloud Sync Push")
        btn_sync.clicked.connect(self._sync_push_selected)
        btn_code = QPushButton("Mã Auto-Call")
        btn_code.clicked.connect(lambda: self._switch_page(4))
        btn_del = QPushButton("Xóa Profile")
        btn_del.setObjectName("danger")
        btn_del.clicked.connect(self._delete_selected)
        for b in (btn_audit, btn_fix, btn_cookies, btn_sync, btn_code):
            sub_bar.addWidget(b)
        sub_bar.addStretch()
        sub_bar.addWidget(btn_del)
        clay.addLayout(sub_bar)

        self.profile_table = QTableWidget(0, 7)
        self.profile_table.setHorizontalHeaderLabels(["ID", "Tên Profile", "OS · Thiết bị Corpus", "Geo · Timezone", "Trust Score", "Trạng thái", "Cloud Sync"])
        _style_table(self.profile_table)
        ph = self.profile_table.horizontalHeader()
        ph.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        ph.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        ph.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        clay.addWidget(self.profile_table, 1)
        lay.addWidget(card, 1)
        return w

    def _selected_profile_id(self) -> str | None:
        row = self.profile_table.currentRow()
        if row < 0:
            return None
        item = self.profile_table.item(row, 0)
        return item.text() if item else None

    def _refresh_profiles(self) -> None:
        q = self.search_edit.text().strip()
        self._run_bg(
            lambda: self.client.request("GET", "/api/v1/profiles", params={"search": q}),
            self._render_profiles,
            "refresh_profiles",
        )

    def _render_profiles(self, data: dict[str, Any]) -> None:
        self._profiles = data.get("profiles", [])
        self.profile_table.setRowCount(len(self._profiles))
        scores: list[int] = []
        running_cnt = 0

        self.autocall_prof_combo.blockSignals(True)
        cur_sel = self.autocall_prof_combo.currentData()
        self.autocall_prof_combo.clear()

        for r, p in enumerate(self._profiles):
            self.autocall_prof_combo.addItem(f"{p['name']} ({p['id']})", p["id"])
            fp = p.get("fingerprint") or {}
            score = int(p.get("trust_score", -1))
            if score >= 0:
                scores.append(score)
            rt = p.get("runtime")
            if rt:
                running_cnt += 1
            status_txt = f"● RUNNING (PID {rt['pid']})" if rt else f"● {p.get('status', 'ready').upper()}"
            if rt and rt.get("cdp_port"):
                status_txt += f" · CDP:{rt['cdp_port']}"
            sync_txt = f"v{p.get('cloud_version', 0)} Encrypted" if p.get("cloud_version") else "Local only"

            vals = [
                p["id"],
                p["name"] + (" [OFFLINE-AI]" if p.get("strict_offline_ai") else ""),
                f"{p.get('os_family','')} · {fp.get('corpus_device_id','')}",
                f"{fp.get('country','')} · {fp.get('timezone','')}",
                f"{score}/100" if score >= 0 else "Chưa audit",
                status_txt,
                sync_txt,
            ]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                if c == 4:
                    it.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
                    if score >= 85:
                        it.setForeground(QColor("#34d399"))
                    elif score >= 65:
                        it.setForeground(QColor("#fbbf24"))
                    elif score >= 0:
                        it.setForeground(QColor("#f87171"))
                    else:
                        it.setForeground(QColor("#64748b"))
                elif c == 5:
                    it.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
                    it.setForeground(QColor("#38bdf8") if rt else QColor("#94a3b8"))
                self.profile_table.setItem(r, c, it)

        if cur_sel:
            idx = self.autocall_prof_combo.findData(cur_sel)
            if idx >= 0:
                self.autocall_prof_combo.setCurrentIndex(idx)
        self.autocall_prof_combo.blockSignals(False)

        self.kpi_total_val.setText(str(len(self._profiles)))
        self.kpi_run_val.setText(str(running_cnt))
        self.kpi_trust_val.setText(f"{round(sum(scores)/len(scores))}/100" if scores else "--")

    def _create_profile(self) -> None:
        dlg = NewProfileDialog(self._proxies, self._kernels, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            body = dlg.payload()
            if not body["name"]:
                QMessageBox.warning(self, "Thiếu thông tin", "Vui lòng nhập tên profile.")
                return
            self._run_bg(
                lambda: self.client.request("POST", "/api/v1/profiles", json_body=body),
                lambda res: (self.log(f"[OK] Tạo profile: {res['name']} ({res['id']})"), self._refresh_profiles()),
                "create_profile",
            )

    def _launch_selected(self, enable_cdp: bool) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/profiles/{pid}/start", json_body={"enable_cdp": enable_cdp}),
            lambda res: (self.log(f"[LAUNCH] {pid} · Kernel={res.get('kernel_type')} · PID={res.get('pid')} · CDP={res.get('cdp_url')}"), self._refresh_profiles()),
            "launch_profile",
        )

    def _stop_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/profiles/{pid}/stop", json_body={"auto_clean_cache": True}),
            lambda res: (self.log(f"[STOP] {pid} · Dọn cache: {res.get('cache_cleaned', {}).get('removed_mb', 0)} MB"), self._refresh_profiles()),
            "stop_profile",
        )

    def _audit_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/ai/audit/{pid}", params={"with_ai_summary": "true"}),
            lambda res: (
                self.log(f"[AI AUDIT] {pid}: {res['trust_score']}/100 ({res['grade']}) — {res['summary']}"),
                QMessageBox.information(self, f"AI Audit: {res['trust_score']}/100 ({res['grade']})", res["summary"] + "\n\n" + "\n".join(f"- [{i['severity'].upper()}] {i['message']}" for i in res["issues"])),
                self._refresh_profiles(),
            ),
            "audit_profile",
        )

    def _autofix_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/ai/autofix/{pid}"),
            lambda res: (self.log(f"[AUTO-FIX] {pid}: {'; '.join(res['actions_applied'])} -> {res['new_audit']['trust_score']}/100"), self._refresh_profiles()),
            "autofix_profile",
        )

    def _import_cookies_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        txt, ok = QInputDialog.getMultiLineText(self, "Import Cookies (JSON hoặc Netscape .txt)", "Dán nội dung cookie:")
        if ok and txt.strip():
            self._run_bg(
                lambda: self.client.request("POST", f"/api/v1/profiles/{pid}/cookies/import", json_body={"raw_cookies": txt}),
                lambda res: self.log(f"[COOKIES] Đã nhập {res['imported']} cookies cho {pid}"),
                "import_cookies",
            )

    def _sync_push_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/profiles/{pid}/sync/push"),
            lambda res: (self.log(f"[CLOUD SYNC] Push {pid} v{res['version']} ({res['manifest']['encrypted_bytes']} bytes AES-256-GCM)"), self._refresh_profiles()),
            "sync_push",
        )

    def _delete_selected(self) -> None:
        pid = self._selected_profile_id()
        if not pid:
            return
        if QMessageBox.question(self, "Xác nhận xóa", f"Xóa profile {pid}?") != QMessageBox.StandardButton.Yes:
            return
        self._run_bg(
            lambda: self.client.request("DELETE", f"/api/v1/profiles/{pid}"),
            lambda _res: (self.log(f"[DELETE] Đã xóa {pid}"), self._refresh_profiles()),
            "delete_profile",
        )

    # ---------- Page 1: Proxy Pool ----------
    def _build_proxies_page(self) -> QWidget:
        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        bar = QHBoxLayout()
        btn_imp = QPushButton("+ Bulk Import (host:port:user:pass)")
        btn_imp.setObjectName("primary")
        btn_imp.clicked.connect(self._bulk_import_proxies)
        btn_chk = QPushButton("Check All Song Song (Go Net-Daemon)")
        btn_chk.setObjectName("ai")
        btn_chk.clicked.connect(self._check_all_proxies)
        btn_del = QPushButton("Xóa Proxy")
        btn_del.setObjectName("danger")
        btn_del.clicked.connect(self._delete_selected_proxy)
        bar.addWidget(btn_imp)
        bar.addWidget(btn_chk)
        bar.addWidget(btn_del)
        bar.addStretch()
        lay.addLayout(bar)

        self.proxy_table = QTableWidget(0, 6)
        self.proxy_table.setHorizontalHeaderLabels(["ID", "Protocol", "Host:Port", "Country · TZ", "Latency", "Trạng thái"])
        _style_table(self.proxy_table)
        lay.addWidget(self.proxy_table, 1)
        return card

    def _refresh_proxies(self) -> None:
        self._run_bg(lambda: self.client.request("GET", "/api/v1/proxies"), self._render_proxies, "refresh_proxies")

    def _render_proxies(self, data: dict[str, Any]) -> None:
        self._proxies = data.get("proxies", [])
        self.proxy_table.setRowCount(len(self._proxies))
        ok_cnt = 0
        for r, pr in enumerate(self._proxies):
            st = (pr.get("status") or "untested").lower()
            if st == "ok":
                ok_cnt += 1
            lat = f"{pr['last_latency_ms']} ms" if pr.get("last_latency_ms", -1) >= 0 else "--"
            vals = [pr["id"], pr["protocol"].upper(), f"{pr['host']}:{pr['port']}", f"{pr.get('last_country','?')} · {pr.get('last_timezone','?')}", lat, f"● {st.upper()}"]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                if c == 5:
                    it.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
                    it.setForeground(QColor("#34d399") if st == "ok" else QColor("#f87171") if st == "dead" else QColor("#fbbf24"))
                self.proxy_table.setItem(r, c, it)
        self.kpi_proxy_val.setText(f"{ok_cnt}/{len(self._proxies)}")

    def _bulk_import_proxies(self) -> None:
        txt, ok = QInputDialog.getMultiLineText(self, "Bulk Import Proxy", "Mỗi dòng 1 proxy (host:port:user:pass hoặc socks5://user:pass@host:port):")
        if ok and txt.strip():
            self._run_bg(
                lambda: self.client.request("POST", "/api/v1/proxies/bulk-import", json_body={"lines": txt}),
                lambda res: (self.log(f"[PROXY] Đã nhập {res['imported']} proxy (AES-256-GCM encrypted)"), self._refresh_proxies()),
                "bulk_import_proxies",
            )

    def _check_all_proxies(self) -> None:
        self.log("[PROXY] Đang kiểm tra song song 32 luồng qua Go Net-Daemon...")
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/proxies/check-all", timeout=40.0),
            lambda res: (self.log(f"[PROXY] Đã kiểm tra {res['checked']} proxy."), self._refresh_proxies()),
            "check_all_proxies",
        )

    def _delete_selected_proxy(self) -> None:
        row = self.proxy_table.currentRow()
        if row < 0:
            return
        pid = self.proxy_table.item(row, 0).text()
        self._run_bg(
            lambda: self.client.request("DELETE", f"/api/v1/proxies/{pid}"),
            lambda _r: self._refresh_proxies(),
            "delete_proxy",
        )

    # ---------- Page 2: AI Ops Copilot ----------
    def _build_copilot_page(self) -> QWidget:
        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        row = QHBoxLayout()
        self.copilot_input = QLineEdit()
        self.copilot_input.setPlaceholderText("VD: 'tạo 5 profile US Windows rồi audit tất cả profile + auto fix' hoặc 'dọn cache rồi backup cloud'...")
        self.copilot_input.returnPressed.connect(self._copilot_plan)
        btn_plan = QPushButton("1. Lập Kế Hoạch")
        btn_plan.setObjectName("ai")
        btn_plan.clicked.connect(self._copilot_plan)
        self.btn_exec_plan = QPushButton("2. Thực Thi")
        self.btn_exec_plan.setObjectName("primary")
        self.btn_exec_plan.setEnabled(False)
        self.btn_exec_plan.clicked.connect(self._copilot_exec)
        row.addWidget(self.copilot_input, 1)
        row.addWidget(btn_plan)
        row.addWidget(self.btn_exec_plan)
        lay.addLayout(row)

        self.copilot_output = QPlainTextEdit()
        self.copilot_output.setObjectName("codeBox")
        self.copilot_output.setReadOnly(True)
        lay.addWidget(self.copilot_output, 1)

        self.usage_label = QLabel("AI Ledger: 0 calls · Cache hits: 0 · PII Redacted: 0 · Est Cost: 0.0000 USD")
        self.usage_label.setStyleSheet("color: #a5b4fc; font-weight: 600;")
        lay.addWidget(self.usage_label)
        return card

    def _copilot_plan(self) -> None:
        inst = self.copilot_input.text().strip()
        if not inst:
            return
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/ai/copilot/plan", json_body={"instruction": inst}),
            self._show_copilot_plan,
            "copilot_plan",
        )

    def _show_copilot_plan(self, res: dict[str, Any]) -> None:
        self._pending_plan = res.get("actions") or []
        self.btn_exec_plan.setEnabled(bool(self._pending_plan))
        self.copilot_output.setPlainText(json.dumps(res, ensure_ascii=False, indent=2))
        self._refresh_usage()

    def _copilot_exec(self) -> None:
        if not self._pending_plan:
            return
        acts = list(self._pending_plan)
        self.btn_exec_plan.setEnabled(False)
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/ai/copilot/execute", json_body={"actions": acts}),
            lambda res: (
                self.copilot_output.appendPlainText("\n=== KẾT QUẢ THỰC THI ===\n" + json.dumps(res, ensure_ascii=False, indent=2)),
                self._refresh_profiles(),
                self._refresh_proxies(),
                self._refresh_usage(),
            ),
            "copilot_exec",
        )

    def _refresh_usage(self) -> None:
        self._run_bg(
            lambda: self.client.request("GET", "/api/v1/ai/usage"),
            lambda u: self.usage_label.setText(
                f"AI Ledger: {u.get('calls',0)} calls · Cache hits: {u.get('cache_hits',0)} · PII Redacted: {u.get('total_redacted',0)} · Est Cost: {u.get('total_cost_usd',0):.5f} USD"
            ),
            "ai_usage",
        )

    # ---------- Page 3: GitHub Kernel & Anti-Fingerprint Hub ----------
    def _build_github_hub_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Anti-Fingerprint Readiness Banner
        self.fp_banner = QFrame()
        self.fp_banner.setObjectName("bannerWarn")
        bl = QHBoxLayout(self.fp_banner)
        bl.setContentsMargins(16, 12, 16, 12)
        self.fp_banner_lbl = QLabel("Đang kiểm tra trạng thái lõi chống dấu vân tay C++...")
        self.fp_banner_lbl.setWordWrap(True)
        btn_install_fc = QPushButton("Cài 1-Click: fingerprint-chromium (C++ GitHub)")
        btn_install_fc.setObjectName("primary")
        btn_install_fc.clicked.connect(lambda: self._install_github_item("fingerprint-chromium"))
        bl.addWidget(self.fp_banner_lbl, 1)
        bl.addWidget(btn_install_fc)
        lay.addWidget(self.fp_banner)

        # Catalog Card
        card = QFrame()
        card.setObjectName("card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 14, 14, 14)
        cl.setSpacing(10)

        bar = QHBoxLayout()
        btn_chk_rel = QPushButton("Kiểm tra Release Mới Nhất (GitHub API)")
        btn_chk_rel.setObjectName("ai")
        btn_chk_rel.clicked.connect(self._check_selected_github_release)
        btn_inst = QPushButton("Cài Đặt Kernel Đã Chọn")
        btn_inst.setObjectName("success")
        btn_inst.clicked.connect(self._install_selected_github)
        bar.addWidget(btn_chk_rel)
        bar.addWidget(btn_inst)
        bar.addStretch()
        cl.addLayout(bar)

        self.github_table = QTableWidget(0, 5)
        self.github_table.setHorizontalHeaderLabels(["ID", "Repo GitHub", "Loại", "Vai trò Chống Dấu Vân Tay / Auto-Call", "Cài đặt"])
        _style_table(self.github_table)
        gh = self.github_table.horizontalHeader()
        gh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        gh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        gh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        gh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        gh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        cl.addWidget(self.github_table, 1)
        lay.addWidget(card, 1)
        return w

    def _refresh_github_catalog(self) -> None:
        self._run_bg(lambda: self.client.request("GET", "/api/v1/github/catalog"), self._render_github_catalog, "github_catalog")

    def _render_github_catalog(self, data: dict[str, Any]) -> None:
        self._github_repos = data.get("repos", [])
        self.github_table.setRowCount(len(self._github_repos))
        for r, item in enumerate(self._github_repos):
            if item.get("installed_local"):
                install_txt = "● ĐÃ CÀI"
            elif item.get("pip_package"):
                install_txt = f"pip install {item['pip_package']}"
            elif item.get("npx_package"):
                install_txt = f"npx {item['npx_package']}"
            else:
                install_txt = "GitHub Zip 1-Click"
            vals = [item["id"], item["repo"], item["category"], item["role"], install_txt]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                if c == 4 and item.get("installed_local"):
                    it.setForeground(QColor("#34d399"))
                    it.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
                self.github_table.setItem(r, c, it)

    def _check_selected_github_release(self) -> None:
        row = self.github_table.currentRow()
        item_id = self.github_table.item(row, 0).text() if row >= 0 else "fingerprint-chromium"
        self._run_bg(
            lambda: self.client.request("GET", f"/api/v1/github/release/{item_id}"),
            lambda res: QMessageBox.information(self, f"GitHub Release: {res['repo']}", json.dumps(res, ensure_ascii=False, indent=2)),
            "github_release",
        )

    def _install_selected_github(self) -> None:
        row = self.github_table.currentRow()
        if row < 0:
            return
        item_id = self.github_table.item(row, 0).text()
        self._install_github_item(item_id)

    def _install_github_item(self, item_id: str) -> None:
        self.log(f"[GITHUB] Đang tải và cài đặt '{item_id}' từ GitHub Releases (có thể mất 1-3 phút tùy mạng)...")
        self._run_bg(
            lambda: self.client.request("POST", f"/api/v1/github/install/{item_id}", timeout=310.0),
            lambda res: (
                self.log(f"[GITHUB OK] Đã cài {item_id} -> {res.get('exe_path')}"),
                self._refresh_kernels(),
                self._refresh_github_catalog(),
            ),
            "github_install",
        )

    # ---------- Page 4: Auto-Call SDK & MCP + AI Privacy ----------
    def _build_autocall_mcp_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        # Auto-Call Code Generator Card
        card = QFrame()
        card.setObjectName("card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 14, 14, 14)
        cl.setSpacing(8)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Chọn Profile sinh mã Auto-Call:"))
        self.autocall_prof_combo = QComboBox()
        self.autocall_prof_combo.setMinimumWidth(260)
        self.autocall_prof_combo.currentIndexChanged.connect(self._refresh_autocall_snippets)
        btn_copy = QPushButton("Copy Mã Đang Mở")
        btn_copy.setObjectName("primary")
        btn_copy.clicked.connect(self._copy_active_snippet)
        bar.addWidget(self.autocall_prof_combo)
        bar.addWidget(btn_copy)
        bar.addStretch()
        cl.addLayout(bar)

        self.snippet_tabs = QTabWidget()
        self.sn_patchright = QPlainTextEdit(); self.sn_patchright.setObjectName("codeBox"); self.sn_patchright.setReadOnly(True)
        self.sn_browseruse = QPlainTextEdit(); self.sn_browseruse.setObjectName("codeBox"); self.sn_browseruse.setReadOnly(True)
        self.sn_sdk = QPlainTextEdit(); self.sn_sdk.setObjectName("codeBox"); self.sn_sdk.setReadOnly(True)
        self.sn_node = QPlainTextEdit(); self.sn_node.setObjectName("codeBox"); self.sn_node.setReadOnly(True)
        self.sn_mcp = QPlainTextEdit(); self.sn_mcp.setObjectName("codeBox"); self.sn_mcp.setReadOnly(True)

        bridge_path = str((self.project_root / "core-daemon" / "mcp_server" / "stdio_bridge.py").resolve())
        mcp_json = {
            "mcpServers": {
                "ai-antidetect-os": {
                    "command": str(Path(sys.executable).resolve()),
                    "args": [bridge_path],
                    "env": {"AI_ANTIDETECT_API_URL": self.client.base_url},
                }
            },
            "streamableHttpEndpoint": f"{self.client.base_url}/mcp",
        }
        self.sn_mcp.setPlainText(json.dumps(mcp_json, indent=2))

        self.snippet_tabs.addTab(self.sn_patchright, "Patchright (CDP Stealth)")
        self.snippet_tabs.addTab(self.sn_browseruse, "Browser-Use AI Agent")
        self.snippet_tabs.addTab(self.sn_sdk, "Python SDK")
        self.snippet_tabs.addTab(self.sn_node, "Node.js Playwright")
        self.snippet_tabs.addTab(self.sn_mcp, "MCP Server JSON")
        cl.addWidget(self.snippet_tabs, 1)
        lay.addWidget(card, 1)

        # Compact Hybrid AI Privacy Settings
        gb = QGroupBox("Hybrid LLM Router && PII Privacy Guard")
        form = QFormLayout(gb)
        r1 = QHBoxLayout()
        self.ai_cloud_url = QLineEdit("https://openrouter.ai/api/v1")
        self.ai_cloud_model = QLineEdit("google/gemini-2.5-flash")
        self.ai_cloud_key = QLineEdit(); self.ai_cloud_key.setEchoMode(QLineEdit.EchoMode.Password); self.ai_cloud_key.setPlaceholderText("API Key (mã hóa AES-256-GCM)")
        r1.addWidget(self.ai_cloud_url); r1.addWidget(self.ai_cloud_model); r1.addWidget(self.ai_cloud_key)

        r2 = QHBoxLayout()
        self.ai_ollama_chk = QCheckBox("Ollama Local (GTX 1050 3GB)"); self.ai_ollama_chk.setChecked(True)
        self.ai_ollama_model = QLineEdit("qwen2.5:1.5b"); self.ai_ollama_model.setFixedWidth(150)
        self.ai_pii_chk = QCheckBox("PII Redaction"); self.ai_pii_chk.setChecked(True)
        self.ai_offline_chk = QCheckBox("Strict Offline Mode")
        btn_save_ai = QPushButton("Lưu AI Config"); btn_save_ai.setObjectName("primary"); btn_save_ai.clicked.connect(self._save_ai_cfg)
        btn_probe = QPushButton("Test Ollama"); btn_probe.clicked.connect(self._probe_ollama)
        for x in (self.ai_ollama_chk, self.ai_ollama_model, self.ai_pii_chk, self.ai_offline_chk, btn_save_ai, btn_probe):
            r2.addWidget(x)
        r2.addStretch()

        form.addRow("Cloud LLM:", r1)
        form.addRow("Local & Privacy:", r2)
        lay.addWidget(gb)
        return w

    def _refresh_autocall_snippets(self) -> None:
        pid = self.autocall_prof_combo.currentData()
        if not pid:
            return
        self._run_bg(
            lambda: self.client.request("GET", f"/api/v1/profiles/{pid}/auto-call-snippets"),
            lambda res: (
                self.sn_patchright.setPlainText(res["snippets"]["patchright_python"]),
                self.sn_browseruse.setPlainText(res["snippets"]["browser_use_ai_agent"]),
                self.sn_sdk.setPlainText(res["snippets"]["python_sdk"]),
                self.sn_node.setPlainText(res["snippets"]["nodejs_playwright"]),
            ),
            "auto_call_snippets",
        )

    def _copy_active_snippet(self) -> None:
        w = self.snippet_tabs.currentWidget()
        if isinstance(w, QPlainTextEdit):
            QApplication.clipboard().setText(w.toPlainText())
            self.log("[COPY] Đã copy đoạn mã Auto-Call vào clipboard.")

    def _save_ai_cfg(self) -> None:
        body: dict[str, Any] = {
            "cloud_base_url": self.ai_cloud_url.text().strip(),
            "cloud_model": self.ai_cloud_model.text().strip(),
            "ollama_enabled": self.ai_ollama_chk.isChecked(),
            "ollama_model": self.ai_ollama_model.text().strip(),
            "pii_redaction": self.ai_pii_chk.isChecked(),
            "strict_offline": self.ai_offline_chk.isChecked(),
        }
        if self.ai_cloud_key.text().strip():
            body["cloud_api_key"] = self.ai_cloud_key.text().strip()
        self._run_bg(
            lambda: self.client.request("PUT", "/api/v1/ai/config", json_body=body),
            lambda _res: self.log("[AI CONFIG] Đã lưu cấu hình Hybrid Router & PII Guard."),
            "save_ai_cfg",
        )

    def _probe_ollama(self) -> None:
        self._run_bg(
            lambda: self.client.request("GET", "/api/v1/ai/ollama-status"),
            lambda res: QMessageBox.information(self, "Trạng thái Ollama Local", json.dumps(res, ensure_ascii=False, indent=2)),
            "probe_ollama",
        )

    # ---------- Page 5: SaaS Team, License & Kernels ----------
    def _build_saas_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        gb_lic = QGroupBox("Commercial License && Multi-User RBAC")
        llay = QHBoxLayout(gb_lic)
        self.lic_key_input = QLineEdit()
        self.lic_key_input.setPlaceholderText("Dán mã License ký số (ADLIC1....)")
        btn_act = QPushButton("Kích hoạt"); btn_act.setObjectName("primary"); btn_act.clicked.connect(self._activate_license)
        btn_issue = QPushButton("Tạo Key Enterprise"); btn_issue.clicked.connect(self._issue_license)
        btn_add_user = QPushButton("+ Thành viên RBAC"); btn_add_user.clicked.connect(self._add_team_user)
        llay.addWidget(self.lic_key_input, 1)
        llay.addWidget(btn_act); llay.addWidget(btn_issue); llay.addWidget(btn_add_user)
        lay.addWidget(gb_lic)

        self.users_table = QTableWidget(0, 4)
        self.users_table.setHorizontalHeaderLabels(["User ID", "Email", "Tên hiển thị", "Vai trò RBAC"])
        _style_table(self.users_table)
        lay.addWidget(self.users_table, 1)

        gb_k = QGroupBox("Browser Kernels Đã Cài Trên Máy")
        klay = QVBoxLayout(gb_k)
        self.kernels_table = QTableWidget(0, 5)
        self.kernels_table.setHorizontalHeaderLabels(["Kernel ID", "Tên", "Version", "Chống Dấu Vân Tay C++", "Đường dẫn"])
        _style_table(self.kernels_table)
        klay.addWidget(self.kernels_table)
        lay.addWidget(gb_k, 1)
        return w

    def _issue_license(self) -> None:
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/license/issue", json_body={"tier": "enterprise", "days": 365}),
            lambda res: (self.lic_key_input.setText(res["license_key"]), self.log("[LICENSE] Đã ký số key Enterprise mới.")),
            "issue_license",
        )

    def _activate_license(self) -> None:
        key = self.lic_key_input.text().strip()
        if not key:
            return
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/license/activate", json_body={"license_key": key}),
            lambda res: (self.log(f"[LICENSE] Kích hoạt gói {res['tier'].upper()} ({res['max_profiles']} profiles)"), self._refresh_auth()),
            "activate_license",
        )

    def _add_team_user(self) -> None:
        email, ok = QInputDialog.getText(self, "Thêm Thành Viên RBAC", "Email:")
        if not ok or not email.strip():
            return
        role, ok2 = QInputDialog.getItem(self, "Vai trò RBAC", "Role:", ["operator", "admin", "viewer"], 0, False)
        if not ok2:
            return
        self._run_bg(
            lambda: self.client.request("POST", "/api/v1/users", json_body={"email": email.strip(), "password": "changeme123", "role": role}),
            lambda res: (QMessageBox.information(self, "Đã tạo thành viên", f"Email: {res['user']['email']}\nRole: {res['user']['role']}\nAPI Token:\n{res['api_token']}"), self._refresh_users()),
            "add_user",
        )

    def _refresh_auth(self) -> None:
        self._run_bg(
            lambda: self.client.request("GET", "/api/v1/auth/me"),
            lambda d: self.lic_badge.setText(f"{(d.get('license') or {}).get('tier','?').upper()} · {(d.get('license') or {}).get('max_profiles',0)} slots · {(d.get('user') or {}).get('role','')}"),
            "auth_me",
        )

    def _refresh_users(self) -> None:
        self._run_bg(lambda: self.client.request("GET", "/api/v1/users"), self._render_users, "list_users")

    def _render_users(self, data: dict[str, Any]) -> None:
        users = data.get("users", [])
        self.users_table.setRowCount(len(users))
        for r, u in enumerate(users):
            for c, k in enumerate(["id", "email", "display_name", "role"]):
                self.users_table.setItem(r, c, QTableWidgetItem(str(u.get(k, ""))))

    def _refresh_kernels(self) -> None:
        self._run_bg(lambda: self.client.request("GET", "/api/v1/kernels"), self._render_kernels, "list_kernels")

    def _render_kernels(self, data: dict[str, Any]) -> None:
        self._kernels = data.get("kernels", [])
        self.kernels_table.setRowCount(len(self._kernels))
        has_patched = False
        for r, k in enumerate(self._kernels):
            if k.get("is_patched"):
                has_patched = True
            st = f"● C++ PATCHED ({k.get('kernel_type')})" if k.get("is_patched") else "● STOCK CfT (Chưa có C++ patch)"
            vals = [k["id"], k["name"], k["version"], st, k["exe_path"]]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                if c == 3:
                    it.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
                    it.setForeground(QColor("#34d399") if k.get("is_patched") else QColor("#fbbf24"))
                self.kernels_table.setItem(r, c, it)

        if has_patched:
            self.fp_banner.setObjectName("bannerOk")
            self.fp_banner_lbl.setText("CHUẨN C++ ANTI-FINGERPRINT: Đã cài đặt lõi Chromium C++ Patched (Canvas/WebGL/Audio/Fonts/Timezone/Hardware cô lập thật theo từng profile).")
        else:
            self.fp_banner.setObjectName("bannerWarn")
            self.fp_banner_lbl.setText("LƯU Ý CHỐNG DẤU VÂN TAY: Hiện máy chỉ mới có Chromium Stock CfT (trùng Canvas/WebGL nếu mở nhiều profile). Nhấn nút bên phải để cài 1-Click lõi C++ 'fingerprint-chromium' từ GitHub ngay!")
        self.fp_banner.style().unpolish(self.fp_banner)
        self.fp_banner.style().polish(self.fp_banner)

    def _refresh_resources(self) -> None:
        self._run_bg(
            lambda: self.client.request("GET", "/api/v1/system/resources"),
            self._render_resources,
            "resources",
        )

    def _render_resources(self, s: dict[str, Any]) -> None:
        cpu = int(round(s.get("cpu_percent", 0)))
        ram_used = int(round(s.get("ram_used_percent", 0)))
        self.cpu_label.setText(f"CPU: {cpu}%")
        self.cpu_bar.setValue(min(100, max(0, cpu)))
        self.ram_label.setText(f"RAM trống: {s.get('ram_available_gb',0)} / {s.get('ram_total_gb',0)} GB")
        self.ram_bar.setValue(min(100, max(0, ram_used)))
        self.run_hint.setText(f"Chạy: {s.get('running_profiles',0)} · An toàn +{s.get('safe_additional_profiles',0)}")

    def _refresh_all(self) -> None:
        self._refresh_auth()
        self._refresh_kernels()
        self._refresh_github_catalog()
        self._refresh_proxies()
        self._refresh_profiles()
        self._refresh_users()
        self._refresh_usage()
        self._refresh_resources()

    def closeEvent(self, event: Any) -> None:
        self.client.stop_owned_daemon()
        super().closeEvent(event)
