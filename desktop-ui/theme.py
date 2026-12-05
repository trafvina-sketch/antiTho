"""Modern Commercial SaaS Dark Design System (QSS) for AI-Native Anti-Detect Browser OS v2.0."""
from __future__ import annotations

SAAS_DARK_QSS = """
/* ===== Base Surface & Typography ===== */
QMainWindow, QDialog {
    background-color: #090d16;
    color: #e2e8f0;
    font-family: "Segoe UI";
    font-size: 13px;
}
QWidget {
    color: #e2e8f0;
    font-family: "Segoe UI";
    font-size: 13px;
}

/* ===== Left Navigation Sidebar ===== */
QFrame#sidebar {
    background-color: #0d1322;
    border-right: 1px solid #1e293b;
}
QLabel#brandLogo {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #6366f1, stop:1 #8b5cf6);
    color: #ffffff;
    border-radius: 10px;
    font-size: 15px;
    font-weight: 800;
    qproperty-alignment: AlignCenter;
}
QLabel#brandTitle {
    color: #f8fafc;
    font-size: 15px;
    font-weight: 700;
}
QLabel#brandSub {
    color: #64748b;
    font-size: 11px;
    font-weight: 500;
}
QLabel#licensePill {
    background-color: rgba(79, 70, 229, 0.16);
    border: 1px solid rgba(99, 102, 241, 0.45);
    color: #a5b4fc;
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 11px;
    font-weight: 600;
}

QPushButton[nav="true"] {
    background-color: transparent;
    color: #94a3b8;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 10px 14px;
    text-align: left;
    font-size: 13px;
    font-weight: 500;
}
QPushButton[nav="true"]:hover {
    background-color: #162033;
    color: #f1f5f9;
}
QPushButton[nav="true"][active="true"] {
    background-color: rgba(79, 70, 229, 0.20);
    color: #ffffff;
    border-left: 3px solid #6366f1;
    font-weight: 600;
}

/* ===== Resource Gauge Card inside Sidebar ===== */
QFrame#resourceCard {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
}
QProgressBar {
    background-color: #1e293b;
    border: none;
    border-radius: 4px;
    height: 7px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #38bdf8, stop:1 #6366f1);
    border-radius: 4px;
}
QProgressBar#ramBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #10b981, stop:1 #14b8a6);
}

/* ===== Top Header Bar ===== */
QFrame#topHeader {
    background-color: #0b1120;
    border-bottom: 1px solid #1e293b;
}
QLabel#pageTitle {
    color: #f8fafc;
    font-size: 19px;
    font-weight: 700;
}
QLabel#pageSubtitle {
    color: #64748b;
    font-size: 12px;
}

/* ===== Elevated Cards & KPI Cards ===== */
QFrame#card {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
}
QFrame#kpiCard {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-top: 2px solid #4f46e5;
    border-radius: 10px;
}
QFrame#kpiCardGreen {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-top: 2px solid #10b981;
    border-radius: 10px;
}
QFrame#kpiCardViolet {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-top: 2px solid #8b5cf6;
    border-radius: 10px;
}
QFrame#kpiCardSky {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-top: 2px solid #0ea5e9;
    border-radius: 10px;
}
QLabel#kpiLabel {
    color: #94a3b8;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.4px;
}
QLabel#kpiValue {
    color: #f8fafc;
    font-size: 24px;
    font-weight: 700;
}
QLabel#kpiHint {
    color: #64748b;
    font-size: 11px;
}

/* ===== Readiness Banners ===== */
QFrame#bannerWarn {
    background-color: rgba(245, 158, 11, 0.12);
    border: 1px solid rgba(245, 158, 11, 0.42);
    border-radius: 10px;
}
QFrame#bannerOk {
    background-color: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.42);
    border-radius: 10px;
}

/* ===== Buttons ===== */
QPushButton {
    background-color: #1e293b;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 7px 13px;
    font-weight: 500;
}
QPushButton:hover {
    background-color: #293548;
    border-color: #475569;
    color: #ffffff;
}
QPushButton:pressed {
    background-color: #0f172a;
}
QPushButton:disabled {
    background-color: #111827;
    color: #475569;
    border-color: #1e293b;
}
QPushButton#primary {
    background-color: #4f46e5;
    border: 1px solid #6366f1;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#primary:hover {
    background-color: #6366f1;
}
QPushButton#ai {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #7c3aed, stop:1 #4f46e5);
    border: 1px solid #8b5cf6;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#ai:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #8b5cf6, stop:1 #6366f1);
}
QPushButton#success {
    background-color: #059669;
    border: 1px solid #10b981;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#success:hover {
    background-color: #10b981;
}
QPushButton#danger {
    background-color: rgba(220, 38, 38, 0.16);
    border: 1px solid rgba(239, 68, 68, 0.55);
    color: #fca5a5;
    font-weight: 600;
}
QPushButton#danger:hover {
    background-color: #dc2626;
    color: #ffffff;
}
QPushButton#cmdPill {
    background-color: #111827;
    border: 1px solid #334155;
    color: #94a3b8;
    border-radius: 16px;
    padding: 6px 14px;
    font-size: 12px;
}
QPushButton#cmdPill:hover {
    border-color: #8b5cf6;
    color: #e2e8f0;
    background-color: #1e1b4b;
}

/* ===== Inputs, Combos, Code Editors ===== */
QLineEdit, QComboBox, QPlainTextEdit {
    background-color: #090d16;
    color: #f8fafc;
    border: 1px solid #293548;
    border-radius: 7px;
    padding: 7px 10px;
    selection-background-color: #4f46e5;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
    border: 1px solid #6366f1;
}
QPlainTextEdit#codeBox {
    font-family: "Consolas";
    font-size: 12px;
    background-color: #060911;
    border: 1px solid #1e293b;
    color: #cbd5e1;
}
QPlainTextEdit#logConsole {
    font-family: "Consolas";
    font-size: 11.5px;
    background-color: #060911;
    border: 1px solid #1e293b;
    border-radius: 8px;
    color: #94a3b8;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #111827;
    border: 1px solid #334155;
    selection-background-color: #4f46e5;
    color: #f8fafc;
}
QCheckBox {
    spacing: 8px;
    color: #cbd5e1;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #475569;
    background: #090d16;
}
QCheckBox::indicator:checked {
    background-color: #6366f1;
    border-color: #818cf8;
}

/* ===== Modern Borderless Tables ===== */
QTableWidget {
    background-color: #0b1120;
    alternate-background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 8px;
    outline: none;
    selection-background-color: rgba(79, 70, 229, 0.30);
    selection-color: #ffffff;
}
QTableWidget::item {
    padding: 8px 10px;
    border-bottom: 1px solid #151f32;
}
QTableWidget::item:hover {
    background-color: rgba(99, 102, 241, 0.12);
}
QHeaderView::section {
    background-color: #111827;
    color: #94a3b8;
    padding: 9px 10px;
    border: none;
    border-bottom: 1px solid #1f2937;
    font-size: 11.5px;
    font-weight: 700;
    text-transform: uppercase;
}

/* ===== Inner Tabs (for Code Snippets) ===== */
QTabWidget::pane {
    border: 1px solid #1f2937;
    border-radius: 8px;
    background-color: #0b1120;
    padding: 6px;
}
QTabBar::tab {
    background-color: #111827;
    color: #94a3b8;
    border: 1px solid #1f2937;
    border-bottom: none;
    padding: 7px 14px;
    margin-right: 4px;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    font-size: 12px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #4f46e5;
    border-color: #6366f1;
    color: #ffffff;
}

/* ===== GroupBox & Scrollbars ===== */
QGroupBox {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
    margin-top: 14px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
    color: #a5b4fc;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 4px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #475569;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 8px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #334155;
    border-radius: 4px;
    min-width: 28px;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
"""
