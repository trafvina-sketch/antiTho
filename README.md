# antiTho — AI-Native Anti-Detect Browser OS v2.0

Nền tảng **AI-Native Anti-Detect Browser** kiến trúc thương mại (SaaS-ready), kết hợp lõi điều phối mạng Go siêu nhẹ, Core Daemon Python FastAPI + Built-in MCP Server, lõi trí tuệ AI Hybrid (Cloud + Local Ollama + PII Redaction + Self-Healing 0-Token Selector Cache + Ops Copilot `Ctrl+K`), giao diện Desktop PySide6 thiết kế hiện đại, và hệ thống tải/biên dịch Kernel C++ Patched.

## Kiến trúc & Tính năng chính

- **Go Multiplexed Net-Daemon (`net-daemon/`)**: 1 tiến trình Go duy nhất (< 15MB RAM) cấp cổng cục bộ riêng cho hàng trăm profile, hỗ trợ HTTP/HTTPS/SOCKS5 (RFC1929 auth + remote DNS `ATYP 0x03`), **hot-swap proxy**, **Kill-Switch fail-closed (`503`)**, và kiểm tra proxy song song 32 luồng.
- **Commercial SaaS Core (`core-daemon/storage/`, `core-daemon/saas/`)**: Mã hóa **AES-256-GCM + Windows DPAPI** cho mật khẩu proxy & API keys, **Multi-user RBAC** (`owner`/`admin`/`operator`/`viewer`), **License ký số HMAC-SHA256**, **Cloud Delta Sync** (loại bỏ `Cache`/`GPUCache`, giữ Cookies/Session + Distributed Lock) và **Auto Cache Cleaner**.
- **AI Intelligence Core & Built-in MCP (`core-daemon/ai/`, `core-daemon/mcp_server/`)**:
  - **PII & Secret Redaction** + **Strict Offline Mode** bảo vệ tuyệt đối mật khẩu/cookie/token/OTP trước mọi lời gọi Cloud LLM.
  - **Hybrid LLM Router**: Tác vụ nhẹ ưu tiên **Ollama Local** (VD: `qwen2.5:1.5b`), tác vụ phức tạp gọi Cloud LLM kèm Prompt Cache & Token Usage Ledger.
  - **AI Leak & Coherence Auditor**: Chấm điểm Trust Score (0–100) + **1-Click Auto-Fix**.
  - **Self-Healing Selector Cache (0 token)** + **Record-to-AI-Skill** + **AI Ops Copilot (`Ctrl+K`)**.
  - **Built-in MCP Server**: Hỗ trợ cả Streamable HTTP (`POST /mcp`) và `stdio_bridge.py` cho Antigravity, Claude Desktop, Cursor, n8n.
- **GitHub Kernel Hub & Auto-Call SDK (`core-daemon/engine/`, `sdk/`)**:
  - Cài 1-Click lõi C++ Patched từ GitHub (`adryfish/fingerprint-chromium`, `SagerNet/sing-box`) và tự ánh xạ đủ cờ C++ gốc (`--fingerprint`, `--fingerprint-brand`, `--fingerprint-platform`, `--timezone`, `--fingerprint-hardware-concurrency`).
  - Sinh sẵn mã Auto-Call cho **Patchright (CDP Stealth)**, **Browser-Use AI Agent**, **Python SDK** (`sdk/antidetect_sdk.py`) và **Node.js Playwright**.
- **Chromium C++ Patch & Cloud CI (`chromium-ci/`, `.github/workflows/build-chromium.yml`)**: Lõi C++ `ad_runtime_config.{h,cc}`, `PATCH_MAP.md`, GN args bật `proprietary_codecs` + `Widevine`, Docker Builder & GitHub Actions workflow.
- **PySide6 Commercial Desktop UI (`desktop-ui/`)**: Thiết kế tối hiện đại với Left Sidebar, 4 thẻ KPI, Host Telemetry CPU/RAM, bảng Trust Score màu, GitHub Kernel Hub và Auto-Call SDK Hub.

## Cài đặt & Khởi chạy nhanh (Windows)

```powershell
git clone https://github.com/trafvina-sketch/antiTho.git
cd antiTho

# 1. Biên dịch Go Multiplexed Net-Daemon (cần Go 1.23+)
.\build_netdaemon.bat

# 2. Tạo virtualenv Python 3.12+ & cài thư viện
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. Khởi chạy Desktop UI (tự động bật Core Daemon + Go Net-Daemon)
.\start_ai_antidetect.bat
```

## Chạy kiểm thử End-to-End

```powershell
.\.venv\Scripts\pytest.exe -v tests\test_platform_e2e.py
```
