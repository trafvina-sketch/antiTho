"""End-to-End verification suite for AI-Native Anti-Detect Browser OS v2.0."""
from __future__ import annotations

import base64
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = PROJECT_ROOT / "core-daemon"
UI_DIR = PROJECT_ROOT / "desktop-ui"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from ai.pii_redactor import redact_payload, redact_text  # noqa: E402
from api.app import create_app  # noqa: E402
from config import AppConfig  # noqa: E402
from engine.net_client import NetDaemonClient  # noqa: E402
from saas.license import issue_license_key, verify_license_key  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_pii_redaction_strips_all_secrets() -> None:
    sample = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234567890 "
        "api_key=sk-1234567890abcdefghij password=MySuperSecret99 "
        "email: alice@example.com OTP: 849201 cookie: session_id=abcdef1234567890xyz"
    )
    res = redact_text(sample)
    assert res.count >= 5
    for leaked in ("MySuperSecret99", "sk-1234567890abcdefghij", "alice@example.com", "849201", "abcdef1234567890xyz"):
        assert leaked not in res.text

    nested, cnt = redact_payload({"password": "p123", "nested": {"cookie": "c=123456789012345"}})
    assert cnt >= 2
    assert nested["password"] == "[REDACTED_FIELD]"
    assert nested["nested"]["cookie"] == "[REDACTED_FIELD]"


def test_signed_license_issue_verify_and_tamper_detection() -> None:
    key = issue_license_key("ws_default", tier="enterprise", days=30)
    payload = verify_license_key(key)
    assert payload["tier"] == "enterprise"
    assert payload["max_profiles"] == 10000
    with pytest.raises(ValueError):
        verify_license_key(key[:-4] + "ffff")


@pytest.mark.asyncio
async def test_go_net_daemon_live_auth_forwarding_and_kill_switch() -> None:
    net_exe = PROJECT_ROOT / "net-daemon" / "netdaemon.exe"
    assert net_exe.is_file(), "netdaemon.exe must be compiled"

    # Spin up a tiny mock upstream HTTP proxy that requires Basic auth user1:pass1
    expected_auth = "Basic " + base64.b64encode(b"user1:pass1").decode("ascii")
    received_headers: list[str] = []

    class MockUpstreamProxy(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            auth = self.headers.get("Proxy-Authorization", "")
            received_headers.append(auth)
            if auth != expected_auth:
                self.send_response(407)
                self.end_headers()
                return
            body = json.dumps({"ip": "203.0.113.42", "via": "mock-upstream"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    up_port = _free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", up_port), MockUpstreamProxy)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    ctrl_port = _free_port()
    client = NetDaemonClient(str(net_exe), host="127.0.0.1", port=ctrl_port, token="test-tok")
    try:
        client.start(wait_timeout=5.0)
        h = await client.health()
        assert h["status"] == "ok"

        route = await client.create_route("prf_test_go", {
            "type": "http",
            "host": "127.0.0.1",
            "port": up_port,
            "username": "user1",
            "password": "pass1",
            "kill_switch": True,
        })
        listen_addr = route["listen_addr"]

        # Send plain HTTP request via Go Net-Daemon (Chrome never sends credentials!)
        async with httpx.AsyncClient(proxy=f"http://{listen_addr}", timeout=5.0) as hc:
            r = await hc.get("http://example.test/ip")
            assert r.status_code == 200
            assert r.json()["ip"] == "203.0.113.42"
        assert received_headers and received_headers[0] == expected_auth

        # Engage live Kill-Switch -> must fail closed with 503 immediately
        await client.update_route("prf_test_go", blocked=True)
        async with httpx.AsyncClient(proxy=f"http://{listen_addr}", timeout=5.0) as hc:
            r2 = await hc.get("http://example.test/ip")
            assert r2.status_code == 503
            assert "Kill-Switch" in r2.text

        # Concurrent batch check through Go Net-Daemon
        checks = await client.check_proxies_batch([{
            "id": "p1",
            "probe_url": "http://example.test/ip",
            "upstream": {"type": "http", "host": "127.0.0.1", "port": up_port, "username": "user1", "password": "pass1"},
        }])
        assert checks[0]["ok"] is True
        assert checks[0]["egress_ip"] == "203.0.113.42"

        await client.delete_route("prf_test_go")
    finally:
        client.stop()
        srv.shutdown()
        srv.server_close()


def test_core_daemon_rest_rbac_mcp_ai_sync_and_patched_kernel(tmp_path: Path) -> None:
    # Use default_chromium_exe="" to match clean CI environments where no local Chrome is pre-installed
    cfg = AppConfig(data_dir=tmp_path / "data", net_daemon_port=_free_port(), default_chromium_exe="")
    app = create_app(cfg, auto_start_net_daemon=False)

    with TestClient(app) as tc:
        # 1. Bootstrap owner token
        tok = tc.get("/api/v1/system/bootstrap-token").json()["token"]
        assert tok.startswith("ad_live_")
        hdr = {"Authorization": f"Bearer {tok}"}

        # 2. Verify RBAC: create viewer user and ensure viewer is blocked from creating profiles
        u_resp = tc.post("/api/v1/users", headers=hdr, json={"email": "viewer@team.io", "password": "pw", "role": "viewer"})
        assert u_resp.status_code == 200
        viewer_hdr = {"Authorization": f"Bearer {u_resp.json()['api_token']}"}
        assert tc.post("/api/v1/profiles", headers=viewer_hdr, json={"name": "Nope"}).status_code == 403

        # 3. Verify encrypted proxy password in raw SQLite (never stored in plaintext!)
        prx = tc.post("/api/v1/proxies", headers=hdr, json={
            "protocol": "socks5", "host": "198.51.100.10", "port": 1080,
            "username": "u_socks", "password": "UltraSecretProxyPassword",
        }).json()
        raw_row = app.state.ctx.db._conn.execute("SELECT password_enc FROM proxies WHERE id=?", (prx["id"],)).fetchone()
        assert raw_row["password_enc"].startswith("enc:v1:")
        assert "UltraSecretProxyPassword" not in raw_row["password_enc"]
        assert app.state.ctx.db.get_proxy(prx["id"], include_secret=True)["password"] == "UltraSecretProxyPassword"

        # 4. Create intentionally mismatched Linux-on-Windows profile, run AI Audit + 1-Click Auto-Fix
        prof = tc.post("/api/v1/profiles", headers=hdr, json={
            "name": "CrossOS_Test", "os_family": "linux", "country": "US", "strict_offline_ai": True,
        }).json()
        audit1 = tc.post(f"/api/v1/ai/audit/{prof['id']}", headers=hdr).json()
        assert any(i["code"] == "cross_os_on_unpatched_kernel" for i in audit1["issues"])

        fix = tc.post(f"/api/v1/ai/autofix/{prof['id']}", headers=hdr).json()
        assert fix["new_audit"]["trust_score"] > audit1["trust_score"]

        # 5. Built-in MCP Server JSON-RPC 2.0 end-to-end
        init_r = tc.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).json()
        assert init_r["result"]["serverInfo"]["name"] == "ai-antidetect-os"

        tools_r = tc.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
        tool_names = {t["name"] for t in tools_r["result"]["tools"]}
        assert {"profiles_create", "audit_profile", "selector_resolve", "copilot_plan"}.issubset(tool_names)

        # Call MCP profiles_create + cookies_import + selector_resolve (self-healing 0-token test!)
        call_create = tc.post("/mcp", headers=hdr, json={
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "profiles_create", "arguments": {"name": "MCP_Agent_01", "country": "JP"}},
        }).json()
        created_mcp_prof = json.loads(call_create["result"]["content"][0]["text"])
        assert created_mcp_prof["fingerprint"]["timezone"] == "Asia/Tokyo"

        # Self-healing test: AXTree heal -> Cache hit (0 tokens) -> DOM mutation -> Re-heal (0 tokens)
        ax_v1 = [{"role": "button", "name": "Save Settings", "selector": "button.btn-save-v1"}]
        r_heal1 = tc.post("/api/v1/ai/selector/resolve", headers=hdr, json={
            "domain": "shop.example.com", "intent": "Save Settings", "ax_nodes": ax_v1,
        }).json()
        assert r_heal1["selector"] == "button.btn-save-v1"
        assert r_heal1["tokens_used"] == 0

        r_cache = tc.post("/api/v1/ai/selector/resolve", headers=hdr, json={
            "domain": "shop.example.com", "intent": "Save Settings", "ax_nodes": ax_v1,
        }).json()
        assert r_cache["strategy"] == "cache_hit"
        assert r_cache["tokens_used"] == 0

        ax_v2 = [{"role": "button", "name": "Save Settings", "selector": "button.new-hashed-xyz99"}]
        r_heal2 = tc.post("/api/v1/ai/selector/resolve", headers=hdr, json={
            "domain": "shop.example.com", "intent": "Save Settings", "ax_nodes": ax_v2,
        }).json()
        assert r_heal2["selector"] == "button.new-hashed-xyz99"
        assert r_heal2["healed"] is True

        # 6. AI Ops Copilot plan + execute (Vietnamese natural-language command)
        plan = tc.post("/api/v1/ai/copilot/plan", headers=hdr, json={"instruction": "tạo 3 profile US Windows rồi audit tất cả profile"}).json()
        assert len(plan["actions"]) == 2
        exec_res = tc.post("/api/v1/ai/copilot/execute", headers=hdr, json={"actions": plan["actions"]}).json()
        assert exec_res["executed"] == 2

        # 7. Cloud Delta Sync (AES-256-GCM encrypted, excludes Cache/, preserves Cookies & Preferences)
        pdir = app.state.ctx.launcher.profile_dir(prof["id"])
        (pdir / "Default" / "Network").mkdir(parents=True, exist_ok=True)
        (pdir / "Default" / "Cache").mkdir(parents=True, exist_ok=True)
        (pdir / "Default" / "Preferences").write_text('{"ok":true}', encoding="utf-8")
        (pdir / "Default" / "Network" / "Cookies").write_bytes(b"SQLITE_COOKIE_DATA")
        (pdir / "Default" / "Cache" / "big_junk.bin").write_bytes(b"X" * 50000)

        push_meta = tc.post(f"/api/v1/profiles/{prof['id']}/sync/push", headers=hdr).json()
        assert push_meta["version"] == 1
        assert push_meta["manifest"]["files_count"] == 2  # Cache excluded!

        cleaned = tc.post(f"/api/v1/profiles/{prof['id']}/clean-cache", headers=hdr).json()
        assert cleaned["removed_bytes"] >= 50000

        # Wipe Preferences & restore from encrypted cloud vault
        (pdir / "Default" / "Preferences").unlink()
        pull_res = tc.post(f"/api/v1/profiles/{prof['id']}/sync/pull", headers=hdr).json()
        assert pull_res["restored_files"] == 2
        assert (pdir / "Default" / "Preferences").read_text(encoding="utf-8") == '{"ok":true}'

        # 8. Test Chromium CI package_kernel.py -> KernelManager patched kernel detection + zero-CDP launch args!
        mock_build = tmp_path / "mock_out_release"
        mock_build.mkdir()
        (mock_build / "chrome.exe").write_bytes(b"MZ_FAKE_PATCHED_CHROME")
        pkg_zip = tmp_path / "patched_kernel.zip"
        pkg_script = PROJECT_ROOT / "chromium-ci" / "scripts" / "package_kernel.py"
        rc = subprocess.run([
            sys.executable, str(pkg_script),
            "--build-dir", str(mock_build),
            "--version", "158.0.8127.88",
            "--platform", "win64",
            "--output-zip", str(pkg_zip),
        ], check=True)
        assert rc.returncode == 0
        kdir = cfg.kernels_root / "ad-patched-158"
        with zipfile.ZipFile(pkg_zip, "r") as zf:
            zf.extractall(kdir)

        k_list = tc.get("/api/v1/kernels", headers=hdr).json()["kernels"]
        patched_k = next(k for k in k_list if k["id"] == "ad-patched-158")
        assert patched_k["is_patched"] is True
        args = app.state.ctx.launcher.build_launch_args(
            kernel=patched_k,
            user_data_dir=pdir,
            fp=prof["fingerprint"],
            config_file=pdir / "ad_profile_config.json",
            proxy_listen="127.0.0.1:44444",
            cdp_port=None,
        )
        assert any(a.startswith("--ad-config=") for a in args)
        assert not any("--remote-debugging-port" in a for a in args)
        assert "--disable-quic" in args

        # 9. Test GitHub Kernel Hub catalog, fingerprint-chromium native C++ flag mapping, and Auto-Call Snippets!
        gh_cat = tc.get("/api/v1/github/catalog", headers=hdr).json()["repos"]
        assert any(r["id"] == "fingerprint-chromium" and r["repo"] == "adryfish/fingerprint-chromium" for r in gh_cat)
        assert any(r["id"] == "patchright" for r in gh_cat)
        assert any(r["id"] == "camoufox" for r in gh_cat)

        fc_dir = cfg.kernels_root / "fingerprint-chromium" / "chrome-win"
        fc_dir.mkdir(parents=True, exist_ok=True)
        (fc_dir / "chrome.exe").write_bytes(b"MZ_FAKE_FC")
        (fc_dir / "ad_patch_manifest.json").write_text(json.dumps({
            "name": "Fingerprint Chromium 148",
            "engine": "chromium",
            "kernel_type": "fingerprint_chromium",
            "version": "148.0.0.0",
        }), encoding="utf-8")
        fc_k = next(k for k in tc.get("/api/v1/kernels", headers=hdr).json()["kernels"] if k["id"] == "fingerprint-chromium")
        assert fc_k["is_patched"] is True
        assert fc_k["kernel_type"] == "fingerprint_chromium"
        fc_args = app.state.ctx.launcher.build_launch_args(
            kernel=fc_k, user_data_dir=pdir, fp=prof["fingerprint"],
            config_file=pdir / "ad_profile_config.json", proxy_listen="127.0.0.1:45555", cdp_port=None,
        )
        assert any(a.startswith("--fingerprint=") for a in fc_args)
        assert "--fingerprint-brand=Chrome" in fc_args
        assert any(a.startswith("--fingerprint-platform=") for a in fc_args)
        assert any(a.startswith("--timezone=") for a in fc_args)
        assert not any("--remote-debugging-port" in a for a in fc_args)

        snips = tc.get(f"/api/v1/profiles/{prof['id']}/auto-call-snippets", headers=hdr).json()["snippets"]
        assert "connect_over_cdp" in snips["patchright_python"]
        assert "BrowserConfig" in snips["browser_use_ai_agent"]
        assert "AntiDetectClient" in snips["python_sdk"]
        assert "connectOverCDP" in snips["nodejs_playwright"]


def test_pyside6_desktop_ui_headless_smoke() -> None:
    if str(UI_DIR) not in sys.path:
        sys.path.insert(0, str(UI_DIR))
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    code = (
        "import sys; sys.path.insert(0, r'" + str(UI_DIR) + "'); "
        "from PySide6.QtWidgets import QApplication; "
        "from api_client import CoreDaemonClient; "
        "from main_window import MainWindow; "
        "app = QApplication([]); "
        "print('PYSIDE6_UI_IMPORT_OK')"
    )
    res = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
    assert "PYSIDE6_UI_IMPORT_OK" in res.stdout
