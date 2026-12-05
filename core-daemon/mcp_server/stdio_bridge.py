"""Stdio MCP bridge so Antigravity, Claude Desktop, and Cursor can connect directly to the Core Daemon."""
from __future__ import annotations

import json
import os
import sys

import httpx


def main() -> None:
    base_url = os.environ.get("AI_ANTIDETECT_API_URL", "http://127.0.0.1:18420").rstrip("/")
    token = os.environ.get("AI_ANTIDETECT_API_TOKEN", "").strip()
    if not token:
        try:
            r = httpx.get(f"{base_url}/api/v1/system/bootstrap-token", timeout=3.0)
            if r.status_code == 200:
                token = r.json().get("token", "")
        except Exception:
            pass

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    client = httpx.Client(timeout=60.0)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            resp = client.post(f"{base_url}/mcp", headers=headers, json=req)
            out = resp.json()
        except Exception as exc:
            out = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000, "message": str(exc)}}
        if req.get("id") is not None:
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
