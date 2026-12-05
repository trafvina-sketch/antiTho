"""Standard JSON-RPC 2.0 MCP Server exposing AI-Native Anti-Detect OS tools with RBAC & License guardrails."""
from __future__ import annotations

import json
from typing import Any

from saas.auth import require_license_feature, require_permission

MCP_PROTOCOL_VERSION = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "profiles_list",
        "description": "List browser profiles in the workspace with optional search, group, or tag filter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "search": {"type": "string"},
                "tag": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "profiles_create",
        "description": "Create an isolated browser profile using the Real-Device Fingerprint Corpus.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "os_family": {"type": "string", "enum": ["windows", "macos", "linux"], "default": "windows"},
                "country": {"type": "string", "default": "US"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "proxy_id": {"type": "string"},
                "strict_offline_ai": {"type": "boolean", "default": False},
            },
            "required": ["name"],
        },
    },
    {
        "name": "profiles_start",
        "description": "Launch a browser profile through the Go Net-Daemon (with fail-closed Kill-Switch) and optional CDP port.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_id": {"type": "string"},
                "enable_cdp": {"type": "boolean", "default": True},
                "start_url": {"type": "string", "default": "about:blank"},
                "headless": {"type": "boolean", "default": False},
                "skip_proxy_check": {"type": "boolean", "default": False},
            },
            "required": ["profile_id"],
        },
    },
    {
        "name": "profiles_stop",
        "description": "Gracefully stop a running browser profile, release its lock and Go proxy route, and optionally clean cache.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_id": {"type": "string"},
                "auto_clean_cache": {"type": "boolean", "default": False},
            },
            "required": ["profile_id"],
        },
    },
    {
        "name": "audit_profile",
        "description": "Run AI Leak & Coherence Audit on a profile to compute its Trust Score (0-100) and detect mismatches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_id": {"type": "string"},
                "with_ai_summary": {"type": "boolean", "default": False},
            },
            "required": ["profile_id"],
        },
    },
    {
        "name": "auto_fix_profile",
        "description": "Apply 1-Click Auto-Fix to repair fingerprint coherence, OS/WebGL alignment, and proxy geo sync.",
        "inputSchema": {
            "type": "object",
            "properties": {"profile_id": {"type": "string"}},
            "required": ["profile_id"],
        },
    },
    {
        "name": "cookies_import",
        "description": "Parse and stage Netscape .txt or JSON cookies for a specific profile.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_id": {"type": "string"},
                "raw_cookies": {"type": "string"},
            },
            "required": ["profile_id", "raw_cookies"],
        },
    },
    {
        "name": "copilot_plan",
        "description": "Convert a natural-language Vietnamese or English operations request into a previewable batch action plan.",
        "inputSchema": {
            "type": "object",
            "properties": {"instruction": {"type": "string"}},
            "required": ["instruction"],
        },
    },
    {
        "name": "selector_resolve",
        "description": "Resolve a web UI element using 0-token Selector Cache + Accessibility Tree self-healing + Hybrid LLM fallback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "intent": {"type": "string"},
                "ax_nodes": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["domain", "intent", "ax_nodes"],
        },
    },
    {
        "name": "system_resources",
        "description": "Inspect real-time host CPU, available RAM, running profile count, and safe concurrency budget.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class MCPDispatcher:
    """Handles MCP JSON-RPC 2.0 requests against Core Daemon services."""

    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx

    async def handle_rpc(self, user: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        req_id = payload.get("id")
        method = payload.get("method", "")
        params = payload.get("params") or {}

        try:
            require_permission(user, "mcp:use")
            require_license_feature(self.ctx.db, user["workspace_id"], "mcp_server")

            if method == "initialize":
                result = {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "ai-antidetect-os", "version": "2.0.0"},
                }
            elif method in ("notifications/initialized", "ping"):
                result = {}
            elif method == "tools/list":
                result = {"tools": MCP_TOOLS}
            elif method == "tools/call":
                tool_name = params.get("name", "")
                args = params.get("arguments") or {}
                tool_out = await self._call_tool(user, tool_name, args)
                result = {
                    "content": [{"type": "text", "text": json.dumps(tool_out, ensure_ascii=False, indent=2)}],
                    "isError": False,
                }
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except PermissionError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": str(exc)}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}

    async def _call_tool(self, user: dict[str, Any], name: str, args: dict[str, Any]) -> Any:
        ws = user["workspace_id"]
        actor = user["id"]

        if name == "profiles_list":
            require_permission(user, "profiles:read")
            items, total = self.ctx.db.list_profiles(ws, search=args.get("search", ""), tag=args.get("tag", ""), limit=int(args.get("limit", 50)))
            return {"total": total, "profiles": items}

        if name == "profiles_create":
            require_permission(user, "profiles:write")
            from engine.fingerprint_corpus import compose_fingerprint
            try:
                kernel = self.ctx.kernels.resolve_kernel("default")
                chrome_ver = kernel.get("version", "158.0.8127.88")
            except Exception:
                chrome_ver = "158.0.8127.88"
            fp = compose_fingerprint(
                seed_name=args["name"],
                os_family=args.get("os_family", "windows"),
                country=args.get("country", "US"),
                chrome_full_version=chrome_ver,
            )
            prof = self.ctx.db.create_profile(ws, {
                "name": args["name"],
                "os_family": args.get("os_family", "windows"),
                "proxy_id": args.get("proxy_id"),
                "tags": args.get("tags") or [],
                "strict_offline_ai": bool(args.get("strict_offline_ai", False)),
                "fingerprint": fp,
            })
            self.ctx.db.log_audit(ws, actor, "mcp.profiles_create", "profile", prof["id"], {"name": prof["name"]})
            return prof

        if name == "profiles_start":
            require_permission(user, "profiles:launch")
            res = await self.ctx.launcher.launch(
                profile_id=args["profile_id"],
                actor_id=actor,
                enable_cdp=bool(args.get("enable_cdp", True)),
                start_url=args.get("start_url", "about:blank"),
                headless=bool(args.get("headless", False)),
                skip_proxy_check=bool(args.get("skip_proxy_check", False)),
            )
            self.ctx.db.log_audit(ws, actor, "mcp.profiles_start", "profile", args["profile_id"], res)
            return res

        if name == "profiles_stop":
            require_permission(user, "profiles:launch")
            return await self.ctx.launcher.stop(args["profile_id"], auto_clean_cache=bool(args.get("auto_clean_cache", False)))

        if name == "audit_profile":
            require_permission(user, "ai:use")
            return await self.ctx.auditor.audit_profile(args["profile_id"], with_ai_summary=bool(args.get("with_ai_summary", False)))

        if name == "auto_fix_profile":
            require_permission(user, "profiles:write")
            return await self.ctx.auditor.auto_fix_profile(args["profile_id"])

        if name == "cookies_import":
            require_permission(user, "profiles:write")
            from engine.cookie_manager import parse_cookies, stage_cookies_for_profile
            parsed = parse_cookies(args["raw_cookies"])
            path = stage_cookies_for_profile(self.ctx.launcher.profile_dir(args["profile_id"]), parsed)
            return {"profile_id": args["profile_id"], "imported_count": len(parsed), "staged_path": str(path)}

        if name == "copilot_plan":
            require_permission(user, "ai:use")
            return await self.ctx.copilot.plan(ws, args["instruction"])

        if name == "selector_resolve":
            require_permission(user, "ai:use")
            return await self.ctx.self_healing.resolve_selector(
                workspace_id=ws,
                domain=args["domain"],
                intent=args["intent"],
                ax_nodes=args.get("ax_nodes") or [],
            )

        if name == "system_resources":
            return self.ctx.scheduler.snapshot(self.ctx.launcher.running_count())

        raise ValueError(f"Unknown MCP tool: {name}")
