"""Commercial Core Daemon FastAPI Server: REST API v1 + Built-in MCP Endpoint + RBAC + Go Net-Daemon orchestration."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from ai.auditor import ProfileAuditor
from ai.copilot import OpsCopilot
from ai.llm_router import HybridLLMRouter
from ai.self_healing import SelfHealingEngine
from config import AppConfig
from engine.auto_caller import generate_auto_call_snippets
from engine.cookie_manager import export_netscape, parse_cookies, read_staged_cookies, stage_cookies_for_profile
from engine.fingerprint_corpus import REAL_DEVICE_CORPUS, compose_fingerprint
from engine.geoip import GeoIPService
from engine.github_hub import GitHubHubService
from engine.kernel_manager import KernelManager
from engine.launcher import ProfileLauncher
from engine.net_client import NetDaemonClient
from engine.resource_scheduler import ResourceScheduler
from mcp_server.server import MCPDispatcher
from saas.auth import RBACError, require_license_feature, require_permission
from saas.cloud_sync import CloudSyncService, clean_profile_cache
from saas.license import issue_license_key, verify_license_key
from storage.db import Database


@dataclass
class ServiceContext:
    cfg: AppConfig
    db: Database
    net_client: NetDaemonClient
    geoip: GeoIPService
    kernels: KernelManager
    github_hub: GitHubHubService
    scheduler: ResourceScheduler
    sync_svc: CloudSyncService
    launcher: ProfileLauncher
    llm: HybridLLMRouter
    auditor: ProfileAuditor
    self_healing: SelfHealingEngine
    copilot: OpsCopilot
    mcp: MCPDispatcher


def build_context(cfg: AppConfig | None = None) -> ServiceContext:
    c = cfg or AppConfig()
    c.ensure_dirs()
    db = Database(c.db_path)
    net_client = NetDaemonClient(c.net_daemon_exe, host=c.net_daemon_host, port=c.net_daemon_port, token=c.net_daemon_token)
    geoip = GeoIPService(c.geoip_mmdb_path)
    kernels = KernelManager(c.kernels_root, default_exe=c.default_chromium_exe)
    github_hub = GitHubHubService(c.kernels_root)
    scheduler = ResourceScheduler()
    sync_svc = CloudSyncService(db, db.crypto, c.sync_staging_root)
    launcher = ProfileLauncher(db, c.profiles_root, kernels, net_client, geoip, scheduler)
    llm = HybridLLMRouter(db)
    auditor = ProfileAuditor(db, kernels, llm)
    self_healing = SelfHealingEngine(db, llm)
    copilot = OpsCopilot(db, auditor, net_client, sync_svc, llm, c.profiles_root)
    ctx = ServiceContext(
        cfg=c, db=db, net_client=net_client, geoip=geoip, kernels=kernels, github_hub=github_hub,
        scheduler=scheduler, sync_svc=sync_svc, launcher=launcher,
        llm=llm, auditor=auditor, self_healing=self_healing, copilot=copilot,
        mcp=None,  # type: ignore
    )
    ctx.mcp = MCPDispatcher(ctx)
    return ctx


# ---------- Pydantic Request Models ----------
class CreateGroupReq(BaseModel):
    name: str
    color: str = "#3b82f6"


class CreateProxyReq(BaseModel):
    name: str = ""
    protocol: str = "http"
    host: str
    port: int
    username: str = ""
    password: str = ""
    rotation_url: str = ""
    tags: list[str] = Field(default_factory=list)


class BulkImportProxyReq(BaseModel):
    lines: str
    default_protocol: str = "http"
    tags: list[str] = Field(default_factory=list)


class CreateProfileReq(BaseModel):
    name: str
    group_id: str | None = None
    proxy_id: str | None = None
    kernel_id: str = "default"
    os_family: str = "windows"
    country: str = "US"
    device_id: str = ""
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    strict_offline_ai: bool = False


class UpdateProfileReq(BaseModel):
    name: str | None = None
    group_id: str | None = None
    proxy_id: str | None = None
    kernel_id: str | None = None
    os_family: str | None = None
    tags: list[str] | None = None
    notes: str | None = None
    strict_offline_ai: bool | None = None


class LaunchProfileReq(BaseModel):
    enable_cdp: bool = False
    start_url: str = "about:blank"
    headless: bool = False
    force_resource: bool = False
    skip_proxy_check: bool = False


class StopProfileReq(BaseModel):
    auto_clean_cache: bool = False


class KillSwitchReq(BaseModel):
    blocked: bool


class CookiesImportReq(BaseModel):
    raw_cookies: str


class CreateUserReq(BaseModel):
    email: str
    password: str
    role: str = "operator"
    display_name: str = ""


class ActivateLicenseReq(BaseModel):
    license_key: str


class IssueLicenseReq(BaseModel):
    tier: str = "enterprise"
    days: int = 365


class AIConfigReq(BaseModel):
    cloud_base_url: str | None = None
    cloud_model: str | None = None
    cloud_api_key: str | None = None
    ollama_enabled: bool | None = None
    ollama_url: str | None = None
    ollama_model: str | None = None
    pii_redaction: bool | None = None
    strict_offline: bool | None = None
    cache_ttl_sec: int | None = None


class CopilotPlanReq(BaseModel):
    instruction: str


class CopilotExecReq(BaseModel):
    actions: list[dict[str, Any]]


class SelectorResolveReq(BaseModel):
    domain: str
    intent: str
    ax_nodes: list[dict[str, Any]]
    strict_offline: bool = False


class RecordSkillReq(BaseModel):
    name: str
    description: str = ""
    events: list[dict[str, Any]]


def create_app(cfg: AppConfig | None = None, auto_start_net_daemon: bool = True) -> FastAPI:
    ctx = build_context(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if auto_start_net_daemon and ctx.cfg.net_daemon_exe:
            try:
                ctx.net_client.start()
            except Exception:
                pass
        yield
        await ctx.launcher.stop_all()
        ctx.net_client.stop()
        ctx.db.close()

    app = FastAPI(title="AI-Native Anti-Detect Browser OS", version="2.0.0", lifespan=lifespan)
    app.state.ctx = ctx

    def get_current_user(authorization: str = Header(default="")) -> dict[str, Any]:
        token = authorization.replace("Bearer ", "").strip()
        user = ctx.db.get_user_by_token(token)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid or missing Bearer API token")
        return user

    def _guard(user: dict[str, Any], perm: str, feature: str = "") -> None:
        try:
            require_permission(user, perm)
            if feature:
                require_license_feature(ctx.db, user["workspace_id"], feature)
        except RBACError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    # ---------- System & Bootstrap ----------
    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        net_ok = False
        net_info: dict[str, Any] = {}
        try:
            net_info = await ctx.net_client.health()
            net_ok = True
        except Exception as exc:
            net_info = {"error": str(exc)}
        return {
            "status": "ok",
            "version": "2.0.0",
            "net_daemon_ok": net_ok,
            "net_daemon": net_info,
            "running_profiles": ctx.launcher.running_count(),
            "kernels_count": len(ctx.kernels.list_kernels()),
        }

    @app.get("/api/v1/system/bootstrap-token")
    async def bootstrap_token(request: Request) -> dict[str, Any]:
        client_host = request.client.host if request.client else ""
        if client_host not in ("127.0.0.1", "::1", "testclient", "localhost"):
            raise HTTPException(status_code=403, detail="Bootstrap token is localhost-only")
        return {"token": ctx.db.get_setting("local_owner_api_token", "")}

    @app.get("/api/v1/system/resources")
    async def system_resources(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return ctx.scheduler.snapshot(ctx.launcher.running_count())

    # ---------- SaaS Auth, RBAC & Licensing ----------
    @app.get("/api/v1/auth/me")
    async def auth_me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        lic = ctx.db.get_license(user["workspace_id"])
        return {
            "user": {k: v for k, v in user.items() if k not in ("password_hash", "api_token_hash")},
            "license": lic,
        }

    @app.get("/api/v1/users")
    async def list_users(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "users:manage", "rbac")
        return {"users": ctx.db.list_users(user["workspace_id"])}

    @app.post("/api/v1/users")
    async def create_user(req: CreateUserReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "users:manage", "rbac")
        created, raw_token = ctx.db.create_user(user["workspace_id"], req.email, req.password, req.role, req.display_name)
        ctx.db.log_audit(user["workspace_id"], user["id"], "user.create", "user", created["id"], {"role": req.role})
        return {"user": created, "api_token": raw_token}

    @app.get("/api/v1/license")
    async def get_license(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return ctx.db.get_license(user["workspace_id"]) or {}

    @app.post("/api/v1/license/issue")
    async def issue_license(req: IssueLicenseReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "license:manage")
        key = issue_license_key(user["workspace_id"], tier=req.tier, days=req.days)
        return {"license_key": key}

    @app.post("/api/v1/license/activate")
    async def activate_license(req: ActivateLicenseReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "license:manage")
        try:
            payload = verify_license_key(req.license_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        lic = ctx.db.update_license(
            workspace_id=user["workspace_id"],
            tier=payload["tier"],
            max_profiles=payload["max_profiles"],
            max_seats=payload["max_seats"],
            features=payload["features"],
            signed_key=req.license_key,
            expires_at=payload["exp"],
        )
        ctx.db.log_audit(user["workspace_id"], user["id"], "license.activate", "license", lic.get("id", ""), {"tier": payload["tier"]})
        return lic

    # ---------- Groups & Fingerprint Corpus ----------
    @app.get("/api/v1/groups")
    async def list_groups(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:read")
        return {"groups": ctx.db.list_groups(user["workspace_id"])}

    @app.post("/api/v1/groups")
    async def create_group(req: CreateGroupReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        return ctx.db.create_group(user["workspace_id"], req.name, req.color)

    @app.get("/api/v1/corpus")
    async def list_corpus(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return {"devices": REAL_DEVICE_CORPUS}

    @app.get("/api/v1/kernels")
    async def list_kernels(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return {"kernels": ctx.kernels.list_kernels()}

    # ---------- GitHub Kernel & Automation Hub ----------
    @app.get("/api/v1/github/catalog")
    async def github_catalog(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return {"repos": ctx.github_hub.list_catalog()}

    @app.get("/api/v1/github/release/{item_id}")
    async def github_release(item_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        try:
            return await ctx.github_hub.fetch_latest_release(item_id)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/github/install/{item_id}")
    async def github_install(item_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "kernels:manage", "custom_kernels")
        try:
            res = await ctx.github_hub.install_github_kernel(item_id)
            ctx.db.log_audit(user["workspace_id"], user["id"], "kernel.install_github", "kernel", item_id, res)
            return res
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/profiles/{profile_id}/auto-call-snippets")
    async def profile_auto_call_snippets(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:read")
        prof = ctx.db.get_profile(profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Profile not found")
        api_url = f"http://{ctx.cfg.api_host}:{ctx.cfg.api_port}"
        return {
            "profile_id": profile_id,
            "snippets": generate_auto_call_snippets(api_url, profile_id, prof["name"]),
        }

    # ---------- Proxies ----------
    @app.get("/api/v1/proxies")
    async def list_proxies(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "proxies:read")
        return {"proxies": ctx.db.list_proxies(user["workspace_id"])}

    @app.post("/api/v1/proxies")
    async def create_proxy(req: CreateProxyReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "proxies:write")
        return ctx.db.create_proxy(user["workspace_id"], req.model_dump())

    @app.post("/api/v1/proxies/bulk-import")
    async def bulk_import_proxies(req: BulkImportProxyReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "proxies:write")
        created = []
        for raw_line in req.lines.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            proto = req.default_protocol
            if "://" in line:
                proto, line = line.split("://", 1)
            username, password = "", ""
            if "@" in line:
                creds, hostport = line.rsplit("@", 1)
                if ":" in creds:
                    username, password = creds.split(":", 1)
                parts = hostport.split(":")
                host, port = parts[0], int(parts[1])
            else:
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                host, port = parts[0], int(parts[1])
                if len(parts) >= 4:
                    username, password = parts[2], parts[3]
            prx = ctx.db.create_proxy(user["workspace_id"], {
                "protocol": proto.lower(),
                "host": host,
                "port": port,
                "username": username,
                "password": password,
                "tags": req.tags,
            })
            created.append(prx)
        return {"imported": len(created), "proxies": created}

    @app.post("/api/v1/proxies/check-all")
    async def check_all_proxies(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "proxies:read")
        proxies = ctx.db.list_proxies(user["workspace_id"], include_secret=True)
        items = [
            {
                "id": p["id"],
                "upstream": {
                    "type": p["protocol"], "host": p["host"], "port": p["port"],
                    "username": p.get("username", ""), "password": p.get("password", ""), "kill_switch": True,
                },
            }
            for p in proxies
        ]
        results = await ctx.net_client.check_proxies_batch(items) if items else []
        for r in results:
            ip = r.get("egress_ip", "")
            lat = int(r.get("latency_ms", -1))
            if r.get("ok"):
                geo = await ctx.geoip.resolve_ip(ip) if ip else {}
                ctx.db.update_proxy_health(
                    r["id"], status="slow" if lat > 800 else "ok", latency_ms=lat, ip=ip,
                    country=geo.get("country", ""), city=geo.get("city", ""), timezone_id=geo.get("timezone", ""), asn=geo.get("asn", ""),
                )
            else:
                ctx.db.update_proxy_health(r["id"], status="dead", latency_ms=lat)
        return {"checked": len(results), "results": results}

    @app.delete("/api/v1/proxies/{proxy_id}")
    async def delete_proxy(proxy_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "proxies:delete")
        return {"deleted": ctx.db.delete_proxy(proxy_id)}

    # ---------- Profiles ----------
    @app.get("/api/v1/profiles")
    async def list_profiles(search: str = "", group_id: str = "", tag: str = "", limit: int = 200, offset: int = 0, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:read")
        items, total = ctx.db.list_profiles(user["workspace_id"], search=search, group_id=group_id, tag=tag, limit=limit, offset=offset)
        running_map = {r["profile_id"]: r for r in ctx.launcher.list_running()}
        for it in items:
            it["runtime"] = running_map.get(it["id"])
        return {"total": total, "profiles": items}

    @app.post("/api/v1/profiles")
    async def create_profile(req: CreateProfileReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        try:
            kernel = ctx.kernels.resolve_kernel(req.kernel_id)
            version = kernel.get("version", "158.0.8127.88")
        except Exception:
            version = "158.0.8127.88"
        fp = compose_fingerprint(
            seed_name=req.name,
            os_family=req.os_family,
            country=req.country,
            chrome_full_version=version,
            device_id=req.device_id,
        )
        try:
            prof = ctx.db.create_profile(user["workspace_id"], {
                "name": req.name,
                "group_id": req.group_id,
                "proxy_id": req.proxy_id,
                "kernel_id": req.kernel_id,
                "os_family": req.os_family,
                "tags": req.tags,
                "notes": req.notes,
                "strict_offline_ai": req.strict_offline_ai,
                "fingerprint": fp,
            })
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ctx.db.log_audit(user["workspace_id"], user["id"], "profile.create", "profile", prof["id"], {"name": prof["name"]})
        return prof

    @app.patch("/api/v1/profiles/{profile_id}")
    async def update_profile(profile_id: str, req: UpdateProfileReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        fields = {k: v for k, v in req.model_dump().items() if v is not None}
        updated = ctx.db.update_profile(profile_id, fields)
        if not updated:
            raise HTTPException(status_code=404, detail="Profile not found")
        return updated

    @app.delete("/api/v1/profiles/{profile_id}")
    async def delete_profile(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:delete")
        await ctx.launcher.stop(profile_id)
        return {"deleted": ctx.db.delete_profile(profile_id)}

    @app.post("/api/v1/profiles/{profile_id}/start")
    async def start_profile(profile_id: str, req: LaunchProfileReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:launch")
        try:
            info = await ctx.launcher.launch(
                profile_id=profile_id,
                actor_id=user["id"],
                enable_cdp=req.enable_cdp,
                start_url=req.start_url,
                headless=req.headless,
                force_resource=req.force_resource,
                skip_proxy_check=req.skip_proxy_check,
            )
            ctx.db.log_audit(user["workspace_id"], user["id"], "profile.start", "profile", profile_id, info)
            return info
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/profiles/{profile_id}/stop")
    async def stop_profile(profile_id: str, req: StopProfileReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:launch")
        res = await ctx.launcher.stop(profile_id, auto_clean_cache=req.auto_clean_cache)
        ctx.db.log_audit(user["workspace_id"], user["id"], "profile.stop", "profile", profile_id, res)
        return res

    @app.post("/api/v1/profiles/{profile_id}/kill-switch")
    async def toggle_kill_switch(profile_id: str, req: KillSwitchReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:launch")
        return await ctx.net_client.update_route(profile_id, blocked=req.blocked)

    @app.post("/api/v1/profiles/{profile_id}/clean-cache")
    async def clean_cache(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        return clean_profile_cache(ctx.launcher.profile_dir(profile_id))

    @app.post("/api/v1/profiles/{profile_id}/cookies/import")
    async def import_cookies(profile_id: str, req: CookiesImportReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        parsed = parse_cookies(req.raw_cookies)
        path = stage_cookies_for_profile(ctx.launcher.profile_dir(profile_id), parsed)
        return {"imported": len(parsed), "path": str(path)}

    @app.get("/api/v1/profiles/{profile_id}/cookies/export")
    async def export_cookies(profile_id: str, fmt: str = "json", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:read")
        cookies = read_staged_cookies(ctx.launcher.profile_dir(profile_id))
        if fmt == "netscape":
            return {"format": "netscape", "count": len(cookies), "content": export_netscape(cookies)}
        return {"format": "json", "count": len(cookies), "cookies": cookies}

    @app.post("/api/v1/profiles/{profile_id}/sync/push")
    async def sync_push(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "sync:push", "cloud_sync")
        prof = ctx.db.get_profile(profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Profile not found")
        return ctx.sync_svc.push_profile(prof, ctx.launcher.profile_dir(profile_id), actor_id=user["id"])

    @app.post("/api/v1/profiles/{profile_id}/sync/pull")
    async def sync_pull(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "sync:pull", "cloud_sync")
        prof = ctx.db.get_profile(profile_id)
        if not prof:
            raise HTTPException(status_code=404, detail="Profile not found")
        try:
            return ctx.sync_svc.pull_profile(prof, ctx.launcher.profile_dir(profile_id), actor_id=user["id"])
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ---------- AI Intelligence Endpoints ----------
    @app.get("/api/v1/ai/config")
    async def get_ai_config(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use")
        cfg_d = ctx.llm.get_config()
        key = cfg_d.get("cloud_api_key", "")
        cfg_d["cloud_api_key_masked"] = (key[:4] + "****" + key[-4:]) if len(key) > 10 else ("****" if key else "")
        cfg_d.pop("cloud_api_key", None)
        return cfg_d

    @app.put("/api/v1/ai/config")
    async def put_ai_config(req: AIConfigReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:configure")
        ctx.llm.update_config(req.model_dump(exclude_none=True))
        return await get_ai_config(user)

    @app.get("/api/v1/ai/ollama-status")
    async def ollama_status(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return await ctx.llm.probe_ollama()

    @app.get("/api/v1/ai/usage")
    async def ai_usage(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use")
        return ctx.db.get_ai_usage_summary(user["workspace_id"])

    @app.post("/api/v1/ai/audit/{profile_id}")
    async def ai_audit(profile_id: str, with_ai_summary: bool = False, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use")
        return await ctx.auditor.audit_profile(profile_id, with_ai_summary=with_ai_summary)

    @app.post("/api/v1/ai/autofix/{profile_id}")
    async def ai_autofix(profile_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "profiles:write")
        return await ctx.auditor.auto_fix_profile(profile_id)

    @app.post("/api/v1/ai/copilot/plan")
    async def copilot_plan(req: CopilotPlanReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use", "ai_copilot")
        return await ctx.copilot.plan(user["workspace_id"], req.instruction)

    @app.post("/api/v1/ai/copilot/execute")
    async def copilot_execute(req: CopilotExecReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use", "ai_copilot")
        return await ctx.copilot.execute_plan(user["workspace_id"], user["id"], req.actions)

    @app.post("/api/v1/ai/selector/resolve")
    async def selector_resolve(req: SelectorResolveReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use", "self_healing_rpa")
        try:
            return await ctx.self_healing.resolve_selector(
                workspace_id=user["workspace_id"],
                domain=req.domain,
                intent=req.intent,
                ax_nodes=req.ax_nodes,
                strict_offline=req.strict_offline,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/ai/skills")
    async def list_skills(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use")
        return {"skills": ctx.db.list_skills(user["workspace_id"])}

    @app.post("/api/v1/ai/skills/record")
    async def record_skill(req: RecordSkillReq, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "ai:use", "self_healing_rpa")
        return ctx.self_healing.record_events_to_skill(user["workspace_id"], req.name, req.description, req.events)

    @app.get("/api/v1/audit-logs")
    async def audit_logs(limit: int = 100, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        _guard(user, "audit:read")
        return {"logs": ctx.db.list_audit_logs(user["workspace_id"], limit=limit)}

    # ---------- Built-in MCP Streamable HTTP Endpoint ----------
    @app.post("/mcp")
    async def mcp_endpoint(request: Request, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        body = await request.json()
        return await ctx.mcp.handle_rpc(user, body)

    return app
