"""Production Profile Launcher: Go Net-Daemon routing, native C++ config handoff, fail-closed geo, lock & cleanup."""
from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from engine.geoip import GeoIPService
from engine.kernel_manager import KernelManager
from engine.net_client import NetDaemonClient
from engine.resource_scheduler import ResourceScheduler
from saas.cloud_sync import clean_profile_cache
from storage.db import Database


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def write_chromium_anti_leak_prefs(user_data_dir: Path, locale: str = "en-US", webrtc_mode: str = "disable_non_proxied_udp") -> None:
    pref_path = user_data_dir / "Default" / "Preferences"
    pref_path.parent.mkdir(parents=True, exist_ok=True)
    prefs: dict[str, Any] = {}
    if pref_path.is_file():
        try:
            prefs = json.loads(pref_path.read_text(encoding="utf-8-sig"))
        except Exception:
            prefs = {}
    prefs.setdefault("dns_over_https", {})["mode"] = "off"
    prefs.setdefault("dns_prefetching", {})["enabled"] = False
    prefs.setdefault("net", {})["network_prediction_options"] = 2
    webrtc = prefs.setdefault("webrtc", {})
    webrtc["ip_handling_policy"] = webrtc_mode
    webrtc["nonproxied_udp_enabled"] = False
    webrtc["multiple_routes_enabled"] = False
    prefs.setdefault("intl", {})["accept_languages"] = locale
    tmp = pref_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(prefs, ensure_ascii=False), encoding="utf-8")
    tmp.replace(pref_path)


class ProfileLauncher:
    def __init__(
        self,
        db: Database,
        profiles_root: Path,
        kernels: KernelManager,
        net_client: NetDaemonClient,
        geoip: GeoIPService,
        scheduler: ResourceScheduler,
    ) -> None:
        self.db = db
        self.profiles_root = profiles_root
        self.kernels = kernels
        self.net_client = net_client
        self.geoip = geoip
        self.scheduler = scheduler
        self._lock = threading.RLock()
        self._running: dict[str, dict[str, Any]] = {}

    def profile_dir(self, profile_id: str) -> Path:
        return self.profiles_root / profile_id

    def running_count(self) -> int:
        with self._lock:
            self._reap_exited()
            return len(self._running)

    def running_info(self, profile_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._reap_exited()
            entry = self._running.get(profile_id)
            if not entry:
                return None
            return {
                "profile_id": profile_id,
                "pid": entry["proc"].pid,
                "cdp_port": entry.get("cdp_port"),
                "cdp_url": f"http://127.0.0.1:{entry['cdp_port']}" if entry.get("cdp_port") else None,
                "proxy_listen": entry.get("proxy_listen"),
                "kernel_id": entry["kernel"]["id"],
                "kernel_type": entry["kernel"].get("kernel_type", "stock_cft"),
                "kernel_patched": entry["kernel"]["is_patched"],
                "started_at": entry["started_at"],
            }

    def list_running(self) -> list[dict[str, Any]]:
        with self._lock:
            self._reap_exited()
            return [self.running_info(pid) for pid in list(self._running.keys()) if self.running_info(pid)]

    def _reap_exited(self) -> None:
        dead = [pid for pid, e in self._running.items() if e["proc"].poll() is not None]
        for pid in dead:
            self._running.pop(pid, None)
            self.db.release_profile_lock(pid)
            self.db.update_profile(pid, {"status": "ready"})

    def build_launch_args(
        self,
        kernel: dict[str, Any],
        user_data_dir: Path,
        fp: dict[str, Any],
        config_file: Path,
        proxy_listen: str = "",
        cdp_port: int | None = None,
        start_url: str = "about:blank",
        headless: bool = False,
    ) -> list[str]:
        kernel_type = kernel.get("kernel_type") or ("ad_custom_patched" if kernel.get("is_patched") else "stock_cft")
        args = [
            kernel["exe_path"],
            f"--user-data-dir={user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--dns-over-https-mode=off",
            "--disable-quic",  # Prevents UDP 443 leak outside TCP proxy tunnels
            "--disable-blink-features=AutomationControlled",
            f"--lang={fp.get('locale', 'en-US')}",
            f"--accept-lang={fp.get('accept_language', 'en-US,en')}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]
        scr = fp.get("screen") or {}
        w = int(scr.get("avail_width") or scr.get("width") or 1280)
        h = int(scr.get("avail_height") or scr.get("height") or 800)
        args.append(f"--window-size={min(w, 1600)},{min(h, 960)}")

        if proxy_listen:
            args.append(f"--proxy-server=http://{proxy_listen}")

        if kernel_type == "fingerprint_chromium":
            # Native C++ anti-fingerprint flags for adryfish/fingerprint-chromium
            seeds = fp.get("native_seeds") or {}
            seed_val = int(seeds.get("master_seed") or 202601) & 0x7FFFFFFF
            os_plat = (fp.get("os_family") or "windows").lower()
            os_ver = ((fp.get("ua_ch") or {}).get("platformVersion")) or ("15.0.0" if os_plat == "windows" else "14.6.1")
            args.extend([
                f"--fingerprint={seed_val}",
                "--fingerprint-brand=Chrome",
                f"--fingerprint-platform={os_plat}",
                f"--fingerprint-platform-version={os_ver}",
            ])
            if fp.get("hardware_concurrency"):
                args.append(f"--fingerprint-hardware-concurrency={int(fp['hardware_concurrency'])}")
            if fp.get("timezone"):
                args.append(f"--timezone={fp['timezone']}")
        elif kernel_type == "ad_custom_patched":
            # Native C++ patched Chromium reads deterministic fingerprint seed config directly (zero CDP exposure!)
            if fp.get("user_agent"):
                args.append(f"--user-agent={fp['user_agent']}")
            args.append(f"--ad-config={config_file}")
        else:
            # Stock CfT fallback
            if fp.get("user_agent"):
                args.append(f"--user-agent={fp['user_agent']}")

        if cdp_port:
            args.extend([
                "--remote-debugging-address=127.0.0.1",
                f"--remote-debugging-port={cdp_port}",
            ])

        if headless:
            args.extend(["--headless=new", "--disable-gpu"])

        args.append(start_url)
        return args

    async def launch(
        self,
        profile_id: str,
        actor_id: str = "system",
        enable_cdp: bool = False,
        start_url: str = "about:blank",
        headless: bool = False,
        force_resource: bool = False,
        skip_proxy_check: bool = False,
    ) -> dict[str, Any]:
        profile = self.db.get_profile(profile_id)
        if not profile:
            raise ValueError(f"Profile not found: {profile_id}")

        with self._lock:
            self._reap_exited()
            if profile_id in self._running:
                return self.running_info(profile_id) or {}

        ok_res, reason = self.scheduler.can_launch(self.running_count(), force=force_resource)
        if not ok_res:
            raise RuntimeError(reason)

        if not self.db.acquire_profile_lock(profile_id, holder=f"run:{actor_id}", ttl_seconds=3600):
            raise RuntimeError(f"Profile {profile_id} is locked by another machine/user")

        proxy_listen = ""
        fp = dict(profile.get("fingerprint") or {})
        try:
            kernel = self.kernels.resolve_kernel(profile.get("kernel_id", "default"))
            udd = self.profile_dir(profile_id)
            udd.mkdir(parents=True, exist_ok=True)

            # Wire proxy via Go Net-Daemon (1 process handles all profiles!)
            if profile.get("proxy_id"):
                prx = self.db.get_proxy(profile["proxy_id"], include_secret=True)
                if not prx:
                    raise RuntimeError("Assigned proxy record no longer exists")
                upstream = {
                    "type": prx["protocol"],
                    "host": prx["host"],
                    "port": int(prx["port"]),
                    "username": prx.get("username", ""),
                    "password": prx.get("password", ""),
                    "kill_switch": True,
                }
                if not skip_proxy_check:
                    checks = await self.net_client.check_proxies_batch([{"id": prx["id"], "upstream": upstream}])
                    if not checks or not checks[0].get("ok"):
                        err = checks[0].get("error") if checks else "no response"
                        self.db.update_proxy_health(prx["id"], status="dead")
                        raise RuntimeError(f"Fail-closed: proxy {prx['host']}:{prx['port']} unreachable ({err})")
                    egress_ip = checks[0].get("egress_ip", "")
                    lat = int(checks[0].get("latency_ms", -1))
                    geo = await self.geoip.resolve_ip(egress_ip) if egress_ip else {}
                    if geo and geo.get("timezone"):
                        fp = self.geoip.apply_geo_to_fingerprint(fp, geo)
                        self.db.update_proxy_health(
                            prx["id"],
                            status="slow" if lat > 800 else "ok",
                            latency_ms=lat,
                            ip=egress_ip,
                            country=geo.get("country", ""),
                            city=geo.get("city", ""),
                            timezone_id=geo.get("timezone", ""),
                            asn=geo.get("asn", ""),
                        )
                        self.db.update_profile(profile_id, {"fingerprint": fp})
                route = await self.net_client.create_route(profile_id, upstream)
                proxy_listen = route["listen_addr"]

            # Write native C++ fingerprint config + anti-leak prefs
            cfg_file = udd / "ad_profile_config.json"
            cfg_file.write_text(json.dumps(fp, ensure_ascii=False, indent=2), encoding="utf-8")
            write_chromium_anti_leak_prefs(udd, locale=fp.get("accept_language", "en-US,en"))

            # Only expose CDP port when automation/MCP explicitly needs it
            cdp_port = _free_port() if enable_cdp else None
            argv = self.build_launch_args(
                kernel=kernel,
                user_data_dir=udd,
                fp=fp,
                config_file=cfg_file,
                proxy_listen=proxy_listen,
                cdp_port=cdp_port,
                start_url=start_url,
                headless=headless,
            )

            flags = 0
            if hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
                flags |= subprocess.CREATE_NEW_PROCESS_GROUP
            proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)

            with self._lock:
                self._running[profile_id] = {
                    "proc": proc,
                    "cdp_port": cdp_port,
                    "proxy_listen": proxy_listen,
                    "kernel": kernel,
                    "started_at": time.time(),
                }
            self.db.update_profile(profile_id, {"status": "running"})
            return self.running_info(profile_id) or {}
        except Exception:
            if proxy_listen:
                try:
                    await self.net_client.delete_route(profile_id)
                except Exception:
                    pass
            self.db.release_profile_lock(profile_id)
            raise

    async def stop(self, profile_id: str, auto_clean_cache: bool = False) -> dict[str, Any]:
        with self._lock:
            entry = self._running.pop(profile_id, None)
        cleaned = {"removed_mb": 0.0}
        if entry:
            proc = entry["proc"]
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)
            if entry.get("proxy_listen"):
                try:
                    await self.net_client.delete_route(profile_id)
                except Exception:
                    pass
        if auto_clean_cache:
            cleaned = clean_profile_cache(self.profile_dir(profile_id))
        self.db.release_profile_lock(profile_id)
        self.db.update_profile(profile_id, {"status": "ready"})
        return {"profile_id": profile_id, "stopped": bool(entry), "cache_cleaned": cleaned}

    async def stop_all(self) -> None:
        with self._lock:
            pids = list(self._running.keys())
        for pid in pids:
            await self.stop(pid)
