"""Multi-layer GeoIP resolver: Offline MaxMind MMDB (0ms, unlimited) + Multi-HTTPS Consensus fallback."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx

from engine.fingerprint_corpus import COUNTRY_LOCALE_TZ, canonical_accept_language


class GeoIPService:
    def __init__(self, mmdb_path: str = "") -> None:
        self.mmdb_path = mmdb_path
        self._mmdb_reader = None
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._init_mmdb()

    def _init_mmdb(self) -> None:
        if not self.mmdb_path or not Path(self.mmdb_path).is_file():
            return
        try:
            import geoip2.database  # type: ignore
            self._mmdb_reader = geoip2.database.Reader(self.mmdb_path)
        except Exception:
            self._mmdb_reader = None

    def lookup_ip_offline(self, ip: str) -> dict[str, Any] | None:
        if not self._mmdb_reader or not ip:
            return None
        try:
            resp = self._mmdb_reader.city(ip)
            cc = (resp.country.iso_code or "").upper()
            tz = resp.location.time_zone or COUNTRY_LOCALE_TZ.get(cc, ("en-US", "America/New_York"))[1]
            locale = COUNTRY_LOCALE_TZ.get(cc, ("en-US", tz))[0]
            return {
                "ip": ip,
                "country": cc,
                "city": resp.city.name or "",
                "timezone": tz,
                "locale": locale,
                "accept_language": canonical_accept_language(locale),
                "latitude": float(resp.location.latitude or 0.0),
                "longitude": float(resp.location.longitude or 0.0),
                "asn": "",
                "source": "offline_mmdb",
            }
        except Exception:
            return None

    async def resolve_ip(self, ip: str, timeout: float = 6.0) -> dict[str, Any]:
        now = time.monotonic()
        cached = self._cache.get(ip)
        if cached and cached[0] > now:
            return dict(cached[1])

        offline = self.lookup_ip_offline(ip)
        if offline:
            self._cache[ip] = (now + 3600, offline)
            return offline

        # Multi-HTTPS consensus fallback (never tied to single HTTP ip-api 45rpm endpoint)
        candidates: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=timeout) as client:
            for provider, url in [
                ("ipwho.is", f"https://ipwho.is/{ip}" if ip else "https://ipwho.is/"),
                ("ipapi.co", f"https://ipapi.co/{ip}/json/" if ip else "https://ipapi.co/json/"),
            ]:
                try:
                    r = await client.get(url, headers={"Accept": "application/json"})
                    if r.status_code != 200:
                        continue
                    data = r.json()
                    if provider == "ipwho.is" and data.get("success", True):
                        cc = (data.get("country_code") or "").upper()
                        tz = (data.get("timezone") or {}).get("id") if isinstance(data.get("timezone"), dict) else data.get("timezone")
                        if cc:
                            candidates.append({
                                "ip": data.get("ip") or ip,
                                "country": cc,
                                "city": data.get("city") or "",
                                "timezone": tz or COUNTRY_LOCALE_TZ.get(cc, ("en-US", "America/New_York"))[1],
                                "latitude": float(data.get("latitude") or 0.0),
                                "longitude": float(data.get("longitude") or 0.0),
                                "asn": str((data.get("connection") or {}).get("asn") or ""),
                                "org": str((data.get("connection") or {}).get("org") or ""),
                                "source": provider,
                            })
                    elif provider == "ipapi.co" and not data.get("error"):
                        cc = (data.get("country_code") or "").upper()
                        if cc:
                            candidates.append({
                                "ip": data.get("ip") or ip,
                                "country": cc,
                                "city": data.get("city") or "",
                                "timezone": data.get("timezone") or COUNTRY_LOCALE_TZ.get(cc, ("en-US", "America/New_York"))[1],
                                "latitude": float(data.get("latitude") or 0.0),
                                "longitude": float(data.get("longitude") or 0.0),
                                "asn": str(data.get("asn") or ""),
                                "org": str(data.get("org") or ""),
                                "source": provider,
                            })
                except Exception:
                    continue

        if not candidates:
            return {}

        chosen = dict(candidates[0])
        cc = chosen["country"]
        locale = COUNTRY_LOCALE_TZ.get(cc, ("en-US", chosen["timezone"]))[0]
        chosen["locale"] = locale
        chosen["accept_language"] = canonical_accept_language(locale)
        chosen["consensus_sources"] = [c["source"] for c in candidates]
        chosen["consensus_conflict"] = len({(c["country"], c["timezone"]) for c in candidates}) > 1
        self._cache[chosen["ip"] or ip] = (now + 600, chosen)
        return chosen

    def apply_geo_to_fingerprint(self, fp: dict[str, Any], geo: dict[str, Any]) -> dict[str, Any]:
        """Overwrites profile region/tz/locale/geolocation/WebRTC public IP coherently from measured egress geo."""
        out = dict(fp)
        if not geo or not geo.get("timezone"):
            raise ValueError("Cannot apply empty or timezone-less geo (fail-closed)")
        cc = (geo.get("country") or out.get("country") or "US").upper()
        locale = geo.get("locale") or COUNTRY_LOCALE_TZ.get(cc, ("en-US", geo["timezone"]))[0]
        out["country"] = cc
        out["timezone"] = geo["timezone"]
        out["locale"] = locale
        out["accept_language"] = canonical_accept_language(locale)
        out["geolocation"] = {
            "latitude": float(geo.get("latitude") or 0.0),
            "longitude": float(geo.get("longitude") or 0.0),
            "accuracy": 25.0,
        }
        webrtc = dict(out.get("webrtc") or {"mode": "altered"})
        if geo.get("ip"):
            webrtc["public_ip"] = geo["ip"]
        out["webrtc"] = webrtc
        out["_egress_geo"] = geo
        return out
