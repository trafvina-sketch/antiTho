"""Real-Device Fingerprint Corpus, Deterministic Seed Generator, and Coherence Validator."""
from __future__ import annotations

import hashlib
import random
import re
from typing import Any

COUNTRY_LOCALE_TZ: dict[str, tuple[str, str]] = {
    "US": ("en-US", "America/New_York"),
    "GB": ("en-GB", "Europe/London"),
    "CA": ("en-CA", "America/Toronto"),
    "AU": ("en-AU", "Australia/Sydney"),
    "DE": ("de-DE", "Europe/Berlin"),
    "FR": ("fr-FR", "Europe/Paris"),
    "JP": ("ja-JP", "Asia/Tokyo"),
    "KR": ("ko-KR", "Asia/Seoul"),
    "SG": ("en-SG", "Asia/Singapore"),
    "VN": ("vi-VN", "Asia/Ho_Chi_Minh"),
    "NL": ("nl-NL", "Europe/Amsterdam"),
    "ES": ("es-ES", "Europe/Madrid"),
    "IT": ("it-IT", "Europe/Rome"),
    "BR": ("pt-BR", "America/Sao_Paulo"),
    "MX": ("es-MX", "America/Mexico_City"),
    "IN": ("en-IN", "Asia/Kolkata"),
    "ID": ("id-ID", "Asia/Jakarta"),
    "TH": ("th-TH", "Asia/Bangkok"),
    "PH": ("en-PH", "Asia/Manila"),
    "PL": ("pl-PL", "Europe/Warsaw"),
    "SE": ("sv-SE", "Europe/Stockholm"),
    "CH": ("de-CH", "Europe/Zurich"),
    "TW": ("zh-TW", "Asia/Taipei"),
    "HK": ("zh-HK", "Asia/Hong_Kong"),
}

# Curated real-world hardware profiles (coherent OS + GPU + WebGL limits + Screen + Fonts)
REAL_DEVICE_CORPUS: list[dict[str, Any]] = [
    {
        "id": "win11_rtx4060_fhd",
        "os_family": "windows",
        "os_version": "15.0.0",
        "platform": "Win32",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1040, "dpr": 1.0},
        "hardware_concurrency": 12,
        "device_memory": 8,
        "font_pack": "windows_11_standard",
        "speech_voices": ["Microsoft David - English (United States)", "Microsoft Zira - English (United States)"],
    },
    {
        "id": "win11_intel_iris_xe_laptop",
        "os_family": "windows",
        "os_version": "15.0.0",
        "platform": "Win32",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl_vendor": "Google Inc. (Intel)",
        "webgl_renderer": "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1032, "dpr": 1.25},
        "hardware_concurrency": 8,
        "device_memory": 8,
        "font_pack": "windows_11_standard",
        "speech_voices": ["Microsoft David - English (United States)", "Microsoft Mark - English (United States)"],
    },
    {
        "id": "win10_gtx1660_fhd",
        "os_family": "windows",
        "os_version": "10.0.0",
        "platform": "Win32",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1040, "dpr": 1.0},
        "hardware_concurrency": 8,
        "device_memory": 8,
        "font_pack": "windows_10_standard",
        "speech_voices": ["Microsoft David - English (United States)", "Microsoft Zira - English (United States)"],
    },
    {
        "id": "win11_amd_rx6600_qhd",
        "os_family": "windows",
        "os_version": "15.0.0",
        "platform": "Win32",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl_vendor": "Google Inc. (AMD)",
        "webgl_renderer": "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 2560, "height": 1440, "avail_width": 2560, "avail_height": 1400, "dpr": 1.0},
        "hardware_concurrency": 16,
        "device_memory": 8,
        "font_pack": "windows_11_standard",
        "speech_voices": ["Microsoft David - English (United States)", "Microsoft Zira - English (United States)"],
    },
    {
        "id": "win11_intel_uhd770_office",
        "os_family": "windows",
        "os_version": "15.0.0",
        "platform": "Win32",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl_vendor": "Google Inc. (Intel)",
        "webgl_renderer": "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1040, "dpr": 1.0},
        "hardware_concurrency": 12,
        "device_memory": 8,
        "font_pack": "windows_11_standard",
        "speech_voices": ["Microsoft David - English (United States)", "Microsoft Zira - English (United States)"],
    },
    {
        "id": "macos_m3_air_retina",
        "os_family": "macos",
        "os_version": "14.6.1",
        "platform": "MacIntel",
        "ua_os": "Macintosh; Intel Mac OS X 10_15_7",
        "webgl_vendor": "Google Inc. (Apple)",
        "webgl_renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1470, "height": 956, "avail_width": 1470, "avail_height": 880, "dpr": 2.0},
        "hardware_concurrency": 8,
        "device_memory": 8,
        "font_pack": "macos_sonoma_standard",
        "speech_voices": ["Samantha", "Alex"],
    },
    {
        "id": "linux_mesa_intel_fhd",
        "os_family": "linux",
        "os_version": "6.8.0",
        "platform": "Linux x86_64",
        "ua_os": "X11; Linux x86_64",
        "webgl_vendor": "Google Inc. (Intel)",
        "webgl_renderer": "ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2), OpenGL 4.6)",
        "webgl_max_texture_size": 16384,
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1053, "dpr": 1.0},
        "hardware_concurrency": 8,
        "device_memory": 8,
        "font_pack": "linux_ubuntu_standard",
        "speech_voices": [],
    },
]

FONT_PACKS: dict[str, list[str]] = {
    "windows_11_standard": [
        "Arial", "Calibri", "Cambria", "Candara", "Comic Sans MS", "Consolas",
        "Constantia", "Corbel", "Courier New", "Georgia", "Impact", "Lucida Console",
        "Microsoft Sans Serif", "Palatino Linotype", "Segoe UI", "Segoe UI Emoji",
        "Segoe UI Variable", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana",
    ],
    "windows_10_standard": [
        "Arial", "Calibri", "Cambria", "Candara", "Comic Sans MS", "Consolas",
        "Courier New", "Georgia", "Impact", "Lucida Console", "Microsoft Sans Serif",
        "Segoe UI", "Segoe UI Emoji", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana",
    ],
    "macos_sonoma_standard": [
        "American Typewriter", "Arial", "Avenir", "Avenir Next", "Courier New",
        "Futura", "Geneva", "Georgia", "Gill Sans", "Helvetica", "Helvetica Neue",
        "Lucida Grande", "Menlo", "Monaco", "Optima", "Palatino", "SF Pro",
        "Times New Roman", "Trebuchet MS", "Verdana",
    ],
    "linux_ubuntu_standard": [
        "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif", "Liberation Mono",
        "Liberation Sans", "Liberation Serif", "Noto Sans", "Noto Serif", "Ubuntu", "Ubuntu Mono",
    ],
}


def canonical_accept_language(locale: str) -> str:
    loc = (locale or "en-US").strip().replace("_", "-")
    parts = [p for p in loc.split("-") if p]
    primary = f"{parts[0].lower()}-{parts[1].upper()}" if len(parts) >= 2 else parts[0].lower()
    lang_only = parts[0].lower()
    tags: list[str] = [primary]
    if lang_only not in tags:
        tags.append(lang_only)
    if lang_only != "en":
        tags.extend(["en-US", "en"])
    return ",".join(tags)


def deterministic_seed_pack(seed_name: str) -> dict[str, int]:
    digest = hashlib.sha256(seed_name.encode("utf-8")).digest()
    return {
        "master_seed": int.from_bytes(digest[0:4], "big"),
        "canvas_seed": int.from_bytes(digest[4:8], "big"),
        "webgl_seed": int.from_bytes(digest[8:12], "big"),
        "audio_seed": int.from_bytes(digest[12:16], "big"),
        "rects_seed": int.from_bytes(digest[16:20], "big"),
        "media_device_seed": int.from_bytes(digest[20:24], "big"),
    }


def compose_fingerprint(
    seed_name: str,
    os_family: str = "windows",
    country: str = "US",
    chrome_full_version: str = "158.0.8127.88",
    device_id: str = "",
) -> dict[str, Any]:
    """Selects a coherent real-device fingerprint from the corpus and attaches deterministic native C++ seeds."""
    os_norm = (os_family or "windows").lower()
    pool = [d for d in REAL_DEVICE_CORPUS if d["os_family"] == os_norm] or REAL_DEVICE_CORPUS
    if device_id:
        exact = [d for d in pool if d["id"] == device_id]
        chosen = exact[0] if exact else pool[0]
    else:
        rng = random.Random(hashlib.sha256(f"{seed_name}:{os_norm}".encode()).hexdigest())
        chosen = rng.choice(pool)

    major = (chrome_full_version.split(".")[0] if chrome_full_version else "158").strip()
    cc = (country or "US").upper()
    locale, tz = COUNTRY_LOCALE_TZ.get(cc, ("en-US", "America/New_York"))
    seeds = deterministic_seed_pack(seed_name)

    ua = f"Mozilla/5.0 ({chosen['ua_os']}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    platform_ch = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}.get(chosen["os_family"], "Windows")
    arch = "arm" if chosen["os_family"] == "macos" else "x86"

    return {
        "corpus_device_id": chosen["id"],
        "os_family": chosen["os_family"],
        "platform": chosen["platform"],
        "user_agent": ua,
        "chrome_full_version": chrome_full_version,
        "chrome_major": major,
        "ua_ch": {
            "brands": [
                {"brand": "Google Chrome", "version": major},
                {"brand": "Chromium", "version": major},
                {"brand": "Not.A-Brand", "version": "99"},
            ],
            "fullVersionList": [
                {"brand": "Google Chrome", "version": chrome_full_version},
                {"brand": "Chromium", "version": chrome_full_version},
                {"brand": "Not.A-Brand", "version": "99.0.0.0"},
            ],
            "platform": platform_ch,
            "platformVersion": chosen["os_version"],
            "architecture": arch,
            "bitness": "64",
            "mobile": False,
            "model": "",
            "wow64": False,
        },
        "webgl_vendor": chosen["webgl_vendor"],
        "webgl_renderer": chosen["webgl_renderer"],
        "webgl_max_texture_size": chosen["webgl_max_texture_size"],
        "screen": dict(chosen["screen"]),
        "hardware_concurrency": chosen["hardware_concurrency"],
        "device_memory": chosen["device_memory"],
        "font_pack": chosen["font_pack"],
        "fonts": list(FONT_PACKS.get(chosen["font_pack"], [])),
        "speech_voices": list(chosen["speech_voices"]),
        "country": cc,
        "locale": locale,
        "accept_language": canonical_accept_language(locale),
        "timezone": tz,
        "geolocation": {"latitude": 0.0, "longitude": 0.0, "accuracy": 25.0},
        "webrtc": {
            "mode": "altered",  # altered (native C++) | disable_non_proxied_udp (stock fallback)
            "public_ip": "",
            "local_ip": f"192.168.{(seeds['master_seed'] % 200) + 1}.{(seeds['media_device_seed'] % 240) + 10}",
        },
        "native_seeds": seeds,
        "media_devices": {
            "audioinput": 1 + (seeds["media_device_seed"] % 2),
            "audiooutput": 1 + ((seeds["media_device_seed"] >> 3) % 2),
            "videoinput": 1,
        },
    }


def validate_coherence(fp: dict[str, Any], host_os: str = "windows", kernel_is_patched: bool = False) -> list[dict[str, str]]:
    """Returns structured coherence issues with severity (high/medium/low) and auto_fix hint."""
    issues: list[dict[str, str]] = []
    if not fp:
        return [{"code": "empty_fp", "severity": "high", "message": "Fingerprint trống.", "fix": "regenerate"}]

    os_fam = (fp.get("os_family") or "windows").lower()
    ua = fp.get("user_agent") or ""
    plat = fp.get("platform") or ""
    renderer = fp.get("webgl_renderer") or ""
    locale = fp.get("locale") or ""
    al = fp.get("accept_language") or ""
    tz = fp.get("timezone") or ""

    if os_fam == "windows" and ("Windows NT" not in ua or plat != "Win32"):
        issues.append({"code": "ua_platform_mismatch", "severity": "high", "message": "UA/Platform không khớp hệ điều hành Windows.", "fix": "align_os"})
    if os_fam == "macos" and ("Mac OS X" not in ua or plat != "MacIntel"):
        issues.append({"code": "ua_platform_mismatch", "severity": "high", "message": "UA/Platform không khớp macOS.", "fix": "align_os"})
    if os_fam == "linux" and ("Linux" not in ua or "Linux" not in plat):
        issues.append({"code": "ua_platform_mismatch", "severity": "high", "message": "UA/Platform không khớp Linux.", "fix": "align_os"})

    if os_fam == "windows" and ("Mesa" in renderer or "Apple" in renderer):
        issues.append({"code": "webgl_os_mismatch", "severity": "high", "message": "WebGL Renderer không khớp Windows Direct3D11.", "fix": "align_webgl"})
    if os_fam == "linux" and "Direct3D" in renderer:
        issues.append({"code": "webgl_os_mismatch", "severity": "high", "message": "Profile Linux nhưng đang khai WebGL Direct3D11 của Windows.", "fix": "align_webgl"})

    if not kernel_is_patched and os_fam != host_os.lower():
        issues.append({
            "code": "cross_os_on_unpatched_kernel",
            "severity": "high",
            "message": f"Đang giả lập OS '{os_fam}' trên máy chủ '{host_os}' với kernel Chromium stock chưa patch C++ (lộ Font/DirectWrite/Skia).",
            "fix": "match_host_os_or_use_patched_kernel",
        })

    if not kernel_is_patched:
        issues.append({
            "code": "stock_kernel_shared_hardware",
            "severity": "medium",
            "message": "Kernel Chromium hiện tại là bản stock CfT (chưa build C++ patch) — Canvas/WebGL/Audio thực tế vẫn dùng chung phần cứng máy chủ.",
            "fix": "build_patched_kernel_via_ci",
        })

    expected_al = canonical_accept_language(locale)
    if al != expected_al:
        issues.append({"code": "accept_language_non_canonical", "severity": "medium", "message": f"Accept-Language '{al}' chưa chuẩn hóa theo locale '{locale}'.", "fix": "fix_accept_language"})

    if "/" not in tz:
        issues.append({"code": "invalid_timezone", "severity": "high", "message": f"Timezone '{tz}' không đúng chuẩn IANA.", "fix": "sync_geo"})

    m = re.search(r"Chrome/(\d+)", ua)
    ua_major = m.group(1) if m else ""
    ch_major = str(fp.get("chrome_major") or "")
    if ua_major and ch_major and ua_major != ch_major:
        issues.append({"code": "ua_ch_version_mismatch", "severity": "high", "message": f"UA Chrome/{ua_major} lệch với Client Hints {ch_major}.", "fix": "align_version"})

    if not fp.get("native_seeds"):
        issues.append({"code": "missing_native_seeds", "severity": "low", "message": "Thiếu bộ deterministic native_seeds cho C++ Engine.", "fix": "generate_seeds"})

    return issues
