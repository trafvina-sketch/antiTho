"""Packages a compiled Chromium out/Release build with ad_patch_manifest.json for KernelManager auto-detection."""
from __future__ import annotations

import argparse
import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

KEEP_EXTENSIONS = {".exe", ".dll", ".pak", ".bin", ".dat", ".json", ".manifest", ".so"}
KEEP_DIRS = {"locales", "resources", "MEIPreload"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Package patched Chromium build for AI-Native Anti-Detect OS")
    parser.add_argument("--build-dir", required=True, help="Path to chromium/src/out/Release")
    parser.add_argument("--version", required=True, help="Chromium full version e.g. 158.0.8127.88")
    parser.add_argument("--platform", default="win64", choices=["win64", "linux64"])
    parser.add_argument("--output-zip", required=True, help="Destination .zip path")
    args = parser.parse_args()

    build_dir = Path(args.build_dir).resolve()
    out_zip = Path(args.output_zip).resolve()
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    manifest = {
        "name": f"AI-AntiDetect Patched Chromium {args.version}",
        "engine": "chromium",
        "version": args.version,
        "platform": args.platform,
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "patches": [
            "ad_runtime_config",
            "canvas_deterministic_noise",
            "webgl_native_override",
            "audio_deterministic_noise",
            "clientrects_subpixel",
            "font_sandbox",
            "hardware_memory_native",
            "webrtc_altered_mode",
            "cdp_stealth",
            "proprietary_codecs_widevine",
        ],
    }

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("ad_patch_manifest.json", json.dumps(manifest, indent=2))
        if build_dir.is_dir():
            for item in build_dir.iterdir():
                if item.is_file() and (item.suffix.lower() in KEEP_EXTENSIONS or item.name in ("chrome", "chrome.exe")):
                    zf.write(item, arcname=item.name)
                elif item.is_dir() and item.name in KEEP_DIRS:
                    for sub in item.rglob("*"):
                        if sub.is_file():
                            zf.write(sub, arcname=sub.relative_to(build_dir).as_posix())

    print(f"[OK] Packaged kernel archive -> {out_zip} ({out_zip.stat().st_size / (1024*1024):.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
