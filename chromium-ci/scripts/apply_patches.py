"""Stages ad_runtime_config.{h,cc} and applies all numbered .patch files onto a Chromium src checkout."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply AI-Native Anti-Detect C++ patches to Chromium src")
    parser.add_argument("--chromium-src", required=True, help="Path to chromium/src checkout")
    parser.add_argument("--patches-dir", default=str(Path(__file__).resolve().parent.parent / "patches"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    src = Path(args.chromium_src).resolve()
    patches_dir = Path(args.patches_dir).resolve()
    if not src.is_dir():
        print(f"[ERROR] Chromium src directory not found: {src}", file=sys.stderr)
        return 1

    # 1. Stage native RuntimeConfig C++ module
    target_ad_dir = src / "third_party" / "blink" / "renderer" / "core" / "antidetect"
    print(f"[STAGE] Target native config dir: {target_ad_dir}")
    if not args.dry_run:
        target_ad_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("ad_runtime_config.h", "ad_runtime_config.cc"):
            shutil.copy2(patches_dir / fname, target_ad_dir / fname)
            print(f"  Copied {fname}")

    # 2. Apply any numbered .patch files in lexical order
    patch_files = sorted(patches_dir.glob("*.patch"))
    print(f"[PATCH] Found {len(patch_files)} .patch file(s) in {patches_dir}")
    for pf in patch_files:
        cmd = ["git", "-C", str(src), "apply", "--check" if args.dry_run else "--3way", str(pf)]
        print("  Running:", " ".join(cmd))
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[ERROR] Patch failed: {pf.name}\n{res.stderr}", file=sys.stderr)
            return res.returncode
    print("[OK] All patches staged/applied cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
