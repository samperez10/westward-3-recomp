#!/usr/bin/env python3
"""Validate a Westward III: Gold Rush retail install against the build this port targets.

Fails closed. A different release has different code addresses, so a lift from
the wrong binary produces plausible-looking C that is actually broken.

Usage:
    python3 tools/verify_assets.py --dir "/path/to/Westward III - Gold Rush"
    python3 tools/verify_assets.py --dir ... --freelevels "/path/to/freelevels" --json manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REQUIRED = {
    "Westward_III .exe": (
        6_731_776,
        "2f9ddd29b9b7907ffabeea3b511ac52deb5f852e80f1d1cd95d2cb4e751c389e",
    ),
    "assets.ww3": (
        45_666_472,
        "a1ed1d52ac9fa06bd021e74f912687103f2521b2be23c4021bf41174b23c91ab",
    ),
    "common.ww3": (
        431_314,
        "ff3418c35c790e9dddaee3467ad2d548439e7952628a44063a7ee478b6b79cf8",
    ),
    "WestwardIII_00.data": (
        123_059,
        "af2c7c9537e806324e67c1634111c93be051b7110c6fd784b8d0410d595b6105",
    ),
    "WestwardIII_01.data": (
        407_102,
        "64e4ff4599c62b7988c96fa18f3c1908d4353cfee8b90b28295f832d9d550400",
    ),
    "main.cs": (
        9_825,
        "0b03727585b820967c2c4a84e5506092baa24fc351a971f211948afa71da1672",
    ),
}

OPTIONAL = {
    "opengl2d3d.dll": 274_432,
    "glu2d3d.dll": 90_112,
    "OpenAL32.dll": 86_016,
    "wrap_oal.dll": 262_144,
    "unicows.dll": 258_352,
    "slgwcsvs.dll": 872_448,
}

EXPECTED_FREELEVELS = (
    "FreshFishFjord",
    "GreenGrass_and_HighHills",
    "LonghornFalls",
)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dir", required=True, type=Path, help="retail install directory")
    ap.add_argument("--freelevels", type=Path, default=None, help="optional extracted freelevels directory")
    ap.add_argument("--json", type=Path, help="write a manifest here")
    args = ap.parse_args()

    if not args.dir.is_dir():
        print(f"not a directory: {args.dir}", file=sys.stderr)
        return 1

    manifest: dict = {"dir": str(args.dir.resolve()), "files": {}, "freelevels": {}, "ok": True}
    print(f"{'file':24s} {'size':>11s}  status")
    print("-" * 54)

    for name, (size, digest) in REQUIRED.items():
        path = args.dir / name
        entry = {"expected_size": size, "expected_sha256": digest}
        if not path.is_file():
            print(f"{name:24s} {'-':>11s}  MISSING")
            entry["status"] = "missing"
            manifest["ok"] = False
        else:
            got_size = path.stat().st_size
            got_hash = sha256(path)
            entry.update(actual_size=got_size, actual_sha256=got_hash)
            if got_size != size or got_hash != digest:
                print(f"{name:24s} {got_size:>11,}  MISMATCH (not the supported build)")
                entry["status"] = "mismatch"
                manifest["ok"] = False
            else:
                print(f"{name:24s} {got_size:>11,}  ok")
                entry["status"] = "ok"
        manifest["files"][name] = entry

    for name, size in OPTIONAL.items():
        path = args.dir / name
        if path.is_file():
            got = path.stat().st_size
            print(f"{name:24s} {got:>11,}  {'ok' if got == size else 'size differs'}")
            manifest["files"][name] = {
                "actual_size": got,
                "expected_size": size,
                "status": "ok" if got == size else "size_differs",
            }
        else:
            print(f"{name:24s} {'-':>11s}  missing (optional)")

    if args.freelevels is not None:
        print("-" * 54)
        if not args.freelevels.is_dir():
            print(f"freelevels dir missing: {args.freelevels}", file=sys.stderr)
            manifest["ok"] = False
        else:
            for lvl in EXPECTED_FREELEVELS:
                d0 = args.freelevels / lvl / "$0"
                d1 = args.freelevels / lvl / "$1"
                f0 = sorted(p.name for p in d0.iterdir() if p.is_file()) if d0.is_dir() else []
                f1 = sorted(p.name for p in d1.iterdir() if p.is_file()) if d1.is_dir() else []
                ok_lvl = bool(f0) and any(n.endswith(".mis.dso") for n in f1) and any(n.endswith(".ter") for n in f1)
                print(f"freelevel/{lvl:24s} {len(f0)+len(f1):>4d} files  {'ok' if ok_lvl else 'INCOMPLETE'}")
                manifest["freelevels"][lvl] = {"ok": ok_lvl, "$0": f0, "$1": f1}
                if not ok_lvl:
                    manifest["ok"] = False

    print("-" * 54)
    print("SUPPORTED BUILD" if manifest["ok"] else "NOT THE SUPPORTED BUILD")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(manifest, indent=2) + "\n")
        print(f"manifest written to {args.json}")
    return 0 if manifest["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
