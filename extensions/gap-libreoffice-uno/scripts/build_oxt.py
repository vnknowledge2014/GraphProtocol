#!/usr/bin/env python3
"""Build a deterministic LibreOffice `.oxt` archive with SHA-256 checksum (`DOC-016`, `ADR-065`)."""

from __future__ import annotations

import argparse
import hashlib
import zipfile
from pathlib import Path

EXT_ROOT = Path(__file__).resolve().parent.parent
FIXED_DATE_TIME = (2026, 12, 30, 0, 0, 0)
PACKAGE_FILES = (
    "META-INF/manifest.xml",
    "description.xml",
    "Addons.xcu",
    "README.md",
    "python/gap_uno_bridge.py",
)


def build_oxt(out_path: Path) -> str:
    """Write a bit-reproducible `.oxt` ZIP archive and return its lowercase SHA-256 hex digest."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in sorted(PACKAGE_FILES):
            src = EXT_ROOT / rel
            data = src.read_bytes()
            zi = zipfile.ZipInfo(filename=rel, date_time=FIXED_DATE_TIME)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zf.writestr(zi, data)
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    sha_path = Path(f"{out_path}.sha256")
    sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8")
    return digest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="Output .oxt file path")
    args = ap.parse_args()
    out = Path(args.out)
    digest = build_oxt(out)
    print(f"BUILT {out} sha256={digest}")


if __name__ == "__main__":
    main()
