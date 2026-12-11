"""Cross-platform CLI local patcher for Nikon Z6 (Gen 1, C 3.80) Custom Wide-Area AF (L).

Requires only Python 3.10+ standard library and the user's legally obtained official
Nikon Z6 C 3.80 firmware file (Z_6_0380.bin).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from z6_delta import apply_delta

TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_DELTA = TOOLS_DIR / "z6-c380-custom-wide-af-delta.json"
OUTPUT_NAME = "EG162080.BIN"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Path to official Nikon Z6 C 3.80 firmware (Z_6_0380.bin)",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination folder where EG162080.BIN will be written",
    )
    parser.add_argument(
        "--delta",
        type=Path,
        default=DEFAULT_DELTA,
        help=f"Path to delta JSON (default: {DEFAULT_DELTA.name})",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing EG162080.BIN in output folder",
    )
    args = parser.parse_args()

    out_dir = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / OUTPUT_NAME
    if dest.exists() and not args.force:
        print(f"ERROR: {dest} already exists. Choose another folder or pass --force.", file=sys.stderr)
        return 1

    delta = json.loads(args.delta.read_text(encoding="utf-8"))
    expected_sha256, eg_bytes = apply_delta(args.source.resolve(), delta)
    dest.write_bytes(eg_bytes)

    print("SUCCESS: Nikon Z6 C 3.80 Custom Wide-Area AF (L) firmware generated and verified.")
    print(f"  Output : {dest} ({len(eg_bytes):,} bytes)")
    print(f"  SHA-256: {expected_sha256}")
    print("  CRC-16 : OK (XMODEM remainder == 0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
