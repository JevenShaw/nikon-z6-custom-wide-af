"""Pure offset+bytes delta generator and applier for Nikon Z6 (Gen 1, C 3.80) EG firmware.

Stores ONLY the modified patch bytes (Cave 1 + Cave 2 + 16 hook jump sites + 2-byte CRC),
containing zero Nikon stock firmware code. Always verifies official Z_6_0380.bin SHA-256
before applying patches and verifies output SHA-256 + CRC-16/XMODEM remainder == 0.
"""
from __future__ import annotations

from base64 import b64decode, b64encode
import binascii
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
VENDOR_DIR = ROOT / "phase1" / "tools" / "z6-vendor"
if VENDOR_DIR.is_dir() and str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))

import z6_c380_container as z6_container  # noqa: E402


def check_eg(eg_bytes: bytes, expected_sha256: str) -> None:
    if len(eg_bytes) != z6_container.STOCK_EG_SIZE:
        raise ValueError(
            f"Unexpected EG size: expected {z6_container.STOCK_EG_SIZE:,} B, got {len(eg_bytes):,} B."
        )
    digest = sha256(eg_bytes).hexdigest()
    if digest != expected_sha256.lower():
        raise ValueError(
            f"Output SHA-256 mismatch: expected {expected_sha256.lower()}, got {digest}."
        )
    if binascii.crc_hqx(eg_bytes, 0) != 0:
        raise ValueError("Output EG failed CRC-16/XMODEM remainder == 0 check.")


def make_delta(stock_eg: bytes, patched_eg: bytes, expected_sha256: str, version: str = "v1.0") -> dict:
    """Compute a minimal offset+bytes JSON delta between stock EG and patched EG."""
    check_eg(patched_eg, expected_sha256)
    if len(stock_eg) != len(patched_eg):
        raise ValueError("Stock and patched EG sizes must match exactly.")

    edits: list[list[int | str]] = []
    index = 0
    total = len(stock_eg)
    while index < total:
        if stock_eg[index] == patched_eg[index]:
            index += 1
            continue
        first = index
        while index < total and stock_eg[index] != patched_eg[index]:
            index += 1
        edits.append([first, b64encode(patched_eg[first:index]).decode("ascii")])

    return {
        "format": "z6-c380-eg-delta-v1",
        "version": version,
        "target_model": "Nikon Z6 (Gen 1) C 3.80",
        "stock_container_sha256": z6_container.CONTAINER_SHA256,
        "stock_eg_sha256": z6_container.STOCK_EG_SHA256,
        "output_name": "EG162080.BIN",
        "output_size": len(patched_eg),
        "output_sha256": expected_sha256.lower(),
        "edits": edits,
    }


def apply_delta(source_path: Path, delta: dict) -> tuple[str, bytes]:
    """Verify official Z_6_0380.bin (or stock eg1620_038000.bi) and reconstruct patched EG162080.BIN."""
    stock_eg = z6_container.load_stock_eg_module(input_path=source_path)
    out = bytearray(stock_eg)
    previous_end = 0
    for offset, encoded in delta["edits"]:
        data = b64decode(encoded, validate=True)
        stop = offset + len(data)
        if not data or offset < previous_end or stop > len(out):
            raise ValueError("Invalid patch delta offset or length.")
        out[offset:stop] = data
        previous_end = stop

    expected = delta["output_sha256"].lower()
    result = bytes(out)
    check_eg(result, expected)
    return expected, result
