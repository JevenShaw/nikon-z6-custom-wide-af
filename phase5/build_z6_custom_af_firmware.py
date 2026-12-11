"""Phase 5: Build Nikon Z6 C 3.80 Custom Wide-Area AF (L) Size + Subject Detection Firmware.

Architecture:
- Preserves the hardware-verified Phase 4 Wide-Area AF (L) face/eye/animal patch
  bit-for-bit in ROM Cave 1 [0x1002E020, 0x1002E9C0) and its 13 hook windows.
- Adds the Phase 5 Custom AF-Area Size module in verified zero-filled, zero-reference
  ROM Cave 2 [0x1002D884, 0x1002E018) (1,940 B) with 3 verified hook sites:
    1. 0x1008FE84 (4 B: B.W)       -> custom_input_hook  (Hold OK + Main/Sub dials, upstream of Exposure & UI)
    2. 0x10367BA0 (4 B: B.W)       -> custom_osd_size    (1:1 projected OSD box + crop sync)
    3. 0x1016857E (4 B: B.W)       -> custom_grid_reload (re-apply custom grid on Still<->Movie)
- Output: release/z6-c380-custom-wide-af/EG162080.BIN (exact 33,502,842 B, CRC-16/XMODEM rem 0).
- Zero NVRAM / EEPROM / Menu-table / Scatter-table edits. Volatile RAM state at 0xC1900F80.
"""
from __future__ import annotations

import binascii
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "phase1" / "tools" / "z6-vendor"))
sys.path.insert(0, str(ROOT / "phase4"))
import z6_c380_container as z6_container  # noqa: E402
import build_z6_resident_firmware as p4_builder  # noqa: E402

BASE = 0x10020000
SCATTER_OFFSET = 0x14000
EXPECTED_SCATTER = (0x11E94DD4, 0xC1800000, 0x101400, 0x1002006C)

CAVE1_BASE = 0x1002E020
CAVE1_LIMIT = 0x1002E9C0  # Phase 4 Wide-Area AF (L) adapter
CAVE2_BASE = 0x1002D884
CAVE2_LIMIT = 0x1002E018  # 1,940 B, 100% zero, 0 32-bit ROM refs (Phase 5 module)

STOCK_Z6_CONTAINER = ROOT / ".private" / "firmware" / "Z_6_0380.bin"
PROFILE_PATH = ROOT / "phase1" / "z6-af-port-profile.json"
PHASE5_SOURCE = ROOT / "phase5" / "src" / "custom_af_size_z6.S"
PHASE5_PRIVATE = ROOT / ".private" / "phase5"
RELEASE_DIR = ROOT / "release" / "z6-c380-custom-wide-af"

PHASE5_HOOKS = (
    {
        "name": "custom_input_hook",
        "z6": 0x1008FE84,
        "window_bytes": 4,
        "original_hex": "a0f047fb",  # bl #0x10130516
    },
    {
        "name": "custom_osd_size",
        "z6": 0x10367BA0,
        "window_bytes": 4,
        "original_hex": "fff717ff",  # bl #0x103679d2
    },
    {
        "name": "custom_grid_reload",
        "z6": 0x1016857E,
        "window_bytes": 4,
        "original_hex": "08f0a4ec",  # blx #0x10170ec8
    },
)

PHASE5_HELPERS = (
    "custom_apply_all_crops",
    "custom_sync_pdaf_dims",
    "custom_resize_live_box",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compile_phase5_for_cave2(work_dir: Path) -> tuple[bytes, dict[str, int], Path]:
    work_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("cache-local", "cache-global", "tmp"):
        (work_dir / sub).mkdir(parents=True, exist_ok=True)

    linker_script = work_dir / "phase5.ld"
    linker_script.write_text(
        f"""ENTRY(custom_input_hook)
SECTIONS {{
 . = {CAVE2_BASE:#x};
 .text : ALIGN(4) {{ *(.text .text.*) . = ALIGN(4); }}
 /DISCARD/ : {{ *(.ARM.attributes) *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }}
}}
""",
        encoding="ascii",
    )

    elf_path = work_dir / "custom-af-size.elf"
    bin_path = work_dir / "custom-af-size.bin"

    env = os.environ.copy()
    env["ZIG_LOCAL_CACHE_DIR"] = str(work_dir / "cache-local")
    env["ZIG_GLOBAL_CACHE_DIR"] = str(work_dir / "cache-global")
    env["TMP"] = str(work_dir / "tmp")
    env["TEMP"] = str(work_dir / "tmp")

    subprocess.run(
        [
            sys.executable, "-m", "ziglang", "cc",
            "-target", "arm-freestanding-eabi",
            "-mcpu=cortex_a15", "-mthumb", "-nostdlib",
            "-x", "assembler-with-cpp", str(PHASE5_SOURCE),
            f"-Wl,-T,{linker_script}", "-Wl,-e,custom_input_hook",
            "-Wl,--build-id=none", "-Wl,--no-undefined",
            "-o", str(elf_path),
        ],
        check=True,
        cwd=work_dir,
        env=env,
    )

    required = {h["name"] for h in PHASE5_HOOKS} | set(PHASE5_HELPERS)
    payload, sym_map = p4_builder.extract_elf(elf_path, CAVE2_BASE, required)
    bin_path.write_bytes(payload)

    if len(payload) % 4 != 0:
        raise ValueError(f"Phase 5 payload length {len(payload)} is not 4-byte aligned")
    if CAVE2_BASE + len(payload) > CAVE2_LIMIT:
        raise ValueError(
            f"Phase 5 ({len(payload)} B) exceeds Cave 2 [{CAVE2_BASE:#x}, {CAVE2_LIMIT:#x})"
        )
    return payload, sym_map, elf_path


def verify_zero_refs(rom: bytes, start: int, end: int) -> int:
    """Confirm 0 coincidental 32-bit ROM word references into [start, end)."""
    count = 0
    for off in range(0, len(rom) - 3, 4):
        word = struct.unpack_from("<I", rom, off)[0]
        if start <= word < end:
            count += 1
    return count


def check_interior_branches(rom: bytes, site: int, window_bytes: int, radius: int = 512) -> list[int]:
    """Check no Thumb branch within +/-radius targets the interior of [site, site+window_bytes)."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    lo = max(BASE, site - radius)
    hi = min(BASE + len(rom), site + window_bytes + radius)
    hits = []
    for ins in md.disasm(rom[lo - BASE : hi - BASE], lo):
        if ins.mnemonic.startswith("b") or ins.mnemonic in ("cbz", "cbnz"):
            parts = ins.op_str.split("#")
            if len(parts) >= 2:
                try:
                    tgt = int(parts[-1].strip(), 0)
                    if site < tgt < site + window_bytes:
                        hits.append(ins.address)
                except ValueError:
                    pass
    return hits


def main() -> None:
    profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    p4_hooks = profile["hooks"]
    p4_hook_names = [h["name"] for h in p4_hooks]

    # 1. Load & verify official stock Z6 C3.80 EG module
    stock_eg = z6_container.load_stock_eg_module(STOCK_Z6_CONTAINER)
    assert len(stock_eg) == z6_container.STOCK_EG_SIZE
    assert sha256_hex(stock_eg) == z6_container.STOCK_EG_SHA256
    assert binascii.crc_hqx(stock_eg, 0) == 0

    stock_main = stock_eg[:-2]
    scatter = struct.unpack_from("<4I", stock_main, SCATTER_OFFSET)
    if scatter != EXPECTED_SCATTER:
        raise ValueError(f"Unexpected Z6 scatter table: {[hex(x) for x in scatter]}")

    # 2. Compile unmodified Phase 4 adapter (Cave 1) and new Phase 5 module (Cave 2)
    p4_bytes, p4_syms, _ = p4_builder.compile_adapter_for_cave(p4_hook_names, PHASE5_PRIVATE / "p4")
    p5_bytes, p5_syms, _ = compile_phase5_for_cave2(PHASE5_PRIVATE / "p5")

    # 3. Verify both caves are 100% zero and have 0 32-bit ROM references
    for name, cbase, cbytes in (
        ("Cave 1 (Phase 4)", CAVE1_BASE, p4_bytes),
        ("Cave 2 (Phase 5)", CAVE2_BASE, p5_bytes),
    ):
        off = cbase - BASE
        if stock_main[off : off + len(cbytes)] != bytes(len(cbytes)):
            raise ValueError(f"{name} is not all-zero in stock Z6 MAIN!")
        refs = verify_zero_refs(stock_main, cbase, cbase + len(cbytes))
        if refs != 0:
            raise ValueError(f"{name} has {refs} ROM word references!")

    # 4. Prepare all 16 hook edits + 2 caves
    edits: list[tuple[int, bytes, bytes, str]] = []
    edits.append((CAVE1_BASE, bytes(len(p4_bytes)), p4_bytes, "cave1_phase4_wide_af"))
    edits.append((CAVE2_BASE, bytes(len(p5_bytes)), p5_bytes, "cave2_phase5_custom_size"))

    p4_records = []
    for h in p4_hooks:
        site = int(h["z6"], 16)
        win = int(h["window_bytes"])
        expected_orig = bytes.fromhex(h["z6_original"])
        actual_orig = stock_main[site - BASE : site - BASE + win]
        if actual_orig != expected_orig:
            raise ValueError(f"Phase 4 hook {h['name']} mismatch at {site:#x}")
        target = p4_syms[h["name"]]
        branch = p4_builder.encode_branch_w(site, target)
        patch = branch + (b"\x00\xbf" * ((win - 4) // 2))
        edits.append((site, expected_orig, patch, f"p4_hook:{h['name']}"))
        p4_records.append({
            "name": h["name"], "site": f"{site:#010x}", "target": f"{target:#010x}",
            "window_bytes": win, "original_hex": expected_orig.hex(), "patched_hex": patch.hex(),
        })

    p5_records = []
    for h in PHASE5_HOOKS:
        site = h["z6"]
        win = h["window_bytes"]
        expected_orig = bytes.fromhex(h["original_hex"])
        actual_orig = stock_main[site - BASE : site - BASE + win]
        if actual_orig != expected_orig:
            raise ValueError(
                f"Phase 5 hook {h['name']} mismatch at {site:#x}: "
                f"expected {expected_orig.hex()}, got {actual_orig.hex()}"
            )
        interior = check_interior_branches(stock_main, site, win)
        if interior:
            raise ValueError(f"Interior branch hits for {h['name']} at {[hex(x) for x in interior]}")
        target = p5_syms[h["name"]]
        branch = p4_builder.encode_branch_w(site, target)
        patch = branch + (b"\x00\xbf" * ((win - 4) // 2))
        edits.append((site, expected_orig, patch, f"p5_hook:{h['name']}"))
        p5_records.append({
            "name": h["name"], "site": f"{site:#010x}", "target": f"{target:#010x}",
            "window_bytes": win, "original_hex": expected_orig.hex(), "patched_hex": patch.hex(),
        })

    # 5. Check strict non-overlap and apply edits
    edits.sort(key=lambda e: e[0])
    for i in range(len(edits) - 1):
        a0, _, ab, an = edits[i]
        b0, _, _, bn = edits[i + 1]
        if a0 + len(ab) > b0:
            raise ValueError(f"Overlapping edits: {an} and {bn}")

    patched = bytearray(stock_main)
    for addr, orig, patch, label in edits:
        off = addr - BASE
        if bytes(patched[off : off + len(orig)]) != orig:
            raise ValueError(f"Before-bytes mismatch for {label} at {addr:#x}")
        patched[off : off + len(patch)] = patch

    # 6. Disassembly round-trip check on all 16 hooks
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for rec in p4_records + p5_records:
        site = int(rec["site"], 16)
        win = rec["window_bytes"]
        tgt = int(rec["target"], 16)
        insns = list(md.disasm(bytes(patched[site - BASE : site - BASE + win]), site))
        assert insns and insns[0].mnemonic == "b.w" and insns[0].op_str == f"#{tgt:#x}", (
            f"Disasm check failed for {rec['name']}: {[(i.mnemonic, i.op_str) for i in insns]}"
        )
        for extra in insns[1:]:
            assert extra.mnemonic == "nop", f"Unexpected trailing insn in {rec['name']}: {extra.mnemonic}"

    # 7. Append CRC-16/XMODEM & verify exact size & remainder 0
    patched_main = bytes(patched)
    crc = binascii.crc_hqx(patched_main, 0)
    patched_eg = patched_main + struct.pack(">H", crc)
    assert len(patched_eg) == z6_container.STOCK_EG_SIZE
    assert binascii.crc_hqx(patched_eg, 0) == 0

    # 8. Write outputs
    PHASE5_PRIVATE.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    (PHASE5_PRIVATE / "EG162080.main.bin").write_bytes(patched_main)
    out_eg = RELEASE_DIR / "EG162080.BIN"
    out_eg.write_bytes(patched_eg)

    manifest = {
        "format": "nikon-z6-c380-custom-wide-af-phase5-v1",
        "target_camera": "Nikon Z6 (Gen 1) C 3.80",
        "features": [
            "Phase 4: Wide-area AF (L) face/eye/animal subject detection (unmodified in Cave 1)",
            "Phase 5: Custom Wide-area AF (L) WxH sizing (Hold OK + Main/Sub dials, 35 odd shapes, W*H <= 50)",
        ],
        "output_file": "EG162080.BIN",
        "output_size_bytes": len(patched_eg),
        "output_sha256": sha256_hex(patched_eg),
        "output_crc16_xmodem": f"{crc:#06x}",
        "output_crc16_remainder": binascii.crc_hqx(patched_eg, 0),
        "stock_eg_sha256": z6_container.STOCK_EG_SHA256,
        "cave1_phase4": {
            "base": f"{CAVE1_BASE:#010x}",
            "size_bytes": len(p4_bytes),
            "sha256": sha256_hex(p4_bytes),
        },
        "cave2_phase5": {
            "base": f"{CAVE2_BASE:#010x}",
            "limit": f"{CAVE2_LIMIT:#010x}",
            "size_bytes": len(p5_bytes),
            "free_bytes_remaining": (CAVE2_LIMIT - CAVE2_BASE) - len(p5_bytes),
            "sha256": sha256_hex(p5_bytes),
            "symbols": {k: f"{v:#010x}" for k, v in p5_syms.items()},
        },
        "ram_state": {
            "address": "0xC1900F80",
            "size_bytes": 8,
            "boot_behavior": "Zeroed on every cold boot by __scatterload_copy -> stock 5x5 Wide-L",
        },
        "phase4_hooks": p4_records,
        "phase5_hooks": p5_records,
    }
    (RELEASE_DIR / "build-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("PHASE 5 BUILD OK")
    print(f"  Output: {out_eg} ({len(patched_eg):,} B)")
    print(f"  SHA256: {manifest['output_sha256']}")
    print(f"  CRC16 : {crc:#06x} (remainder=0)")
    print(f"  Cave 1: {CAVE1_BASE:#010x} ({len(p4_bytes)} B, Phase 4 unmodified)")
    print(f"  Cave 2: {CAVE2_BASE:#010x} ({len(p5_bytes)} B / {CAVE2_LIMIT - CAVE2_BASE} B, Phase 5)")


if __name__ == "__main__":
    main()
