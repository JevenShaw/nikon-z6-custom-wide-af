"""Phase 4: Build direct-resident Nikon Z6 C3.80 Wide-Area AF (L) firmware (EG162080.BIN).

Architecture:
- Strictly in-place within the unmodified 33,502,840-byte Z6 C3.80 MAIN payload
  (33,502,842 bytes with 2-byte big-endian CRC-16/XMODEM).
- Places the audited Phase 3 bounded multi-candidate Thumb adapter directly inside
  the verified zero-filled, zero-reference ROM code cave [0x1002E020, 0x1002E9C0).
- Patches only the 13 verified AF/CV/display hook sites with 4-byte Thumb-2 B.W
  branches (+ 2-byte NOP padding where the displaced window is >4 bytes).
- Controlled natively by Nikon's stock a4 setting (Face / Face+Eye / Animal / Off)
  when AF-area mode is Wide-area AF (L). No heap hooks, no card loader, no file I/O.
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
import z6_c380_container as z6_container  # noqa: E402

BASE = 0x10020000
SCATTER_OFFSET = 0x14000
EXPECTED_SCATTER = (0x11E94DD4, 0xC1800000, 0x101400, 0x1002006C)

CAVE_BASE = 0x1002E020
CAVE_LIMIT = 0x1002E9C0  # 2,464 bytes, 100% zero, 0 32-bit ROM refs

STOCK_Z6_CONTAINER = ROOT / ".private" / "firmware" / "Z_6_0380.bin"
PROFILE_PATH = ROOT / "phase1" / "z6-af-port-profile.json"
ADAPTER_SOURCE = ROOT / "phase3" / "src" / "wide_area_af_z6.S"
PHASE4_PRIVATE = ROOT / ".private" / "phase4"
RELEASE_DIR = ROOT / "release" / "z6-c380-wide-af"

HELPERS = (
    "af_subject_inside_roi",
    "af_display_subject",
    "wide_subject_enabled",
    "af_validate_roi",
    "af_append_outline",
    "af_find_subject_in_roi",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_branch_w(site: int, target: int) -> bytes:
    """Encode a 4-byte Thumb-2 B.W (T4) unconditional branch."""
    target_even = target & ~1
    distance = target_even - (site + 4)
    if distance % 2 != 0 or not (-(1 << 24) <= distance < (1 << 24)):
        raise ValueError(f"Thumb B.W out of range: {site:#x} -> {target_even:#x} (dist={distance})")
    sign = (distance >> 24) & 1
    j1 = 1 ^ sign ^ ((distance >> 23) & 1)
    j2 = 1 ^ sign ^ ((distance >> 22) & 1)
    hw1 = 0xF000 | (sign << 10) | ((distance >> 12) & 0x3FF)
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | ((distance >> 1) & 0x7FF)
    return struct.pack("<2H", hw1, hw2)


def extract_elf(path: Path, load_address: int, required: set[str]) -> tuple[bytes, dict[str, int]]:
    data = path.read_bytes()
    if data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("Expected little-endian ELF32")
    fields = struct.unpack_from("<16sHHIIIIIHHHHHH", data)
    _, kind, machine, _, _, _, shoff, _, _, _, _, shentsize, shnum, shstridx = fields
    if kind != 2 or machine != 40 or shentsize != 40:
        raise ValueError("Expected linked ARM ELF32 executable")
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    names_section = sections[shstridx]
    strings = data[names_section[4] : names_section[4] + names_section[5]]

    def read_str(table: bytes, at: int) -> str:
        end = table.find(b"\0", at)
        if end < 0:
            raise ValueError("Unterminated ELF string")
        return table[at:end].decode("utf-8")

    section_names = [read_str(strings, s[0]) for s in sections]
    text_idx = section_names.index(".text")
    text = sections[text_idx]
    if text[3] != load_address or text[1] != 1 or not text[5]:
        raise ValueError("Unexpected .text section layout")
    for i, s in enumerate(sections):
        if i != text_idx and (s[2] & 2) and s[5]:
            raise ValueError(f"Unexpected allocated section: {section_names[i]}")

    payload = data[text[4] : text[4] + text[5]]
    symbols: dict[str, int] = {}
    for s in sections:
        if s[1] != 2:
            continue
        str_sec = sections[s[6]]
        sym_strings = data[str_sec[4] : str_sec[4] + str_sec[5]]
        for at in range(s[4], s[4] + s[5], 16):
            name_off, value, _, info, _, shndx = struct.unpack_from("<IIIBBH", data, at)
            name = read_str(sym_strings, name_off)
            if name and shndx == 0 and (info >> 4):
                raise ValueError(f"Undefined external symbol: {name}")
            if shndx == text_idx and name and not name.startswith("$"):
                addr = value & ~1
                if load_address <= addr < load_address + len(payload):
                    symbols[name] = addr

    missing = required - set(symbols)
    if missing:
        raise ValueError(f"Missing required symbols: {sorted(missing)}")
    return payload, dict(sorted(symbols.items()))


def compile_adapter_for_cave(hook_names: list[str], work_dir: Path) -> tuple[bytes, dict[str, int], Path]:
    """Assemble and link wide_area_af_z6.S directly at CAVE_BASE using local zig toolchain."""
    work_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("cache-local", "cache-global", "tmp"):
        (work_dir / sub).mkdir(parents=True, exist_ok=True)

    linker_script = work_dir / "resident.ld"
    linker_script.write_text(
        f"""ENTRY(cv_submit_wide_roi)
SECTIONS {{
 . = {CAVE_BASE:#x};
 .text : ALIGN(4) {{ *(.text .text.*) . = ALIGN(4); }}
 /DISCARD/ : {{ *(.ARM.attributes) *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }}
}}
""",
        encoding="ascii",
    )

    elf_path = work_dir / "resident-adapter.elf"
    bin_path = work_dir / "resident-adapter.bin"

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
            "-x", "assembler-with-cpp", str(ADAPTER_SOURCE),
            f"-Wl,-T,{linker_script}", "-Wl,-e,cv_submit_wide_roi",
            "-Wl,--build-id=none", "-Wl,--no-undefined",
            "-o", str(elf_path),
        ],
        check=True,
        cwd=work_dir,
        env=env,
    )

    required = set(hook_names) | set(HELPERS)
    payload, sym_map = extract_elf(elf_path, CAVE_BASE, required)
    bin_path.write_bytes(payload)

    if len(payload) % 4 != 0:
        raise ValueError(f"Adapter payload length {len(payload)} is not 4-byte aligned")
    if CAVE_BASE + len(payload) > CAVE_LIMIT:
        raise ValueError(
            f"Adapter ({len(payload)} B) exceeds safe cave [{CAVE_BASE:#x}, {CAVE_LIMIT:#x})"
        )

    return payload, sym_map, elf_path


def main() -> None:
    profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    hooks = profile["hooks"]
    hook_names = [h["name"] for h in hooks]

    # 1. Load & verify unmodified official Nikon Z6 C3.80 EG module from Z_6_0380.bin
    stock_eg = z6_container.load_stock_eg_module(STOCK_Z6_CONTAINER)
    assert len(stock_eg) == z6_container.STOCK_EG_SIZE
    assert sha256_hex(stock_eg) == z6_container.STOCK_EG_SHA256
    assert binascii.crc_hqx(stock_eg, 0) == 0

    stock_main = stock_eg[:-2]
    scatter = struct.unpack_from("<4I", stock_main, SCATTER_OFFSET)
    if scatter != EXPECTED_SCATTER:
        raise ValueError(f"Unexpected Z6 scatter table: {[hex(x) for x in scatter]}")

    # 2. Compile and link Phase 3 adapter directly at CAVE_BASE
    adapter_bytes, sym_map, elf_path = compile_adapter_for_cave(hook_names, PHASE4_PRIVATE)

    # 3. Verify cave is 100% zero in stock MAIN
    cave_off = CAVE_BASE - BASE
    if stock_main[cave_off : cave_off + len(adapter_bytes)] != bytes(len(adapter_bytes)):
        raise ValueError("Target ROM code cave is not all-zero in stock Z6 MAIN!")

    # 4. Prepare all edits (13 hooks + 1 code cave) and check non-overlap
    edits: list[dict] = []
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    # Cave edit
    edits.append(
        {
            "name": "resident_wide_af_adapter_cave",
            "address": CAVE_BASE,
            "offset": cave_off,
            "expected": bytes(len(adapter_bytes)),
            "replacement": adapter_bytes,
        }
    )

    # 13 Hook edits
    for h in hooks:
        name = h["name"]
        site = int(h["z6"], 16)
        expected = bytes.fromhex(h["z6_original"])
        target = sym_map[name]
        bw = encode_branch_w(site, target)
        if len(expected) < 4 or (len(expected) - 4) % 2 != 0:
            raise ValueError(f"Unexpected hook window length at {name}: {len(expected)}")
        nop_count = (len(expected) - 4) // 2
        replacement = bw + (b"\x00\xbf" * nop_count)

        # Verify Capstone disassembly of patched window
        insns = list(md.disasm(replacement, site))
        if not insns or insns[0].mnemonic != "b.w" or insns[0].op_str != f"#{target:#x}":
            raise ValueError(
                f"Disassembly check failed at {name} ({site:#x}): "
                + "; ".join(f"{i.mnemonic} {i.op_str}" for i in insns)
            )
        if len(insns) != 1 + nop_count or any(i.mnemonic != "nop" for i in insns[1:]):
            raise ValueError(f"Unexpected NOP padding disassembly at {name}")

        edits.append(
            {
                "name": name,
                "address": site,
                "offset": site - BASE,
                "expected": expected,
                "replacement": replacement,
                "target": target,
                "disasm": [f"{i.mnemonic} {i.op_str}".strip() for i in insns],
            }
        )

    # Check non-overlap and exact stock bytes
    ordered = sorted(edits, key=lambda e: e["offset"])
    prev_end = 0
    patched_main = bytearray(stock_main)
    for e in ordered:
        off = e["offset"]
        exp = e["expected"]
        rep = e["replacement"]
        if len(exp) != len(rep):
            raise ValueError(f"Length mismatch for {e['name']}")
        if off < prev_end or off + len(exp) > len(patched_main):
            raise ValueError(f"Overlap or out-of-bounds edit for {e['name']}")
        actual = bytes(patched_main[off : off + len(exp)])
        if actual != exp:
            raise ValueError(f"Stock byte mismatch at {e['name']} ({e['address']:#x})")
        patched_main[off : off + len(rep)] = rep
        prev_end = off + len(rep)

    # 5. Append fresh 2-byte big-endian CRC-16/XMODEM
    crc_val = binascii.crc_hqx(patched_main, 0)
    patched_eg = bytes(patched_main) + crc_val.to_bytes(2, "big")
    if len(patched_eg) != len(stock_eg):
        raise ValueError("Patched EG length differs from stock EG length")
    if binascii.crc_hqx(patched_eg, 0) != 0:
        raise ValueError("Patched EG CRC-16/XMODEM remainder is non-zero")

    # 6. Verify byte-exact reverse recovery to stock EG
    recovered_main = bytearray(patched_eg[:-2])
    for e in ordered:
        off = e["offset"]
        recovered_main[off : off + len(e["expected"])] = e["expected"]
    recovered_eg = bytes(recovered_main) + binascii.crc_hqx(recovered_main, 0).to_bytes(2, "big")
    if sha256_hex(recovered_eg) != z6_container.STOCK_EG_SHA256:
        raise ValueError("Reverse recovery failed to reproduce stock EG SHA-256")

    # 7. Write outputs
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    out_eg = RELEASE_DIR / "EG162080.BIN"
    out_eg.write_bytes(patched_eg)

    out_main = PHASE4_PRIVATE / "EG162080.main.bin"
    out_main.write_bytes(bytes(patched_main))

    manifest = {
        "project": "Nikon Z6 (Gen 1) C 3.80 Wide-Area AF (L) Subject Detection",
        "build_mode": "direct-resident-in-place",
        "model": "Nikon Z6",
        "firmware_version": "C 3.80",
        "install_filename": "EG162080.BIN",
        "stock_container_sha256": z6_container.CONTAINER_SHA256,
        "stock_eg_sha256": z6_container.STOCK_EG_SHA256,
        "stock_eg_size": len(stock_eg),
        "patched_eg_sha256": sha256_hex(patched_eg),
        "patched_eg_size": len(patched_eg),
        "patched_main_sha256": sha256_hex(bytes(patched_main)),
        "patched_eg_crc16_xmodem": f"{crc_val:04x}",
        "patched_eg_crc16_remainder": binascii.crc_hqx(patched_eg, 0),
        "reverse_recovery_verified": True,
        "adapter_source": str(ADAPTER_SOURCE.relative_to(ROOT)),
        "adapter_source_sha256": sha256_hex(ADAPTER_SOURCE.read_bytes()),
        "code_cave": {
            "base": hex(CAVE_BASE),
            "limit": hex(CAVE_LIMIT),
            "used_bytes": len(adapter_bytes),
            "free_bytes": (CAVE_LIMIT - CAVE_BASE) - len(adapter_bytes),
            "adapter_sha256": sha256_hex(adapter_bytes),
        },
        "symbols": {k: hex(v) for k, v in sym_map.items()},
        "hooks": [
            {
                "name": e["name"],
                "address": hex(e["address"]),
                "offset": hex(e["offset"]),
                "size": len(e["expected"]),
                "target": hex(e["target"]),
                "expected_hex": e["expected"].hex(),
                "replacement_hex": e["replacement"].hex(),
                "disasm": e["disasm"],
            }
            for e in ordered
            if e["name"] != "resident_wide_af_adapter_cave"
        ],
    }
    manifest_path = RELEASE_DIR / "build-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(
        {
            "output": str(out_eg),
            "size": len(patched_eg),
            "sha256": manifest["patched_eg_sha256"],
            "crc16_xmodem": manifest["patched_eg_crc16_xmodem"],
            "crc_remainder": manifest["patched_eg_crc16_remainder"],
            "cave_used_bytes": len(adapter_bytes),
            "cave_free_bytes": manifest["code_cave"]["free_bytes"],
            "hooks_patched": len(manifest["hooks"]),
            "reverse_recovery_verified": True,
        },
        indent=2,
    ))


if __name__ == "__main__":
    main()
