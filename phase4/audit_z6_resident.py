"""Phase 4 Step 1: Audit Z6 C3.80 ROM code cave and all 13 AF hook sites."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
Z6_MAIN = ROOT / ".private" / "firmware" / "z6-main.bin"
PROFILE = ROOT / "phase1" / "z6-af-port-profile.json"
BASE = 0x10020000


def main() -> None:
    data = Z6_MAIN.read_bytes()
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))

    # 1. Check scatter table at BASE + 0x14000
    scatter = struct.unpack_from("<4I", data, 0x14000)
    print(f"Z6 scatter @ {BASE+0x14000:#x}: {[hex(x) for x in scatter]}")

    # 2. Scan all 32-bit aligned words in z6-main.bin for references into 0x1002D884..0x10030006
    cave_lo, cave_hi = 0x1002D884, 0x10030006
    ref_addrs = []
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if cave_lo <= w < cave_hi:
            ref_addrs.append(w)
    ref_addrs.sort()
    # Find largest gap in [cave_lo, cave_hi) with ZERO 32-bit word hits anywhere in the entire 33.5MB ROM
    pts = [cave_lo] + sorted(set(ref_addrs)) + [cave_hi]
    gaps = sorted(((b - a, a, b) for a, b in zip(pts, pts[1:])), reverse=True)
    print(f"Total 32-bit word hits in [{cave_lo:#x}, {cave_hi:#x}): {len(ref_addrs)}")
    print("Top 5 zero-reference sub-ranges inside the zero cave:")
    for sz, a, b in gaps[:5]:
        print(f"  [{a:#x}, {b:#x}) = {sz} bytes")

    # 3. Verify 0x1002D900..0x1002E900
    target_lo = 0x1002D900
    target_hi = 0x1002E900
    chunk = data[target_lo - BASE : target_hi - BASE]
    print(f"Candidate cave [{target_lo:#x}, {target_hi:#x}) ({len(chunk)} B) all-zero: {all(b == 0 for b in chunk)}")

    # 4. Inspect all 13 hooks
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    print("\n--- 13 Hook Sites Audit ---")
    hooks = profile["hooks"]
    for h in hooks:
        name = h["name"]
        site = int(h["z6"], 16)
        stock_hex = h["z6_original"]
        expected = bytes.fromhex(stock_hex)
        actual = data[site - BASE : site - BASE + len(expected)]
        assert actual == expected, f"Mismatch at {name} {site:#x}"

        dist = target_lo - (site + 4)
        bw_ok = -(1 << 24) <= dist < (1 << 24)

        # Disassemble displaced window
        dis_win = list(md.disasm(actual, site))
        win_str = " ; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in dis_win)

        # Check if any instruction in [site-512, site+512] branches into (site, site+len(expected))
        scan_lo = max(BASE, site - 512)
        scan_hi = min(BASE + len(data), site + 512)
        interior_hits = []
        # Simple halfword/word scan using capstone from function-like alignment
        for insn in md.disasm(data[scan_lo - BASE : scan_hi - BASE], scan_lo):
            if insn.address == site:
                continue
            if insn.mnemonic.startswith(("b", "cb")):
                for op in insn.operands:
                    if op.type == 2:  # ARM_OP_IMM
                        tgt = op.imm & ~1
                        if site < tgt < site + len(expected):
                            interior_hits.append((insn.address, f"{insn.mnemonic} {insn.op_str}", tgt))
        print(
            f"{name:26s} @ {site:#010x} len={len(expected):2d} B.W_ok={bw_ok} "
            f"dist={dist:+9d} interior_branch_hits={len(interior_hits)} | {win_str}"
        )
        for hit in interior_hits:
            print(f"   WARNING interior branch: {hit}")


if __name__ == "__main__":
    main()
