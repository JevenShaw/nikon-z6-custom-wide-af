"""Read-only byte-anchor candidates and Thumb disassembly for display audit.

Inputs are private, original MAIN payloads. No emulation, patching or firmware
output is performed. Matches are candidates requiring manual dataflow review.
"""
from __future__ import annotations
import argparse
from collections import Counter
from pathlib import Path
import json
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x10020000
TARGETS = {
    "af_display_mode": 0x1036629C,
    "af_display_position": 0x10365D74,
    "af_draw_wide_outline": 0x10436A24,
    "prepare_geometry": 0x10365542,
    "clip_rectangles": 0x104641F0,
    "focus_palette": 0x1048895A,
    "add_outline": 0x105245D4,
    "zero_geometry": 0x10170A80,
    "assemble_display_packet": 0x1016B160,
}

def anchor_candidates(a: bytes, b: bytes, at: int, before=48, after=160):
    votes = Counter()
    evidence = {}
    for delta in range(-before, after, 2):
        piece = a[at - BASE + delta:at - BASE + delta + 12]
        if len(piece) != 12 or len(set(piece)) < 4:
            continue
        hits = []
        p = b.find(piece)
        while p >= 0 and len(hits) < 32:
            if p % 2 == 0:
                hits.append(p)
            p = b.find(piece, p + 1)
        if p >= 0:
            continue
        for hit in hits:
            candidate = BASE + hit - delta
            votes[candidate] += 1
            evidence.setdefault(candidate, []).append(delta)
    return [dict(address=hex(addr), votes=n, anchor_offsets=evidence[addr])
            for addr, n in votes.most_common(8)]

def disasm(blob: bytes, at: int, size: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.skipdata = True
    return [f"{x.address:08X}: {x.bytes.hex():<12} {x.mnemonic:<10} {x.op_str}"
            for x in md.disasm(blob[at-BASE:at-BASE+size], at)]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--size", type=lambda x: int(x, 0), default=0x240)
    args = parser.parse_args()
    root = args.root
    a = (root / ".private/firmware/z7-main.bin").read_bytes()
    b = (root / ".private/firmware/z6-main.bin").read_bytes()
    dest = root / ".private/analysis/display"
    dest.mkdir(parents=True, exist_ok=True)
    result = {}
    for name, at in TARGETS.items():
        candidates = anchor_candidates(a, b, at)
        result[name] = {"z7": hex(at), "candidates": candidates}
        lines = [f"Z7 {name} {at:#x}", *disasm(a, at, args.size)]
        for candidate in candidates[:3]:
            z6_at = int(candidate["address"], 16)
            lines += ["", f"Z6 candidate {z6_at:#x}; anchors={candidate['votes']}",
                      *disasm(b, z6_at, args.size)]
        (dest / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (dest / "candidates.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({key: {"z7": val['z7'], "candidates": val['candidates'][:3]}
                      for key, val in result.items()}, indent=2))

if __name__ == "__main__":
    main()
