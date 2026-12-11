"""Inspect 0x101640A0 and callers of 0x10167612 / 0x10166BD6 to verify 0xC23510E4 layout."""
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x10020000
ROM = Path("c:/Users/Jevin/Desktop/ai/agy/nikon/.private/firmware/z6-main.bin").read_bytes()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def dis(start: int, end: int, title: str) -> None:
    print(f"\n=== {title} ({start:#x}..{end:#x}) ===")
    off = start - BASE
    for ins in md.disasm(ROM[off : end - BASE], start):
        print(f"  {ins.address:#010x}: {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}")


def main() -> None:
    dis(0x101640A0, 0x101640D0, "0x101640A0 (box update helper)")
    dis(0x1016B790, 0x1016B7EC, "af_frame_job (how frame+0xE4 is populated)")
    dis(0x1016A5E0, 0x1016A630, "af_preview_job (how 0xC23510E4+0x78 is read)")
    # Find callers of 0x10166BD6 (OK-center reset) to see how current crop slot is obtained
    target = 0x10166BD6
    hits = []
    for off in range(0, len(ROM) - 4, 2):
        hw1, hw2 = struct.unpack_from("<2H", ROM, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            s = (hw1 >> 10) & 1
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            i1 = ~(j1 ^ s) & 1
            i2 = ~(j2 ^ s) & 1
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if s:
                imm -= 1 << 25
            pc = BASE + off + 4
            if pc + imm == target:
                hits.append(BASE + off)
    print(f"\nCallers of 0x10166BD6: {[hex(h) for h in hits]}")
    for h in hits[:2]:
        dis(h - 32, h + 16, f"Caller of 0x10166BD6 @ {h:#x}")


if __name__ == "__main__":
    main()
