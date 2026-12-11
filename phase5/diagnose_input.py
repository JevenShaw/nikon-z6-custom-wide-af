"""Diagnose 0x1033413E, 0x101B024E, 0x10408E7C, and 0xC181B7D8+0x6C in z6-main.bin."""
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x10020000
ROM = Path("c:/Users/Jevin/Desktop/ai/agy/nikon/.private/firmware/z6-main.bin").read_bytes()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def p32(addr: int) -> int:
    return struct.unpack_from("<I", ROM, addr - BASE)[0]


def dis(start: int, end: int, title: str) -> None:
    print(f"\n=== {title} ({start:#x}..{end:#x}) ===")
    for ins in md.disasm(ROM[start - BASE : end - BASE], start):
        note = ""
        if "[pc," in ins.op_str and "#" in ins.op_str:
            try:
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                lit_addr = (ins.address + 4 + imm) & ~3
                note = f"  ; ={p32(lit_addr):#010x}"
            except ValueError:
                pass
        print(f"  {ins.address:#010x}: {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}{note}")


def main() -> None:
    dis(0x1033413E, 0x103341C0, "0x1033413E (called at 0x1048DF7A)")
    dis(0x101B0240, 0x101B0270, "0x101B024E/52 (dial getters)")
    dis(0x10408E7C, 0x10408EB0, "0x10408E7C (active screen getter)")
    dis(0x104D5500, 0x104D5590, "Switch Inspection OK/Dial check")
    # Also find callers of 0x1048DF4C!
    target = 0x1048DF4C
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
            if BASE + off + 4 + imm == target:
                hits.append(BASE + off)
    print(f"\nDirect BL callers of 0x1048DF4C: {[hex(h) for h in hits]}")
    # Check 32-bit ROM pointer refs to 0x1048DF4D (function pointer)
    ptrs = [BASE + off for off in range(0, len(ROM) - 3, 4) if struct.unpack_from("<I", ROM, off)[0] in (0x1048DF4C, 0x1048DF4D)]
    print(f"Pointer refs to 0x1048DF4C/D: {[hex(x) for x in ptrs]}")


if __name__ == "__main__":
    main()
