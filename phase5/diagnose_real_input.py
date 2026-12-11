"""Trace all callers of 0x1033413E, 0x101B024E (MainDial), 0x101B0252 (SubDial), and OK button."""
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x10020000
ROM = Path("c:/Users/Jevin/Desktop/ai/agy/nikon/.private/firmware/z6-main.bin").read_bytes()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_bl_callers(target: int) -> list[int]:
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
    return hits


def main() -> None:
    for name, addr in [
        ("0x1033413E (input copy)", 0x1033413E),
        ("0x101B024E (MainDial getter)", 0x101B024E),
        ("0x101B0252 (SubDial getter)", 0x101B0252),
        ("0x1029B60E (downstream key dispatch)", 0x1029B60E),
        ("0x103682E4 (AF OSD refresh)", 0x103682E4),
    ]:
        callers = find_bl_callers(addr)
        print(f"{name}: {len(callers)} callers -> {[hex(c) for c in callers[:15]]}")

    # Also check where 0x1048DF4C's pointer table 0x11EC3AE4 is referenced!
    print("\n=== Checking table around 0x11EC3AE4 ===")
    off = 0x11EC3AE4 - BASE
    for i in range(-4, 6):
        v = struct.unpack_from("<I", ROM, off + i * 4)[0]
        print(f"  {0x11EC3AE4 + i*4:#010x}: {v:#010x}")

    # Check how 0x1033413E returns value (0x103341C0..0x10334240)
    print("\n=== Tail of 0x1033413E (0x103341bc..0x10334230) ===")
    for ins in md.disasm(ROM[0x103341bc - BASE : 0x10334230 - BASE], 0x103341bc):
        print(f"  {ins.address:#010x}: {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}")


if __name__ == "__main__":
    main()
