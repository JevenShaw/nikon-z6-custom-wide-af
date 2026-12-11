"""Verify: (1) Live View screen category [r4,#0], (2) OK button bitmask, (3) 0x10368420 trigger."""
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
    # 1. Check what screen category 0x10408E7C returns in Live View!
    # Look at callers of 0x10408E7C that compare [r0] (ldrh r0, [r0]) to small constants
    # Also check 0x10360958..0x10360A50 to see what screen 2 / 0x366 is!
    dis(0x10360990, 0x10360A50, "0x10360990 (what is category 2 / screen 0x366?)")

    # 2. Find where OK button resets AF box (caller of 0x10166BD6 or 0x10167BF8) or where SW1 0x400 is tested!
    # Search for `0x400` (`tst rX, #0x400` or `lsls ... #0x15`) near 0x1029B60E (key dispatcher)!
    dis(0x1029B60E, 0x1029B6A0, "0x1029B60E (downstream key dispatcher)")

    # 3. Check 0x10368420's caller(s) — what triggers AF OSD redraw?
    dis(0x103683B0, 0x10368420, "0x103683B0 (caller of 0x10368420 AF OSD draw)")


if __name__ == "__main__":
    main()
