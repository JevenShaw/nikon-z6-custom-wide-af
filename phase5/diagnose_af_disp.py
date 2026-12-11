"""Check 0xC181B7D8 fields (is +0x6C always 0?!) and screen category [r4, #0] for Live View."""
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
    # Check where 0xC181B7D8..0xC181B860 are referenced!
    for addr in range(0xC181B7D8, 0xC181B860, 4):
        refs = [BASE + o for o in range(0, len(ROM) - 3, 4) if struct.unpack_from("<I", ROM, o)[0] == addr]
        if refs:
            print(f"Refs to {addr:#x} (+{addr-0xC181B7D8:#x}): {[hex(r) for r in refs]}")

    dis(0x10368410, 0x10368470, "0x10368410 (AF display render entry)")
    # Also check what 0x1048DF4C's caller table at 0x11EC3AE4 is!
    print("\n=== Context around 0x11EC3AE4 (pointer to 0x1048DF4D) ===")
    off = 0x11EC3AE4 - BASE
    for i in range(-8, 12):
        val = struct.unpack_from("<I", ROM, off + i * 4)[0]
        print(f"  {0x11EC3AE4 + i*4:#010x}: {val:#010x}")

    # Check how Live View screen category is checked in AF / shooting UI (around 0x10360950..0x10360990)
    dis(0x10360950, 0x103609A0, "0x10360950 (screen category == 2 check)")


if __name__ == "__main__":
    main()
