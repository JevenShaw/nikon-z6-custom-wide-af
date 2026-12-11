"""Verify Gate 1 (r4+0), Gate 2 (0xC181B7D8+0x6C), Gate 4 (OK bitmask), and Redraw."""
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x10020000
ROM = Path("c:/Users/Jevin/Desktop/ai/agy/nikon/.private/firmware/z6-main.bin").read_bytes()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def data_ram_to_rom(ram_addr: int) -> int:
    # Scatter entry: ROM 0x11E94DD4 -> RAM 0xC1800000 (len 0x101400)
    return (0x11E94DD4 - BASE) + (ram_addr - 0xC1800000)


def read_cstr(rom_addr: int) -> str:
    if not (BASE <= rom_addr < BASE + len(ROM)):
        return f"<bad {rom_addr:#x}>"
    off = rom_addr - BASE
    end = ROM.find(b"\x00", off, off + 64)
    if end < 0:
        end = off + 32
    return ROM[off:end].decode("ascii", errors="replace")


def main() -> None:
    print("=== 1. Switch Inspection Button Tables @ 0xC183D8B0 ===")
    for bank, off, count in [("SW0 (+0x04)", 0x00, 9), ("SW1 (+0x18)", 0x48, 10), ("SW2 (+0x2C)", 0x98, 8)]:
        print(f"  -- {bank} --")
        base_off = data_ram_to_rom(0xC183D8B0 + off)
        for i in range(count):
            mask, str_ptr = struct.unpack_from("<II", ROM, base_off + i * 8)
            print(f"    [{i}] mask={mask:#010x}  name={read_cstr(str_ptr)!r} ({str_ptr:#x})")

    print("\n=== 2. Check all callers of 0x10408E7C (screen category values) ===")
    target = 0x10408E7C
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
    print(f"  Total callers of 0x10408E7C: {len(hits)}")
    for h in hits[:12]:
        insns = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(ROM[h - BASE : h - BASE + 24], h)]
        print(f"  {h:#010x}: " + " ; ".join(insns[:6]))

    print("\n=== 3. Check 0xC181B7D8 + 0x6C usage in ROM ===")
    # Find literal pool refs to 0xC181B7D8
    refs = [BASE + off for off in range(0, len(ROM) - 3, 4) if struct.unpack_from("<I", ROM, off)[0] == 0xC181B7D8]
    print(f"  Literal refs to 0xC181B7D8: {[hex(r) for r in refs]}")
    for r in refs[:8]:
        lo = max(BASE, r - 256)
        for ins in md.disasm(ROM[lo - BASE : r - BASE], lo):
            if "#0x6c" in ins.op_str:
                print(f"    {ins.address:#010x}: {ins.mnemonic} {ins.op_str}")


if __name__ == "__main__":
    main()
