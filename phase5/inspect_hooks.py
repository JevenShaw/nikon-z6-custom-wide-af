"""Read-only Phase 5 hook & table verification script for Nikon Z6 C 3.80."""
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


def dump_grid_table(addr: int, name: str) -> None:
    print(f"\n=== Grid Table {name} @ {addr:#x} ===")
    for slot in range(9):
        off = (addr - BASE) + slot * 28
        vals = struct.unpack_from("<10hII", ROM, off)
        min_x, min_y, max_x, max_y, bw, bh, u1, u2, sx, sy, cols, rows = vals
        print(
            f"  crop {slot}: [{min_x:4d},{min_y:4d}]..[{max_x:4d},{max_y:4d}] "
            f"box=({bw:4d}x{bh:4d}) unk=({u1},{u2}) step=({sx:3d},{sy:3d}) grid={cols:2d}x{rows:2d}"
        )


def main() -> None:
    dis(0x1048DF4C, 0x1048DFC4, "Input Dispatcher")
    dis(0x10367B26, 0x10367CC8, "z6_prepare_focus_geometry")
    dis(0x10168530, 0x101685C0, "Still/Movie Grid Reload")
    dis(0x10167610, 0x10167710, "Joystick Move & Redraw Trigger")
    dump_grid_table(0x114BAC20, "Single-Point (mode 1)")
    dump_grid_table(0x114BAE18, "Wide-S (mode 3)")
    dump_grid_table(0x114BAF14, "Wide-L (mode 4)")


if __name__ == "__main__":
    main()
