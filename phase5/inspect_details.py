"""Inspect Still/Movie reload, joystick redraw trigger, and zoom geometry in z6-main.bin."""
from pathlib import Path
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
    dis(0x10168536, 0x10168590, "Still/Movie Grid Reload (0x10168536)")
    dis(0x101677B0, 0x10167848, "Joystick Move Tail & Redraw (0x101677B0)")
    dis(0x10166BD6, 0x10166C5E, "OK-Center Reset (0x10166BD6)")
    dis(0x10367C70, 0x10367CD0, "z6_prepare_focus_geometry Zoom Path")


if __name__ == "__main__":
    main()
