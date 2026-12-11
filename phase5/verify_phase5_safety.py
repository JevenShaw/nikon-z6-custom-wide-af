"""Comprehensive Phase 5 safety check: Binary Integrity + Phase 4 Regression + Adversarial Fuzz."""
from __future__ import annotations

import binascii
import hashlib
import json
import random
import struct
import sys
import unittest
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "phase1" / "tools" / "z6-vendor"))
sys.path.insert(0, str(ROOT / "phase4"))
import z6_c380_container as z6_container  # noqa: E402
import test_patched_rom_e2e as p4_e2e  # noqa: E402

BASE = 0x10020000
P5_DIR = ROOT / "release" / "z6-c380-custom-wide-af"
P5_EG = P5_DIR / "EG162080.BIN"
P4_EG = ROOT / "release" / "z6-c380-wide-af" / "EG162080.BIN"
STOCK_CONTAINER = ROOT / ".private" / "firmware" / "Z_6_0380.bin"

CAVE2_BASE = 0x1002D884
CAVE2_LIMIT = 0x1002E018
CUSTOM_STATE = 0xC1900F80
AF_AREA_RAM = 0xC24DE910
AF_DISPLAY_STATE = 0xC181B7D8
PDAF_WIDE_L_W = 0xC1884E6A
AF_GRID_TABLE = 0xC235195C
LIVE_AF_BOX = 0xC235115C
GRID_ROM_MODE1 = 0x114BAC20
GRID_ROM_MODE4 = 0x114BAF14


def check_binary_integrity() -> tuple[bytes, dict]:
    print("=== [1/4] Binary Integrity Audit ===")
    p5_eg = P5_EG.read_bytes()
    p4_eg = P4_EG.read_bytes()
    stock_eg = z6_container.load_stock_eg_module(STOCK_CONTAINER)
    manifest = json.loads((P5_DIR / "build-manifest.json").read_text(encoding="utf-8"))
    sha_txt = (P5_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().split()[0]

    assert len(p5_eg) == 33_502_842
    assert binascii.crc_hqx(p5_eg, 0) == 0
    sha = hashlib.sha256(p5_eg).hexdigest()
    assert sha == manifest["output_sha256"] == sha_txt

    p5_main = p5_eg[:-2]
    p4_main = p4_eg[:-2]
    stock_main = stock_eg[:-2]
    c2_size = manifest["cave2_phase5"]["size_bytes"]
    assert CAVE2_BASE + c2_size <= CAVE2_LIMIT

    # Scatter table untouched
    assert p5_main[0x14000:0x14120] == stock_main[0x14000:0x14120]

    # Zero stray bytes vs Phase 4
    allowed_p5 = set(range(CAVE2_BASE - BASE, CAVE2_BASE - BASE + c2_size))
    for h in manifest["phase5_hooks"]:
        s = int(h["site"], 16) - BASE
        allowed_p5 |= set(range(s, s + h["window_bytes"]))
    stray_p4 = [i for i in range(len(p5_main)) if p5_main[i] != p4_main[i] and i not in allowed_p5]
    assert not stray_p4, f"Stray bytes vs Phase 4: {[hex(BASE + x) for x in stray_p4[:10]]}"

    # Zero aligned 32-bit ROM refs into Cave 2 or RAM slot [0xC1900F00, 0xC1901000)
    c2_refs = 0
    ram_refs = 0
    for off in range(0, len(stock_main) - 3, 4):
        w = struct.unpack_from("<I", stock_main, off)[0]
        if CAVE2_BASE <= w < CAVE2_LIMIT:
            c2_refs += 1
        if 0xC1900F00 <= w < 0xC1901000:
            ram_refs += 1
    assert c2_refs == 0 and ram_refs == 0

    # Zero interior branch hits within +/-4096 B of all 3 Phase 5 hooks
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for h in manifest["phase5_hooks"]:
        site = int(h["site"], 16)
        win = h["window_bytes"]
        lo = max(BASE, site - 4096)
        hi = min(BASE + len(stock_main), site + win + 4096)
        for ins in md.disasm(stock_main[lo - BASE : hi - BASE], lo):
            if ins.mnemonic.startswith("b") or ins.mnemonic in ("cbz", "cbnz"):
                parts = ins.op_str.split("#")
                if len(parts) >= 2:
                    try:
                        tgt = int(parts[-1].strip(), 0)
                        assert not (site < tgt < site + win), f"Interior branch {ins.address:#x} -> {tgt:#x}"
                    except ValueError:
                        pass

    # Verify literal pool mode bits (last 48 bytes = 12 words of Cave 2)
    pool_off = (CAVE2_BASE - BASE) + c2_size - 48
    pool_words = struct.unpack_from("<12I", p5_main, pool_off)
    expected_pool = {
        0xC1900F80, 0xC24DE910, 0xC181B7D8, 0xC1884E6A, 0xC235195C, 0xC235115C,
        0x10130517, 0x1008FE89, 0x103679D3, 0x10367BA5, 0x10170EC8, 0x10168583,
    }
    assert set(pool_words) == expected_pool, f"Pool mismatch: {[hex(x) for x in pool_words]}"

    # Clean Thumb-2 disassembly of Cave 2 code portion
    code_bytes = p5_main[CAVE2_BASE - BASE : pool_off]
    decoded = sum(i.size for i in md.disasm(code_bytes, CAVE2_BASE))
    assert decoded == len(code_bytes), f"Incomplete Cave 2 decode: {decoded}/{len(code_bytes)}"

    print(f"  PASS: size=33,502,842 B, CRC16=0x{struct.unpack('>H', p5_eg[-2:])[0]:04x} (rem=0), "
          f"Cave2={c2_size} B (0 stray, 0 ROM refs, 0 interior branches, 12/12 pool bits exact)")
    return p5_main, manifest


def check_phase4_regression() -> None:
    print("=== [2/4] Phase 4 Zero-Regression on Phase 5 Binary ===")
    orig_path = p4_e2e.PATCHED_EG_PATH
    try:
        p4_e2e.PATCHED_EG_PATH = P5_EG
        suite = unittest.defaultTestLoader.loadTestsFromModule(p4_e2e)
        res = unittest.TextTestRunner(verbosity=0).run(suite)
        assert res.wasSuccessful() and res.testsRun == 20, f"Phase 4 regression failed: {res}"
        print(f"  PASS: {res.testsRun}/20 Phase 4 E2E tests passed with 0 failures")
    finally:
        p4_e2e.PATCHED_EG_PATH = orig_path


def check_fuzz_and_sp_alignment(rom: bytes) -> None:
    print("=== [3/4] Adversarial Fuzzing & Dynamic 8-Byte SP Alignment ===")
    rng = random.Random(20261211)
    ROM_MAP_SIZE = 0x02000000
    RAM_BASE, RAM_SIZE = 0xC1800000, 0x01000000
    STACK_BASE, STACK_SIZE = 0xD0000000, 0x00020000
    STUB_BASE, STUB_SIZE = 0xE0000000, 0x00010000

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(BASE, ROM_MAP_SIZE)
    mu.mem_write(BASE, rom)
    mu.mem_map(RAM_BASE, RAM_SIZE)
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(STUB_BASE, STUB_SIZE)

    m1_bytes = rom[GRID_ROM_MODE1 - BASE : GRID_ROM_MODE1 - BASE + 252]
    m4_bytes = rom[GRID_ROM_MODE4 - BASE : GRID_ROM_MODE4 - BASE + 252]

    def reset_ram() -> None:
        mu.mem_write(CUSTOM_STATE, bytes(8))
        mu.mem_write(AF_GRID_TABLE + 252, m1_bytes)
        mu.mem_write(AF_GRID_TABLE + 1008, m4_bytes)
        mu.mem_write(PDAF_WIDE_L_W, struct.pack("<HH", 5, 5))
        mu.mem_write(LIVE_AF_BOX, struct.pack("<4h", 2200, 1460, 3843, 2560))
        mu.mem_write(AF_DISPLAY_STATE + 0x00, bytes([2]))
        mu.mem_write(AF_DISPLAY_STATE + 0x28, struct.pack("<I", 1))
        mu.mem_write(AF_DISPLAY_STATE + 0x6C, struct.pack("<I", 0xC1F973EC))
        mu.mem_write(AF_AREA_RAM, bytes([4]))

    sp_checks = 0
    callee_regs = (
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    )
    sentinels = [0x11110000 + i for i in range(len(callee_regs))]

    # 1) Hook 1 (0x1008FE84) fuzz: 500 trials (gate matrix + corrupt state + random body/vpos dials)
    ret_addr = STUB_BASE + 0x400
    pkt_ptr = STUB_BASE + 0x200
    exp_hits = [0]
    seen_dials = [None]

    def hook_exp_10130516(uc: Uc, addr: int, size: int, user_data: object) -> None:
        nonlocal sp_checks
        exp_hits[0] += 1
        sp_now = uc.reg_read(UC_ARM_REG_SP)
        assert sp_now % 8 == 0 and sp_now == STACK_BASE + 0x10000, f"SP misaligned at 0x10130516: {sp_now:#x}"
        assert uc.reg_read(UC_ARM_REG_LR) == 0x1008FE89, f"Bad LR at 0x10130516: {uc.reg_read(UC_ARM_REG_LR):#x}"
        sp_checks += 1
        r0_now = uc.reg_read(UC_ARM_REG_R0)
        seen_dials[0] = struct.unpack("<4i", uc.mem_read(r0_now + 0x54, 16)) if r0_now else None
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    h1 = mu.hook_add(UC_HOOK_CODE, hook_exp_10130516, begin=0x10130516, end=0x10130518)
    reset_ram()
    for t in range(500):
        if t < 40:
            # Corrupt state & edge tests
            cw = rng.choice([0, 2, 4, 22, 100, 0xFFFF])
            ch = rng.choice([0, 2, 14, 100, 0xFFFF])
            crop = rng.choice([0, 1, 3, 9, 255])
            mu.mem_write(CUSTOM_STATE, struct.pack("<HHB", cw, ch, crop))
            st, ov, dp, mode = 2, 1, 0xC1F973EC, 4
            mu.mem_write(AF_DISPLAY_STATE + 0x00, bytes([st]))
            mu.mem_write(AF_DISPLAY_STATE + 0x28, struct.pack("<I", ov))
            mu.mem_write(AF_DISPLAY_STATE + 0x6C, struct.pack("<I", dp))
            mu.mem_write(AF_AREA_RAM, bytes([mode]))
            is_null = False
            ok = True
            md_val = rng.choice([-100, -1, 0, 1, 100])
            sd_val = rng.choice([-100, -1, 0, 1, 100])
            vm_val = rng.choice([-1, 0, 1])
            vs_val = rng.choice([-1, 0, 1])
            if md_val == 0 and sd_val == 0 and vm_val == 0 and vs_val == 0:
                md_val = 1
        else:
            st = rng.choice([0, 1, 2, 2, 2])
            ov = rng.choice([0, 1, 2, 4, 7])
            dp = rng.choice([0, 0xC1F973EC, 0xC1F984E8])
            mode = rng.choice([1, 3, 4, 4, 4, 6])
            mu.mem_write(AF_DISPLAY_STATE + 0x00, bytes([st]))
            mu.mem_write(AF_DISPLAY_STATE + 0x28, struct.pack("<I", ov))
            mu.mem_write(AF_DISPLAY_STATE + 0x6C, struct.pack("<I", dp))
            mu.mem_write(AF_AREA_RAM, bytes([mode]))
            is_null = (t % 50 == 0)
            ok = rng.choice([True, True, False])
            md_val = rng.choice([-2, -1, 0, 1, 2])
            sd_val = rng.choice([-2, -1, 0, 1, 2])
            vm_val = rng.choice([-1, 0, 0, 0, 1])
            vs_val = rng.choice([-1, 0, 0, 0, 1])

        mu.mem_write(pkt_ptr, bytes(0x150))
        if ok:
            mu.mem_write(pkt_ptr + 0x18, struct.pack("<I", 0x00000001))
        mu.mem_write(pkt_ptr + 0x54, struct.pack("<4i", md_val, sd_val, vm_val, vs_val))

        arg_r0 = 0 if is_null else pkt_ptr
        for r, v in zip(callee_regs, sentinels):
            mu.reg_write(r, v)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM_REG_R0, arg_r0)
        mu.reg_write(UC_ARM_REG_LR, 0xDEADBEEF)
        before = exp_hits[0]
        mu.emu_start(0x1008FE84 | 1, 0x1008FE88, count=20000)

        assert exp_hits[0] == before + 1
        assert mu.reg_read(UC_ARM_REG_SP) == STACK_BASE + 0x10000
        for r, v in zip(callee_regs, sentinels):
            assert mu.reg_read(r) == v
        should_intercept = (
            (not is_null) and (st == 2) and (ov != 0) and (dp != 0)
            and (mode == 4) and ok and ((md_val | sd_val | vm_val | vs_val) != 0)
        )
        if should_intercept:
            assert seen_dials[0] == (0, 0, 0, 0), f"Dial leaked to 0x10130516: {seen_dials[0]}"
            pw, ph = struct.unpack("<HH", mu.mem_read(PDAF_WIDE_L_W, 4))
            assert 1 <= pw <= 21 and pw % 2 == 1
            assert 1 <= ph <= 13 and ph % 2 == 1
            assert pw * ph <= 50
            x0, y0, x1, y1 = struct.unpack("<4h", mu.mem_read(LIVE_AF_BOX, 8))
            assert x0 < x1 and y0 < y1
        else:
            expected_seen = None if is_null else (md_val, sd_val, vm_val, vs_val)
            assert seen_dials[0] == expected_seen, f"Stock pass-through mutated dials: {seen_dials[0]} != {expected_seen}"
    mu.hook_del(h1)

    # 2) Hook 2 (0x10367BA0) + real stock 0x103679D2 SP alignment check (100 trials)
    def hook_103679d2(uc: Uc, addr: int, size: int, user_data: object) -> None:
        nonlocal sp_checks
        sp_now = uc.reg_read(UC_ARM_REG_SP)
        assert sp_now % 8 == 0, f"SP misaligned at 0x103679D2: {sp_now:#x}"
        sp_checks += 1
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    h2 = mu.hook_add(UC_HOOK_CODE, hook_103679d2, begin=0x103679D2, end=0x103679D4)
    reset_ram()
    r5_ptr, disp_ptr = STUB_BASE + 0x500, STUB_BASE + 0x600
    for t in range(100):
        cw = rng.choice([0, 1, 5, 15, 21])
        ch = rng.choice([0, 1, 3, 5, 13]) if cw * 3 <= 50 else 1
        mu.mem_write(CUSTOM_STATE, struct.pack("<HHB", cw, ch, 0))
        sp = STACK_BASE + 0x10000
        x0, y0 = rng.randint(-50, 500), rng.randint(-50, 300)
        x1, y1 = rng.randint(-50, 1200), rng.randint(-50, 900)
        mu.mem_write(sp + 0x14, struct.pack("<4h", x0, y0, x1, y1))
        mu.mem_write(sp + 0x34, struct.pack("<HH", 1024, 682))
        mu.mem_write(r5_ptr, bytes(0x20))
        mu.mem_write(r5_ptr + 4, bytes([rng.choice([1, 3, 4, 4])]))
        mu.mem_write(disp_ptr, bytes(0x400))
        mu.mem_write(disp_ptr + 0x3DA, bytes([rng.choice([0, 1, 2, 3, 4, 8, 99])]))
        for r, v in zip(callee_regs, sentinels):
            mu.reg_write(r, v)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_R0, r5_ptr)
        mu.reg_write(UC_ARM_REG_R1, sp + 0x34)
        mu.reg_write(UC_ARM_REG_R2, sp + 0x1C)
        mu.reg_write(UC_ARM_REG_R3, disp_ptr)
        mu.reg_write(UC_ARM_REG_LR, ret_addr | 1)
        mu.emu_start(0x10367BA0 | 1, 0x10367BA4, count=20000)
        assert mu.reg_read(UC_ARM_REG_SP) == sp
        for r, v in zip(callee_regs, sentinels):
            assert mu.reg_read(r) == v
    mu.hook_del(h2)

    # 3) Hook 3 (0x1016857E) ARM memcpy SP alignment check (30 trials)
    src_tbl = STUB_BASE + 0x2000
    mu.mem_write(src_tbl, bytes(0x7E0))
    mu.mem_write(src_tbl + 252, m1_bytes)
    mu.mem_write(src_tbl + 1008, m4_bytes)

    def hook_10170ec8(uc: Uc, addr: int, size: int, user_data: object) -> None:
        nonlocal sp_checks
        sp_now = uc.reg_read(UC_ARM_REG_SP)
        assert sp_now % 8 == 0, f"SP misaligned at 0x10170EC8: {sp_now:#x}"
        sp_checks += 1
        d, s, l = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
        uc.mem_write(d, bytes(uc.mem_read(s, l)))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    h3 = mu.hook_add(UC_HOOK_CODE, hook_10170ec8, begin=0x10170EC8, end=0x10170ECC)
    for t in range(30):
        mu.mem_write(CUSTOM_STATE, struct.pack("<HHB", rng.choice([0, 3, 9, 21]), rng.choice([0, 1, 3, 5]), rng.choice([0, 1, 3, 99])))
        for r, v in zip(callee_regs, sentinels):
            mu.reg_write(r, v)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM_REG_R0, AF_GRID_TABLE)
        mu.reg_write(UC_ARM_REG_R1, src_tbl)
        mu.reg_write(UC_ARM_REG_R2, 0x7E0)
        mu.reg_write(UC_ARM_REG_LR, ret_addr | 1)
        mu.emu_start(0x1016857E | 1, 0x10168582, count=20000)
        assert mu.reg_read(UC_ARM_REG_SP) == STACK_BASE + 0x10000
        for r, v in zip(callee_regs, sentinels):
            assert mu.reg_read(r) == v
    mu.hook_del(h3)

    print(f"  PASS: 630 fuzz trials (0 crashes, 0 reg clobbers), {sp_checks}/{sp_checks} dynamic sp%8==0 checks PASS")

    # 4) Real stock 0x101B1B58 PDAF rect builder check across all 35 valid shapes
    print("=== [4/4] Real Stock 0x101B1B58 35/35 Shapes Verification ===")
    shapes = [(w, h) for w in range(1, 22, 2) for h in range(1, 14, 2) if w * h <= 50]
    assert len(shapes) == 35
    for w, h in shapes:
        for cx, cy in ((0, 0), (10, 6), (20, 12)):
            c_ptr, wh_ptr, out_ptr = STUB_BASE + 0x700, STUB_BASE + 0x710, STUB_BASE + 0x720
            mu.mem_write(c_ptr, struct.pack("<hh", cx, cy))
            mu.mem_write(wh_ptr, struct.pack("<HH", w, h))
            mu.mem_write(out_ptr, bytes(8))
            mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, c_ptr)
            mu.reg_write(UC_ARM_REG_R1, wh_ptr)
            mu.reg_write(UC_ARM_REG_R2, out_ptr)
            mu.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            mu.emu_start(0x101B1B58 | 1, ret_addr, count=2000)
            x0, y0, x1, y1 = struct.unpack("<4h", mu.mem_read(out_ptr, 8))
            assert (x1 - x0 + 1) == w and (y1 - y0 + 1) == h and (x1 - x0 + 1) * (y1 - y0 + 1) <= 50
    print("  PASS: 105/105 real stock 0x101B1B58 rect checks passed (all 35 shapes <= 50 pts)")


if __name__ == "__main__":
    rom, _ = check_binary_integrity()
    check_phase4_regression()
    check_fuzz_and_sp_alignment(rom)
    print("\nALL SAFETY CHECKS PASSED 100%")
