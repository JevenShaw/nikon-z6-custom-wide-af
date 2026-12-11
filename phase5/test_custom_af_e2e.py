"""Unicorn ARM E2E test suite directly on Phase 5 release/z6-c380-custom-wide-af/EG162080.BIN."""
from __future__ import annotations

import struct
import unittest
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
EG_PATH = ROOT / "release" / "z6-c380-custom-wide-af" / "EG162080.BIN"
BASE = 0x10020000
ROM_MAP_BASE = 0x10020000
ROM_MAP_SIZE = 0x02000000  # 32 MiB aligned

RAM_DATA_BASE = 0xC1800000
RAM_DATA_SIZE = 0x01000000  # covers 0xC1800000..0xC2800000 (all state/grid/AF RAM)
STACK_BASE = 0xD0000000
STACK_SIZE = 0x00020000
STUB_BASE = 0xE0000000
STUB_SIZE = 0x00010000

CUSTOM_STATE = 0xC1900F80
AF_AREA_RAM = 0xC24DE910
AF_DISPLAY_STATE = 0xC181B7D8
PDAF_WIDE_L_W = 0xC1884E6A
PDAF_WIDE_L_H = 0xC1884E6C
AF_GRID_TABLE = 0xC235195C
LIVE_AF_BOX = 0xC235115C

GRID_ROM_MODE1 = 0x114BAC20
GRID_ROM_MODE4 = 0x114BAF14


class TestPhase5CustomAFE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        eg = EG_PATH.read_bytes()
        assert len(eg) == 33_502_842
        cls.rom = eg[:-2]

    def _new_uc(self) -> Uc:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(ROM_MAP_BASE, ROM_MAP_SIZE)
        mu.mem_write(BASE, self.rom)
        mu.mem_map(RAM_DATA_BASE, RAM_DATA_SIZE)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(STUB_BASE, STUB_SIZE)

        # Populate Mode 1 (Single-Point) and Mode 4 (Wide-L) in active RAM grid table from real ROM
        m1_bytes = self.rom[GRID_ROM_MODE1 - BASE : GRID_ROM_MODE1 - BASE + 252]
        m4_bytes = self.rom[GRID_ROM_MODE4 - BASE : GRID_ROM_MODE4 - BASE + 252]
        mu.mem_write(AF_GRID_TABLE + 252, m1_bytes)
        mu.mem_write(AF_GRID_TABLE + 1008, m4_bytes)

        # Stock Wide-L PDAF dims = 5x5, live box centered in FX
        mu.mem_write(PDAF_WIDE_L_W, struct.pack("<HH", 5, 5))
        mu.mem_write(LIVE_AF_BOX, struct.pack("<4h", 2200, 1460, 3843, 2560))

        # Default Live View AF display active ([+0]=2, [+0x28]=1, [+0x6C]=1) + Wide-L
        mu.mem_write(AF_DISPLAY_STATE + 0x00, bytes([2]))
        mu.mem_write(AF_DISPLAY_STATE + 0x28, struct.pack("<I", 1))
        mu.mem_write(AF_DISPLAY_STATE + 0x6C, struct.pack("<I", 1))
        mu.mem_write(AF_AREA_RAM, bytes([4]))
        return mu

    def _run_input_hook(
        self,
        mu: Uc,
        ok_held: bool = True,
        main_delta: int = 0,
        sub_delta: int = 0,
        vpos_main: int = 0,
        vpos_sub: int = 0,
        sw0_edge: int = 0,
        packet_null: bool = False,
    ) -> dict:
        pkt_ptr = 0 if packet_null else STUB_BASE + 0x200
        if pkt_ptr:
            mu.mem_write(pkt_ptr, bytes(0x150))
            if sw0_edge:
                mu.mem_write(pkt_ptr + 0x0C, struct.pack("<I", sw0_edge))
            if ok_held:
                mu.mem_write(pkt_ptr + 0x18, struct.pack("<I", 0x00000001))
            mu.mem_write(
                pkt_ptr + 0x54,
                struct.pack("<iiii", main_delta, sub_delta, vpos_main, vpos_sub),
            )

        exp_entered = [0]
        exp_seen_dials = [None]
        exp_seen_sw0_edge = [0]

        def hook_exp_dispatch(uc: Uc, addr: int, size: int, user_data: object) -> None:
            if addr == 0x10130516:
                exp_entered[0] += 1
                # Verify r0 == pkt_ptr, r5 == pkt_ptr, SP intact & 8-byte aligned, LR == 0x1008FE89
                assert uc.reg_read(UC_ARM_REG_R0) == pkt_ptr
                assert uc.reg_read(UC_ARM_REG_R5) == pkt_ptr
                assert uc.reg_read(UC_ARM_REG_SP) == STACK_BASE + 0x10000
                assert uc.reg_read(UC_ARM_REG_LR) == 0x1008FE89
                if pkt_ptr:
                    exp_seen_dials[0] = struct.unpack("<4i", uc.mem_read(pkt_ptr + 0x54, 16))
                    exp_seen_sw0_edge[0] = struct.unpack("<I", uc.mem_read(pkt_ptr + 0x0C, 4))[0]
                # Simulate stock 0x10130516 returning cleanly to LR (0x1008FE89 -> 0x1008FE88)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        h = mu.hook_add(UC_HOOK_CODE, hook_exp_dispatch, begin=0x10130516, end=0x10130518)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM_REG_R0, pkt_ptr)
        mu.reg_write(UC_ARM_REG_R5, pkt_ptr)
        mu.reg_write(UC_ARM_REG_LR, 0xDEADBEEF)
        mu.emu_start(0x1008FE84 | 1, 0x1008FE88, count=20000)
        mu.hook_del(h)

        out_dials = (0, 0, 0, 0)
        if pkt_ptr:
            out_dials = struct.unpack("<4i", mu.mem_read(pkt_ptr + 0x54, 16))
        cw, ch, crop = struct.unpack("<HHB", mu.mem_read(CUSTOM_STATE, 5))
        pw, ph = struct.unpack("<HH", mu.mem_read(PDAF_WIDE_L_W, 4))
        box = struct.unpack("<4h", mu.mem_read(LIVE_AF_BOX, 8))
        return {
            "exp_entered": exp_entered[0],
            "exp_seen_dials": exp_seen_dials[0],
            "exp_seen_sw0_edge": exp_seen_sw0_edge[0],
            "out_main": out_dials[0],
            "out_sub": out_dials[1],
            "out_dials": out_dials,
            "custom_wh": (cw, ch),
            "crop": crop,
            "pdaf_wh": (pw, ph),
            "live_box": box,
            "pkt_ptr": pkt_ptr,
        }

    def test_01_safety_gates_pass_through_stock(self) -> None:
        cases = [
            ("null_packet", dict(packet_null=True, ok_held=True, main_delta=1), None),
            ("ok_not_held", dict(ok_held=False, main_delta=1, sub_delta=-2), (1, -2, 0, 0)),
            ("no_dial", dict(ok_held=True, main_delta=0, sub_delta=0), (0, 0, 0, 0)),
        ]
        for label, kw, exp_dials in cases:
            with self.subTest(label=label):
                mu = self._new_uc()
                res = self._run_input_hook(mu, **kw)
                self.assertEqual(res["exp_entered"], 1)
                self.assertEqual(res["exp_seen_dials"], exp_dials)
                self.assertEqual(res["custom_wh"], (0, 0))
                self.assertEqual(res["pdaf_wh"], (5, 5))

        # AF display state inactive ([+0]!=2), overlay off ([+0x28]==0), or packet null ([+0x6C]==0)
        for off, val in ((0x00, bytes([0])), (0x28, struct.pack("<I", 0)), (0x6C, struct.pack("<I", 0))):
            with self.subTest(af_disp_off=hex(off)):
                mu = self._new_uc()
                mu.mem_write(AF_DISPLAY_STATE + off, val)
                res = self._run_input_hook(mu, ok_held=True, main_delta=1, sub_delta=2)
                self.assertEqual(res["exp_entered"], 1)
                self.assertEqual(res["exp_seen_dials"], (1, 2, 0, 0))
                self.assertEqual(res["custom_wh"], (0, 0))

        # Non-Wide-L mode gate (Single=1, Wide-S=3, Auto=6)
        for mode in (1, 3, 6):
            with self.subTest(af_area=mode):
                mu = self._new_uc()
                mu.mem_write(AF_AREA_RAM, bytes([mode]))
                res = self._run_input_hook(mu, ok_held=True, main_delta=-1, sub_delta=1)
                self.assertEqual(res["exp_entered"], 1)
                self.assertEqual(res["exp_seen_dials"], (-1, 1, 0, 0))
                self.assertEqual(res["custom_wh"], (0, 0))

    def test_02_exhaustive_wh_sweep_and_50_point_ceiling(self) -> None:
        mu = self._new_uc()
        # Grow W from default 5x5 up to 21x1
        expected_w_seq = [
            (7, 5), (9, 5), (11, 3), (13, 3), (15, 3),
            (17, 1), (19, 1), (21, 1), (21, 1),
        ]
        for exp in expected_w_seq:
            res = self._run_input_hook(mu, ok_held=True, main_delta=1, sub_delta=0)
            self.assertEqual(res["exp_entered"], 1)
            self.assertEqual(res["exp_seen_dials"], (0, 0, 0, 0))
            self.assertEqual(res["out_dials"], (0, 0, 0, 0))
            self.assertEqual(res["custom_wh"], exp)
            self.assertEqual(res["pdaf_wh"], exp)
            self.assertLessEqual(exp[0] * exp[1], 50)
            self.assertEqual(exp[0] % 2, 1)
            self.assertEqual(exp[1] % 2, 1)

        # Grow H from 21x1 up to 3x13
        expected_h_seq = [
            (15, 3), (9, 5), (7, 7), (5, 9), (3, 11), (3, 13), (3, 13),
        ]
        for exp in expected_h_seq:
            res = self._run_input_hook(mu, ok_held=True, main_delta=0, sub_delta=1)
            self.assertEqual(res["custom_wh"], exp)
            self.assertEqual(res["pdaf_wh"], exp)
            self.assertLessEqual(exp[0] * exp[1], 50)

        # Shrink W and H down to 1x1
        for _ in range(10):
            res = self._run_input_hook(mu, ok_held=True, main_delta=-1, sub_delta=-1)
            w, h = res["custom_wh"]
            self.assertTrue(1 <= w <= 21 and w % 2 == 1)
            self.assertTrue(1 <= h <= 13 and h % 2 == 1)
            self.assertLessEqual(w * h, 50)
        self.assertEqual(res["custom_wh"], (1, 1))
        self.assertEqual(res["pdaf_wh"], (1, 1))

    def test_03_edge_clamping_and_all_crop_tables(self) -> None:
        mu = self._new_uc()
        # Place live box flush against bottom-right corner of FX
        mu.mem_write(LIVE_AF_BOX, struct.pack("<4h", 5493, 3562, 5778, 3870))
        res = self._run_input_hook(mu, ok_held=True, main_delta=1)  # 7x5
        x0, y0, x1, y1 = res["live_box"]
        self.assertGreaterEqual(x0, 272)
        self.assertLessEqual(x1, 5778)
        self.assertGreaterEqual(y0, 154)
        self.assertLessEqual(y1, 3870)
        self.assertEqual(x1 - x0, 285 + 6 * 261)
        self.assertEqual(y1 - y0, 308 + 4 * 284)

        # Verify DX crop (slot 1: 13x7) in Mode 4 grid table was updated cleanly
        dx_entry = struct.unpack("<10hII", mu.mem_read(AF_GRID_TABLE + 1008 + 1 * 28, 28))
        self.assertEqual(dx_entry[4], 415 + 6 * 391)  # 7 cells wide in DX
        self.assertEqual(dx_entry[5], 462 + 4 * 438)  # 5 cells tall in DX
        self.assertEqual(dx_entry[10], 13 - 7 + 1)    # cols = 7
        self.assertEqual(dx_entry[11], 7 - 5 + 1)     # rows = 3

    def test_04_osd_size_hook_and_fx_to_dx_crop_sync(self) -> None:
        mu = self._new_uc()
        # Set custom 15x3 in FX
        mu.mem_write(CUSTOM_STATE, struct.pack("<HHB", 15, 3, 0))

        sp = STACK_BASE + 0x10000
        # Put projected screen rect (100, 200, 811, 345) at [sp + 0x14] -> raw w=711, h=145
        mu.mem_write(sp + 0x14, struct.pack("<4h", 100, 200, 811, 345))
        # Viewport 1024x682 at [sp + 0x34]
        mu.mem_write(sp + 0x34, struct.pack("<HH", 1024, 682))
        # r5 (r0) with [r5+4] = 4 (Wide-L); display_packet (r3) with [+0x3DA] = 1 (DX!)
        r5_ptr = STUB_BASE + 0x500
        disp_ptr = STUB_BASE + 0x600
        mu.mem_write(r5_ptr, bytes(0x20))
        mu.mem_write(r5_ptr + 4, bytes([4]))
        mu.mem_write(disp_ptr, bytes(0x400))
        mu.mem_write(disp_ptr + 0x3DA, bytes([1]))  # switched to DX crop!

        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_R0, r5_ptr)
        mu.reg_write(UC_ARM_REG_R1, sp + 0x34)
        mu.reg_write(UC_ARM_REG_R2, sp + 0x1C)
        mu.reg_write(UC_ARM_REG_R3, disp_ptr)
        mu.reg_write(UC_ARM_REG_LR, STUB_BASE + 0x401)

        mu.emu_start(0x10367BA0 | 1, 0x10367BA4, count=20000)
        out_w, out_h = struct.unpack("<HH", mu.mem_read(sp + 0x1C, 4))
        # Even-rounded 710 x 144
        self.assertEqual((out_w, out_h), (710, 144))
        # Verify crop_slot updated to 1 (DX) and PDAF W clamped from 15 -> 13 (DX max cols!)
        self.assertEqual(mu.mem_read(CUSTOM_STATE + 4, 1)[0], 1)
        pw, ph = struct.unpack("<HH", mu.mem_read(PDAF_WIDE_L_W, 4))
        self.assertEqual((pw, ph), (13, 3))

    def test_05_still_movie_grid_reload_preserves_custom_size(self) -> None:
        mu = self._new_uc()
        mu.mem_write(CUSTOM_STATE, struct.pack("<HHB", 9, 5, 0))
        # Create a stock backing table in RAM to be memcpy'd into 0xC235195C
        src_tbl = STUB_BASE + 0x2000
        mu.mem_write(src_tbl, bytes(0x7E0))
        mu.mem_write(src_tbl + 252, self.rom[GRID_ROM_MODE1 - BASE : GRID_ROM_MODE1 - BASE + 252])
        mu.mem_write(src_tbl + 1008, self.rom[GRID_ROM_MODE4 - BASE : GRID_ROM_MODE4 - BASE + 252])

        # Stub ARM memcpy at 0x10170EC8
        memcpy_called = [0]

        def hook_memcpy(uc: Uc, addr: int, size: int, user_data: object) -> None:
            if addr == 0x10170EC8:
                memcpy_called[0] += 1
                dst = uc.reg_read(UC_ARM_REG_R0)
                src = uc.reg_read(UC_ARM_REG_R1)
                ln = uc.reg_read(UC_ARM_REG_R2)
                uc.mem_write(dst, bytes(uc.mem_read(src, ln)))
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        h = mu.hook_add(UC_HOOK_CODE, hook_memcpy, begin=0x10170EC8, end=0x10170ECC)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM_REG_R0, AF_GRID_TABLE)
        mu.reg_write(UC_ARM_REG_R1, src_tbl)
        mu.reg_write(UC_ARM_REG_R2, 0x7E0)
        mu.reg_write(UC_ARM_REG_LR, STUB_BASE + 0x401)
        mu.emu_start(0x1016857E | 1, 0x10168582, count=20000)
        mu.hook_del(h)

        self.assertEqual(memcpy_called[0], 1)
        fx_m4 = struct.unpack("<10hII", mu.mem_read(AF_GRID_TABLE + 1008, 28))
        self.assertEqual(fx_m4[4], 285 + 8 * 261)  # 9 cells wide re-applied after memcpy!
        self.assertEqual(fx_m4[5], 308 + 4 * 284)  # 5 cells tall re-applied after memcpy!
        self.assertEqual(fx_m4[10], 21 - 9 + 1)
        self.assertEqual(fx_m4[11], 13 - 5 + 1)

    def test_06_no_dial_leak_to_exposure_task_and_vpos_support(self) -> None:
        # Verify old 0x1033413E hook site is restored to 100% stock push.w {r4-r8, lr}
        self.assertEqual(self.rom[0x1033413E - BASE : 0x10334142 - BASE].hex(), "2de9f041")

        # 1) OK held + Main/Sub dial: real stock 0x10130306 (Exposure Task gate) returns 0,
        #    and real stock Exposure Task dial check (0x1012C80E..0x1012C842) NEVER calls
        #    0x1012B8FC / 0x10130EC2 (shutter/aperture untouched).
        mu = self._new_uc()
        res = self._run_input_hook(mu, ok_held=True, main_delta=1, sub_delta=-1)
        self.assertEqual(res["custom_wh"], (7, 3))
        self.assertEqual(res["exp_seen_dials"], (0, 0, 0, 0))

        # Run real stock 0x10130306 on the post-hook packet
        ret_addr = STUB_BASE + 0x400
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM_REG_R0, res["pkt_ptr"])
        mu.reg_write(UC_ARM_REG_LR, ret_addr | 1)
        mu.emu_start(0x10130306 | 1, ret_addr, count=20000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        # Run real stock Exposure Task dial dispatch check (0x1012C80E..0x1012C842) with post-hook packet on sp
        sp = STACK_BASE + 0x10000
        mu.mem_write(sp, bytes(mu.mem_read(res["pkt_ptr"], 0x150)))
        exp_dial_called = [0]

        def hook_exp_dials(uc: Uc, addr: int, size: int, user_data: object) -> None:
            exp_dial_called[0] += 1
            uc.emu_stop()

        h_b8 = mu.hook_add(UC_HOOK_CODE, hook_exp_dials, begin=0x1012B8FC, end=0x1012B900)
        h_ec = mu.hook_add(UC_HOOK_CODE, hook_exp_dials, begin=0x10130EC2, end=0x10130EC6)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_R4, 0xC1815CDC)
        mu.emu_start(0x1012C80E | 1, 0x1012C842, count=2000)
        self.assertEqual(exp_dial_called[0], 0)
        mu.hook_del(h_b8)
        mu.hook_del(h_ec)

        # 2) OK NOT held + Main/Sub dial: real stock 0x10130306 returns 1 (normal shutter/aperture works!)
        mu2 = self._new_uc()
        res2 = self._run_input_hook(mu2, ok_held=False, main_delta=1, sub_delta=-1)
        self.assertEqual(res2["custom_wh"], (0, 0))
        self.assertEqual(res2["exp_seen_dials"], (1, -1, 0, 0))
        mu2.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x10000)
        mu2.reg_write(UC_ARM_REG_R0, res2["pkt_ptr"])
        mu2.reg_write(UC_ARM_REG_LR, ret_addr | 1)
        mu2.emu_start(0x10130306 | 1, ret_addr, count=20000)
        self.assertEqual(mu2.reg_read(UC_ARM_REG_R0), 1)

        # 3) Vertical grip dials (+0x5C / +0x60) also resize AF box and get zeroed before 0x10130516
        mu3 = self._new_uc()
        res3 = self._run_input_hook(mu3, ok_held=True, vpos_main=1, vpos_sub=1)
        self.assertEqual(res3["custom_wh"], (7, 7))
        self.assertEqual(res3["exp_seen_dials"], (0, 0, 0, 0))

        # 4) Concurrent button edge (e.g. half-press shutter) in same packet as OK+dial is preserved!
        mu4 = self._new_uc()
        res4 = self._run_input_hook(mu4, ok_held=True, main_delta=1, sw0_edge=0x80000000)
        self.assertEqual(res4["custom_wh"], (7, 5))
        self.assertEqual(res4["exp_seen_dials"], (0, 0, 0, 0))
        self.assertEqual(res4["exp_seen_sw0_edge"], 0x80000000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
