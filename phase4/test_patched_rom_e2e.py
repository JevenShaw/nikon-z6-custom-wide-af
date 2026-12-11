"""Phase 4 End-to-End Functional Verification for Patched Z6 C3.80 ROM (EG162080.BIN).

Loads the ACTUAL release/z6-c380-wide-af/EG162080.BIN (excluding its 2-byte
CRC-16/XMODEM trailer) at 0x10020000 in Unicorn ARM (Thumb mode) alongside
unmodified .private/firmware/z6-main.bin for differential verification.

No 0x70000000 adapter mapping, no 0x0ff00000 gate, no 0x71000000 control block:
every test executes directly from the real patched ROM hook sites and its
resident code cave [0x1002E020, 0x1002E9C0).
"""
from __future__ import annotations

import binascii
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import struct
import unittest

from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
    UcError,
)
from unicorn import arm_const as arm_reg

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "release" / "z6-c380-wide-af" / "build-manifest.json"
PATCHED_EG_PATH = ROOT / "release" / "z6-c380-wide-af" / "EG162080.BIN"
STOCK_MAIN_PATH = ROOT / ".private" / "firmware" / "z6-main.bin"
RESULTS_PATH = ROOT / "phase4" / "results" / "e2e-patched-rom-results.json"

ROM_BASE = 0x10020000
SCATTER_OFFSET = 0x14000
RAM_BASE = 0xC1800000
RAM_SIZE = 0x1000000
SCRATCH_BASE = 0x30000000
SCRATCH_SIZE = 0x40000

CAVE_BASE = 0x1002E020
CAVE_LIMIT = 0x1002E9C0

# Z6 native RAM addresses
AF_AREA = 0xC24DE910
A4_DETECTION = 0xC24DC334
DETECTOR = 0xC235318C
QUEUE = 0xC235919C
PUBLISH_ROI = 0xC23510E4 + 0x74
CV_STATE = 0xC252ADA0
DISPLAY_OBJECT = 0xC181B7D8

# Scratch memory addresses
JOB_ADDR = 0x30005000
DESC_ADDR = 0x30008000
DIMS_ADDR = 0x30008100
CENTER_ADDR = 0x30008200
SIZE_ADDR = 0x30008300
FRAME_ADDR = 0x30009000
CONTEXT_ADDR = 0x3000A000
TASK_ADDR = 0x3000B000
REQUEST_ADDR = 0x3000C000
CALL_TARGET = 0x3000D000
PACKET_ADDR = 0x30010000
RESULT_ADDR = PACKET_ADDR + 0x9C
GETTER_OUTPUT = 0x30018000
ROI_ADDR = 0x30019000
OUTPUT_ADDR = 0x3001A000
RECORD_ADDR = 0x3001B000
PALETTE_OBJ = 0x3001C000
OUTLINE_STYLE_OBJ = 0x3001D000
OUTLINE_CMD_OBJ = 0x3001D400
OUTLINE_BUF = 0x3001D800
OUTLINE_BOUNDS_OBJ = 0x3001E000
OUTLINE_VTABLE_OBJ = 0x3001E800
OUTLINE_SCREEN_GEO = 0x3001EC00
CELL_ADDR = 0x3001F000
STACK_ADDR = 0x30028000
RETURN_ADDR = 0x30030000

MAX_CANDIDATES = 81
CANARY = bytes.fromhex("1122334455667788")

REGS = {f"r{i}": getattr(arm_reg, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS.update(
    sp=arm_reg.UC_ARM_REG_SP,
    lr=arm_reg.UC_ARM_REG_LR,
    pc=arm_reg.UC_ARM_REG_PC,
    cpsr=arm_reg.UC_ARM_REG_CPSR,
)
CALLEE_SAVED = [f"r{i}" for i in range(4, 12)] + ["sp"]

MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
HOOKS = {h["name"]: h for h in MANIFEST["hooks"]}
PATCHED_EG_RAW = PATCHED_EG_PATH.read_bytes()
PATCHED_MAIN = PATCHED_EG_RAW[:-2]
STOCK_MAIN = STOCK_MAIN_PATH.read_bytes()

# Extract scatter-load segment once for fast machine instantiation
_SCATTER_SRC, _SCATTER_DST, _SCATTER_LEN, _ = struct.unpack_from("<4I", STOCK_MAIN, SCATTER_OFFSET)
assert _SCATTER_DST == RAM_BASE and _SCATTER_LEN == 0x101400
STOCK_SCATTER = STOCK_MAIN[_SCATTER_SRC - ROM_BASE : _SCATTER_SRC - ROM_BASE + _SCATTER_LEN]
PATCHED_SCATTER = PATCHED_MAIN[_SCATTER_SRC - ROM_BASE : _SCATTER_SRC - ROM_BASE + _SCATTER_LEN]

FALLBACK_MATRIX: list[tuple[int, int]] = [(4, 0)] + [
    (area, a4) for area in (1, 3, 6) for a4 in (0, 1, 2, 3)
]


def pack_rect(box: tuple[int, int, int, int]) -> bytes:
    return struct.pack("<4h", *box)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RomMachine:
    """Direct Unicorn ARM (Thumb) emulator backed by either stock or patched ROM."""

    def __init__(self, rom_bytes: bytes, scatter_bytes: bytes, label: str):
        self.label = label
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        rom_map_size = (len(rom_bytes) + 0xFFF) & ~0xFFF
        self.uc.mem_map(ROM_BASE, rom_map_size)
        self.uc.mem_write(ROM_BASE, rom_bytes)
        self.uc.mem_map(RAM_BASE, RAM_SIZE)
        self.uc.mem_write(RAM_BASE, scatter_bytes)
        self.uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        self.stubs: dict[int, object] = {}
        self.stub_calls: list[tuple[int, dict[str, int]]] = []
        self.trace: deque[int] = deque(maxlen=64)
        self.cave_hits = 0
        self.visited_pcs: set[int] = set()
        self.written_addrs: set[int] = set()
        self.reset_regs()

    def reset_regs(self):
        base_regs = {f"r{i}": 0x11110000 + i * 0x101 for i in range(13)}
        base_regs.update(sp=STACK_ADDR, lr=RETURN_ADDR | 1, cpsr=0x200001F3)
        self.set_regs(base_regs)

    def write(self, addr: int, data: bytes):
        self.uc.mem_write(addr, bytes(data))

    def read(self, addr: int, size: int) -> bytes:
        return bytes(self.uc.mem_read(addr, size))

    def w32(self, addr: int, val: int):
        self.write(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def r32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def w16(self, addr: int, val: int):
        self.write(addr, struct.pack("<H", val & 0xFFFF))

    def r16(self, addr: int) -> int:
        return struct.unpack("<H", self.read(addr, 2))[0]

    def w8(self, addr: int, val: int):
        self.write(addr, bytes([val & 0xFF]))

    def r8(self, addr: int) -> int:
        return self.read(addr, 1)[0]

    def set_regs(self, values: dict[str, int]):
        for name, val in values.items():
            self.uc.reg_write(REGS[name], val)

    def regs(self) -> dict[str, int]:
        return {name: self.uc.reg_read(num) for name, num in REGS.items()}

    def return_from_stub(self, value: int | None = None):
        if value is not None:
            self.uc.reg_write(arm_reg.UC_ARM_REG_R0, value & 0xFFFFFFFF)
        lr = self.uc.reg_read(arm_reg.UC_ARM_REG_LR)
        self.uc.reg_write(arm_reg.UC_ARM_REG_PC, lr)

    def install_os_stubs(self) -> list[tuple[str, int]]:
        calls: list[tuple[str, int]] = []

        def on_os(m: RomMachine, addr: int):
            if addr == 0x10164BFA:
                pid = m.regs()["r0"]
                if pid != 0x1400:
                    raise AssertionError(f"Unexpected PID {pid:#x}")
                val = m.r32(AF_AREA)
                calls.append(("prop", val))
            else:
                val = 0
                calls.append(("mutex", addr))
            m.return_from_stub(val)

        for addr in (0x10170E06, 0x10170DEA, 0x10164BFA):
            self.stubs[addr] = lambda m, a=addr: on_os(m, a)
        return calls

    def run(
        self,
        start: int,
        stops: set[int] | None = None,
        max_instructions: int = 100000,
        record_writes: bool = False,
    ) -> int:
        stop_set = {RETURN_ADDR} if stops is None else {x & ~1 for x in stops}
        stopped: list[int] = []
        self.trace.clear()
        self.cave_hits = 0
        self.visited_pcs.clear()
        self.written_addrs.clear()

        def on_code(uc, pc, _size, _data):
            self.trace.append(pc)
            self.visited_pcs.add(pc)
            if CAVE_BASE <= pc < CAVE_LIMIT:
                self.cave_hits += 1
            if pc in stop_set:
                stopped.append(pc)
                uc.emu_stop()
                return
            if pc in self.stubs:
                self.stub_calls.append((pc, self.regs()))
                self.stubs[pc](self)

        def on_write(_uc, _access, address, size, _value, _data):
            self.written_addrs.update(range(address, address + size))

        h_code = self.uc.hook_add(UC_HOOK_CODE, on_code)
        h_write = self.uc.hook_add(UC_HOOK_MEM_WRITE, on_write) if record_writes else None
        try:
            self.uc.emu_start(start | 1, 0, count=max_instructions)
        except UcError as exc:
            raise RuntimeError(
                f"[{self.label}] {exc}; PC={self.regs()['pc']:#x}, "
                f"trace={[hex(x) for x in self.trace]}"
            ) from exc
        finally:
            self.uc.hook_del(h_code)
            if h_write is not None:
                self.uc.hook_del(h_write)

        if not stopped:
            raise RuntimeError(
                f"[{self.label}] No stop reached; PC={self.regs()['pc']:#x}, "
                f"stops={[hex(x) for x in stop_set]}"
            )
        return stopped[-1]


def make_stock() -> RomMachine:
    return RomMachine(STOCK_MAIN, STOCK_SCATTER, "stock")


def make_patched() -> RomMachine:
    return RomMachine(PATCHED_MAIN, PATCHED_SCATTER, "patched")


def fill_detector_record(
    m: RomMachine,
    address: int,
    candidates: list[tuple[int, int, int, int]] | tuple[tuple[int, int, int, int], ...],
    count: int | None = None,
    *,
    kind: int = 2,
    state: int = 0,
    aux: int = 7,
):
    actual_count = len(candidates) if count is None else count
    m.write(address, bytes(0x38 + max(len(candidates), 4) * 8))
    m.w8(address + 0x20, state)
    m.w8(address + 0x21, kind)
    m.w8(address + 0x22, aux)
    m.w32(address + 0x2C, actual_count)
    m.write(address + 0x34, struct.pack("<2H", 720, 480))
    for i, box in enumerate(candidates):
        m.write(address + 0x38 + i * 8, pack_rect(box))


class PatchedRomIntegrityTests(unittest.TestCase):
    """Verify the actual EG162080.BIN artifact on disk before executing it."""

    def test_eg162080_crc_sha256_and_hook_bytes_match_manifest(self):
        self.assertEqual(len(PATCHED_EG_RAW), MANIFEST["patched_eg_size"])
        self.assertEqual(len(PATCHED_MAIN), len(STOCK_MAIN))
        self.assertEqual(binascii.crc_hqx(PATCHED_EG_RAW, 0), 0)
        self.assertEqual(sha256_hex(PATCHED_EG_RAW), MANIFEST["patched_eg_sha256"])
        self.assertEqual(sha256_hex(PATCHED_MAIN), MANIFEST["patched_main_sha256"])
        self.assertEqual(STOCK_SCATTER, PATCHED_SCATTER)
        self.assertEqual(len(HOOKS), 13)
        for name, hook in HOOKS.items():
            off = int(hook["offset"], 16)
            size = hook["size"]
            expected_stock = bytes.fromhex(hook["expected_hex"])
            expected_patched = bytes.fromhex(hook["replacement_hex"])
            self.assertEqual(STOCK_MAIN[off : off + size], expected_stock, name)
            self.assertEqual(PATCHED_MAIN[off : off + size], expected_patched, name)


class DifferentialFallbackTests(unittest.TestCase):
    """All 13 hooks: B.W dispatch & stock fallback differential verification.

    Tests (af_area=4, a4=0) and af_area in (1, 3, 6) x a4 in (0, 1, 2, 3)
    comparing stock z6-main.bin vs patched EG162080.BIN directly at each hook.
    """

    def assert_differential_equal(
        self,
        stock: RomMachine,
        patched: RomMachine,
        pc_stock: int,
        pc_patched: int,
        hook_name: str,
        area: int,
        a4: int,
    ):
        self.assertGreater(
            patched.cave_hits,
            0,
            f"{hook_name} (area={area}, a4={a4}): patched ROM did not execute code cave",
        )
        self.assertEqual(
            pc_patched,
            pc_stock,
            f"{hook_name} (area={area}, a4={a4}): continuation PC mismatch",
        )
        r_stock = stock.regs()
        r_patched = patched.regs()
        for reg_name in CALLEE_SAVED:
            self.assertEqual(
                r_patched[reg_name],
                r_stock[reg_name],
                f"{hook_name} (area={area}, a4={a4}): {reg_name} mismatch",
            )
        post_sp = r_stock["sp"]
        all_written = stock.written_addrs | patched.written_addrs
        for addr in sorted(all_written):
            if STACK_ADDR - 0x2000 <= addr < post_sp:
                continue
            self.assertEqual(
                patched.read(addr, 1),
                stock.read(addr, 1),
                f"{hook_name} (area={area}, a4={a4}): memory write differs at {addr:#x}",
            )

    def _run_pair(self, hook_name: str, setup_fn, stops: set[int]):
        site = int(HOOKS[hook_name]["address"], 16)
        for area, a4 in FALLBACK_MATRIX:
            with self.subTest(hook=hook_name, af_area=area, a4=a4):
                stock = make_stock()
                patched = make_patched()
                s_extra = setup_fn(stock, area, a4)
                p_extra = setup_fn(patched, area, a4)
                pc_s = stock.run(site, stops=stops, record_writes=True)
                pc_p = patched.run(site, stops=stops, record_writes=True)
                self.assert_differential_equal(stock, patched, pc_s, pc_p, hook_name, area, a4)
                if s_extra is not None:
                    self.assertEqual(p_extra, s_extra, f"{hook_name} stub capture mismatch")

    def test_01_cv_wide_animal_stage_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            # Animal stage is only entered when a4==3; when a4==0 CV is off.
            cv_enable = 0 if (area == 4 and a4 == 0) else 1
            m.w32(CV_STATE + 0xF6C, cv_enable)
            m.set_regs({"r0": area, "r5": CV_STATE})

        self._run_pair("cv_wide_animal_stage", setup, {0x10073BA2, 0x10073B86})

    def test_02_cv_submit_wide_roi_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            captured = []
            m.w32(CONTEXT_ADDR + 8, 0x1234)
            m.w32(CONTEXT_ADDR + 0x74, DESC_ADDR)
            m.w32(CONTEXT_ADDR + 0x130, FRAME_ADDR)
            m.w8(FRAME_ADDR + 0x20, area)
            m.w8(FRAME_ADDR + 0x38, a4)
            m.write(FRAME_ADDR + 0xE4, pack_rect((100, 80, 300, 280)))
            m.write(FRAME_ADDR + 0xEC, struct.pack("<2H", 720, 480))
            m.write(DESC_ADDR + 0x22, struct.pack("<2H", 720, 480))
            m.write(REQUEST_ADDR, bytes(0x2C))
            m.w32(CV_STATE + 0xF6C, 1)

            def scheduler(machine: RomMachine):
                r = machine.regs()
                captured.append(
                    (r["r0"], r["r1"], r["r2"], r["r3"], machine.read(r["r2"], 0x2C))
                )
                machine.return_from_stub(0)

            m.stubs[0x101EB01C] = scheduler
            m.set_regs(
                {
                    "r0": 0x4567,
                    "r1": 0x1234,
                    "r2": REQUEST_ADDR,
                    "r3": 0x206,
                    "r4": CONTEXT_ADDR,
                    "r6": 0x4567,
                }
            )
            return captured

        self._run_pair("cv_submit_wide_roi", setup, {0x10073E1E})

    def test_03_cv_wide_video_window_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w8(FRAME_ADDR + 0x38, a4)
            m.set_regs({"r0": FRAME_ADDR, "r1": area})

        self._run_pair("cv_wide_video_window", setup, {0x100B759E, 0x100B75A2})

    def test_04_cv_wide_detection_window_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.w32(JOB_ADDR + 0xC, DESC_ADDR)
            m.w32(DESC_ADDR + 4, 0x206)
            m.w32(JOB_ADDR + 0x1288, 0)
            m.w8(JOB_ADDR + 0x198, 0)
            m.w8(JOB_ADDR + 0x191, 0)  # cv_roi_valid = 0 in fallback
            m.write(DIMS_ADDR, struct.pack("<2h", 720, 480))
            m.write(CENTER_ADDR, bytes(4))
            m.write(SIZE_ADDR, bytes(4))
            m.set_regs({"r0": JOB_ADDR, "r1": DIMS_ADDR, "r2": CENTER_ADDR, "r3": SIZE_ADDR})

        self._run_pair("cv_wide_detection_window", setup, {0x100B9166})

    def test_05_cv_keep_wide_subject_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(TASK_ADDR + 0x1C, CONTEXT_ADDR)
            m.w32(CONTEXT_ADDR + 0x130, FRAME_ADDR)
            m.w8(FRAME_ADDR + 0x38, a4)
            m.w32(CV_STATE + 0xF6C, 1)
            m.set_regs({"r0": TASK_ADDR, "r2": CV_STATE, "r5": area})

        self._run_pair("cv_keep_wide_subject", setup, {0x100BB4AA, 0x100BB496})

    def test_06_cv_route_wide_subject_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(TASK_ADDR + 0x1C, CONTEXT_ADDR)
            m.w32(CONTEXT_ADDR + 0x130, FRAME_ADDR)
            m.w8(FRAME_ADDR + 0x38, a4)
            m.set_regs({"r0": area, "r5": TASK_ADDR})

        self._run_pair("cv_route_wide_subject", setup, {0x100BB564, 0x100BB50C})

    def test_07_af_preview_job_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(OUTPUT_ADDR - 0x80, bytes(0x480))
            m.write(OUTPUT_ADDR + 4, CANARY)
            m.write(OUTPUT_ADDR - 8, pack_rect((100, 100, 300, 300)))
            fill_detector_record(m, DETECTOR, [(150, 150, 170, 170)], kind=2)
            m.w32(QUEUE, QUEUE)
            m.w32(QUEUE + 4, QUEUE)
            m.set_regs({"r4": OUTPUT_ADDR - 0x80})
            return m.install_os_stubs()

        self._run_pair("af_preview_job", setup, {0x1016A612})

    def test_08_af_frame_job_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(PACKET_ADDR, bytes(0x500))
            m.write(RESULT_ADDR + 4, CANARY)
            m.write(RESULT_ADDR - 8, pack_rect((100, 100, 300, 300)))
            fill_detector_record(m, DETECTOR, [(150, 150, 170, 170)], kind=2)
            m.w32(QUEUE, QUEUE)
            m.w32(QUEUE + 4, QUEUE)
            m.w32(CELL_ADDR, FRAME_ADDR)
            m.set_regs({"r4": PACKET_ADDR, "r5": CELL_ADDR, "r8": RESULT_ADDR})
            return m.install_os_stubs()

        self._run_pair("af_frame_job", setup, {0x1016B7EA})

    def test_09_af_select_subject_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(OUTPUT_ADDR, bytes(0x400))
            m.write(OUTPUT_ADDR + 4, CANARY)
            fill_detector_record(m, RECORD_ADDR, [(150, 150, 170, 170)], kind=2)
            m.write(ROI_ADDR, pack_rect((100, 100, 300, 300)))
            m.set_regs({"r4": OUTPUT_ADDR, "r5": 0, "r6": RECORD_ADDR})
            m.w32(STACK_ADDR + 0x30, ROI_ADDR)

        self._run_pair("af_select_subject", setup, {0x1016A3C2, 0x1016A590})

    def test_10_af_publish_subject_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            fill_detector_record(m, DETECTOR, [(150, 150, 170, 170)], kind=2)
            m.write(GETTER_OUTPUT, b"\xA5" * 0x20)
            m.write(STACK_ADDR + 4, pack_rect((100, 100, 300, 300)))
            m.set_regs({"r0": area, "r4": DETECTOR, "r5": GETTER_OUTPUT})

        self._run_pair("af_publish_subject", setup, {0x1016E5AA, 0x1016E5A6})

    def test_11_af_display_mode_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(PACKET_ADDR, bytes(0x500))
            m.w8(PACKET_ADDR + 0x44, area)
            m.w8(PACKET_ADDR + 0x55, 0)
            m.w8(PACKET_ADDR + 0x56, 2)
            m.w8(PACKET_ADDR + 0x5C, a4)
            m.write(RESULT_ADDR, struct.pack("<2H", 720, 480))
            m.write(PACKET_ADDR + 0xA0, pack_rect((150, 150, 170, 170)))
            m.w32(PACKET_ADDR + 0x328, 1)
            m.w32(PACKET_ADDR + 0x348, 1)
            m.set_regs({"r0": PACKET_ADDR})

        self._run_pair("af_display_mode", setup, {RETURN_ADDR})

    def test_12_af_display_position_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(PACKET_ADDR, bytes(0x100))
            m.w8(PACKET_ADDR + 0x44, area)
            m.w32(DISPLAY_OBJECT + 0x6C, PACKET_ADDR)
            # When area==4 and a4==0, display_mode sets style=4 (not 5 or 6).
            m.w8(DISPLAY_OBJECT + 2, 4 if (area == 4 and a4 == 0) else 5)
            m.set_regs({"r4": DISPLAY_OBJECT})

        self._run_pair("af_display_position", setup, {0x10368362, 0x10368374})

    def test_13_af_draw_wide_outline_fallback(self):
        def setup(m: RomMachine, area: int, a4: int):
            draw_calls = []
            m.w32(AF_AREA, area)
            m.w32(A4_DETECTION, a4)
            m.write(PACKET_ADDR, bytes(0x100))
            m.w8(PACKET_ADDR + 0x44, area)
            m.w32(DISPLAY_OBJECT + 0x6C, PACKET_ADDR)
            # Style at [r5+#4]: 4 for Wide-L with a4=0, 5 for non-Wide-L.
            m.w8(OUTLINE_STYLE_OBJ + 4, 4 if (area == 4 and a4 == 0) else 5)
            m.w32(OUTLINE_CMD_OBJ + 0x14, OUTLINE_BUF)
            m.w16(OUTLINE_CMD_OBJ + 0x18, 2)
            m.w32(OUTLINE_VTABLE_OBJ + 4, CALL_TARGET | 1)

            def draw_cb(machine: RomMachine):
                r = machine.regs()
                draw_calls.append((r["r0"], r["r1"], r["r2"], machine.r32(r["sp"])))
                machine.return_from_stub(0)

            m.stubs[CALL_TARGET] = draw_cb
            m.w32(STACK_ADDR, OUTLINE_SCREEN_GEO)
            m.set_regs(
                {
                    "r4": PALETTE_OBJ,
                    "r5": OUTLINE_STYLE_OBJ,
                    "r7": OUTLINE_CMD_OBJ,
                    "r8": OUTLINE_VTABLE_OBJ,
                    "r10": OUTLINE_SCREEN_GEO,
                    "r11": OUTLINE_BOUNDS_OBJ,
                }
            )
            return draw_calls

        self._run_pair("af_draw_wide_outline", setup, {0x104394EC})


class ActiveWideLEndToEndTests(unittest.TestCase):
    """Active Wide-L (af_area=4, a4 in (1, 2, 3)) E2E tests on real patched ROM."""

    def test_cv_submit_wide_roi_to_detection_window_pipeline(self):
        for a4 in (1, 2, 3):
            with self.subTest(a4=a4):
                m = make_patched()
                m.w32(AF_AREA, 4)
                m.w32(A4_DETECTION, a4)
                m.w32(CV_STATE + 0xF6C, 1)
                m.w32(CONTEXT_ADDR + 8, 0x1234)
                m.w32(CONTEXT_ADDR + 0x74, DESC_ADDR)
                m.w32(CONTEXT_ADDR + 0x130, FRAME_ADDR)
                m.w8(FRAME_ADDR + 0x20, 4)
                m.w8(FRAME_ADDR + 0x38, a4)
                m.write(FRAME_ADDR + 0xE4, pack_rect((100, 80, 300, 280)))
                m.write(FRAME_ADDR + 0xEC, struct.pack("<2H", 720, 480))
                m.write(DESC_ADDR + 0x22, struct.pack("<2H", 720, 480))
                m.write(REQUEST_ADDR, bytes(0x2C))

                captured = []
                transforms = []

                def identity_crop(machine: RomMachine):
                    sp = machine.regs()["sp"]
                    src = machine.r32(sp)
                    dst = machine.r32(sp + 4)
                    machine.write(dst, machine.read(src, 4))
                    transforms.append((src, dst))
                    machine.return_from_stub(0)

                def scheduler(machine: RomMachine):
                    r = machine.regs()
                    captured.append(
                        (r["r0"], r["r1"], r["r2"], r["r3"], machine.read(r["r2"], 0x2C))
                    )
                    machine.return_from_stub(0)

                m.stubs[0x100BA84A] = identity_crop
                m.stubs[0x101EB01C] = scheduler
                m.set_regs(
                    {
                        "r2": REQUEST_ADDR,
                        "r3": 0x206,
                        "r4": CONTEXT_ADDR,
                        "r6": 0x4567,
                    }
                )
                self.assertEqual(m.run(0x10073E1A, stops={0x10073E1E}), 0x10073E1E)
                self.assertGreater(m.cave_hits, 0)
                self.assertIn(0x10073044, m.visited_pcs)  # native z6_map_cv_center executed
                self.assertEqual(len(transforms), 1)
                self.assertEqual(len(captured), 1)
                self.assertEqual(captured[0][:4], (0x4567, 0x1234, REQUEST_ADDR, 0x206))
                req = captured[0][4]
                self.assertEqual(req[0x11], 1)
                self.assertEqual(struct.unpack_from("<H", req, 0x12)[0], 200)
                self.assertEqual(struct.unpack_from("<H", req, 0x1A)[0], 180)

                # Feed the exact captured request into JOB+0x180 and run cv_wide_detection_window.
                m.stubs.clear()
                m.w32(JOB_ADDR + 0xC, DESC_ADDR)
                m.w32(DESC_ADDR + 4, 0x206)
                m.w32(JOB_ADDR + 0x1288, 0)
                m.write(JOB_ADDR + 0x180, req)
                m.w8(JOB_ADDR + 0x198, 0)
                m.write(DIMS_ADDR, struct.pack("<2h", 720, 480))
                m.write(CENTER_ADDR, bytes(4))
                m.write(SIZE_ADDR, bytes(4))
                m.reset_regs()
                m.set_regs(
                    {"r0": JOB_ADDR, "r1": DIMS_ADDR, "r2": CENTER_ADDR, "r3": SIZE_ADDR}
                )
                self.assertEqual(m.run(0x100B9162, stops={0x100B9166}), 0x100B9166)
                self.assertGreater(m.cave_hits, 0)
                center = struct.unpack("<2h", m.read(CENTER_ADDR, 4))
                size = struct.unpack("<2h", m.read(SIZE_ADDR, 4))
                self.assertEqual(center, (200, 180))
                self.assertEqual(size, (320, 228))

    def test_cv_active_wide_l_gates(self):
        for a4 in (1, 2, 3):
            with self.subTest(a4=a4):
                m = make_patched()
                m.w32(CV_STATE + 0xF6C, 1)
                m.w32(TASK_ADDR + 0x1C, CONTEXT_ADDR)
                m.w32(CONTEXT_ADDR + 0x130, FRAME_ADDR)
                m.w8(FRAME_ADDR + 0x38, a4)

                # cv_wide_animal_stage
                m.reset_regs()
                m.set_regs({"r0": 4, "r5": CV_STATE})
                self.assertEqual(m.run(0x10073B82, stops={0x10073BA2, 0x10073B86}), 0x10073BA2)

                # cv_wide_video_window
                m.reset_regs()
                m.set_regs({"r0": FRAME_ADDR, "r1": 4})
                self.assertEqual(m.run(0x100B759A, stops={0x100B759E, 0x100B75A2}), 0x100B759E)

                # cv_keep_wide_subject
                m.reset_regs()
                m.set_regs({"r0": TASK_ADDR, "r2": CV_STATE, "r5": 4})
                self.assertEqual(m.run(0x100BB492, stops={0x100BB4AA, 0x100BB496}), 0x100BB4AA)

                # cv_route_wide_subject
                m.reset_regs()
                m.set_regs({"r0": 4, "r5": TASK_ADDR})
                self.assertEqual(m.run(0x100BB560, stops={0x100BB564, 0x100BB50C}), 0x100BB564)

    def _run_job_and_select(
        self,
        caller: str,
        candidates: list[tuple[int, int, int, int]],
        *,
        a4: int = 2,
        kind: int = 2,
        count: int | None = None,
        roi: tuple[int, int, int, int] = (100, 100, 300, 300),
    ) -> tuple[RomMachine, int, bytes]:
        m = make_patched()
        m.w32(AF_AREA, 4)
        m.w32(A4_DETECTION, a4)
        fill_detector_record(m, DETECTOR, candidates, count=count, kind=kind)
        source_before = m.read(DETECTOR + 0x38, max(len(candidates), 1) * 8)
        m.w32(QUEUE, QUEUE)
        m.w32(QUEUE + 4, QUEUE)
        m.install_os_stubs()
        if caller == "preview":
            out_base = OUTPUT_ADDR
            m.write(out_base - 0x80, bytes(0x480))
            m.write(out_base, struct.pack("<2H", 720, 480))
            m.write(out_base + 4, CANARY)
            m.write(out_base - 8, pack_rect(roi))
            m.set_regs({"r4": out_base - 0x80})
            start, stop = 0x1016A606, 0x1016A612
        else:
            out_base = RESULT_ADDR
            m.write(PACKET_ADDR, bytes(0x500))
            m.write(out_base, struct.pack("<2H", 720, 480))
            m.write(out_base + 4, CANARY)
            m.write(out_base - 8, pack_rect(roi))
            m.w32(CELL_ADDR, FRAME_ADDR)
            m.set_regs({"r4": PACKET_ADDR, "r5": CELL_ADDR, "r8": out_base})
            start, stop = 0x1016B7DC, 0x1016B7EA

        self.assertEqual(m.run(start, stops={stop}), stop)
        self.assertGreater(m.cave_hits, 0)
        self.assertEqual(m.regs()["sp"], STACK_ADDR)
        # Source candidate list MUST remain strictly read-only.
        self.assertEqual(
            m.read(DETECTOR + 0x38, len(source_before)),
            source_before,
            "source candidate list was mutated",
        )
        return m, out_base, source_before

    def test_preview_and_frame_jobs_multicandidate_selection_and_fallbacks(self):
        outside = (350, 350, 370, 370)
        inside_2nd = (150, 150, 170, 170)
        zero_area = (160, 150, 160, 170)
        reversed_box = (170, 150, 150, 170)

        for caller in ("preview", "frame"):
            # 1) 1st out-of-box, 2nd in-box -> selects 2nd across a4 in (1, 2, 3)
            for a4 in (1, 2, 3):
                with self.subTest(caller=caller, case="2nd_inside", a4=a4):
                    m, out, _ = self._run_job_and_select(
                        caller, [outside, inside_2nd], a4=a4, kind=2
                    )
                    self.assertEqual(m.r32(out + 0x28C), 1)
                    self.assertEqual(m.r32(out + 0x2AC), 1)
                    self.assertEqual(m.r8(out + 0x2A9), 2)
                    self.assertEqual(m.read(out + 4, 8), pack_rect(inside_2nd))

            # 2) Leading zero-area / reversed boxes skipped -> selects 3rd in-box
            with self.subTest(caller=caller, case="skip_invalid_leading"):
                m, out, _ = self._run_job_and_select(
                    caller, [zero_area, reversed_box, inside_2nd]
                )
                self.assertEqual(m.r32(out + 0x28C), 1)
                self.assertEqual(m.r32(out + 0x2AC), 1)
                self.assertEqual(m.read(out + 4, 8), pack_rect(inside_2nd))

            # 3) All out-of-box -> safe fallback target_count=0
            with self.subTest(caller=caller, case="all_outside"):
                m, out, _ = self._run_job_and_select(
                    caller, [outside, (400, 400, 420, 420)]
                )
                self.assertEqual(m.r32(out + 0x28C), 0)
                self.assertEqual(m.r32(out + 0x2AC), 0)
                self.assertEqual(m.read(out + 4, 8), CANARY)

            # 4) Only invalid/zero-area boxes -> safe fallback target_count=0
            with self.subTest(caller=caller, case="only_invalid"):
                m, out, _ = self._run_job_and_select(caller, [zero_area, reversed_box])
                self.assertEqual(m.r32(out + 0x28C), 0)
                self.assertEqual(m.r32(out + 0x2AC), 0)
                self.assertEqual(m.read(out + 4, 8), CANARY)

            # 5) count=0 and count=82 (> MAX_CANDIDATES=81) -> safe fallback target_count=0
            for bad_count in (0, MAX_CANDIDATES + 1):
                with self.subTest(caller=caller, case=f"bad_count_{bad_count}"):
                    m, out, _ = self._run_job_and_select(
                        caller, [inside_2nd], count=bad_count
                    )
                    self.assertEqual(m.r32(out + 0x28C), 0)
                    self.assertEqual(m.r32(out + 0x2AC), 0)
                    self.assertEqual(m.read(out + 4, 8), CANARY)

    def test_af_publish_subject_publishes_second_candidate_via_native_continuation(self):
        outside = (350, 350, 370, 370)
        inside_2nd = (200, 210, 230, 240)
        for a4 in (1, 2, 3):
            for kind in (1, 2):
                with self.subTest(a4=a4, kind=kind):
                    m = make_patched()
                    m.w32(AF_AREA, 4)
                    m.w32(A4_DETECTION, a4)
                    fill_detector_record(
                        m, DETECTOR, [outside, inside_2nd], kind=kind, state=0, aux=7
                    )
                    source_before = m.read(DETECTOR + 0x38, 16)
                    m.write(
                        PUBLISH_ROI,
                        struct.pack("<2H", 720, 480) + pack_rect((100, 100, 300, 300)),
                    )
                    m.write(GETTER_OUTPUT, b"\xA5" * 0x20)
                    m.install_os_stubs()
                    callee = {f"r{i}": 0x44000000 + i * 0x010101 for i in range(4, 12)}
                    m.set_regs({**callee, "r0": GETTER_OUTPUT, "sp": STACK_ADDR, "lr": RETURN_ADDR | 1})
                    self.assertEqual(m.run(0x1016E552, stops={RETURN_ADDR}), RETURN_ADDR)
                    self.assertGreater(m.cave_hits, 0)
                    # Native 0x1016E618 continuation (0x1016E619 Thumb) executed.
                    self.assertIn(0x1016E618, m.visited_pcs)
                    self.assertEqual(m.read(GETTER_OUTPUT + 8, 8), pack_rect(inside_2nd))
                    self.assertEqual(m.read(GETTER_OUTPUT + 4, 4), struct.pack("<2H", 720, 480))
                    self.assertEqual(m.r8(GETTER_OUTPUT), 4)
                    self.assertEqual(m.r8(GETTER_OUTPUT + 1), kind)
                    self.assertEqual(m.r8(GETTER_OUTPUT + 2), 0)
                    self.assertEqual(m.r8(GETTER_OUTPUT + 3), 7)
                    self.assertEqual(m.read(DETECTOR + 0x38, 16), source_before)
                    for reg_name, val in callee.items():
                        self.assertEqual(m.regs()[reg_name], val, reg_name)
                    self.assertEqual(m.regs()["sp"], STACK_ADDR)

    def test_display_mode_position_and_outline_pipeline(self):
        outside = (350, 350, 370, 370)
        inside_2nd = (200, 210, 230, 240)

        for a4 in (1, 2, 3):
            for focused in (False, True):
                with self.subTest(a4=a4, focused=focused):
                    # Step 1: Run real af_frame_job to populate PACKET+0x9C with 2nd candidate.
                    m, out, _ = self._run_job_and_select(
                        "frame", [outside, inside_2nd], a4=a4, kind=2
                    )
                    self.assertEqual(m.read(PACKET_ADDR + 0xA0, 8), pack_rect(inside_2nd))

                    # Populate native frame metadata on PACKET.
                    m.w8(PACKET_ADDR + 0x44, 4)  # Wide-L
                    m.w8(PACKET_ADDR + 0x55, 0)  # not tracking
                    m.w8(PACKET_ADDR + 0x56, 2)  # subject status = 2 -> style 5
                    m.w8(PACKET_ADDR + 0x5C, a4)
                    m.w8(PACKET_ADDR + 0x4C, 2 if focused else 0)
                    m.w32(PACKET_ADDR + 0x7C, 1 if focused else 0)
                    m.w32(DISPLAY_OBJECT + 0x6C, PACKET_ADDR)
                    m.w32(DISPLAY_OBJECT + 0x40, 0)

                    # Step 2: af_display_mode (0x10368880) -> subject display style (5 or 6).
                    m.stubs.clear()
                    m.reset_regs()
                    m.set_regs({"r0": PACKET_ADDR})
                    self.assertEqual(m.run(0x10368880, stops={RETURN_ADDR}), RETURN_ADDR)
                    self.assertGreater(m.cave_hits, 0)
                    style = m.r8(DISPLAY_OBJECT + 2)
                    self.assertIn(style, (5, 6))

                    # Step 3: af_display_position (0x10368358) -> preserves subject position (0x10368374).
                    m.reset_regs()
                    m.set_regs({"r4": DISPLAY_OBJECT})
                    pos_pc = m.run(0x10368358, stops={0x10368362, 0x10368374})
                    self.assertGreater(m.cave_hits, 0)
                    self.assertEqual(pos_pc, 0x10368374)

                    # Step 4: af_draw_wide_outline (0x104394e0) -> appends L outline
                    # (red palette entry when unfocused, green when focused).
                    m.write(PALETTE_OBJ, bytes(0x500))
                    m.w8(PALETTE_OBJ + 0x400 + 1, 0x11)  # red palette entry
                    m.w8(PALETTE_OBJ + 0x400 + 2, 0x22)  # green palette entry
                    m.w8(OUTLINE_STYLE_OBJ + 4, style)
                    m.write(OUTLINE_BUF, bytes(0x400))
                    m.w32(OUTLINE_CMD_OBJ + 0x14, OUTLINE_BUF)
                    m.w16(OUTLINE_CMD_OBJ + 0x18, 2)  # 2 existing strokes before outline
                    m.write(OUTLINE_BOUNDS_OBJ + 0x1F8, struct.pack("<4I", 0, 0, 720, 480))
                    m.w32(OUTLINE_VTABLE_OBJ + 4, CALL_TARGET | 1)

                    def draw_cb(machine: RomMachine):
                        machine.return_from_stub(0)

                    def stub_prepare_geometry(machine: RomMachine):
                        work = machine.regs()["r0"]
                        # Populate valid L-box coordinates: x=100, y=80, w=200, h=160
                        # (.Lappend_outline reads w from [r5+6], h from [r5+8]).
                        machine.w16(work + 0, 100)
                        machine.w16(work + 2, 80)
                        machine.w16(work + 6, 200)
                        machine.w16(work + 8, 160)
                        machine.return_from_stub(0)

                    m.stubs[CALL_TARGET] = draw_cb
                    m.stubs[0x10367B26] = stub_prepare_geometry
                    m.reset_regs()
                    m.w32(STACK_ADDR, OUTLINE_SCREEN_GEO)
                    m.set_regs(
                        {
                            "r4": PALETTE_OBJ,
                            "r5": OUTLINE_STYLE_OBJ,
                            "r7": OUTLINE_CMD_OBJ,
                            "r8": OUTLINE_VTABLE_OBJ,
                            "r10": OUTLINE_SCREEN_GEO,
                            "r11": OUTLINE_BOUNDS_OBJ,
                        }
                    )
                    self.assertEqual(m.run(0x104394E0, stops={0x104394EC}), 0x104394EC)
                    self.assertGreater(m.cave_hits, 0)
                    # Native palette, clip, and add_outline executed from patched ROM.
                    self.assertIn(0x1048B53A, m.visited_pcs)
                    self.assertIn(0x10465D58, m.visited_pcs)
                    self.assertIn(0x105282C4, m.visited_pcs)
                    self.assertEqual(m.r16(OUTLINE_CMD_OBJ + 0x18), 3)
                    appended_record = m.read(OUTLINE_BUF + 2 * 16, 16)
                    rec_type = struct.unpack_from("<H", appended_record, 0)[0]
                    rec_color = struct.unpack_from("<I", appended_record, 12)[0]
                    self.assertEqual(rec_type, 2)
                    self.assertEqual(rec_color, 0x22 if focused else 0x11)

    def test_draw_wide_outline_respects_retained_line_capacity_42(self):
        m = make_patched()
        m.w8(PACKET_ADDR + 0x44, 4)
        m.w32(DISPLAY_OBJECT + 0x6C, PACKET_ADDR)
        m.w8(OUTLINE_STYLE_OBJ + 4, 5)
        m.w32(OUTLINE_CMD_OBJ + 0x14, OUTLINE_BUF)
        m.w16(OUTLINE_CMD_OBJ + 0x18, 42)  # At capacity limit
        m.w32(OUTLINE_VTABLE_OBJ + 4, CALL_TARGET | 1)
        m.stubs[CALL_TARGET] = lambda machine: machine.return_from_stub(0)
        m.w32(STACK_ADDR, OUTLINE_SCREEN_GEO)
        m.set_regs(
            {
                "r4": PALETTE_OBJ,
                "r5": OUTLINE_STYLE_OBJ,
                "r7": OUTLINE_CMD_OBJ,
                "r8": OUTLINE_VTABLE_OBJ,
                "r10": OUTLINE_SCREEN_GEO,
                "r11": OUTLINE_BOUNDS_OBJ,
            }
        )
        self.assertEqual(m.run(0x104394E0, stops={0x104394EC}), 0x104394EC)
        self.assertGreater(m.cave_hits, 0)
        self.assertEqual(m.r16(OUTLINE_CMD_OBJ + 0x18), 42)
        self.assertNotIn(0x105282C4, m.visited_pcs)


class JsonRecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed_subtests = 0
        self.failed_subtests = 0
        self.case_records: list[dict] = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.case_records.append({"test": test.id(), "status": "passed"})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.case_records.append({"test": test.id(), "status": "failed"})

    def addError(self, test, err):
        super().addError(test, err)
        self.case_records.append({"test": test.id(), "status": "error"})

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is None:
            self.passed_subtests += 1
        else:
            self.failed_subtests += 1


def write_summary(result: JsonRecordingResult):
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "timestamp": datetime.now(timezone(timedelta(hours=8))).isoformat(),
        "firmware_tested": str(PATCHED_EG_PATH.relative_to(ROOT)),
        "patched_eg_sha256": sha256_hex(PATCHED_EG_RAW),
        "patched_main_sha256": sha256_hex(PATCHED_MAIN),
        "stock_main_sha256": sha256_hex(STOCK_MAIN),
        "crc16_xmodem_remainder": binascii.crc_hqx(PATCHED_EG_RAW, 0),
        "code_cave": MANIFEST["code_cave"],
        "hooks_verified": len(HOOKS),
        "fallback_matrix_size": len(FALLBACK_MATRIX),
        "passed": result.wasSuccessful() and not result.skipped,
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "subtests_passed": result.passed_subtests,
        "subtests_failed": result.failed_subtests,
        "cases": result.case_records,
    }
    RESULTS_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    runner = unittest.TextTestRunner(verbosity=2, resultclass=JsonRecordingResult)
    res = runner.run(suite)
    write_summary(res)
    raise SystemExit(0 if res.wasSuccessful() else 1)
