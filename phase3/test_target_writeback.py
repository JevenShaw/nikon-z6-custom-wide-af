"""Offline replay of real Z6 AF target writes and stock fallbacks.

Executes the mapped Thumb adapter and native Z6 geometry/target-builder code.
Only mutex lock/unlock and the scalar property getter are host stubs in the
full-builder tests. No camera access, firmware serialization, or flash API.
"""
from __future__ import annotations
import struct
import unittest
from replay_core import Emulator

SELECT = 0x1016A3B6
ORIGINAL = 0x1016A3C2
CONTINUE = 0x1016A590
BUILDER = 0x1016A326
AF_AREA = 0xC24DE910
A4 = 0xC24DC334
DETECTOR = 0xC235318C
QUEUE = 0xC235919C
OUTPUT = 0x30004000
RECORD = 0x30006000
ROI = 0x30008000
SP = 0x30020000
RETURN = 0x30028000
CANARY = bytes.fromhex("1122334455667788")
STUB_BOUNDARIES = {
    "0x10170e06": "OS mutex lock: succeeds; no contention modeled",
    "0x10170dea": "OS mutex unlock: succeeds",
    "0x10164bfa": "Scalar property getter: PID1400 returns current AF_AREA; other PIDs rejected",
}
COVERAGE_LIMITS = [
    "Candidate generator and sensor AF are not replayed.",
    "AF-area change and a4-off fallback are exercised at the consumption hook.",
    "Human/animal cross-frame provenance cannot be derived from candidate kind alone; no species label is invented.",
    "Candidate ordering is retained; the first valid center inside the ROI wins.",
    "No real RTOS interleaving, mutex contention, physical lens or camera test.",
]


def rect(values):
    return struct.pack("<4h", *values)


def configure(emu, *, a4=2, area=4, roi=(100,100,300,300),
              candidate=(150,150,170,170), kind=2, count=1, state=0,
              record=RECORD):
    emu.w32(AF_AREA, area)
    emu.w32(A4, a4)
    emu.write(OUTPUT, bytes(0x400))
    emu.write(OUTPUT+4, CANARY)
    emu.write(record, bytes(0x400))
    emu.w8(record+0x20, state)
    emu.w8(record+0x21, kind)
    emu.w32(record+0x2C, count)
    emu.write(record+0x34, struct.pack("<2H", 720,480))
    emu.write(record+0x38, rect(candidate))
    pointer = 0 if roi is None else ROI
    if roi is not None:
        emu.write(ROI, rect(roi))
    regs = {f"r{i}":0x11000000+i*0x010101 for i in range(13)}
    regs.update(r4=OUTPUT, r5=0, r6=record, sp=SP, lr=RETURN|1)
    emu.set_regs(regs)
    emu.w32(SP+0x30,pointer)
    return pointer


def install_builder_os_stubs(emu):
    calls=[]
    def callback(e,address):
        if address==0x10164BFA:
            pid=e.regs()["r0"]
            if pid!=0x1400:
                raise AssertionError(f"Unexpected property request {pid:#x}")
            value=emu.r32(AF_AREA)
            calls.append(("property",pid,value))
        else:
            value=0
            calls.append(("mutex",address))
        e.return_from_stub(value)
    for address in (0x10170E06,0x10170DEA,0x10164BFA):
        emu.stubs[address]=lambda e,address=address: callback(e,address)
    return calls


class TargetWritebackTests(unittest.TestCase):
    """Each subcase enters actual ARM code; Python only supplies inputs/checks."""

    def hook(self, **options):
        enable=options.pop("enable",True)
        active=options.pop("active",True)
        emu=Emulator(enable=enable,active=active)
        configure(emu,**options)
        emu.install_dispatch()
        pc=emu.run(SELECT,stops={ORIGINAL,CONTINUE})
        return emu,pc

    def accepted(self,emu,candidate,kind):
        self.assertEqual(emu.r32(OUTPUT+0x28C),1)
        self.assertEqual(emu.r32(OUTPUT+0x2AC),1)
        self.assertEqual(emu.r8(OUTPUT+0x2A9),kind)
        self.assertEqual(emu.read(OUTPUT+4,8),rect(candidate))

    def rejected(self,emu):
        self.assertEqual(emu.r32(OUTPUT+0x28C),0)
        self.assertEqual(emu.r32(OUTPUT+0x2AC),0)
        self.assertEqual(emu.read(OUTPUT+4,8),CANARY)

    def test_inside_face_eye_and_animal_modes_write_one_target(self):
        for a4 in (1,2,3):
            for kind in (1,2,3):
                with self.subTest(a4=a4,kind=kind):
                    e,pc=self.hook(a4=a4,kind=kind)
                    self.assertEqual(pc,CONTINUE)
                    self.accepted(e,(150,150,170,170),kind)

    def test_outside_and_crossing_center_outside_reject(self):
        for candidate in ((350,350,370,370),(290,150,350,170),(-50,-50,-10,-10)):
            with self.subTest(candidate=candidate):
                e,pc=self.hook(candidate=candidate)
                self.assertEqual(pc,CONTINUE)
                self.rejected(e)

    def test_multiple_candidates_publish_only_the_first_accepted_candidate(self):
        e,pc=self.hook(count=3)
        self.assertEqual(pc,CONTINUE)
        self.accepted(e,(150,150,170,170),2)

    def test_later_inside_candidate_is_selected_when_first_is_outside(self):
        e=Emulator(enable=True,active=True)
        configure(e,count=2,candidate=(350,350,370,370))
        e.write(RECORD+0x40,rect((150,150,170,170)))
        e.install_dispatch()
        self.assertEqual(e.run(SELECT,stops={ORIGINAL,CONTINUE}),CONTINUE)
        self.accepted(e,(150,150,170,170),2)

    def test_inclusive_roi_edges_accept(self):
        for candidate in ((90,150,110,170),(290,150,310,170),
                          (150,90,170,110),(150,290,170,310)):
            with self.subTest(candidate=candidate):
                e,pc=self.hook(candidate=candidate)
                self.assertEqual(pc,CONTINUE)
                self.accepted(e,candidate,2)

    def test_null_zero_or_reversed_roi_reject(self):
        for roi in (None,(0,0,0,0),(300,100,100,300),(100,300,300,100),(100,100,100,300)):
            with self.subTest(roi=roi):
                e,pc=self.hook(roi=roi)
                self.assertEqual(pc,CONTINUE)
                self.rejected(e)

    def test_empty_candidate_or_invalid_status_reject(self):
        cases=[{"count":0},{"kind":0},{"kind":4},{"state":1},{"state":2}]
        for case in cases:
            with self.subTest(**case):
                e,pc=self.hook(**case)
                self.assertEqual(pc,CONTINUE)
                self.rejected(e)

    def test_zero_width_zero_height_and_reversed_candidate_reject(self):
        for candidate in ((160,150,160,170),(150,160,170,160),
                          (170,150,150,170),(150,170,170,150),(170,170,150,150)):
            with self.subTest(candidate=candidate):
                e,pc=self.hook(candidate=candidate)
                self.assertEqual(pc,CONTINUE)
                self.rejected(e)
                self.assertEqual(e.regs()["sp"],SP)

    def test_null_candidate_pointer_returns_false_without_dereference(self):
        e=Emulator(enable=True,active=True)
        configure(e)
        e.set_regs({"r0":ROI,"r1":0,"sp":SP,"lr":RETURN|1})
        self.assertEqual(e.run(e.symbols["af_subject_inside_roi"],stops={RETURN}),RETURN)
        self.assertEqual(e.regs()["r0"],0)
        self.assertEqual(e.regs()["sp"],SP)
        self.assertEqual(e.regs()["r4"],OUTPUT)

    def test_a4_off_and_nonwide_area_resume_native_path(self):
        for settings in ({"a4":0},{"a4":4},{"area":0},{"area":3},{"area":6}):
            with self.subTest(**settings):
                e,pc=self.hook(**settings)
                self.assertEqual(pc,ORIGINAL)
                self.rejected(e)

    def test_live_mode_changes_after_candidate_creation_resume_native_path(self):
        for address,value in ((AF_AREA,6),(A4,0)):
            with self.subTest(address=hex(address),value=value):
                e=Emulator(enable=True,active=True)
                configure(e)
                e.w32(address,value)
                e.install_dispatch()
                self.assertEqual(e.run(SELECT,stops={ORIGINAL,CONTINUE}),ORIGINAL)
                self.rejected(e)

    def test_feature_off_and_inactive_replay_original_window(self):
        for enable,active in ((False,True),(True,False),(False,False)):
            with self.subTest(enable=enable,active=active):
                baseline=Emulator(enable=False,active=False)
                configure(baseline)
                baseline.run(SELECT,stops={ORIGINAL})
                expected_regs=baseline.regs()
                expected_output=baseline.read(OUTPUT,0x400)
                e,pc=self.hook(enable=enable,active=active)
                self.assertEqual(pc,ORIGINAL)
                self.assertEqual(e.read(OUTPUT,0x400),expected_output)
                self.assertEqual(e.regs(),expected_regs)

    def builder(self, *, enable, dispatch=True, candidate=(150,150,170,170),roi=(100,100,300,300),a4=2,candidates=None):
        e=Emulator(enable=enable,active=True)
        pointer=configure(e,record=DETECTOR,candidate=candidate,roi=roi,a4=a4)
        if candidates is not None:
            e.w32(DETECTOR+0x2C,len(candidates))
            for i,box in enumerate(candidates):
                e.write(DETECTOR+0x38+i*8,rect(box))
        # Native queue's sentinel is genuinely empty; execute native lookup.
        e.w32(QUEUE,QUEUE)
        e.w32(QUEUE+4,QUEUE)
        e.set_regs({"r0":OUTPUT,"r1":0,"sp":SP,"lr":RETURN|1})
        e.w32(SP,pointer)  # first extra stack argument, after native 48B push
        calls=install_builder_os_stubs(e)
        if dispatch:
            e.install_dispatch()
        self.assertEqual(e.run(BUILDER,stops={RETURN},max_instructions=100000),RETURN)
        self.assertTrue(any(c[0]=="property" for c in calls))
        return e,calls

    def test_native_builder_inside_preserves_target_writeback_to_return(self):
        e,calls=self.builder(enable=True)
        self.accepted(e,(150,150,170,170),2)
        self.assertEqual(e.regs()["sp"],SP)

    def test_native_builder_outside_rejects_to_return(self):
        e,calls=self.builder(enable=True,candidate=(350,350,370,370))
        self.rejected(e)
        self.assertEqual(e.regs()["sp"],SP)

    def test_native_builder_disabled_matches_unpatched_stock(self):
        for candidate in ((150,150,170,170),(350,350,370,370)):
            with self.subTest(candidate=candidate):
                stock,sc=self.builder(enable=False,dispatch=False,candidate=candidate)
                disabled,dc=self.builder(enable=False,candidate=candidate)
                self.assertEqual(disabled.read(OUTPUT,0x400),stock.read(OUTPUT,0x400))
                self.assertEqual(disabled.regs(),stock.regs())
                self.assertEqual(dc,sc)

    def test_native_builder_a4_off_matches_unpatched_stock(self):
        stock,sc=self.builder(enable=False,dispatch=False,a4=0)
        enabled,ec=self.builder(enable=True,a4=0)
        self.assertEqual(enabled.read(OUTPUT,0x400),stock.read(OUTPUT,0x400))
        self.assertEqual(enabled.regs(),stock.regs())
        self.assertEqual(ec,sc)

    def test_same_emulator_enable_then_disable_matches_stock_builder(self):
        enabled,calls=self.builder(enable=True)
        self.accepted(enabled,(150,150,170,170),2)

        # Preserve the first accepted frame's state. Clone that exact state
        # into an unpatched native-ROM instance before submitting frame two.
        stock=Emulator(enable=False,active=True)
        stock.write(0xC1800000,enabled.read(0xC1800000,0x1000000))
        stock.write(0x30000000,enabled.read(0x30000000,0x40000))
        stock.set_regs(enabled.regs())
        baseline_calls=install_builder_os_stubs(stock)
        calls.clear()
        second=(350,350,370,370)
        for e in (enabled,stock):
            e.w32(0x71000004,0)
            e.write(DETECTOR+0x38,rect(second))
            e.set_regs({"r0":OUTPUT,"r1":0,"sp":SP,"lr":RETURN|1})
            e.w32(SP,ROI)
            self.assertEqual(e.run(BUILDER,stops={RETURN}),RETURN)

        # Native stock accepts this candidate without the added region filter.
        # This proves the already-installed gate actually switched off.
        self.accepted(enabled,second,2)
        self.assertEqual(enabled.read(OUTPUT,0x400),stock.read(OUTPUT,0x400))
        self.assertEqual(enabled.read(0xC1800000,0x1000000),
                         stock.read(0xC1800000,0x1000000))
        self.assertEqual(enabled.regs(),stock.regs())
        self.assertEqual(calls,baseline_calls)

    def test_same_emulator_later_candidate_then_disabled_matches_whole_stock_ram(self):
        outside=(350,350,370,370)
        selected=(150,150,170,170)
        later=(230,230,250,250)
        enabled,calls=self.builder(enable=True,candidates=(outside,selected,later))
        self.accepted(enabled,selected,2)
        stock=Emulator(enable=False,active=True)
        stock.write(0xC1800000,enabled.read(0xC1800000,0x1000000))
        stock.write(0x30000000,enabled.read(0x30000000,0x40000))
        stock.set_regs(enabled.regs())
        baseline_calls=install_builder_os_stubs(stock)
        calls.clear()
        for e in (enabled,stock):
            e.w32(0x71000004,0)
            e.set_regs({"r0":OUTPUT,"r1":0,"sp":SP,"lr":RETURN|1})
            e.w32(SP,ROI)
            self.assertEqual(e.run(BUILDER,stops={RETURN}),RETURN)
        self.assertEqual(enabled.read(OUTPUT+4,8),rect(outside))
        self.assertEqual(enabled.read(OUTPUT,0x400),stock.read(OUTPUT,0x400))
        self.assertEqual(enabled.read(0xC1800000,0x1000000),
                         stock.read(0xC1800000,0x1000000))
        self.assertEqual(enabled.regs(),stock.regs())
        self.assertEqual(calls,baseline_calls)

    def test_preview_and_frame_callers_pass_roi_to_native_builder(self):
        for caller,start,stop in (("preview",0x1016A606,0x1016A612),
                                  ("frame",0x1016B7DC,0x1016B7EA)):
            for inside,candidate in ((True,(150,150,170,170)),
                                     (False,(350,350,370,370))):
                with self.subTest(caller=caller,inside=inside):
                    e=Emulator(enable=True,active=True)
                    configure(e,record=DETECTOR,candidate=candidate)
                    e.w32(QUEUE,QUEUE)
                    e.w32(QUEUE+4,QUEUE)
                    e.write(OUTPUT-8,rect((100,100,300,300)))
                    if caller=="preview":
                        # preview +0x78 ROI, +0x80 output.
                        e.set_regs({"r4":OUTPUT-0x80,"sp":SP,"lr":RETURN|1})
                    else:
                        # display packet +0x94 ROI, +0x9C output.
                        cell,frame=0x3000A000,0x30010000
                        e.w32(cell,frame)
                        e.set_regs({"r4":OUTPUT-0x9C,"r5":cell,"r8":OUTPUT,
                                    "sp":SP,"lr":RETURN|1})
                    install_builder_os_stubs(e)
                    e.install_dispatch()
                    self.assertEqual(e.run(start,stops={stop}),stop)
                    if inside:
                        self.accepted(e,candidate,2)
                    else:
                        self.rejected(e)
                    self.assertEqual(e.regs()["sp"],SP)


if __name__=="__main__":
    unittest.main(verbosity=2)

