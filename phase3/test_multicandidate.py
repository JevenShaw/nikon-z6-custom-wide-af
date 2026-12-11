"""Independent ordered-list geometry oracle and native consumer replay.

81 is the audited layout bound: record+38..2BF, before selected box+2C0.
It is not a claim that the detector supports 81 physical subjects.
"""
from __future__ import annotations
import random
import struct
import unittest
from unicorn import UC_HOOK_MEM_READ
from replay_core import Emulator

MAX_CANDIDATES = 81
GUARD_PAGE = 0x32000000
ROI = 0x30008000
SP = 0x30020000
RETURN = 0x30028000
AF_AREA = 0xC24DE910
A4 = 0xC24DC334
DETECTOR = 0xC235318C
QUEUE = 0xC235919C
PUBLISH_ROI = 0xC23510E4 + 0x74
PACKET = 0x30010000
RESULT = PACKET + 0x9C
GETTER_OUTPUT = 0x30018000
DISPLAY_OBJECT = 0xC181B7D8
STUB_BOUNDARIES = {
    '0x10170e06': 'mutex lock succeeds; contention is not modeled',
    '0x10170dea': 'mutex unlock succeeds',
    '0x10164bfa': 'PID 1400 scalar getter returns AF_AREA; other PIDs rejected',
}
COVERAGE_LIMITS = [
    'Candidates and ROI values are fixtures; original detection model/sensor is not executed.',
    'a4 and kind are record-level modes/status; individual boxes have no invented species labels.',
    'Display checks run the actual eligibility adapter and native classifier on builder output; no LCD pixel raster or lens validation.',
]


def rectangle(values):
    return struct.pack('<4h', *values)


def half_toward_zero(value):
    return value//2 if value >= 0 else -((-value)//2)


def oracle(roi, candidates, count):
    if roi is None or not (roi[0] < roi[2] and roi[1] < roi[3]):
        return None
    if not 1 <= count <= MAX_CANDIDATES:
        return None
    for index, box in enumerate(candidates[:count]):
        x0,y0,x1,y1 = box
        if x0 >= x1 or y0 >= y1:
            continue
        x,y = half_toward_zero(x0+x1),half_toward_zero(y0+y1)
        if roi[0] <= x <= roi[2] and roi[1] <= y <= roi[3]:
            return index
    return None


def fill_record(e, address, candidates, count, kind=2, state=0, aux=7):
    e.write(address,bytes(0x38+8*len(candidates)))
    e.w8(address+0x20,state)
    e.w8(address+0x21,kind)
    e.w8(address+0x22,aux)
    e.w32(address+0x2C,count)
    e.write(address+0x34,struct.pack('<2H',720,480))
    for index,box in enumerate(candidates):
        e.write(address+0x38+8*index,rectangle(box))


def external_services(e):
    calls=[]
    def invoke(machine, address):
        if address == 0x10164BFA:
            if machine.regs()['r0'] != 0x1400:
                raise AssertionError('Unexpected native property request')
            value=machine.r32(AF_AREA)
        else:
            value=0
        calls.append(address)
        machine.return_from_stub(value)
    for address in (0x10170E06,0x10170DEA,0x10164BFA):
        e.stubs[address]=lambda machine,address=address: invoke(machine,address)
    return calls


def native_fixture(candidates, *, roi=(100,100,300,300), a4=2, kind=2,
                   count=None, dispatch=True):
    e=Emulator(enable=True,active=True)
    e.w32(AF_AREA,4)
    e.w32(A4,a4)
    e.write(PACKET,bytes(0x500))
    # In the actual frame caller the 0x2B8-byte cached work area is copied
    # into packet+9C before the builder runs. The builder writes counts and
    # XYXY, and intentionally leaves this existing coordinate-space pair.
    e.write(RESULT,struct.pack('<2H',720,480))
    e.write(GETTER_OUTPUT,b'\xA5'*0x20)
    fill_record(e,DETECTOR,candidates,len(candidates) if count is None else count,kind=kind)
    e.w32(QUEUE,QUEUE); e.w32(QUEUE+4,QUEUE)
    e.write(ROI,rectangle(roi))
    e.write(PUBLISH_ROI,struct.pack('<2H',720,480)+rectangle(roi))
    external_services(e)
    if dispatch:
        e.install_dispatch()
    return e


class MultiCandidateTests(unittest.TestCase):
    def helper(self, candidates, *, roi=(100,100,300,300), count=None,
               null_record=False, expected_index='oracle'):
        count=len(candidates) if count is None else count
        expected=oracle(roi,candidates,count) if expected_index=='oracle' else expected_index
        if null_record:
            expected=None
        e=Emulator()
        e.uc.mem_map(GUARD_PAGE,0x1000)
        size=0x38+8*len(candidates)
        self.assertLessEqual(size,0x1000)
        record=GUARD_PAGE+0x1000-size
        fill_record(e,record,candidates,count)
        before=e.read(record,size)
        if roi is not None:
            e.write(ROI,rectangle(roi))
        preserved={f'r{i}':0x44000000+i*0x010101 for i in range(4,12)}
        e.set_regs({**preserved,'r0':ROI if roi is not None else 0,
                    'r1':0 if null_record else record,'sp':SP,'lr':RETURN|1})
        # Keep caller-owned stack canaries and ROI unchanged.
        e.write(SP,b'\x5A'*32)
        reads=[]
        def read_guard(_uc,_access,address,read_size,_value,_data):
            if GUARD_PAGE <= address < GUARD_PAGE+0x2000:
                self.assertGreaterEqual(address,record,'helper read before record')
                self.assertLessEqual(address+read_size,record+size,'helper read beyond logical list')
                reads.append((address,read_size))
        token=e.uc.hook_add(UC_HOOK_MEM_READ,read_guard)
        try:
            self.assertEqual(e.run(e.symbols['af_find_subject_in_roi'],stops={RETURN}),RETURN)
        finally:
            e.uc.hook_del(token)
        self.assertEqual(e.regs()['r0'],0 if expected is None else record+0x38+8*expected)
        for register,value in preserved.items():
            self.assertEqual(e.regs()[register],value,register)
        self.assertEqual(e.regs()['sp'],SP)
        self.assertEqual(e.read(SP,32),b'\x5A'*32)
        self.assertEqual(e.read(record,size),before,'source list/header modified')
        if roi is not None:
            self.assertEqual(e.read(ROI,8),rectangle(roi))
        if count==0 or count>MAX_CANDIDATES:
            self.assertTrue(all(address+width <= record+0x38 for address,width in reads),
                            'invalid count accessed candidate entries')
        return e,record,reads

    def test_first_outside_second_or_third_inside(self):
        outside=(350,350,370,370)
        inside=(150,150,170,170)
        for boxes in ((outside,inside),(outside,outside,inside)):
            with self.subTest(boxes=boxes):
                self.helper(boxes)

    def test_invalid_leading_boxes_are_skipped(self):
        good=(150,150,170,170)
        for bad in ((160,150,160,170),(150,160,170,160),
                    (170,150,150,170),(150,170,170,150),(0,0,0,0)):
            with self.subTest(bad=bad):
                self.helper((bad,good))

    def test_first_valid_inside_keeps_order_and_list_immutable(self):
        self.helper(((150,150,170,170),(200,200,240,240),(120,120,140,140)))

    def test_all_outside_or_invalid_returns_none(self):
        self.helper(((350,350,370,370),(-40,-40,-10,-10),(300,200,350,220),(0,0,0,0)))

    def test_inclusive_edges_signed_center_rounding_and_extremes(self):
        cases=[((100,100,300,300),box) for box in
               ((90,150,110,170),(290,150,310,170),(150,90,170,110),(150,290,170,310))]
        cases += [((-1,-1,1,1),(-3,-3,0,0)),
                  ((-1,-1,1,1),(-32768,-32768,32767,32767)),
                  ((-32768,-32768,-32760,-32760),(-32768,-32768,-32761,-32761))]
        for roi,box in cases:
            with self.subTest(roi=roi,box=box):
                self.helper((box,),roi=roi)

    def test_null_invalid_roi_or_null_record(self):
        for roi in (None,(0,0,0,0),(300,100,100,300),(100,300,300,100)):
            with self.subTest(roi=roi):
                self.helper(((150,150,170,170),),roi=roi)
        self.helper(((150,150,170,170),),null_record=True)

    def test_zero_and_excessive_counts_do_not_read_entries(self):
        # Header ends at the page boundary; any candidate read faults.
        for count in (0,MAX_CANDIDATES+1,0x7FFFFFFF,0x80000000,0xFFFFFFFF):
            with self.subTest(count=count):
                self.helper((),count=count)

    def test_count_one_ignores_later_inside_entry(self):
        self.helper(((350,350,370,370),(150,150,170,170)),count=1)

    def test_maximum_count_last_entry_and_no_entry_after_bound(self):
        outside=(350,350,370,370)
        self.helper((outside,)*(MAX_CANDIDATES-1)+((150,150,170,170),))
        self.helper((outside,)*MAX_CANDIDATES)

    def test_seeded_host_oracle_vectors(self):
        rng=random.Random(0xC380)
        for number in range(64):
            roi=(rng.randint(-100,99),rng.randint(-100,99),rng.randint(100,400),rng.randint(100,400))
            boxes=[tuple(rng.randint(-300,600) for _ in range(4)) for _ in range(rng.randint(1,16))]
            with self.subTest(vector=number):
                self.helper(boxes,roi=roi)

    def test_geometric_helper_has_no_a4_or_area_side_effects(self):
        e,_,_=self.helper(((150,150,170,170),))
        # Defaults in the mapped stock RAM are intentionally not configured;
        # the geometric helper must not need a camera mode getter or stub.
        self.assertEqual(e.calls,[])

    def builder_and_getter(self, candidates, *, a4=2, kind=2):
        expected=oracle((100,100,300,300),candidates,len(candidates))
        self.assertIsNotNone(expected)
        chosen=candidates[expected]
        e=native_fixture(candidates,a4=a4,kind=kind)
        source=e.read(DETECTOR+0x38,8*len(candidates))
        e.set_regs({'r0':RESULT,'r1':0,'sp':SP,'lr':RETURN|1})
        e.w32(SP,ROI)
        self.assertEqual(e.run(0x1016A326,stops={RETURN}),RETURN)
        self.assertEqual(e.r32(RESULT+0x28C),1)
        self.assertEqual(e.r32(RESULT+0x2AC),1)
        self.assertEqual(e.read(RESULT+4,8),rectangle(chosen))
        self.assertEqual(e.read(DETECTOR+0x38,len(source)),source)
        # Execute the real result getter through the publish hook and its
        # original memcpy/unlock tail, not merely the adapter return.
        callee={f'r{i}':0x44000000+i*0x010101 for i in range(4,12)}
        e.set_regs({**callee,'r0':GETTER_OUTPUT,'sp':SP,'lr':RETURN|1})
        self.assertEqual(e.run(0x1016E552,stops={RETURN}),RETURN)
        self.assertEqual(e.read(GETTER_OUTPUT+8,8),rectangle(chosen))
        self.assertEqual(e.read(GETTER_OUTPUT+4,4),struct.pack('<2H',720,480))
        self.assertEqual(e.r8(GETTER_OUTPUT),4)
        self.assertEqual(e.r8(GETTER_OUTPUT+1),kind)
        self.assertEqual(e.r8(GETTER_OUTPUT+2),0)
        self.assertEqual(e.r8(GETTER_OUTPUT+3),7)
        for register,value in callee.items():
            self.assertEqual(e.regs()[register],value,register)
        self.assertEqual(e.read(DETECTOR+0x38,len(source)),source)
        self.assertEqual(e.regs()['sp'],SP)
        return e,chosen

    def test_native_builder_and_getter_publish_same_later_rectangle(self):
        candidates=((350,350,370,370),(170,150,150,170),(200,210,230,240))
        for a4 in (1,2,3):
            for kind in (1,2):
                with self.subTest(a4=a4,kind=kind):
                    self.builder_and_getter(candidates,a4=a4,kind=kind)

    def test_native_consumers_preserve_first_inside_priority(self):
        self.builder_and_getter(((150,150,170,170),(200,210,230,240)))

    def test_native_builder_and_getter_accept_last_bounded_entry(self):
        outside=(350,350,370,370)
        self.builder_and_getter((outside,)*(MAX_CANDIDATES-1)+((200,210,230,240),))

    def test_getter_no_match_zero_or_excess_count_matches_native_fallback(self):
        cases=[(((350,350,370,370),(400,400,420,420)),2),
               ((),0),(((150,150,170,170),),MAX_CANDIDATES+1),
               (((150,150,170,170),),0xFFFFFFFF)]
        for candidates,count in cases:
            with self.subTest(count=count,candidates=candidates):
                plain=native_fixture(candidates,count=count,dispatch=False)
                gated=native_fixture(candidates,count=count,dispatch=True)
                initial={f'r{i}':0x55000000+i*0x010101 for i in range(1,13)}
                initial.update(r0=GETTER_OUTPUT,sp=SP,lr=RETURN|1)
                snapshots=[]
                for e in (plain,gated):
                    source=e.read(DETECTOR+0x38,len(candidates)*8)
                    e.set_regs(initial)
                    self.assertEqual(e.run(0x1016E552,stops={RETURN}),RETURN)
                    self.assertEqual(e.read(DETECTOR+0x38,len(source)),source)
                    for name in [f'r{i}' for i in range(4,12)]+['sp']:
                        self.assertEqual(e.regs()[name],initial[name],name)
                    snapshots.append((e.read(GETTER_OUTPUT,16),e.regs()['r0']))
                self.assertEqual(snapshots[1],snapshots[0])

    def test_display_adapter_consumes_builder_selected_rectangle(self):
        e,chosen=self.builder_and_getter(((350,350,370,370),(200,210,230,240)))
        # Real builder result already occupies packet+9C; its first rectangle
        # is therefore packet+A0. Only native frame metadata is supplied here.
        e.w8(PACKET+0x44,4);e.w8(PACKET+0x55,0);e.w8(PACKET+0x56,2)
        e.w8(PACKET+0x5C,2)
        e.set_regs({'r0':PACKET,'sp':SP,'lr':RETURN|1})
        self.assertEqual(e.run(e.symbols['af_display_subject'],stops={RETURN}),RETURN)
        self.assertEqual(e.regs()['r0'],PACKET+0xA0)
        self.assertEqual(e.read(e.regs()['r0'],8),rectangle(chosen))
        e.set_regs({'r0':PACKET,'sp':SP,'lr':RETURN|1})
        self.assertEqual(e.run(0x10368880,stops={RETURN}),RETURN)
        self.assertIn(e.r8(DISPLAY_OBJECT+2),(5,6))
        self.assertEqual(e.read(PACKET+0xA0,8),rectangle(chosen))


if __name__=='__main__':
    unittest.main(verbosity=2)
