"""ARM CV branch and window replay; native window calculation executes."""
import struct,unittest
from replay_core import Emulator

JOB=0x30005000
DESC=0x30008000
DIMS=0x30008100
CENTER=0x30008200
SIZE=0x30008300
FRAME=0x30009000
CONTEXT=0x3000a000
TASK=0x3000b000
CVSTATE=0xc252ada0
REQUEST=0x3000c000

class CVReplayTests(unittest.TestCase):
    def machine(self):
        e=Emulator();e.install_dispatch()
        e.w32(CONTEXT+0x130,FRAME)
        e.w32(TASK+0x1c,CONTEXT)
        return e

    def window(self,*,flag=1,dims=(720,480),center=(123,211)):
        e=self.machine()
        e.w32(JOB+0xc,DESC);e.w32(DESC+4,0x206)
        e.w32(JOB+0x1288,0);e.w8(JOB+0x198,0)
        e.w8(JOB+0x191,flag)
        e.write(JOB+0x192,struct.pack('<H',center[0]))
        e.write(JOB+0x19a,struct.pack('<H',center[1]))
        e.write(DIMS,struct.pack('<2h',*dims))
        e.set_regs(dict(r0=JOB,r1=DIMS,r2=CENTER,r3=SIZE))
        before=e.regs()
        e.run(0x100b9162,stops={0x100b9166})
        self.assertEqual(e.regs()['sp'],before['sp'])
        return struct.unpack('<2h',e.read(CENTER,4)),struct.unpack('<2h',e.read(SIZE,4))

    def test_real_native_window_size_and_adapter_center(self):
        for flag in (0,1,2):
            with self.subTest(flag=flag):
                center,size=self.window(flag=flag)
                self.assertEqual(size,(320,228))
                self.assertEqual(center,(123,211) if flag==1 else (360,240))

    def test_native_window_clips_size_to_image(self):
        center,size=self.window(dims=(200,100),center=(55,44))
        self.assertEqual(center,(55,44));self.assertEqual(size,(200,100))

    def test_animal_stage_gate(self):
        for area in (3,4,6):
            for cv in (0,1):
                with self.subTest(area=area,cv=cv):
                    e=self.machine();e.w32(CVSTATE+0xf6c,cv)
                    e.set_regs(dict(r0=area,r5=CVSTATE))
                    pc=e.run(0x10073b82,stops={0x10073ba2,0x10073b86})
                    self.assertEqual(pc,0x10073ba2 if area==6 or (area==4 and cv) else 0x10073b86)

    def test_video_window_subject_mode_gate(self):
        for area in (3,4,6):
            for a4 in (0,1,2,3,4):
                with self.subTest(area=area,a4=a4):
                    e=self.machine();e.w8(FRAME+0x38,a4)
                    e.set_regs(dict(r0=FRAME,r1=area))
                    pc=e.run(0x100b759a,stops={0x100b759e,0x100b75a2})
                    self.assertEqual(pc,0x100b759e if area==6 or (area==4 and 1<=a4<=3) else 0x100b75a2)

    def test_keep_subject_gate(self):
        for area,a4,cv in ((4,1,1),(4,3,1),(4,0,1),(4,2,0),(3,2,1),(6,0,0)):
            with self.subTest(area=area,a4=a4,cv=cv):
                e=self.machine();e.w8(FRAME+0x38,a4);e.w32(CVSTATE+0xf6c,cv)
                e.set_regs(dict(r0=TASK,r2=CVSTATE,r5=area))
                pc=e.run(0x100bb492,stops={0x100bb4aa,0x100bb496})
                self.assertEqual(pc,0x100bb4aa if area==6 or (area==4 and cv and 1<=a4<=3) else 0x100bb496)

    def test_candidate_route_gate(self):
        for area in (3,4,6):
            for a4 in (0,1,2,3,4):
                with self.subTest(area=area,a4=a4):
                    e=self.machine();e.w8(FRAME+0x38,a4)
                    e.set_regs(dict(r0=area,r5=TASK))
                    pc=e.run(0x100bb560,stops={0x100bb564,0x100bb50c})
                    self.assertEqual(pc,0x100bb564 if area==6 or (area==4 and 1<=a4<=3) else 0x100bb50c)

    def submit(self,*,area=4,a4=2,cv=1,roi=(100,80,300,280),dims=(720,480)):
        e=self.machine();captured=[];transforms=[]
        e.w32(CONTEXT+8,0x1234);e.w32(CONTEXT+0x74,DESC)
        e.w8(FRAME+0x20,area);e.w8(FRAME+0x38,a4)
        e.write(FRAME+0xe4,struct.pack('<4h',*roi))
        e.write(FRAME+0xec,struct.pack('<2H',*dims))
        e.write(DESC+0x22,struct.pack('<2H',720,480))
        e.write(REQUEST,bytes(0x2c));e.w32(CVSTATE+0xf6c,cv)
        # The opaque crop/rotation service is a declared identity boundary.
        # Native center, both native scale calls and request writes execute.
        def identity_crop(machine):
            sp=machine.regs()['sp'];source=machine.r32(sp);dest=machine.r32(sp+4)
            machine.write(dest,machine.read(source,4));transforms.append((source,dest))
            machine.return_from_stub(0)
        def scheduler(machine):
            r=machine.regs();captured.append((r['r0'],r['r1'],r['r2'],r['r3'],machine.read(r['r2'],0x2c)))
            machine.return_from_stub(0)
        e.stubs[0x100ba84a]=identity_crop
        e.stubs[0x101eb01c]=scheduler
        e.set_regs(dict(r4=CONTEXT,r2=REQUEST,r3=0x206,r6=0x4567))
        before=e.regs()
        e.run(0x10073e1a,stops={0x10073e1e})
        self.assertEqual(e.regs()['sp'],before['sp'])
        self.assertEqual(len(captured),1)
        self.assertEqual(captured[0][:4],(0x4567,0x1234,REQUEST,0x206))
        return captured[0][4],transforms

    def test_submit_maps_roi_and_preserves_scheduler_arguments(self):
        for a4 in (1,2,3):
            with self.subTest(a4=a4):
                request,transforms=self.submit(a4=a4)
                self.assertEqual(request[0x11],1)
                self.assertEqual(struct.unpack_from('<H',request,0x12)[0],200)
                self.assertEqual(struct.unpack_from('<H',request,0x1a)[0],180)
                self.assertEqual(len(transforms),1)

    def test_submit_invalid_frame_does_not_add_roi(self):
        for options in (dict(area=3),dict(a4=0),dict(a4=4),dict(cv=0),
                        dict(roi=(100,80,100,280)),dict(dims=(0,480)),dict(dims=(720,0))):
            with self.subTest(options=options):
                request,transforms=self.submit(**options)
                self.assertEqual(request[0x11],0);self.assertFalse(transforms)

if __name__=='__main__':unittest.main(verbosity=2)
