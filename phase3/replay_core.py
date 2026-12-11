"""Unicorn-only ARM harness. Original files are immutable; no camera I/O.

Dispatch slots and adapter addresses are emulator fixtures, not proposed camera
memory reservations. Only the Unicorn copy of MAIN receives branch probes.
"""
from pathlib import Path
from collections import deque
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_GRP_CALL,CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM,ARM_OP_MEM,ARM_REG_PC
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB,KS_MODE_V8
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UcError
from unicorn import arm_const as reg

ROOT=Path(__file__).resolve().parents[1]
BASE=0x10020000
ADAPTER_BASE=0x70000000
GATE_BASE=0x0ff00000
CONTROL_BASE=0x71000000
STACK=0x30020000
RETURN=0x30000000
RUN_RECORDS=[]
STOCK=(ROOT/'.private/firmware/z6-main.bin').read_bytes()
PROFILE=json.loads((ROOT/'phase1/z6-af-port-profile.json').read_text(encoding='utf-8'))
assert hashlib.sha256(STOCK).hexdigest()==PROFILE['inputs']['main_sha256']['z6']
REGS={f'r{i}':getattr(reg,f'UC_ARM_REG_R{i}') for i in range(13)}
REGS.update(sp=reg.UC_ARM_REG_SP,lr=reg.UC_ARM_REG_LR,pc=reg.UC_ARM_REG_PC,cpsr=reg.UC_ARM_REG_CPSR)

def const(register,value):
    return f'movw {register}, #{value&65535}; movt {register}, #{value>>16};'

def jump(value):
    return f'.p2align 2; ldr.w pc,[pc,#0]; .word {value};'

def assemble(text,address):
    result,_=Ks(KS_ARCH_ARM,KS_MODE_THUMB|KS_MODE_V8).asm(text,addr=address,as_bytes=True)
    if result is None:raise ValueError('Empty assembled code')
    return bytes(result)

def replay_window(site,raw):
    """Replay original instructions with native call LR and branch outcomes.

    Current 13 windows have calls only as their final instruction. Tail-call
    the original callee with the exact original LR, so the disabled path also
    has the stock call-entry ABI, not merely matching state after return.
    """
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cs.detail=True
    ops=list(cs.disasm(raw,site))
    assert sum(i.size for i in ops)==len(raw)
    labels={i.address:f'original_{i.address:x}' for i in ops}
    code=[];exits=[]
    for n,i in enumerate(ops):
        code.append(labels[i.address]+':')
        if i.group(CS_GRP_CALL):
            assert n==len(ops)-1,'Nonterminal call requires separate analysis'
            assert i.operands[0].type==ARM_OP_IMM
            target=i.operands[0].imm
            target=target|1 if i.mnemonic=='bl' else target&~1
            code.extend([const('lr',(i.address+i.size)|1),jump(target)])
        elif i.group(CS_GRP_JUMP):
            assert i.operands[-1].type==ARM_OP_IMM
            target=i.operands[-1].imm
            label=labels.get(target,f'exit_{i.address:x}')
            prefix=i.op_str.rsplit(',',1)[0]+',' if ',' in i.op_str else ''
            mnemonic=i.mnemonic.replace('.w','')
            code.append(f'{mnemonic} {prefix}{label};')
            if target not in labels:exits.append(label+': '+jump(target|1))
        elif i.mnemonic.startswith('ldr') and i.operands[1].type==ARM_OP_MEM and i.operands[1].mem.base==ARM_REG_PC:
            location=((i.address+4)&~3)+i.operands[1].mem.disp
            value=struct.unpack_from('<I',STOCK,location-BASE)[0]
            assert i.mnemonic in ('ldr','ldr.w')
            code.append(const(i.reg_name(i.operands[0].reg),value))
        else:
            assert not any(r==ARM_REG_PC for r in i.regs_access()[0]),i.op_str
            code.append('.byte '+','.join(map(str,i.bytes))+';')
    code.append(jump((site+len(raw))|1))
    return ' '.join(code+exits)

class Emulator:
    def __init__(self,enable=True,active=True):
        self.uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        self.uc.mem_map(BASE,(len(STOCK)+4095)&~4095)
        self.uc.mem_write(BASE,STOCK)
        self.uc.mem_map(0xc1800000,0x1000000)
        source,destination,length,_=struct.unpack_from('<4I',STOCK,0x14000)
        assert destination==0xc1800000 and length==0x101400
        self.uc.mem_write(destination,STOCK[source-BASE:source-BASE+length])
        self.uc.mem_map(0x30000000,0x40000)
        self.uc.mem_map(GATE_BASE,0x10000)
        self.uc.mem_map(CONTROL_BASE,0x1000)
        self.uc.mem_map(ADAPTER_BASE,0x10000)
        build=json.loads((ROOT/'.private/phase3/build.json').read_text(encoding='utf-8'))
        self.symbols={k:int(v,0) if isinstance(v,str) else v for k,v in build['symbols'].items()}
        blob=(ROOT/'.private/phase3/adapter.bin').read_bytes()
        expected=build.get('sha256',build.get('binary_sha256'))
        if expected:assert hashlib.sha256(blob).hexdigest()==expected
        self.uc.mem_write(ADAPTER_BASE,blob)
        self.set_regs({f'r{i}':0x11110000+i*0x101 for i in range(13)})
        self.set_regs(dict(sp=STACK,lr=RETURN|1,cpsr=0x200001f3))
        self.w32(CONTROL_BASE,3 if active else 0)
        self.w32(CONTROL_BASE+4,1 if enable else 0)
        self.stubs={};self.calls=[];self.trace=deque(maxlen=40);self.gates={}

    def write(self,address,data):self.uc.mem_write(address,bytes(data))
    def read(self,address,size):return bytes(self.uc.mem_read(address,size))
    def w32(self,address,value):self.write(address,struct.pack('<I',value&0xffffffff))
    def r32(self,address):return struct.unpack('<I',self.read(address,4))[0]
    def w8(self,address,value):self.write(address,bytes([value&255]))
    def r8(self,address):return self.read(address,1)[0]
    def set_regs(self,values):
        for name,value in values.items():self.uc.reg_write(REGS[name],value)
    def regs(self):return {name:self.uc.reg_read(number) for name,number in REGS.items()}
    def return_from_stub(self,value=None):
        if value is not None:self.uc.reg_write(reg.UC_ARM_REG_R0,value)
        self.uc.reg_write(reg.UC_ARM_REG_PC,self.uc.reg_read(reg.UC_ARM_REG_LR))

    def install_dispatch(self):
        if self.gates:return
        for index,hook in enumerate(PROFILE['hooks']):
            site=int(hook['z6'],16);raw=bytes.fromhex(hook['z6_original'])
            assert STOCK[site-BASE:site-BASE+len(raw)]==raw
            address=GATE_BASE+index*0x400
            adapter=self.symbols[hook['name']]
            save='sub sp,#12; str r2,[sp]; str r3,[sp,#4]; mrs r3,apsr; str r3,[sp,#8];'
            restore='ldr r3,[sp,#8]; msr APSR_nzcvq,r3; pop {r2,r3}; add sp,#4;'
            gate=(save+const('r2',CONTROL_BASE)+'ldr r2,[r2]; cmp r2,#3; bne original;'+
                  const('r2',CONTROL_BASE+4)+'ldr r2,[r2]; cmp r2,#1; bne original;'+
                  restore+jump(adapter|1)+'original: '+restore+replay_window(site,raw))
            blob=assemble(gate,address)
            assert len(blob)<0x400
            self.write(address,blob)
            branch=assemble(f'b.w #{address}',site)
            assert len(branch)==4
            self.write(site,branch+bytes.fromhex('00bf')*((len(raw)-4)//2))
            self.gates[hook['name']]=dict(address=address,site=site,adapter=adapter,length=len(blob),window=len(raw))

    def run(self,start,stops=None,max_instructions=100000):
        stops={RETURN} if stops is None else {x&~1 for x in stops}
        stopped=[];steps=[0];calls_before=len(self.calls)
        def callback(uc,pc,size,data):
            steps[0]+=1
            self.trace.append(pc)
            if pc in stops:
                stopped.append(pc);uc.emu_stop();return
            if pc in self.stubs:
                self.calls.append(dict(address=pc,registers=self.regs()))
                self.stubs[pc](self)
        h=self.uc.hook_add(UC_HOOK_CODE,callback)
        error=None
        try:self.uc.emu_start(start|1,0,count=max_instructions)
        except UcError as e:
            error=str(e)
            raise RuntimeError(f'{e}; PC={self.regs()["pc"]:#x}, trace='+','.join(hex(x) for x in self.trace)) from e
        finally:
            self.uc.hook_del(h)
            RUN_RECORDS.append(dict(start=hex(start&~1),stop=hex(self.regs()['pc']),
                instructions=steps[0],reached_stop=bool(stopped),error=error,
                dispatcher_installed=bool(self.gates),active=self.r32(CONTROL_BASE),
                feature=self.r32(CONTROL_BASE+4),
                stub_calls=[hex(x['address']) for x in self.calls[calls_before:]]))
        if not stopped:raise RuntimeError(f'Instruction limit/no stop reached; PC={self.regs()["pc"]:#x}')
        return stopped[-1]
