"""Read-only instruction and literal evidence for AF migration candidates."""
from pathlib import Path
import json,struct,hashlib,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM,ARM_REG_PC
R=Path(__file__).resolve().parents[2];B=0x10020000
bs={m:(R/f'.private/firmware/{m}-main.bin').read_bytes() for m in ['z7','z6']}
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cs.detail=True
pairs=[
 ('af_builder',0x10169dc6,0x1016a326,0x2cc),
 ('af_select_hook',0x10169e56,0x1016a3b6,12),
 ('af_preview_hook',0x1016a0a6,0x1016a606,12),
 ('af_frame_hook',0x1016b27c,0x1016b7dc,14),
 ('af_publish_hook',0x1016e01a,0x1016e59c,10),
 ('af_publish_tail',0x1016e01a,0x1016e59c,0x8c),
 ('box_center',0x10163abc,0x10163f24,0x26),
 ('point_in_box',0x10163ce0,0x10164148,0x32),
 ('af_result_selector',0x10169d40,0x1016a2a0,0x26),
 ('preview_before_literal_pool',0x1016a092,0x1016a5f2,0x3e),
 ('preview_after_literal_pool',0x1016a0f4,0x1016a654,0xb6),
 ('preview_shared_return_branch',0x10169dc4,0x1016a324,2),
 ('preview_shared_return',0x10169856,0x10169db6,4)]
def ins(model,va,size):
 return list(cs.disasm(bs[model][va-B:va-B+size],va))
def norm(i,start,end):
 op=i.op_str
 if i.mnemonic.startswith(('b','cb')) and '#' in op and i.mnemonic not in ['bic','bics','bfi','bfc']:
  t=int(op.split('#')[-1],16)
  op=op[:op.rfind('#')]+('INTERNAL_'+hex(t-start) if start<=t<end else 'EXTERNAL')
 if '[pc,' in op:op=re.sub(r'\[pc, #[^]]+\]','[pc,LITERAL]',op)
 return i.mnemonic+' '+op
def lit(model,i):
 for o in i.operands:
  if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC:
   a=((i.address+4)&~3)+o.mem.disp
   return {'load_va':hex(i.address),'literal_va':hex(a),'value':hex(struct.unpack_from('<I',bs[model],a-B)[0])}
 return None
result=[]
private=[]
for name,a,b,size in pairs:
 aa=ins('z7',a,size);bb=ins('z6',b,size)
 same=[];diff=[];lits=[];calls=[]
 for x,y in zip(aa,bb):
  nx,ny=norm(x,a,a+size),norm(y,b,b+size)
  if nx!=ny:diff.append({'z7_va':hex(x.address),'z6_va':hex(y.address),'kind':'non-address instruction difference'})
  la,lb=lit('z7',x),lit('z6',y)
  if la and lb:lits.append({'z7':la,'z6':lb})
  if x.mnemonic in ['bl','blx'] and y.mnemonic==x.mnemonic:
   calls.append({'z7_callsite':hex(x.address),'z6_callsite':hex(y.address),'z7_target':x.op_str,'z6_target':y.op_str})
  private.append(f'{name}: {x.address:08x} {x.mnemonic} {x.op_str} | {y.address:08x} {y.mnemonic} {y.op_str}')
 result.append({'name':name,'z7_va':hex(a),'z6_va':hex(b),'bytes':size,
 'z7_instructions':len(aa),'z6_instructions':len(bb),'normalized_equal':len(aa)==len(bb) and not diff,
 'byte_identical':bs['z7'][a-B:a-B+size]==bs['z6'][b-B:b-B+size],
 'differences':diff,'literal_pairs':lits,'call_pairs':calls,
 'z7_block_sha256':hashlib.sha256(bs['z7'][a-B:a-B+size]).hexdigest(),
 'z6_block_sha256':hashlib.sha256(bs['z6'][b-B:b-B+size]).hexdigest()})
(R/'.private/analysis/af/paired-instructions.txt').write_text('\n'.join(private)+'\n')
(R/'phase1/results/af-instruction-evidence.json').write_text(json.dumps({'method':'Full paired ranges normalized only for branch destinations and PC-relative literal pool displacement; remaining differences recorded. Disassembly private.','inputs':{m:hashlib.sha256(b).hexdigest() for m,b in bs.items()},'pairs':result},indent=2)+'\n')
print(json.dumps(result,indent=2))

