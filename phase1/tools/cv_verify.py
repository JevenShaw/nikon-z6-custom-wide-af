"""Bounded CV mapping verification; all disassembly stays in .private/analysis."""
import difflib
import json
import struct
from pathlib import Path
import cv_map as m
from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_REG_PC

ROOT=m.ROOT
Z7=(ROOT/'.private/firmware/z7-main.bin').read_bytes()
Z6=(ROOT/'.private/firmware/z6-main.bin').read_bytes()
OUT=ROOT/'.private/analysis'

# Explicitly delimited executable spans; tables/pools are skipped.
SPANS={
 'map_cv_center':(0x100731c0,0x10073044,0xe0,[]),
 'detection_window':(0x100b8dc6,0x100b9016,0x110,[(0x100b8df2,0x100b8df8)]),
 'submit_cv':(0x101e9218,0x101eb01c,0xea,[]),
 'cv_animal_gate':(0x10073c88,0x10073b0c,0x9e,[]),
 'cv_submit_call':(0x10073f84,0x10073e08,0x2a,[]),
 'cv_job_initializer':(0x100b722e,0x100b747e,0x1b8,[(0x100b7324,0x100b733e)]),
 'cv_preview_request_clear':(0x10073b2c,0x100739b0,0x18,[]),
 'submit_shared_epilogue':(0x101e9040,0x101eae44,4,[]),
 'cv_window_call':(0x100b8ed6,0x100b9126,0xb2,[]),
 'cv_keep_gate':(0x100bb210,0x100bb460,0x4a,[]),
 'cv_candidate_promotion':(0x100bb2fc,0x100bb54c,0x60,[]),
 'frame_ec_native_consumer':(0x10073968,0x100737ec,0x3e,[]),
 'coordinate_dimension_scaling':(0x10163d20,0x10164188,0x38a,[]),
}

def insns(data,start,size,skip):
    result=[]
    chunks=[]
    cursor=start
    for begin,end in skip:
        if begin>cursor: chunks.append((cursor,begin))
        cursor=end
    if cursor<start+size:chunks.append((cursor,start+size))
    for begin,end in chunks:
        result.extend(m.decode(data,begin,end-begin))
    return result

def lit(data,i):
    for op in i.operands:
        if op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC and i.mnemonic.startswith('ldr'):
            at=((i.address+4)&~3)+op.mem.disp
            return (at,struct.unpack_from('<I',data,at-m.BASE)[0])

def compare(name,s7,s6,size,skip):
    a=insns(Z7,s7,size,skip)
    b=insns(Z6,s6,size,[(x+s6-s7,y+s6-s7) for x,y in skip])
    result={'name':name,'z7':hex(s7),'z6':hex(s6),'size':size,'counts':[len(a),len(b)],
            'normalized_equal': [m.norm(x) for x in a]==[m.norm(x) for x in b],
            'differences':[], 'calls':[], 'literals':[], 'internal_branches_equal':True}
    for x,y in zip(a,b):
        if m.norm(x)!=m.norm(y): result['differences'].append([hex(x.address),m.norm(x),hex(y.address),m.norm(y)])
        if x.group(CS_GRP_CALL):
            result['calls'].append([hex(x.address),x.op_str,hex(y.address),y.op_str])
        if x.group(CS_GRP_JUMP) and x.operands[-1].type==ARM_OP_IMM:
            dx=x.operands[-1].imm-s7;dy=y.operands[-1].imm-s6
            if 0<=dx<size and dx!=dy: result['internal_branches_equal']=False
        v7,v6=lit(Z7,x),lit(Z6,y)
        if v7 and v6:result['literals'].append([hex(x.address),*[hex(z) for z in v7],hex(y.address),*[hex(z) for z in v6]])
    text='Z7\n'+'\n'.join(f'{i.address:08x} {bytes(i.bytes).hex():10} {i.mnemonic:9} {i.op_str}'+m.literal(Z7,i) for i in a)
    text+='\n\nZ6\n'+'\n'.join(f'{i.address:08x} {bytes(i.bytes).hex():10} {i.mnemonic:9} {i.op_str}'+m.literal(Z6,i) for i in b)
    (OUT/f'cv-verified-{name}.txt').write_text(text+'\n',encoding='utf-8')
    return result

def pointers(data,values):
    result={}
    for v in values:
        pat=struct.pack('<I',v);at=0;found=[]
        while True:
            at=data.find(pat,at)
            if at<0:break
            begin=max(0,at-16)
            found.append({'address':hex(at+m.BASE),'words':[hex(x) for x in struct.unpack_from('<12I',data,begin)]})
            at+=1
        result[hex(v)]=found
    return result

if __name__=='__main__':
    results=[compare(n,*s) for n,s in SPANS.items()]
    (OUT/'cv-verified-spans.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    for r in results:print(r['name'],r['normalized_equal'],r['counts'],'branches',r['internal_branches_equal'],'diffs',r['differences'])
    p={'z7':pointers(Z7,[0x100b722f,0x10073b2d,0x100b8ed7,0xa255b0c4]),'z6':pointers(Z6,[0x100b747f,0x100739b1,0x100b9127,0xc252ada0])}
    (OUT/'cv-pointer-uses.json').write_text(json.dumps(p,indent=2),encoding='utf-8')
    print('pointer counts',{k:{x:len(y) for x,y in v.items()} for k,v in p.items()})
