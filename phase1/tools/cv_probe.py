"""Targeted pointer/call/field inspection for stock CV assessment."""
import json
import cv_map as m
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM
from capstone import CS_GRP_CALL

z7=(m.ROOT/'.private/firmware/z7-main.bin').read_bytes()
z6=(m.ROOT/'.private/firmware/z6-main.bin').read_bytes()

def direct_calls(data,begin,end,targets):
    cs=m.decoder();out=[]
    for addr in range(begin,end,2):
        raw=data[addr-m.BASE:addr-m.BASE+4]
        if len(raw)<4 or raw[1]&0xf8!=0xf0:continue
        ins=next(cs.disasm(raw,addr),None)
        if ins and ins.group(CS_GRP_CALL) and ins.operands[0].type==ARM_OP_IMM and ins.operands[0].imm in targets:
            out.append((hex(addr),hex(ins.operands[0].imm)))
    return out

p=json.loads((m.ROOT/'.private/analysis/cv-pointer-uses.json').read_text())
for model,key in [('z7','0x100b722f'),('z6','0x100b747f')]:
    print(model,'job descriptors')
    for row in p[model][key]: print(row['address'],row['words'][:8])
for model,key in [('z7','0xa255b0c4'),('z6','0xc252ada0')]:
    print(model,'cv state literals',[r['address'] for r in p[model][key]])
print('z7 map callers',direct_calls(z7,0x10070000,0x10078000,{0x100731c0}))
print('z6 map callers',direct_calls(z6,0x10070000,0x10078000,{0x10073044}))

for model,data,spans in [('z7',z7,[(0x100b722e,0x19e),(0x100b8dc6,0x110)]),('z6',z6,[(0x100b747e,0x19e),(0x100b9016,0x110)])]:
    out=[]
    for a,size in spans:
        for ins in m.decode(data,a,size):
            if any(op.type==ARM_OP_MEM and 0x180<=op.mem.disp<0x1ac for op in ins.operands):
                out.append((hex(ins.address),ins.mnemonic,ins.op_str))
    print(model,'request fields',out)
