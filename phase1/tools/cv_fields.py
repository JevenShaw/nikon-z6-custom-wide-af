"""Read-only field-access search for the unresolved frame+EC pair."""
import re,json
import cv_map as m
from capstone.arm import ARM_OP_MEM,ARM_OP_IMM

out={}
for model in ('z7','z6'):
    data=(m.ROOT/f'.private/firmware/{model}-main.bin').read_bytes()
    code=data[:0x640000]
    cs=m.decoder();found=[]
    for match in re.finditer(rb'.[\xf1\xf2\xf8][\xec\xee].',code,re.DOTALL):
        offset=match.start()
        if offset%2:continue
        ins=next(cs.disasm(data[offset:offset+4],m.BASE+offset),None)
        if ins and any((p.type==ARM_OP_MEM and p.mem.disp in (0xec,0xee)) or (p.type==ARM_OP_IMM and p.imm in (0xec,0xee)) for p in ins.operands):
            found.append({'address':hex(ins.address),'mnemonic':ins.mnemonic,'operands':ins.op_str})
    out[model]=found
    print(model,len(found))
    for f in found:print(f['address'],f['mnemonic'],f['operands'])
(m.ROOT/'.private/analysis/cv-field-access-ec.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
