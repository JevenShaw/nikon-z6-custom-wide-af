"""Candidate-only search for frame dimension field references in stock Thumb code."""
from pathlib import Path
import json,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
ROOT=Path(__file__).resolve().parents[2]
BASE=0x10020000
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
result={}
for model in ('z7','z6'):
    data=(ROOT/f'.private/firmware/{model}-main.bin').read_bytes()
    rows=[]
    for offset in range(0,min(len(data)-4,0x600000),2):
        wide_candidate=data[offset+2] in (0xec,0xee,0x3b)
        short_add=data[offset] in (0xec,0xee) and data[offset+1]&0xf8==0x30
        if not (wide_candidate or short_add):
            continue
        ins=next(md.disasm(data[offset:offset+4],BASE+offset,count=1),None)
        if ins and re.search(r'#0x(?:ec|ee)\b',ins.op_str):
            rows.append(dict(address=hex(ins.address),mnemonic=ins.mnemonic,operands=ins.op_str))
    result[model]=rows
    print(model,len(rows))
    for r in rows:
        if int(r['address'],16)<0x10180000:print(r)
p=ROOT/'.private/analysis/ec-field-candidates.json'
p.write_text(json.dumps(result,indent=2),encoding='utf-8')
