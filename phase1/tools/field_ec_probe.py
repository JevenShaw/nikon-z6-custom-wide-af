"""Read-only EC/EE immediate-access candidates, including STRD and 16-bit ADD."""
from pathlib import Path
import json,re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROOT=Path(__file__).resolve().parents[2]
BASE=0x10020000
md=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
out={}
for model in ('z7','z6'):
    b=(ROOT/f'.private/firmware/{model}-main.bin').read_bytes()
    candidates=[]
    for p in range(0,min(len(b)-4,0x600000),2):
        if b[p] not in (0xec,0xee) and b[p+2] not in (0xec,0xee,0x3b):
            continue
        ins=next(md.disasm(b[p:p+4],BASE+p,count=1),None)
        if ins and re.search(r'#0x(?:ec|ee)\b',ins.op_str) and '[pc' not in ins.op_str:
            candidates.append({'address':hex(ins.address),'mnemonic':ins.mnemonic,'operands':ins.op_str})
    out[model]=candidates
(ROOT/'.private/analysis/field-ec-extended-candidates.json').write_text(json.dumps(out,indent=2)+'\n')
for model,rows in out.items():
    print(model,len(rows))
    for r in rows:
        if (r['mnemonic'].startswith('strd') or r['mnemonic']=='adds') and '[sp' not in r['operands']:
            print(r)
