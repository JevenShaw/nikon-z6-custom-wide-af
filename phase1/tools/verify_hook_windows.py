"""Independent read-only validation of every Z7 AF hook's stock Z6 counterpart."""
import ast
import hashlib
import json
from pathlib import Path
from cv_map import decode, norm, literal, BASE

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/'z7-source/src/z7_extensions/features/wide_area_af_z7.py'
tree=ast.parse(SOURCE.read_text(encoding='utf-8'))
sites=None
for node in tree.body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='SITES' for t in node.targets):
        sites=ast.literal_eval(node.value)
assert sites and len(sites)==13
mapping={
0x10073CFE:0x10073B82,0x10073F96:0x10073E1A,
0x100B734A:0x100B759A,0x100B8F12:0x100B9162,
0x100BB242:0x100BB492,0x100BB310:0x100BB560,
0x10169E56:0x1016A3B6,0x1016A0A6:0x1016A606,
0x1016B27C:0x1016B7DC,0x1016E01A:0x1016E59C,
0x1036629C:0x10368880,0x10365D74:0x10368358,
0x10436A24:0x104394E0,
}
images={model:(ROOT/f'.private/firmware/{model}-main.bin').read_bytes() for model in ('z7','z6')}
rows=[]
for name,va,expected in sites:
    vb=mapping[va]
    raw7=images['z7'][va-BASE:va-BASE+len(bytes.fromhex(expected))]
    assert raw7.hex()==expected,(name,'Z7 source mismatch')
    raw6=images['z6'][vb-BASE:vb-BASE+len(raw7)]
    ops7=decode(images['z7'],va,len(raw7))
    ops6=decode(images['z6'],vb,len(raw6))
    complete7=sum(i.size for i in ops7)==len(raw7)
    complete6=sum(i.size for i in ops6)==len(raw6)
    row=dict(name=name,z7=hex(va),z6=hex(vb),window_bytes=len(raw7),
             z7_expected=expected,z6_original=raw6.hex(),
             instruction_counts=[len(ops7),len(ops6)],complete_decode=complete7 and complete6,
             normalized_equal=[norm(i) for i in ops7]==[norm(i) for i in ops6],
             original_exact_equal=raw7==raw6,
             instructions_z7=[f'{i.mnemonic} {i.op_str}'+literal(images['z7'],i) for i in ops7],
             instructions_z6=[f'{i.mnemonic} {i.op_str}'+literal(images['z6'],i) for i in ops6])
    rows.append(row)
result=dict(scope='Stock hook windows only; full enclosing-function checks are separate',
            base=hex(BASE),inputs={k:hashlib.sha256(v).hexdigest() for k,v in images.items()},
            hook_count=len(rows),all_windows_complete=all(x['complete_decode'] for x in rows),
            all_windows_normalized_equal=all(x['normalized_equal'] for x in rows),hooks=rows)
out=ROOT/'phase1/results/hook-window-verification.json'
out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
for r in rows:
    print(r['name'],r['z7'],'->',r['z6'],'complete',r['complete_decode'],'normalized_equal',r['normalized_equal'])
