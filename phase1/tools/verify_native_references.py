"""Check coverage of native addresses in the upstream AF assembly; no patching."""
from pathlib import Path
import json,re,difflib,hashlib
from cv_map import decode,norm,BASE
ROOT=Path(__file__).resolve().parents[2]
M={
0x100731c1:0x10073045,0x10073d03:0x10073b87,0x10073d1f:0x10073ba3,
0x10073f9b:0x10073e1f,0x100b734f:0x100b759f,0x100b7353:0x100b75a3,
0x100b8dc7:0x100b9017,0x100b8f17:0x100b9167,0x100bb247:0x100bb497,
0x100bb25b:0x100bb4ab,0x100bb2bd:0x100bb50d,0x100bb315:0x100bb565,
0x10163abd:0x10163f25,0x10163ce1:0x10164149,0x10169dc7:0x1016a327,
0x10169e63:0x1016a3c3,0x1016a031:0x1016a591,0x1016a0b3:0x1016a613,
0x1016b160:0x1016b6c0,0x1016b28b:0x1016b7eb,0x1016e025:0x1016e5a7,
0x1016e029:0x1016e5ab,0x10170a81:0x10170f2d,0x101e9219:0x101eb01d,
0x10365543:0x10367b27,0x10365d7f:0x10368363,0x10365d91:0x10368375,
0x103662a7:0x1036888b,0x103662c5:0x103688a9,0x10436a31:0x104394ed,
0x104641f1:0x10465d59,0x1048895b:0x1048b53b,0x105245d5:0x105282c5,
0xa181b7d8:0xc181b7d8,0xa236960c:0xc235318c,0xa24f1784:0xc24dc334,
0xa24f3d60:0xc24de910,0xa255b0c4:0xc252ada0,
}
src=ROOT/'z7-source/src/z7_extensions/features/wide_area_af_z7.S'
text=src.read_text(encoding='utf-8')
refs={int(s,16) for s in re.findall(r'0x[0-9a-fA-F]{8}\b',text)}
assert refs==set(M),(refs-set(M),set(M)-refs)
images={m:(ROOT/f'.private/firmware/{m}-main.bin').read_bytes() for m in ('z7','z6')}
rows=[]
for a,b in sorted(M.items()):
    row=dict(z7=hex(a),z6=hex(b),type='ram' if a>=0x80000000 else 'code',
             source_lines=[i+1 for i,line in enumerate(text.splitlines()) if f'{a:08x}' in line.lower()])
    if row['type']=='code':
        bounds={0x1016a0b3:(0x1e,'unconditional branch over literal pool'),
                0x1016b160:(0x28,'entry branches over embedded literal pool'),
                0x10436a31:(0x1e,'function ends before literal pool')}
        length,note=bounds.get(a,(64,'64-byte instruction neighborhood'))
        x=decode(images['z7'],a&~1,length)
        y=decode(images['z6'],b&~1,length)
        xx=[norm(i) for i in x]; yy=[norm(i) for i in y]
        row.update(thumb_bit_preserved=(a&1)==(b&1),window_bytes=length,window_scope=note,
                   instruction_counts=[len(x),len(y)],normalized_equal=xx==yy,
                   ratio=difflib.SequenceMatcher(None,xx,yy,autojunk=False).ratio())
    else:
        row['validation']='paired PC literals and/or original property table; see domain evidence'
    rows.append(row)
out=dict(scope='All absolute native references in upstream wide_area_af_z7.S, including one comment-only frame assembler address',
         source_sha256=hashlib.sha256(src.read_bytes()).hexdigest(),reference_count=len(refs),all_references_covered=True,
         mappings=rows,not_a_patch=True)
(ROOT/'phase1/results/native-address-map.json').write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
print('Covered',len(rows),'references')
for r in rows:
    if r['type']=='code' and not r['normalized_equal']: print('Inspect window:',r)
