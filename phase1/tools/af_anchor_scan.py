"""Read-only Z7/Z6 byte-anchor candidates, with private disassembly."""
from pathlib import Path
import hashlib,json,collections
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
ROOT=Path(__file__).resolve().parents[2]
BASE=0x10020000
Z7=(ROOT/'.private/firmware/z7-main.bin').read_bytes()
Z6=(ROOT/'.private/firmware/z6-main.bin').read_bytes()
TARGETS={
'af_select_subject':0x10169E56,'af_preview_job':0x1016A0A6,'af_frame_job':0x1016B27C,'af_publish_subject':0x1016E01A,
'af_builder':0x10169DC6,'af_geometry1':0x10163ABC,'af_geometry2':0x10163CE0
}
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
priv=ROOT/'.private/analysis/af';priv.mkdir(parents=True,exist_ok=True)
rows=[]
for name,va in TARGETS.items():
 o=va-BASE;votes=collections.Counter();anchors=collections.defaultdict(list)
 for rel in range(-192,257,2):
  s=Z7[o+rel:o+rel+12]
  if len(s)!=12 or len(set(s))<5:continue
  p=0;hits=[]
  while True:
   p=Z6.find(s,p,0x700000)
   if p<0:break
   hits.append(p);p+=1
   if len(hits)>3:break
  if len(hits)!=1:continue
  delta=hits[0]-(o+rel)
  votes[delta]+=1;anchors[delta].append({'z7_va':hex(va+rel),'z6_va':hex(BASE+hits[0]),'length':12})
 top=[{'delta':hex(d),'z6_candidate':hex(va+d),'unique_12byte_anchors':n,'anchors':anchors[d]} for d,n in votes.most_common(5)]
 rows.append({'name':name,'z7_va':hex(va),'candidates':top})
 if top:
  va6=int(top[0]['z6_candidate'],16)
  parts=[]
  for model,b,v in [('Z7',Z7,va),('Z6',Z6,va6)]:
   start=v-0x30
   parts.append(model+' '+name+' '+hex(v))
   parts.extend(f'{i.address:08x}  {i.bytes.hex():12} {i.mnemonic:8} {i.op_str}' for i in cs.disasm(b[start-BASE:start-BASE+0x300],start))
  (priv/(name+'.txt')).write_text('\n'.join(parts)+'\n')
out={'method':'Unique exact 12-byte anchor voting around Z7 target; candidates require instruction validation',
 'inputs':{'z6_sha256':hashlib.sha256(Z6).hexdigest(),'z7_sha256':hashlib.sha256(Z7).hexdigest()},
 'mappings':rows}
(ROOT/'phase1/results/af-anchor-candidates.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps([{**{k:r[k] for k in ['name','z7_va']},'candidates':[{k:c[k] for k in ['delta','z6_candidate','unique_12byte_anchors']} for c in r['candidates']]} for r in rows],indent=2))

