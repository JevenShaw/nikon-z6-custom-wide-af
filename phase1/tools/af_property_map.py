from pathlib import Path
import struct,json
R=Path(__file__).resolve().parents[2];B=0x10020000
zs={m:(R/f'.private/firmware/{m}-main.bin').read_bytes() for m in ['z6','z7']}
roots={'z6':0x10070474,'z7':0x10070608}
allprops={}
for model,b in zs.items():
 t1,t2=struct.unpack_from('<2I',b,roots[model]-B);props=[]
 for grp in range(0x47):
  g=t1+grp*28
  words=struct.unpack_from('<7I',b,g-B)
  bi,n=struct.unpack_from('<HH',b,g-B+12)
  if n>256:continue
  for sub in range(n):
   addr=t2+(bi+sub)*16;d=struct.unpack_from('<4I',b,addr-B)
   props.append({'pid':hex(grp*256+sub),'record':hex(addr),'words':[hex(x) for x in d],'ram':hex(d[2])})
 allprops[model]=props
 targets=[p for p in props if p['ram'] in ['0xa24f3d60','0xa24f1784']]
 print(model,'tables',hex(t1),hex(t2),'targets',targets)
for p in allprops['z7']:
 if p['ram'] in ['0xa24f3d60','0xa24f1784']:
  q=next(x for x in allprops['z6'] if x['pid']==p['pid'])
  print('MATCH PROPERTY',json.dumps({'z7':p,'z6':q}))
for a,b in [(0x1016a0dc,0x1016a63c),(0x1016e214,0x1016e796)]:
 print('literal',hex(a),hex(struct.unpack_from('<I',zs['z7'],a-B)[0]),hex(b),hex(struct.unpack_from('<I',zs['z6'],b-B)[0]))
out=R/'phase1/results/af-properties.json'
out.write_text(json.dumps({'tables':roots,'matched':[{'z7':p,'z6':next(x for x in allprops['z6'] if x['pid']==p['pid'])} for p in allprops['z7'] if p['ram'] in ['0xa24f3d60','0xa24f1784']]},indent=2)+'\n')

