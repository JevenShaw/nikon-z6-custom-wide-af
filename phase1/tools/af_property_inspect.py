from pathlib import Path
import struct,json
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
R=Path(__file__).resolve().parents[2];B=0x10020000
bins={m:(R/f'.private/firmware/{m}-main.bin').read_bytes() for m in ['z6','z7']}
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cs.detail=True
def u(b,va):return struct.unpack_from('<I',b,va-B)[0]
for m,b in bins.items():
 print(m)
 for v in ([0xa24f3d60,0xa24f1784,0xa236960c] if m=='z7' else []):
  p=0;hits=[]
  while True:
   p=b.find(struct.pack('<I',v),p)
   if p<0:break
   hits.append(hex(B+p));p+=1
  print(hex(v),hits)
 for va in ([0x10070474,0x10164bfa] if m=='z6' else [0x1016468a]):
  print('range',hex(va))
  for i in cs.disasm(b[va-B:va-B+0x50],va):
   extra=''
   if i.mnemonic.startswith('ldr') and '[pc,' in i.op_str:
    op=i.operands[-1];t=((i.address+4)&~3)+op.mem.disp
    if B<=t<B+len(b):extra=f' -> [{t:08x}]={u(b,t):08x}'
   print(hex(i.address),i.mnemonic,i.op_str,extra)
b=bins['z6'];t1,t2=struct.unpack_from('<2I',b,0x10070474-B)
print('z6 tables',hex(t1),hex(t2))
for pid in [0x1400,0x1326,0x4523]:
 grp,sub=pid>>8,pid&255;bi,n=struct.unpack_from('<HH',b,t1+grp*28-B+12)
 print('pid',hex(pid),'group',bi,n,'desc',hex(t2+(bi+sub)*16),'words',[hex(x) for x in struct.unpack_from('<4I',b,t2+(bi+sub)*16-B)])

