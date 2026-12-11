from pathlib import Path
import struct,collections
R=Path(__file__).resolve().parents[2];B=0x10020000
a=(R/'.private/firmware/z7-main.bin').read_bytes();b=(R/'.private/firmware/z6-main.bin').read_bytes()
v=0x10070474;off=v-B;votes=collections.Counter()
for rel in range(-128,129,2):
 s=b[off+rel:off+rel+12];p=a.find(s)
 if p>=0 and a.find(s,p+1)<0:votes[p-(off+rel)]+=1
print('table pointer code candidates',[(hex(v+d),hex(d),n) for d,n in votes.most_common(5)])
for d,n in votes.most_common(2):
 q=v+d
 print('candidate pointer words',hex(q),[hex(x) for x in struct.unpack_from('<8I',a,q-B-16)])
for va in [0x114d5254,0x114d8fd0,0x114d2e34,0x11f5d57c]:
 print(hex(va),[hex(x) for x in struct.unpack_from('<8I',a,va-B-16)])

