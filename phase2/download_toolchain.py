"""Fetch hash-pinned PyPI wheel in bounded, resumable HTTP ranges."""
from pathlib import Path
from urllib.request import urlopen,Request
from concurrent.futures import ThreadPoolExecutor,as_completed
import hashlib,json,time
ROOT=Path(__file__).resolve().parents[1]
DEST=ROOT/'.private/phase2/toolchain'
DEST.mkdir(parents=True,exist_ok=True)
metadata=json.load(urlopen('https://pypi.org/pypi/ziglang/0.13.0/json',timeout=60))
item=next(x for x in metadata['urls'] if x['filename']=='ziglang-0.13.0-py3-none-win_amd64.whl')
expected='b64b2aa936ebbfeecfbb2611df331a5474edebe1246b98c2f56d6ae4d58b71fc'
assert item['digests']['sha256']==expected
size=item['size'];chunk=2*1024*1024
def part(index):
    start=index*chunk;end=min(size,start+chunk)-1
    target=DEST/f'part-{index:03d}'
    if target.exists() and target.stat().st_size==end-start+1:return target
    for attempt in range(5):
        try:
            req=Request(item['url'],headers={'Range':f'bytes={start}-{end}'})
            with urlopen(req,timeout=45) as r:
                assert r.status==206 and r.headers['Content-Range'].startswith(f'bytes {start}-{end}/')
                data=r.read()
            assert len(data)==end-start+1
            target.write_bytes(data);return target
        except Exception:
            if attempt==4:raise
            time.sleep(1)
count=(size+chunk-1)//chunk
with ThreadPoolExecutor(max_workers=4) as pool:
    futures=[pool.submit(part,i) for i in range(count)]
    for n,f in enumerate(as_completed(futures),1):
        f.result()
        if n%5==0 or n==count:print(f'Wheel parts verified: {n}/{count}',flush=True)
wheel=DEST/item['filename']
with wheel.open('wb') as out:
    for i in range(count):out.write((DEST/f'part-{i:03d}').read_bytes())
assert hashlib.sha256(wheel.read_bytes()).hexdigest()==expected
print(wheel,flush=True)
