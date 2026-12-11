"""Download the two original C3.80 containers from Nikon, then verify fingerprints."""
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / '.private' / 'firmware'
ITEMS = [
    ('Z_6_0380.bin', '557', 34923366, 'ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54'),
    ('Z_7_0380.bin', '558', 34472614, '07cf19513ada5b770caec4cfc3531a6734c48aede28dcec037f0f8374ef441a2'),
]

def request(url):
    return urlopen(Request(url, headers={'User-Agent': 'Mozilla/5.0'}), timeout=90)

DEST.mkdir(parents=True, exist_ok=True)
records = []
for name, page_id, size, expected in ITEMS:
    page = f'https://downloadcenter.nikonimglib.com/en/download/fw/{page_id}.html'
    raw = request(page).read()
    (DEST / f'{name}.download-page.html').write_bytes(raw)
    urls = re.findall(r'https://crossgate\.nikonimglib\.com/dsd_redirect/redirect\.do[^\s\"<>]+', raw.decode('utf-8'))
    urls = list(dict.fromkeys(html.unescape(u).replace("'", '') for u in urls))
    if not urls:
        raise RuntimeError(f'No Nikon download link in {page}')
    output = DEST / name
    final_url = None
    if not output.exists():
        with request(urls[0]) as response:
            final_url = response.geturl()
            data = response.read()
        if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError(f'{name}: fingerprint mismatch, refusing to save')
        output.write_bytes(data)
    data = output.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert len(data) == size and digest == expected
    records.append(dict(file=name, page=page, redirect=urls[0], resolved_url=final_url,
                        size=len(data), sha256=digest, verified_utc=datetime.now(timezone.utc).isoformat()))
    print(f'{name}: {len(data)} bytes SHA256 {digest}', flush=True)
(ROOT / 'phase1' / 'results' / 'download-manifest.json').write_text(json.dumps(records, indent=2), encoding='utf-8')
