"""Extract only the original Z7 MAIN; never create modified firmware."""
from pathlib import Path
import sys, hashlib, json, binascii
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'z7-source/src'))
from z7_extensions.container import extract_eg
source=ROOT/'.private/firmware/Z_7_0380.bin'
target=ROOT/'.private/firmware/z7-main.bin'
raw=source.read_bytes()
module=extract_eg(raw)
payload=module[:-2]
if target.exists() and target.read_bytes()!=payload:
    raise SystemExit('Refusing to replace a different existing Z7 MAIN')
target.write_bytes(payload)
report={
 'operation':'extract_original_firmware_only','modified_firmware_generated':False,
 'source_name':source.name,'source_bytes':len(raw),'source_sha256':hashlib.sha256(raw).hexdigest(),
 'module_name':'eg1610_038000.bi','module_bytes_with_crc':len(module),
 'module_sha256_with_crc':hashlib.sha256(module).hexdigest(),
 'module_crc16_xmodem_remainder':binascii.crc_hqx(module,0),
 'module_crc16_trailer_hex':module[-2:].hex(),
 'output_name':target.name,'output_bytes':len(payload),'output_sha256':hashlib.sha256(payload).hexdigest(),
 'output_includes_crc':False,'load_base':'0x10020000',
 'decoder_source':'z7-source/src/z7_extensions/container.py'
}
out=ROOT/'phase1/results/z7-extraction.json'
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))

