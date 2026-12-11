"""Extract only the original Z6 MAIN; never create modified firmware."""
from pathlib import Path
import sys, hashlib, json, binascii
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(Path(__file__).resolve().parent/'z6-vendor'))
import z6_c380_container as dec
source=ROOT/'.private/firmware/Z_6_0380.bin'
target=ROOT/'.private/firmware/z6-main.bin'
raw=source.read_bytes()
module=dec.load_stock_eg_module(source)
payload=module[:-2]
if target.exists() and target.read_bytes()!=payload:
    raise SystemExit('Refusing to replace a different existing Z6 MAIN')
target.write_bytes(payload)
report={
 'operation':'extract_original_firmware_only','modified_firmware_generated':False,
 'source_name':source.name,'source_bytes':len(raw),'source_sha256':hashlib.sha256(raw).hexdigest(),
 'module_name':dec.STOCK_EG_NAME,'module_bytes_with_crc':len(module),
 'module_sha256_with_crc':hashlib.sha256(module).hexdigest(),
 'module_crc16_xmodem_remainder':binascii.crc_hqx(module,0),
 'module_crc16_trailer_hex':module[-2:].hex(),
 'output_name':target.name,'output_bytes':len(payload),'output_sha256':hashlib.sha256(payload).hexdigest(),
 'output_includes_crc':False,'load_base':'0x10020000',
 'decoder_repository':'sedirk/nikon-z-astro-firmware',
 'decoder_commit':'2dc5290aece6d59d404972ad4d3aea1f66576d45',
 'decoder_blob_sha':'a8dad8ccc4ea19a719bfa037d9c3204778eb7a8c'
}
out=ROOT/'phase1/results/z6-extraction.json'
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))

