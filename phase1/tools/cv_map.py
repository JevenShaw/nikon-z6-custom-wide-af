"""Read-only stock CV comparison. Writes analysis, never firmware or patches."""
import argparse
import difflib
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_GRP_JUMP, CS_GRP_CALL
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x10020000
SYMBOLS = {
    'cv_wide_animal_stage': 0x10073cfe,
    'cv_submit_wide_roi': 0x10073f96,
    'cv_wide_video_window': 0x100b734a,
    'cv_wide_detection_window': 0x100b8f12,
    'cv_keep_wide_subject': 0x100bb242,
    'cv_route_wide_subject': 0x100bb310,
    'map_cv_center': 0x100731c0,
    'submit_cv': 0x101e9218,
    'detection_window': 0x100b8dc6,
}


def decoder():
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    return cs


def decode(data, addr, size=512):
    return list(decoder().disasm(data[addr-BASE:addr-BASE+size], addr))


def reloc(insn):
    return (insn.group(CS_GRP_CALL) or insn.group(CS_GRP_JUMP)
            or any(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC for op in insn.operands)
            or insn.mnemonic.startswith('adr'))


def norm(insn):
    if insn.group(CS_GRP_CALL) or insn.group(CS_GRP_JUMP):
        return insn.mnemonic + ' ' + re.sub(r'#(?:0x[0-9a-f]+|\d+)', 'TARGET', insn.op_str)
    if any(op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC for op in insn.operands):
        return insn.mnemonic + ' ' + re.sub(r'\[pc(?:, #[^\]]+)?\]', '[pc, LITERAL]', insn.op_str)
    return insn.mnemonic + ' ' + insn.op_str


def literal(data, insn):
    for op in insn.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            addr = ((insn.address + 4) & ~3) + op.mem.disp
            offset = addr - BASE
            if 0 <= offset <= len(data)-4:
                value, = struct.unpack_from('<I', data, offset)
                return f' ; literal @{addr:08x} = {value:08x}'
    return ''


def dump(data, addr, size=512):
    return '\n'.join(f'{i.address:08x}  {bytes(i.bytes).hex():10} {i.mnemonic:9} {i.op_str}' + literal(data, i)
                     for i in decode(data, addr, size))


def candidates(z7, z6, addr):
    instructions = decode(z7, addr, 320)
    chunks = []
    start, blob = None, bytearray()
    for i in instructions:
        if reloc(i):
            if len(blob) >= 10:
                chunks.append((start, bytes(blob)))
            start, blob = None, bytearray()
        else:
            if start is None:
                start = i.address
            blob.extend(i.bytes)
    if len(blob) >= 10:
        chunks.append((start, bytes(blob)))
    scores = {}
    evidence = {}
    for source, pattern in chunks:
        cursor, hits = 0, []
        while True:
            at = z6.find(pattern, cursor)
            if at < 0:
                break
            if at % 2 == 0:
                hits.append(at)
            cursor = at + 1
        if len(hits) > 100:
            continue
        for at in hits:
            target = BASE + at - (source - addr)
            scores[target] = scores.get(target, 0) + len(pattern)
            evidence.setdefault(target, []).append({'source':hex(source),'target':hex(BASE+at),'bytes':len(pattern),'hits':len(hits)})
    results=[]
    a=[norm(i) for i in instructions]
    for target, score in sorted(scores.items(), key=lambda p:-p[1])[:8]:
        b=[norm(i) for i in decode(z6,target,320)]
        ratio=difflib.SequenceMatcher(None,a,b,autojunk=False).ratio()
        results.append({'address':hex(target),'anchor_score':score,'normalized_ratio':ratio,'anchors':evidence[target]})
    return results


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--dump',nargs=3,metavar=('MODEL','ADDRESS','SIZE'))
    args=ap.parse_args()
    private=ROOT/'.private'/'analysis'
    private.mkdir(parents=True,exist_ok=True)
    z7=(ROOT/'.private'/'firmware'/'z7-main.bin').read_bytes()
    z6=(ROOT/'.private'/'firmware'/'z6-main.bin').read_bytes()
    if args.dump:
        model,address,size=args.dump
        print(dump(z7 if model=='z7' else z6,int(address,0),int(size,0)))
        return
    out={}
    for name,addr in SYMBOLS.items():
        found=candidates(z7,z6,addr)
        out[name]={'z7':hex(addr),'candidates':found}
        if found:
            target=int(found[0]['address'],16)
            text=f'Z7 {addr:#x}\n'+dump(z7,addr,600)+f'\n\nZ6 candidate {target:#x}\n'+dump(z6,target,600)+'\n'
            (private/f'cv-{name}.txt').write_text(text,encoding='utf-8')
        print(name,hex(addr),[(x['address'],round(x['normalized_ratio'],3),x['anchor_score']) for x in found[:3]])
    (private/'cv-candidates.json').write_text(json.dumps(out,indent=2),encoding='utf-8')


if __name__=='__main__':
    main()
