"""Static paired display/packet inspection; never executes or changes firmware."""
from pathlib import Path
import json, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC
from display_static_compare import BASE, disasm

ROOT = Path(__file__).resolve().parents[2]
PAIRS = {
    'af_display_mode': (0x1036629c, 0x10368880, 0x80),
    'af_display_position': (0x10365d74, 0x10368358, 0x140),
    'display_position_owner': (0x10365d00, 0x103682e4, 0x226),
    'display_state_update': (0x10365b56, 0x1036813a, 0x1aa),
    'af_draw_wide_outline': (0x10436a24, 0x104394e0, 0x2a),
    'draw_outline_owner': (0x1043691c, 0x104393d8, 0x132),
    'prepare_geometry': (0x10365542, 0x10367b26, 0x1fc),
    'clip_rectangles': (0x104641f0, 0x10465d58, 0xb0),
    'focus_palette': (0x1048895a, 0x1048b53a, 0x8),
    'add_outline': (0x105245d4, 0x105282c4, 0x3a),
    'zero_geometry': (0x10170a80, 0x10170f2c, 0x4e),
    'assemble_display_packet': (0x1016b160, 0x1016b6c0, 0x294),
}
DATA_RANGES = {
    'af_display_mode': [(0x10, 0x18)],
    'af_display_position': [(0x2a, 0x34)],
    'display_position_owner': [(0x9e, 0xa8)],
    'display_state_update': [(0xf0, 0xf6)],
    'assemble_display_packet': [(0x28, 0x60)],
}

def instructions(blob, start, size, excluded=()):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    out = {}
    spans = []
    cursor = 0
    for lo, hi in excluded:
        spans.append((cursor, lo))
        cursor = hi
    spans.append((cursor, size))
    decoded = []
    for lo, hi in spans:
        decoded.extend(md.disasm(blob[start-BASE+lo:start-BASE+hi], start+lo))
    for i in decoded:
        row = {'address': hex(i.address), 'bytes': i.bytes.hex(),
               'mnemonic': i.mnemonic, 'operands': i.op_str}
        if i.id:
            literals = []
            for operand in i.operands:
                if (operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC
                        and operand.mem.index == 0 and i.mnemonic.startswith('ldr')):
                    at = ((i.address + 4) & ~3) + operand.mem.disp
                    value = struct.unpack_from('<I', blob, at-BASE)[0]
                    literals.append({'address': hex(at), 'value': hex(value)})
            if literals:
                row['pc_literals'] = literals
        out[i.address-start] = row
    return out

def main():
    a=(ROOT/'.private/firmware/z7-main.bin').read_bytes()
    b=(ROOT/'.private/firmware/z6-main.bin').read_bytes()
    dest=ROOT/'.private/analysis/display'
    dest.mkdir(parents=True,exist_ok=True)
    evidence={}
    for name,(start7,start6,size) in PAIRS.items():
        excluded=DATA_RANGES.get(name, ())
        ins7,ins6=instructions(a,start7,size,excluded),instructions(b,start6,size,excluded)
        paired=[]
        for off,i in ins7.items():
            j=ins6.get(off)
            paired.append({'offset':hex(off),'z7':i,'z6':j,
                           'same_bytes':j is not None and i['bytes']==j['bytes'],
                           'same_instruction':j is not None and (i['mnemonic'],i['operands'])==(j['mnemonic'],j['operands'])})
        evidence[name]={'z7':hex(start7),'z6':hex(start6),'size':hex(size),
                        'excluded_inline_data_offsets':excluded,'instructions':paired}
        lines=[]
        for p in paired:
            x,y=p['z7'],p['z6']
            lines.append(f"{x['address']} {x['bytes']:<10} {x['mnemonic']:<9} {x['operands']:<40} | " +
                         (f"{y['address']} {y['bytes']:<10} {y['mnemonic']:<9} {y['operands']}" if y else 'NO OFFSET MATCH'))
            if x.get('pc_literals') or (y and y.get('pc_literals')):
                lines.append(f"  literals {x.get('pc_literals')} | {y.get('pc_literals') if y else None}")
        (dest/f'{name}-paired.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    (dest/'paired-evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    print(json.dumps({n: {'z7':r['z7'],'z6':r['z6'],'size':r['size'],
                         'same_bytes':sum(p['same_bytes'] for p in r['instructions']),
                         'instruction_count':len(r['instructions'])} for n,r in evidence.items()},indent=2))

if __name__=='__main__': main()
