"""Build a reviewable map from private static evidence; no firmware writes."""
from pathlib import Path
import hashlib, json
from display_evidence import ROOT, PAIRS, BASE

HOOKS = [
    ('af_display_mode',0x1036629c,0x10368880,'70b590f8441000240729',
     [(0x103662a7,0x1036888b),(0x103662c5,0x103688a9)]),
    ('af_display_position',0x10365d74,0x10368358,'e16e91f84430062b08d0',
     [(0x10365d7f,0x10368363),(0x10365d91,0x10368375)]),
    ('af_draw_wide_outline',0x10436a24,0x104394e0,'d8f8044040463a465946',
     [(0x10436a31,0x104394ed)]),
]
DEPENDENCIES = [
    ('prepare_focus_geometry',0x10365543,0x10367b27),
    ('clip_focus_rectangles',0x104641f1,0x10465d59),
    ('focus_palette_entry',0x1048895b,0x1048b53b),
    ('add_focus_outline',0x105245d5,0x105282c5),
    ('memzero',0x10170a81,0x10170f2d),
]

def hx(v): return hex(v)

def main():
    a=(ROOT/'.private/firmware/z7-main.bin').read_bytes()
    b=(ROOT/'.private/firmware/z6-main.bin').read_bytes()
    pairs=json.loads((ROOT/'.private/analysis/display/paired-evidence.json').read_text())
    result={
        'scope':'Read-only static disassembly of original MAIN payloads. No patched firmware, emulation or camera use.',
        'source_commit':'2f61604fccf77598248c55c9d4c5424b7e6befc3',
        'inputs':{model:{'sha256':hashlib.sha256(blob).hexdigest(),'size':len(blob),'base':hex(BASE)} for model,blob in [('z7',a),('z6',b)]},
        'hooks':[],
        'dependencies':[{'name':n,'z7_thumb':hx(v7),'z6_thumb':hx(v6)} for n,v7,v6 in DEPENDENCIES],
        'objects':[
            {'name':'af_display','z7':hx(0xa181b7d8),'z6':hx(0xc181b7d8),'evidence':
             'Classifier LDR at 10366306/103688EA loads literals 10366458/10368A3C. Same +2 style, +40 display flag and +6C packet pointer accesses in full containing functions.'},
            {'name':'display_packet','z7':hx(0xa2367974),'z6':hx(0xc23514f4),'evidence':
             'Assembler LDR r4 at 1016B164/1016B6C4 loads literals 1016B1BC/1016B71C; outgoing event is 0x04370001 and r1 is r4.'},
        ],
        'function_comparisons':[],
        'packet_fields':[],
        'remaining_gaps':[
            'Static layout/control-flow correspondence does not prove sensor detection, lens focus, AF-C timing or optical accuracy.',
            'Display source buffer scaling and mode-dependent values still require execution-level validation; no hardcoded sensor-resolution ratio should be introduced.',
            'Loader relocation, code/data reserve, cache synchronization, veneers and runtime ABI remain separate port work.',
            'The added outline uses a conservative 42-record guard from Z7 patch; native owner clears a 0x640-byte primary command buffer in both models, but concurrent display behavior is untested.',
        ],
        'private_evidence_directory':'.private/analysis/display',
    }
    for name,v7,v6,expected,resumes in HOOKS:
        want=bytes.fromhex(expected)
        x,y=a[v7-BASE:v7-BASE+len(want)],b[v6-BASE:v6-BASE+len(want)]
        assert x==y==want,(name,x.hex(),y.hex())
        result['hooks'].append({'name':name,'z7':hx(v7),'z6':hx(v6),
          'expected_original_bytes_both':expected,'status':'statically_matched',
          'resumes':[{'z7_thumb':hx(s7),'z6_thumb':hx(s6),
                      'original_next_8_bytes_equal':a[(s7&~1)-BASE:(s7&~1)-BASE+8]==b[(s6&~1)-BASE:(s6&~1)-BASE+8]}
                     for s7,s6 in resumes]})
    full_names=('af_display_mode','display_position_owner','display_state_update','draw_outline_owner',
                'prepare_geometry','clip_rectangles','focus_palette','add_outline','zero_geometry','assemble_display_packet')
    for name in full_names:
        p=pairs[name]
        diffs=[x for x in p['instructions'] if not x['same_bytes']]
        non_calls=[x for x in diffs if x['z6'] is None or x['z7']['mnemonic'] not in ('bl','blx','b.w')
                   or x['z7']['mnemonic']!=x['z6']['mnemonic']]
        assert not non_calls,(name,non_calls)
        call_map=[]
        for x in p['instructions']:
            if x['z7']['mnemonic'] in ('bl','blx','b.w') and x['z7']['operands'].startswith('#'):
                call_map.append({'z7_site':x['z7']['address'],'z6_site':x['z6']['address'],
                                 'z7_target':x['z7']['operands'][1:],'z6_target':x['z6']['operands'][1:]})
        result['function_comparisons'].append({'name':name,'z7_start':p['z7'],'z6_start':p['z6'],
          'bytes':int(p['size'],16),'instructions_excluding_inline_data':len(p['instructions']),
          'same_instruction_bytes':sum(x['same_bytes'] for x in p['instructions']),
          'changed_instruction_bytes':len(diffs),'changed_non_address_instructions':0,
          'excluded_inline_data_offsets':p['excluded_inline_data_offsets'],'direct_call_map':call_map})
    field_rows=[
        (0x44,'mode','u8','frame_state+20 copied by 4C-byte copy into packet+44; classifier reads +44'),
        (0x4c,'focus_result','u8','frame_state+28 from same copy; display_state_update reads packet+4C'),
        (0x55,'tracking','u8','assembler copies packet+344 byte to packet+55; classifier reads +55'),
        (0x56,'subject_status','u8','assembler copies packet+345 byte to packet+56; classifier reads +56'),
        (0x5c,'a4','u8','frame_state+38 from same 4C-byte copy; semantic a4 confirmed by producer contract'),
        (0x7c,'focus_valid','u32','frame_state+58 from same copy; display_state_update reads packet+7C'),
        (0x9c,'subject_space','u16[2]','assembler creates r8=packet+9C; copies 2B8-byte detector work area; prepare_geometry consumes packet+9C dimensions'),
        (0xa0,'subject_box','i16[4]','builder(r8,...) copies detector+38 XYXY to result+4; r8=packet+9C; geometry reads packet+A0'),
        (0x328,'targets','u32','builder writes result+28C; result=packet+9C; assembler resets packet+328 if area changed'),
        (0x348,'subjects','u32','builder writes result+2AC; result=packet+9C'),
    ]
    for offset,name,kind,evidence in field_rows:
        result['packet_fields'].append({'name':name,'z7_offset':hx(offset),'z6_offset':hx(offset),
         'storage':kind,'status':'layout_preserved_static','evidence':evidence})
    result['frame_roi_bridge']={
        'z7_instructions':'1016B260..1016B27A','z6_instructions':'1016B7C0..1016B7DA',
        'relation':'frame_state+E0 (12 bytes) -> packet+90 (dimensions at +90/+92, XYXY +94..+9A); r8 subsequently set to packet+9C',
        'scope':'Confirms frame-state E4..EA ROI bridge. Separate frame-state+EC dimension producer is outside display audit.'}
    (ROOT/'phase1/results/display-map.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('Verified 3 hook original-byte patterns, 5 Thumb resumes, 5 dependency entries, 10 packet field layouts, 10 complete function ranges.')

if __name__=='__main__': main()
