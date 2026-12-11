"""Read-only provenance for candidate bounds and the added publisher continuation."""
from pathlib import Path
import hashlib,json,struct,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
ROOT=Path(__file__).resolve().parents[1];BASE=0x10020000
bs={m:(ROOT/f'.private/firmware/{m}-main.bin').read_bytes() for m in ['z7','z6']}
expected={'z7':'e6df1764323fb1c287159dd3ce1c84ac93c72b96ba6eb09c070295c093fecbff','z6':'2953fe932d00d160d9794d8dea0625aeaadf9e0cb82aebca37fe4a79e860ec35'}
for m,b in bs.items():
    assert hashlib.sha256(b).hexdigest()==expected[m]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cs.detail=True
refs={}
def norm(i):
    x=i.op_str
    if i.mnemonic in ('bl','blx'):x='EXTERNAL'
    x=re.sub(r'\[pc, #[^]]+\]','[pc,LITERAL]',x)
    return i.mnemonic+' '+x
for m,va in [('z7',0x1016E096),('z6',0x1016E618)]:
    raw=bs[m][va-BASE:va-BASE+16]
    dis=list(cs.disasm(raw,va))
    assert sum(i.size for i in dis)==16 and len(dis)==6
    refs[m]={'address':hex(va|1),'even_address':hex(va),'original':raw.hex(),
             'block_sha256':hashlib.sha256(raw).hexdigest(),
             'instructions':[{'address':hex(i.address),'mnemonic':i.mnemonic,'operands':i.op_str} for i in dis]}
assert [norm(i) for i in cs.disasm(bytes.fromhex(refs['z7']['original']),0x1016E096)]==[norm(i) for i in cs.disasm(bytes.fromhex(refs['z6']['original']),0x1016E618)]
private={'name':'publish_selected_rectangle_copy','inputs':expected,'window_length':16,'normalized_equal':True,
         'z7':refs['z7'],'z6':refs['z6'],
         'abi':{'r1':'selected rectangle pointer','r2':8,'r3':'output+8','r4':'original record pointer','r5':'output','sp':'original publisher frame (no added allocation)'},
         'effect':'Native mov r0,r3; memcpy; mutex unlock; pop and return.'}
priv=ROOT/'.private/phase3/publish-continuation-evidence.json'
priv.parent.mkdir(parents=True,exist_ok=True);priv.write_text(json.dumps(private,indent=2)+'\n')
b=bs['z6'];table=b[0x1016D614-BASE:0x1016D614-BASE+5]
targets=[0x1016D614+2*x for x in table]
assert targets==[0x1016D634,0x1016D660,0x1016D66E,0x1016D67C,0x1016D68A]
out={
 'scope':'Static original-firmware audit; no adapter, test or firmware changes',
 'inputs':expected,
 'record':{'count':{'offset':'0x2c','type':'u32','read_at':'0x1016a44a'},
           'rectangles':{'offset':'0x38','stride':8,'encoding':'signed int16 XYXY','copy_loop':'0x1016e6ea..0x1016e700'},
           'layout_capacity':81,'capacity_kind':'hard non-overlap bound from adjacent fields, not an asserted detector subject limit',
           'last_legal_span':['0x2b8','0x2bf'],
           'next_distinct_field':{'offset':'0x2c0','bytes':8,'consumers':['0x1016a574','0x1016e610']},
           'record_level_fields':['+0x20 state','+0x21 kind','+0x22 auxiliary byte','+0x23 auxiliary byte','+0x24 u32','+0x28 u32','+0x30 u32','+0x34 space pair'],
           'copy_proof':'0x1016e6a8..0x1016e6e6 copies metadata once; rectangle loop copies only 8 bytes per item; +2C0 copied separately after the loop',
           'per_candidate_metadata':'No independent per-item metadata accessed in the audited target-building, record-copy and publisher paths; full detector producer not audited'},
 'policy':{'reject_count_above':81,'reject_count_zero':True,'do_not_clamp_overlarge_count':True,
           'candidate_order':'Preserve producer order; return first positive-area rectangle with center inside valid ROI',
           'record_read_only':True,'do_not_change_selected_box_or_metadata':True},
 'publisher':{'entry':'0x1016e552','result_pointer_register':'r0 on entry / r5 thereafter','stack_frame_bytes':24,
              'native_roi_source':'0xc23510e4+0x78',
              'original_first_candidate_reload':'0x1016e5e4',
              'new_continuation':{'z7_thumb':'0x1016e097','z6_thumb':'0x1016e619','window_length':16,'normalized_equal':True,
                                  'private_raw_evidence':'.private/phase3/publish-continuation-evidence.json',
                                  'z7_block_sha256':refs['z7']['block_sha256'],'z6_block_sha256':refs['z6']['block_sha256']},
              'precondition':{'out+0':'native AF-area already set','out+1':'record+0x21','out+2':'record+0x20','out+3':'record+0x22',
                              'out+4..7':'record+0x34..37 dimensions','r1':'selected rectangle','r2':8,'r3':'out+8',
                              'r4':'unaltered original record','r5':'out','sp':'native publisher frame, no additional allocation'},
              'auto_path':'Retain original branch to 0x1016e5ab; only Wide-L interception uses new continuation'},
 'secondary_first_candidate_consumer':{'outer_function':'0x1016d55a','site':'0x1016d664',
   'area_query':'0x1016d5ca..0x1016d5d2 PID0x1400',
   'classifier':'0x101701de..0x10170200',
   'classifier_rule':'Any area other than Auto(6) returns class4 before examining record state/kind',
   'switch_site':'0x1016d610','switch_targets':[hex(x) for x in targets],
   'wide_l_path':'area4 -> class4 -> 0x1016d68a: ordinary ROI; does not reach first-candidate copy',
   'first_candidate_path':'Auto area, state0, kind1 -> class1 -> 0x1016d660/0x1016d664',
   'scope_limit':'Direct classification and local switch audited; no full scheduler/callback graph or physical output audit'},
 'display_consistency':'Builder writes chosen box to target+4 (display packet+A0); native derived-center helper 0x1016A17C derives center from target+4 when target status/kind indicates subject; publish must independently select the same first-inside rectangle from the same record/ROI input.',
 'runtime_limit':'Different record generation or ROI between builder and getter can select differently; no new cross-frame shared selection state is introduced.'
}
dest=ROOT/'phase3/results/candidate-layout-review.json';dest.parent.mkdir(parents=True,exist_ok=True)
if dest.exists():
    prior=json.loads(dest.read_text()).get('implementation_review')
    source=ROOT/'phase3/src/wide_area_af_z6.S'
    if prior and source.exists() and hashlib.sha256(source.read_bytes()).hexdigest()==prior.get('source_sha256'):
        out['implementation_review']=prior
dest.write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps({'public':str(dest),'private':str(priv),'capacity':81,'new_continuation':out['publisher']['new_continuation'],'secondary_consumer_wide_l':'class4 -> 0x1016d68a; first-candidate copy unreachable under live area4'},indent=2))

