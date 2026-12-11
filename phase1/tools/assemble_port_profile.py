"""Assemble static evidence only. Never modify firmware or emit patch bytes."""
from pathlib import Path
import json,hashlib
ROOT=Path(__file__).resolve().parents[2]
RESULTS=ROOT/'phase1/results'
def load(name):return json.loads((RESULTS/name).read_text(encoding='utf-8'))
hooks=load('hook-window-verification.json')
native=load('native-address-map.json')
cv,af,display=[load(n) for n in ('cv-map.json','af-map.json','display-map.json')]
assert hooks['hook_count']==13 and hooks['all_windows_complete'] and hooks['all_windows_normalized_equal']
assert native['reference_count']==38 and native['all_references_covered']
assert all(r['normalized_equal'] and r['thumb_bit_preserved'] for r in native['mappings'] if r['type']=='code')
byname={r['name']:r for r in hooks['hooks']}
domainhooks=cv['hooks']+af['hooks']+display['hooks']
assert len(domainhooks)==13 and {r['name'] for r in domainhooks}==set(byname)
for row in domainhooks:
    checked=byname[row['name']]
    assert int(row['z7'],16)==int(checked['z7'],16) and int(row['z6'],16)==int(checked['z6'],16)
nativepairs={int(r['z7'],16)&~1:int(r['z6'],16)&~1 for r in native['mappings']}
checks=[]
def walk(value):
    if isinstance(value,list):
        for v in value:walk(v)
    elif isinstance(value,dict):
        for ka,kb in [('z7','z6'),('z7_thumb','z6_thumb'),('z7_ram','z6_ram')]:
            if isinstance(value.get(ka),str) and isinstance(value.get(kb),str):
                try:a,b=int(value[ka],16)&~1,int(value[kb],16)&~1
                except ValueError:continue
                if a in nativepairs:
                    assert nativepairs[a]==b,(value,nativepairs[a])
                    checks.append((hex(a),hex(b)))
        for v in value.values():walk(v)
for document in (cv,af,display):walk(document)
names=['download-manifest.json','z6-extraction.json','z7-extraction.json','hook-window-verification.json',
       'native-address-map.json','cv-map.json','af-map.json','display-map.json','af-instruction-evidence.json',
       'af-properties.json','field-ec-map.json']
hashes={n:hashlib.sha256((RESULTS/n).read_bytes()).hexdigest() for n in names}
source_hashes={m:hashlib.sha256((ROOT/f'.private/firmware/{m}-main.bin').read_bytes()).hexdigest() for m in ('z7','z6')}
assert source_hashes==hooks['inputs']
out={
 'format':'nikon-region-af-static-port-profile-v1','date':'2026-12-11',
 'source_model':'Nikon Z7 C3.80','target_model':'Nikon Z6 first generation C3.80',
 'upstream_commit':'2f61604fccf77598248c55c9d4c5424b7e6befc3',
 'scope':'Static region-AF hooks and directly referenced native interfaces; not a firmware patch',
 'static_mapping_completed':True,'patch_ready':False,'camera_operations':False,
 'inputs':dict(base='0x10020000',main_sha256=source_hashes,downloads=load('download-manifest.json')),
 'validation':dict(hooks=13,exact_original_windows=sum(r['original_exact_equal'] for r in hooks['hooks']),
                   normalized_hook_windows=13,native_references=38,code_reference_windows=33,
                   ram_references=5,cross_domain_pair_checks=len(checks)),
 'hooks':hooks['hooks'],'native_references':native['mappings'],
 'cv_fields':cv['mapped_fields'],'af_properties':af['properties'],
 'af_candidate_data':af['candidate_data'],'af_builder_output':af['builder_output'],
 'display_packet_fields':display['packet_fields'],'evidence_sha256':hashes,
 'next_stage_requirements':[
  'Execute inserted Z6 adapters under ARM emulation; verify original paths and register/stack contracts.',
  'Independently validate Z6 loader, memory reservation, short veneers and menu integration.',
  'Check request consumers, producer values and asynchronous candidate lifetime.',
  'Test AF-S/AF-C, multi-subject boundaries and real optical focus before use.'
 ]
}
path=ROOT/'phase1/z6-af-port-profile.json'
path.write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
print(json.dumps(out['validation'],indent=2))
print(path)
