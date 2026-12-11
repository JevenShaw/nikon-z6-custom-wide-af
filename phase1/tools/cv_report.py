"""Generate assessment data only; never write firmware."""
import json, hashlib
import cv_map as m
root=m.ROOT
z7=(root/'.private/firmware/z7-main.bin').read_bytes()
z6=(root/'.private/firmware/z6-main.bin').read_bytes()
spans=json.loads((root/'.private/analysis/cv-verified-spans.json').read_text())
pointers=json.loads((root/'.private/analysis/cv-pointer-uses.json').read_text())
rows=[
('cv_wide_animal_stage',0x10073cfe,0x10073b82,[(0x10073d1f,0x10073ba3),(0x10073d03,0x10073b87)]),
('cv_submit_wide_roi',0x10073f96,0x10073e1a,[(0x10073f9b,0x10073e1f)]),
('cv_wide_video_window',0x100b734a,0x100b759a,[(0x100b734f,0x100b759f),(0x100b7353,0x100b75a3)]),
('cv_wide_detection_window',0x100b8f12,0x100b9162,[(0x100b8f17,0x100b9167)]),
('cv_keep_wide_subject',0x100bb242,0x100bb492,[(0x100bb25b,0x100bb4ab),(0x100bb247,0x100bb497)]),
('cv_route_wide_subject',0x100bb310,0x100bb560,[(0x100bb315,0x100bb565),(0x100bb2bd,0x100bb50d)])]
hooks=[]
for name,a,b,rr in rows:
    hooks.append(dict(name=name,z7=hex(a),z6=hex(b),z7_stock=z7[a-m.BASE:a-m.BASE+4].hex(),z6_stock=z6[b-m.BASE:b-m.BASE+4].hex(),
     resumes=[dict(z7_thumb=hex(x),z6_thumb=hex(y),first_instruction_equal=m.norm(m.decode(z7,x&~1,8)[0])==m.norm(m.decode(z6,y&~1,8)[0])) for x,y in rr]))
deps=[('map_cv_center',0x100731c1,0x10073045),('submit_cv',0x101e9219,0x101eb01d),('detection_window',0x100b8dc7,0x100b9017),('job_initializer',0x100b722f,0x100b747f),('preview_producer',0x10073b2d,0x100739b1),('cv_state',0xa255b0c4,0xc252ada0)]
report=dict(date='2026-12-11',scope='Read-only stock static comparison. No patch, flash, emulator or camera execution.',
 base=hex(m.BASE),images={k:dict(size=len(d),sha256=hashlib.sha256(d).hexdigest()) for k,d in [('z7',z7),('z6',z6)]},
 method='Multiple exact non-relocation anchors; bounded normalized instruction comparison; separately checked branch offsets, concrete callees and PC literals. TBB data excluded.',
 hooks=hooks,dependencies=[dict(name=n,z7=hex(a),z6=hex(b)) for n,a,b in deps],compared_spans=spans,
 job_descriptors={model:[dict(pointer_location=r['address'],job=r['words'][0],job_size=r['words'][2],initializer=r['words'][4]) for r in pointers[model][key]] for model,key in [('z7','0x100b722f'),('z6','0x100b747f')]},
 cv_state_literals={model:[r['address'] for r in pointers[model][key]] for model,key in [('z7','0xa255b0c4'),('z6','0xc252ada0')]},
 mapped_fields={'frame_context':['+130 frame-state pointer','+74 picture descriptor','+8 submit context argument'],
 'frame_state':['+20 AF area','+38 a4 mode','+E4 ROI supported by AF agent frame+E0 12B copy','+EC/+EE dimensions confirmed by native context+130 consumer and coordinate scaler'],
 'picture_descriptor':['+22/+24 dimensions; copy 48B to job+98, native window takes job+BA'],
 'request':['2C bytes cleared in inspected preview producer','full 2C copied to job+180','extension +11/+12/+1A become job+191/+192/+19A'],
 'cv_state':['+F6C enable','+F70 area','+F74 conversion state','+F78/+F7A dimensions'],
 'candidate_task':['+C subject-state pointer','+10 candidate result pointer','+1C frame-context pointer','nested +130 frame-state pointer']},
 unresolved_fields=[],
 frame_ec_evidence=dict(consumer='10073968..100739A6 -> 100737EC..1007382A',load='10073992/10073996 -> 10073816/1007381A: context+130 then +EC word',callee='10163D20 -> 10164188',dimension_reads='10163D4A/50 -> 101641B2/B8 read halfwords [r1] and [r1+2]',dimension_scaling='10163DB6/BC -> 1016421E/24 divide the axes by the dimensions',scope='Field offset and coordinate-size role confirmed by native consumers; upstream generation/lifetime and mode-specific values not fully traced'),
 nearby_difference=dict(object='A18D1B98 -> C18D1DB0',field='+78 -> +7C',instruction_pairs=['10073CDC -> 10073B60','10073CE2 -> 10073B66'],impact='Not directly accessed by CV adapters. Preserve original Z6 continuation; no adapter field change required.'),
 resume_validation=['100BB494 BEQ targets100BB4AA => resume100BB4AB','100BB496 LDR r2,[r2,#F4C] => resume100BB497','100BB562 BNE targets100BB50C => resume100BB50D'],
 limits=['Static correspondence, not execution proof.','Transitive callees not all independently verified.','Request clear/copy proof scoped to inspected preview chain.','All padding consumers/asynchronous lifetime still require validation.','frame+EC/+EE upstream generation/lifetime not fully traced; field mapping and coordinate role confirmed by native consumers.'],
 private_evidence='.private/analysis/cv-verified-*.txt')
(root/'phase1/results/cv-map.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print('Wrote cv-map.json; all resume first instructions match:',all(r['first_instruction_equal'] for h in hooks for r in h['resumes']))
