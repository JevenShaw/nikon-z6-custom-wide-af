"""Emit a checked static AF map from the two unmodified Nikon MAIN payloads."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
R=Path(__file__).resolve().parents[2];BASE=0x10020000
bs={m:(R/f'.private/firmware/{m}-main.bin').read_bytes() for m in ['z7','z6']}
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def at(model,va):
 i=next(cs.disasm(bs[model][va-BASE:va-BASE+4],va));return i.mnemonic+' '+i.op_str
checks=[
 ('candidate_state',0x10169e56,0x1016a3b6,'ldrb.w r0, [r6, #0x20]'),
 ('candidate_kind',0x10169e6a,0x1016a3ca,'ldrb.w r0, [r6, #0x21]'),
 ('candidate_count',0x10169eea,0x1016a44a,'ldr r0, [r6, #0x2c]'),
 ('target_count',0x10169eee,0x1016a44e,'str.w r0, [r4, #0x28c]'),
 ('subject_count',0x10169ef4,0x1016a454,'str.w r0, [r4, #0x2ac]'),
 ('candidate_rectangles',0x10169f10,0x1016a470,'ldrd r1, r2, [r2, #0x38]'),
 ('target_rectangles',0x10169f14,0x1016a474,'strd r1, r2, [r0, #4]'),
 ('candidate_space_width',0x1016e05c,0x1016e5de,'ldrh r0, [r4, #0x34]'),
 ('candidate_space_height',0x1016e066,0x1016e5e8,'ldrh r0, [r4, #0x36]'),
 ('frame_packet_base_plus_90',0x1016b262,0x1016b7c2,'adds r4, #0x90'),
 ('frame_packet_base_plus_9c',0x1016b26c,0x1016b7cc,'add.w r0, r4, #0xc'),
 ('frame_packet_restore_base',0x1016b272,0x1016b7d2,'subs r4, #0x90'),
 ('frame_builder_destination',0x1016b276,0x1016b7d6,'mov r8, r0'),
]
fieldchecks=[]
for name,a,b,expected in checks:
 av,bv=at('z7',a),at('z6',b)
 if av!=expected or bv!=expected:raise ValueError((name,av,bv,expected))
 fieldchecks.append({'field':name,'z7_instruction':hex(a),'z6_instruction':hex(b),'same_access_verified':True})
resumes=[
 ('preview_continue',0x1016a0b3,0x1016a613),
 ('frame_continue',0x1016b28b,0x1016b7eb),
 ('select_original',0x10169e63,0x1016a3c3),
 ('select_common_continuation',0x1016a031,0x1016a591),
 ('publish_subject',0x1016e029,0x1016e5ab),
 ('publish_area',0x1016e025,0x1016e5a7),
]
resumechecks=[]
for name,a,b in resumes:
 ia,ib=at('z7',a&~1),at('z6',b&~1)
 # The first original select instruction branches to a relocatable in-function address.
 same=ia.split(' #')[0]==ib.split(' #')[0] if ia.startswith('cb') else ia==ib
 if not same:raise ValueError((name,ia,ib))
 resumechecks.append({'name':name,'z7_thumb':hex(a),'z6_thumb':hex(b),'instruction_boundary_verified':True,'same_instruction_semantics_verified':True})
out={
 'scope':'Static mapping from the two checked, unmodified C3.80 MAIN images; no patch output, simulation or camera operations.',
 'inputs':{m:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'base':hex(BASE),'includes_crc':False} for m,b in bs.items()},
 'functions':[
 {'name':'build_af_targets','z7':'0x10169dc6','z6':'0x1016a326','comparison_bytes':716,'instructions_each':244,'non_address_differences':1,'difference_explanation':'Call argument r2 source line 0x6B4D versus 0x6B44; r1 points to CaptureInformationService.c in both images; r0 PID 0x1326.'},
 {'name':'box_center','z7':'0x10163abc','z6':'0x10163f24','comparison_bytes':38,'byte_identical':True},
 {'name':'point_in_box','z7':'0x10163ce0','z6':'0x10164148','comparison_bytes':50,'byte_identical':True,'bounds':'inclusive signed XYXY'}],
 'hooks':[
 {'name':'af_select_subject','z7':'0x10169e56','z6':'0x1016a3b6','original_window_bytes':12,'byte_identical':True},
 {'name':'af_preview_job','z7':'0x1016a0a6','z6':'0x1016a606','original_window_bytes':12,'byte_identical':True},
 {'name':'af_frame_job','z7':'0x1016b27c','z6':'0x1016b7dc','original_window_bytes':14,'byte_identical':True},
 {'name':'af_publish_subject','z7':'0x1016e01a','z6':'0x1016e59c','original_window_bytes':10,'byte_identical':True}],
 'resumes':resumechecks,
 'properties':[
 {'name':'af_area','pid':'0x1400','type':7,'bytes':4,'z7_ram':'0xa24f3d60','z6_ram':'0xc24de910','z7_rom_record':'0x114d524c','z6_rom_record':'0x114d9898','default_in_both':0,'mode_values':{'wide_l':4,'auto':6}},
 {'name':'a4_detection','pid':'0x1003','type':7,'bytes':4,'z7_ram':'0xa24f1784','z6_ram':'0xc24dc334','z7_rom_record':'0x114d2e2c','z6_rom_record':'0x114d7478','default_in_both':2}],
 'candidate_data':{
 'default_detector_result':{'z7':'0xa236960c','z6':'0xc235318c','evidence':'PC-relative loads in builder, resolved against each image'},
 'record_selection':'Builder passes original r1 through result selector Z7 0x10169D40 / Z6 0x1016A2A0; if non-null, r6=result+0xC; otherwise default detector result.',
 'shared_fields':{'state':'u8 +0x20','kind':'u8 +0x21','aux_state':'u8 +0x22','count':'u32 +0x2C','space':'u16 width,height +0x34,+0x36','rectangles':'8B signed XYXY records starting +0x38, stride8'},
 'semantic_limit':'Field access/copy is statically verified; runtime candidate labels, count bounds and cross-frame lifetime require additional producer analysis or runtime evidence.'},
 'builder_output':{'r0':'destination target structure','r1':'frame result selector key/pointer, or zero in preview call','frame_path_r0':'display_packet+0x9C','preview_path_r0':'preview_struct+0x80','selected_roi_for_added_stack_argument':'preview_struct+0x78 or display_packet+0x94','fields':{'first_rectangle':'+0x4','target_count':'+0x28C','subject_count':'+0x2AC','state':'+0x2A8','kind':'+0x2A9'},'display_packet_equivalents':{'space':'+0x9C (initialized before builder)','first_rectangle':'+0xA0','target_count':'+0x328','subject_count':'+0x348'}},
 'field_checks':fieldchecks,
 'limitations':['No new firmware or module emitted.','No validation of inserted hooks, register/stack preservation, sensor AF, runtime timing or actual eye acquisition.','A statically corresponding instruction region is necessary but insufficient for a deployable port.']
}
(R/'phase1/results/af-map.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps({'field_checks':len(fieldchecks),'resume_checks':len(resumechecks),'output':'phase1/results/af-map.json'},indent=2))

