"""Independent differential checks for all 13 disabled/unloaded ARM gates.

The baseline executes original Z6 MAIN windows. The candidate executes installed
ARM dispatch plus original replay, reaching an original continuation/branch or
callee entry. No check stops at dispatch entry. Firmware bytes on disk are never
modified. Calls are stopped at real callee entry, before execution, so LR and
argument preservation are part of the comparison without Python call stubs.
"""
from __future__ import annotations

from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR,
)
from replay_core import Emulator

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = 0x30000000
STACK = 0x30020000
CALL_TARGET = 0x3000D000
APSR_MASK = 0xF80F0000  # NZCV, Q and GE; processor mode/control bits excluded.
REGS = dict(zip(
    [f'r{i}' for i in range(13)] + ['sp', 'lr'],
    [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
     UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
     UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
     UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR], strict=True))
HOOKS = {x['name']: x for x in json.loads(
    (ROOT/'phase1/results/hook-window-verification.json').read_text())['hooks']}

# Original stock outcomes are declared independently of the generated gate.
# None means the first instruction after the checked original window.
CASES = [
    ('cv_wide_animal_stage', {'r0': v}, {}, 0x10073BA2 if v == 6 else None)
    for v in (0, 4, 6, 7, 0xFFFFFFFF)
] + [
    ('cv_submit_wide_roi', {}, {}, 0x101EB01C),
] + [
    ('cv_wide_video_window', {'r1': v}, {}, 0x100B75A2 if v != 6 else None)
    for v in (0, 4, 6, 7, 0xFFFFFFFF)
] + [
    ('cv_wide_detection_window', {}, {}, 0x100B9016),
] + [
    ('cv_keep_wide_subject', {'r5': v}, {}, 0x100BB4AA if v == 6 else None)
    for v in (0, 4, 6, 7, 0xFFFFFFFF)
] + [
    ('cv_route_wide_subject', {'r0': v}, {}, 0x100BB50C if v != 6 else None)
    for v in (0, 4, 6, 7, 0xFFFFFFFF)
] + [
    ('af_select_subject', {}, {'subject_status': v}, None)
    for v in (0, 1, 2, 3, 255)
] + [
    ('af_preview_job', {}, {}, 0x1016A326),
    ('af_frame_job', {}, {}, 0x1016A326),
] + [
    ('af_publish_subject', {'r0': v}, {}, 0x1016E5AA if v == 6 else None)
    for v in (0, 4, 6, 7, 0xFFFFFFFF)
] + [
    ('af_display_mode', {}, {'packet_mode': v}, None)
    for v in (0, 4, 6, 7, 255)
] + [
    ('af_display_position', {}, {'packet_mode': v}, 0x10368374 if v == 6 else None)
    for v in (0, 4, 6, 7, 255)
] + [
    ('af_draw_wide_outline', {}, {}, CALL_TARGET),
]


def snapshot_registers(emu):
    result = {name: emu.uc.reg_read(reg) for name, reg in REGS.items()}
    result['apsr'] = emu.uc.reg_read(UC_ARM_REG_CPSR) & APSR_MASK
    return result


@lru_cache(maxsize=64)
def fixture_pattern(seed):
    return bytes(((i + seed) & 255) for i in range(0x12000))


def initialize(emu, name, overrides, options, flags, seed):
    # Patterned object memory exposes accidental stores and lost argument bytes.
    emu.uc.mem_write(FIXTURE, fixture_pattern(seed))
    emu.uc.mem_write(STACK-0x1000, b'\xA5'*0x2000)
    registers = {f'r{i}': FIXTURE+(i+1)*0x1000 for i in range(9)}
    registers.update(r9=0x91929394, r10=0xA1A2A3A4,
                     r11=FIXTURE+0xA000, r12=0xC1C2C3C4,
                     sp=STACK, lr=0x3002E001)
    registers.update(overrides)
    # Configure pointer-bearing original paths before a branch-only case may
    # use r5/r0 as a scalar AF-area number.
    emu.uc.mem_write(FIXTURE+0x5000+0x6C, (FIXTURE+0xB000).to_bytes(4,'little'))
    emu.uc.mem_write(FIXTURE+0x6000, (FIXTURE+0xC000).to_bytes(4,'little'))
    emu.uc.mem_write(FIXTURE+0x9000+4, (CALL_TARGET|1).to_bytes(4,'little'))
    status = options.get('subject_status', 1)
    mode = options.get('packet_mode', 4)
    emu.uc.mem_write(FIXTURE+0x7000+0x20, bytes([status]))
    emu.uc.mem_write(FIXTURE+0x1000+0x44, bytes([mode]))
    emu.uc.mem_write(FIXTURE+0xB000+0x44, bytes([mode]))
    # Irrelevant detector enable must not activate the extension when gate is
    # off. Exercise alternating disabled/enabled native CV state as well.
    emu.uc.mem_write(0xC252ADA0+0xF6C, (seed & 1).to_bytes(4,'little'))
    for key,value in registers.items():
        emu.uc.reg_write(REGS[key], value)
    cpsr=emu.uc.reg_read(UC_ARM_REG_CPSR)
    emu.uc.reg_write(UC_ARM_REG_CPSR, (cpsr & ~APSR_MASK) | flags)


class Recorder:
    def __init__(self, emu):
        self.trace=[]
        self.written=set()
        self.emu=emu
        self.code=emu.uc.hook_add(UC_HOOK_CODE,self.on_code)
        self.memory=emu.uc.hook_add(UC_HOOK_MEM_WRITE,self.on_write)

    def on_code(self, _uc, address, _size, _data):
        self.trace.append(address)

    def on_write(self, _uc, _access, address, size, _value, _data):
        self.written.update(range(address,address+size))

    def clear(self):
        self.trace.clear(); self.written.clear()

    def close(self):
        self.emu.uc.hook_del(self.code); self.emu.uc.hook_del(self.memory)


class FallbackDifferentialTests(unittest.TestCase):
    def test_all_original_paths_after_disabled_or_unloaded_gate(self):
        results=[]
        failures=[]
        counts=Counter()
        # All 16 NZCV combinations, plus varying Q and GE status bits.
        flags_cases=[(n<<28) | ((n&1)<<27) | ((n&0xF)<<16) for n in range(16)]
        gate_states=[(False,True),(True,False),(False,False)]
        for enabled,active in gate_states:
            baseline=Emulator(enable=enabled,active=active)
            gated=Emulator(enable=enabled,active=active)
            gated.install_dispatch()
            baseline_record=Recorder(baseline)
            gated_record=Recorder(gated)
            try:
                for index,(name,overrides,options,declared_end) in enumerate(CASES):
                    item=HOOKS[name]
                    start=int(item['z6'],16)
                    window=item['window_bytes']
                    expected_end=declared_end or start+window
                    stock=bytes.fromhex(item['z6_original'])
                    self.assertEqual(bytes(baseline.uc.mem_read(start,len(stock))),stock)
                    self.assertNotEqual(bytes(gated.uc.mem_read(start,4)),stock[:4],name)
                    for flags in flags_cases:
                        test_id=dict(hook=name,enabled=enabled,active=active,
                                     registers=overrides,options=options,apsr=hex(flags))
                        with self.subTest(**test_id):
                            try:
                                initialize(baseline,name,overrides,options,flags,index)
                                initialize(gated,name,overrides,options,flags,index)
                                baseline_record.clear(); gated_record.clear()
                                pc0=baseline.run(start,stops={expected_end},max_instructions=200)
                                pc1=gated.run(start,stops={expected_end},max_instructions=1000)
                                self.assertEqual(pc0,expected_end,'stock outcome differs from declared branch/callee')
                                self.assertEqual(pc1,expected_end,'gate did not reach original outcome')
                                actual0,actual1=snapshot_registers(baseline),snapshot_registers(gated)
                                self.assertEqual(actual1,actual0,'register/APSR mismatch')
                                # Actual gate execution is required, not a bypass
                                # or a stop at its entry; stock code already ran.
                                self.assertGreater(len(gated_record.trace),len(baseline_record.trace)+3)
                                post_sp=actual0['sp']
                                observed=[]
                                for address in sorted(baseline_record.written | gated_record.written):
                                    # Dead stack spill slots below final SP are
                                    # not live program memory. Live PUSH saves,
                                    # caller stack, fixtures and all globals are.
                                    if STACK-0x1000 <= address < post_sp:
                                        continue
                                    x=bytes(baseline.uc.mem_read(address,1))
                                    y=bytes(gated.uc.mem_read(address,1))
                                    self.assertEqual(y,x,f'observable memory differs at {address:#x}')
                                    observed.append(address)
                                counts[name]+=1
                                results.append({**test_id,'end':hex(expected_end),'passed':True,
                                                'stock_steps':len(baseline_record.trace),
                                                'gated_steps':len(gated_record.trace),
                                                'observable_written_bytes':len(observed)})
                            except Exception as exc:
                                failures.append({**test_id,'error':f'{type(exc).__name__}: {exc}'})
                                raise
            finally:
                baseline_record.close(); gated_record.close()
        destination=ROOT/'phase2/results'
        destination.mkdir(parents=True,exist_ok=True)
        report={'scope':'All 13 disabled/unloaded original hook paths, native continuation or callee-entry differential checks; no hardware.',
                'provenance':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in (ROOT/'.private/phase2/adapter.bin',ROOT/'phase2/replay_core.py',
                                        ROOT/'phase2/test_fallback.py',ROOT/'.private/firmware/z6-main.bin')},
                'comparisons':'r0-r12, SP, LR, APSR NZCVQ/GE, union of all live observable memory writes',
                'dead_stack_exclusion':'Stack spills below final SP are excluded; original PUSH saves at/above final SP are compared.',
                'call_policy':'No Python call stubs; stop at original callee entry and compare LR and arguments.',
                'gate_states':gate_states,'apsr_cases':16,
                'cases_passed':len(results),'cases_failed':len(failures),
                'per_hook':dict(counts),'failures':failures,'results':results}
        (destination/'fallback-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        self.assertEqual(set(counts),set(HOOKS))


if __name__=='__main__':
    unittest.main(verbosity=2)
