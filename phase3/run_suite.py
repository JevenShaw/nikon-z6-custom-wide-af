"""Run all offline ARM tests and produce a reproducible evidence manifest."""
from pathlib import Path
import hashlib,importlib.metadata,io,json,sys,unittest
from datetime import datetime,timezone,timedelta
from replay_core import RUN_RECORDS,ROOT

class RecordedResult(unittest.TextTestResult):
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw);self.successful_subtests=0;self.failed_subtests=0;self.cases=[]
    def addSuccess(self,test):
        super().addSuccess(test);self.cases.append(dict(test=test.id(),status='passed'))
    def addFailure(self,test,error):
        super().addFailure(test,error);self.cases.append(dict(test=test.id(),status='failed'))
    def addError(self,test,error):
        super().addError(test,error);self.cases.append(dict(test=test.id(),status='error'))
    def addSubTest(self,test,subtest,error):
        super().addSubTest(test,subtest,error)
        if error:self.failed_subtests+=1
        else:self.successful_subtests+=1

def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    build_path=ROOT/'.private/phase3/build.json'
    build=json.loads(build_path.read_text(encoding='utf-8'))
    assert digest(ROOT/'.private/phase3/adapter.bin')==build['sha256']
    assert digest(ROOT/'phase3/src/wide_area_af_z6.S')==build['source_sha256']
    output=ROOT/'phase3/results';output.mkdir(exist_ok=True)
    log=io.StringIO()
    suite=unittest.defaultTestLoader.discover(str(ROOT/'phase3'),pattern='test_*.py')
    result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=RecordedResult).run(suite)
    (output/'tests.log').write_text(log.getvalue(),encoding='utf-8')
    profile=json.loads((ROOT/'phase1/z6-af-port-profile.json').read_text(encoding='utf-8'))
    original={}
    for model,expected in profile['inputs']['main_sha256'].items():
        actual=digest(ROOT/f'.private/firmware/{model}-main.bin')
        assert actual==expected
        original[model]=actual
    for record in profile['inputs']['downloads']:
        actual=digest(ROOT/'.private/firmware'/record['file'])
        assert actual==record['sha256'];original[record['file']]=actual
    previous=json.loads((ROOT/'phase2/results/test-results.json').read_text(encoding='utf-8'))
    previous_files={}
    for name,expected in previous['source_files'].items():
        actual=digest(ROOT/name)
        assert actual==expected, f'Phase-two baseline changed: {name}'
        previous_files[name]=actual
    for relative in ('.private/phase2/adapter.bin','.private/phase3/baseline/adapter.bin'):
        assert digest(ROOT/relative)==previous['adapter_sha256'],relative
    baseline_log=ROOT/'.private/phase3/multi-baseline.log'
    assert 'AssertionError: 0 != 1' in baseline_log.read_text(encoding='utf-8')
    files=[*sorted((ROOT/'phase3').glob('*.py')),ROOT/'phase3/src/wide_area_af_z6.S']
    report=dict(timestamp=datetime.now(timezone(timedelta(hours=8))).isoformat(),
        scope='Unicorn ARM instruction replay; simulated candidates and declared external service boundaries',
        passed=result.wasSuccessful() and not result.skipped,tests=result.testsRun,
        failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),
        successful_subtests=result.successful_subtests,failed_subtests=result.failed_subtests,
        arm_runs=len(RUN_RECORDS),arm_instructions=sum(r['instructions'] for r in RUN_RECORDS),
        adapter_sha256=build['sha256'],adapter_bytes=build['byte_length'],
        build_sha256=digest(build_path),source_files={str(p.relative_to(ROOT)):digest(p) for p in files},
        original_firmware_unchanged=original,
        phase2_baseline_unchanged=dict(adapter_sha256=previous['adapter_sha256'],source_files=previous_files),
        initial_regression_reproduced=dict(log=str(baseline_log.relative_to(ROOT)),sha256=digest(baseline_log),
            outcome='Phase-two payload rejected second in-ROI candidate; target count 0 instead of 1'),
        versions={x:importlib.metadata.version(x) for x in ('unicorn','keystone-engine','capstone','ziglang')},
        emulator_only_addresses=dict(adapter='0x70000000',dispatch='0x0ff00000',control='0x71000000'),
        camera_io=False,flashable_firmware_generated=False,cases=result.cases)
    (output/'test-results.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    (ROOT/'.private/phase3/replay-runs.json').write_text(json.dumps(RUN_RECORDS,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:report[k] for k in ('passed','tests','failures','errors','skipped','successful_subtests','arm_runs','arm_instructions','adapter_sha256')},indent=2))
    if not report['passed']:print(log.getvalue());return 1
    return 0

if __name__=='__main__':sys.exit(main())
