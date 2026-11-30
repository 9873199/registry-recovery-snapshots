import argparse,hashlib,io,json,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parent/'replay-source'))
from tests.recovery_fixtures import standard_fixture,build_hive,dirty_hive,hive_bins,build_hvle_log,build_legacy_log,corrupt_last_byte,truncate_last_byte
from dissect.regf.recovery import recover_hive,RecoveryStatus
checks=[]
def check(name,actual,expected=True):
 checks.append(dict(name=name,actual=actual,expected=expected,passed=actual==expected))
 print(('PASS' if actual==expected else 'FAIL')+' '+name+': '+str(actual),flush=True)
def recover(primary,*logs,stream=io.BytesIO):
 inputs=[stream(x) for x in [primary,*logs]];hashes=[hashlib.sha256(x.getvalue()).hexdigest() for x in inputs]
 result=recover_hive(*inputs)
 check('all source streams remain open',all(not x.closed for x in inputs))
 check('source byte hashes unchanged',hashes==[hashlib.sha256(x.getvalue()).hexdigest() for x in inputs])
 return result
def basic():
 f=standard_fixture();a=recover(f.primary,f.log1,f.log2)
 check('normal status',a.status.value,RecoveryStatus.RECOVERED.value)
 check('chain order',[x.sequence for x in a.report.chain],[1,2])
 check('overlap uses final generation',a.hive.open('Software').value('Setting').value,3)
 check('recovered digest matches bytes',a.report.recovered_sha256,hashlib.sha256(a.data).hexdigest())
 check('provenance sequence',[x.sequence for x in a.report.provenance],[1,2])
 b=recover(f.primary,f.log2,f.log1);check('log argument order does not change view',a.data==b.data)
 class Short(io.BytesIO):
  def read(self,n=-1):return super().read(min(n,3) if n>=0 else 3)
 c=recover(f.primary,f.log1,f.log2,stream=Short);check('short reads yield same view',a.data==c.data)
 for name,logs in [('truncated',[truncate_last_byte(f.log1),f.log2]),('corrupt',[corrupt_last_byte(f.log1),f.log2]),('missing predecessor',[build_hvle_log([(2,hive_bins(build_hive(3)))])]),('gap',[build_hvle_log([(1,hive_bins(build_hive(2)))]),build_hvle_log([(3,hive_bins(build_hive(4)))])]),('conflict',[build_hvle_log([(1,hive_bins(build_hive(2)))]),build_hvle_log([(1,hive_bins(build_hive(3)))])])]:
  r=recover(f.primary,*logs);check(name+' no partial view',r.data is None)
 r=recover(f.primary,build_legacy_log());check('old format explicit unsupported',r.status.value,RecoveryStatus.UNSUPPORTED.value)
 r=recover(f.primary,build_hvle_log([(1,hive_bins(build_hive(2,cycle=True)))]))
 check('cycle reported',any(x.code=='cell_reference_cycle' for x in r.report.structure.issues))
 check('cycle not declared structurally valid',r.report.structure.valid,False)
 r=recover(f.primary,build_hvle_log([(0,hive_bins(build_hive(0)))]),build_hvle_log([(1,hive_bins(build_hive(2)))]))
 check('clearly stale sequence can be ignored',r.status.value,RecoveryStatus.RECOVERED.value)
def ambiguous():
 primary=dirty_hive(1)
 current=build_hvle_log([(1,hive_bins(build_hive(2)))])
 # Exactly half the uint32 serial space: neither sequence is provably newer.
 half=build_hvle_log([(0x80000001,hive_bins(build_hive(3)))])
 r=recover(primary,current,half)
 check('half-range ambiguity withholds recovered view',r.data is None)
 check('half-range ambiguity not success',r.status is not RecoveryStatus.RECOVERED)
 print('Observed status:',r.status.value,'chain:',[x.sequence for x in r.report.chain])
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['basic','ambiguous']);ap.add_argument('--output');a=ap.parse_args()
 (basic if a.mode=='basic' else ambiguous)()
 report={'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'system_registry_accessed':False}
 if a.output:pathlib.Path(a.output).write_text(json.dumps(report,indent=2))
 print('Summary:',report['passed'],'passed,',report['failed'],'failed')
 sys.exit(bool(report['failed']))
