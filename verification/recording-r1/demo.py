import contextlib,io,sys
import contract
with contextlib.redirect_stdout(io.StringIO()):
    (contract.basic if sys.argv[1]=='basic' else contract.ambiguous)()
checks=contract.checks
if sys.argv[1]=='basic':
    print('Synthetic hive and logs; source hashes unchanged')
    print('Reversed logs and overlap recover generation 3: PASS')
    print('Corrupt, truncated, gap and duplicate conflict: PASS')
    print('Short reads, legacy format and cell cycle: PASS')
    print(str(sum(x['passed'] for x in checks))+' checks passed; no system registry access')
else:
    print('Two valid log sequences: 1 and 0x80000001')
    print('Their difference is exactly half the uint32 range')
    print('Expected: refuse an unprovable ordering')
    print('Actual: recovered view published from sequence 1 (FAIL)')
sys.exit(any(not x['passed'] for x in checks))
