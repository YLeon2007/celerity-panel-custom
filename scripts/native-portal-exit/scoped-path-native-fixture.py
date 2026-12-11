"""Use native procfs and Xray RPCs with the fixture's modeled manager."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
from contextlib import ExitStack
from typing import Any

source = Path(__file__).resolve().parents[2] / 'src/services/rebuildOrdinaryScopedPathNative.py'
namespace: dict[str, Any] = {'__name__': 'scoped_path_observer_fixture'}
exec(compile(source.read_bytes(), str(source), 'exec'), namespace)
xray, helper, mode = sys.argv[1:]
assert os.environ['C3_CUTOVER_PARENT_NETNS'] != os.readlink('/proc/self/ns/net')
wire = json.load(sys.stdin)
processes = wire.pop('processes')
profiles = {profile: (profile, row['file']) for profile, row in processes.items()}


def unit(profile):
    row = processes[profile]
    if row['pid'] is None:
        return {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead',
                'MainPID': '0', 'InvocationID': '', 'ExecStart': ''}
    ticks = namespace['proc_stat'](row['pid'])[19].decode()
    invocation = hashlib.sha256(f"{row['pid']}:{ticks}".encode()).hexdigest()[:32]
    return {'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'MainPID': str(row['pid']), 'InvocationID': invocation,
            'ExecStart': f"{{ path={xray} ; argv[]={xray} run -config {row['file']} ; }}"}


with ExitStack() as stack:
    proof_fd = None
    if mode == 'rpc':
        proof = Path(helper).read_bytes()
        # The product ships a prebuilt .xz; the caller compresses once per run.
        packed = Path(os.environ['C3_SCOPED_RPC_XZ']).read_bytes()
        proof_fd = namespace['receive_proof'](stack, io.BytesIO(packed), len(packed), len(proof), hashlib.sha256(proof).hexdigest())
    result = namespace['observe'](wire, proof_fd, profiles=profiles, xray=xray, unit_reader=unit)
del result['flock']
print(json.dumps(result, separators=(',', ':')))
