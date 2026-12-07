"""Run the shipping observer command against real files with an in-process unit fixture."""
import json
import os
from pathlib import Path
import shlex
import sys
import time
from typing import Any

root, env, mode = sys.argv[1:]
argv = shlex.split(sys.stdin.read())
assert argv[:12] == ['exec', '/usr/bin/timeout', '-k', '1s', '10s', '/usr/bin/env', '-i', 'LC_ALL=C',
                     '/usr/bin/python3', '-I', '-B', '-c']
assert len(argv) == 14
ns: dict[str, Any] = {'__name__': 'fixture'}
exec(argv[12], ns)
ns['ROOT'] = Path(root)
ns['OWNER'] = os.geteuid()
env = {key.encode(): value for key, value in json.loads(env).items()}


def observe(profile, opening):
    assert profile in ns['PROFILES'] and len(opening) == 2 and len(opening[0]) == 64
    birth = time.time_ns()
    pin, raw = ns['select_asset'](env, birth)
    if mode == 'replaced':
        file = Path(root + pin[0])
        replacement = file.with_suffix('.new')
        replacement.write_bytes(raw)
        replacement.chmod(0o644)
        replacement.replace(file)
    assert ns['select_asset'](env, birth)[0] == pin
    return pin, raw


ns['observe'] = observe
sys.argv = ['observer', argv[13]]
try:
    ns['main']()
except Exception:
    sys.exit(70)
