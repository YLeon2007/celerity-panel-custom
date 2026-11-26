#!/usr/bin/python3 -I
"""Strict process seam for the generated MAIN observer; never delegates."""
import json
import sys
from pathlib import Path

keys = ('ActiveState', 'SubState', 'MainPID', 'InvocationID', 'Job', 'ExecStart', 'NeedDaemonReload')
name = sys.argv[-1]
assert name in ('xray.service', 'cc-agent.service')
assert sys.argv[1:] == ['show', '--all', *['-p' + key for key in keys], '--', name]
with open('/work/manager.calls', 'a', encoding='ascii') as trace:
    trace.write(name + '\n')
info = json.loads(Path('/work/units.json').read_text(encoding='ascii'))[name]
for key in keys:
    print(f'{key}={info[key]}')
if name == 'xray.service' and Path('/work/duplicate-property').exists():
    print(f'MainPID={info["MainPID"]}')
