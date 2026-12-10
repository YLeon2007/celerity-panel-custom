'use strict';
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const test = require('node:test');
const { createOrdinaryScopedPathNative } = require('../rebuildOrdinaryScopedPathNative');
const { nativeDetailForError } = require('../rebuildOrdinaryScopedNativeDiagnostics');

const nodeId = '0'.repeat(24);
const request = { nodeId, phase: 'prepared', binding: 'a'.repeat(64), checks: { nodeId, apiPort: 61000, listeners: [] },
    pins: { main: { sha256: 'b'.repeat(64), generation: '1:2:3' }, bridge: { sha256: 'c'.repeat(64), generation: '4:5:6' } } };

test('unavailable connection refuses before executing the observer', async () => {
    const transport = { verifyMainConnection: async () => false, observeOrdinaryScopedPath: async () => assert.fail('dispatched') };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
});

test('successful observation requires a closing connection check', async () => {
    let calls = 0;
    const transport = { verifyMainConnection: async () => ++calls === 1, observeOrdinaryScopedPath: async () => ({
        code: 0, stderr: '', stdout: JSON.stringify({ binding: request.binding, pins: request.pins, main: {}, bridge: {}, listeners: [] }),
    }) };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
    assert.equal(calls, 2);
});

test('the native systemd diagnosis is bound to the observed node and never includes unit output', async () => {
    const python = String.raw`
import os, shlex, subprocess, sys
from unittest.mock import patch
command = shlex.split(sys.stdin.read())
assert len(command) == 14
sys.argv = ['observer', command[13]]
with patch.object(os, 'geteuid', return_value=0), patch.object(subprocess, 'run', side_effect=ValueError('private unit response')):
    exec(command[12], {'__name__': '__main__'})
`;
    const transport = { verifyMainConnection: async () => true, async observeOrdinaryScopedPath(command) {
        const result = spawnSync('/usr/bin/python3', ['-IB', '-c', python], { encoding: 'utf8', input: command, timeout: 5000 });
        assert.ifError(result.error);
        assert.deepEqual([result.status, result.stdout, result.stderr], [70, 'path-systemd\n', '']);
        return { code: result.status, stdout: result.stdout, stderr: result.stderr };
    } };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), error => {
        assert.equal(error.code, 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED');
        assert.deepEqual(nativeDetailForError(error), { code: 'PATH_SYSTEMD', nodeId });
        return true;
    });
});

test('the host observer parses complete systemctl output and refuses duplicate or missing properties', () => {
    const source = join(__dirname, '../rebuildOrdinaryScopedPathNative.py');
    const python = String.raw`
import runpy
import subprocess
import sys
from unittest.mock import patch

unit = runpy.run_path(sys.argv[1])['unit']
rows = [b'LoadState=loaded', b'ActiveState=active', b'SubState=running',
        b'MainPID=42', b'InvocationID=' + b'a' * 32, b'Job=0',
        b'ExecStart={ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run ; }',
        b'NeedDaemonReload=no']

def observe(lines, name='xray.service', rc=0):
    reply = subprocess.CompletedProcess([], rc, b'\n'.join(lines) + b'\n', b'')
    with patch.object(subprocess, 'run', return_value=reply) as command:
        result = unit(name)
    assert command.call_args.args[0][-2:] == ['--', name]
    return result

assert observe(rows) == dict(line.decode().split('=', 1) for line in rows)
for malformed in (rows + [b'MainPID=99'], rows[:-1]):
    try:
        observe(malformed)
    except AssertionError:
        continue
    raise AssertionError('accepted a duplicate or missing property')

missing = [b'LoadState=not-found', b'ActiveState=inactive', b'SubState=dead',
           b'MainPID=0', b'InvocationID=', b'Job=', b'NeedDaemonReload=no']
for code in (0, 1):
    absent = observe(missing, 'xray-bridge.service', code)
    assert absent['LoadState'] == 'not-found' and absent['ExecStart'] == ''
for report, code in ((rows, 1), (missing, 2)):
    try:
        observe(report, rc=code)
    except AssertionError:
        continue
    raise AssertionError('accepted a failed systemctl query')
`;
    const result = spawnSync('/usr/bin/python3', ['-IB', '-c', python, source], { encoding: 'utf8', timeout: 5000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
});
