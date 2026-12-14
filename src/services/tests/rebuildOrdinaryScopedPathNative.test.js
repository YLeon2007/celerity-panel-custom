'use strict';
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { chmodSync, cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
    renameSync, rmSync, statSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');
const { createOrdinaryScopedPathNative } = require('../rebuildOrdinaryScopedPathNative');
const { nativeDetailForError } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { projectNativeTransitRefusal } = require('../rebuildOrdinaryScopedRefusals');
const { markExecFailure } = require('../sshExecFailure');

const nodeId = '0'.repeat(24);
const request = { nodeId, phase: 'prepared', binding: 'a'.repeat(64), checks: { nodeId, apiPort: 61000, listeners: [] },
    pins: { main: { sha256: 'b'.repeat(64), generation: '1:2:3' }, bridge: { sha256: 'c'.repeat(64), generation: '4:5:6' } } };

test('unavailable connection refuses before executing the observer', async () => {
    const transport = { verifyMainConnection: async () => false, observeOrdinaryScopedPath: async () => assert.fail('dispatched') };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
});

test('the lzma preflight refusal stops before proof transfer', async () => {
    let calls = 0;
    const transport = { verifyMainConnection: async () => true, async observeOrdinaryScopedPath(command, stdin, timeout) {
        calls++;
        assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 10s .*import lzma/s);
        assert.equal(stdin, undefined);
        assert.equal(timeout, undefined);
        return { code: 70, stdout: 'path-proof-xz\n', stderr: '' };
    } };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.testMain({ ...request, runtime: {}, checks: { ...request.checks, routes: [], named: [] } }), error => {
        assert.deepEqual(nativeDetailForError(error), { code: 'PATH_REPLY:path-proof-xz', nodeId });
        return true;
    });
    assert.equal(calls, 1);
});

test('rpc uploads the exact xz proof once across three successful route observations', async t => {
    const directory = mkdtempSync(join(tmpdir(), 'scoped-path-proof-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const services = join(directory, 'src/services');
    const runtimeDir = join(directory, 'run');
    const cache = join(runtimeDir, 'celerity-rebuild-scoped-path');
    mkdirSync(runtimeDir, { mode: 0o700 });
    const sandbox = ['-Ur', '-m', '-n', '--propagation', 'private', '/bin/sh', '-ec',
        'mount --bind "$1/run" "$1/run"; mount -o remount,bind,noexec,nosuid,nodev "$1/run"; shift; exec "$@"', 'sh', directory];
    const probe = spawnSync('unshare', [...sandbox, '/usr/bin/true'], { encoding: 'utf8', timeout: 5000 });
    if (probe.error?.code === 'ENOENT' || probe.status !== 0 && /not permitted|permission denied/i.test(probe.stderr ?? '')) {
        t.skip('requires a private noexec mount');
        return;
    }
    assert.ifError(probe.error);
    assert.equal(probe.status, 0, probe.stderr);
    mkdirSync(services, { recursive: true });
    mkdirSync(join(directory, 'libexec'));
    for (const file of ['rebuildOrdinaryScopedPathNative.js', 'rebuildOrdinaryScopedPathNative.py', 'rebuildOperationTiming.js',
        'rebuildMode.js', 'rebuildMainManagerChecks.js',
        'rebuildOrdinaryScopedNativeDiagnostics.js', 'rebuildOrdinaryScopedGeoReplyChecks.js', 'rebuildOrdinaryScopedUsersReplyChecks.js',
        'rebuildUnreachableBridgeReplyChecks.js', 'rebuildMainReconcileChecks.js', 'rebuildSshLimits.js', 'sshExecFailure.js']) {
        cpSync(join(__dirname, '..', file), join(services, file));
    }
    const [arch, uname] = { x64: ['amd64', 'x86_64'], arm64: ['arm64', 'aarch64'] }[process.arch];
    const proof = Buffer.alloc(2 << 20);
    readFileSync('/usr/bin/printf').copy(proof);
    const packed = spawnSync('/usr/bin/python3', ['-IB', '-c', 'import lzma,sys; sys.stdout.buffer.write(lzma.compress(sys.stdin.buffer.read()))'],
        { input: proof, timeout: 5000 });
    assert.ifError(packed.error);
    assert.equal(packed.status, 0);
    const artifact = join(directory, `libexec/rebuild-scoped-path-proof-linux-${arch}`);
    writeFileSync(artifact, proof);
    writeFileSync(`${artifact}.xz`, packed.stdout);
    const digest = createHash('sha256').update(proof).digest('hex');
    const cacheProof = join(cache, digest);
    const flock = [42, '123', '4', '56', 13, '9'];
    const script = String.raw`
import fcntl, hashlib, os, shlex, sys
root = sys.argv[3]
assert os.statvfs(root + '/run').f_flag & os.ST_NOEXEC
command = shlex.split(sys.argv[1])
fault = sys.argv[2]
sys.argv = ['observer', *command[13:]]
namespace = {'__name__': 'fixture'}
exec(command[12], namespace)
namespace['CACHE_ROOT'] = root
flock = [42, '123', '4', '56', 13, '9']
namespace['lock_owner'] = lambda: flock
if fault == 'lose-lock-before-upload' and sys.argv[2] != '0':
    owners = iter([flock, [43, *flock[1:]]])
    namespace['lock_owner'] = lambda: next(owners)
def observe(request, fd, **kwargs):
    if fd is None:
        return {'binding': request['binding'], 'pins': request['pins'], 'flock': None}
    assert hashlib.sha256(os.pread(fd, int(sys.argv[3]), 0)).hexdigest() == sys.argv[4]
    assert os.fstat(fd).st_mode & 0o777 == 0o500
    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == 15
    # Run the shipping fd-exec path with a local ELF standing in for the gRPC helper.
    assert namespace['prove'](fd, request, lambda _: None) == request['apiPort']
    if fault == 'rename-dir':
        cache = root + '/run/' + namespace['CACHE']
        os.rename(cache, cache + '.old')
        os.mkdir(cache, 0o700)
    if fault == 'rename-file':
        target = root + '/run/' + namespace['CACHE'] + '/' + sys.argv[4]
        os.rename(target, target + '.old')
        with open(target, 'wb') as stream:
            stream.write(os.pread(fd, int(sys.argv[3]), 0))
        os.chmod(target, 0o400)
    if fault == 'lose-lock':
        namespace['lock_owner'] = lambda: [43, *flock[1:]]
    return {'binding': request['binding'], 'flock': flock if request['held'] else None}
namespace['observe'] = observe
namespace['run']()
`;
    const execute = (command, input, fault = '') => {
        const result = spawnSync('unshare', [...sandbox, '/usr/bin/python3', '-IB', '-c', script, command, fault, directory],
            { input, encoding: 'utf8', timeout: 5000 });
        assert.ifError(result.error);
        return { code: result.status, stdout: result.stdout, stderr: result.stderr };
    };
    const refused = { code: 70, stdout: 'path-proof-xz\n', stderr: '' };
    let archReads = 0, cacheReads = 0, proofReads = 0;
    let fault = '', tamperMiss = false;
    const transport = { verifyMainConnection: async () => true, async observeOrdinaryScopedPath(command, stdin, timeout) {
        if (stdin === undefined) {
            if (!command.includes('print(os.uname().machine)')) return execute(command, stdin);
            archReads++;
            assert.equal(timeout, undefined);
            return { code: 0, stdout: `${uname}\n`, stderr: '' };
        }
        assert.equal(timeout, 30000);
        assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 30s /);
        if (stdin.equals(Buffer.from(`${digest}\n`))) {
            cacheReads++;
            assert.ok(command.endsWith(` 0 ${proof.length} ${digest}`));
            if (cacheReads === 1) {
                assert.deepEqual(execute(command, stdin.subarray(0, -1)), refused);
                assert.deepEqual(execute(command, Buffer.concat([stdin, stdin])), refused);
            }
            const result = execute(command, stdin, fault);
            if (tamperMiss) {
                const receipt = JSON.parse(result.stdout);
                assert.equal(receipt.proofCache, 'miss');
                return { ...result, stdout: JSON.stringify({ ...receipt, flock: [43, ...flock.slice(1)] }) };
            }
            return result;
        }
        proofReads++;
        const suffix = ` ${stdin.length} ${proof.length} ${digest}`;
        assert.ok(command.endsWith(suffix));
        assert.deepEqual(stdin, packed.stdout);
        if (proofReads === 1) {
            const head = command.slice(0, -suffix.length);
            assert.deepEqual(execute(head + ` ${stdin.length} ${proof.length} ${'0'.repeat(64)}`, stdin), refused);
            assert.deepEqual(execute(head + ` ${stdin.length} ${proof.length - 1} ${digest}`, stdin), refused);
            assert.deepEqual(execute(command, stdin.subarray(0, -1)), refused);
            const concatenated = Buffer.concat([stdin, stdin]);
            assert.deepEqual(execute(command, concatenated), refused);
            assert.deepEqual(execute(head + ` ${concatenated.length} ${proof.length} ${digest}`, concatenated), refused);
            assert.equal(existsSync(cache), false);
        }
        return execute(command, stdin, fault);
    } };
    const { createOrdinaryScopedPathNative: create } = require(join(services, 'rebuildOrdinaryScopedPathNative.js'));
    const { nativeDetailForError: detail } = require(join(services, 'rebuildOrdinaryScopedNativeDiagnostics.js'));
    const native = held => create({ transports: new Map([[nodeId, transport]]), touched: new Set(held ? [nodeId] : []), verify: async () => true });
    const rpc = { ...request, runtime: {}, checks: { ...request.checks, routes: [], named: [] } };
    assert.deepEqual(await native(false).readHost(request), { binding: request.binding, pins: request.pins });
    assert.equal(existsSync(cache), false);
    for (const phase of ['prepared', 'cutover', 'final']) {
        assert.deepEqual(await native(phase !== 'prepared').testMain({ ...rpc, phase }), { binding: request.binding });
    }
    assert.equal(archReads, 3);
    assert.equal(cacheReads, 3);
    assert.equal(proofReads, 1);
    assert.deepEqual(readdirSync(cache), [digest]);
    assert.equal(statSync(cache).mode & 0o777, 0o700);
    assert.equal(statSync(cacheProof).mode & 0o777, 0o400);
    assert.deepEqual(readFileSync(cacheProof), proof);

    chmodSync(cacheProof, 0o600);
    const corrupted = Buffer.from(proof);
    corrupted[corrupted.length - 1] ^= 1;
    writeFileSync(cacheProof, corrupted);
    chmodSync(cacheProof, 0o400);
    const corruptInode = statSync(cacheProof).ino;
    assert.deepEqual(await native(true).testMain(rpc), { binding: request.binding });
    assert.equal(proofReads, 2);
    assert.deepEqual(readFileSync(cacheProof), proof);
    assert.notEqual(statSync(cacheProof).ino, corruptInode);

    const reject = (observer, code = 'PATH_REPLY:path-proof-xz') => assert.rejects(observer.testMain(rpc), error => {
        assert.deepEqual(detail(error), { code, nodeId });
        return true;
    });
    const retained = native(true);
    await retained.testMain(rpc);
    rmSync(cacheProof);
    tamperMiss = true;
    await reject(retained, 'PATH_FLOCK');
    tamperMiss = false;
    assert.equal(proofReads, 2);
    assert.equal(existsSync(cacheProof), false);
    await native(true).testMain(rpc);
    assert.equal(proofReads, 3);

    fault = 'lose-lock';
    await reject(native(true), 'PATH_REPLY:path-lock');
    fault = 'rename-file';
    await reject(native(true));
    rmSync(`${cacheProof}.old`);
    chmodSync(cache, 0o770);
    await reject(native(false));
    chmodSync(cache, 0o700);
    const other = join(runtimeDir, 'unrelated');
    renameSync(cacheProof, other);
    for (const alias of [symlinkSync, linkSync]) {
        alias(other, cacheProof);
        await reject(native(false));
        rmSync(cacheProof);
    }
    renameSync(other, cacheProof);
    fault = 'rename-dir';
    await reject(native(true));
    rmSync(cache, { recursive: true });
    symlinkSync(`${cache}.old`, cache);
    fault = '';
    await reject(native(false));
    assert.deepEqual(readFileSync(join(`${cache}.old`, digest)), proof);
    assert.equal(proofReads, 3);

    rmSync(cache);
    fault = 'lose-lock-before-upload';
    await reject(native(true), 'PATH_REPLY:path-lock');
    assert.equal(proofReads, 4);
    assert.equal(existsSync(cache), false);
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

test('the shipped observer identifies lock and executable pin refusals without reporting the underlying exception', async () => {
    const python = String.raw`
import os, shlex, sys
from unittest.mock import patch
command = shlex.split(sys.stdin.read())
sys.argv = ['observer', command[13]]
namespace = {'__name__': 'fixture'}
exec(command[12], namespace)
def fail(*args, **kwargs):
    raise ValueError('private diagnostic')
if namespace['decode'](__import__('base64').b64decode(sys.argv[1]))['held']:
    namespace['lock_owner'] = fail
else:
    namespace['checked_unit'] = lambda *args: {}
    namespace['file_pin'] = fail
with patch.object(os, 'geteuid', return_value=0):
    namespace['run']()
`;
    for (const [held, phase] of [[true, 'path-lock'], [false, 'path-xray-pin']]) {
        const transport = { verifyMainConnection: async () => true, async observeOrdinaryScopedPath(command) {
            const result = spawnSync('/usr/bin/python3', ['-IB', '-c', python], { encoding: 'utf8', input: command, timeout: 5000 });
            assert.ifError(result.error);
            assert.deepEqual([result.status, result.stdout, result.stderr], [70, `${phase}\n`, '']);
            return { code: result.status, stdout: result.stdout, stderr: result.stderr };
        } };
        const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]),
            touched: new Set(held ? [nodeId] : []), verify: async () => true });
        await assert.rejects(native.readHost(request), error => {
            const detail = { code: `PATH_REPLY:${phase}`, nodeId };
            const code = 'REBUILD_ORDINARY_SCOPED_NATIVE_READINESS';
            assert.deepEqual(nativeDetailForError(error), detail);
            assert.deepEqual(projectNativeTransitRefusal({ code, detail }), { code, detail });
            return true;
        });
    }
});

test('remote text cannot invent a path check or append to an allowlisted line', async () => {
    for (const stdout of ['path-private\n', 'path-lock\nprivate\n', 'path-lock\r\n']) {
        const transport = { verifyMainConnection: async () => true, observeOrdinaryScopedPath: async () => ({ code: 70, stdout, stderr: '' }) };
        const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
        await assert.rejects(native.readHost(request), error => {
            assert.deepEqual(nativeDetailForError(error), { code: 'PATH_REPLY', nodeId });
            return true;
        });
    }
});

test('PATH_EXEC projects only bounded numeric exit status or the SSH failure class', async () => {
    for (const [observeOrdinaryScopedPath, reason] of [
        [async () => { throw markExecFailure(new Error('private host'), 'timeout'); }, 'timeout'],
        [async () => { throw markExecFailure(new Error('private output'), 'output-limit'); }, 'output-limit'],
        [async () => ({ code: 124, stdout: 'private output', stderr: 'private host' }), 'exit:124'],
        [async () => ({ code: 256, stdout: '', stderr: '' }), 'ssh'],
        [async () => { throw Object.assign(new Error('private hostname'), { code: 'ETIMEDOUT', reason: 'timeout' }); }, 'ssh'],
    ]) {
        const transport = { verifyMainConnection: async () => true, observeOrdinaryScopedPath };
        const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]),
            touched: new Set(), verify: async () => true });
        await assert.rejects(native.readHost(request), error => {
            const detail = { code: 'PATH_EXEC', nodeId, reason, stage: 'host' };
            const code = 'REBUILD_ORDINARY_SCOPED_NATIVE_READINESS';
            assert.deepEqual(nativeDetailForError(error), detail);
            assert.deepEqual(projectNativeTransitRefusal({ code, detail: { ...detail, message: 'private' } }), { code, detail });
            for (const invalid of [{ reason: 'exit:256' }, { stage: 'private' }, { reason: 'exit:124\n' }]) {
                assert.deepEqual(projectNativeTransitRefusal({ code, detail: { ...detail, ...invalid } }),
                    { code, detail: { code: 'PATH_EXEC', nodeId } });
            }
            return true;
        });
    }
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
