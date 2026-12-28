'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { EventEmitter } = require('node:events');
const test = require('node:test');

// Run the real transport, admission and held channel without loading panel
// credentials or opening the on-disk logger. Only the SSH dial is synthetic.
require.cache[require.resolve('../../utils/logger')] = { exports: { debug() {}, info() {}, warn() {}, error() {} } };
require.cache[require.resolve('../cryptoService')] = { exports: { decryptSafe: value => value } };
const NodeSSH = require('../nodeSSH');
const pool = require('../sshPoolService');
const { createOperationTiming, withOperationTiming } = require('../rebuildOperationTiming');
const { captureRelayBinding, relayListKey } = require('../rebuildRelayAuthorization');
const fs = require('node:fs');
const read = fs.readFileSync;
let proofBytes = Buffer.alloc(80);
proofBytes.writeUInt16LE(62, 18);
fs.readFileSync = (file, ...args) => typeof file === 'string' && file.endsWith('/libexec/rebuild-main-proof-linux-amd64')
    ? proofBytes : read(file, ...args);
const { createBoundRelayTransport, createMainApplyTransport, createTransport } = require('../rebuildTransport');
fs.readFileSync = read;

test.after(() => pool.closeAll());

const MACHINE = 'a'.repeat(32);
const ATTEST = '/usr/bin/head -c 34 /etc/machine-id';
const ARCH = '/usr/bin/uname -m';
const MAIN = 'fixture bundled MAIN receiver';
const PREAMBLE = 'fixture binary preamble';
const bootstrap = machineId => ({ machineId, managed: ['fixture-tag'], direct: null, routes: [] });
const rollbackSteps = [{ stepId: 'step-1', currentSha256: 'a'.repeat(64), targetSha256: 'b'.repeat(64) }];
const directModule = require.resolve('../rebuildRelayDirect');
let lastBootstrap;
require.cache[directModule] = { exports: { bundledMainReceiverCommand(options, proof) {
    lastBootstrap = options;
    assert.deepEqual(options, { ...bootstrap(options.machineId), ...(options.rollbackOnly && { rollbackOnly: true, rollbackSteps }),
        ...(options.scopedStop && { scopedStop: options.scopedStop }), ...(options.previewOnly && { previewOnly: true }),
        ...(options.restartTiming && { restartTiming: true }) });
    assert.equal(proof, proofBytes);
    return { command: MAIN, preamble: Buffer.from(PREAMBLE) };
}, bundledMainFingerprintCommand: () => 'fixture fingerprint' } };
const NOT_ATTESTED = 'REBUILD_L2TP_TRANSPORT_NOT_ATTESTED';
const OWNER = 'REBUILD_MAIN_AUTHORITY_UNPROVED';
const USED = 'REBUILD_MAIN_WINDOW_USED';
const fails = (promise, code) => assert.rejects(promise, { code });

function fixture(t, { machine = MACHINE, deferOpen = false, factory = createBoundRelayTransport } = {}) {
    const binding = { nodeId: '1'.repeat(24), host: '192.0.2.10', port: 2222, username: 'root',
        machineId: MACHINE, sshHostKeySha256: '2'.repeat(64) };
    const node = { _id: binding.nodeId, ip: binding.host, ssh: { port: binding.port, username: binding.username } };
    const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', [relayListKey]: JSON.stringify([binding]) };
    const fence = captureRelayBinding(env, node._id, node);
    const calls = [], writes = [], checks = [];
    const state = { owner: true, frame: true, lock: undefined };
    let dials = 0, eof = 0, closes = 0;
    const opening = withResolversForTest();
    const socket = Object.assign(new EventEmitter(), { destroy() {
        if (this.destroyed) return;
        this.destroyed = this.closed = true;
        this.emit('close');
    } });
    const client = Object.assign(new EventEmitter(), { _sock: socket, end() {} });
    const wire = Object.assign(new EventEmitter(), {
        stderr: new EventEmitter(),
        write(bytes, done) {
            if (state.capturePreamble && !state.preamble) {
                state.preamble = state.capturePreamble(bytes);
                done();
                return true;
            }
            writes.push(String(bytes));
            done();
            if (String(bytes) !== PREAMBLE) this.emit('data', Buffer.from(state.scopedReply ?? '{"ok":true}\n'));
            return true;
        },
        end(done) {
            eof++;
            done();
            if (state.attestExit) this.emit('exit', 0);
            this.emit('end');
            this.stderr.emit('end');
            this.emit('close', 0);
        },
        close() { closes++; },
    });
    client.exec = (command, cb) => {
        calls.push(command);
        if (command === ATTEST || command === ARCH) {
            const ch = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
            cb(null, ch);
            ch.emit('data', Buffer.from(command === ARCH ? 'x86_64\n' : `${machine}\n`));
            ch.stderr.emit('end');
            ch.emit('close', 0);
            return;
        }
        if (state.capturePreamble) assert.match(command, /^exec \/usr\/bin\/env -i LC_ALL=C \/usr\/bin\/python3 /);
        else assert.equal(command, MAIN);
        opening.resolve(() => cb(null, wire));
        if (!deferOpen) cb(null, wire);
    };
    t.mock.method(NodeSSH.prototype, '_openDirectClient', async function () {
        dials++;
        assert.equal(this.usePool, false);
        assert.equal(this.node.ip, binding.host);
        assert.equal(this.node.ssh.port, binding.port);
        assert.equal(this.node.ssh.username, binding.username);
        return client;
    });
    t.mock.method(NodeSSH.prototype, 'connect', () => assert.fail('ordinary SSH connect'));
    t.mock.method(NodeSSH.prototype, 'connectDirect', () => assert.fail('retrying SSH connect'));
    t.mock.method(pool, 'exec', () => assert.fail('pooled SSH exec'));
    const transport = factory(node, fence, () => { checks.push('lock'); return state.lock; }, undefined, () => {
        checks.push('binding');
        if (state.binding === false) return false;
        return fence.check();
    });
    t.after(() => transport.close());
    const options = { timeout: 2000, maxFrameBytes: 64, bootstrap: bootstrap(MACHINE),
        verifyOwner: () => { checks.push('owner'); return state.owner; },
        verifyBeforeFrame: () => {
            checks.push('frame');
            return typeof state.frame === 'function' ? state.frame() : state.frame;
        } };
    return { transport, options, state, calls, writes, checks, socket, client, opening,
        drift: () => { env[relayListKey] = JSON.stringify([{ ...binding, machineId: 'b'.repeat(32) }]); },
        counts: () => ({ dials, eof, closes }) };
}

test('timed MAIN restart uses host durations and keeps the received business envelope and raw request verifier', async t => {
    const f = fixture(t);
    const timing = createOperationTiming();
    f.state.attestExit = true;
    let verified;
    f.state.scopedReply = '{"ok":true,"value":{"fixture":true},"restartTiming":{"restartMs":21,"readinessMs":35}}\n';
    await withOperationTiming({ timing }, async () => {
        await f.transport.attest();
        const wire = await f.transport.openOrdinaryScopedMainWindow({ ...f.options, maxFrameBytes: 1024, attestExit: true,
            bootstrap: { ...f.options.bootstrap, scopedStop: {} }, verifyBeforeFrame(encoded) {
            verified = encoded; return true;
        } });
        assert.equal(lastBootstrap.restartTiming, true);
        assert.deepEqual(await wire.request({ action: 'restart' }), { ok: true, value: { fixture: true } });
        assert.equal(verified, '{"action":"restart"}');
        f.state.scopedReply = '{"ok":true,"value":null}\n';
        assert.deepEqual(await wire.request({ action: 'restart' }), { ok: true, value: null });
        await wire.finish();
    });
    const samples = timing.finish().filter(event => event.type === 'timing');
    assert.deepEqual(samples.map(({ metric, durationMs, incomplete }) => [metric, incomplete ? null : durationMs, incomplete]), [
        ['xray-restart', 21, undefined], ['xray-readiness', 35, undefined], ['xray-restart-rpc', null, true],
    ]);
    assert.equal(f.calls.filter(command => command === ATTEST).length, 1);
});

test('only an attested bound transport opens the fixed receiver; held frames and EOF join on that wire', async t => {
    const f = fixture(t);
    const plain = createTransport({}, class {});
    assert.equal(plain.openMainWindow, undefined);
    await fails(f.transport.openMainWindow(f.options), NOT_ATTESTED);
    assert.deepEqual(f.calls, []);
    await f.transport.attest();
    assert.deepEqual(f.calls, [ATTEST]);
    f.checks.length = 0;
    await fails(f.transport.openMainWindow({ ...f.options, timeout: Infinity }), 'SSH_HELD_OPTIONS');
    assert.deepEqual(f.checks, []);
    assert.deepEqual(f.calls, [ATTEST]);
    const held = await f.transport.openMainWindow({ ...f.options, command: '/ignored', args: ['ignored'], stdin: 'ignored' });
    assert.deepEqual(f.checks, ['owner', 'lock', 'binding', 'owner', 'lock', 'binding']);
    assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
    assert.deepEqual(f.writes, [PREAMBLE]);
    assert.deepEqual(await held.request({ action: 'read' }), { ok: true });
    assert.deepEqual(f.checks, ['owner', 'lock', 'binding', 'owner', 'lock', 'binding', 'owner', 'frame', 'lock', 'binding']);
    await fails(f.transport.openMainWindow(f.options), USED);
    await held.finish();
    await fails(held.request({ action: 'read' }), 'SSH_HELD_REVOKED');
    await fails(f.transport.openMainWindow(f.options), USED);
    assert.deepEqual(f.writes, [PREAMBLE, '{"action":"read"}\n']);
    assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
    assert.deepEqual(f.counts(), { dials: 1, eof: 1, closes: 0 });
});

test('read-only scoped MAIN uses the original socket and requires hold, release and attested exit', async t => {
    const priorEnv = process.env;
    process.env = { ...priorEnv, NODE_ENV: 'production' };
    delete process.env.C3_REBUILD_CHAIN_APPLY;
    t.after(() => { process.env = priorEnv; });
    for (const mode of ['success', 'hold refused', 'missing exit']) await t.test(mode, async t => {
        const f = fixture(t);
        f.state.scopedReply = mode === 'hold refused' ? '{"ok":false,"reason":"REBUILD_MAIN_FLOCK"}\n' : '{"ok":true,"value":null}\n';
        f.state.attestExit = mode === 'success';
        await f.transport.attest();
        const options = { ...f.options, bootstrap: { ...f.options.bootstrap, scopedStop: {} } };
        const opening = f.transport.openOrdinaryScopedReadWindow(options);
        if (mode === 'hold refused') {
            await fails(opening, OWNER);
            assert.deepEqual(f.writes, [PREAMBLE, '{"action":"hold"}\n']);
            assert.equal(f.socket.destroyed, true);
            return;
        }
        const window = await opening;
        assert.deepEqual(lastBootstrap, { ...options.bootstrap, previewOnly: true });
        assert.equal(Object.hasOwn(options.bootstrap, 'previewOnly'), false);
        assert.deepEqual(Object.keys(window), ['release']);
        assert.deepEqual(f.writes, [PREAMBLE, '{"action":"hold"}\n']);
        if (mode === 'success') await window.release();
        else await fails(window.release(), 'SSH_HELD_PROTOCOL');
        await fails(window.release(), USED);
        assert.deepEqual(f.writes, [PREAMBLE, '{"action":"hold"}\n', '{"action":"release"}\n']);
        assert.equal(f.counts().dials, 1);
    });
});

test('scoped preview only projects typed hold refusals from the original receiver', async t => {
    const prior = process.env;
    process.env = { ...prior, NODE_ENV: 'production' };
    delete process.env.C3_REBUILD_CHAIN_APPLY;
    t.after(() => { process.env = prior; });
    const diagnostics = require('../rebuildOrdinaryScopedNativeDiagnostics');
    const checks = ['cc-agent.service:UnitFile', 'xray.service:Requires'];
    for (const [name, extra, expected] of [
        ['layout', { checks }, { check: checks[0], checks }],
        ['config', { checkId: 'agent-config' }, { check: 'agent-config' }],
        ['baseline', { reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId: 'runtime-proof-route' },
            { checkId: 'runtime-proof-route' }],
        ['baseline unlisted', { reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId: 'private' }],
        ['baseline extra', { reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId: 'runtime-proof-route', raw: 'private' }],
        ['mixed', { checks: [...checks, 'secret'] }],
        ['ambiguous', { checks, checkId: 'agent-config' }],
        ['wrong reason', { reason: 'REBUILD_MAIN_LOCK_UNPROVED', checks }],
        ['extra', { checks, message: 'secret' }],
        ['wrong check', { checkId: 'secret' }],
    ]) await t.test(name, async t => {
        const f = fixture(t);
        f.state.scopedReply = JSON.stringify({ ok: false, reason: OWNER, ...extra }) + '\n';
        await f.transport.attest();
        const options = { ...f.options, maxFrameBytes: 1024, bootstrap: { ...f.options.bootstrap, scopedStop: {} } };
        await assert.rejects(f.transport.openOrdinaryScopedReadWindow(options), error => {
            assert.equal(error.code, OWNER);
            assert.deepEqual(diagnostics.holdDetailForError(error), expected);
            return true;
        });
        assert.deepEqual(f.writes, [PREAMBLE, '{"action":"hold"}\n']);
        assert.equal(f.socket.destroyed, true);
    });
});

test('scoped MAIN reports a denied transport binding on the exact unsent frame', async t => {
    const f = fixture(t);
    const frame = { action: 'publish', beforeSha256: 'a'.repeat(64), desiredSha256: 'b'.repeat(64) };
    const encoded = JSON.stringify(frame), checks = [];
    await f.transport.attest();
    const held = await f.transport.openOrdinaryScopedMainWindow({ ...f.options, maxFrameBytes: 256, attestExit: true,
        bootstrap: { ...f.options.bootstrap, scopedStop: {} },
        verifyBeforeFrame(value) { assert.equal(value, encoded); return true; },
        noteFrameCheckFailure(value, check) { checks.push([value, check]); },
    });
    f.state.binding = false;
    await fails(held.request(frame), 'SSH_HELD_VERIFY');
    await held.abortAndDrain();
    assert.deepEqual(checks, [[encoded, 'transport-binding']]);
    assert.deepEqual(f.writes, [PREAMBLE]);
    assert.equal(f.socket.closed, true);
});

test('rollback uses the original socket and requires its successful SSH exit status', async t => {
    for (const attestExit of [true, false]) await t.test(`exit event=${attestExit}`, async t => {
        const f = fixture(t);
        f.state.attestExit = attestExit;
        await f.transport.attest();
        const options = { ...f.options, maxFrameBytes: 1024, attestExit: true,
            bootstrap: { ...f.options.bootstrap, rollbackOnly: true, rollbackSteps } };
        await fails(f.transport.openMainWindow({ ...options, attestExit: false }), OWNER);
        await fails(f.transport.openMainWindow({ ...options, verifyCommittedRelease: () => true }), OWNER);
        await fails(f.transport.openMainWindow({ ...options, bootstrap: { ...options.bootstrap, direct: {} } }), OWNER);
        assert.deepEqual(f.calls, [ATTEST]);
        const held = await f.transport.openMainWindow(options);
        assert.deepEqual(await held.request({ action: 'release' }), { ok: true });
        if (attestExit) await held.finish();
        else await fails(held.finish(), 'SSH_HELD_PROTOCOL');
        assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
        assert.deepEqual(f.writes, [PREAMBLE, '{"action":"release"}\n']);
    });
});

test('failed machine attestation cannot launch MAIN', async t => {
    const f = fixture(t, { machine: 'b'.repeat(32) });
    await fails(f.transport.attest(), 'REBUILD_L2TP_MACHINE_ID_MISMATCH');
    await fails(f.transport.openMainWindow(f.options), NOT_ATTESTED);
    assert.deepEqual(f.calls, [ATTEST]);
    assert.equal(f.counts().dials, 1);
});

test('named MAIN proof crosses real transport and bundle gates up to 32 MiB only', async t => {
    const transportModule = require.resolve('../rebuildTransport');
    const savedTransport = require.cache[transportModule], savedDirect = require.cache[directModule], savedProof = proofBytes;
    delete require.cache[directModule];  // Use the real assembler and preamble checks.
    t.after(() => {
        require.cache[transportModule] = savedTransport;
        require.cache[directModule] = savedDirect;
        proofBytes = savedProof;
    });
    const ceiling = 32 * 1024 * 1024;
    const sha = data => createHash('sha256').update(data).digest('hex');
    for (const [size, machine, elf, refusal] of [
        [16912544, 62, true, null], [ceiling, 62, true, null], [ceiling + 1, 62, true, OWNER],
        [80, 183, true, OWNER], [80, 62, false, 'REBUILD_L2TP_REBUILD_MAIN_AUTHORITY_UNPROVED'],
    ]) await t.test(`proof bytes=${size}, machine=${machine}, ELF=${elf}`, async t => {
        proofBytes = Buffer.alloc(size);
        if (elf) Buffer.from([127, 69, 76, 70, 2, 1]).copy(proofBytes);
        proofBytes.writeUInt16LE(machine, 18);
        delete require.cache[transportModule];
        fs.readFileSync = (file, ...args) => typeof file === 'string' && file.endsWith('/libexec/rebuild-main-proof-linux-amd64')
            ? proofBytes : read(file, ...args);
        let factory;
        try { ({ createBoundRelayTransport: factory } = require(transportModule)); }
        finally { fs.readFileSync = read; }
        const f = fixture(t, { factory });
        const payload = require('../rebuildRelayDirectPayload.json');
        f.options.bootstrap.direct = {};
        f.state.capturePreamble = bytes => {
            assert.equal(bytes.length, payload.main.size + payload.directSize + size);
            assert.equal(sha(bytes.subarray(-size)), sha(proofBytes));
            return true;
        };
        await f.transport.attest();
        if (!refusal) {
            const held = await f.transport.openMainWindow(f.options);
            assert.equal(f.state.preamble, true);
            await held.finish();
            assert.equal(f.calls.length, 3);
        } else {
            await fails(f.transport.openMainWindow(f.options), refusal);
            assert.deepEqual(f.calls, [ATTEST, ARCH]);
            assert.equal(f.state.preamble, undefined);
        }
    });
});

test('MAIN open refuses nonaffirmative ownership, a lost lock and changed binding before exec', async t => {
    const cases = [
        ['missing verifier', f => { delete f.options.verifyOwner; }, OWNER],
        ['undefined owner', f => { f.state.owner = undefined; }, OWNER],
        ['truthy owner', f => { f.state.owner = 1; }, OWNER],
        ['false owner', f => { f.state.owner = false; }, OWNER],
        ['owner rejection', f => { f.options.verifyOwner = async () => { throw Error('fixture owner'); }; }, OWNER],
        ['lost lock', f => { f.state.lock = false; }, 'REBUILD_LOCK_LOST'],
        ['binding refusal', f => { f.state.binding = false; }, 'REBUILD_L2TP_BINDING_MISMATCH'],
        ['binding drift', f => f.drift(), 'REBUILD_L2TP_BINDING_MISMATCH'],
        ['binding drift during owner check', f => { f.options.verifyOwner = async () => { f.drift(); return true; }; },
            'REBUILD_L2TP_BINDING_MISMATCH'],
    ];
    for (const [name, change, code] of cases) await t.test(name, async t => {
        const f = fixture(t);
        await f.transport.attest();
        change(f);
        await fails(f.transport.openMainWindow(f.options), code);
        assert.deepEqual(f.calls, [ATTEST]);
        assert.deepEqual(f.writes, []);
        assert.equal(f.counts().dials, 1);
    });
});

test('only an exact committed release can use the release-only fence on the original SSH wire', async t => {
    for (const [label, frame, committed, owner, result] of [
        ['exact release', { action: 'release' }, true, false, null],
        ['precommit release', { action: 'release' }, undefined, false, 'SSH_HELD_VERIFY'],
        ['failed release proof', { action: 'release' }, false, true, 'SSH_HELD_VERIFY'],
        ['extra named field', { action: 'release', unexpected: true }, true, false, 'SSH_HELD_VERIFY'],
        ['write frame', { action: 'publish' }, true, false, 'SSH_HELD_VERIFY'],
    ]) await t.test(label, async t => {
        const f = fixture(t);
        await f.transport.attest();
        const channel = await f.transport.openMainWindow({ ...f.options, verifyCommittedRelease: () => committed });
        f.state.owner = owner;
        if (result) {
            await fails(channel.request(frame), result);
            assert.deepEqual(f.writes, [PREAMBLE]);
        } else {
            assert.deepEqual(await channel.request(frame), { ok: true });
            await channel.finish();
            assert.deepEqual(f.writes, [PREAMBLE, '{"action":"release"}\n']);
        }
        assert.equal(f.counts().dials, 1);
    });
});

test('MAIN refuses a frame after fence or binding loss and never replays its write', async t => {
    for (const [name, lose] of [
        ['owner', f => { f.state.owner = undefined; }],
        ['node lock', f => { f.state.lock = false; }],
        ['binding', f => f.drift()],
        ['phase fence', f => { f.state.frame = 1; }],
        ['binding drift during phase check', f => { f.state.frame = async () => { f.drift(); return true; }; }],
    ]) await t.test(name, async t => {
        const f = fixture(t);
        await f.transport.attest();
        const held = await f.transport.openMainWindow(f.options);
        await held.request({ action: 'read' });
        lose(f);
        await fails(held.request({ action: 'fixture' }), 'SSH_HELD_VERIFY');
        await fails(held.request({ action: 'fixture' }), 'SSH_HELD_VERIFY');
        await fails(f.transport.openMainWindow(f.options), USED);
        assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
        assert.deepEqual(f.writes, [PREAMBLE, '{"action":"read"}\n']);
        assert.equal(f.socket.destroyed, true);
        assert.deepEqual(f.counts(), { dials: 1, eof: 0, closes: 1 });
    });
});

test('a concurrent open or missing exec acknowledgement cannot result in a second launch', async t => {
    const f = fixture(t, { deferOpen: true });
    await f.transport.attest();
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const owner = withResolversForTest();
    const checked = withResolversForTest();
    const opened = fails(f.transport.openMainWindow({ ...f.options, verifyOwner: () => {
        checked.resolve();
        return owner.promise;
    } }), 'SSH_HELD_TIMEOUT');
    await checked.promise;
    await fails(f.transport.openMainWindow(f.options), USED);
    assert.deepEqual(f.calls, [ATTEST]);
    owner.resolve(true);
    const deliver = await f.opening.promise;
    t.mock.timers.tick(f.options.timeout);
    await opened;
    deliver();
    await fails(f.transport.openMainWindow(f.options), USED);
    assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
    assert.deepEqual(f.writes, []);
    assert.equal(f.socket.destroyed, true);
    assert.deepEqual(f.counts(), { dials: 1, eof: 0, closes: 1 });
});

test('closing a pending MAIN open aborts and disposes a late channel with no stdin or EOF', async t => {
    const f = fixture(t, { deferOpen: true });
    await f.transport.attest();
    const opened = fails(f.transport.openMainWindow(f.options), 'SSH_HELD_REVOKED');
    const deliver = await f.opening.promise;
    await f.transport.close();
    await opened;
    deliver();
    await fails(f.transport.openMainWindow(f.options), NOT_ATTESTED);
    assert.deepEqual(f.calls, [ATTEST, ARCH, MAIN]);
    assert.deepEqual(f.writes, []);
    assert.equal(f.socket.destroyed, true);
    assert.deepEqual(f.counts(), { dials: 1, eof: 0, closes: 1 });
});

test('a replaced socket cannot launch the MAIN receiver', async t => {
    const f = fixture(t);
    await f.transport.attest();
    f.client._sock = new EventEmitter();
    await assert.rejects(f.transport.openMainWindow(f.options), /one-shot connection is no longer active/);
    await fails(f.transport.openMainWindow(f.options), USED);
    assert.deepEqual(f.calls, [ATTEST]);
    assert.equal(f.counts().dials, 1);
});

test('scoped opening classifies a lost pinned SSH connection only after checking binding', async t => {
    const { scopeFailureDetail, verifyScopedConnection } = require('../rebuildOrdinaryScopedRefusals');
    const f = fixture(t, { factory: (...args) => createBoundRelayTransport(...args, true) });
    const nodeId = '1'.repeat(24);
    await f.transport.attest({ retryInitialConnect: true });
    assert.equal(await verifyScopedConnection(f.transport, nodeId), true);
    f.socket.destroy();
    await assert.rejects(verifyScopedConnection(f.transport, nodeId), error => {
        assert.deepEqual(scopeFailureDetail(error), { code: 'SCOPE:SSH', nodeId });
        return true;
    });
    f.state.binding = false;
    await assert.rejects(verifyScopedConnection(f.transport, nodeId), error => {
        assert.equal(scopeFailureDetail(error), undefined);
        return true;
    });
    assert.deepEqual(f.calls, [ATTEST]);
    assert.equal(f.counts().dials, 1);
});

test('ordinary MAIN holds the original Apply client with no mandatory pin or machine-ID', async t => {
    for (const [machineId, changed] of [[null, false], [MACHINE, false], [MACHINE, true]])
        await t.test(JSON.stringify([!!machineId, changed]), async t => {
            const commands = [];
            let dials = 0;
            t.mock.method(NodeSSH.prototype, '_openDirectClient', async function () {
                dials++;
                return Object.assign(new EventEmitter(), {
                    _sock: Object.assign(new EventEmitter(), { destroy() { this.destroyed = true; } }), end() {},
                    exec(command, cb) {
                        commands.push(command);
                        const channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter(), close() {},
                            write(bytes, done) { assert.equal(String(bytes), PREAMBLE); done(); },
                            end(done) { done(); this.emit('end'); this.stderr.emit('end'); this.emit('close', 0); } });
                        cb(null, channel);
                        if (command === MAIN) return;
                        const stdout = command === ATTEST ? `${changed ? 'f'.repeat(32) : MACHINE}\n`
                            : command === ARCH ? 'x86_64\n' : `${'d'.repeat(64)}\n`;
                        channel.emit('data', Buffer.from(stdout));
                        channel.stderr.emit('end'); channel.emit('close', 0);
                    },
                });
            });
            const transport = createMainApplyTransport({ ip: '192.0.2.21', ssh: {} },
                { machineId, sshHostKeySha256: null }, async () => {});
            t.after(() => transport.close());
            if (changed) {
                await fails(transport.attest(), 'REBUILD_L2TP_MACHINE_ID_MISMATCH');
                assert.deepEqual(commands, [ATTEST]);
            } else {
                await transport.attest();
                assert.equal(await transport.verifyMainConnection(), true);
                assert.equal(await transport.readMainSha256(), 'd'.repeat(64));
                const channel = await transport.openMainWindow({ timeout: 1000, maxFrameBytes: 64,
                    verifyOwner: () => true, verifyBeforeFrame: () => true, bootstrap: bootstrap(machineId) });
                await channel.finish();
                assert.deepEqual(commands, [...(machineId ? [ATTEST] : []), 'fixture fingerprint', ARCH, MAIN]);
            }
            assert.equal(dials, 1);
        });
});

test('ordinary MAIN connect sends hostVerifier only for the selected DB pin', async t => {
    const { Client } = require('ssh2');
    const key = Buffer.from('synthetic SSH public key bytes');
    const pin = require('node:crypto').createHash('sha256').update(key).digest('hex');
    const calls = [];
    t.mock.method(Client.prototype, 'connect', function (config) {
        calls.push(Object.hasOwn(config, 'hostVerifier'));
        this._sock = Object.assign(new EventEmitter(), { destroy() { this.destroyed = true; }, end() {} });
        if (config.hostVerifier && !config.hostVerifier(key)) this.emit('error', Error('synthetic mismatch'));
        else this.emit('ready');
        return this;
    });
    for (const [sshHostKeySha256, accepts] of [[null, true], [pin, true], ['a'.repeat(64), false]]) {
        const transport = createMainApplyTransport({ ip: '192.0.2.21', ssh: { password: 'synthetic-ssh' } },
            { machineId: null, sshHostKeySha256 }, async () => {});
        try {
            if (accepts) await transport.attest();
            else await fails(transport.attest(), 'REBUILD_L2TP_SSH_CONNECT_FAILED');
        } finally { await transport.close(); }
    }
    assert.deepEqual(calls, [false, true, true]);
});

test('fresh Apply retries a pre-ready close with a new pinned socket, ignoring late readiness', async t => {
    const { Client } = require('ssh2');
    const key = Buffer.from('synthetic host key');
    const pin = createHash('sha256').update(key).digest('hex');
    const clients = [], slots = [], verified = [];
    const before = NodeSSH._activeDirect;
    t.mock.method(Client.prototype, 'end', function () { this.emit('end'); });
    t.mock.method(Client.prototype, 'connect', function (config) {
        this._sock = { destroy() { this.destroyed = true; } };
        clients.push(this);
        verified.push(config.hostVerifier(key));
        slots.push(NodeSSH._activeDirect);
        if (clients.length === 1) this.emit('close');
        else {
            clients[0].emit('ready');
            this.emit('ready');
        }
        return this;
    });
    const transport = createMainApplyTransport({ ip: '192.0.2.21', ssh: { password: 'synthetic-ssh' } },
        { machineId: null, sshHostKeySha256: pin }, async () => {});
    t.after(() => transport.close());
    await transport.attest({retryInitialConnect: true});
    assert.deepEqual(verified, [true, true]);
    assert.deepEqual(slots, [before + 1, before + 1]);
    assert.equal(NodeSSH._activeDirect, before);
    assert.notEqual(clients[0], clients[1]);
    assert.equal(clients[0]._sock.destroyed, true);
    clients[0].emit('error', new Error('late error'));
    assert.equal(await transport.verifyMainConnection(), true);
    clients[1].emit('close');
    await assert.rejects(transport.verifyMainConnection(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    assert.equal(clients.length, 2);
});
