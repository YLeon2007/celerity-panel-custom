'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { isDeepStrictEqual: equal } = require('node:util');
// The read-only observer needs only the fixed paths from this module. Avoid
// loading the unrelated config generator and external dependencies offline.
const Module = require('node:module');
const load = Module._load;
const lifecycle = require.resolve('../rebuildOrdinaryLifecycle');
const MAIN = '/usr/local/etc/xray/config.json', BRIDGE = '/usr/local/etc/xray-bridge/config.json';
let createOrdinaryScopedAdapter;
try {
    Module._load = function (name, parent, ...args) {
        if (name === './classicAppliedConfig' && parent.filename === lifecycle) return { MAIN, BRIDGE };
        return load.call(this, name, parent, ...args);
    };
    ({ createOrdinaryScopedAdapter } = require('../rebuildOrdinaryScopedAdapter'));
} finally {
    Module._load = load;
}
const { planOrdinaryScopedActivation, activateOrdinaryScoped } = require('../rebuildOrdinaryScopedApply');
const { makeLocks, noDispatchHandedBack, withNodes } = require('../rebuildLocks');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { heldOptions, openHeldExec } = require('../sshHeldExec');
const stock = require('./helpers/stockOrdinaryScoped');
const { deriveOrdinaryScopedStageImages } = require('../rebuildOrdinaryScopedStageImages');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = value => Buffer.from(JSON.stringify(value));
const { P: portal, R: relay, S: first, IDLE: idle } = stock;
const { markNativeFailure, markScopedReceiverRefusal, markScopedStepFailure } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { scopedUnknownRefusalForError, projectOperationTransitRefusal } = require('../rebuildOrdinaryScopedRefusals');
const read = name => {
    const bytes = fs.readFileSync(name), s = fs.statSync(name, { bigint: true });
    return { bytes, generation: [s.dev, s.ino, s.ctimeNs].map(String),
        metadata: [s.mode & 0o7777n, s.uid, s.gid].map(Number) };
};

const input = stock.stockFixture(null, stock.EAST);
const ids = input.nodes.map(({ id }) => id);
const direct = new Map(input.nodes.map(({ id, direct }) => [id, direct ?? null]));
const runtimeReason = 'REBUILD_MAIN_RUNTIME_UNPROVED';

// Real original child pipes and process wait, with synthetic host effects.
// Only this fixture models the guarded STOP producer and service witnesses.
const receiver = String.raw`
const assert = require('node:assert/strict'), fs = require('node:fs'), rl = require('node:readline');
const sha = value => require('node:crypto').createHash('sha256').update(value).digest('hex');
const [file, bridgeFile, trace, fault, eligible, scoped, refuseOn, runtimeReason] = process.argv.slice(1);
const { scope, operationId, fenceId, planDigest, nodeId } = JSON.parse(scoped);
const record = row => fs.appendFileSync(trace, JSON.stringify(row) + '\n');
let expected = 'hold', xray = [20, '1'.repeat(32)], target, original, steps = 0, step;
function image(runtime, name = file) {
    const bytes = fs.readFileSync(name), s = fs.statSync(name, { bigint: true });
    return { data: bytes.toString('base64'), metadata: [s.mode & 0o7777n, s.uid, s.gid].map(Number),
        generation: [s.dev, s.ino, s.ctimeNs].map(String), ...(runtime ? { xray } : {}) };
}
const reply = value => process.stdout.write(JSON.stringify({ ok: true, value }) + '\n');
const agent = [42, 'b'.repeat(32)];
const bridgeImage = () => {
    const { data, ...pin } = image(false, bridgeFile);
    return { sha256: sha(Buffer.from(data, 'base64')), ...pin, invocationId: null };
};
const lines = rl.createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on('line', line => {
    const req = JSON.parse(line);
    record([req.action, steps]);
    assert(expected === req.action || expected === 'read' && ['check', 'release'].includes(req.action));
    if (fault === 'receiver-' + req.action) {
        return process.stdout.write(JSON.stringify({ ok: false, reason: 'REBUILD_MAIN_WIRE_SETTLEMENT' }) + '\n',
            () => process.exit(1));
    }
    if (fault === 'unlisted-check' && req.action === 'reconcile') {
        return process.stdout.write(JSON.stringify({ ok: false, reason: 'REBUILD_AGENT_RECONCILE_UNPROVED',
            checkId: 'fixture-private' }) + '\n', () => process.exit(1));
    }
    if (req.action === 'read' && refuseOn === req.stepId + ':' + req.direction) {
        if (fault === 'runtime-read-lost') return process.exit(1);
        const fields = fault === 'runtime-read-unlisted' ? { checkId: 'fixture-private' }
            : ['runtime-read-exit', 'runtime-read-typed', 'runtime-read-partial', 'runtime-read-late'].includes(fault)
                ? { checkId: 'runtime-proof-exec' } : {};
        return process.stdout.write(JSON.stringify({ ok: false, reason: runtimeReason, ...fields }) + '\n', () => process.exit(1));
    }
    switch (req.action) {
        case 'hold': expected = 'read'; return reply(null);
        case 'check': return reply(null);
        case 'read': steps++; step = req; expected = 'stop'; return reply({ ...image(true), agent, bridge: bridgeImage() });
        case 'stop': {
            const before = image(false);
            const bridge = bridgeImage();
            assert.equal(req.beforeSha256, sha(JSON.stringify(['rebuild-main-stop-before-v1',
                [sha(Buffer.from(before.data, 'base64')), before.metadata, before.generation, xray],
                [bridge.sha256, bridge.metadata, bridge.generation, bridge.invocationId], agent])));
            if (eligible === 'true' && fault === 'nonzero') return process.exit(7);
            if (fault === 'first-refused' || eligible === 'true' && ['refused', 'foreign', 'runtime-read-inverse'].includes(fault)) {
                expected = 'read';
                const bindingSha256 = sha(JSON.stringify(['rebuild-main-stop-no-effect-v1', scope, operationId, fenceId,
                    planDigest, nodeId, step.stepId, step.direction, req.beforeSha256]));
                return process.stdout.write(JSON.stringify({ ok: false, reason: 'REBUILD_MAIN_STOP_NO_EFFECT',
                    bindingSha256: fault === 'foreign' ? '0'.repeat(64) : bindingSha256 }) + '\n');
            }
            expected = 'capture';
            return reply(null);
        }
        case 'capture':
            original = image(false); target = req.target; expected = 'publish';
            return reply({ before: original, desired: fault === 'capture' ? Buffer.from('{}').toString('base64') : target });
        case 'publish':
            assert.equal(req.beforeSha256, sha(JSON.stringify(original)));
            assert.equal(req.desiredSha256, sha(Buffer.from(target, 'base64')));
            fs.writeFileSync(file + '.new', Buffer.from(target, 'base64'), { flag: 'wx', mode: 0o600 });
            fs.renameSync(file + '.new', file); expected = 'restart'; return reply(image(false));
        case 'restart': xray = [xray[0] + 1, (xray[0] + 1).toString(16).padStart(32, '0')]; expected = 'start'; return reply(image(true));
        case 'start': expected = 'reconcile'; return reply(null);
        case 'reconcile': expected = 'verify'; return reply(image(true));
        case 'verify': expected = 'read'; return reply(image(true));
        case 'release': expected = 'EOF'; return reply(null);
    }
});
lines.on('close', () => { assert.equal(expected, 'EOF'); record(['EOF', steps]); process.exitCode = fault === 'exit' ? 5 : 0; });
`;

function fixture(t, fault, input = stock.stockFixture(null, stock.EAST)) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ordinary-held-'));
    const traces = new Map(), exits = new Map(), children = new Map(), proved = [], settlements = [], drains = [];
    let reconciledProofReturned = false;
    t.after(async () => {
        for (const { child, done } of children.values()) {
            if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
            await done;
        }
        fs.rmSync(root, { recursive: true, force: true });
    });
    const file = (id, profile) => path.join(root, `${id}-${profile}`);
    for (const name of ['journal', 'artifacts']) fs.mkdirSync(path.join(root, name), { mode: 0o700 });
    const journal = createFileCutoverJournal({ directory: path.join(root, 'journal') });
    const artifacts = createCutoverArtifactStore({ directory: path.join(root, 'artifacts'), key: randomBytes(32) });
    const current = input.current.map(({ nodeId, profile, bytes }) => {
        const name = file(nodeId, profile);
        fs.writeFileSync(name, bytes, { mode: 0o600 });
        return { nodeId, profile, bytes, sha256: sha(bytes), generation: read(name).generation.join(':') };
    });
    const data = deriveOrdinaryScopedStageImages({ ...input, current,
        before: current.map(({ bytes, ...pin }) => pin) }).plannerInput;
    const plan = planOrdinaryScopedActivation(data);
    assert.ok(plan);
    const windows = [...new Set(plan.steps.map(step => step.nodeId))].sort();
    const operationId = randomUUID();
    const journalFile = path.join(root, 'journal', `cutover-${sha(operationId)}.jsonl`);
    const refuseOn = fault === 'runtime-read-late' ? 'step-2:forward' : fault === 'runtime-read-inverse' ? 'step-2:rollback'
        : fault?.startsWith('runtime-read') && fault !== 'runtime-read-forged' ? 'step-1:forward' : '';
    const originalBridge = ids.map(id => read(file(id, 'bridge')));
    let row = null, committed = false, replaced = false;
    const matches = query => row && Object.entries(query).every(([k, v]) => k === '$expr' ? equal(row, v.$eq[1].$literal) :
        v?.$exists !== undefined ? Object.hasOwn(row, k) === v.$exists : equal(row[k], v));
    const locks = makeLocks({
        async insertOne(value) { assert.equal(row, null); row = structuredClone(value); return { acknowledged: true }; },
        async findOne(query) {
            if (['runtime-read-owner', 'mark-owner'].includes(fault) && drains.length) return null;
            if (fault === 'runtime-read-tail' && !replaced && journal.read(operationId)?.status === 'not-dispatched') {
                fs.copyFileSync(journalFile, journalFile + '.copy');
                fs.renameSync(journalFile + '.copy', journalFile);
                replaced = true;
            }
            return matches(query) ? structuredClone(row) : null;
        },
        async updateMany(query, { $set }) {
            const n = matches(query) ? 1 : 0;
            if (n) Object.assign(row, structuredClone($set));
            return { acknowledged: true, matchedCount: n, modifiedCount: n };
        },
        async deleteMany(query) {
            if (fault?.startsWith('runtime-read') || fault?.startsWith('mark-')) assert.deepEqual(drains.slice().sort(), windows);
            const n = matches(query) ? 1 : 0;
            if (n) row = null;
            return { acknowledged: true, deletedCount: n };
        },
    });
    const peers = new Map(ids.map(id => [id, { direct: direct.get(id), transport: {
        async verifyMainConnection() { return children.get(id)?.socket.closed !== true; },
        async observeMain(command) {
            const withMetadata = command.endsWith('--metadata /usr/local/etc/xray/config.json');
            const profiles = withMetadata ? ['main'] : command.endsWith('/usr/local/etc/xray/config.json /usr/local/etc/xray-bridge/config.json')
                ? ['main', 'bridge'] : ['bridge'];
            const pins = profiles.map(profile => {
                const { bytes, generation, metadata } = read(file(id, profile));
                return [sha(bytes), generation, ...(withMetadata ? [metadata] : [])];
            });
            return { code: 0, stderr: '', stdout: JSON.stringify(pins) + '\n' };
        },
    } }]));
    const adapter = createOrdinaryScopedAdapter({ plan, journal, peers, timeout: 15000,
        async verifyAuthority() {
            return fault !== 'scope-authority' && !(fault === 'pre-verify-authority' && reconciledProofReturned) &&
                row?.allowStaleUnlock === false && !committed;
        },
        async verifyRelease(identity) {
            const status = journal.read(identity.scope).status;
            return fault !== 'release' && equal(row?.cutover, identity) &&
                (committed ? status === 'applied' : ['refused', 'rolled-back'].includes(status));
        },
        async readDirectAuthority(id, transport) {
            assert.equal(transport, peers.get(id).transport);
            return fault === 'direct' && id === idle ? sha('foreign') : direct.get(id);
        },
        async openGuardedWindow(id, transport, options) {
            assert.equal(transport, peers.get(id).transport);
            assert.equal(await options.verifyOwner(), true);
            if (fault === 'acquire-open') throw new Error('fixture-private');
            if (fault === 'acquire-hold') return {
                async request() { throw new Error('fixture-private'); },
                async finish() { assert.fail('refused hold must be aborted'); },
                async abortAndDrain() { exits.set(id, 'drained'); },
            };
            assert.ok(!children.has(id));
            assert.equal(options.attestExit, true);
            const trace = path.join(root, id + '.trace');
            traces.set(id, trace);
            const command = 'fixture-child';
            const socket = Object.assign(new EventEmitter(), { closed: false, destroy() { children.get(id).child.kill('SIGKILL'); } });
            const client = Object.assign(new EventEmitter(), { _sock: socket, exec(actual, done) {
                assert.equal(actual, command);
                const child = spawn(process.execPath, ['-e', receiver, file(id, 'main'), file(id, 'bridge'), trace, fault || '',
                    String(id === portal), JSON.stringify(options.bootstrap.scopedStop), refuseOn, runtimeReason],
                    { stdio: ['pipe', 'pipe', 'pipe'] });
                const stream = Object.assign(new EventEmitter(), { stderr: child.stderr,
                    write: child.stdin.write.bind(child.stdin), end: child.stdin.end.bind(child.stdin),
                    close: () => child.kill('SIGKILL') });
                child.stdout.on('data', chunk => {
                    if (['runtime-read-exit', 'runtime-read-partial'].includes(fault) && chunk.includes(runtimeReason)) {
                        stream.emit('data', fault.endsWith('partial') ? chunk.subarray(0, -1) : chunk);
                        stream.emit('exit', 1);
                    } else stream.emit('data', chunk);
                });
                child.stdout.once('end', () => stream.emit('end'));
                child.stdin.on('error', err => stream.emit('error', err));
                const closed = new Promise(resolve => child.once('close', (code, signal) => {
                    exits.set(id, [code, signal]);
                    if (fault !== 'missing-exit') stream.emit('exit', code, signal);
                    stream.emit('close', code, signal);
                    if (code !== 0 || fault === 'missing-exit') { socket.closed = true; socket.emit('close'); }
                    resolve();
                }));
                children.set(id, { child, done: closed, socket });
                done(null, stream);
            } });
            const limits = heldOptions(command, { ...options, scopedMainDiagnostics: true, async verifyBeforeFrame(encoded) {
                const request = JSON.parse(encoded);
                if (fault === 'frame-binding' && request.action === 'stop') return options.verifyBeforeFrame(encoded + ' ');
                if (await options.verifyBeforeFrame(encoded) !== true) return false;
                if (request.action === 'read') {
                    const { pending } = journal.read(row.cutover.scope);
                    assert.deepEqual(request, { action: 'read', stepId: pending.step.id, direction: pending.direction });
                    assert.equal(pending.step.nodeId, id);
                }
                return true;
            } });
            const channel = await openHeldExec(command, limits, { client, socket,
                signal: new AbortController().signal, assertConnection: () => assert.equal(socket.closed, false), onTerminal() {} });
            return {
                ...channel,
                async request(frame) {
                    if (fault === 'runtime-read-unverified' && frame.action === 'read') return { ok: false, reason: runtimeReason };
                    return channel.request(frame);
                },
                async abortAndDrain() {
                    await channel.abortAndDrain();
                    assert.ok(exits.has(id));
                    drains.push(id);
                    if (fault === 'runtime-read-drain' && id !== plan.steps[0].nodeId) throw Error('join lost');
                },
            };
        },
        async verifyReconciled(ctx, snapshot, transport) {
            assert.equal(transport, peers.get(ctx.nodeId).transport);
            settlements.push(ctx.nodeId);
            if (fault === 'typed-step') throw markNativeFailure(new Error('fixture-private'), 'GEO_EXEC', ctx.nodeId);
            const runtimeSha256 = sha(Buffer.from(snapshot.data, 'base64'));
            if (fault !== 'runtime' && runtimeSha256 === sha(read(file(ctx.nodeId, 'main')).bytes)) {
                reconciledProofReturned = true;
                return json({ runtimeSha256, xray: snapshot.xray });
            }
        },
        async proveRoute(phase, identity, pins) {
            assert.equal(Object.keys(pins).length, ids.length * 2);
            assert.equal(row.cutover.operationId, identity.operationId);
            proved.push(phase);
            return fault === 'path' ? undefined : json({ phase, pins });
        },
        async verifyOpening() {
            assert.equal(row.cutover, undefined);
            assert.deepEqual([...children.keys()].sort(), windows);
            if (fault === 'opening-drift') throw markNativeFailure(new Error('fixture-private'), 'PATH_FLOCK', first);
            return true;
        },
    });
    const injectedAdapter = { ...adapter, dispatch(ctx, submit) {
        return submit(() => { throw markScopedStepFailure(new Error(), ctx.nodeId, { action: 'read' },
            markScopedReceiverRefusal(new Error(), { ok: false, reason: runtimeReason })); });
    } };
    return { data, plan, journal, exits, proved, settlements, peers, operationId, journalFile, windows, drains,
        get row() { return row; }, get committed() { return committed; },
        trace(id) { return traces.has(id) ? fs.readFileSync(traces.get(id), 'utf8').trimEnd().split('\n').map(x => JSON.parse(x)[0]) : []; },
        run() { return locks.run((verify, retain) => withNodes(ids, () => activateOrdinaryScoped({
            plan, journal, artifacts, adapter: fault === 'runtime-read-forged' ? injectedAdapter : adapter, verify, retain, operationId,
            async settleBusiness(terminal, check) { assert.equal(terminal.status, 'applied'); await check(); committed = true; return true; },
            async verifyBusiness(terminal) { return committed === (terminal.status === 'applied'); },
        })), { allowStaleUnlock: false, ordinaryMembership: fault?.startsWith('mark-') }); },
        assertEstate(image) {
            for (const r of data[image]) assert.deepEqual(read(file(r.nodeId, r.profile)).bytes, r.bytes);
            assert.deepEqual(ids.map(id => read(file(id, 'bridge'))), originalBridge);
        },
    };
}

const step = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'verify', 'check'];
test('ordinary adapter settles a composed Add and reaps the original held children', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assert.deepEqual(f.trace(relay), ['hold', ...step, 'release', 'EOF']);
    assert.deepEqual(f.trace(first), ['hold', ...step, 'release', 'EOF']);
    assert.deepEqual(f.trace(portal), ['hold', ...step, 'release', 'EOF']);
    assert.deepEqual(f.trace(idle), []);
    assert.deepEqual([...f.exits.values()], [[0, null], [0, null], [0, null]]);
    assert.deepEqual(f.proved, ['prepared', 'cutover', 'final']);
    assert.deepEqual(f.settlements, [first, relay, portal]);
    assert.equal(f.committed, true);
    assert.equal(f.row, null);
    f.assertEstate('after');
});

test('bound no-effect STOP reply settles only the acknowledged inverse on the original wire', async t => {
    const f = fixture(t, 'refused');
    assert.deepEqual(await f.run(), { status: 'rolled-back', retryAllowed: false });
    assert.deepEqual(f.trace(relay), ['hold', ...step, ...step, 'release', 'EOF']);
    assert.deepEqual(f.trace(first), ['hold', ...step, ...step, 'release', 'EOF']);
    assert.deepEqual(f.settlements, [first, relay, relay, first]);
    assert.deepEqual(f.trace(portal), ['hold', 'read', 'stop', 'check', 'release', 'EOF']);
    assert.deepEqual([...f.exits.values()], [[0, null], [0, null], [0, null]]);
    assert.deepEqual(f.proved, ['prepared', 'restored']);
    assert.equal(f.committed, false);
    assert.equal(f.row, null);
    f.assertEstate('before');
});

test('drift at the held opening check drains the windows before any STOP or journal', async t => {
    const f = fixture(t, 'opening-drift');
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:OPENING', nodeId: first } } });
    for (const id of [relay, first, portal]) assert(!f.trace(id).includes('stop'));
    assert.deepEqual(f.proved, []);
    assert.equal(f.row, null);
    f.assertEstate('before');
});

for (const ownerLost of [false, true]) test(`scoped mark refusal joins original held execs before owner handback; owner loss=${ownerLost}`, async t => {
    const f = fixture(t, ownerLost ? 'mark-owner' : 'mark-ack');
    const { drift, rows } = mainDriftWriterFixture(t, { loseMarkAck: true });
    if (ownerLost) {
        await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true, retryAllowed: false });
        assert.equal(f.row.allowStaleUnlock, false);
        assert.equal(f.row.cutover, undefined);
    } else {
        const result = await f.run();
        assert.deepEqual(result, { status: 'not-dispatched', retryAllowed: false, failure: { phase: null, reason: drift.MARK_UNCONFIRMED } });
        assert.equal(noDispatchHandedBack(result), true);
        assert.equal(f.row, null);
    }
    assert.deepEqual([...rows.keys()].sort(), f.windows);
    assert.deepEqual(f.drains.slice().sort(), f.windows);
    assert.deepEqual([...f.exits.keys()].sort(), f.windows);
    for (const id of f.windows) assert.deepEqual(f.trace(id), ['hold']);
    assert.equal(f.journal.read(f.operationId), null);
    assert.equal(f.committed, false);
    f.assertEstate('before');
});

test('first-step bound refusal has no applied prefix and still joins terminal release', async t => {
    const f = fixture(t, 'first-refused');
    assert.deepEqual(await f.run(), { status: 'refused', retryAllowed: false });
    assert.deepEqual(f.trace(first), ['hold', 'read', 'stop', 'check', 'release', 'EOF']);
    assert.deepEqual(f.trace(relay), ['hold', 'release', 'EOF']);
    assert.deepEqual(f.trace(portal), ['hold', 'release', 'EOF']);
    assert.deepEqual([...f.exits.values()], [[0, null], [0, null], [0, null]]);
    assert.deepEqual(f.proved, ['restored']);
    assert.equal(f.committed, false);
    assert.equal(f.row, null);
    f.assertEstate('before');
});

for (const [phase, fault] of [['prepare', 'runtime-read'], ['cutover', 'runtime-read'], ['prepare', 'runtime-read-typed'],
    ['cutover', 'runtime-read-typed'], ['cutover', 'runtime-read-exit']]) test(`first ${phase} ${fault} refusal drains the group and hands back`, async t => {
    const f = fixture(t, fault, phase === 'cutover' ? stock.stockFixture(stock.EAST, null) : undefined);
    const { nodeId, id: stepId } = f.plan.steps[0];
    assert.equal(f.plan.steps[0].phase, phase);
    const result = await f.run();
    assert.equal(result.status, 'not-dispatched');
    assert.equal(result.retryAllowed, false);
    assert.equal(noDispatchHandedBack(result), true);
    const detail = { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action: 'read', reason: runtimeReason };
    if (fault !== 'runtime-read') detail.checkId = 'runtime-proof-exec';
    assert.deepEqual(result.transitRefusal, { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail });
    const tail = createFileCutoverJournal({ directory: path.dirname(f.journalFile) }).read(f.operationId, true);
    assert.equal(tail.status, 'not-dispatched');
    assert.equal(tail.pending, null);
    assert.equal(tail.failure, undefined);
    assert.deepEqual(tail.confirmed, []);
    assert.deepEqual(tail.restored, []);
    const frames = fs.readFileSync(f.journalFile, 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
    const intentHead = frames.at(-2).sha256;
    assert.deepEqual(frames.map(frame => frame.event.type),
        ['start', ...(phase === 'cutover' ? ['barrier'] : []), 'intent', 'initial-read-refused']);
    assert.equal(frames.at(-1).prev, intentHead);
    assert.deepEqual(tail.initialReadRefusal, { stepId, intentHead, detail });
    assert.deepEqual(f.proved, phase === 'cutover' ? ['prepared'] : []);
    assert.deepEqual(f.drains.slice().sort(), f.windows);
    for (const id of f.windows) assert.deepEqual(f.trace(id), id === nodeId ? ['hold', 'read'] : ['hold']);
    assert.equal(f.committed, false);
    assert.equal(f.row, null);
    f.assertEstate('before');
});

for (const fault of ['lost', 'partial', 'forged', 'unverified', 'unlisted', 'drain', 'owner', 'tail', 'write', 'fsync', 'late', 'inverse']) {
    test(`runtime READ ${fault} retains the promoted owner`, async t => {
        const f = fixture(t, `runtime-read-${fault}`);
        let failed = false;
        if (fault === 'write') {
            const write = fs.writeSync;
            t.mock.method(fs, 'writeSync', (fd, bytes, ...args) => {
                if (Buffer.isBuffer(bytes) && bytes.includes('"type":"initial-read-refused"')) {
                    failed = true;
                    throw Error('write refused');
                }
                return write(fd, bytes, ...args);
            });
        } else if (fault === 'fsync') {
            const sync = fs.fsyncSync;
            t.mock.method(fs, 'fsyncSync', fd => {
                sync(fd);
                if (!failed && fs.readlinkSync(`/proc/self/fd/${fd}`) === f.journalFile &&
                    fs.readFileSync(f.journalFile, 'utf8').includes('"type":"initial-read-refused"')) {
                    failed = true;
                    throw Error('fsync acknowledgement lost');
                }
            });
        }
        await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
        if (['write', 'fsync'].includes(fault)) assert.equal(failed, true);
        assert.equal(f.row.cutover.scope, f.operationId);
        const tail = f.journal.read(f.operationId);
        assert.equal(tail.status, ['tail', 'fsync'].includes(fault) ? 'not-dispatched' : 'unknown');
        if (tail.status === 'unknown') {
            assert.equal(tail.initialReadRefusal, undefined);
            assert.equal(tail.pending.step.id, ['late', 'inverse'].includes(fault) ? 'step-2' : 'step-1');
            assert.equal(tail.pending.direction, fault === 'inverse' ? 'rollback' : 'forward');
            assert.equal(tail.confirmed.length, fault === 'inverse' ? 2 : fault === 'late' ? 1 : 0);
            assert.equal(tail.failure.detail.action, 'read');
            if (fault === 'late') assert.equal(tail.failure.detail.checkId, 'runtime-proof-exec');
        }
        assert.deepEqual(f.drains.slice().sort(), f.windows);
        assert.equal(f.committed, false);
        if (!['inverse', 'late'].includes(fault)) {
            for (const id of f.windows) assert.ok(!f.trace(id).includes('stop'));
            f.assertEstate('before');
        }
    });
}

for (const fault of ['nonzero', 'foreign', 'capture', 'runtime', 'path', 'exit', 'missing-exit', 'release']) {
    test(`${fault} retains the fence without an inverse`, async t => {
        const f = fixture(t, fault);
        await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
        const saved = f.journal.read(f.row.cutover.scope);
        assert.equal(saved.restored.length, 0);
        assert.equal(f.committed, ['exit', 'missing-exit', 'release'].includes(fault));
        if (fault === 'foreign' || fault === 'nonzero') {
            assert.equal(saved.pending.step.phase, 'cutover');
            assert.deepEqual(f.trace(portal), ['hold', 'read', 'stop']);
        }
        if (fault === 'capture') assert.ok(!f.trace(first).includes('publish'));
        if (fault === 'exit' || fault === 'missing-exit') {
            assert.deepEqual(f.exits.get(portal), [fault === 'exit' ? 5 : 0, null]);
            assert.deepEqual(f.trace(portal).slice(-2), ['release', 'EOF']);
        }
        if (fault === 'release') for (const id of ids) assert.ok(!f.trace(id).includes('release'));
    });
}

test('observational DIRECT drift refuses before promotion or host window open', async t => {
    const f = fixture(t, 'direct');
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:DIRECT', nodeId: idle } } });
    assert.equal(f.row, null);
    assert.equal(f.exits.size, 0);
    f.assertEstate('before');
});

test('scope authority refusal precedes all acquisitions', async t => {
    const f = fixture(t, 'scope-authority');
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:AUTHORITY' } } });
    assert.equal(f.row, null);
    assert.equal(f.exits.size, 0);
});

test('refused hold classifies the node and reason after a clean drain', async t => {
    const f = fixture(t, 'acquire-hold');
    const result = await f.run();
    const [[nodeId, disposition]] = [...f.exits];
    assert.equal(f.exits.size, 1);
    assert.equal(disposition, 'drained');
    assert.deepEqual(result, { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:ACQUIRE', nodeId, reason: 'HOLD' } } });
    assert.equal(f.row, null);
});

test('unjoined open retains the owner and reports the open stage as unknown', async t => {
    const f = fixture(t, 'acquire-open');
    await assert.rejects(f.run(), error => {
        assert.equal(error.code, 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN');
        assert.equal(error.retryAllowed, false);
        const diagnostic = scopedUnknownRefusalForError(error);
        assert.equal(diagnostic.code, error.code);
        assert.ok([portal, relay, first].includes(diagnostic.detail.nodeId));
        assert.deepEqual(diagnostic.detail, { code: 'SCOPE:ACQUIRE', nodeId: diagnostic.detail.nodeId, reason: 'OPEN' });
        return true;
    });
    assert.equal(f.row?.allowStaleUnlock, false);
    assert.equal(f.row?.cutover, undefined);
    assert.equal(f.exits.size, 0);
});

test('the held adapter keeps a typed step diagnostic through its failed dispatch', async t => {
    const f = fixture(t, 'typed-step');
    const { nodeId, phase } = f.plan.steps[0];
    const detail = { code: `STEP:${phase}:GEO_EXEC:${nodeId}`, nodeId, action: 'verify-reconciled' };
    await assert.rejects(f.run, error => {
        assert.deepEqual(scopedUnknownRefusalForError(error)?.detail, detail);
        return true;
    });
    assert.deepEqual(f.journal.read(f.row.cutover.scope).failure, { detail, direction: 'forward', stepId: 'step-1' });
});

for (const [fault, action] of [['runtime', 'verify-reconciled'], ['pre-verify-authority', 'verify']]) {
    test(`held adapter records ${action} before the native verify frame`, async t => {
        const f = fixture(t, fault);
        const { id: stepId, nodeId, phase } = f.plan.steps[0];
        await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
        const tail = f.journal.read(f.row.cutover.scope);
        assert.deepEqual(tail.failure, { detail: { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action },
            direction: 'forward', stepId });
        assert.equal(tail.pending.step.id, stepId);
        assert.deepEqual(f.trace(nodeId), ['hold', ...step.slice(0, step.indexOf('verify'))]);
    });
}

for (const action of step) test(`held adapter records terminal receiver refusal for ${action}`, async t => {
    const f = fixture(t, `receiver-${action}`);
    const { id: stepId, nodeId, phase } = f.plan.steps[0];
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
    const tail = f.journal.read(f.row.cutover.scope);
    const { transportCode, ...detail } = tail.failure.detail;
    assert.ok([undefined, 'SSH_HELD_PROTOCOL'].includes(transportCode));
    assert.deepEqual([tail.failure.stepId, tail.failure.direction], [stepId, 'forward']);
    assert.deepEqual(detail, { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action, reason: 'REBUILD_MAIN_WIRE_SETTLEMENT' });
    assert.equal(tail.pending.step.id, stepId);
    assert.deepEqual(f.trace(nodeId), ['hold', ...step.slice(0, step.indexOf(action) + 1)]);
});

for (const [fault, fields] of [
    ['frame-binding', { action: 'stop', transportCode: 'SSH_HELD_VERIFY', frameCheck: 'frame-binding' }],
    ['unlisted-check', { action: 'reconcile', reason: 'REBUILD_AGENT_RECONCILE_UNPROVED' }],
]) test(`held adapter preserves only permitted fields for ${fault}`, async t => {
    const f = fixture(t, fault);
    const { id: stepId, nodeId, phase } = f.plan.steps[0];
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    const { failure } = f.journal.read(f.row.cutover.scope);
    const { transportCode, ...actual } = failure.detail;
    const { transportCode: expectedTransport, ...expected } = fields;
    assert.deepEqual(actual, { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, ...expected });
    assert.equal(failure.stepId, stepId);
    if (expectedTransport) {
        assert.equal(transportCode, expectedTransport);
        assert.deepEqual(f.trace(nodeId), ['hold', 'read']);
    }
});

test('scope projection rejects unbound errors, mismatched dispositions and raw acquire messages', () => {
    const code = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const detail = { code: 'SCOPE:ACQUIRE', nodeId: portal, reason: 'OPEN' };
    const forged = Object.assign(new Error('fixture-private'), { code, detail });
    assert.equal(scopedUnknownRefusalForError(forged), undefined);
    assert.equal(projectOperationTransitRefusal({ code, detail }, 'refused'), undefined);
    assert.equal(projectOperationTransitRefusal({ code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail }, 'unknown'), undefined);
    assert.equal(projectOperationTransitRefusal({ code, detail: { ...detail, reason: 'fixture-private' } }, 'unknown'), undefined);
    assert.deepEqual(projectOperationTransitRefusal({ code, detail: { ...detail, stderr: 'fixture-private' } }, 'unknown'), { code, detail });
});
