'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const test = require('node:test');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const bootstrap = { machineId: null, managed: ['vless-in'], direct: null, routes: [
    { inboundTag: 'vless-in', network: 'tcp', targetPort: 443, outboundTag: 'selected', targetIP: '127.0.0.1' },
] };
const image = { data: 'YQ==', metadata: [0o640, 0, 0], generation: ['1', '2', '3'] };
const current = Buffer.from('a');
const before = Buffer.from('b');
const stepId = 'listeners-1';
const steps = [{ stepId, before, current }];
const next = { ...image, data: before.toString('base64'), generation: ['1', '3', '4'] };
const oldRuntime = { ...image, xray: [1, 'a'.repeat(32)] };
const runtime = { ...next, xray: [2, 'b'.repeat(32)] };
const phases = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'verify'];
const adapter = opts => require('../rebuildMainRollbackWire').openMainRollbackWire(opts);
const scopedIdentity = { scope: '023b0eb6-c927-4f02-86c6-46978d77250e', operationId: '023b0eb6-c927-4f02-86c6-46978d77250e',
    fenceId: 'e4fa3548-b631-4d80-a41d-28397ebb86de', planDigest: sha('plan'), nodeId: 'a'.repeat(24) };

function fixture({ alter = (_, reply) => reply, finish, abortAndDrain, verify, verifyBeforeFrame, scopedStop } = {}) {
    const frames = [], verified = [];
    const id = scopedStop ? 'step-1' : stepId;
    const guarded = { agent: [10, '3'.repeat(32)],
        bridge: { sha256: sha('bridge'), metadata: [0o640, 0, 0], generation: ['1', '8', '9'], invocationId: null } };
    const replies = { hold: null, read: oldRuntime, stop: null, capture: { before: image, desired: next.data },
        publish: next, restart: runtime, start: null, reconcile: runtime, verify: runtime, release: null };
    if (scopedStop) replies.read = { ...oldRuntime, ...guarded };
    let opened = 0, finished = 0, drains = 0;
    return {
        frames, verified, guarded, stats: () => ({ opened, finished, drains }),
        options: {
            bootstrap, steps: [{ stepId: id, before, current }], verifyOwner: () => true, verifyBeforeFrame, scopedStop,
            async verify(event) { verified.push(event.action); return verify ? verify(event) : true; },
            transport: { async [scopedStop ? 'openOrdinaryScopedMainWindow' : 'openMainWindow'](options) {
                opened++;
                assert.equal(options.attestExit, true);
                assert.deepEqual(options.bootstrap, { ...bootstrap, rollbackOnly: true,
                    ...(scopedStop && { scopedStop }), rollbackSteps: [{ stepId: id, currentSha256: sha(current), targetSha256: sha(before) }] });
                return {
                    async request(frame) {
                        if (!await options.verifyOwner() || !await options.verifyBeforeFrame(JSON.stringify(frame))) throw Error('fixture verifier refused');
                        frames.push(frame);
                        assert(Object.hasOwn(replies, frame.action));
                        return alter(frame, { ok: true, value: structuredClone(replies[frame.action]) });
                    },
                    async finish() { finished++; return finish?.(); },
                    async abortAndDrain() { drains++; return abortAndDrain?.(); },
                };
            } },
        },
    };
}

test('scoped inverse binds guarded main, bridge and agent to STOP and keeps the sealed rollback roster', async () => {
    const f = fixture({ scopedStop: scopedIdentity });
    const wire = await adapter(f.options);
    await wire.rollback('step-1');
    assert.equal(await wire.finish(), true);
    const { bridge, agent } = f.guarded;
    assert.deepEqual(f.frames[1], { action: 'read', stepId: 'step-1', direction: 'rollback' });
    assert.deepEqual(f.frames[2], { action: 'stop', beforeSha256: sha(JSON.stringify(['rebuild-main-stop-before-v1',
        [sha(current), image.metadata, image.generation, oldRuntime.xray],
        [bridge.sha256, bridge.metadata, bridge.generation, bridge.invocationId], agent])) });
    assert.deepEqual(f.frames.map(frame => frame.action), ['hold', ...phases, 'release']);
});

test('standalone scoped rollback awaits the drift mark before STOP on the original wire',async t=>{
    const {configureMainDrift}=require('../mainDrift');
    const f=fixture({scopedStop:scopedIdentity});
    const attempts=[];
    configureMainDrift({collection(){return {
        async findOne(){return null;},
        async updateMany({_id},{$set},options){
            attempts.push([_id,$set.source,$set.operationId,options.writeConcern.w]);
            throw Error('private majority ACK loss');
        },
    };}},{enabled:true});
    t.after(()=>configureMainDrift());
    const wire=await adapter(f.options);
    await assert.rejects(wire.rollback('step-1'),{code:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',message:'C3_MAIN_DRIFT_MARK_UNCONFIRMED'});
    assert.deepEqual(attempts,[[scopedIdentity.nodeId,'apply',scopedIdentity.operationId,'majority']]);
    assert.deepEqual(f.frames.map(row=>row.action),['hold','read']);
    await wire.abort();
    assert.equal(f.stats().drains,1);
});

test('refuses malformed guarded agent generations before STOP', async () => {
    for (const agent of [[10], [10, '3'.repeat(32), '4'], [0, '3'.repeat(32)], [10, '0'.repeat(32)]]) {
        const f = fixture({ scopedStop: scopedIdentity, alter(frame, reply) {
            if (frame.action === 'read') reply.value.agent = agent;
            return reply;
        } });
        const wire = await adapter(f.options);
        try {
            await assert.rejects(wire.preflight('step-1'), { code: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action: 'read' });
            assert.deepEqual(f.frames.map(frame => frame.action), ['hold', 'read']);
        } finally { await wire.abort(); }
    }
});

test('sends only stock inverse frames and joins release then EOF', async () => {
    const checked = [];
    const f = fixture({ verifyBeforeFrame: event => { checked.push(event.action); return true; } });
    const wire = await adapter(f.options);
    await assert.rejects(wire.finish(), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
    await assert.rejects(wire.rollback('listeners-2'), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
    const receipt = await wire.rollback(stepId);
    assert.deepEqual(receipt, { stepId, currentSha256: sha(current), targetSha256: sha(before), snapshot: runtime });
    assert(Object.isFrozen(receipt.snapshot.generation));
    await assert.rejects(wire.rollback(stepId), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
    assert.equal(await wire.finish(), true);
    await wire.abort();
    assert.deepEqual(f.frames, [{ action: 'hold' }, { action: 'read', stepId, direction: 'rollback' }, { action: 'stop' },
        { action: 'capture', target: next.data }, { action: 'publish', beforeSha256: sha(JSON.stringify(image)), desiredSha256: sha(before) },
        { action: 'restart' }, { action: 'start' }, { action: 'reconcile' }, { action: 'verify' }, { action: 'release' }]);
    assert.deepEqual(checked, ['hold', ...phases, 'release']);
    assert.deepEqual(f.verified, checked);
    assert.deepEqual(f.stats(), { opened: 1, finished: 1, drains: 0 });
});

test('rejects other bootstrap modes and invalid or discontinuous pins before open', async () => {
    const f = fixture();
    for (const extra of [{ direct: {} }, { agentConfig: {} }, { scopedStop: {} }, { rollbackOnly: true }]) {
        await assert.rejects(adapter({ ...f.options, bootstrap: { ...bootstrap, ...extra } }), { code: 'REBUILD_MAIN_ROLLBACK_AUTHORITY' });
    }
    for (const invalid of [[], [{ stepId: `${stepId}\n`, before, current }], [steps[0], steps[0]],
        [steps[0], { stepId: 'second', before, current }], [{ stepId, before: 'b', current }]]) {
        await assert.rejects(adapter({ ...f.options, steps: invalid }), { code: 'REBUILD_MAIN_ROLLBACK_AUTHORITY' });
    }
    assert.deepEqual(f.stats(), { opened: 0, finished: 0, drains: 0 });
});

test('rejects mismatches at each reply boundary and does not continue or replay', async t => {
    for (const [action, alter] of [
        ['read', value => { value.data = 'Yw=='; }],
        ['capture', value => { value.before.generation[1] = '9'; }],
        ['capture', value => { value.desired = 'Yg'; }],
        ['publish', value => { value.generation = image.generation; }],
        ['publish', value => { value.metadata[0] = 0o600; }],
        ['restart', value => { value.xray = oldRuntime.xray; }],
        ['reconcile', value => { value.generation[2] = '9'; }],
        ['verify', value => { value.xray[0] = 12; }],
    ]) await t.test(action, async () => {
        const f = fixture({ alter(frame, reply) { if (frame.action === action) alter(reply.value); return reply; } });
        const wire = await adapter(f.options);
        await assert.rejects(wire.rollback(stepId), { code: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action, retryAllowed: false });
        await assert.rejects(wire.rollback(stepId), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
        await assert.rejects(wire.finish(), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
        await Promise.all([wire.abort(), wire.abort()]);
        assert.deepEqual(f.frames.map(frame => frame.action), ['hold', ...phases.slice(0, phases.indexOf(action) + 1)]);
        assert.equal(f.verified.includes(action), false);
        assert.deepEqual(f.stats(), { opened: 1, finished: 0, drains: 1 });
    });
});

test('stops on an unknown write or failed independent verification', async t => {
    for (const variant of ['wire', 'verify']) await t.test(variant, async () => {
        const f = fixture({
            alter(frame, reply) { if (variant === 'wire' && frame.action === 'publish') throw Error('private detail'); return reply; },
            verify: ({ action }) => !(variant === 'verify' && action === 'publish'),
        });
        const wire = await adapter(f.options);
        await assert.rejects(wire.rollback(stepId), { message: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action: 'publish', retryAllowed: false });
        await wire.abort();
        assert.deepEqual(f.frames.map(frame => frame.action), ['hold', 'read', 'stop', 'capture', 'publish']);
    });
});

test('a release ACK without natural completion leaves the wire unconfirmed', async () => {
    const f = fixture({ finish: () => { throw Error('fixture bad EOF'); } });
    const wire = await adapter(f.options);
    await wire.rollback(stepId);
    await assert.rejects(wire.finish(), { code: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action: 'finish', retryAllowed: false });
    await assert.rejects(wire.finish(), { code: 'REBUILD_MAIN_ROLLBACK_PHASE' });
    await wire.abort();
    assert.equal(f.frames.filter(frame => frame.action === 'release').length, 1);
    assert.deepEqual(f.stats(), { opened: 1, finished: 1, drains: 1 });
});

test('abort waits for an in-flight independent verifier and fences the next frame', async () => {
    const started = withResolversForTest(), done = withResolversForTest();
    const f = fixture({ verify({ action }) {
        if (action !== 'read') return true;
        started.resolve();
        return done.promise;
    } });
    const wire = await adapter(f.options);
    const operation = wire.rollback(stepId);
    const refused = assert.rejects(operation, { code: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action: 'read' });
    await started.promise;
    let aborted = false;
    const drained = wire.abort().then(() => { aborted = true; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(aborted, false);
    done.resolve(true);
    await Promise.all([refused, drained]);
    assert.deepEqual(f.frames.map(frame => frame.action), ['hold', 'read']);
    assert.deepEqual(f.stats(), { opened: 1, finished: 0, drains: 1 });
});

test('a verifier that outlives abort cannot certify handback', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const started = withResolversForTest(), done = withResolversForTest();
    const f = fixture({ verify({ action }) {
        if (action !== 'read') return true;
        started.resolve();
        return done.promise;
    } });
    const wire = await adapter(f.options);
    const refused = assert.rejects(wire.rollback(stepId), { code: 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED', action: 'read' });
    await started.promise;
    const drained = wire.abort();
    const uncertain = assert.rejects(drained, { code: 'SSH_HELD_DRAIN_UNCONFIRMED', retryAllowed: false });
    t.mock.timers.tick(5000);
    await uncertain;
    done.resolve(true);
    await refused;
    assert.equal(wire.abort(), drained);
    assert.deepEqual(f.frames.map(frame => frame.action), ['hold', 'read']);
});

for (const mode of ['legacy', 'scoped']) test(`runs ${mode} rollback against the stock receiver with real pipes, MAIN and flock`, async t => {
    const scopedStop = mode === 'scoped' ? scopedIdentity : undefined;
    const firstStep = scopedStop ? 'step-2' : stepId;
    const earlierStep = scopedStop ? 'step-1' : 'listeners-earlier';
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'c3-rollback-wire.'));
    t.after(() => fs.rmSync(root, { recursive: true }));
    const main = path.join(root, 'MAIN'), lock = path.join(root, 'lock');
    fs.mkdirSync(lock);
    fs.mkdirSync(path.join(root, 'slice'));
    const imageFor = out => Buffer.from(JSON.stringify({ inbounds: [
        { tag: 'vless-in', protocol: 'vless', settings: { clients: [{ id: 'initial' }] } },
        { tag: 'transit', protocol: 'vless', settings: { clients: [{ id: 'static' }] } },
    ], outbounds: [{ tag: out }], routing: { rules: [{ inboundTag: ['transit'], outboundTag: out }] } }));
    const current = Buffer.concat([imageFor('a'), Buffer.from('\n')]);
    const before = imageFor('b');
    const earliest = Buffer.concat([imageFor('c'), Buffer.from(' \n')]);
    fs.writeFileSync(main, current, { mode: 0o640 });
    fs.writeFileSync(path.join(root, 'BRIDGE'), '{"inbounds":[]}\n');
    const locked = () => spawnSync('/usr/bin/flock', ['--nonblock', lock, '/usr/bin/true']).status;
    const frameNames = [];
    const transport = { async [scopedStop ? 'openOrdinaryScopedMainWindow' : 'openMainWindow'](options) {
        const child = spawn('/usr/bin/python3', ['-B', path.join(__dirname, 'rebuildTransitMainGuardedStopHost.py'),
            '--fixture', root, '', 'rollback', JSON.stringify(options.bootstrap)], {
            env: { PATH: '/usr/bin:/bin', TMPDIR: root, PYTHONPATH: path.resolve(__dirname, '..') },
            stdio: ['pipe', 'pipe', 'pipe'],
        });
        const done = once(child, 'close');
        const lines = readline.createInterface({ input: child.stdout })[Symbol.asyncIterator]();
        let errors = '';
        child.stderr.on('data', chunk => { errors += chunk.toString(); });
        child.stdin.on('error', () => {});
        const abortAndDrain = async () => { if (child.exitCode === null) child.kill(); await done; };
        t.after(abortAndDrain);
        return {
            async request(frame) {
                assert(await options.verifyOwner());
                assert(await options.verifyBeforeFrame(JSON.stringify(frame)));
                frameNames.push(frame.action);
                child.stdin.write(`${JSON.stringify(frame)}\n`);
                const reply = await lines.next();
                assert.equal(reply.done, false, errors);
                return JSON.parse(reply.value);
            },
            async finish() {
                child.stdin.end();
                assert.deepEqual(await done, [0, null], errors);
                assert((await lines.next()).done);
                assert.equal(errors, '');
            },
            abortAndDrain,
        };
    } };
    const wire = await adapter({
        transport, bootstrap, scopedStop,
        steps: [{ stepId: firstStep, before, current }, { stepId: earlierStep, before: earliest, current: before }],
        verifyOwner: () => true,
        verify: ({ action }) => { assert.equal(locked(), 1, action); return true; },
    });
    try {
        const receipt = await wire.rollback(firstStep);
        assert.equal(receipt.snapshot.data, before.toString('base64'));
        assert.deepEqual(fs.readFileSync(main), before);
        const firstTrace = scopedStop ? 'stop\nrestart\nstart\n' : 'restart\nstart\n';
        assert.equal(fs.readFileSync(path.join(root, 'trace'), 'utf8'), firstTrace);
        const earlierReceipt = await wire.rollback(earlierStep);
        assert.equal(earlierReceipt.snapshot.data, earliest.toString('base64'));
        assert.deepEqual(fs.readFileSync(main), earliest);
        assert.equal(locked(), 1);
        assert(await wire.finish());
        assert.equal(locked(), 0);
        assert.deepEqual(frameNames, ['hold', ...phases, ...phases, 'release']);
        assert.equal(fs.readFileSync(path.join(root, 'trace'), 'utf8'), firstTrace + 'stop\nrestart\nstart\n');
    } finally { await wire.abort(); }
});
