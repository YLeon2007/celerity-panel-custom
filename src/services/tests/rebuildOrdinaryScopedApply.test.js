'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual: equal } = require('node:util');
const { makeLocks, withNodes } = require('../rebuildLocks');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { planOrdinaryScopedActivation, activateOrdinaryScoped } = require('../rebuildOrdinaryScopedApply');

const id = n => n.toString(16).padStart(24, '0');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = obj => Buffer.from(JSON.stringify(obj));
const [portal, receiver, downstream, idle, bridge] = [1, 2, 3, 4, 5].map(id);
const rule = (name, inbound, outbound) => ({ type: 'field', ruleTag: name, inboundTag: [inbound], outboundTag: outbound });
const entry = (tag, port) => ({ tag, protocol: 'vless', port });
const egress = tag => ({ tag, protocol: 'vless' });
const [oldRule, nextRule] = [rule('extra-entry', 'selected', 'old'), rule('extra-entry', 'selected', 'new')];
const [oldRelayRule, nextRelayRule] = [rule('old-policy', 'old', 'exit'), rule('new-policy', 'new', 'exit')];
const [oldInbound, nextInbound] = [entry('old', 24000), entry('new', 24001)];
const makeMain = (inbounds, outbounds, rules) => ({ inbounds, outbounds, routing: { domainStrategy: 'AsIs', rules } });
const relayMain = (inbounds, rules) => makeMain(inbounds, [egress('exit')], rules);
function inputs() {
    const direct = sha('DIRECT exact receipt');
    const estate = (cut, added, retired) => [
        [portal, makeMain([entry('primary', 4242), entry('selected', 4243)],
            [egress('base'), ...(retired ? [] : [egress('old')]), ...(cut ? [egress('new')] : [])],
            [cut ? nextRule : oldRule, rule('shared', 'primary', 'base')])],
        [receiver, relayMain([...(retired ? [] : [oldInbound]), ...(added ? [nextInbound] : [])],
            [...(retired ? [] : [oldRelayRule]), ...(added ? [nextRelayRule] : [])])],
        [downstream, relayMain(added ? [entry('next-leg', 24002)] : [], added ? [rule('next-relay-policy', 'next-leg', 'exit')] : [])],
        [idle, relayMain([], [])], [bridge, relayMain([], [])],
    ].flatMap(([nodeId, config]) => [
        { nodeId, profile: 'main', bytes: nodeId === idle ? Buffer.from(JSON.stringify(config, null, 2) + '\n') : json(config) },
        { nodeId, profile: 'bridge', bytes: json({}) },
    ]);
    return {
        portalId: portal, inboundTag: 'selected', ruleTag: 'extra-entry', receiverId: receiver,
        admissionSha256: sha('exact authoritative graph and confirmation'),
        nodes: [{ id: portal, role: 'portal' }, { id: receiver, role: 'relay', direct }, { id: downstream, role: 'relay' },
            { id: idle, role: 'relay', direct: sha('unchanged DIRECT peer') }, { id: bridge, role: 'bridge' }],
        prepareOrder: [downstream, receiver], retireOrder: [receiver, portal],
        ownership: [
            { id: portal, inbounds: [], outbounds: ['old', 'new'], rules: ['extra-entry'] },
            { id: receiver, inbounds: ['old', 'new'], outbounds: [], rules: ['old-policy', 'new-policy'] },
            { id: downstream, inbounds: ['next-leg'], outbounds: [], rules: ['next-relay-policy'] },
        ],
        before: estate(false, false, false), prepared: estate(false, true, false),
        switched: estate(true, true, false), after: estate(true, true, true),
    };
}

// Exact-row Mongo predicates at the storage seam; no driver/sockets.
function model() {
    let row = null;
    const trace = [];
    const match = q => row && Object.entries(q).every(([k, v]) => k === '$expr'
        ? equal(row, v.$eq[1].$literal) : v?.$exists !== undefined ? Object.hasOwn(row, k) === v.$exists : equal(row[k], v));
    return { trace, get row() { return structuredClone(row); },
        async insertOne(image) {
            if (row) throw Object.assign(Error(), { code: 11000 });
            row = structuredClone(image); return { acknowledged: true };
        },
        async findOne(q) { return match(q) ? structuredClone(row) : null; },
        async updateMany(q, { $set }) {
            const n = match(q) ? 1 : 0;
            if (n) { Object.assign(row, structuredClone($set)); trace.push('promote'); }
            return { acknowledged: true, matchedCount: n, modifiedCount: n };
        },
        async deleteMany(q) {
            const n = match(q) ? 1 : 0;
            if (n) { row = null; trace.push('delete'); }
            return { acknowledged: true, deletedCount: n };
        },
    };
}

function fixture(t, fault) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scoped-ordinary-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const directory = path.join(root, 'journal'), blobs = path.join(root, 'blobs');
    fs.mkdirSync(directory, { mode: 0o700 }); fs.mkdirSync(blobs, { mode: 0o700 });
    const key = randomBytes(32), journal = createFileCutoverJournal({ directory });
    const artifacts = createCutoverArtifactStore({ directory: blobs, key });
    const store = model(), locks = makeLocks(store), input = inputs();
    const plan = planOrdinaryScopedActivation(input), trace = [];
    const file = (node, profile) => path.join(root, node + '-' + profile);
    for (const { nodeId, profile, bytes } of input.before) fs.writeFileSync(file(nodeId, profile), bytes);
    const initialIdle = fs.statSync(file(idle, 'main')).ino;
    const read = (node, profile) => {
        const filename = file(node, profile);
        return { sha256: sha(fs.readFileSync(filename)), generation: String(fs.statSync(filename).ino) };
    };
    const change = (node, raw) => {
        fs.writeFileSync(file(node, 'main') + '.candidate', raw);
        fs.renameSync(file(node, 'main') + '.candidate', file(node, 'main'));
    };
    let ran = false, directReads = 0, identity;
    const adapter = {
        protocol: 'ordinary-scoped-exact-v1',
        async verifyScope(value) { identity = value; return true; },
        async readProfile(node, profile) { return read(node, profile); },
        async readDirect(node) { trace.push(['direct', node]); directReads++;
            return (fault === 'direct-drift' || fault === 'late-direct-drift' && directReads > 2) && node === idle
            ? sha('foreign') : input.nodes.find(row => row.id === node).direct; },
        async provePath(phase) {
            trace.push(phase);
            if (fault === 'same-byte-peer-replace' && phase === 'prepared') change(idle, fs.readFileSync(file(idle, 'main')));
            return fault !== phase && Buffer.from('fixture path proof');
        },
        async dispatch(ctx, submit) {
            if (fault === 'detached' && ctx.phase === 'cutover') { void submit(() => assert.fail('late handoff')); return {}; }
            return await submit(async ({ before, desired, expected, journalHead }) => {
                assert.ok(store.row.cutover && store.row.allowStaleUnlock === false);
                const saved = journal.read(store.row.cutover.scope, true);
                assert.equal(saved.head, journalHead);
                assert.equal(saved.pending.step.id, ctx.stepId);
                assert.deepEqual(read(ctx.nodeId, 'main'), expected);
                assert.deepEqual(fs.readFileSync(file(ctx.nodeId, 'main')), before);
                trace.push([ctx.direction, ctx.phase, ctx.nodeId]);
                if (ctx.direction === 'forward' && ctx.phase === 'cutover' && fault === 'generic') {
                    throw Object.assign(Error('SSH exit'), { code: 'REBUILD_NODE_COMMAND_FAILED', status: 'refused' });
                }
                if (ctx.direction === 'forward' && ((ctx.phase === 'cutover' && ['refusal', 'inverse-lost'].includes(fault)) ||
                    (ctx.stepId === 'step-1' && fault === 'first-refusal') || (ctx.stepId === 'step-5' && fault === 'retire-refusal')))
                    return Object.freeze({ type: 'refused' });
                change(ctx.nodeId, desired);
                if (ctx.direction === 'rollback' && fault === 'inverse-lost') throw Error('inverse reply lost');
                if (ctx.direction === 'forward' && ctx.phase === 'cutover' && fault === 'lost') throw Error('reply lost');
                return Object.freeze({ type: 'ack', pin: read(ctx.nodeId, 'main') });
            });
        },
        async verifyNative(ctx, reply) {
            if (reply.type === 'refused') return { outcome: 'refused', pin: read(ctx.nodeId, 'main'), evidence: Buffer.from('fixture no-effect certificate') };
            if (reply.type === 'ack') return { outcome: 'applied', pin: reply.pin, evidence: Buffer.from('fixture settled runtime certificate') };
        },
        async close() { trace.push('close'); return fault !== 'close'; },
    };
    const run = () => locks.run((verify, retain) => withNodes(input.nodes.map(n => n.id), () => activateOrdinaryScoped({
        plan, journal, artifacts, adapter, verify, retain,
        async settleBusiness({ mainPins }) {
            assert.equal(ran, false); ran = true;
            assert.equal(mainPins[idle], sha(input.before.find(x => x.nodeId === idle && x.profile === 'main').bytes));
            trace.push('commit');
            if (fault === 'same-byte-journal-replace') {
                const name = path.join(directory, fs.readdirSync(directory)[0]);
                fs.copyFileSync(name, name + '.copy');
                fs.renameSync(name + '.copy', name);
            }
            if (fault === 'commit') throw Error('commit ACK lost');
            return true;
        },
        async verifyBusiness({ status }) { trace.push('business-read'); return ran === (status === 'applied'); },
    })), { allowStaleUnlock: false });
    return { run, plan, trace, store, journal, directory, input, read, initialIdle, file, get identity() { return identity; } };
}

test('planner is pure and orders receiver publication, ingress cutover, then retirement', () => {
    assert.equal(process.env.NODE_ENV, 'production');
    assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'), false);
    const input = inputs(), plan = planOrdinaryScopedActivation(input);
    assert.deepEqual(plan.steps.map(({ nodeId, phase }) => [phase, nodeId]), [
        ['prepare', downstream], ['prepare', receiver], ['cutover', portal], ['retire', receiver], ['retire', portal],
    ]);
    assert.deepEqual(plan, planOrdinaryScopedActivation(input));
    for (const change of [
        x => { x.receiverId = idle; },
        x => { x.admissionSha256 = undefined; },
        x => { x.prepared = x.switched; },
        x => { x.after.find(r => r.profile === 'bridge').bytes = json({ rogue: true }); },
        x => { x.after.find(r => r.nodeId === idle && r.profile === 'main').bytes = json(relayMain([], [])); },
        x => { x.ownership[0].rules.push('shared'); },
        x => {
            const row = x.prepared.find(r => r.nodeId === receiver && r.profile === 'main');
            const profile = JSON.parse(row.bytes);
            profile.routing.rules.find(rule => rule.ruleTag === 'new-policy').inboundTag = ['old'];
            row.bytes = json(profile);
        },
    ]) {
        const bad = inputs(); change(bad);
        assert.equal(planOrdinaryScopedActivation(bad), undefined);
    }
});

test('applied cutover has global DIRECT proof, two route barriers, exact pins and handback', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assert.deepEqual(f.trace.slice(0, 2), [['direct', receiver], ['direct', idle]]);
    assert.deepEqual(f.trace.slice(2, 4), [['direct', receiver], ['direct', idle]]);
    assert.deepEqual(f.trace.filter(x => !Array.isArray(x) || x[0] === 'forward'), [
        ['forward', 'prepare', downstream], ['forward', 'prepare', receiver], 'prepared',
        ['forward', 'cutover', portal], 'cutover', ['forward', 'retire', receiver], ['forward', 'retire', portal], 'final',
        'commit', 'business-read', 'close', 'business-read', 'business-read',
    ]);
    assert.equal(fs.statSync(f.file(idle, 'main')).ino, f.initialIdle);
    assert.equal(f.store.row, null);
});

test('certified refusal reverses only durable ACKs, in reverse order, and never commits', async t => {
    const f = fixture(t, 'refusal');
    assert.deepEqual(await f.run(), { status: 'rolled-back', retryAllowed: false });
    assert.deepEqual(f.trace.filter(x => Array.isArray(x) && x[0] === 'rollback'), [
        ['rollback', 'prepare', receiver], ['rollback', 'prepare', downstream],
    ]);
    assert.equal(f.trace.includes('commit'), false);
    assert.equal(f.store.row, null);
    for (const row of f.input.before) assert.equal(f.read(row.nodeId, row.profile).sha256, sha(row.bytes));
});

for (const fault of ['generic', 'lost', 'detached', 'prepared', 'cutover', 'final', 'commit', 'close', 'late-direct-drift',
    'same-byte-peer-replace', 'same-byte-journal-replace']) {
    test(`${fault}: no rollback, retry or release`, async t => {
        const f = fixture(t, fault);
        await assert.rejects(f.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
        assert.ok(f.store.row.cutover);
        assert.equal(f.trace.some(x => Array.isArray(x) && x[0] === 'rollback'), false);
        const fresh = createFileCutoverJournal({ directory: f.directory });
        const saved = fresh.read(f.store.row.cutover.scope);
        assert.equal(saved.version, 4);
        assert.deepEqual(f.store.row.cutoverNodes, f.input.nodes.map(n => n.id).sort());
        const trace = [...f.trace];
        await assert.rejects(f.run, { code: 'REBUILD_BUSY' });
        assert.deepEqual(f.trace, trace);
    });
}

test('unchanged DIRECT peer drift stops the whole cohort before promotion or submission', async t => {
    const f = fixture(t, 'direct-drift');
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false });
    assert.deepEqual(f.trace, [['direct', receiver], ['direct', idle], 'close']);
    assert.equal(f.store.row, null);
});

test('native refusal at first handoff is not the legacy no-dispatch disposition', async t => {
    const f = fixture(t, 'first-refusal');
    assert.deepEqual(await f.run(), { status: 'refused', retryAllowed: false });
    const saved = f.journal.read(f.identity.scope);
    assert.equal(saved.status, 'refused');
    assert.equal(saved.restored.length, 0);
    assert.equal(f.store.row, null);
});

for (const frame of ['intent', 'ack']) test(`lost ${frame} fsync reply blocks the next effect despite a visible frame`, async t => {
    const f = fixture(t), sync = fs.fsyncSync;
    let faulted = false;
    t.mock.method(fs, 'fsyncSync', fd => {
        const file = fs.readlinkSync(`/proc/self/fd/${fd}`);
        sync(fd);
        if (faulted || !file.startsWith(f.directory + '/') || !file.endsWith('.jsonl')) return;
        const last = fs.readFileSync(file, 'utf8').trimEnd().split('\n').at(-1);
        if (JSON.parse(last).event.type === frame) { faulted = true; throw Error('fixture journal fsync reply lost'); }
    });
    await assert.rejects(f.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
    assert.equal(faulted, true);
    const effects = f.trace.filter(item => item[0] === 'forward' || item[0] === 'rollback');
    assert.deepEqual(effects, frame === 'intent' ? [] : [['forward', 'prepare', downstream]]);
    const saved = createFileCutoverJournal({ directory: f.directory }).read(f.store.row.cutover.scope);
    assert.equal(saved.confirmed.length, frame === 'intent' ? 0 : 1);
    assert.equal(Boolean(saved.pending), frame === 'intent');
});

test('retire refusal restores the old receiver before reverting ingress; inverse loss stops immediately', async t => {
    const f = fixture(t, 'retire-refusal');
    assert.deepEqual(await f.run(), { status: 'rolled-back', retryAllowed: false });
    assert.deepEqual(f.trace.filter(x => Array.isArray(x) && x[0] === 'rollback'), [
        ['rollback', 'retire', receiver], ['rollback', 'cutover', portal], ['rollback', 'prepare', receiver],
        ['rollback', 'prepare', downstream],
    ]);
    const g = fixture(t, 'inverse-lost');
    await assert.rejects(g.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    assert.deepEqual(g.trace.filter(x => Array.isArray(x) && x[0] === 'rollback'), [['rollback', 'prepare', receiver]]);
    assert.equal(g.journal.read(g.store.row.cutover.scope).pending.direction, 'rollback');
});
