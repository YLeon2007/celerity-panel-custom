'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual: equal } = require('node:util');
const { setImmediate: tick } = require('node:timers/promises');
const { makeLocks, withNodes, noDispatchHandedBack } = require('../rebuildLocks');
const { createFileCutoverJournal, reserveOrdinaryCutover } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { planOrdinaryScopedActivation, activateOrdinaryScoped, withOrdinaryScopedProgress } = require('../rebuildOrdinaryScopedApply');
const { markNativeFailure } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { scopedUnknownRefusalForError, projectOperationTransitRefusal, verifyScopedConnection } = require('../rebuildOrdinaryScopedRefusals');

const { deriveOrdinaryScopedStageImages } = require('../rebuildOrdinaryScopedStageImages');
const { createOrdinaryScopedReadBatch } = require('../rebuildOrdinaryScopedReadBatch');
const { stockFixture, P: portal, R: receiver, S: downstream, IDLE: idle, EAST, THIRD, sha, row } = require('./helpers/stockOrdinaryScoped');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');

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

function fixture(t, fault, stock = stockFixture(EAST, THIRD), preceding) {
    const root = preceding?.root ?? fs.mkdtempSync(path.join(os.tmpdir(), 'scoped-ordinary-'));
    if (!preceding) t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const directory = path.join(root, 'journal'), blobs = path.join(root, 'blobs');
    if (!preceding) { fs.mkdirSync(directory, { mode: 0o700 }); fs.mkdirSync(blobs, { mode: 0o700 }); }
    const journal = preceding?.journal ?? createFileCutoverJournal({ directory });
    const artifacts = preceding?.artifacts ?? createCutoverArtifactStore({ directory: blobs, key: randomBytes(32) });
    const store = preceding?.store ?? model(), locks = makeLocks(store, Date.now, { cutoverJournalDirectory: directory });
    const file = (node, profile) => path.join(root, node + '-' + profile);
    if (!preceding) for (const { nodeId, profile, bytes } of stock.current) fs.writeFileSync(file(nodeId, profile), bytes);
    const initialIdle = fs.statSync(file(idle, 'main')).ino;
    const read = (node, profile) => {
        const filename = file(node, profile);
        const s = fs.statSync(filename, { bigint: true });
        return { sha256: sha(fs.readFileSync(filename)), generation: [s.dev, s.ino, s.ctimeNs].join(':') };
    };
    const metadata = node => {
        const s = fs.statSync(file(node, 'main'));
        return [s.mode & 0o7777, s.uid, s.gid];
    };
    const change = (node, raw) => {
        fs.writeFileSync(file(node, 'main') + '.candidate', raw);
        fs.renameSync(file(node, 'main') + '.candidate', file(node, 'main'));
    };
    stock.current = stock.current.map(({ nodeId, profile }) => ({ nodeId, profile,
        bytes: fs.readFileSync(file(nodeId, profile)), ...read(nodeId, profile) }));
    stock.before = stock.current.map(({ bytes, ...pin }) => pin);
    for (const link of [...stock.links, ...stock.composition.links]) {
        link.rebuildAppliedMainSha256 = row(stock.before, link.portalNode).sha256;
    }
    const images = deriveOrdinaryScopedStageImages(stock);
    assert.ok(images);
    const input = images.plannerInput, plan = planOrdinaryScopedActivation(input), trace = [], dispatches = [], operands = [];
    assert.ok(plan);
    const directNodes = input.nodes.filter(node => node.direct).map(node => node.id).sort();
    const cards = stock.composition.nodes.map((node, i) => ({ ...node, machineId: (i + 1).toString(16).repeat(32) }));
    const readNodes = createOrdinaryScopedReadBatch(cards, new Map(cards.map(({ _id }) => [_id, {}])), new Map());
    let ran = false, directReads = 0, identity, scopeHeld = true;
    if (fault === 'opening-generation') change(idle, fs.readFileSync(file(idle, 'main')));
    const adapter = {
        protocol: 'ordinary-scoped-exact-v1',
        async verifyScope(value) {
            identity = value;
            if (fault?.startsWith('opening-ssh') && store.row?.cutover &&
                (fault !== 'opening-ssh-prepared' || journal.read(value.scope).barriers.length)) {
                await verifyScopedConnection({ async verifyMainConnection(note) {
                    if (fault !== 'opening-ssh-unbranded') note('connection');
                    throw Object.assign(Error('fixture-private SSH failure'), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
                } }, idle);
            }
            return scopeHeld;
        },
        async readProfile(node, profile) { return read(node, profile); },
        async readMainPreimage(node) {
            return { ...read(node, 'main'), metadata: metadata(node) };
        },
        async readDirect(node) { trace.push(['direct', node]); directReads++;
            return (fault === 'direct-drift' || fault === 'late-direct-drift' && directReads > directNodes.length) && node === idle
            ? sha('foreign') : input.nodes.find(row => row.id === node).direct; },
        async provePath(phase) {
            trace.push(phase);
            const estate = input[{ prepared: 'prepared', cutover: 'switched', final: 'after', restored: 'before' }[phase]];
            for (const { nodeId, profile, bytes } of estate) assert.deepEqual(fs.readFileSync(file(nodeId, profile)), bytes);
            if (fault === 'same-byte-peer-replace' && phase === 'prepared') change(idle, fs.readFileSync(file(idle, 'main')));
            if (fault === `throw-${phase}`) throw markNativeFailure(Object.assign(Error('fixture-private'),
                { code: 'GEO_EXEC', nodeId: idle }), 'PATH_REPLY:path-proof-exec', receiver);
            return fault !== phase && Buffer.from('fixture path proof');
        },
        async dispatch(ctx, submit) {
            if (!dispatches.length) assert.deepEqual(trace.filter(x => x[0] === 'direct').map(x => x[1]), [...directNodes, ...directNodes]);
            dispatches.push(ctx);
            if (fault === 'handoff-generation') change(idle, fs.readFileSync(file(idle, 'main')));
            if (fault === 'detached' && ctx.phase === 'cutover') { void submit(() => assert.fail('late handoff')); return {}; }
            return await submit(async ({ before, desired, expected, journalHead }) => {
                assert.ok(store.row.cutover && store.row.allowStaleUnlock === false);
                const saved = journal.read(store.row.cutover.scope, true);
                assert.equal(saved.head, journalHead);
                assert.equal(saved.pending.step.id, ctx.stepId);
                assert.deepEqual(read(ctx.nodeId, 'main'), expected);
                const id = ctx.direction === 'rollback' ? `${ctx.stepId}-inverse` : ctx.stepId;
                const sealed = artifacts.read({ plan: saved.plan, step: { id } }, 'confirmed', saved.pending.generation);
                assert.deepEqual(JSON.parse(sealed), { ...expected, metadata: metadata(ctx.nodeId) });
                assert.deepEqual(fs.readFileSync(file(ctx.nodeId, 'main')), before);
                operands.push({ ...ctx, before, desired, expected });
                trace.push([ctx.direction, ctx.phase, ctx.nodeId]);
                if (ctx.direction === 'forward' && ctx.phase === 'cutover' && fault === 'generic') {
                    throw Object.assign(Error('SSH exit'), { code: 'REBUILD_NODE_COMMAND_FAILED', status: 'refused' });
                }
                if (ctx.direction === 'forward' && ((ctx.phase === 'cutover' && ['refusal', 'inverse-lost'].includes(fault)) ||
                    (ctx.stepId === 'step-1' && fault === 'first-refusal') || (ctx.stepId === 'step-6' && fault === 'retire-refusal')))
                    return Object.freeze({ type: 'refused' });
                change(ctx.nodeId, desired);
                if (ctx.phase === 'cutover' && fault === 'fence') scopeHeld = false;
                if (ctx.direction === 'rollback' && fault === 'inverse-lost') throw Error('inverse reply lost');
                if (ctx.direction === 'forward' && ctx.phase === 'cutover' && fault === 'lost') throw Error('reply lost');
                return Object.freeze({ type: 'ack', pin: read(ctx.nodeId, 'main') });
            });
        },
        async verifyNative(ctx, reply) {
            if (reply.type === 'refused') return { outcome: 'refused', pin: read(ctx.nodeId, 'main'), evidence: Buffer.from('fixture no-effect certificate') };
            if (reply.type === 'ack') return { outcome: 'applied', pin: reply.pin, evidence: Buffer.from('fixture settled runtime certificate') };
        },
        async close() { trace.push('close'); return !['close', 'opening-ssh-drain'].includes(fault); },
    };
    const run = () => locks.run((verify, retain) => withNodes(input.nodes.map(n => n.id), () => activateOrdinaryScoped({
        plan, journal, artifacts, adapter, verify, retain, readNodes,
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
    })), { allowStaleUnlock: false, ordinaryMembership: true });
    return { run, plan, trace, dispatches, operands, store, journal, artifacts, root, directory, adapter,
        lockStatus: () => locks.status({ inspectCutover: true }), releaseCutover: ticket => locks.releaseCutover(ticket),
        input, images, read, initialIdle, file, get identity() { return identity; } };
}

test('only the exact issued stage input can authorize the planner', () => {
    assert.equal(process.env.NODE_ENV, 'production');
    assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'), false);
    const { plannerInput: input } = deriveOrdinaryScopedStageImages(stockFixture(EAST, THIRD));
    const plan = planOrdinaryScopedActivation(input);
    assert.deepEqual(plan.steps.map(({ nodeId, phase }) => [phase, nodeId]), [
        ['prepare', downstream], ['prepare', receiver], ['cutover', portal], ['retire', portal],
        ['retire', receiver], ['retire', downstream],
    ]);
    assert.deepEqual(plan, planOrdinaryScopedActivation(input));
    assert.equal(planOrdinaryScopedActivation({ ...input }), undefined);
    assert.throws(() => { input.prepareOrder.reverse(); }, TypeError);
    assert.throws(() => { input.nodes[0].id = idle; }, TypeError);
    assert.throws(() => { input.ownership[0].rules.push('unrelated'); }, TypeError);
    const main = row(input.switched, portal).bytes;
    main[0] ^= 1;
    assert.equal(planOrdinaryScopedActivation(input), undefined);
});

test('applied cutover has global DIRECT proof, two route barriers, exact pins and handback', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    const direct = [receiver, downstream, idle].map(id => ['direct', id]);
    assert.deepEqual(f.trace.slice(0, 6), [...direct, ...direct]);
    assert.deepEqual(f.trace.filter(x => !Array.isArray(x) || x[0] === 'forward'), [
        ['forward', 'prepare', downstream], ['forward', 'prepare', receiver], 'prepared',
        ['forward', 'cutover', portal], 'cutover', ['forward', 'retire', portal], ['forward', 'retire', receiver],
        ['forward', 'retire', downstream], 'final',
        'commit', 'business-read', 'close', 'business-read', 'business-read',
    ]);
    assert.equal(fs.statSync(f.file(idle, 'main')).ino, f.initialIdle);
    assert.equal(f.store.row, null);
});

for (const refusedCleanup of [undefined, 'close', 'release-ack'])
    test(`scoped MAIN mark group loss is pre-promotion; cleanup=${refusedCleanup ?? 'acknowledged'}`, async t => {
        const { configureMainDrift, MARK_UNCONFIRMED } = require('../mainDrift');
        const f = fixture(t, refusedCleanup);
        if (refusedCleanup === 'release-ack') f.store.deleteMany = async () => ({ acknowledged: false });
        const checked = [], attempts = new Map(), read = f.adapter.readProfile;
        f.adapter.readProfile = async (id, profile) => {
            const pin = await read(id, profile);
            checked.push([id, profile]);
            return pin;
        };
        configureMainDrift({ collection() { return {
            async findOne() { return null; },
            async updateMany({ _id }, { $set }, options) {
                // Both successful and lost replies can be visible; retain the observation at each write.
                attempts.set(_id, { operationId: $set.operationId, source: $set.source, majority: options.writeConcern.w,
                    checked: checked.length, promoted: !!f.store.row.cutover, stale: f.store.row.allowStaleUnlock,
                    journal: f.journal.read($set.operationId) });
                if (_id === receiver) throw Error('fixture lost majority ACK');
                return { acknowledged: true, matchedCount: 0, modifiedCount: 0, upsertedCount: 1, upsertedId: _id };
            },
        }; } }, { enabled: true });
        t.after(() => configureMainDrift());
        if (!refusedCleanup) {
            const outcome = await f.run();
            assert.equal(outcome.status, 'not-dispatched');
            assert.equal(outcome.retryAllowed, false);
            assert.deepEqual(outcome.failure, { phase: null, reason: MARK_UNCONFIRMED });
            assert.equal(noDispatchHandedBack(outcome), true);
            assert.equal(f.store.row, null);
        } else {
            if (refusedCleanup === 'close') await assert.rejects(f.run(), {
                code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true, retryAllowed: false,
            });
            else await assert.rejects(f.run(), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED' });
            assert.equal(f.store.row.allowStaleUnlock, false);
            assert.equal(f.store.row.cutover, undefined);
        }
        assert.deepEqual(new Set(attempts.keys()), new Set([portal, receiver, downstream]));
        for (const sample of attempts.values()) assert.deepEqual(sample, { operationId: f.identity.operationId,
            source: 'apply', majority: 'majority', checked: f.input.before.length, promoted: false, stale: false, journal: null });
        assert.equal(f.journal.read(f.identity.operationId), null);
        assert.deepEqual(f.dispatches, []);
        assert.deepEqual(f.operands, []);
        assert.equal(f.trace.filter(entry => entry === 'close').length, 1);
        assert.ok(!f.trace.includes('commit'));
        assert.ok(!f.store.trace.includes('promote'));
    });

for (const inverse of [false, true])
    test(`scoped MAIN group tracks final per-node publication with fresh inverse marks (${inverse})`, async t => {
        const f = fixture(t, inverse ? 'retire-refusal' : undefined);
        const beforeDispatch = [];
        const { drift, events, rows } = mainDriftWriterFixture(t, { beforeMark: id => {
            beforeDispatch.push([id, f.operands.length]);
        } });
        const result = await f.run();
        assert.equal(result.status, inverse ? 'rolled-back' : 'applied');
        assert.deepEqual(beforeDispatch.slice(0, 3), [[downstream, 0], [receiver, 0], [portal, 0]]);
        const inverses = f.operands.filter(operand => operand.direction === 'rollback').map(operand => operand.nodeId);
        assert.deepEqual(beforeDispatch.slice(3).map(([id]) => id), inverses);
        assert.equal(inverse, inverses.length > 0);
        if (!inverse) assert.deepEqual(events.filter(e => e.kind === 'confirm').map(e => e.id), [portal, receiver, downstream]);
        assert.deepEqual(new Set(rows.keys()), new Set([portal, receiver, downstream]));
        for (const id of rows.keys()) {
            assert.equal(rows.get(id).status, 'awaiting');
            await drift.readMainForDrift(id, () => fs.readFileSync(f.file(id, 'main')));
            assert.equal(rows.get(id).status, 'matched');
        }
    });

test('opening estate refusal waits for admitted peers before cleanup and leaves no intent', async t => {
    const f = fixture(t), read = f.adapter.readProfile;
    const held = withResolversForTest(), entered = withResolversForTest(), started = [];
    f.adapter.readProfile = async (id, profile) => {
        started.push([id, profile]);
        if (id === portal) return { ...await read(id, profile), sha256: sha('drift') };
        entered.resolve();
        await held.promise;
        return read(id, profile);
    };
    const result = f.run();
    try {
        await Promise.race([entered.promise, result]);
        await tick();
        assert.ok(started.some(([id, profile]) => id !== portal && profile === 'main'));
        assert.equal(f.trace.includes('close'), false);
        assert.ok(f.store.row);
    } finally { held.resolve(); await result; }
    const outcome = await result;
    assert.equal(outcome.status, 'not-dispatched');
    assert.deepEqual(outcome.transitRefusal.detail, { code: 'ESTATE', nodeId: portal, profile: 'main', pinDiff: 'digest' });
    assert.deepEqual(f.dispatches, []);
    assert.equal(f.store.row, null);
});

test('a slow advisory MAIN confirmation does not spend the held Apply deadline', async t => {
    const f = fixture(t);
    const { db, rows } = mainDriftWriterFixture(t);
    const collection = db.collection('c3maindrift');
    const originalUpdate = collection.updateMany.bind(collection);
    let expired = false, attempted = 0, allAfterClose = true;
    t.mock.method(collection, 'updateMany', async (filter, update, options) => {
        if (!Object.hasOwn(update.$set, 'expected')) return originalUpdate(filter, update, options);
        attempted++;
        allAfterClose &&= f.trace.includes('close') && f.trace.at(-1) === 'business-read';
        // Model a bounded Mongo call consuming the remaining held-wire time.
        expired = true;
        throw new Error('fixture diagnostic timeout');
    });
    const verify = f.adapter.verifyScope;
    f.adapter.verifyScope = async identity => !expired && verify(identity);

    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assert.equal(attempted, 3);
    assert.equal(allAfterClose, true);
    assert.equal(f.store.row, null);
    assert.deepEqual([...rows.values()].map(row => row.status), ['unknown', 'unknown', 'unknown']);
});

for (const first of ['forward', 'reverse']) for (const middle of ['forward', 'reverse']) {
    test(`stock ${first}/${middle} add, swap and confirmed withdrawal run on one estate`, async t => {
        const options = { first, middle };
        const add = fixture(t, undefined, stockFixture(null, EAST, options));
        const prepares = first === 'reverse' ? [downstream, receiver, portal] : [downstream, receiver];
        assert.deepEqual(add.plan.steps.map(s => s.nodeId), [...prepares, portal]);
        assert.deepEqual(await add.run(), { status: 'applied', retryAllowed: false });

        const swap = fixture(t, undefined, stockFixture(EAST, THIRD, options), add);
        assert.equal(swap.images.cas.publicationBeforeSha256, add.images.cas.publicationAfterSha256);
        assert.deepEqual(swap.input.before, add.input.after);
        assert.deepEqual(swap.plan.steps.map(s => s.nodeId), [...prepares, portal, portal, receiver, downstream]);
        assert.deepEqual(await swap.run(), { status: 'applied', retryAllowed: false });

        const inverse = stockFixture(THIRD, null, options);
        for (const file of inverse.target) {
            assert.deepEqual(JSON.parse(file.bytes), JSON.parse(row(add.input.before, file.nodeId, file.profile).bytes));
        }
        inverse.target = add.input.before; // Offer the exact original stock bytes, including their formatting.
        const withdraw = fixture(t, undefined, inverse, swap);
        assert.equal(withdraw.images.cas.publicationBeforeSha256, swap.images.cas.publicationAfterSha256);
        assert.equal(withdraw.images.cas.publicationAfterSha256, add.images.cas.publicationBeforeSha256);
        assert.deepEqual(withdraw.input.before, swap.input.after);
        assert.deepEqual(withdraw.input.before, withdraw.input.prepared);
        assert.deepEqual(withdraw.plan.steps.map(s => [s.phase, s.nodeId]), [
            ['cutover', portal], ['retire', portal], ['retire', receiver], ['retire', downstream],
        ]);
        assert.deepEqual(await withdraw.run(), { status: 'applied', retryAllowed: false });
        assert.deepEqual(withdraw.operands[0].before, row(swap.input.after, portal).bytes);
        assert.deepEqual(withdraw.operands[0].desired, row(withdraw.input.switched, portal).bytes);
        assert.deepEqual(withdraw.operands[1].desired, row(add.input.before, portal).bytes);
        assert.ok(withdraw.trace.indexOf('prepared') < withdraw.trace.findIndex(event => event[0] === 'forward'));
        assert.ok(withdraw.trace.indexOf('cutover') < withdraw.trace.findIndex(event => event[1] === 'retire'));
        for (const { nodeId, profile, bytes } of add.input.before) {
            assert.deepEqual(fs.readFileSync(withdraw.file(nodeId, profile)), bytes);
            if (profile === 'bridge' || ![portal, receiver, downstream].includes(nodeId)) {
                const { sha256, generation } = row(add.images.cas.before, nodeId, profile);
                assert.deepEqual(withdraw.read(nodeId, profile), { sha256, generation });
            }
        }
        assert.equal(withdraw.store.row, null);
    });
}

test('a shared carrier can apply and refuse a single cutover with no prepare writes', async t => {
    const options = { legacy: true, middle: 'reverse', edit: ({ links }) => { links[0].rebuildExit.relayGeo = true; } };
    const f = fixture(t, undefined, stockFixture(null, EAST, options));
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assert.deepEqual(f.trace.filter(event => typeof event === 'string' || event[0] === 'forward').slice(0, 4), [
        'prepared', ['forward', 'cutover', portal], 'cutover', 'final',
    ]);
    const g = fixture(t, 'first-refusal', stockFixture(EAST, null, options), f);
    assert.deepEqual(await g.run(), { status: 'refused', retryAllowed: false });
    assert.deepEqual(g.trace.filter(event => event[0] === 'forward' || event[0] === 'rollback'), [['forward', 'cutover', portal]]);
    assert.equal(g.store.row, null);
});

test('an unproved withdrawal fallback stops before the first dispatch and retains the promoted fence', async t => {
    const f = fixture(t, 'prepared', stockFixture(EAST, null));
    await assert.rejects(f.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    assert.equal(f.dispatches.length, 0);
    assert.deepEqual(f.journal.read(f.store.row.cutover.scope).barriers, []);
});

const unknownCode = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
for (const [fault, diagnostic, stepId, direction] of [
    ['throw-prepared', `BARRIER:prepared:PATH_REPLY:path-proof-exec:${receiver}`],
    ['throw-cutover', `BARRIER:cutover:PATH_REPLY:path-proof-exec:${receiver}`],
    ['throw-final', `BARRIER:final:PATH_REPLY:path-proof-exec:${receiver}`],
    ['generic', `STEP:cutover:PATH_UNPROVED:${portal}`, 'step-3', 'forward'],
    ['inverse-lost', `STEP:prepare:PATH_UNPROVED:${receiver}`, 'step-2', 'rollback'],
]) test(`${fault}: append a redacted v4 failure and expose the same unknown detail`, async t => {
    const f = fixture(t, fault);
    const detail = { code: diagnostic, nodeId: diagnostic.split(':').at(-1) };
    const expected = { code: unknownCode, detail };
    await assert.rejects(f.run, error => {
        assert.equal(error.retryAllowed, false);
        assert.deepEqual(scopedUnknownRefusalForError(error), expected);
        assert.deepEqual(projectOperationTransitRefusal(expected, 'unknown'), expected);
        assert.equal(projectOperationTransitRefusal(expected, 'refused'), undefined);
        return true;
    });
    const saved = createFileCutoverJournal({ directory: f.directory }).read(f.store.row.cutover.scope);
    assert.equal(saved.status, 'unknown');
    assert.deepEqual(saved.failure, { detail, ...(stepId && { stepId, direction }) });
    assert.equal(saved.pending?.step.id, stepId);
    const raw = fs.readFileSync(path.join(f.directory, fs.readdirSync(f.directory)[0]), 'utf8');
    assert.deepEqual(JSON.parse(raw.trimEnd().split('\n').at(-1)).event, { type: 'failure', ...saved.failure });
    assert.doesNotMatch(raw, /fixture-private|SSH exit|inverse reply lost/);
    assert.equal(f.trace.includes('commit'), false);
    assert.deepEqual(f.store.trace, ['promote']);
    assert.deepEqual(await f.lockStatus(), { locked: true, stale: false,
        cutover: { phase: 'unknown', operationId: saved.plan.operationId, detail } });
    await assert.rejects(() => f.releaseCutover('a'.repeat(64)), { code: 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' });
});

test('v4 native failure rejects raw values and binds new fields to the pending intent', async t => {
    const f = fixture(t);
    const scope = randomUUID();
    const plan = { scope, operationId: scope, fenceId: randomUUID(), ...f.plan };
    const { id: stepId, phase, nodeId } = plan.steps[0];
    const detail = { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action: 'reconcile',
        reason: 'REBUILD_AGENT_RECONCILE_UNPROVED', checkId: 'deadline' };
    const failure = { type: 'failure', stepId, direction: 'forward', detail };
    const pin = () => ({ id: randomUUID(), sha256: 'a'.repeat(64) });
    await reserveOrdinaryCutover(f.journal, plan, ({ record }) => {
        assert.throws(() => record(failure), /JOURNAL_INVALID/);
        record({ type: 'intent', direction: 'forward', stepId, before: pin(), desired: pin(), generation: pin() });
        for (const mutation of [
            { action: 'release' }, { reason: 'REBUILD_MAIN_WIRE_UNLISTED' }, { checkId: 'fixture-private' },
            { reason: 'REBUILD_MAIN_LOCK_UNPROVED' }, { transportCode: 'Keepalive timeout\n' },
            { frameCheck: 'fixture-private' }, { stderr: 'fixture-private' },
        ]) assert.throws(() => record({ ...failure, detail: { ...detail, ...mutation } }), /JOURNAL_INVALID/);
        record(failure);
    });
    assert.deepEqual(createFileCutoverJournal({ directory: f.directory }).read(scope).failure,
        { detail, stepId, direction: 'forward' });
});

test('v4 initial read refusal requires the exact first forward intent and cannot follow a failure', async t => {
    const f = fixture(t);
    for (const mode of ['clean', 'prior-failure', 'prior-ack', 'rollback']) {
        const scope = randomUUID(), plan = { scope, operationId: scope, fenceId: randomUUID(), ...f.plan };
        const pin = () => ({ id: randomUUID(), sha256: 'a'.repeat(64) });
        const intent = (step, direction = 'forward') => ({ type: 'intent', direction, stepId: step.id,
            before: pin(), desired: pin(), generation: pin() });
        await reserveOrdinaryCutover(f.journal, plan, ({ record }) => {
            const [first, second] = plan.steps;
            const detailFor = step => ({ code: `STEP:${step.phase}:NATIVE_STEP:${step.nodeId}`, nodeId: step.nodeId,
                action: 'read', reason: 'REBUILD_MAIN_RUNTIME_UNPROVED' });
            const eventFor = (step, intentHead) => ({ type: 'initial-read-refused', stepId: step.id, intentHead,
                detail: detailFor(step) });
            assert.throws(() => record(eventFor(first, 'a'.repeat(64))), /JOURNAL_INVALID/);
            const firstHead = record(intent(first)).head;
            const event = eventFor(first, firstHead);
            assert.throws(() => record({ type: 'no-dispatch' }), /JOURNAL_INVALID/);
            if (mode === 'prior-failure') {
                record({ type: 'failure', direction: 'forward', stepId: first.id, detail: event.detail });
                assert.throws(() => record(event), /JOURNAL_INVALID/);
            } else if (mode === 'prior-ack' || mode === 'rollback') {
                record({ type: 'ack', confirmed: pin() });
                const next = record(intent(second));
                if (mode === 'rollback') {
                    record({ type: 'refused', proof: pin() });
                    assert.throws(() => record(eventFor(first, record(intent(first, 'rollback')).head)), /JOURNAL_INVALID/);
                } else assert.throws(() => record(eventFor(second, next.head)), /JOURNAL_INVALID/);
            } else {
                for (const wrong of [{ intentHead: 'b'.repeat(64) }, { stepId: second.id }, { detail: detailFor(second) },
                    { detail: { ...event.detail, action: 'stop' } }, { detail: { ...event.detail, checkId: 'fixture-private' } },
                    { detail: { ...event.detail, transportCode: 'SSH_HELD_PROTOCOL' } }]) {
                    assert.throws(() => record({ ...event, ...wrong }), /JOURNAL_INVALID/);
                }
                assert.equal(record(event).status, 'not-dispatched');
                assert.throws(() => record(intent(first)), /JOURNAL_INVALID/);
            }
        });
        const tail = createFileCutoverJournal({ directory: f.directory }).read(scope, true);
        assert.equal(tail.status, mode === 'clean' ? 'not-dispatched' : 'unknown');
        assert.equal(Boolean(tail.pending), mode !== 'clean');
    }
});

test('v4 binds panel observation timing and fence fields to the reconcile check', async t => {
    const f = fixture(t);
    for (const [check, fields] of [['MAIN_OBSERVE_EXEC', { observeCause: 'exec-timeout', elapsedMs: 0 }],
        ['ADMISSION_CONNECTION_ISSUE', { fence: 'after-serving' }]]) {
        const scope = randomUUID(), plan = { scope, operationId: scope, fenceId: randomUUID(), ...f.plan };
        const { id: stepId, phase, nodeId } = plan.steps[0];
        const detail = { code: `STEP:${phase}:${check}:${nodeId}`, nodeId, action: 'verify-reconciled', ...fields };
        const failure = { type: 'failure', stepId, direction: 'forward', detail };
        const pin = () => ({ id: randomUUID(), sha256: 'a'.repeat(64) });
        await reserveOrdinaryCutover(f.journal, plan, ({ record }) => {
            assert.throws(() => record(failure), /JOURNAL_INVALID/);
            record({ type: 'intent', direction: 'forward', stepId, before: pin(), desired: pin(), generation: pin() });
            for (const mutation of [{ action: 'reconcile' }, { elapsedMs: -1 }, { elapsedMs: 1800001 },
                { elapsedMs: '0' }, { elapsedMs: 0.25 }, { observeCause: 'fixture-private' },
                { fence: 'fixture-private' }, { stderr: 'fixture-private' },
                ...(check === 'MAIN_OBSERVE_EXEC' ? [{ fence: 'after-serving' }, { observeCause: undefined }] :
                    [{ observeCause: 'authority', elapsedMs: 0 }])]) {
                assert.throws(() => record({ ...failure, detail: { ...detail, ...mutation } }), /JOURNAL_INVALID/);
            }
            record(failure);
        });
        assert.deepEqual(createFileCutoverJournal({ directory: f.directory }).read(scope).failure,
            { detail, stepId, direction: 'forward' });
    }
});

test('failure append refusal leaves the original diagnostic and the lock in place', async t => {
    const f = fixture(t, 'throw-prepared'), write = fs.writeSync;
    let refused = false;
    t.mock.method(fs, 'writeSync', (fd, data, ...args) => {
        if (Buffer.isBuffer(data) && data.includes(Buffer.from('"type":"failure"'))) {
            refused = true;
            throw Error('fixture-private write failure');
        }
        return write(fd, data, ...args);
    });
    await assert.rejects(f.run, error => {
        assert.equal(scopedUnknownRefusalForError(error)?.detail.code, `BARRIER:prepared:PATH_REPLY:path-proof-exec:${receiver}`);
        return true;
    });
    assert.equal(refused, true);
    assert.deepEqual(f.store.trace, ['promote']);
    assert.equal(f.journal.read(f.store.row.cutover.scope).failure, undefined);
    assert.equal(f.dispatches.length, 2);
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

for (const fault of ['generic', 'lost', 'fence', 'detached', 'prepared', 'cutover', 'final', 'commit', 'close', 'late-direct-drift',
    'handoff-generation', 'same-byte-peer-replace', 'same-byte-journal-replace']) {
    test(`${fault}: no rollback, retry or release`, async t => {
        const f = fixture(t, fault);
        await assert.rejects(f.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', retryAllowed: false });
        assert.ok(f.store.row.cutover);
        assert.equal(f.trace.some(x => Array.isArray(x) && x[0] === 'rollback'), false);
        const fresh = createFileCutoverJournal({ directory: f.directory });
        const saved = fresh.read(f.store.row.cutover.scope);
        assert.equal(saved.version, 4);
        if (['lost', 'fence', 'cutover'].includes(fault)) {
            assert.deepEqual(f.operands.map(op => op.phase), ['prepare', 'prepare', 'cutover']);
            assert.equal(saved.pending?.step.phase, fault === 'cutover' ? undefined : 'cutover');
            assert.deepEqual(saved.barriers.map(b => b.phase), ['prepared']);
            assert.equal(f.trace.includes('commit'), false);
        }
        if (fault === 'late-direct-drift') assert.equal(f.dispatches.length, 0);
        if (fault === 'handoff-generation') {
            assert.equal(f.dispatches.length, 1);
            assert.equal(f.operands.length, 0);
        }
        assert.deepEqual(f.store.row.cutoverNodes, f.input.nodes.map(n => n.id).sort());
        const trace = [...f.trace];
        await assert.rejects(f.run, { code: 'REBUILD_BUSY' });
        assert.deepEqual(f.trace, trace);
    });
}

test('unchanged DIRECT peer drift stops the whole cohort before promotion or submission', async t => {
    const f = fixture(t, 'direct-drift');
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'DIRECT', nodeId: idle } } });
    assert.deepEqual(f.trace, [['direct', receiver], ['direct', downstream], ['direct', idle], 'close']);
    assert.equal(f.store.row, null);
});

test('opening same-SHA drift refuses the admitted generation before promotion', async t => {
    const f = fixture(t, 'opening-generation');
    const opening = row(f.images.cas.before, idle);
    assert.equal(f.read(idle, 'main').sha256, opening.sha256);
    assert.notEqual(f.read(idle, 'main').generation, opening.generation);
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED',
            detail: { code: 'ESTATE', nodeId: idle, profile: 'main', pinDiff: 'generation' } } });
    assert.equal(f.dispatches.length, 0);
    assert.deepEqual(f.store.trace, ['delete']);
    assert.deepEqual(fs.readdirSync(f.directory), []);
});

test('native refusal at first handoff is not the legacy no-dispatch disposition', async t => {
    const f = fixture(t, 'first-refusal');
    assert.deepEqual(await f.run(), { status: 'refused', retryAllowed: false });
    const saved = f.journal.read(f.identity.scope);
    assert.equal(saved.status, 'refused');
    assert.equal(saved.restored.length, 0);
    assert.equal(f.store.row, null);
});

for (const fault of ['opening-ssh', 'opening-ssh-prepared', 'opening-ssh-unbranded', 'opening-ssh-drain', 'opening-ssh-owner',
    'opening-ssh-promote-ack', 'opening-ssh-tail-replaced', 'opening-ssh-delete-ack']) {
    test(`${fault}: promoted handback requires the acknowledged opening, owner, journal and drain`, async t => {
        const f = fixture(t, fault, fault === 'opening-ssh-prepared' ? stockFixture(EAST, null) : undefined);
        const released = ['opening-ssh', 'opening-ssh-prepared'].includes(fault);
        if (fault === 'opening-ssh-promote-ack') {
            const update = f.store.updateMany;
            t.mock.method(f.store, 'updateMany', async (...args) => {
                await update(...args);
                throw Error('promotion ACK lost');
            });
        } else if (fault === 'opening-ssh-owner') {
            const find = f.store.findOne;
            t.mock.method(f.store, 'findOne', async q => {
                if (f.store.row?.cutover && f.trace.includes('close')) return null;
                return find(q);
            });
        } else if (fault === 'opening-ssh-tail-replaced') {
            const find = f.store.findOne;
            let replaced = false;
            t.mock.method(f.store, 'findOne', async q => {
                const scope = f.store.row?.cutover?.scope;
                if (!replaced && scope && f.journal.read(scope)?.status === 'not-dispatched') {
                    const file = path.join(f.directory, fs.readdirSync(f.directory)[0]);
                    fs.copyFileSync(file, file + '.copy');
                    fs.renameSync(file + '.copy', file);
                    replaced = true;
                }
                return find(q);
            });
        } else if (fault === 'opening-ssh-delete-ack') {
            t.mock.method(f.store, 'deleteMany', async () => { throw Error('delete ACK lost'); });
        }
        if (released) {
            const result = await f.run();
            assert.equal(noDispatchHandedBack(result), true);
            assert.deepEqual(result, { status: 'not-dispatched', retryAllowed: false,
                transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:SSH', nodeId: idle } } });
            assert.deepEqual(f.store.trace, ['promote', 'delete']);
            assert.equal(f.store.row, null);
        } else {
            const code = fault === 'opening-ssh-delete-ack' ? 'REBUILD_LOCK_RELEASE_UNCONFIRMED' : unknownCode;
            await assert.rejects(f.run, { code });
            assert.deepEqual(f.store.trace, ['promote']);
            assert.ok(f.store.row.cutover);
        }
        assert.deepEqual(f.dispatches, []);
        assert.equal(f.trace.filter(x => x === 'close').length, 1);
        const tail = f.journal.read(f.identity.scope);
        if (fault === 'opening-ssh-promote-ack') assert.equal(tail, null);
        else {
            const terminal = released || ['opening-ssh-tail-replaced', 'opening-ssh-delete-ack'].includes(fault);
            assert.equal(tail.status === 'not-dispatched', terminal);
            assert.equal(tail.pending, null);
            assert.deepEqual(tail.confirmed, []);
            if (fault === 'opening-ssh-prepared') assert.deepEqual(tail.barriers.map(x => x.phase), ['prepared']);
        }
    });
}

for (const frame of ['intent', 'ack', 'no-dispatch']) test(`lost ${frame} fsync reply blocks the next effect despite a visible frame`, async t => {
    const f = fixture(t, frame === 'no-dispatch' ? 'opening-ssh' : undefined), sync = fs.fsyncSync;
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
    assert.deepEqual(effects, frame === 'ack' ? [['forward', 'prepare', downstream]] : []);
    const saved = createFileCutoverJournal({ directory: f.directory }).read(f.store.row.cutover.scope);
    assert.equal(saved.confirmed.length, frame === 'ack' ? 1 : 0);
    assert.equal(Boolean(saved.pending), frame === 'intent');
    if (frame === 'no-dispatch') assert.equal(saved.status, 'not-dispatched');
});

test('retire refusal restores the old receiver before reverting ingress; inverse loss stops immediately', async t => {
    const f = fixture(t, 'retire-refusal');
    assert.deepEqual(await f.run(), { status: 'rolled-back', retryAllowed: false });
    assert.deepEqual(f.trace.filter(x => Array.isArray(x) && x[0] === 'rollback'), [
        ['rollback', 'retire', receiver], ['rollback', 'retire', portal], ['rollback', 'cutover', portal], ['rollback', 'prepare', receiver],
        ['rollback', 'prepare', downstream],
    ]);
    for (const inverse of f.operands.filter(op => op.direction === 'rollback')) {
        const forward = f.operands.find(op => op.direction === 'forward' && op.stepId === inverse.stepId);
        assert.deepEqual(inverse.desired, forward.before);
        assert.deepEqual(inverse.before, forward.desired);
    }
    const g = fixture(t, 'inverse-lost');
    await assert.rejects(g.run, { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    assert.deepEqual(g.trace.filter(x => Array.isArray(x) && x[0] === 'rollback'), [['rollback', 'prepare', receiver]]);
    assert.equal(g.journal.read(g.store.row.cutover.scope).pending.direction, 'rollback');
});


test('scoped progress does not change the native, journal or business sequence', async t => {
    const a = fixture(t), b = fixture(t);
    const baseline = await a.run();
    const steps = [], plans = [];
    const progress = { advance: (...stage) => steps.push(stage), plan: plan => plans.push(plan) };
    const names = new Map([[portal, 'Portal'], [receiver, 'Receiver'], [downstream, 'Downstream']]);
    assert.deepEqual(await withOrdinaryScopedProgress(progress, id => names.get(id), b.run), baseline);
    assert.deepEqual(b.trace, a.trace);
    assert.deepEqual(b.store.trace, a.store.trace);
    // An inode/mtime generation is local to each fixture. Preserve equality and
    // rotation relationships, while comparing the exact profile bytes and digests.
    const protocol = operands => {
        const generations = new Map();
        return operands.map(({ identity, expected: { generation, ...pin }, ...args }) => {
            if (!generations.has(generation)) generations.set(generation, generations.size);
            return { ...args, expected: { ...pin, generation: generations.get(generation) } };
        });
    };
    assert.deepEqual(protocol(b.operands), protocol(a.operands));
    assert.deepEqual(steps, [...b.plan.steps.flatMap(({ nodeId, phase }, i, rows) => [
        ...(phase === 'cutover' ? [['traffic']] : []),
        ['publish', names.get(nodeId), i + 1, rows.length], ['verify', names.get(nodeId), i + 1, rows.length],
        ...(phase === 'cutover' ? [['traffic']] : []),
    ]), ['traffic'], ['settle'], ['finish']]);
    assert.deepEqual(plans, [['prepare', ...steps.map(([step]) => step)]]);
});
