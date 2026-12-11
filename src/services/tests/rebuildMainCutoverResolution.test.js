'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { createFileCutoverJournal, createScopedCutoverExecutor, reserveOrdinaryCutover } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { createMainCutoverResolution, collectionName } = require('../rebuildMainCutoverResolution');
const { observeMain } = require('../rebuildMainAuthority');

const nodeA = 'a'.repeat(24), nodeB = 'b'.repeat(24);
const agentlessPeer = 'c'.repeat(24);
const phases = ['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile'];
const bytes = marker => Buffer.from(JSON.stringify({ inbounds: [], marker, secret: 'private fixture' }));
const json = value => Buffer.from(JSON.stringify(value));
const sha = value => createHash('sha256').update(value).digest('hex');

async function fixture(t, options = {}) {
    const directory = fs.mkdtempSync(path.join(process.env.TMPDIR || require('node:os').tmpdir(), 'main-resolve-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const journal = createFileCutoverJournal({ directory });
    const artifacts = createCutoverArtifactStore({ directory, key: randomBytes(32) });
    const scope = randomUUID(), fenceId = randomUUID();
    const identity = { scope, operationId: scope, fenceId, planDigest: sha('fixture plan') };
    const rows = options.rows ?? [[nodeA, 'initial-A', 'one-A'], [nodeB, 'initial-B', 'one-B'], [nodeA, 'one-A', 'two-A']];
    const steps = rows.map(([nodeId, before, after], i) => options.scoped
        ? { id: `step-${i + 1}`, phase: options.prepareFirst ? (i ? 'cutover' : 'prepare') : (i ? 'retire' : 'cutover'),
            nodeId, beforeSha256: sha(bytes(before)), afterSha256: sha(bytes(after)) }
        : { id: `prepare-${i + 1}`, phase: 'prepare', window: 'main-agent' });
    const roster = [...new Set([...rows.map(([nodeId]) => nodeId), ...(options.observerPeers ?? [])])].sort();
    const plan = { ...identity, steps }, current = new Map(), byStep = new Map(steps.map((step, i) => [step.id, rows[i]]));
    const events = [], receipts = new Map();
    let generation = 1;
    function snapshot(data) {
        return { data: data.toString('base64'), metadata: [384, 0, 0], generation: ['1', String(generation++), '3'], xray: [17, 'a'.repeat(32)] };
    }
    function set(node, data, agent = 'ready', loaded = true, canStart = false) {
        current.set(node, { snapshot: snapshot(data), agent, loaded, canStart });
    }
    for (const [node, before] of rows) if (!current.has(node)) set(node, bytes(before));
    for (const node of roster) if (!current.has(node)) set(node, bytes('unchanged'));
    const pinFor = (node, profile) => profile === 'bridge' ? { sha256: sha('bridge'), generation: '0:0:0' } : {
        sha256: sha(Buffer.from(current.get(node).snapshot.data, 'base64')),
        generation: current.get(node).snapshot.generation.join(':'),
    };
    const savedPublication = new Map();
    const executor = createScopedCutoverExecutor({ journal, adapter: {
        verifyFence: () => true,
        capture(ctx) {
            const [node, , after] = byStep.get(ctx.step.id);
            const before = current.get(node).snapshot;
            return { before: artifacts.seal(ctx, 'before', json(options.paired ? { ...before, agentConfig: {} } : before)),
                desired: artifacts.seal(ctx, 'desired', bytes(after)) };
        },
        captureMainPublication(ctx) {
            const [node, , after] = byStep.get(ctx.step.id);
            const { xray, ...before } = current.get(node).snapshot;
            const desired = ctx.direction === 'forward' ? bytes(after) : savedPublication.get(ctx.step.id);
            if (ctx.direction === 'forward') savedPublication.set(ctx.step.id, Buffer.from(before.data, 'base64'));
            return { before: artifacts.seal(ctx, `publication-${ctx.direction}-before`, json(before)),
                desired: artifacts.seal(ctx, `publication-${ctx.direction}-desired`, desired) };
        },
        dispatch(ctx, submit) {
            const [node, , after] = byStep.get(ctx.step.id);
            return submit(async checkpoint => {
                let receipt = null;
                for (const phase of phases) {
                    receipt = await checkpoint(phase, receipt, () => {
                        const pending = options.pending ?? { stepId: steps.at(-1).id, direction: 'forward', phase: 'agent-start' };
                        const intended = pending.stepId === ctx.step.id && pending.direction === ctx.direction && pending.phase === phase;
                        if (intended && pending.before) throw Error('missing historical acknowledgment');
                        if (phase === 'agent-stop') {
                            current.get(node).agent = 'stopped';
                            if (options.drained && ctx.direction === 'forward') set(node, bytes(options.drained), 'stopped');
                        }
                        if (phase === 'main-publication') set(node, ctx.direction === 'forward' ? bytes(after) : savedPublication.get(ctx.step.id), 'stopped', false);
                        if (phase === 'xray-restart') current.get(node).loaded = true;
                        if (phase === 'agent-start') current.get(node).agent = 'ready';
                        if (intended) throw Error('missing historical acknowledgment');
                    });
                }
                return receipt;
            });
        },
        verify(ctx) {
            const [node] = byStep.get(ctx.step.id);
            return artifacts.seal(ctx, 'confirmed', json(current.get(node).snapshot));
        },
        prove: () => true,
        verifyTerminal: ctx => ctx.direction === 'forward' && !options.applied ? false :
            artifacts.seal(ctx, 'confirmed', Buffer.from('historic proof')),
        observe: () => assert.fail('old executor must stay idle'),
    } });
    const execution = options.scoped ? await reserveOrdinaryCutover(journal, plan, tx => {
        const seal = (id, side, data) => artifacts.seal({ plan, step: { id } }, side, data);
        const barrier = phase => tx.record({ type: 'barrier', phase, proof: seal(`barrier-${phase}`, 'confirmed', bytes('path')) });
        const intent = (step, [nodeId, source, target], direction = 'forward') => {
            const id = direction === 'forward' ? step.id : `${step.id}-inverse`;
            const start = current.get(nodeId).snapshot;
            const pin = { sha256: sha(bytes(source)), generation: start.generation.join(':') };
            if (options.scopedIntentMetadata) pin.metadata = start.metadata;
            tx.record({ type: 'intent', direction, stepId: step.id,
                before: seal(id, 'before', bytes(source)), desired: seal(id, 'desired', bytes(target)),
                generation: seal(id, 'confirmed', json(pin)) });
        };
        if (steps[0].phase === 'cutover') barrier('prepared');
        const step = steps[0], [nodeId, , target] = rows[0];
        intent(step, rows[0]);
        if (options.noAck) {
            if (options.prepareFirst) tx.record({ type: 'failure', stepId: step.id, direction: 'forward',
                detail: { code: `STEP:prepare:PATH_UNPROVED:${nodeId}`, nodeId } });
            return;
        }
        set(nodeId, bytes(target));
        const { generation, metadata, xray } = current.get(nodeId).snapshot;
        const readback = { sha256: step.afterSha256, generation: generation.join(':') };
        const evidence = { journalHead: tx.state().head, beforeSha256: sha('guarded before'), metadata, generation, xray,
            runtimeProofSha256: sha('runtime fixture') };
        tx.record({ type: 'ack', confirmed: seal(`${step.id}-result`, 'confirmed',
            Buffer.from(`${JSON.stringify(readback)}\n${JSON.stringify(evidence)}\nruntime fixture`)) });
        if (options.scopedNext || options.scopedApplied) barrier('cutover');
        if (options.scopedNext) {
            intent(steps[1], rows[1]);
            if (options.scopedNext === 'inverse') {
                tx.record({ type: 'refused', proof: seal('step-2-result', 'confirmed', bytes('no effect')) });
                intent(step, [nodeId, target, rows[0][1]], 'rollback');
            }
        }
        if (options.failure) tx.record({ type: 'failure', detail: { code: `BARRIER:cutover:PATH_EXEC:${nodeId}`, nodeId } });
        if (options.scopedApplied) {
            const pins = Object.fromEntries(roster.flatMap(peer => [
                [`${peer}:main`, pinFor(peer, 'main')], [`${peer}:bridge`, pinFor(peer, 'bridge')],
            ]));
            const evidence = { evidenceKind: 'serving-router-observations', phase: 'final', binding: sha('binding'),
                hosts: roster.map(peer => [peer, sha(peer)]) };
            tx.record({ type: 'finish', status: 'applied', proof: seal('terminal', 'confirmed',
                Buffer.from(`${JSON.stringify(pins)}\n${JSON.stringify(evidence)}`)) });
        }
    }) : options.v4 ? await reserveOrdinaryCutover(journal, { ...identity, steps: [{ id: 'step-1', phase: 'cutover',
        nodeId: nodeA, beforeSha256: sha('old'), afterSha256: sha('new') }] }, () => {}) : await executor.execute(plan);
    const original = journal.read(scope);
    const file = path.join(directory, `cutover-${sha(scope)}.jsonl`), oldBytes = fs.readFileSync(file);
    const retained = { _id: 'apply', cutover: identity, cutoverNodes: roster };
    let lock = retained, live = false;
    const model = {
        insertError: () => false, releaseMode: 'ok', apply: async (work) => {
            set(work.nodeId, work.target.bytes);
            return true;
        },
    };
    const db = { db: { collection(name) {
        assert.equal(name, collectionName);
        return {
            async findOne({ _id }, opts) {
                assert.equal(opts.readPreference, 'primary');
                assert.equal(opts.readConcern.level, 'majority');
                return structuredClone(receipts.get(_id) ?? null);
            },
            async insertOne(row, opts) {
                if (opts.session) assert.equal(opts.session, model.session);
                else assert.equal(opts.writeConcern.w, 'majority');
                assert(!receipts.has(row._id));
                receipts.set(row._id, structuredClone(row));
                events.push(`persist:${row.kind}`);
                if (model.insertError(row)) throw Error('lost write ack');
                return { acknowledged: true };
            },
        };
    } }, collection(name) {
        assert.equal(name, 'c3_rebuild_locks');
        return { findOne: async () => structuredClone(lock) };
    } };
    const locks = { async withMainCutoverRecovery(connection, id, recover) {
        assert.equal(connection, db);
        assert.equal(id, scope);
        if (!lock) throw Object.assign(Error(), { code: 'REBUILD_MAIN_CUTOVER_NOT_RETAINED' });
        assert.equal(live, false);
        live = true;
        const verify = async () => live && lock === retained && journal.read(scope).head === original.head;
        try {
            return await recover({ identity, roster, verify, async commitApplied(work) {
                model.session = {};
                await work(model.session);
                lock = null;
                return true;
            }, async release(prove) {
                assert(live && lock === retained);
                assert.equal(await prove(), true);
                assert(receipts.has(scope));
                events.push('release');
                if (model.releaseMode !== 'retain') lock = null;
                if (model.releaseMode !== 'ok') throw Object.assign(Error(), { code: 'REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED' });
                return true;
            } });
        } finally { live = false; }
    } };
    const prepare = async ({ identity: given, roster: held, state, verify }) => {
        assert.deepEqual(given, identity);
        assert.deepEqual(held, roster);
        assert.equal(state.head, original.head);
        assert.equal(await verify(), true);
        events.push('prepare');
        return {
            stepNodes: Object.fromEntries(steps.map((step, i) => [step.id, rows[i][0]])),
            observe: async node => {
                assert(live);
                events.push(`observe:${node[0]}`);
                return structuredClone(current.get(node));
            },
            async open(work, verify) {
                assert.equal(await verify(), true);
                events.push('open');
                return { async apply(step) {
                    assert(work.includes(step));
                    assert.equal(await verify(), true);
                    events.push(`${step.kind}:${step.stepId}`);
                    return model.apply(step);
                } };
            },
            async close() { events.push('close'); return true; },
        };
    };
    const prepareApplied = async ({ verify }) => ({
        async observe(node) {
            assert.equal(await verify(), true);
            events.push(`sample:${node}`);
            return { main: pinFor(node, 'main'), bridge: pinFor(node, 'bridge'),
                mainBytes: Buffer.from(current.get(node).snapshot.data, 'base64') };
        },
        async settle(context) {
            assert.equal(await verify(), true);
            events.push('business');
            assert.equal(context.terminal.status, 'applied');
            assert.deepEqual(context.terminal.nodes, roster);
            const result = await context.complete(async session => session === model.session);
            if (options.lostAppliedAck) throw Error('fixture lost commit acknowledgement');
            return result;
        },
        async close() { events.push('close'); return true; },
    });
    function assertUntouchedJournal() { assert.deepEqual(fs.readFileSync(file), oldBytes); }
    return { scope, journal, artifacts, db, locks, prepare, original, execution, events, receipts, model, current, set, assertUntouchedJournal,
        resolver: (overrides = {}) => createMainCutoverResolution({ db, locks, journal, artifacts, prepare, prepareApplied, ...overrides }),
        retained: () => lock !== null };
}

const effects = f => f.events.filter(event => event.startsWith('restore:') || event.startsWith('start:'));

test('scoped applied v4 completes publication after finish with no terminal receipt', async t => {
    const f = await fixture(t, { scoped: true, scopedApplied: true, rows: [[nodeA, 'old', 'desired']], observerPeers: [nodeB] });
    assert.equal(f.original.status, 'applied');
    assert.equal(f.receipts.size, 0);
    const resolver = f.resolver();
    const outcome = await resolver.resolve(f.scope);
    assert.equal(outcome.status, 'succeeded');
    assert.equal(outcome.applyOutcome, 'applied');
    assert.deepEqual(outcome.profiles.map(row => row.nodeId), [nodeA, nodeB]);
    assert.equal(f.retained(), false);
    assert.deepEqual(await resolver.resolve(f.scope), outcome);
    assert.deepEqual(f.events, [`sample:${nodeA}`, `sample:${nodeB}`, 'close', 'business', 'persist:terminal']);
    f.assertUntouchedJournal();
});

test('scoped applied v4 reports the mismatching node and preserves the owner', async t => {
    for (const changed of [nodeA, nodeB]) {
        const f = await fixture(t, { scoped: true, scopedApplied: true, rows: [[nodeA, 'old', 'desired']], observerPeers: [nodeB] });
        f.set(changed, bytes('foreign MAIN'));
        const outcome = await f.resolver({ warn() {} }).resolve(f.scope);
        assert.equal(outcome.status, 'unknown');
        assert.equal(outcome.reason, 'mismatch');
        assert.deepEqual(outcome.profiles, [{ nodeId: changed, label: 'main' }]);
        assert.equal(f.retained(), true);
        assert.equal(f.receipts.size, 0);
        assert(!f.events.includes('business'));
        assert.deepEqual(effects(f), []);
        f.assertUntouchedJournal();
    }
});

test('scoped applied v4 reads back the exact terminal after a lost settlement acknowledgement', async t => {
    const f = await fixture(t, { scoped: true, scopedApplied: true, lostAppliedAck: true,
        rows: [[nodeA, 'old', 'desired']], observerPeers: [nodeB] });
    const result = await f.resolver().resolve(f.scope);
    assert.equal(result.applyOutcome, 'applied');
    assert.equal(f.retained(), false);
    assert.equal(f.events.filter(event => event === 'persist:terminal').length, 1);
    f.assertUntouchedJournal();
});

test('scoped v4 after the cutover ACK restores only the sealed preimage and never resumes forward', async t => {
    for (const failure of [false, true]) {
        await t.test(failure ? 'recorded barrier failure' : 'historic ACK-only journal', async t => {
            const f = await fixture(t, { scoped: true, failure });
            const result = await f.resolver().resolve(f.scope);
            assert.equal(result.status, 'rolled-back');
            assert.deepEqual(effects(f), ['restore:step-1']);
            assert.equal(f.retained(), false);
            assert.deepEqual(await f.resolver().getTerminal(f.scope), result);
            f.assertUntouchedJournal();
        });
    }
});

test('scoped v4 proves the opening state before releasing a no-dispatch owner', async t => {
    for (const scopedIntentMetadata of [false, true]) {
        await t.test(scopedIntentMetadata ? 'intent with metadata' : 'historical intent', async t => {
            const f = await fixture(t, { scoped: true, noAck: true, scopedIntentMetadata });
            assert.equal((await f.resolver().resolve(f.scope)).status, 'not-dispatched');
            assert.equal(f.retained(), false);
            assert(!f.events.includes('open'));
            f.assertUntouchedJournal();
        });
    }
});

test('scoped v4 rolls back a ready pending forward from the sealed desired MAIN without an ACK', async t => {
    const f = await fixture(t, { scoped: true, noAck: true, scopedIntentMetadata: true, rows: [[nodeA, 'old', 'desired']] });
    assert.equal(f.original.pending.direction, 'forward');
    assert.equal(f.original.confirmed.length, 0);
    f.set(nodeA, bytes('desired'));
    const resolver = f.resolver({ warn() {} });
    const result = await resolver.resolve(f.scope);
    assert.equal(result.status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:step-1']);
    assert.equal(f.current.get(nodeA).snapshot.data, bytes('old').toString('base64'));
    assert.equal(f.retained(), false);
    assert.deepEqual([...f.receipts.values()].map(row => row.kind), ['intent', 'done', 'terminal']);
    assert.deepEqual(await resolver.getTerminal(f.scope), result);
    f.assertUntouchedJournal();
});

test('legacy pending prepare requires an independent MAIN pin and can resume an already-written inverse', async t => {
    for (const trial of ['match', 'missing', 'other metadata', 'lost inverse reply']) await t.test(trial, async t => {
        const f = await fixture(t, { scoped: true, noAck: true, prepareFirst: true,
            rows: [[nodeA, 'old', 'desired'], [nodeB, 'peer', 'peer-2']] });
        const old = f.current.get(nodeA).snapshot;
        f.set(nodeA, bytes('desired'));
        let reads = 0;
        const resolver = f.resolver({ warn() {}, async prepare(ctx) {
            return { ...await f.prepare(ctx), async readHistoricalMain(id, pin) {
                assert.equal(id, nodeA);
                assert.deepEqual(pin, { sha256: sha(bytes('old')), generation: old.generation.join(':') });
                assert.equal(++reads, 1);
                if (trial === 'missing') return;
                return trial === 'other metadata' ? [0o644, 0, 0] : old.metadata;
            } };
        } });
        const apply = f.model.apply;
        f.model.apply = async work => {
            assert.deepEqual(work.preimageGeneration, old.generation);
            assert.deepEqual(work.target.metadata, old.metadata);
            await apply(work);
            if (trial === 'lost inverse reply') throw Error('modeled lost inverse reply');
            return true;
        };
        const first = await resolver.resolve(f.scope);
        if (trial === 'missing' || trial === 'other metadata') {
            assert.equal(first.reason, 'mismatch');
            assert.equal(f.retained(), true);
            assert(!f.events.includes('open'));
            assert.equal(f.receipts.size, 0);
        } else {
            assert.equal(first.status, trial === 'match' ? 'rolled-back' : 'unknown');
            if (trial === 'lost inverse reply') assert.equal((await resolver.resolve(f.scope)).status, 'rolled-back');
            assert.deepEqual(effects(f), ['restore:step-1']);
            assert.equal(f.retained(), false);
        }
        assert.equal(reads, 1);
        f.assertUntouchedJournal();
    });
});

test('scoped v4 retains a pending forward when the live MAIN cannot prove its outcome', async t => {
    for (const [name, data, alter, reason = 'mismatch', scopedIntentMetadata = true] of [
        ['foreign bytes', 'foreign', () => {}],
        ['desired at incoming generation', 'desired', (value, before) => { value.snapshot.generation = before.generation; }],
        ['desired on unchanged inode', 'desired', (value, before) => {
            value.snapshot.generation = [...before.generation.slice(0, 2), '1000'];
        }],
        ['before at a changed generation', 'old', () => {}],
        ['desired with mismatching metadata', 'desired', value => { value.snapshot.metadata[0] ^= 0o040; }],
        ['before with mismatching metadata', 'old', (value, before) => {
            value.snapshot.generation = before.generation;
            value.snapshot.metadata[0] ^= 0o040;
        }],
        ['desired with stopped agent', 'desired', value => { value.agent = 'stopped'; }],
        ['desired with unproved loaded MAIN', 'desired', value => { value.loaded = false; }, `observe:${nodeA}:loaded`],
        ['historic intent missing independent metadata', 'desired', () => {}, 'mismatch', false],
    ]) {
        await t.test(name, async t => {
            const f = await fixture(t, { scoped: true, noAck: true, scopedIntentMetadata, rows: [[nodeA, 'old', 'desired']] });
            const before = f.current.get(nodeA).snapshot;
            f.set(nodeA, bytes(data));
            alter(f.current.get(nodeA), before);
            const live = structuredClone(f.current.get(nodeA));
            const result = await f.resolver({ warn() {} }).resolve(f.scope);
            assert.equal(result.status, 'unknown');
            assert.equal(result.reason, reason);
            if (reason === 'mismatch') assert.deepEqual(result.profiles, [{ nodeId: nodeA, label: 'main' }]);
            assert.equal(f.retained(), true);
            assert.equal(f.receipts.size, 0);
            assert(!f.events.includes('open'));
            assert.deepEqual(f.current.get(nodeA), live);
            f.assertUntouchedJournal();
        });
    }
});

test('scoped v4 uses a historical same-node ACK for pending metadata and rolls back in reverse order', async t => {
    for (const applied of [false, true]) {
        await t.test(applied ? 'pending physically applied' : 'pending still at its incoming pin', async t => {
            const f = await fixture(t, { scoped: true, scopedNext: 'forward', rows: [[nodeA, 'old', 'middle'], [nodeA, 'middle', 'desired']] });
            if (applied) f.set(nodeA, bytes('desired'));
            const result = await f.resolver({ warn() {} }).resolve(f.scope);
            assert.equal(result.status, 'rolled-back');
            assert.deepEqual(effects(f), applied ? ['restore:step-2', 'restore:step-1'] : ['restore:step-1']);
            assert.equal(f.current.get(nodeA).snapshot.data, bytes('old').toString('base64'));
            assert.equal(f.retained(), false);
            f.assertUntouchedJournal();
        });
    }
});

test('scoped v4 reconciles a lost recovery inverse ACK for a pending forward only at the ready preimage', async t => {
    const f = await fixture(t, { scoped: true, noAck: true, scopedIntentMetadata: true, rows: [[nodeA, 'old', 'desired']] });
    f.set(nodeA, bytes('desired'));
    f.model.apply = () => { throw Error('lost inverse ACK'); };
    const resolver = f.resolver({ warn() {} });
    assert.equal((await resolver.resolve(f.scope)).status, 'unknown');
    assert.equal((await resolver.resolve(f.scope)).reason, `pending:${nodeA}:state`);
    f.set(nodeA, bytes('old'), 'stopped');
    assert.equal((await resolver.resolve(f.scope)).status, 'unknown');
    assert.equal(f.retained(), true);
    assert.deepEqual([...f.receipts.values()].map(row => row.kind), ['intent']);
    f.current.get(nodeA).agent = 'ready';
    assert.equal((await resolver.resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:step-1']);
    assert.equal(f.retained(), false);
    f.assertUntouchedJournal();
});

test('scoped v4 does not confuse an interrupted inverse with a pending forward to the same bytes', async t => {
    const f = await fixture(t, { scoped: true, scopedNext: 'forward', rows: [[nodeA, 'old', 'middle'], [nodeA, 'middle', 'old']] });
    f.model.apply = () => { f.set(nodeA, bytes('old')); throw Error('lost inverse ACK'); };
    const resolver = f.resolver({ warn() {} });
    assert.equal((await resolver.resolve(f.scope)).status, 'unknown');
    assert.equal((await resolver.resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:step-1']);
    assert.equal(f.retained(), false);
    f.assertUntouchedJournal();
});

test('scoped v4 keeps a historical pending native inverse at its incoming pin', async t => {
    const f = await fixture(t, { scoped: true, scopedNext: 'inverse', rows: [[nodeA, 'old', 'middle'], [nodeA, 'middle', 'desired']] });
    assert.equal(f.original.pending.direction, 'rollback');
    f.set(nodeA, bytes('old'));
    const result = await f.resolver({ warn() {} }).resolve(f.scope);
    assert.equal(result.reason, 'mismatch');
    assert.equal(f.retained(), true);
    assert.equal(f.receipts.size, 0);
    assert(!f.events.includes('open'));
    f.assertUntouchedJournal();
});

test('scoped v4 mismatch on a later planned node retains the owner and sends no inverse', async t => {
    const f = await fixture(t, { scoped: true });
    f.set(nodeB, bytes('foreign MAIN'));
    const result = await f.resolver({ warn() {} }).resolve(f.scope);
    assert.equal(result.status, 'unknown');
    assert.equal(result.reason, 'mismatch');
    assert.deepEqual(result.profiles, [{ nodeId: nodeB, label: 'main' }]);
    assert.equal(f.retained(), true);
    assert(!f.events.includes('open'));
    f.assertUntouchedJournal();
});

test('returns a specific phase and warns once without exception text', async t => {
    for (const phase of ['owner-head', 'prepare:callback', `observe:${nodeA}:loaded`, `start:${nodeA}:unsafe`]) {
        await t.test(phase, async t => {
            const f = await fixture(t, { rows: [[nodeA, 'initial-A', 'one-A']],
                pending: { stepId: 'prepare-1', direction: 'forward', phase: 'agent-stop' } });
            const warnings = [];
            const resolver = f.resolver({ warn: record => warnings.push(record), locks: {
                withMainCutoverRecovery: (db, id, recover) => f.locks.withMainCutoverRecovery(db, id, context =>
                    recover(phase === 'owner-head' ? { ...context, verify: () => false } : context)),
            }, async prepare(context) {
                if (phase === 'prepare:callback') throw Error('private fixture exception');
                const bridge = await f.prepare(context);
                if (phase.endsWith(':loaded')) {
                    f.current.get(nodeA).loaded = false;
                    return { ...bridge, close: () => false }; // Join uncertainty must preserve the first refusal.
                }
                return bridge;
            } });
            const result = await resolver.resolve(f.scope);
            assert.equal(result.reason, phase);
            assert.equal(result.status, 'unknown');
            assert.deepEqual(warnings, [{ event: 'rebuild.main_recovery.refused', operationId: f.scope, reason: phase }]);
            assert(f.retained());
            assert.deepEqual(effects(f), []);
        });
    }
});

test('rolls back an ACK and a pending agent-stop with an agentless peer in the retained roster', async t => {
    const f = await fixture(t, { rows: [[nodeA, 'initial-A', 'one-A'], [nodeB, 'initial-B', 'one-B']],
        pending: { stepId: 'prepare-2', direction: 'forward', phase: 'agent-stop' }, observerPeers: [agentlessPeer] });
    f.current.get(nodeB).canStart = true;
    const resolved = await f.resolver().resolve(f.scope);
    assert.equal(resolved.status, 'rolled-back');
    assert.deepEqual(resolved.profiles, [nodeA, nodeB].map(nodeId => ({ nodeId, label: 'main' })));
    assert.deepEqual(effects(f), ['restore:prepare-1', `start:initial-${nodeB}`]);
    assert.equal(f.events.includes('observe:c'), false);
    assert.equal(f.retained(), false);
    f.assertUntouchedJournal();
});

test('names an invalid agent target on an actual journal writer and retains the owner', async t => {
    const f = await fixture(t);
    const resolver = f.resolver({ async prepare(context) {
        const bridge = await f.prepare(context);
        return { ...bridge, observe: id => observeMain({ observeMain: () => assert.fail('invalid target contacted the host') },
            { _id: id, xray: { agentPort: 62080, agentToken: '' } }, false, false, true) };
    } });
    const resolved = await resolver.resolve(f.scope);
    assert.equal(resolved.status, 'unknown');
    assert.equal(resolved.reason, `observe-target:${nodeA}`);
    assert(f.retained());
    assert.equal(f.receipts.size, 0);
});

test('resolves pending agent-start and reverses exact same-node and cross-node preimages in global order', async t => {
    const f = await fixture(t);
    assert.equal(f.original.pending.checkpoint, 'agent-start');
    const stages = [];
    const result = await f.resolver().resolve(f.scope, (...stage) => {
        stages.push(stage);
        f.events.push(stage.join(':'));
    });
    assert.deepEqual(stages, [
        ['resolve-observe', 1, 2], ['resolve-observe', 2, 2],
        ['resolve-rollback', 1, 3], ['resolve-rollback', 2, 3], ['resolve-rollback', 3, 3],
        ['resolve-final', 1, 2], ['resolve-final', 2, 2],
    ]);
    assert(f.events.indexOf('resolve-observe:1:2') < f.events.indexOf('open'));
    assert(f.events.indexOf('resolve-final:2:2') < f.events.indexOf('release'));
    assert.deepEqual(result, { operationId: f.scope, status: 'rolled-back', applyOutcome: 'rolled-back',
        profiles: [{ nodeId: nodeA, label: 'main' }, { nodeId: nodeB, label: 'main' }] });
    assert.deepEqual(effects(f), ['restore:prepare-3', 'restore:prepare-2', 'restore:prepare-1']);
    assert(f.events.indexOf('observe:b') < f.events.indexOf('open'));
    assert(f.events.indexOf('close') < f.events.indexOf('release'));
    assert.equal(f.current.get(nodeA).snapshot.data, bytes('initial-A').toString('base64'));
    assert.equal(f.receipts.get(f.scope).head, f.original.head);
    assert.equal(f.retained(), false);
    const before = [...f.events];
    assert.deepEqual(await f.resolver().resolve(f.scope), result);
    assert.deepEqual(f.events, before);
    f.assertUntouchedJournal();
});

test('refuses a mismatch anywhere in the touched roster before opening mutation windows', async t => {
    const f = await fixture(t);
    f.set(nodeB, bytes('foreign profile'));
    const result = await f.resolver().resolve(f.scope);
    assert.equal(result.status, 'unknown');
    assert.equal(result.reason, 'mismatch');
    assert(!f.events.includes('open'));
    assert.equal(f.receipts.size, 0);
    assert(f.retained());
    f.assertUntouchedJournal();
});

test('only restores the remaining prefix from exact ready suffix preimages', async t => {
    const f = await fixture(t);
    f.set(nodeA, bytes('one-A'));
    f.set(nodeB, bytes('initial-B'));
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:prepare-1']);
});

test('ambiguously released terminal receipt is replayed without a second host or release attempt', async t => {
    for (const mode of ['retain', 'delete']) {
        const f = await fixture(t);
        f.model.releaseMode = mode;
        assert.equal((await f.resolver().resolve(f.scope)).status, mode === 'retain' ? 'unknown' : 'rolled-back');
        const before = [...f.events];
        assert.equal((await f.resolver().resolve(f.scope)).status, mode === 'retain' ? 'unknown' : 'rolled-back');
        assert.deepEqual(f.events, before);
        f.assertUntouchedJournal();
    }
});

test('lost host acknowledgment only advances on a separate observation proving exact ready completion', async t => {
    const f = await fixture(t);
    f.model.apply = work => {
        f.set(work.nodeId, work.target.bytes, 'stopped', false);
        throw Error('lost after mutation');
    };
    assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
    assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
    assert.deepEqual(effects(f), ['restore:prepare-3']);
    f.set(nodeA, bytes('one-A'));
    f.model.apply = work => { f.set(work.nodeId, work.target.bytes); return true; };
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:prepare-3', 'restore:prepare-2', 'restore:prepare-1']);
});

test('a pending v3 publication uses the sealed post-drain preimage, including its exact bytes', async t => {
    const f = await fixture(t, { rows: [[nodeA, 'old', 'desired']], drained: 'old after drain' });
    const apply = f.model.apply;
    const { plan, pending } = f.original;
    const preimage = JSON.parse(f.artifacts.read({ plan, step: pending.step }, 'publication-forward-before', pending.publication.before));
    f.model.apply = step => {
        assert.deepEqual(step.preimageGeneration, preimage.generation);
        return apply(step);
    };
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.equal(f.current.get(nodeA).snapshot.data, bytes('old after drain').toString('base64'));
    f.assertUntouchedJournal();
});

test('pending rollback honors original inverse publication and earlier durable rollback ACKs', async t => {
    const f = await fixture(t, { pending: { stepId: 'prepare-2', direction: 'rollback', phase: 'agent-start' } });
    assert.equal(f.original.pending.direction, 'rollback');
    assert.deepEqual(f.original.restored.map(row => row.step.id), ['prepare-3']);
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:prepare-1']);
    f.assertUntouchedJournal();
});

test('retained v3 rollback terminal releases from its original evidence without host writes', async t => {
    const f = await fixture(t, { pending: {} });
    assert.equal(f.original.status, 'rolled-back');
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), []);
    assert(f.events.includes('release'));
    f.assertUntouchedJournal();
});

test('exact preimage with a stopped agent requires a supported start-only path and fresh readiness', async t => {
    const f = await fixture(t, { rows: [[nodeA, 'old', 'desired']],
        pending: { stepId: 'prepare-1', direction: 'forward', phase: 'agent-stop' } });
    assert.equal(f.original.pending.publication, undefined);
    assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
    assert.equal(f.receipts.size, 0);
    assert.deepEqual(effects(f), []);
    f.set(nodeA, bytes('old'), 'stopped', true, true);
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), [`start:initial-${nodeA}`]);
    assert.equal(f.current.get(nodeA).agent, 'ready');
    const before = [...f.events];
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(f.events, before);
    f.assertUntouchedJournal();
});

test('a stopped agent with a lost recovery start reply is not auto-started again', async t => {
    const f = await fixture(t, { rows: [[nodeA, 'old', 'desired']] });
    f.set(nodeA, bytes('old'), 'stopped', true, true);
    f.model.apply = () => { throw Error('agent start reply lost'); };
    assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
    assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
    assert.deepEqual(effects(f), [`start:initial-${nodeA}`]);
    f.set(nodeA, bytes('old'));
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), [`start:initial-${nodeA}`]);
});

test('receipt acknowledgment loss is joined through the exact majority read before release', async t => {
    const f = await fixture(t, { rows: [[nodeA, 'old', 'desired']] });
    f.model.insertError = () => true;
    assert.equal((await f.resolver().resolve(f.scope)).status, 'rolled-back');
    assert.deepEqual(effects(f), ['restore:prepare-1']);
    assert(f.events.includes('release'));
});

test('paired profiles, v4, and historically applied v3 remain outside rollback Resolve', async t => {
    for (const options of [{ paired: true }, { v4: true }, { applied: true, pending: {} }]) {
        const f = await fixture(t, { ...options, rows: [[nodeA, 'old', 'desired']] });
        assert.equal((await f.resolver().resolve(f.scope)).status, 'unknown');
        assert(!f.events.includes('open'));
        assert.equal(f.receipts.size, 0);
        assert(f.retained());
        f.assertUntouchedJournal();
    }
});
