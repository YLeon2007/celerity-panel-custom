'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { createUnreachableFlow } = require('../rebuildUnreachableFlow');
const { makeLocks, nodeLockVerifier } = require('../rebuildLocks');
const { createUnreachableSettlement, UnreachableSettlementUnknownError } = require('../rebuildUnreachableSettlement');

const linkId = 'ab'.repeat(12), source = '10'.repeat(12), target = '20'.repeat(12), extra = '30'.repeat(12);
const actor = 'admin.fixture', sessionId = 'session-fixture';
const auth = { actor, sessionId };
const privateValue = 'PRIVATE-FIXTURE-MATERIAL-not-for-publication';
const sha = text => createHash('sha256').update(text).digest('hex');
const bson = (overrides = {}) => BSON.serialize({ _id: new ObjectId(linkId), portalNode: new ObjectId(source),
    bridgeNode: new ObjectId(target), name: 'link', credentials: privateValue, ...overrides });
const image = bytes => ({ bytes, sha256: sha(bytes) });
const gone = 'REBUILD_UNREACHABLE_TOKEN_INVALID';
const changed = 'REBUILD_PREVIEW_CHANGED';
const applyUnknown = 'REBUILD_UNREACHABLE_APPLY_UNKNOWN';
const settlementUnknown = 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN';
const cleanupFailed = 'REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED';
const error = code => Object.assign(new Error(privateValue), { code, details: privateValue });
const refuses = (promise, code) => assert.rejects(promise, e => {
    assert.equal(e.code, code);
    assert.ok(!e.stack.includes(privateValue));
    assert.equal(e.cause, undefined);
    assert.equal(e.details, undefined);
    return true;
});
const deferred = () => withResolversForTest();

function fixture(status = ['reachable', 'unreachable'], { withoutHost = false } = {}) {
    const f = { status: [...status], events: [], revision: 'initial', ids: [source, target], before: bson(), blockers: [],
        main: image(privateValue), bridge: image('baseline-bridge'), next: image('candidate'), generation: sha('generation'), now: 0, effects: 0,
        owner: null, unlocked: [], intent: [], linked: true, fail: {}, calls: { probe: [], open: [], settle: [], invalidate: 0 } };
    const locks = makeLocks({
        async insertOne(row) {
            if (f.owner) throw error(11000);
            assert.equal(row.allowStaleUnlock, false);
            f.owner = row;
            f.events.push('lock');
            return { acknowledged: true };
        },
        async findOne({ token }) { return f.owner && (!token || token === f.owner.token) ? f.owner : null; },
        async deleteMany({ token }) {
            assert.equal(f.owner?.token, token);
            f.events.push('unlock');
            f.unlocked.push(token);
            if (f.fail.unlock) throw error('lost handback ACK');
            f.owner = null;
            return { acknowledged: true, deletedCount: 1 };
        },
    }, () => f.now);
    f.locked = () => {
        assert.ok(f.owner);
        for (const id of f.ids) assert.equal(nodeLockVerifier(id)(), true);
    };
    f.build = () => createUnreachableFlow({
        locks,
        clock: () => f.now,
        gate: () => { if (f.fail.gate) throw error('REBUILD_DISABLED'); },
        snapshot: async (id, { session } = {}) => {
            assert.equal(id, linkId);
            await f.fail.beforeIntentRead?.();
            if (f.fail.snapshot) return f.fail.snapshot(session);
            if (!f.linked) throw error('REBUILD_LINK_CHANGED');
            f.events.push(session ? 'snapshot-in-txn' : 'snapshot');
            return { linkId, before: f.before, nodeIds: f.ids, revision: f.revision,
                ends: [{ nodeId: source, side: 'source', name: 'Relay', node: { _id: source, credentials: privateValue } },
                    { nodeId: target, side: 'target', name: 'Bridge', node: { _id: target, credentials: privateValue } }],
                graph: { links: [{ _id: id, credentials: privateValue }], nodes: [], dependencies: [{ kind: 'stale-graph' }] } };
        },
        probe: async ({ _id }) => {
            const i = [source, target].indexOf(_id);
            assert.notEqual(i, -1);
            f.calls.probe.push([_id, !!f.owner]);
            const observation = f.status[i];
            if (observation instanceof Error) throw observation;
            return typeof observation === 'function' ? observation() : observation;
        },
        getDependencies: async ({ linkId: id, nodeIds, session }) => {
            assert.equal(id, linkId);
            assert.deepEqual(nodeIds, [...f.ids].sort());
            f.events.push(session ? 'dependencies-in-txn' : 'dependencies');
            const dependencies = session && f.fail.txnBlockers ? f.fail.txnBlockers : f.blockers;
            return f.warnings ? { dependencies, warnings: session && f.fail.txnWarnings ? f.fail.txnWarnings : f.warnings } : dependencies;
        },
        openHost: withoutHost ? undefined : async (node, { verify, graph, linkId: id }) => {
            const nodeId = node._id, role = nodeId === source ? 'relay' : 'bridge';
            assert.equal(id, linkId);
            assert.equal(graph.links[0]._id, id);
            assert.deepEqual(graph.dependencies, []);
            f.calls.open.push(nodeId);
            await verify();
            if (f.fail.open) throw f.fail.open;
            const mine = !!f.owner;
            return { get plan() {
                if (f.fail.plan instanceof Error) throw f.fail.plan;
                return { nodeId, generation: f.generation, changes: f.changes ?? [{ role, profile: 'main', type: 'inbound', tag: 'rebuild-fixture-tag', details: privateValue }],
                    baseline: { main: f.main, bridge: f.bridge }, candidate: { main: f.next, bridge: f.bridge } };
            }, async apply({ beforeEffect, verify }) {
                f.locked();
                f.events.push('apply');
                if (f.fail.apply) return f.fail.apply({ beforeEffect, verify });
                await verify();
                await beforeEffect();
                f.effects++;
                f.events.push('readback');
                return true;
            }, async close() {
                f.events.push(mine ? 'close-confirm' : 'close-preview');
                if (f.fail.close) throw error('lost close');
            } };
        },
        persistIntent: async (row, { verify, retain }) => {
            assert.equal(typeof retain, 'function');
            await verify();
            f.locked();
            assert.ok(!JSON.stringify(row).includes(privateValue));
            assert.ok(!JSON.stringify(row).includes(sessionId));
            f.events.push(row.phase);
            f.intent.push(row);
            if (f.fail.intent) return f.fail.intent(row);
            return true;
        },
        settle: async (input) => {
            f.locked();
            assert.deepEqual(input.before, f.before);
            assert.equal(input.operator, actor);
            const session = { fixture: 'same-session' };
            f.events.push('settle');
            f.calls.settle.push(input);
            await input.verify();
            if (f.fail.settle) return f.fail.settle(input, session);
            if (!await input.assertUnused(session)) throw error('REBUILD_UNREACHABLE_IN_USE');
            f.linked = false;
            return { removed: true, mode: input.skipped.length === 2 ? 'panel-only' : 'one-sided',
                auditId: 'ace002db-7708-4fac-8d29-e4a617ceb5a7' };
        },
        invalidate: async () => {
            f.calls.invalidate++;
            if (f.fail.invalidate) throw error('lost cache');
        },
    });
    f.flow = f.build();
    f.preview = () => f.flow.preview(linkId, auth);
    f.confirm = (token, extra = {}) => f.flow.confirm(linkId, { ...auth, token, ...extra });
    return f;
}

function noWrite(f) {
    assert.equal(f.effects, 0);
    assert.equal(f.calls.settle.length, 0);
    assert.equal(f.calls.invalidate, 0);
    assert.equal(f.intent.length, 0);
    assert.equal(f.owner, null);
    assert.equal(f.linked, true);
}

test('warning DTO is allowlisted and bound to the token through locked Confirm', async () => {
    const f = fixture(['unreachable', 'unreachable'], { withoutHost: true });
    const warning = { kind: 'relay-exit-lost', nodeId: source, nodeName: 'Relay' };
    f.warnings = [{ ...warning, private: privateValue }];
    const report = await f.preview();
    assert.deepEqual(report.warnings, [warning]);
    await refuses(f.confirm(report.token, { panelOnly: true, warnings: [] }), 'REBUILD_INVALID_REQUEST');
    f.warnings = [{ ...warning, kind: 'relay-exit-retained' }];
    await refuses(f.confirm(report.token, { panelOnly: true }), changed);
    await refuses(f.confirm(report.token, { panelOnly: true }), gone);
    noWrite(f);
    const fresh = await f.preview();
    assert.deepEqual(await f.confirm(fresh.token, { panelOnly: true }), { outcome: 'panel-only', deleted: linkId });
    assert.equal(f.effects, 0);
});

test('warning drift in the settlement callback does not commit, even with no new blockers', async () => {
    const f = fixture(['unreachable', 'unreachable'], { withoutHost: true });
    f.warnings = [{ kind: 'relay-draft-unchanged', nodeId: source, nodeName: 'Relay' }];
    const report = await f.preview();
    assert.equal(report.warnings[0].kind, 'relay-draft-unchanged');
    f.fail.txnWarnings = [];
    await refuses(f.confirm(report.token, { panelOnly: true }), changed);
    assert.equal(f.linked, true);
    assert.equal(f.effects, 0);
    assert.equal(f.owner, null);
    assert.equal(f.calls.invalidate, 0);
    assert.deepEqual(f.intent.map(row => row.phase), ['settlement-intent', 'refused']);
});

test('both reachable: ordinary response, no plan/authority/Remove', async () => {
    const f = fixture(['reachable', 'reachable'], { withoutHost: true });
    assert.deepEqual(await f.preview(), { mode: 'ordinary', linkId, skipped: [], changes: [], dependencies: [] });
    assert.deepEqual(f.calls.probe, [[source, false], [target, false]]);
    assert.deepEqual(f.calls.open, []);
    await refuses(f.confirm(undefined), 'REBUILD_INVALID_REQUEST');
    noWrite(f);
});

for (const [index, reachable, skipped] of [[0, source, target], [1, target, source]]) {
    test(`one-sided end ${index}: precise plan, paired local+durable fence, close before settlement`, async () => {
        const f = fixture(index === 0 ? ['reachable', 'unreachable'] : ['unreachable', 'reachable']);
        const p = await f.preview();
        assert.deepEqual(p, { mode: 'one-side', linkId, token: p.token,
            skipped: [{ nodeId: skipped, side: index === 0 ? 'target' : 'source', name: index === 0 ? 'Bridge' : 'Relay' }],
            changes: [{ role: index === 0 ? 'relay' : 'bridge', profile: 'main', type: 'inbound', tag: 'rebuild-fixture-tag' }], dependencies: [] });
        assert.match(p.token, /^[0-9a-f]{64}$/);
        noWrite(f);
        assert.deepEqual(await f.confirm(p.token), { outcome: 'deleted', deleted: linkId });
        assert.deepEqual(f.calls.probe, [[source, false], [target, false], [source, true], [target, true]]);
        assert.deepEqual(f.calls.open, [reachable, reachable]);
        assert.deepEqual(f.calls.settle[0].skipped, [skipped]);
        assert.deepEqual(f.calls.settle[0].completed, [reachable]);
        assert.deepEqual(f.events.filter(e => /^(apply|readback|close-|settle|unlock)/.test(e)), [
            'close-preview', 'apply', 'apply-intent', 'readback', 'close-confirm', 'settlement-intent', 'settle', 'settled', 'unlock',
        ]);
        assert.ok(f.events.includes('snapshot-in-txn') && f.events.includes('dependencies-in-txn'));
        assert.equal(f.effects, 1);
        assert.equal(f.calls.invalidate, 1);
        assert.equal(new Set(f.intent.map(r => r.operationId)).size, 1);
        assert.equal(f.owner, null);
    });
}

test('both unavailable: exact panelOnly consent and transactional audit, zero host calls', async () => {
    const f = fixture(['unreachable', 'unreachable']);
    const p = await f.preview();
    assert.equal(p.mode, 'panel-only');
    assert.deepEqual(p.skipped, [{ nodeId: source, side: 'source', name: 'Relay' }, { nodeId: target, side: 'target', name: 'Bridge' }]);
    assert.deepEqual(p.changes, []);
    for (const bad of [false, undefined, 'true', 1]) {
        await refuses(f.confirm(p.token, bad === undefined ? {} : { panelOnly: bad }),
            bad === false || bad === undefined ? gone : 'REBUILD_INVALID_REQUEST');
        noWrite(f);
    }
    assert.deepEqual(await f.confirm(p.token, { panelOnly: true }), { outcome: 'panel-only', deleted: linkId });
    assert.deepEqual(f.calls.open, []);
    assert.deepEqual(f.calls.settle[0].completed, []);
    assert.deepEqual(f.calls.settle[0].skipped, [source, target]);
    assert.equal(f.effects, 0);
    assert.deepEqual(f.intent.map(r => r.phase), ['settlement-intent', 'settled']);
});

const transitions = [
    ['side→ordinary', ['reachable', 'unreachable'], ['reachable', 'reachable']],
    ['side→panel', ['reachable', 'unreachable'], ['unreachable', 'unreachable']],
    ['panel→side', ['unreachable', 'unreachable'], ['unreachable', 'reachable']],
    ['panel→ordinary', ['unreachable', 'unreachable'], ['reachable', 'reachable']],
    ['same count, opposite side', ['reachable', 'unreachable'], ['unreachable', 'reachable']],
    ['side→ambiguous', ['reachable', 'unreachable'], ['reachable', error('ECONNREFUSED')], 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED'],
];
for (const [label, before, after, expected = changed] of transitions) {
    test(`reachability drift ${label}: burn ticket without settlement`, async () => {
        const f = fixture(before, { withoutHost: true });
        const p = await f.preview();
        f.status = after;
        const consent = p.mode === 'panel-only' ? { panelOnly: true } : {};
        await refuses(f.confirm(p.token, consent), expected);
        noWrite(f);
        f.status = before;
        await refuses(f.confirm(p.token, consent), gone);
        assert.deepEqual(f.calls.open, []);
    });
}

for (const [label, val, expected] of [
    ['unknown classifier result', 'offline', 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED'],
    ['false classifier result', false, 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED'],
    ['credential denial', error('EACCES'), 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED'],
    ['probe busy', error('REBUILD_UNREACHABLE_PROBE_BUSY'), 'REBUILD_UNREACHABLE_PROBE_BUSY'],
]) {
    test(`not confirmed offline: ${label}; join both probes before refusal`, async () => {
        const f = fixture(['unreachable', val]);
        const entered = deferred(), reply = deferred();
        f.status[0] = () => { entered.resolve(); return reply.promise; };
        let done = false;
        const p = f.preview().finally(() => { done = true; });
        await entered.promise;
        await new Promise(setImmediate);
        assert.equal(done, false);
        reply.resolve('unreachable');
        await refuses(p, expected);
        noWrite(f);
        assert.equal(f.calls.probe.length, 2);
    });
}

for (const reason of ['REBUILD_XRAY_VERSION_UNKNOWN', 'REBUILD_L2TP_BINDING_MISMATCH']) {
    test(`${reason} is a refusal both before ticket issue and at Confirm`, async () => {
        const f = fixture();
        f.fail.open = error(reason);
        await refuses(f.preview(), reason);
        delete f.fail.open;
        const p = await f.preview();
        f.fail.open = error(reason);
        await refuses(f.confirm(p.token), reason);
        await refuses(f.confirm(p.token), gone);
        noWrite(f);
    });
}

for (const [kind, drift, opened] of [
    ['revision', f => { f.revision = 'replacement'; }, false],
    ['raw BSON', f => { f.before = bson({ name: 'edited' }); }, false],
    ['component', f => { f.ids = [source, target, extra]; }, false],
    ['baseline MAIN', f => { f.main = image('different-main'); }, true],
    ['untouched BRIDGE image', f => { f.bridge = image('different-bridge'); }, true],
    ['host generation with unchanged bytes', f => { f.generation = sha('other-generation'); }, true],
    ['candidate', f => { f.next = image('different-candidate'); }, true],
    ['public rule summary', f => { f.changes = [{ role: 'relay', profile: 'main', type: 'outbound', tag: 'different-tag' }]; }, true],
]) {
    test(`exact Preview binding: ${kind} drift prevents Apply`, async () => {
        const f = fixture(), p = await f.preview();
        drift(f);
        await refuses(f.confirm(p.token), changed);
        assert.equal(f.calls.open.length, opened ? 2 : 1);
        if (opened) assert.ok(f.events.includes('close-confirm'));
        noWrite(f);
    });
}

test('mismatched raw BSON and endpoint identification are refused before probe', async () => {
    const f = fixture();
    f.before = bson({ portalNode: new ObjectId(target), bridgeNode: new ObjectId(source) });
    await refuses(f.preview(), 'REBUILD_UNREACHABLE_SCOPE_UNPROVED');
    assert.deepEqual(f.calls.probe, []);
    noWrite(f);
});

test('dependency blockers get a safe report with no token; a new blocker wins before Apply', async () => {
    const f = fixture();
    const blocker = { kind: 'account-exit', id: extra, name: 'Account fixture', credentials: privateValue };
    f.blockers = [blocker];
    const blocked = await f.preview();
    assert.equal(blocked.token, undefined);
    assert.deepEqual(blocked.dependencies, [{ kind: 'account-exit', id: extra, name: 'Account fixture' }]);
    assert.deepEqual(f.calls.open, []);
    f.blockers = [];
    const p = await f.preview();
    f.blockers = [blocker];
    await refuses(f.confirm(p.token), 'REBUILD_UNREACHABLE_IN_USE');
    assert.deepEqual(f.calls.open, [source]);
    noWrite(f);
});

test('token is exact-link/actor/session/mode, one use even during in-flight confirmation', async () => {
    const f = fixture(), p = await f.preview();
    const supplied = { ...auth, token: p.token };
    await refuses(f.flow.confirm(extra, supplied), gone);
    await refuses(f.confirm(p.token, { actor: 'other' }), gone);
    await refuses(f.confirm(p.token, { sessionId: 'other' }), gone);
    await refuses(f.confirm(p.token, { panelOnly: true }), gone);
    await refuses(f.confirm(p.token, { nodeId: target }), 'REBUILD_INVALID_REQUEST');
    await refuses(f.confirm(p.token, { mode: 'ordinary' }), 'REBUILD_INVALID_REQUEST');
    noWrite(f);
    const entered = deferred(), release = deferred();
    f.fail.apply = async ({ beforeEffect }) => {
        entered.resolve();
        await release.promise;
        await beforeEffect();
        f.effects++;
        return true;
    };
    const settlement = f.confirm(p.token);
    await entered.promise;
    await refuses(f.confirm(p.token), gone);
    release.resolve();
    assert.deepEqual(await settlement, { outcome: 'deleted', deleted: linkId });
    await refuses(f.confirm(p.token), gone);
    assert.equal(f.effects, 1);
    assert.equal(f.calls.settle.length, 1);
});

test('expired token is refused without probes or locks', async () => {
    const f = fixture(), p = await f.preview();
    f.now = 120000;
    await refuses(f.confirm(p.token), gone);
    assert.equal(f.calls.probe.length, 2);
    noWrite(f);
});

test('pre-effect rejection closes and releases only on acknowledged handback', async () => {
    for (const lost of [false, true]) {
        const f = fixture(), p = await f.preview();
        f.fail.apply = async () => { throw error('REBUILD_UNREACHABLE_ARTIFACT_UNPROVED'); };
        f.fail.unlock = lost;
        await refuses(f.confirm(p.token), lost ? 'REBUILD_LOCK_RELEASE_UNCONFIRMED' : 'REBUILD_UNREACHABLE_ARTIFACT_UNPROVED');
        assert.equal(!!f.owner, lost);
        assert.ok(f.events.includes('close-confirm'));
        assert.equal(f.unlocked.length, 1);
        assert.equal(f.effects, 0);
        assert.deepEqual(f.intent, []);
        assert.deepEqual(f.calls.settle, []);
    }
});

test('lost host ACK preserves original fence and intent, never falls back or retries', async () => {
    const f = fixture(), p = await f.preview(), second = await f.preview();
    let original;
    f.fail.apply = async ({ beforeEffect }) => {
        original = f.owner;
        await beforeEffect();
        f.effects++;
        throw error('REBUILD_XRAY_VERSION_UNKNOWN');
    };
    await refuses(f.confirm(p.token), applyUnknown);
    assert.strictEqual(f.owner, original);
    assert.deepEqual(f.intent.map(r => r.phase), ['apply-intent']);
    assert.deepEqual(original.heldOperation, { kind: 'remove-unreachable', operationId: f.intent[0].operationId });
    assert.notEqual(original.token, original.heldOperation.operationId);
    assert.ok(f.events.includes('close-confirm'));
    assert.equal(f.effects, 1);
    f.status = ['unreachable', 'unreachable'];
    await refuses(f.confirm(p.token), gone);
    await refuses(f.confirm(second.token), 'REBUILD_BUSY');
    const fresh = await f.build().preview(linkId, auth);
    await refuses(f.build().confirm(linkId, { ...auth, token: fresh.token, panelOnly: true }), gone);
    const restarted = f.build();
    const stillPending = await restarted.preview(linkId, auth);
    await refuses(restarted.confirm(linkId, { ...auth, token: stillPending.token, panelOnly: true }), 'REBUILD_BUSY');
    assert.equal(f.effects, 1);
    assert.deepEqual(f.calls.settle, []);
    assert.deepEqual(f.unlocked, []);
});

test('lost durable-intent ACK never admits host dispatch, but also never fabricates a no-dispatch handback', async () => {
    const f = fixture(), p = await f.preview();
    f.fail.intent = async () => { throw error('lost intent ACK'); };
    await refuses(f.confirm(p.token), applyUnknown);
    assert.ok(f.owner);
    assert.deepEqual(f.intent.map(r => r.phase), ['apply-intent']);
    assert.equal(f.effects, 0);
    assert.deepEqual(f.calls.settle, []);
    assert.deepEqual(f.unlocked, []);
});

for (const status of [['reachable', 'unreachable'], ['unreachable', 'unreachable']]) {
    test(`lost COMMIT ACK (${status[0]}): no replay, no cache success, original fence`, async () => {
        const f = fixture(status), p = await f.preview();
        const consent = p.mode === 'panel-only' ? { panelOnly: true } : {};
        let original;
        f.fail.settle = async (input, session) => {
            original = f.owner;
            assert.equal(await input.assertUnused(session), true);
            f.linked = false;
            throw new UnreachableSettlementUnknownError();
        };
        await refuses(f.confirm(p.token, consent), settlementUnknown);
        assert.strictEqual(f.owner, original);
        assert.equal(f.linked, false);
        assert.deepEqual(f.unlocked, []);
        assert.equal(f.calls.invalidate, 0);
        assert.equal(f.intent.at(-1).phase, 'settlement-intent');
        await refuses(f.confirm(p.token, consent), gone);
        assert.equal(f.calls.settle.length, 1);
    });
}

test('cache invalidation failure cannot undo or downgrade acknowledged COMMIT', async () => {
    const f = fixture(), p = await f.preview();
    f.fail.invalidate = true;
    assert.deepEqual(await f.confirm(p.token), { outcome: 'deleted', deleted: linkId });
    assert.equal(f.linked, false);
    assert.equal(f.calls.invalidate, 1);
    assert.equal(f.owner, null);
    await refuses(f.confirm(p.token), gone);
});

test('acknowledged COMMIT plus settlement cleanup failure is not unknown COMMIT or retryable', async () => {
    const f = fixture(), p = await f.preview();
    f.fail.settle = async () => { f.linked = false; throw error(cleanupFailed); };
    await refuses(f.confirm(p.token), cleanupFailed);
    assert.ok(f.owner);
    assert.equal(f.calls.invalidate, 1);
    assert.equal(f.linked, false);
    await refuses(f.confirm(p.token), gone);
});

test('reports fixed singleton blockers without opening a host', async () => {
    const f = fixture();
    f.blockers = [{ kind: 'topology-reservation', id: 'singleton' }, { kind: 'relay-accounts-pending', id: 'pending' }];
    const p = await f.preview();
    assert.deepEqual(p.dependencies, f.blockers);
    assert.equal(p.token, undefined);
    assert.deepEqual(f.calls.open, []);
});

test('panelOnly must be explicit and own, even if a prototype supplies true', async () => {
    const f = fixture(['unreachable', 'unreachable']), p = await f.preview();
    const options = { ...auth, token: p.token };
    try {
        Object.defineProperty(Object.prototype, 'panelOnly', { value: true, configurable: true });
        await refuses(f.flow.confirm(linkId, options), gone);
        noWrite(f);
    } finally { delete Object.prototype.panelOnly; }
    assert.equal((await f.confirm(p.token, { panelOnly: true })).outcome, 'panel-only');
});

test('revokes and drains a detached beforeEffect while scope read is pending', async () => {
    const f = fixture(), p = await f.preview();
    const entered = deferred(), release = deferred();
    f.fail.apply = async ({ beforeEffect }) => {
        f.fail.beforeIntentRead = async () => { entered.resolve(); await release.promise; };
        void beforeEffect();
        await entered.promise;
        return true;
    };
    const confirmation = refuses(f.confirm(p.token), applyUnknown);
    await entered.promise;
    await new Promise(setImmediate);
    assert.ok(!f.events.includes('close-confirm'));
    release.resolve();
    await confirmation;
    assert.deepEqual(f.intent, []);
    assert.deepEqual(f.calls.settle, []);
    assert.ok(f.events.includes('close-confirm'));
    assert.ok(f.owner);
});

test('one-side with a blocker arriving in the settlement session records a clean refusal', async () => {
    const f = fixture(['reachable', 'unreachable'], { withoutHost: true }), p = await f.preview();
    f.fail.txnBlockers = [{ kind: 'account-desired-exit', id: extra }];
    await refuses(f.confirm(p.token), 'REBUILD_UNREACHABLE_IN_USE');
    assert.equal(f.linked, true);
    assert.equal(f.owner, null);
    assert.equal(f.calls.invalidate, 0);
    assert.deepEqual(f.calls.open, []);
    assert.deepEqual(f.intent.map(r => r.phase), ['settlement-intent', 'refused']);
});

test('one-side with unacknowledged lock handback does not return an Apply hint', async () => {
    const f = fixture(['reachable', 'unreachable'], { withoutHost: true }), p = await f.preview();
    f.fail.unlock = true;
    await refuses(f.confirm(p.token), cleanupFailed);
    assert.equal(f.linked, false);
    assert.equal(f.calls.invalidate, 1);
    assert.deepEqual(f.intent.map(r => r.phase), ['settlement-intent', 'settled']);
    assert.ok(f.owner);
    await refuses(f.confirm(p.token), gone);
});

test('same in-transaction blocker after proven host isolation retains intent and refuses handback', async () => {
    const f = fixture(), p = await f.preview();
    f.fail.txnBlockers = [{ kind: 'account-desired-exit', id: extra }];
    await refuses(f.confirm(p.token), settlementUnknown);
    assert.equal(f.linked, true);
    assert.equal(f.effects, 1);
    assert.equal(f.calls.invalidate, 0);
    assert.ok(f.owner);
    assert.deepEqual(f.intent.map(r => r.phase), ['apply-intent', 'settlement-intent']);
});

test('a malformed physical plan closes the observer with no effects', async () => {
    const f = fixture(), p = await f.preview();
    f.main = { ...f.main, sha256: sha('forged digest') };
    await refuses(f.confirm(p.token), 'REBUILD_UNREACHABLE_PROFILE_UNPROVED');
    assert.ok(f.events.includes('close-confirm'));
    noWrite(f);
});

test('lost observer close after possible effect prevents all settlement', async () => {
    const f = fixture(), p = await f.preview();
    f.fail.close = true;
    await refuses(f.confirm(p.token), applyUnknown);
    assert.equal(f.effects, 1);
    assert.equal(f.linked, true);
    assert.ok(f.owner);
    assert.deepEqual(f.calls.settle, []);
    assert.deepEqual(f.intent.map(r => r.phase), ['apply-intent']);
});

// Join the real settlement and one-shot transaction helper. Only the Mongo
// driver/server boundary is modeled; no sockets/persistence on the host.
function modelMongo(f, fault) {
    const events = [], audit = [];
    let txn = false, deleted = false, inserted;
    const session = {
        transaction: { transition(state) { assert.equal(state, 'TRANSACTION_COMMITTED'); txn = false; } },
        startTransaction() { txn = true; }, inTransaction: () => txn,
        async abortTransaction() { events.push('abort'); deleted = false; inserted = undefined; txn = false; },
        async endSession() { assert.equal(txn, false); events.push('end'); },
    };
    const native = { collection(name) {
        assert.equal(name, 'links');
        return { async findOne(q, options) {
            assert.equal(q._id.toHexString(), linkId);
            assert.strictEqual(options.session, session);
            assert.equal(options.raw, true);
            events.push('find');
            return f.before;
        } };
    }, async command(command, options) {
        assert.strictEqual(options.session, session);
        assert.ok(txn);
        assert.equal(f.linked, true);
        assert.equal(audit.length, 0);
        if (command.delete === 'links') {
            const [{ q, limit }] = command.deletes;
            assert.equal(limit, 1);
            assert.ok(BSON.serialize(q.$expr.$eq[1].$literal).equals(f.before));
            events.push('delete');
            deleted = true;
        } else {
            assert.equal(command.insert, 'c3_rebuild_unreachable_removal_audit');
            events.push('audit');
            [inserted] = command.documents;
            assert.equal(inserted.linkId, linkId);
            assert.ok(!JSON.stringify(inserted).includes(privateValue));
            if (fault === 'short-audit') return { ok: 1, n: 0 };
        }
        return { ok: 1, n: 1 };
    } };
    const connection = { db: native, startSession: async () => session,
        getClient: () => ({ db: name => ({ command: async (command, options) => {
            assert.equal(name, 'admin');
            assert.equal(command.commitTransaction, 1);
            assert.strictEqual(options.session, session);
            assert.equal(txn && deleted && !!inserted, true);
            events.push('commit');
            f.linked = false;
            audit.push(inserted);
            if (fault === 'commit-ack') throw error('lost commit ACK');
            return { ok: 1 };
        } }) }) };
    f.fail.settle = createUnreachableSettlement({ Link: { db: connection, collection: { name: 'links' } } });
    return { events, audit };
}

for (const fault of [null, 'short-audit', 'commit-ack']) {
    test(`joins one-shot settlement (${fault ?? 'acknowledged'}) without host dispatch`, async () => {
        const f = fixture(['reachable', 'unreachable'], { withoutHost: true });
        const db = modelMongo(f, fault), p = await f.preview();
        const confirmation = f.confirm(p.token);
        if (fault) await refuses(confirmation, fault === 'short-audit' ? 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE' : settlementUnknown);
        else assert.deepEqual(await confirmation, { outcome: 'panel-only', deleted: linkId, applyNodeId: source });
        assert.deepEqual(db.events, ['find', 'delete', 'audit', fault === 'short-audit' ? 'abort' : 'commit', 'end']);
        assert.equal(f.linked, fault === 'short-audit');
        assert.equal(db.audit.length, fault === 'short-audit' ? 0 : 1);
        assert.equal(!!f.owner, fault === 'commit-ack');
        assert.equal(f.calls.invalidate, fault ? 0 : 1);
        assert.deepEqual(f.calls.open, []);
        assert.equal(f.effects, 0);
        await refuses(f.confirm(p.token), gone);
        assert.equal(f.calls.settle.length, 1);
    });
}


for (const withoutHost of [true, false]) test(`progress preserves exact unreachable protocol (withoutHost=${withoutHost})`, async () => {
    async function run(observe) {
        const f = fixture(withoutHost ? ['unreachable', 'unreachable'] : undefined, { withoutHost });
        const stages = [], plans = [];
        const progress = observe ? { advance: step => stages.push(step), plan: plan => plans.push(plan) } : undefined;
        const { token, ...preview } = await f.flow.preview(linkId, auth, progress);
        const previewStages = stages.splice(0), previewPlans = plans.splice(0);
        const confirmed = await f.flow.confirm(linkId, { ...auth, token, panelOnly: withoutHost }, progress);
        const intent = f.intent.map(({ operationId, ...row }) => row);
        const settlement = f.calls.settle.map(({ verify, assertUnused, ...row }) => row);
        return { effects: { preview, confirmed, intent, settlement, events: f.events,
            probes: f.calls.probe, opened: f.calls.open, invalidated: f.calls.invalidate, writes: f.effects, linked: f.linked },
            previewStages, previewPlans, stages, plans };
    }
    const baseline = await run(false), tracked = await run(true);
    assert.deepEqual(tracked.effects, baseline.effects);
    assert.deepEqual(tracked.previewStages, ['probe-endpoints', 'recheck', ...(!withoutHost ? ['profiles', 'recheck'] : []), 'finish']);
    assert.deepEqual(tracked.previewPlans, [tracked.previewStages.slice(1)]);
    assert.deepEqual(tracked.stages, ['recheck', 'probe-endpoints', 'recheck', ...(!withoutHost ? ['profiles', 'publish'] : []), 'settle', 'finish']);
    assert.deepEqual(tracked.plans, [tracked.stages.slice(2)]);
});
