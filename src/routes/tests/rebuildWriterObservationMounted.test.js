'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { test, after } = require('node:test');
const { randomUUID } = require('node:crypto');
process.env.C3_REBUILD_ENABLED = 'true';
const inFlight = require('../../services/rebuildInFlight');
const { makeLocks } = require('../../services/rebuildLocks');
const { createRebuildService } = require('../../services/rebuildService');
const { sessionBinding } = require('../../services/rebuildOperationProgress');
const { base, mount, pathFor, persistence, waitForResolution } = require('../../services/tests/helpers/rebuildOperationFixture');

after(() => require('../../services/sshPoolService').closeAll());

const linkId = 'a'.repeat(24), otherLink = 'b'.repeat(24);
const expectedPreview = 'c'.repeat(64);
const owner = { sessionID: 'fixture-private-session-same', session: { authenticated: true, adminUsername: 'fixture-private-actor' } };
const binding = sessionBinding(owner.sessionID, owner.session.adminUsername, 'fixture-private-signing-secret');
const failure = code => Object.assign(new Error('fixture failure'), { code });
const unknownCount = () => {
    let count = 0;
    inFlight.snapshot(undefined, () => { count++; return false; });
    return count;
};
const deploy = (app, id, selector = { linkId }) => app.send(base + '/topology/deploy', {
    method: 'POST', id, journal: false, body: { expectedPreview, ...selector },
}).result;

// Real guardedLocks + singleton lifecycle. Only the raw collection and case-
// specific business/receipt boundaries are modeled. No Mongo, TCP or SSH.
function writer(options = {}) {
    let row = null;
    const trace = [], faults = {};
    const locks = makeLocks({
        async insertOne(next) {
            trace.push('acquire');
            await faults.beforeInsert?.();
            if (row) throw failure(11000);
            row = next;
            return { acknowledged: true };
        },
        async findOne(filter) { return row && filter._id === row._id && (!filter.token || filter.token === row.token) ? row : null; },
        async deleteMany(filter) {
            assert.equal(filter.token, row.token);
            trace.push('release');
            row = null;
            return { acknowledged: true, deletedCount: 1 };
        },
    });
    const service = createRebuildService({ locks, env: { C3_REBUILD_ENABLED: 'true' }, grantDb: null,
        assertNoRelayAccountIntent: async () => { await faults.accountGuard?.(); },
        connect() { assert.fail('unexpected host transport'); }, ...options });
    return { service, trace, faults, owner: () => row };
}

test('disjoint components refuse inside the Apply lock before graph execution, without an advisory unknown', async t => {
    const rows = [{ _id: linkId, portalNode: '1'.repeat(24), bridgeNode: '2'.repeat(24) },
        { _id: otherLink, portalNode: '3'.repeat(24), bridgeNode: '4'.repeat(24) }];
    const { service, trace, owner: held } = writer();
    t.mock.method(service, 'execute', () => assert.fail('the route must not dispatch before selecting an anchor'));
    const linkModel = { find(filter) {
        assert.ok(held());
        assert.deepEqual(filter, { active: true });
        const query = { select(fields) { assert.equal(fields, '_id portalNode bridgeNode'); return query; },
            sort(order) { assert.deepEqual(order, { _id: 1 }); return query; }, async lean() { trace.push('inventory'); return rows; } };
        return query;
    } };
    const app = await mount(t, service, persistence().operations, linkModel);
    const id = randomUUID();
    try {
        const reply = await deploy(app, id, {});
        assert.equal(reply.status, 409);
        assert.equal(reply.body.error.code, 'REBUILD_SELECT_COMPONENT');
        assert.equal(reply.body.applyOutcome, 'unknown', 'do not reclassify the HTTP receipt');
        assert.deepEqual(trace, ['acquire', 'inventory', 'release']);
        assert.equal(held(), null);
        assert.equal(inFlight.snapshot().code, undefined);
    } finally { inFlight.confirmed('apply', id, owner); }
});

test('busy, failed lock acquisition and a failed guarded prelude never retain an Apply unknown', async t => {
    const { service, trace, faults, owner: held } = writer();
    t.mock.method(service, 'execute', () => service.locks.run(() => assert.fail('operation callback was not admitted')));
    const app = await mount(t, service, persistence().operations);
    const entries = [], ids = [];
    const tryApply = async (replyCode, steps) => {
        const id = randomUUID();
        ids.push(id);
        const reply = await deploy(app, id);
        assert.equal(reply.status, 409);
        assert.equal(reply.body.error.code, replyCode);
        assert.equal(reply.body.applyOutcome, 'unknown');
        assert.deepEqual(trace.splice(0), steps);
        entries.push(inFlight.snapshot().code);
    };
    try {
        const entered = withResolversForTest(), release = withResolversForTest();
        const contender = service.locks.run(async () => { entered.resolve(held()); await release.promise; });
        try {
            const original = await entered.promise;
            await tryApply('REBUILD_BUSY', ['acquire', 'acquire']);
            assert.strictEqual(held(), original);
        } finally { release.resolve(); await contender; }
        assert.deepEqual(trace.splice(0), ['release']);
        faults.beforeInsert = () => { throw failure('REBUILD_LOCK_LOST'); };
        await tryApply('REBUILD_LOCK_LOST', ['acquire']);
        faults.beforeInsert = undefined;
        faults.accountGuard = () => { throw failure('REBUILD_LOCK_LOST'); };
        await tryApply('REBUILD_LOCK_LOST', ['acquire', 'release']);
        assert.equal(held(), null);
        assert.deepEqual(entries, ['operation-running', undefined, undefined]);
    } finally { for (const id of ids) inFlight.confirmed('apply', id, owner); }
});

for (const terminal of ['succeeded', 'not-dispatched', 'rolled-back']) {
    test(`native Apply GET clears only its owner's exact ${terminal} advisory after a possibly dispatched Apply`, async t => {
        const { service, trace, owner: held } = writer();
        const id = randomUUID(), different = randomUUID();
        let durable;
        t.mock.method(service, 'execute', () => service.locks.run(async verify => {
            await verify();
            assert.ok(held());
            trace.push('modeled-dispatch');
            throw failure('REBUILD_LOCK_LOST');
        }));
        const main = terminal === 'rolled-back';
        t.mock.method(service, 'getMembershipOperation', (key, actorBinding) => !main && key === id && actorBinding === binding ? durable : null);
        t.mock.method(service, 'getMainCutover', key => main && key === id ? durable : null);
        const app = await mount(t, service, persistence().operations);
        try {
            const reply = await deploy(app, id);
            assert.equal(reply.body.applyOutcome, 'unknown');
            assert.equal(reply.body.error.code, 'REBUILD_LOCK_LOST');
            assert.deepEqual(trace, ['acquire', 'modeled-dispatch', 'release']);
            assert.equal(held(), null);
            assert.equal(inFlight.snapshot().code, 'operation-unknown');
            assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'unknown' });
            assert.equal(inFlight.snapshot().code, 'operation-unknown');
            durable = { operationId: id, status: terminal, ...(main && { kind: 'apply', recovery: 'main-cutover', applyOutcome: terminal }) };
            // The existing MAIN projection is visible to other authenticated sessions;
            // visibility must not clear an advisory owned by the original request.
            for (const [key, session, status] of [[different, 'same', 404], [id, 'other', main ? 200 : 404],
                [id, 'actor', main ? 200 : 404], [id, 'api', 403]]) {
                assert.equal((await app.send(pathFor(key), { session }).result).status, status);
                assert.equal(inFlight.snapshot().code, 'operation-unknown');
            }
            const status = await app.status(id);
            assert.equal(status.status, 200);
            assert.equal(status.headers['cache-control'], 'no-store');
            assert.deepEqual(status.body, durable);
            assert.equal(inFlight.snapshot().code, undefined);
        } finally { inFlight.confirmed('apply', id, owner); }
    });
}

test('Resolve and profile capture expose only their existing writer observation, not an early flight', async t => {
    const { service, trace } = writer();
    const observations = [];
    const observe = label => async () => {
        observations.push([label, 'before', inFlight.snapshot().code]);
        await service.locks.run(async verify => {
            await verify();
            observations.push([label, 'held', inFlight.snapshot().code]);
        });
    };
    t.mock.method(service, 'getMembershipOperation', () => null);
    t.mock.method(service, 'resolveMainCutover', async id => {
        await observe('resolve')();
        return { operationId: id, status: 'succeeded', applyOutcome: 'applied' };
    });
    t.mock.method(service, 'prepareAppliedProfileSnapshot', async id => {
        assert.equal(id, linkId);
        await observe('snapshot')();
        return { status: 'prepared' };
    });
    const app = await mount(t, service, persistence().operations);
    const id = randomUUID();
    const accepted = await app.send(pathFor(id) + '/resolve', { method: 'POST', body: {} }).result;
    assert.equal(accepted.status, 202);
    assert.deepEqual(accepted.body, { operationId: id, status: 'running' });
    assert.equal((await waitForResolution(app, id)).status, 'succeeded');
    const captured = await app.send(base + '/rebuild/applied-profile-snapshot', { method: 'POST', body: { linkId } }).result;
    assert.equal(captured.status, 200);
    assert.deepEqual(captured.body, { status: 'prepared' });
    assert.deepEqual(trace, ['acquire', 'release', 'acquire', 'release']);
    assert.deepEqual(observations, [['resolve', 'before', undefined], ['resolve', 'held', 'operation-running'],
        ['snapshot', 'before', undefined], ['snapshot', 'held', 'operation-running']]);
});

test('MCP draft create/update observe the singleton but do not announce before its admission', async t => {
    const { service, trace, faults } = writer();
    const before = [], during = [];
    const serviceModule = require('../../services/rebuildService');
    t.mock.method(serviceModule, 'createRebuildService', () => { before.push(inFlight.snapshot().code); return service; });
    faults.beforeInsert = () => { during.push(inFlight.snapshot().code); throw failure('REBUILD_LOCK_LOST'); };
    const { manageCascade } = require('../../mcp/tools/cascade');
    for (const input of [{ action: 'create', data: {} }, { action: 'update', id: linkId, data: {} }]) {
        assert.deepEqual(await manageCascade(input), { status: 409, error: 'REBUILD_LOCK_LOST', code: 'REBUILD_LOCK_LOST' });
    }
    assert.deepEqual(trace, ['acquire', 'acquire']);
    assert.deepEqual(during, ['operation-running', 'operation-running']);
    assert.deepEqual(before, [undefined, undefined]);
});

test('HTTP and MCP DELETE do not retain a singleton admission failure', async t => {
    const { service, trace, faults } = writer();
    t.mock.method(require('../../services/rebuildService'), 'createRebuildService', () => service);
    const { manageCascade } = require('../../mcp/tools/cascade');
    faults.beforeInsert = () => { throw failure('REBUILD_LOCK_LOST'); };
    const app = await mount(t, service, persistence().operations);
    const before = unknownCount();
    const http = await app.send(`${base}/links/${linkId}`, { method: 'DELETE', body: { expectedPreview } }).result;
    assert.equal(http.status, 409);
    assert.equal(http.body.error.code, 'REBUILD_LOCK_LOST');
    assert.deepEqual(await manageCascade({ action: 'delete', id: linkId, expectedPreview }),
        { status: 409, error: 'REBUILD_LOCK_LOST', code: 'REBUILD_LOCK_LOST' });
    assert.deepEqual(trace, ['acquire', 'acquire']);
    assert.equal(unknownCount(), before);
});

test('a stock Classic node delete without a Rebuild lock cannot leave a Rebuild advisory unknown', async t => {
    const { deleteStockNode } = require('../../services/rebuildRelayRoleGuard');
    const Node = require('../../models/hyNodeModel');
    const mode = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'false';
    t.after(() => { process.env.C3_REBUILD_ENABLED = mode; });
    const original = failure('MODELED_CLASSIC_NODE_WRITE_FAILED');
    let calls = 0;
    t.mock.method(Node, 'findByIdAndDelete', async (id, options) => {
        assert.equal(id, linkId);
        assert.deepEqual(options, {});
        calls++;
        throw original;
    });
    await assert.rejects(deleteStockNode(linkId), error => error === original);
    assert.equal(calls, 1);
    assert.equal(inFlight.snapshot().code, undefined);
});

test('remove-unreachable ignores failed admission but retains an uncertain settlement with the ticket scope', async t => {
    const { BSON, ObjectId } = require('mongoose').mongo;
    const { createUnreachableFlow } = require('../../services/rebuildUnreachableFlow');
    const { service, trace, faults, owner: held } = writer();
    const ids = ['1'.repeat(24), '2'.repeat(24), '3'.repeat(24)];
    const before = BSON.serialize({ _id: new ObjectId(linkId), portalNode: new ObjectId(ids[0]), bridgeNode: new ObjectId(ids[1]) });
    let linked = true;
    const flow = createUnreachableFlow({ locks: service.locks, gate: () => true,
        snapshot: async () => ({ linkId, before, nodeIds: ids, revision: 'initial', graph: { links: [], nodes: [] },
            ends: ['source', 'target'].map((side, i) => ({ nodeId: ids[i], side, name: side, node: { _id: ids[i] } })) }),
        probe: async () => 'unreachable', getDependencies: async () => [],
        async persistIntent(row) { assert.ok(held()); trace.push(row.phase); return true; },
        async settle() {
            assert.ok(held());
            trace.push('modeled-commit');
            linked = false;
            throw failure('lost commit acknowledgement');
        },
        invalidate() { assert.fail('must not invalidate after an unconfirmed commit'); },
    });
    t.mock.method(service, 'previewUnreachableLink', flow.preview);
    t.mock.method(service, 'confirmUnreachableLink', flow.confirm);
    const app = await mount(t, service, persistence().operations);
    const path = `${base}/rebuild/links/${linkId}/remove-unreachable`;
    const preview = async () => {
        const reply = await app.send(path + '/preview', { method: 'POST', body: {} }).result;
        assert.equal(reply.status, 200);
        assert.equal(reply.body.mode, 'panel-only');
        assert.match(reply.body.token, /^[a-f0-9]{64}$/);
        return reply.body.token;
    };
    const confirm = token => app.send(path + '/confirm', { method: 'POST', body: { token, panelOnly: true } }).result;
    const initial = unknownCount();
    faults.beforeInsert = () => { throw failure('REBUILD_LOCK_LOST'); };
    const refused = await confirm(await preview());
    assert.equal(refused.status, 409);
    assert.equal(refused.body.error.code, 'REBUILD_LOCK_LOST');
    assert.deepEqual(trace.splice(0), ['acquire']);
    assert.equal(held(), null);
    assert.equal(linked, true);
    const afterRefusal = unknownCount();
    faults.beforeInsert = undefined;
    const uncertain = await confirm(await preview());
    assert.equal(uncertain.status, 409);
    assert.equal(linked, false);
    assert.deepEqual(trace, ['acquire', 'settlement-intent', 'modeled-commit']);
    assert.equal(held()?.allowStaleUnlock, false);
    assert.equal(inFlight.snapshot(undefined, scope => scope.link === linkId && scope.nodes?.size === ids.length &&
        ids.every(id => scope.nodes.has(id))).code, 'operation-unknown');
    assert.equal(afterRefusal, initial);
});
