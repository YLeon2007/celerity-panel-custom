'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { makeLocks } = require('../rebuildLocks');

const operationId = '89ab0123-4567-489a-89ab-456789ab0123';
const heldOperation = { kind: 'main-reattest', operationId };
const busy = { locked: true, stale: false };

function fixture() {
    const inserts = [], deletes = [], reads = [];
    let row = null;
    function matches(filter) {
        return row?._id === filter._id && (!Object.hasOwn(filter, 'token') || filter.token === row.token)
            && (!filter.$expr || require('node:util').isDeepStrictEqual(row, filter.$expr.$eq[1].$literal));
    }
    const locks = makeLocks({
        async insertOne(value, options) {
            assert.equal(row, null);
            inserts.push({ value: structuredClone(value), options });
            row = structuredClone(value);
            return { acknowledged: true };
        },
        async findOne(filter, options) { reads.push({ filter, options }); return matches(filter) ? row : null; },
        async deleteMany(filter, options) {
            deletes.push({ filter, options });
            if (!matches(filter)) return { acknowledged: true, deletedCount: 0 };
            row = null;
            return { acknowledged: true, deletedCount: 1 };
        },
    }, () => 0);
    return { locks, inserts, deletes, reads, get row() { return row; }, set row(value) { row = value; } };
}

test('an annotated operation is majority-inserted before its effect and remains inspect-only after retention', async () => {
    const f = fixture();
    const primary = new Error('modeled lost effect acknowledgement');
    await assert.rejects(f.locks.run(async (_verify, retain) => {
        assert.deepEqual(f.row.heldOperation, heldOperation);
        assert.notEqual(f.row.token, operationId);
        assert.equal(f.inserts[0].options.writeConcern.w, 'majority');
        retain();
        throw primary;
    }, { allowStaleUnlock: false, heldOperation }), err => err === primary);
    assert.deepEqual(await f.locks.status(), busy);
    assert.deepEqual(await f.locks.status({ inspectHeldOperation: true }), { ...busy, heldOperation });
    assert.deepEqual(f.reads.at(-1).options.readConcern, { level: 'majority' });
    assert.equal(f.deletes.length, 0);
});

test('write rejects malformed metadata before lock insertion; inspection omits malformed historical data', async () => {
    const f = fixture();
    for (const value of [null, [], {}, { kind: 'constructor', operationId }, { ...heldOperation, private: 'no' },
        { ...heldOperation, operationId: [operationId] }, { ...heldOperation, operationId: operationId.toUpperCase() },
        { ...heldOperation, operationId: `${operationId}\n` }, Object.create(heldOperation),
        { get kind() { assert.fail('metadata accessors must not be invoked'); }, operationId }]) {
        await assert.rejects(f.locks.run(() => assert.fail('effect'), { allowStaleUnlock: false, heldOperation: value }),
            { code: 'REBUILD_LOCK_LOST' });
        f.row = { _id: 'apply', token: 'fixture-token', heartbeat: new Date(0), allowStaleUnlock: false, heldOperation: value };
        assert.deepEqual(await f.locks.status({ inspectHeldOperation: true }), busy);
        f.row = null;
    }
    for (const options of [{ allowStaleUnlock: true }, { allowStaleUnlock: false, ordinaryMembership: true }]) {
        await assert.rejects(f.locks.run(() => assert.fail('effect'), { ...options, heldOperation }), { code: 'REBUILD_LOCK_LOST' });
    }
    assert.equal(f.inserts.length, 0);
    f.row = { _id: 'apply', token: operationId, heartbeat: new Date(0), allowStaleUnlock: false, heldOperation };
    assert.deepEqual(await f.locks.status({ inspectHeldOperation: true }), busy);
});

test('restore uses its exact annotated majority row for both reads and for handback', async () => {
    const f = fixture();
    await f.locks.runRestore(() => {
        const { token, heldOperation: value, restore } = f.row;
        assert.equal(restore, true);
        assert.equal(value?.kind, 'db-restore');
        assert.match(value.operationId, /^[a-f0-9-]{36}$/);
        assert.notEqual(value.operationId, token);
    });
    const [{ value, options }] = f.inserts;
    assert.equal(options.writeConcern.w, 'majority');
    for (const { filter } of [...f.reads, ...f.deletes]) assert.deepEqual(filter.$expr, { $eq: ['$$ROOT', { $literal: value }] });
    assert.equal(f.reads.length, 2);
    assert.equal(f.deletes.length, 1);
    assert.equal(f.row, null);
});

test('restore cannot hand back a row whose new operation metadata drifted', async () => {
    const f = fixture();
    await assert.rejects(f.locks.runRestore(() => {
        f.row = { ...f.row, heldOperation: { kind: 'db-restore', operationId } };
    }), { code: 'BACKUP_RESTORE_UNCONFIRMED' });
    assert.equal(f.deletes.length, 0);
    assert.equal(f.row.heldOperation.operationId, operationId);
});

test('binary update stores the original operation ID before its node pin', async () => {
    const { createUpdateNodeLock } = require('../nodeBinaryUpdatesLock');
    const db = { collection() { return store; } };
    let row;
    const store = {
        async insertOne(value, options) { row = value; assert.equal(options.writeConcern.w, 'majority'); return { acknowledged: true }; },
        async findOne() { return row; },
        async deleteMany() { row = null; return { acknowledged: true, deletedCount: 1 }; },
    };
    const Node = { db, base: { Types: { ObjectId: class {} } }, collection: { async findOne() {
        // The first in-lock read is before any node-specific pin or dispatch.
        assert.deepEqual(row.heldOperation, { kind: 'binary-update', operationId });
        assert.notEqual(row.token, operationId);
        assert.equal(row.binaryUpdate, undefined);
        return null;
    } } };
    const run = createUpdateNodeLock({ Node, Link: { db }, locks: () => makeLocks(store), enabled: () => true });
    assert.deepEqual(await run('a'.repeat(24), operationId, () => assert.fail('not eligible'), 'xray'),
        { status: 'skipped', reason: 'NODE_INELIGIBLE' });
    assert.equal(row, null);
});

test('draft Save and Cancel label their existing singleton with the batch UUID', async () => {
    const { saveRebuildChainDraft, cancelRebuildChainDraft } = require('../rebuildChainDraft');
    const db = { db: { collection: () => ({}) }, startSession() { assert.fail('no transaction on failed lock ACK'); } };
    const Link = { db }, Node = { db }, State = { db };
    const portalId = 'a'.repeat(24), gatewayId = 'b'.repeat(24), owner = 'a'.repeat(64);
    for (const [kind, run] of [
        ['draft-save', models => saveRebuildChainDraft(models, owner, { batchId: operationId, portalId,
            relayIds: [], gatewayIds: [gatewayId], links: [{ portalNodeId: portalId, bridgeNodeId: gatewayId }] })],
        ['draft-cancel', models => cancelRebuildChainDraft(models, owner, operationId)],
    ]) {
        const locks = makeLocks({ async insertOne(row, options) {
            assert.deepEqual(row.heldOperation, { kind, operationId });
            assert.equal(options.writeConcern.w, 'majority');
            return { acknowledged: false };
        } });
        await assert.rejects(run({ service: { locks }, Link, Node, State }), { code: 'REBUILD_LOCK_LOST' });
    }
});

test('full Setup without a Wizard task inserts a separate operation UUID before card lookup', async t => {
    const { connection } = require('mongoose');
    const { withNodeWrite } = require('../rebuildRelayRoleGuard');
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (previous === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = previous; });
    const collection = connection.collection;
    t.mock.method(connection, 'collection', function (name, ...args) {
        if (name !== 'c3_rebuild_locks') return collection.call(this, name, ...args);
        return { async insertOne(row, options) {
            assert.equal(row.heldOperation?.kind, 'node-setup');
            assert.match(row.heldOperation.operationId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
            assert.notEqual(row.heldOperation.operationId, row.token);
            assert.equal(options.writeConcern.w, 'majority');
            return { acknowledged: false };
        } };
    });
    await assert.rejects(withNodeWrite('a'.repeat(24), () => assert.fail('no setup effect'), { fullSetup: true }),
        { code: 'REBUILD_LOCK_LOST' });
});
