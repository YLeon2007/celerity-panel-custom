'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mongo: { BSON }, Types: { ObjectId }, connection } = require('mongoose');
const { assertRelayDeleteExitsClear } = require('../rebuildNodeDeleteGuard');
const { createRebuildRelayRemove } = require('../rebuildRelayRemove');
const { createRetireStore } = require('../rebuildRelayRetireStore');
const { makeLocks, nodeLockVerifier } = require('../rebuildLocks');
const { withNodeWrite } = require('../rebuildRelayRoleGuard');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const User = require('../../modules/relay-l2tp/models/l2tpUserModel');

const id = 'a'.repeat(24), machineId = 'b'.repeat(32), _id = new ObjectId(id);
const assigned = { code: 'REBUILD_ACCOUNT_EXIT_ASSIGNED' };
const unavailable = { code: 'REBUILD_NODE_DELETE_UNAVAILABLE' };
const none = { findOne: async () => null, find: () => ({ toArray: async () => [] }) };

// BSON Undefined (0x06) and Null (0x0a) have no payload. The JS serializer
// cannot emit Undefined, so replace just the type byte in a synthetic row.
const rawAccount = BSON.serialize({ _id, relayNode: id, rebuildExit: null });
const typeByte = rawAccount.indexOf(Buffer.from('\x0arebuildExit\0'));
assert.ok(typeByte > 0);
rawAccount[typeByte] = 0x06;
const decoded = BSON.deserialize(rawAccount);
assert.ok(Object.hasOwn(decoded, 'rebuildExit'));
assert.equal(decoded.rebuildExit, undefined);

function probeAccount(optionsSeen) {
    return async (filter, options) => {
        assert.deepEqual(filter, { relayNode: { $in: [_id, id] },
            $expr: { $not: [{ $in: [{ $type: '$rebuildExit' }, ['missing', 'null']] }] } });
        assert.deepEqual(options.collation, { locale: 'simple' });
        optionsSeen?.(options);
        // The modeled server matches by the persisted type, before the JS
        // driver decodes the projection. Honor both RED and GREEN projections.
        assert.equal(rawAccount[typeByte], 0x06);
        return Object.fromEntries(Object.entries(decoded).filter(([key]) => key === '_id' || options.projection[key] === 1));
    };
}

function lockFixture() {
    let row;
    return { get held() { return !!row; }, store: {
        async insertOne(value) { assert.equal(row, undefined); row = value; },
        async findOne({ token }) { return row?.token === token ? row : null; },
        async deleteMany({ token }) { assert.equal(row.token, token); row = undefined; return { acknowledged: true, deletedCount: 1 }; },
    } };
}

const query = value => {
    const q = { lean: async () => value, then: (resolve, reject) => q.lean().then(resolve, reject) };
    for (const method of ['select', 'read', 'readConcern', 'maxTimeMS', 'limit']) q[method] = () => q;
    return q;
};

async function blockedBeforeEffect(operation, effects) {
    // Check the dispatch counter even on RED, before reporting the wrong code.
    const result = await operation.catch(error => error);
    assert.deepEqual(effects, [], 'must refuse before transport or business effects');
    assert.equal(result?.code, assigned.code);
}

test('standalone Remove rejects the raw BSON Undefined match with zero driver opens or writes', async () => {
    const lock = lockFixture(), effects = [], probes = [];
    let hasExit = false;
    const node = { _id: id, cascadeRole: 'relay', active: true, type: 'xray', ip: '192.0.2.1' };
    const stamp = new Date(1234);
    const state = { _id, node: id, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1,
        rebuildMachineId: machineId, rebuildInstallToken: '01234567-89ab-4def-abcd-0123456789ab', backupId: 'fixture-backup',
        pskEncrypted: 'fixture', secretRevision: 1, clientCidr: '10.5.0.0/24', tproxyPort: 12345, fwmark: 25, routeTable: 125,
        poolStart: '10.5.0.10', installedAt: stamp, lastVerifiedAt: stamp, lastSyncAt: stamp };
    const user = { _id, relayNode: id, ip: state.poolStart, login: 'relay-bootstrap', enabled: true,
        passwordEncrypted: 'fixture', desiredRevision: 1, appliedRevision: 1, syncStatus: 'synced',
        createdAt: stamp, updatedAt: stamp, lastSyncedAt: stamp };
    const probe = probeAccount(options => {
        assert.ok(lock.held && nodeLockVerifier(id)()); probes.push(options.projection);
    });
    const service = createRebuildRelayRemove({ Node: { findById: () => query(node) },
        State: { collection: none, findOne: () => query(state), updateMany: async () => effects.push('state') },
        L2tpUser: { collection: { findOne: (...args) => hasExit ? probe(...args) : null },
            find: () => query([user]), countDocuments: () => query(1), db: { collection: () => none },
            deleteMany: async () => effects.push('account') },
        locks: makeLocks(lock.store), env: { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true',
            C3_REBUILD_L2TP_RELAY_ID: id, C3_REBUILD_L2TP_RELAY_MACHINE_ID: machineId, C3_REBUILD_L2TP_SSH_SHA256: 'c'.repeat(64) },
        createRelayDirect: () => {
            effects.push('transport');
            return { close: async () => {}, readSessionCount: async (_input, verify) => {
                await verify();
                return { activeSessions: 0, activeIpsec: 0, census: 'd'.repeat(64) };
            } };
        } });
    const preview = await service.previewRemoveRelay(id);
    assert.equal(preview.confirmable, true);
    assert.deepEqual(effects.splice(0), ['transport'], 'the safe baseline reaches the modeled driver');
    hasExit = true;
    await blockedBeforeEffect(service.removeRelay(id), effects);
    await blockedBeforeEffect(service.previewRemoveRelay(id), effects);
    await blockedBeforeEffect(service.confirmRemoveRelay(id, preview), effects);
    assert.deepEqual(probes, Array(3).fill({ _id: 1 }));
    assert.equal(lock.held, false);
});

test('bare node Delete refuses the same raw match under its writer and node locks', async t => {
    const lock = lockFixture(), effects = [];
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (previous === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = previous; });
    t.mock.method(connection, 'collection', name => name === 'c3_rebuild_locks' ? lock.store : none);
    t.mock.method(Node, 'findById', () => query({ _id, cascadeRole: 'relay' }));
    t.mock.method(Link.collection, 'findOne', none.findOne);
    t.mock.method(State, 'findOne', () => query(null));
    t.mock.method(State.collection, 'findOne', none.findOne);
    const probe = probeAccount(options => {
        assert.ok(lock.held && nodeLockVerifier(id)());
        assert.equal(options.readPreference, 'primary');
        assert.deepEqual(options.readConcern, { level: 'majority' });
    });
    t.mock.method(User.collection, 'findOne', (filter, options) => filter.$expr ? probe(filter, options) : { _id });
    await blockedBeforeEffect(withNodeWrite(id, async () => effects.push('node delete'), { bareDelete: true }), effects);
    assert.equal(lock.held, false);
});

test('retirement capture and transaction recheck the raw BSON predicate before settlement', async () => {
    const client = {}, effects = [], probes = [];
    let active = true, account = null;
    const session = { client, inTransaction: () => active, abortTransaction: async () => { active = false; } };
    const db = { getClient: () => client, models: {}, collection: () => none };
    db.models.HyUser = { db, collection: { updateMany: async () => effects.push('users') } };
    const model = { db, collection: none };
    const store = createRetireStore({ Link: model, State: model, env: {}, Node: { db, collection: {
        findOne: async () => BSON.serialize({ _id, image: { value: { type: { value: 'xray' }, cascadeRole: { value: 'relay' } } } }),
        deleteOne: async () => effects.push('node'),
    } }, L2tpUser: { db, collection: {
        findOne: (...args) => account ? probeAccount(options => probes.push(options))(...args) : null,
        find: () => ({ toArray: async () => account ? [account] : [] }),
        deleteOne: async () => effects.push('account'),
    } } });
    const snapshot = await store.capture(id);
    account = rawAccount;
    await blockedBeforeEffect(store.capture(id), effects);
    await blockedBeforeEffect(store.finish(snapshot, session, async () => true), effects);
    assert.deepEqual(probes.map(options => options.projection), [{ _id: 1 }, { _id: 1 }]);
    assert.equal(probes[0].readPreference, 'primary');
    assert.equal(probes[1].session, session);
    assert.equal(active, false);
});

test('only exact null clears an existence read; malformed replies and failed reads refuse', async () => {
    const state = { collection: none };
    const accounts = reply => ({ collection: { findOne: async () => reply } });
    await assertRelayDeleteExitsClear(state, accounts(null), id);
    for (const reply of [undefined, false, [], {}, { rebuildExit: undefined }]) {
        await assert.rejects(assertRelayDeleteExitsClear(state, accounts(reply), id), unavailable);
    }
    const failed = { collection: { findOne: async () => { throw new Error('fixture'); } } };
    await assert.rejects(assertRelayDeleteExitsClear(state, failed, id), unavailable);
    const applied = { collection: { findOne: async (filter, options) => {
        assert.deepEqual(filter, { node: { $in: [_id, id] }, rebuildAppliedAccountMap: { $exists: true },
            $expr: { $ne: ['$rebuildAppliedAccountMap', []] } });
        assert.deepEqual(options.projection, { _id: 1 });
        return { _id };
    } } };
    await assert.rejects(assertRelayDeleteExitsClear(applied, accounts(null), id), assigned);
});
