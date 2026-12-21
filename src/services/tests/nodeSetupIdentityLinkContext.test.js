'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { mkdtemp, rm } = require('node:fs/promises');
const { networkInterfaces, tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');
const mongoose = require('mongoose');
const { Client } = require('ssh2');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const { withSetupIdentity } = require('../nodeSetupIdentity');
const { describeSetupIdentityError } = require('../nodeSetupIdentityErrors');
const { cards, pair } = require('./helpers/setupIdentityFixture');

const objectId = byte => new Node.base.Types.ObjectId(byte.repeat(24));
const node = { _id: objectId('a'), type: 'xray', cascadeRole: 'bridge', active: true,
    ip: '192.0.2.33', ssh: { username: 'root', port: 22, password: 'fixture-unused' }, ...pair };
const linkId = objectId('b');
const notDispatched = () => assert.fail('Setup must not dispatch');

function rebuildMode(t, enable) {
    const mode = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = String(enable);
    t.after(() => { if (mode === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = mode; });
}

function classicDependency(t, row) {
    rebuildMode(t, false);
    t.mock.method(Node.db, 'collection', cards(() => node).db.collection);
    t.mock.method(Node, 'distinct', cards(() => node).distinct);
    const find = t.mock.method(Link.collection, 'findOne', async (_filter, { projection, readPreference, readConcern, timeoutMS }) => {
        assert.equal(readPreference, 'primary');
        assert.deepEqual(readConcern, { level: 'majority' });
        assert.equal(timeoutMS, 5000);
        // Honor the caller's inclusion projection; the fixture must not add a
        // name the real driver would have excluded.
        return Object.fromEntries(Object.entries(row).filter(([key]) => projection[key] === 1));
    });
    const connect = t.mock.method(Client.prototype, 'connect', notDispatched);
    return async expected => {
        await assert.rejects(withSetupIdentity(node, notDispatched), error => {
            assert.deepEqual(describeSetupIdentityError(error), {
                status: 409, code: 'SETUP_IDENTITY_CLASSIC_LINKED',
                error: 'Auto Setup is unavailable while this Classic node or an alias has a cascade dependency.',
                ...(expected && { links: [expected] }),
            });
            return true;
        });
        assert.equal(find.mock.callCount(), 1);
        assert.equal(connect.mock.callCount(), 0);
    };
}

test('Classic Setup names the one row from its original majority dependency read', async t => {
    const refused = classicDependency(t, { _id: linkId, name: '  Москва\n →\u202e Bridge  ', privateKey: 'not public' });
    await refused({ id: String(linkId), name: 'Москва → Bridge' });
});

for (const name of [undefined, { secret: 'not public' }, '\u0000\u202e<>']) {
    test(`invalid or absent title (${typeof name}) falls back to the same stable link ID`, async t => {
        const refused = classicDependency(t, { _id: linkId, name });
        await refused({ id: String(linkId), name: String(linkId) });
    });
}

test('oversized title is bounded and never split in a surrogate pair', async t => {
    const refused = classicDependency(t, { _id: linkId, name: 'x'.repeat(95) + '🌐' + 'tail'.repeat(300) });
    await refused({ id: String(linkId), name: 'x'.repeat(95) });
});

test('malformed link ID preserves the 409 but exposes no row fields', async t => {
    const refused = classicDependency(t, { _id: { secret: 'not public' }, name: 'do not publish without a stable ID' });
    await refused(undefined);
});

// Opt in only with an owned, loopback-only replica set named c3SetupLinkFixture.
const port = process.env.C3_SETUP_LINK_FIXTURE_PORT;
test('Rebuild Setup projects the actual majority-read witness without changing admission', {
    skip: !port && 'Requires a private loopback MongoDB replica set',
}, async t => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.match(port, /^\d{4,5}$/);
    assert.ok(Number(port) >= 1024 && Number(port) <= 65535);
    rebuildMode(t, true);
    const replica = 'c3SetupLinkFixture';
    const host = `127.0.0.1:${port}`;
    let db;
    t.after(async () => { try { await db?.dropDatabase(); } finally { await mongoose.disconnect(); } });
    await mongoose.connect(`mongodb://${host}/?replicaSet=${replica}`, {
        dbName: `c3_setup_links_${randomUUID().replaceAll('-', '')}`, serverSelectionTimeoutMS: 2000,
        monitorCommands: true, autoCreate: false, autoIndex: false, readPreference: 'secondaryPreferred',
    });
    const hello = await mongoose.connection.db.admin().command({ hello: 1 });
    assert.equal(hello.setName, replica);
    assert.equal(hello.isWritablePrimary, true);
    assert.deepEqual(hello.hosts, [host]);
    db = mongoose.connection.db;
    const journal = await mkdtemp(join(tmpdir(), 'c3-setup-link-journal-'));
    t.after(() => rm(journal, { recursive: true, force: true }));
    const { makeLocks, withNode } = require('../rebuildLocks');
    const { cascadeDependencies } = require('../rebuildPortalIdentityReferences');
    const lock = makeLocks(undefined, Date.now, { cutoverJournalDirectory: journal });
    const run = work => lock.run(() => withNode(node._id, () => withSetupIdentity(node, work)), { allowStaleUnlock: false });
    const connect = t.mock.method(Client.prototype, 'connect', notDispatched);

    const addressAlias = objectId('c'), pinAlias = objectId('d');
    await db.collection(Node.collection.name).insertMany([
        node,
        { _id: addressAlias, ip: node.ip, type: 'hysteria', active: false },
        { _id: pinAlias, ip: '192.0.2.99', type: 'hysteria', ssh: { hostKeySha256: pair.sshHostKeySha256.toUpperCase() } },
    ], { writeConcern: { w: 'majority' } });
    const rows = db.collection(Link.collection.name);
    await rows.insertMany([
        { _id: objectId('e'), portalNode: objectId('f'), name: 'unrelated' },
        { _id: objectId('1'), bridgeNode: addressAlias, name: 'clean draft', status: 'pending', active: true, rebuildApplied: null },
    ], { writeConcern: { w: 'majority' } });

    const client = mongoose.connection.getClient();
    const reads = [], replies = [], pending = new Set();
    client.on('commandStarted', ({ commandName, command, requestId }) => {
        if (['find', 'getMore', 'aggregate', 'distinct'].includes(commandName)
            && [command.find, command.collection, command.aggregate, command.distinct].includes(rows.collectionName)) {
            reads.push({ commandName, command });
            pending.add(requestId);
        }
    });
    client.on('commandSucceeded', ({ requestId, reply }) => {
        if (pending.delete(requestId)) replies.push(reply.cursor.firstBatch);
    });

    const expectedFilter = cascadeDependencies([node._id, addressAlias, pinAlias].map(String).sort(), true);
    const checkRead = expected => {
        assert.equal(reads.length, 1, 'no second lookup for display');
        const [{ commandName, command }] = reads.splice(0);
        assert.equal(commandName, 'find');
        assert.deepEqual(command.filter, expectedFilter);
        assert.deepEqual(command.projection, { _id: 1, name: 1 });
        assert.equal(command.readConcern.level, 'majority');
        // The driver omits $readPreference for primary on a replica set. The
        // client defaults to secondaryPreferred, so no implicit default here.
        assert.equal(command.$readPreference, undefined);
        assert.equal(command.limit, 1);
        assert.deepEqual(replies.splice(0), [expected]);
    };

    await t.test('no dependency: matching clean Rebuild draft and unrelated row stay excluded', async () => {
        assert.equal(await run(() => 'dry callback reached'), 'dry callback reached');
        checkRead([]);
    });

    for (const [label, row] of [
        ['same-address inactive legacy endpoint', { source: String(addressAlias).toUpperCase(), active: false }],
        ['same-pin applied reserve alias', { rebuildAppliedRelayReserve: { nodeId: pinAlias }, status: 'pending', active: true, rebuildApplied: null }],
        ['pending but ambiguous application', { target: node._id, status: 'pending', active: true }],
    ]) {
        await t.test(label, async () => {
            await rows.insertOne({ _id: linkId, name: label, tunnelUuid: 'not public', ...row }, { writeConcern: { w: 'majority' } });
            try {
                await assert.rejects(run(notDispatched), error => {
                    assert.deepEqual(describeSetupIdentityError(error), {
                        status: 409, code: 'SETUP_IDENTITY_LINKED',
                        error: 'Auto Setup cannot preserve the applied cascade profile of this node or an alias. Use the cascade maintenance workflow.',
                        links: [{ id: String(linkId), name: label }],
                    });
                    return true;
                });
                checkRead([{ _id: linkId, name: label }]);
                assert.equal(connect.mock.callCount(), 0);
                assert.equal(await db.collection('c3_rebuild_locks').countDocuments(), 0);
            } finally {
                await rows.deleteOne({ _id: linkId }, { writeConcern: { w: 'majority' } });
            }
        });
    }
});
