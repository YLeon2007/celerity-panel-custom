'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { readlinkSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const { mongo: { BSON, ObjectId, MongoClient } } = require('mongoose');
const {
    createUnreachableSettlement, UnreachableSettlementUnknownError,
} = require('../rebuildUnreachableSettlement');

const AUDIT = 'c3_rebuild_unreachable_removal_audit';
const _id = new ObjectId('100000000000000000000001');
const portalNode = new ObjectId('100000000000000000000002');
const bridgeNode = new ObjectId('100000000000000000000003');
const neighbor = new ObjectId('100000000000000000000004');
const secret = 'synthetic-link-key-not-for-audit';
const row = { _id, portalNode, bridgeNode, rebuildVlessKeyEnvelope: secret, name: '$literal-fixture',
    unknown: { n: new BSON.Int32(1), list: [new BSON.Long(2), new BSON.BSONRegExp('fixture', 'i')] } };
const invalid = { code: 'REBUILD_UNREACHABLE_SETTLEMENT_INVALID' };
const unavailable = { code: 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE' };
const stale = { code: 'REBUILD_LINK_CHANGED' };
const blocked = { code: 'REBUILD_UNREACHABLE_IN_USE' };
const endpoints = [portalNode.toHexString(), bridgeNode.toHexString()];
const input = { before: BSON.serialize(row), skipped: endpoints, completed: [], verify() {}, assertUnused() {} };

// These input refusals run without a socket or a database.
test('rejects a decoded row, lossy BSON, and any incomplete or foreign endpoint partition before starting a session', async () => {
    let sessions = 0;
    const settle = createUnreachableSettlement({ Link: {
        db: { db: {}, startSession() { sessions++; } }, collection: { name: 'links' },
    } });
    // BSON undefined decodes as JS undefined and cannot round-trip losslessly.
    const lossy = BSON.serialize({ ...row, legacy: null });
    const typeOffset = lossy.indexOf(Buffer.from('\x0alegacy\0'));
    assert.ok(typeOffset > 0);
    lossy[typeOffset] = 0x06;
    for (const delta of [
        { before: row }, { before: lossy }, { before: Buffer.alloc(5) },
        { skipped: [], completed: endpoints }, { skipped: [endpoints[0]] },
        { skipped: [endpoints[0], endpoints[0]] }, { skipped: [endpoints[0], String(neighbor)] },
        { skipped: [endpoints[0]], completed: [endpoints[0]] }, { skipped: Array(2) },
        { assertUnused: undefined }, { verify: undefined },
    ]) await assert.rejects(settle({ ...input, ...delta }), invalid);
    assert.equal(sessions, 0);
});

// Opt in ONLY against an owned, fresh mongod in a private loopback-only netns.
// No URI, service config or credentials are accepted. All writes use one
// random fixture DB on the literal loopback endpoint.
const port = process.env.C3_UNREACHABLE_FIXTURE_PORT;
async function fixture(t) {
    assert.match(port, /^\d{4,5}$/);
    assert.ok(Number(port) >= 1024 && Number(port) <= 65535);
    assert.match(process.env.C3_UNREACHABLE_PARENT_NETNS ?? '', /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_UNREACHABLE_PARENT_NETNS);
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const client = new MongoClient(`mongodb://127.0.0.1:${port}/?directConnection=true`, {
        serverSelectionTimeoutMS: 2000, monitorCommands: true, retryWrites: true, retryReads: true,
    });
    const db = client.db(`unreachable_fixture_${randomUUID().replaceAll('-', '')}`);
    let enrolled = false;
    t.after(async () => {
        try { if (enrolled) await db.dropDatabase(); } finally { await client.close(); }
    });
    const hello = await client.db('admin').command({ hello: 1 });
    assert.equal(hello.setName, 'unreachable-fixture');
    assert.equal(hello.isWritablePrimary, true);
    assert.deepEqual(hello.hosts, [`127.0.0.1:${port}`]);
    enrolled = true;
    const links = await db.createCollection('links', { collation: { locale: 'en', strength: 2 } });
    const audit = db.collection(AUDIT), dependents = await db.createCollection('dependents');
    await links.insertMany([row, { _id: neighbor }]);
    const Link = { collection: { name: links.collectionName }, db: {
        db, startSession: () => client.startSession(), getClient: () => client,
    } };
    const settle = createUnreachableSettlement({ Link });
    const before = await links.findOne({ _id }, { raw: true });
    assert.ok(Buffer.isBuffer(before));
    const transactions = [];
    client.on('commandStarted', ({ commandName: name, command }) => {
        if (command.autocommit === false) transactions.push({ name, command });
    });
    const apply = (delta = {}) => settle({ ...input, before, ...delta });
    const noWrite = async (expected = before) => {
        const actual = await links.findOne({ _id }, { raw: true });
        assert.ok(Buffer.isBuffer(actual) && actual.equals(expected), 'exact link remains');
        assert.equal(await audit.countDocuments(), 0);
        assert.equal(await links.countDocuments({ _id: neighbor }), 1);
    };
    const expectCommands = (...names) => {
        assert.deepEqual(transactions.map(entry => entry.name), names);
        const [first] = transactions;
        for (const { command } of transactions) {
            assert.deepEqual(command.lsid, first.command.lsid);
            assert.deepEqual(command.txnNumber, first.command.txnNumber);
        }
        if (first) {
            assert.equal(first.command.startTransaction, true);
            assert.equal(first.command.readConcern?.level, 'snapshot');
        }
    };
    return { client, db, links, audit, dependents, before, transactions, apply, noWrite, expectCommands };
}
const run = (name, fn) => test(name, { skip: !port && 'requires a private loopback fixture replica set' }, async t => fn(await fixture(t), t));

for (const panelOnly of [false, true]) {
    run(`settles ${panelOnly ? 'both offline without host work' : 'one offline after reachable-side completion'} with a bounded audit`, async f => {
        const skipped = panelOnly ? endpoints : [endpoints[1]];
        const completed = panelOnly ? [] : [endpoints[0]];
        const operator = panelOnly ? `${secret}\nBearer synthetic-token` : 'fixture.admin';
        let checks = 0;
        const receipt = await f.apply({ skipped, completed, operator, verify: async () => {
            checks++;
            // Even after both staged writes, no external reader sees either yet.
            await f.noWrite();
        } });
        const mode = panelOnly ? 'panel-only' : 'one-sided';
        assert.deepEqual(receipt, { removed: true, mode, auditId: receipt.auditId });
        assert.match(receipt.auditId, /^[a-f0-9-]{36}$/);
        assert.equal(checks, 2);
        f.expectCommands('find', 'delete', 'insert', 'commitTransaction');
        const [{ command: find }, { command: del }, { command: insert }, { command: commit }] = f.transactions;
        assert.equal(find.find, 'links');
        assert.equal(find.projection, undefined, 'read the full raw BSON');
        assert.deepEqual(del.deletes.map(({ q, limit, collation }) => ({ _id: q._id, limit, collation })), [
            { _id, limit: 1, collation: { locale: 'simple' } },
        ]);
        const [root, operand] = del.deletes[0].q.$expr.$eq;
        assert.equal(root, '$$ROOT');
        assert.ok(BSON.serialize(operand.$literal).equals(f.before), 'selector carries the full exact BSON operand');
        assert.equal(insert.insert, AUDIT);
        assert.equal(commit.writeConcern.w, 'majority');
        assert.equal(await f.links.findOne({ _id }), null, 'hard-deleted; no Apply-visible tombstone');
        assert.equal(await f.links.countDocuments({ _id: neighbor }), 1);
        const [record, ...others] = await f.audit.find().toArray();
        assert.equal(others.length, 0);
        assert.ok(record.at instanceof Date);
        assert.deepEqual(record, { _id: receipt.auditId, schemaVersion: 1, action: 'remove-unreachable', at: record.at,
            linkId: String(_id), portalNodeId: endpoints[0], bridgeNodeId: endpoints[1], mode, skipped, completed,
            ...(!panelOnly && { operator }),
        });
        assert.ok(!JSON.stringify(record).includes(secret));
        assert.ok(BSON.serialize(record).length < 512);
        // Re-presenting a completed preimage must not claim success or create a second audit.
        await assert.rejects(f.apply(), stale);
        assert.equal(await f.audit.countDocuments(), 1);
    });
}

run('dependency drift is refused in the settlement snapshot before any mutation', async f => {
    assert.equal(await f.dependents.countDocuments({ link: _id }), 0);
    await f.dependents.insertOne({ link: _id });
    await assert.rejects(f.apply({ async assertUnused(session) {
        assert.equal(session.inTransaction(), true);
        return (await f.dependents.findOne({ link: _id }, { session })) === null;
    } }), error => error.code === blocked.code && error.message === blocked.code && error.cause === undefined);
    f.expectCommands('find', 'abortTransaction');
    assert.equal(f.transactions[0].command.find, 'dependents');
    await f.noWrite();
});

run('warning drift in the native settlement snapshot aborts before mutation', async f => {
    const changed = { code: 'REBUILD_PREVIEW_CHANGED' };
    await f.dependents.insertOne({ link: _id, advisoryChanged: true });
    await assert.rejects(f.apply({ async assertUnused(session) {
        assert.equal(session.inTransaction(), true);
        const row = await f.dependents.findOne({ link: _id }, { session });
        if (row?.advisoryChanged) throw Object.assign(new Error('advisory changed'), changed);
        return true;
    } }), changed);
    f.expectCommands('find', 'abortTransaction');
    await f.noWrite();
});

run('unverified dependency reads fail closed without exposing the cause', async f => {
    await assert.rejects(f.apply({ assertUnused() { throw new Error(secret); } }), error =>
        error.code === unavailable.code && error.message === unavailable.code && error.cause === undefined);
    f.expectCommands();
    await f.noWrite();
});

run('raw stale preimages refuse equal-value BSON type drift and extra unknown fields', async f => {
    for (const delta of [{ 'unknown.n': new BSON.Double(1) }, { hiddenLater: null }]) {
        await f.links.updateOne({ _id }, { $set: delta });
        const current = await f.links.findOne({ _id }, { raw: true });
        assert.ok(!current.equals(f.before));
        await assert.rejects(f.apply(), stale);
        await f.noWrite(current);
    }
    assert.deepEqual(f.transactions.map(x => x.name), ['find', 'abortTransaction', 'find', 'abortTransaction']);
});

run('the actual native delete predicate refuses a late added field or case-fold equality', async (f, t) => {
    const send = f.db.command.bind(f.db);
    for (const delta of [{ newField: 'added' }, { name: '$LITERAL-FIXTURE' }]) {
        let deleteReply;
        const mock = t.mock.method(f.db, 'command', async (cmd, options) => {
            if (!cmd.delete) return send(cmd, options);
            // Inject a staged drift after the raw snapshot read, immediately
            // before the actual native filter; rollback must undo even this write.
            await f.links.updateOne({ _id }, { $set: delta }, { session: options.session });
            return deleteReply = await send(cmd, options);
        });
        try {
            await assert.rejects(f.apply(), stale);
            assert.equal(deleteReply?.n, 0);
            await f.noWrite();
        } finally { mock.mock.restore(); }
    }
    assert.deepEqual(f.transactions.map(x => x.name), ['find', 'update', 'delete', 'abortTransaction',
        'find', 'update', 'delete', 'abortTransaction']);
});

run('a competing writer that commits equal-value BSON type drift after the raw read prevents deletion', async f => {
    let winner;
    await assert.rejects(f.apply({ async verify() {
        assert.equal((await f.links.updateOne({ _id }, { $set: { 'unknown.n': new BSON.Double(1) } })).modifiedCount, 1);
        winner = await f.links.findOne({ _id }, { raw: true });
        assert.ok(!winner.equals(f.before));
    } }), stale);
    assert.ok(Buffer.isBuffer(winner));
    assert.deepEqual(f.transactions.map(x => x.name).slice(0, 2), ['find', 'delete']);
    assert.ok(f.transactions.every(x => x.name !== 'commitTransaction' && x.name !== 'insert'));
    await f.noWrite(winner);
});

for (const failAt of [1, 2]) {
    run(`lock verifier failure at barrier ${failAt} refuses without a commit`, async f => {
        let checks = 0;
        await assert.rejects(f.apply({ async verify() {
            if (++checks === failAt) return false;
        } }), { code: 'REBUILD_LOCK_LOST' });
        f.expectCommands(...(failAt === 1 ? ['find'] : ['find', 'delete', 'insert']), 'abortTransaction');
        await f.noWrite();
    });
}

for (const op of ['delete', 'insert']) {
    run(`short ${op} reply rolls back even after the native write`, async (f, t) => {
        const send = f.db.command.bind(f.db);
        t.mock.method(f.db, 'command', async (command, options) => {
            const reply = await send(command, options);
            if (!command[op]) return reply;
            assert.equal(reply.n, 1);
            return { ok: 1 }; // A successful command frame is not a write count.
        });
        await assert.rejects(f.apply(), unavailable);
        f.expectCommands(...(op === 'delete' ? ['find', 'delete'] : ['find', 'delete', 'insert']), 'abortTransaction');
        await f.noWrite();
    });
}

for (const failure of ['short', 'lost', 'write concern']) {
    run(`${failure} commit reply stays typed unknown even after the real commit`, async (f, t) => {
        const getDb = f.client.db.bind(f.client);
        const admin = getDb('admin'), send = admin.command.bind(admin);
        t.mock.method(f.client, 'db', (name, opts) => name === 'admin' ? admin : getDb(name, opts));
        t.mock.method(admin, 'command', async (cmd, options) => {
            assert.equal(cmd.commitTransaction, 1);
            assert.equal((await send(cmd, options)).ok, 1);
            if (failure === 'short') return {};
            if (failure === 'write concern') return { ok: 1, writeConcernError: { errmsg: secret } };
            throw new Error(secret);
        });
        await assert.rejects(f.apply(), error => error instanceof UnreachableSettlementUnknownError &&
            error.code === 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN' && !error.stack.includes(secret) && error.cause === undefined);
        f.expectCommands('find', 'delete', 'insert', 'commitTransaction');
        assert.equal(await f.links.findOne({ _id }), null);
        assert.equal(await f.audit.countDocuments(), 1);
    });
}

run('acknowledged commit followed by session cleanup failure is distinct from unknown without leaking cause', async (f, t) => {
    const start = f.client.startSession.bind(f.client);
    // Intercept only explicit transaction sessions; leave read cursor sessions alone.
    t.mock.method(f.client, 'startSession', options => {
        const session = start(options);
        if (options === undefined) {
            const end = session.endSession.bind(session);
            session.endSession = async () => { await end(); throw new Error(secret); };
        }
        return session;
    });
    await assert.rejects(f.apply(), error => error.code === 'REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED' &&
        error.cause === undefined && !error.stack.includes(secret));
    f.expectCommands('find', 'delete', 'insert', 'commitTransaction');
    assert.equal(await f.links.findOne({ _id }), null);
    assert.equal(await f.audit.countDocuments(), 1);
});
