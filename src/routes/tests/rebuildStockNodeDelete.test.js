'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isDeepStrictEqual } = require('node:util');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const express = require('express');
const sessionMiddleware = require('express-session');
const { sign } = require('cookie-signature');
const cors = require('cors');
const { request } = require('node:http');
const { mkdtempSync, rmSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { mongo: { BSON, ObjectId }, connection } = require('mongoose');
const Node = require('../../models/hyNodeModel');
const Users = require('../../models/hyUserModel');
const Link = require('../../models/cascadeLinkModel');
const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const Account = require('../../modules/relay-l2tp/models/l2tpUserModel');
const ApiKey = require('../../models/apiKeyModel');
const requireAuth = require('../../middleware/auth');
const { issuePanelCsrfToken } = require('../panel/csrf');
require('../../services/sshPoolService').cleanupTimer.unref();
const cache = require('../../services/cacheService');
const { makeLocks, nodeLockVerifier } = require('../../services/rebuildLocks');
const { GRANTS } = require('../../services/rebuildRelayGrantStore');
const id = digit => new ObjectId(digit.repeat(24));
const target = id('a'), peer = id('b'), linkId = id('c'), accountId = id('d'), stateId = id('e'), opId = id('f');
const key = String(target);
const marker = 'fixture-private-do-not-project';
const origin = 'http://fixture.invalid';
const sessionSecret = 'node-delete-fixture-signature';
const cookie = `connect.sid=${encodeURIComponent(`s:${sign('node-delete-fixture', sessionSecret)}`)}`;
const admin = panelAdminFixture('fixture');
const signedSession = { ...admin.session, cookie: { path: '/' } };
const csrfToken = issuePanelCsrfToken({ session: signedSession });
const browserHeaders = { cookie, host: 'fixture.invalid', origin, 'x-csrf-token': csrfToken };
const dto = (kind, id) => ({ kind, id: String(id) });
const majority = { w: 'majority' }, collation = { locale: 'simple' };
const pending = { version: 'mongo-only-v1', state: 'pending' };
const committed = { ...pending, state: 'committed' };
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const query = value => {
    const q = { then: (ok, fail) => Promise.resolve(value).then(ok, fail), lean: async () => value };
    for (const method of ['read', 'readConcern', 'maxTimeMS', 'select', 'session']) q[method] = () => q;
    return q;
};

async function fixture(t, fn) {
    const env = { ...process.env };
    process.env.C3_REBUILD_ENABLED = 'true';
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    t.after(() => { for (const k of ['C3_REBUILD_ENABLED', 'C3_REBUILD_REMOVE_UNREACHABLE']) {
        if (env[k] === undefined) delete process.env[k]; else process.env[k] = env[k];
    } });
    let lock, expectedLock, inTransaction = false, card = { _id: target, name: 'Fixture' }, userNodes = [target, peer];
    let staged = [], reads = 0, releaseAttempts = 0, seals = 0, sealReads = 0;
    const rows = new Map(), effects = [], invalidations = [], invalidHandbacks = [];
    const f = { rows, effects, invalidations, get reads() { return reads; }, get lock() { return lock; }, get locked() { return !!lock; },
        get card() { return card; }, get userNodes() { return userNodes; }, get seals() { return seals; },
        get releaseAttempts() { return releaseAttempts; } };
    t.mock.method(require('../../models/adminModel'), 'findById', selected => {
        const result = admin.findById(f.revoked ? null : selected);
        if (f.adminUnavailable) result.exec = async () => { throw new Error(marker); };
        return result;
    });
    const exact = filter => {
        assert.deepEqual(filter, { _id: 'apply', token: expectedLock.token, $expr: { $eq: ['$$ROOT', { $literal: expectedLock }] } });
        return isDeepStrictEqual(lock, expectedLock);
    };
    const store = {
        name: 'c3_rebuild_locks', conn: connection,
        async insertOne(row) {
            if (lock) throw Object.assign(new Error(marker), { code: 11000 });
            assert.ok(!Object.hasOwn(row, 'mongoProof'));
            lock = row;
            return { acknowledged: true };
        },
        async findOne(filter, options) {
            if (filter.healthOnly === true) return null;
            if (expectedLock) {
                assert.deepEqual(options, options?.session ? { session, timeoutMS: 5000, collation } :
                    { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000, collation });
                if (options.session) { assert.equal(options.session, session); assert.ok(inTransaction); }
                if (!exact(filter)) return null;
                if (options.session) sealReads++;
                return structuredClone(lock);
            }
            return lock && lock._id === filter._id && (!filter.token || lock.token === filter.token) ? lock : null;
        },
        async updateMany(filter, update, options) {
            held(); assert.ok(inTransaction);
            assert.deepEqual(options, { session, timeoutMS: 5000, collation });
            assert.deepEqual(update, { $set: { mongoProof: committed } });
            if (!exact(filter)) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            assert.deepEqual(lock.mongoProof, pending);
            assert.equal(sealReads, 1, 'exact pending owner was read in the sealing transaction');
            seals++;
            staged.push(() => {
                assert.ok(exact(filter));
                lock = { ...lock, mongoProof: committed };
                expectedLock = structuredClone(lock);
            });
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
        async deleteMany(filter, options) {
            releaseAttempts++;
            let matches;
            try {
                assert.equal(inTransaction, false);
                if (expectedLock) assert.deepEqual(options, { writeConcern: majority, timeoutMS: 5000, collation });
                matches = expectedLock ? exact(filter) : filter._id === lock?._id && filter.token === lock?.token;
            } catch (error) {
                // The writer intentionally swallows a lost release reply. A
                // malformed fixture-side selector must still fail the test.
                invalidHandbacks.push(error);
                throw error;
            }
            if (!matches) return { acknowledged: true, deletedCount: 0 };
            if (f.loseRelease === 'before') throw new Error(marker);
            lock = undefined;
            expectedLock = undefined;
            if (f.loseRelease === 'after') throw new Error(marker);
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const held = () => assert.ok(lock && nodeLockVerifier(key)(), 'original singleton and canonical node lock must still be held');
    const client = { db(name) {
        assert.equal(name, 'admin');
        return { async command(command, options) {
            held(); assert.ok(inTransaction);
            assert.deepEqual(options, { session, maxTimeMS: 5000, timeoutMS: 5000 });
            assert.deepEqual(command, { commitTransaction: 1, writeConcern: { ...majority, wtimeout: 5000 }, maxTimeMS: 5000 });
            assert.deepEqual(lock.mongoProof, pending);
            assert.equal(staged.length, 3, 'card, assignments, and seal staged together');
            await f.beforeCommit?.();
            effects.push('commit');
            for (const apply of staged) apply();
            if (f.loseCommit) throw new Error(marker);
            return { ok: 1 };
        } };
    } };
    const session = { client, transaction: { transition() { inTransaction = false; } },
        startTransaction(options) {
            assert.deepEqual(options, { readConcern: { level: 'snapshot' }, writeConcern: majority, readPreference: 'primary' });
            this.transaction.options = options; inTransaction = true; staged = []; sealReads = 0;
        },
        inTransaction: () => inTransaction, async abortTransaction() { inTransaction = false; staged = []; },
        async endSession() { held(); if (f.failEndSession) throw new Error(marker); },
    };
    t.mock.method(connection, 'startSession', async () => { held(); return session; });
    t.mock.method(connection, 'getClient', () => client);
    const none = async () => null;
    function collection(name) {
        if (name === 'c3_rebuild_locks') return store;
        return { findOne: none, find(_filter, options) {
            held(); reads++;
            assert.equal(options.session, session);
            assert.ok(inTransaction && options.raw);
            return (async function* () {
                if (f.badRead === name) throw new Error(marker);
                for (const row of rows.get(name) ?? []) {
                    yield BSON.serialize(Object.fromEntries(Object.entries(row).filter(([k]) => options.projection[k])));
                }
                if (f.replaceLockAtRead === name) lock = { ...lock, token: 'replacement' };
            })();
        } };
    }
    const txDb = { collection, async command(command, options) {
        assert.equal(inTransaction, false);
        const [row] = command.documents;
        assert.deepEqual(command, { insert: store.name, documents: [row], writeConcern: majority });
        assert.deepEqual(options, { timeoutMS: 5000 });
        assert.deepEqual(row.mongoProof, pending);
        assert.equal(row._id, 'apply');
        assert.equal(row.allowStaleUnlock, false);
        assert.equal(row.heldOperation.kind, 'node-delete');
        assert.match(row.heldOperation.operationId, uuid);
        assert.notEqual(row.heldOperation.operationId, row.token);
        if (lock) return { ok: 1, n: 0, writeErrors: [{ index: 0, code: 11000 }] };
        expectedLock = structuredClone(row);
        lock = structuredClone(row);
        return { ok: 1, n: 1 };
    } };
    t.mock.method(connection, 'collection', collection);
    const oldDb = connection.db;
    connection.db = txDb;
    t.after(() => { connection.db = oldDb; });
    t.mock.method(Link.collection, 'findOne', async () => f.oldIncident ?? null);
    t.mock.method(State, 'findOne', () => query(f.oldState ?? null));
    t.mock.method(State.collection, 'findOne', none);
    t.mock.method(Account.collection, 'findOne', async () => f.oldAccount ?? null);
    t.mock.method(Node, 'findById', () => query(card));
    t.mock.method(Node, 'findByIdAndDelete', async (nodeId, options) => {
        if (process.env.C3_REBUILD_ENABLED === 'true') held();
        effects.push('delete');
        if (inTransaction) { assert.equal(options.session, session); assert.deepEqual(nodeId, target); staged.push(() => { card = null; }); }
        else { const old = card; card = null; return old; }
        return card;
    });
    t.mock.method(Users, 'updateMany', async (filter, update, options) => {
        if (process.env.C3_REBUILD_ENABLED === 'true') held();
        assert.deepEqual(filter, { nodes: target });
        assert.deepEqual(update, { $pull: { nodes: target } });
        effects.push('pull');
        if (inTransaction) assert.equal(options.session, session);
        if (f.failPull) throw new Error(marker);
        const pull = () => { userNodes = userNodes.filter(node => !node.equals(target)); };
        if (inTransaction) staged.push(pull); else pull();
        return { acknowledged: true };
    });
    t.mock.method(cache, 'invalidateNodes', async () => {
        invalidations.push('nodes');
        effects.push('invalidate');
        if (f.failInvalidate) throw new Error(marker);
    });
    t.mock.method(cache, 'invalidateAllSubscriptions', async () => invalidations.push('subscriptions'));
    t.mock.method(cache, 'invalidateDashboardCounts', async () => invalidations.push('dashboard counts'));
    t.mock.method(ApiKey, 'findByKey', async () => ({ _id: peer, scopes: f.scopes ?? [], keyPrefix: 'fixture', rateLimit: 100 }));
    t.mock.method(ApiKey, 'findByIdAndUpdate', async () => {});
    t.mock.method(cache, 'checkApiKeyRateLimit', async () => ({ allowed: true }));

    const app = express();
    app.use(cors({ origin, credentials: true }), express.json(), express.urlencoded({ extended: true }));
    const sessionStore = new sessionMiddleware.MemoryStore();
    sessionStore.set('node-delete-fixture', signedSession);
    app.use(sessionMiddleware({ store: sessionStore, secret: sessionSecret, resave: false, saveUninitialized: false }));
    // Use the shipping 5xx response-transform before the mounted API router.
    const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const start = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
    const end = entry.indexOf("app.set('view engine'", start);
    assert.ok(start > 0 && end > start);
    new Function('app', entry.slice(start, end))(app);
    app.get('/api/nodes/sanitizer-control', (_req, res) => res.status(503).json({ error: marker }));

    const route = require.resolve('../nodes');
    delete require.cache[route];
    t.after(() => { delete require.cache[route]; });
    app.use('/api/nodes', requireAuth, require(route));
    const dir = mkdtempSync(join(tmpdir(), 'nd-'));
    const socketPath = join(dir, 'http');
    const server = await new Promise((resolve, reject) => {
        const server = app.listen(socketPath, () => resolve(server));
        server.once('error', reject);
    });
    f.call = (headers = browserHeaders, nodeId = key, method = 'DELETE') => new Promise((resolve, reject) => {
        const req = request({ socketPath, path: `/api/nodes/${nodeId}`, method, headers, agent: false }, res => {
            let body = ''; res.setEncoding('utf8'); res.on('data', bytes => { body += bytes; });
            res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(body), headers: res.headers }));
        });
        req.on('error', reject); req.end();
    });
    f.contender = () => makeLocks(store).run(() => assert.fail('competing writer entered'));
    try { await fn(f); assert.deepEqual(invalidHandbacks, []); }
    finally {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true });
    }
}

test('stock card/API refuses fresh raw link, portal exit, account, and operation references with safe IDs', { timeout: 5000 }, t => fixture(t, async f => {
    const legacy = readFileSync(join(__dirname, '../../../views/partials/node-delete-button.ejs'), 'utf8');
    const page = readFileSync(join(__dirname, '../../../views/nodes.ejs'), 'utf8');
    assert.match(legacy, /onclick="deleteNode\('/);
    assert.match(page, /function deleteNode\(id\)[\s\S]*?fetch\(`\/api\/nodes\/\$\{id\}`, \{\s*method: 'DELETE'/);
    f.rows.set(Link.collection.name, [{ _id: linkId, portalNode: peer, bridgeNode: id('7'), active: false, rebuildDelete: true,
        rebuildApplied: { listener: target, uuid: marker }, rebuildExit: { nodeId: target }, rebuildAppliedExit: { nodeId: target }, kcpPassword: marker }]);
    f.rows.set(Account.collection.name, [{ _id: accountId, relayNode: peer, rebuildExit: { nodeId: target, relayGeo: true }, login: marker }]);
    f.rows.set(State.collection.name, [{ _id: stateId, node: peer, rebuildAppliedAccountMap: [{ ipAddress: '192.0.2.1', port: 10000 }] }]);
    f.rows.set('topologyoperations', [{ _id: opId, resourceNodeIds: [target], diagnostic: marker }]);
    const result = await f.call();
    assert.equal(result.status, 409);
    assert.equal(result.body.code, 'REBUILD_NODE_DEPENDENCIES_IN_USE');
    assert.deepEqual(result.body.dependencies, [dto('account-applied-map', stateId), dto('account-desired-exit', accountId),
        dto('incident-link', linkId), dto('portal-applied-exit', linkId), dto('portal-desired-exit', linkId), dto('topology-operation', opId)]);
    assert.ok(!JSON.stringify(result).includes(marker));
    assert.ok(!JSON.stringify(result).includes('192.0.2.1'));
    const mcp = await require('../../mcp/tools/nodes').manageNode({ action: 'delete', id: key });
    assert.equal(mcp.code, 409);
    assert.equal(mcp.reason, result.body.code);
    assert.deepEqual(mcp.dependencies, result.body.dependencies);
    assert.ok(!JSON.stringify(mcp).includes(marker));
    assert.deepEqual(f.effects, []);
    assert.equal(f.locked, false);
}));

test('stock API and MCP report durable ownership blockers, without deleting or pulling the node', { timeout: 5000 }, t => fixture(t, async f => {
    f.rows.set('topologyoperations', [{ _id: opId, status: 'failed', heldTopologyAdmission: true, resourceNodeIds: [key] }]);
    f.rows.set('topologyconfigowners', [{ _id: stateId, node: target, owner: 'topology', legacyAppliedTopology: marker }]);
    f.rows.set('topologyexecutionenrollments', [{ _id: '87591698-e715-4343-b7b5-f47f33783a11', nodeId: key, endpoint: marker }]);
    f.rows.set('nodeoperationlocks', [{ _id: accountId, node: target, owner: marker, leaseUntil: new Date(0), remoteUncertain: true }]);
    const dependencies = [dto('node-operation-lock', accountId), dto('topology-config-owner', stateId),
        dto('topology-execution-enrollment', target), dto('topology-operation', opId)];
    const result = await f.call();
    assert.equal(result.status, 409);
    assert.equal(result.body.code, 'REBUILD_NODE_DEPENDENCIES_IN_USE');
    assert.deepEqual(result.body.dependencies, dependencies);
    const mcp = await require('../../mcp/tools/nodes').manageNode({ action: 'delete', id: key });
    assert.equal(mcp.code, 409);
    assert.equal(mcp.reason, result.body.code);
    assert.deepEqual(mcp.dependencies, dependencies);
    assert.ok(!JSON.stringify({ result, mcp }).includes(marker));
    assert.deepEqual(f.effects, []);
    assert.ok(f.card);
    assert.equal(f.locked, false);
}));

test('real guards preserve session and scoped API auth, while clear retry holds the original lock through commit', { timeout: 5000 }, t => fixture(t, async f => {
    assert.equal((await f.call({})).status, 401);
    assert.equal((await f.call({ 'x-api-key': 'fixture-key' })).status, 403);
    assert.equal(f.reads, 0);
    f.scopes = ['nodes:write'];
    f.oldIncident = { _id: linkId };
    f.rows.set(Link.collection.name, [{ _id: linkId, portalNode: target, bridgeNode: peer }]);
    const first = await f.call();
    assert.equal(first.body.code, 'REBUILD_NODE_DEPENDENCIES_IN_USE');
    f.rows.clear(); f.oldIncident = null;
    f.beforeCommit = async () => {
        assert.ok(f.card, 'card still present before commit');
        assert.deepEqual(f.userNodes, [target, peer], 'user pull still staged before commit');
        assert.deepEqual(f.lock.mongoProof, pending, 'seal still staged before commit');
        assert.equal(f.seals, 1);
        await assert.rejects(f.contender(), { code: 'REBUILD_BUSY' });
    };
    const result = await f.call({ 'x-api-key': 'fixture-key' }, key.toUpperCase());
    assert.equal(result.status, 200);
    assert.equal(result.body.success, true);
    assert.deepEqual(f.effects, ['delete', 'pull', 'commit', 'invalidate']);
    assert.equal(f.card, null);
    assert.deepEqual(f.userNodes, [peer]);
    assert.equal(f.locked, false);
}));

test('session DELETE requires panel CSRF before lock admission', { timeout: 5000 }, t => fixture(t, async f => {
    assert.equal((await f.call({ cookie })).body.code, 'CSRF_TOKEN_INVALID');
    assert.equal((await f.call({ ...browserHeaders, origin: 'http://elsewhere.invalid' })).body.code, 'CSRF_ORIGIN_INVALID');
    assert.equal((await f.call({ ...browserHeaders, 'x-csrf-token': 'wrong', 'x-api-key': 'fixture-key' })).body.code, 'CSRF_TOKEN_INVALID');
    assert.equal(f.reads, 0);
    assert.equal(f.releaseAttempts, 0);
    assert.deepEqual(f.effects, []);
}));

test('stock DELETE refuses stale or unavailable panel authority without entering the writer; API-key scope is independent',
    { timeout: 5000 }, t => fixture(t, async f => {
        f.revoked = true;
        const revoked = await f.call();
        assert.equal(revoked.status, 401);
        assert.deepEqual(revoked.body, { error: 'PANEL_SESSION_REQUIRED' });
        f.revoked = false;
        f.adminUnavailable = true;
        const unavailable = await f.call();
        assert.equal(unavailable.status, 503);
        assert.ok(!JSON.stringify(unavailable.body).includes(marker));
        assert.equal(f.reads, 0);
        assert.equal(f.releaseAttempts, 0);
        assert.deepEqual(f.effects, []);
        f.scopes = ['nodes:write'];
        assert.equal((await f.call({ 'x-api-key': 'fixture-key' })).status, 200);
        assert.deepEqual(f.effects, ['delete', 'pull', 'commit', 'invalidate']);
    }));

const handbackWarning = 'REBUILD_LOCK_RELEASE_UNCONFIRMED';
for (const when of ['before', 'after']) {
    test(`acknowledged DELETE stays successful with lock release reply lost ${when} removal`, { timeout: 5000 }, t => fixture(t, async f => {
        f.loseRelease = when;
        f.failEndSession = when === 'after';
        f.failInvalidate = when === 'after';
        const response = await f.call();
        assert.equal(response.status, 200);
        assert.deepEqual(response.body, { success: true, message: 'Нода удалена', warning: handbackWarning, retryAllowed: false });
        assert.equal(f.card, null);
        assert.equal(f.releaseAttempts, 1);
        assert.deepEqual(f.effects, ['delete', 'pull', 'commit', 'invalidate']);
        assert.deepEqual(f.invalidations, ['nodes', 'subscriptions', 'dashboard counts']);
        assert.equal(f.locked, when === 'before');
        if (f.locked) {
            assert.equal(f.lock.allowStaleUnlock, false);
            assert.deepEqual(f.lock.mongoProof, committed);
            await assert.rejects(f.contender(), { code: 'REBUILD_BUSY' });
        }
        const read = await f.call(browserHeaders, `${key}/status`, 'GET');
        assert.equal(read.status, 404);
        assert.equal(read.headers['cache-control'], 'no-store');
        assert.deepEqual((await f.call(browserHeaders, 'sanitizer-control', 'GET')).body, { error: 'Internal Server Error' });
        assert.deepEqual(f.effects, ['delete', 'pull', 'commit', 'invalidate']);
    }));
}

test('MCP reports the same committed result and invalidates the cache on handback failure', { timeout: 5000 }, t => fixture(t, async f => {
    f.loseRelease = 'before';
    const result = await require('../../mcp/tools/nodes').manageNode({ action: 'delete', id: key });
    assert.deepEqual(result, { success: true, message: "Node 'Fixture' deleted", warning: handbackWarning, retryAllowed: false });
    assert.equal(f.card, null);
    assert.equal(f.lock.allowStaleUnlock, false);
    assert.equal(f.releaseAttempts, 1);
    assert.deepEqual(f.effects, ['delete', 'pull', 'commit', 'invalidate']);
    assert.deepEqual(f.invalidations, ['nodes', 'subscriptions', 'dashboard counts']);
}));

test('failed proof and a pre-COMMIT write error refuse without deleting the card', { timeout: 5000 }, t => fixture(t, async f => {
    f.badRead = Link.collection.name;
    let result = await f.call();
    assert.equal(result.body.code, 'REBUILD_NODE_DELETE_UNAVAILABLE');
    assert.ok(!JSON.stringify(result).includes(marker));
    assert.deepEqual(f.effects, []);
    assert.equal(f.locked, false);
    f.badRead = undefined;
    f.failPull = true;
    result = await f.call();
    assert.equal(result.body.code, 'REBUILD_NODE_DELETE_UNAVAILABLE');
    assert.ok(!JSON.stringify(result).includes(marker));
    assert.deepEqual(f.effects, ['delete', 'pull']);
    assert.ok(f.card);
    assert.deepEqual(f.userNodes, [target, peer]);
    assert.equal(f.seals, 0);
    assert.equal(f.locked, false);
}));

test('loss of the original writer lock invalidates an otherwise empty dependency scan', { timeout: 5000 }, t => fixture(t, async f => {
    f.replaceLockAtRead = GRANTS;
    assert.equal((await f.call()).body.code, 'REBUILD_LOCK_LOST');
    assert.deepEqual(f.effects, []);
    assert.ok(f.card);
    assert.equal(f.locked, true, 'must not release a different generation');
    assert.equal(f.lock.token, 'replacement');
    assert.equal(f.releaseAttempts, 0);
}));

test('lost COMMIT acknowledgement has no replay and retains the writer fence', { timeout: 5000 }, t => fixture(t, async f => {
    f.loseCommit = true;
    const result = await f.call();
    assert.equal(result.body.code, 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN');
    assert.equal(result.body.retryAllowed, false);
    assert.ok(!JSON.stringify(result).includes(marker));
    assert.deepEqual(f.effects, ['delete', 'pull', 'commit']);
    assert.equal(f.locked, true);
    assert.equal(f.lock.allowStaleUnlock, false);
    assert.equal(f.lock.heldOperation?.kind, 'node-delete');
    assert.deepEqual(f.lock.mongoProof, committed, 'lost delivery follows the modeled atomic commit');
    assert.equal(f.seals, 1);
    assert.match(f.lock.heldOperation.operationId, /^[a-f0-9-]{36}$/);
    assert.notEqual(f.lock.heldOperation.operationId, f.lock.token);
    assert.equal(f.releaseAttempts, 0);
    assert.deepEqual(f.invalidations, []);
    assert.equal((await f.call(browserHeaders, `${key}/status`, 'GET')).status, 404);
    assert.equal((await f.call()).body.code, 'REBUILD_BUSY');
    assert.deepEqual(f.effects, ['delete', 'pull', 'commit']);
}));

test('a conflicting writer mode refuses before beginning a dependency proof', { timeout: 5000 }, t => fixture(t, async f => {
    const previous = process.env.L2TP_EXECUTION_ENABLED;
    process.env.L2TP_EXECUTION_ENABLED = 'true';
    t.after(() => { if (previous === undefined) delete process.env.L2TP_EXECUTION_ENABLED; else process.env.L2TP_EXECUTION_ENABLED = previous; });
    const result = await f.call();
    assert.equal(result.body.code, 'REBUILD_NODE_DELETE_UNAVAILABLE');
    assert.equal(f.reads, 0);
    assert.deepEqual(f.effects, []);
    assert.equal(f.locked, false);
}));

test('flag-off Rebuild keeps stock writes but does not recast a confirmed delete as a handback failure', { timeout: 5000 }, t => fixture(t, async f => {
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = 'true';
    f.loseRelease = 'before';
    const response = await f.call({ cookie });
    assert.equal(response.status, 200);
    assert.equal(response.body.warning, handbackWarning);
    assert.equal(response.body.retryAllowed, false);
    assert.equal(f.card, null);
    assert.equal(f.releaseAttempts, 1);
    assert.deepEqual(f.effects, ['delete', 'pull', 'invalidate']);
}));

test('flag-off bare delete and the classic path keep the legacy guards and persistence', { timeout: 5000 }, t => fixture(t, async f => {
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = 'true';
    f.oldIncident = { _id: linkId };
    assert.equal((await f.call()).body.code, 'REBUILD_NODE_HAS_LINKS');
    f.oldIncident = null; f.oldAccount = { _id: accountId };
    assert.equal((await f.call()).body.code, 'REBUILD_NODE_RETIRE_REQUIRED');
    assert.deepEqual(f.effects, []);
    assert.equal(f.reads, 0);
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    process.env.C3_REBUILD_ENABLED = 'false';
    assert.equal((await f.call()).status, 200);
    assert.deepEqual(f.effects, ['delete', 'pull', 'invalidate']);
    assert.equal(f.reads, 0);
}));
