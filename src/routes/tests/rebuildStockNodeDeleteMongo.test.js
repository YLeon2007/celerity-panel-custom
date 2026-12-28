'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

// Opt in only inside a fresh, loopback-only namespace with an owned disposable
// replica set. The launcher passes the outer namespace identity, not a URI.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { execFileSync, fork } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, readlinkSync, readdirSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { isDeepStrictEqual } = require('node:util');

const parent = process.env.C3_NODE_DELETE_FIXTURE_PARENT;
const endpoint = '127.0.0.1:27359';
const replica = 'node-delete-fixture';
const lockName = 'c3_rebuild_locks';
const host = 'panel.fixture.invalid';
const origin = `http://${host}`;
const marker = 'synthetic-node-delete-private-detail';
const write = { writeConcern: { w: 'majority' } };
const read = { readConcern: { level: 'majority' }, readPreference: 'primary' };

function mount(t) {
    const express = require('express');
    const session = require('express-session');
    const { sign } = require('cookie-signature');
    const { issuePanelCsrfToken } = require('../panel/csrf');
    const app = express();
    app.use(require('cors')({ origin, credentials: true }), express.json(), express.urlencoded({ extended: true }));
    const secret = 'node-delete-native-fictional-session-secret';
    const sid = 'node-delete-native-session';
    const store = new session.MemoryStore();
    const admin = require('../../services/tests/helpers/panelAdminFixture').panelAdminFixture('fixture');
    admin.mockLookup(t);
    const auth = { ...admin.session, cookie: { path: '/' } };
    const token = issuePanelCsrfToken({ session: auth });
    store.set(sid, auth);
    app.use(session({ store, secret, resave: false, saveUninitialized: false }));
    const cookie = `connect.sid=${encodeURIComponent(`s:${sign(sid, secret)}`)}`;
    // Mount the unchanged index.js response transform, without starting the app.
    const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const start = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
    const end = entry.indexOf("app.set('view engine'", start);
    assert.ok(start > 0 && end > start);
    new Function('app', entry.slice(start, end))(app);
    app.get('/api/nodes/sanitizer-control', (_req, res) => res.status(503).json({ error: marker }));
    const authMiddleware = require('../../middleware/auth');
    const { routerForRebuild } = require('../cascadeRebuild');
    const { createRebuildService } = require('../../services/rebuildService');
    const serviceCache = { async invalidateAllSubscriptions() {} };
    const service = createRebuildService({ cache: serviceCache });
    require('../panel/deletePrecheck').mount(app, { ipWhitelist: (_req, _res, next) => next() });
    require('../panel/rebuildIncidentLinks').mount(app);
    app.use('/api/cascade', authMiddleware, routerForRebuild({ service }));
    app.use('/api/nodes', authMiddleware, require('../nodes'));
    require('../../services/sshPoolService').cleanupTimer.unref();
    return { app, serviceCache, headers: { host, origin, cookie, 'x-csrf-token': token } };
}

function call(socketPath, path, headers, method, body) {
    return new Promise((resolve, reject) => {
        const bytes = body === undefined ? undefined : JSON.stringify(body);
        if (bytes !== undefined) headers = { ...headers, 'content-type': 'application/json', 'content-length': Buffer.byteLength(bytes) };
        const req = request({ socketPath, path, method, headers, agent: false }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => {
                try {
                    const wire = Buffer.concat(chunks).toString();
                    assert.ok(!wire.includes(marker), 'private fixture detail leaked in HTTP');
                    resolve({ status: res.statusCode,
                        body: /^application\/json\b/.test(res.headers['content-type'] || '') ? JSON.parse(wire) : undefined,
                        headers: res.headers });
                } catch (err) { reject(err); }
            });
        });
        req.setTimeout(10_000, () => req.destroy(new Error('fixture HTTP deadline')));
        req.on('error', reject);
        req.end(bytes);
    });
}

const cacheKeys = ['nodes:active:subscriber-v1', 'nodes:active', 'sub:fixture:json', 'dashboard:counts'];
const keepKey = 'groups:active';
function cacheFixture(t) {
    const service = require('../../services/cacheService');
    const keys = new Set([...cacheKeys, keepKey]);
    const calls = [];
    const drop = (cmd, names) => { calls.push([cmd, ...names]); for (const name of names) keys.delete(name); };
    // Model only the Redis transport; helpers and invalidators are stock.
    const old = { connected: service.connected, redis: service.redis };
    Object.assign(service, { connected: true, redis: {
        async del(...names) { drop('del', names); },
        async unlink(...names) { drop('unlink', names); },
        async scan(cursor, match, pattern) {
            assert.deepEqual([cursor, match, pattern], ['0', 'MATCH', 'sub:*']);
            return ['0', [...keys].filter(k => k.startsWith('sub:'))];
        },
    } });
    t.after(() => Object.assign(service, old));
    return cleared => {
        assert.deepEqual([...keys], cleared ? [keepKey] : [...cacheKeys, keepKey]);
        assert.deepEqual(calls.map(x => x.join(' ')).sort(), cleared ? [
            'del dashboard:counts', 'del nodes:active:subscriber-v1 nodes:active', 'unlink sub:fixture:json',
        ] : []);
    };
}

function monitor(client) {
    const commands = [];
    const pending = new Map();
    client.on('commandStarted', event => {
        const row = { name: event.commandName, database: event.databaseName, command: event.command };
        pending.set(event.requestId, row);
        commands.push(row);
    });
    client.on('commandSucceeded', ({ requestId, reply }) => {
        const row = pending.get(requestId);
        if (row) row.reply = reply;
        pending.delete(requestId);
    });
    client.on('commandFailed', ({ requestId }) => pending.delete(requestId));
    return commands;
}

function withholdReply(t, native, client, db, commands, mode, id) {
    const gate = { arrived: withResolversForTest(), resume: withResolversForTest(), hits: 0 };
    const suppress = async receipt => {
        gate.hits++;
        gate.arrived.resolve(receipt);
        await gate.resume.promise;
        throw new Error(marker);
    };
    if (mode === 'release') {
        const deleteMany = native.Collection.prototype.deleteMany;
        t.mock.method(native.Collection.prototype, 'deleteMany', async function (filter, ...args) {
            const owner = commands.find(row => row.command.insert === lockName && row.reply?.n === 1)?.command.documents[0];
            if (this.client !== client || this.dbName !== db.databaseName || this.collectionName !== lockName ||
                !filter.$expr || filter._id !== 'apply' || !owner || filter.token !== owner.token) {
                return deleteMany.call(this, filter, ...args);
            }
            return suppress(await deleteMany.call(this, filter, ...args));
        });
    } else {
        assert.equal(mode, 'commit');
        const command = native.Db.prototype.command;
        t.mock.method(native.Db.prototype, 'command', async function (doc, options) {
            const deletion = commands.find(row => row.command.findAndModify && id.equals(row.command.query?._id));
            if (this.client !== client || this.databaseName !== 'admin' || doc.commitTransaction !== 1 ||
                !options?.session?.inTransaction() || !deletion || !isDeepStrictEqual(options.session.id, deletion.command.lsid)) {
                return command.call(this, doc, options);
            }
            return suppress(await command.call(this, doc, options));
        });
    }
    return gate;
}

test('native Mongo stock bare node DELETE', { skip: !parent, timeout: 48_000 }, async t => {
    assert.match(parent, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parent);
    const ip = (...args) => JSON.parse(execFileSync('/usr/sbin/ip', ['-j', ...args], { timeout: 1000 }));
    const links = ip('link', 'show');
    assert.deepEqual(links.map(link => link.ifname), ['lo']);
    assert.ok(links[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);
    assert.equal(process.env.C3_REBUILD_ENABLED, 'true');
    assert.equal(process.env.C3_REBUILD_REMOVE_UNREACHABLE, '1');
    assert.notEqual(process.env.NODE_ENV, 'development');
    const mongoose = require('mongoose');
    const native = mongoose.mongo;
    const { MongoClient, ObjectId } = native;
    const dbName = `node_delete_${randomUUID().replaceAll('-', '')}`;
    const uri = `mongodb://${endpoint}/${dbName}?replicaSet=${replica}`;
    const options = { serverSelectionTimeoutMS: 1500, timeoutMS: 5000 };
    const independent = new MongoClient(uri, options);
    const { app, headers, serviceCache } = mount(t);
    const dir = mkdtempSync(join(tmpdir(), 'nd-'));
    const socketPath = join(dir, 'http');
    let server;
    try {
        const observer = independent.db(dbName);
        const hello = await observer.command({ hello: 1 });
        assert.equal(hello.isWritablePrimary, true);
        assert.equal(hello.setName, replica);
        assert.deepEqual(hello.hosts, [endpoint]);
        assert.deepEqual(await observer.listCollections().toArray(), []);
        await mongoose.connect(uri, { ...options, autoCreate: false, autoIndex: false, monitorCommands: true });
        const client = mongoose.connection.getClient();
        assert.notEqual(client, independent);
        const db = mongoose.connection.db;
        const nodeName = require('../../models/hyNodeModel').collection.name;
        const userName = require('../../models/hyUserModel').collection.name;
        const linkName = require('../../models/cascadeLinkModel').collection.name;
        const { makeLocks } = require('../../services/rebuildLocks');
        const commands = monitor(client);
        server = app.listen(socketPath);
        await once(server, 'listening');
        const send = (id, h = headers, method = 'DELETE') => call(socketPath, `/api/nodes/${id}`, h, method);
        const nodes = observer.collection(nodeName), users = observer.collection(userName);
        const owner = () => observer.collection(lockName).findOne({ _id: 'apply' }, read);
        const contender = () => makeLocks(observer.collection(lockName)).run(() => assert.fail('competing writer was admitted'));
        const resolvePath = id => `/api/cascade/rebuild/held-operations/${id}/resolve`;
        await t.test('mounted Mongo Resolve is panel-only, exact JSON and same-origin; absence is not proof', async () => {
            const id = randomUUID();
            const post = (h = headers, body = {}) => call(socketPath, resolvePath(id), h, 'POST', body);
            assert.equal((await post({ host, origin })).status, 401);
            assert.equal((await post({ ...headers, origin: 'http://foreign.invalid' })).status, 403);
            const { origin: _origin, ...noOrigin } = headers;
            assert.equal((await post(noOrigin)).status, 403);
            assert.equal((await post({ host, origin, cookie: headers.cookie })).status, 403);
            assert.equal((await post(headers, { state: 'pending' })).status, 400);
            const response = await post();
            assert.equal(response.status, 200);
            assert.equal(response.headers['cache-control'], 'no-store');
            assert.deepEqual(response.body, { operationId: id, outcome: 'not-proved', retryAllowed: false, check: 'row' });
            assert.ok(!commands.some(row => ['insert', 'update', 'delete'].includes(row.name)));
        });
        const lock = observer.collection(lockName);
        const inspect = () => call(socketPath, '/api/cascade/rebuild/lock', headers, 'GET');
        const resolve = id => call(socketPath, resolvePath(id), headers, 'POST', {});
        const protocolOutcome = (id, outcome, check) => ({ operationId: id, outcome, retryAllowed: false, ...(check && { check }) });
        async function retainPending(id) {
            await makeLocks().run(async (_verify, retain) => retain(),
                { allowStaleUnlock: false, mongoOnly: true, heldOperation: { kind: 'draft-cancel', operationId: id } })
                .then(() => assert.fail('retained without release ACK'), error => assert.equal(error.code, 'REBUILD_LOCK_RELEASE_UNCONFIRMED'));
        }
        await t.test('native Resolve does not replace a drifted exact CAS or upgrade a lost delete ACK', async st => {
            const original = native.Collection.prototype.deleteMany;
            for (const mode of ['drift', 'lost-ack']) await st.test(mode, async sub => {
                const id = randomUUID();
                await retainPending(id);
                const row = await owner();
                let calls = 0;
                sub.mock.method(native.Collection.prototype, 'deleteMany', async function (filter, ...args) {
                    if (this.client !== client || this.collectionName !== lockName) return original.call(this, filter, ...args);
                    calls++;
                    if (mode === 'drift') await lock.updateOne({ _id: 'apply' }, { $set: { heartbeat: new Date(+row.heartbeat + 1) } }, write);
                    const result = await original.call(this, filter, ...args);
                    assert.equal(result.deletedCount, mode === 'drift' ? 0 : 1);
                    if (mode === 'lost-ack') throw Error('fixture withholds original delete ACK');
                    return result;
                });
                assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'not-proved', 'delete-ack'));
                assert.equal(calls, 1);
                if (mode === 'drift') {
                    const drifted = { ...row, heartbeat: new Date(+row.heartbeat + 1) };
                    assert.deepEqual(await owner(), drifted);
                    assert.equal((await lock.deleteOne(drifted, write)).deletedCount, 1); // fixture-only disposal
                } else {
                    assert.equal(await owner(), null);
                    assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'not-proved', 'row'));
                }
                assert.equal(calls, 1);
            });
        });
        const peer = { _id: new ObjectId(), name: 'fixture-peer', type: 'xray', ip: '192.0.2.2', active: true };
        await nodes.insertOne(peer, write);
        const seed = async () => {
            assert.equal(await owner(), null);
            const target = { ...peer, _id: new ObjectId(), name: 'fixture-target', ip: '192.0.2.1' };
            const assigned = [
                { _id: new ObjectId(), username: 'fixture-mixed', nodes: [target._id, peer._id, target._id] },
                { _id: new ObjectId(), username: 'fixture-only', nodes: [target._id] },
                { _id: new ObjectId(), username: 'fixture-peer-only', nodes: [peer._id] },
            ];
            await nodes.insertOne(target, write);
            await users.insertMany(assigned, write);
            commands.length = 0;
            return { id: target._id, async check(deleted) {
                assert.deepEqual(await nodes.findOne({ _id: target._id }, read), deleted ? null : target);
                assert.deepEqual(await nodes.findOne({ _id: peer._id }, read), peer);
                for (const user of assigned) {
                    const actual = await users.findOne({ _id: user._id }, read);
                    const expected = { ...user };
                    if (deleted && user.nodes.some(id => id.equals(target._id))) {
                        expected.nodes = user.nodes.filter(id => !id.equals(target._id));
                        // Mongoose timestamps are part of the actual $pull update.
                        expected.updatedAt = commands.find(row => row.command.update === userName)
                            ?.command.updates[0].u.$set.updatedAt;
                        assert.ok(expected.updatedAt instanceof Date);
                    }
                    assert.deepEqual(actual, expected);
                }
            } };
        };
        for (const mode of ['resolve-first', 'commit-first']) await t.test(`live separate stock writer: ${mode}`, async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            const child = fork(join(__dirname, 'fixtures/rebuildMongoOnlyOwner.cjs'), [uri, mode, String(fixture.id)], {
                execArgv: [], stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
            });
            const exit = once(child, 'exit');
            const readChild = () => Promise.race([once(child, 'message').then(([message]) => message), exit.then(() => 'exited')]);
            const deleteDispatched = withResolversForTest();
            const onCommand = ({ commandName, command }) => {
                if (commandName === 'delete' && command.delete === lockName) deleteDispatched.resolve();
            };
            client.on('commandStarted', onCommand);
            try {
                assert.deepEqual(await readChild(), { phase: 'ready', pid: child.pid });
                assert.notEqual(child.pid, process.pid);
                const row = await owner(), id = row.heldOperation.operationId;
                assert.deepEqual(row.mongoProof, { version: 'mongo-only-v1', state: 'pending' });
                assert.deepEqual((await inspect()).body, { locked: true, stale: false,
                    heldOperation: { kind: 'node-delete', operationId: id, resolveAvailable: true } });
                await fixture.check(false);
                const result = resolve(id);
                if (mode === 'resolve-first') {
                    assert.deepEqual((await result).body, protocolOutcome(id, 'not-committed'));
                    assert.equal(await owner(), null);
                    await fixture.check(false);
                    cache(false);
                } else await Promise.race([deleteDispatched.promise, result.then(() => assert.fail('no pending CAS dispatch'))]);
                const finished = readChild();
                child.send('resume');
                const report = await finished;
                assert.equal(report.phase, 'finished');
                assert.deepEqual(await exit, [0, null]);
                assert.equal(report.effects, 2, 'only original node delete and user pull were staged');
                assert.equal(report.cache, 0, 'no business cache work from unresolved original writer');
                const deletes = () => commands.filter(event => event.command.delete === lockName);
                assert.equal(deletes().length, 1);
                const [pending] = deletes();
                assert.equal(pending.command.writeConcern.w, 'majority');
                assert.equal(pending.command.txnNumber, undefined, 'Mongo cannot retry this delete');
                assert.equal(pending.command.deletes[0].limit, 0);
                assert.deepEqual(pending.command.deletes[0].q.$expr.$eq[1].$literal, row);
                if (mode === 'resolve-first') {
                    assert.equal(pending.reply.n, 1);
                    assert.equal(report.commit, 0);
                    assert.equal(report.abort, 1);
                    assert.equal(report.outcome, 'REBUILD_NODE_DELETE_UNAVAILABLE');
                    await fixture.check(false);
                    assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'not-proved', 'row'));
                    cache(false);
                } else {
                    assert.deepEqual((await result).body, protocolOutcome(id, 'not-proved', 'delete-ack'));
                    assert.equal(pending.reply.n, 0);
                    assert.equal(report.commit, 1);
                    assert.equal(report.abort, 0);
                    assert.equal(report.outcome, 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN');
                    assert.equal(await nodes.findOne({ _id: fixture.id }, read), null);
                    assert.equal(await users.countDocuments({ nodes: fixture.id }, read), 0);
                    assert.equal((await owner()).mongoProof.state, 'committed');
                    cache(false);
                    assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'committed'));
                    assert.equal(deletes().length, 2);
                    assert.equal(await owner(), null);
                    cache(true);
                }
            } finally {
                client.off('commandStarted', onCommand);
                if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
                await exit;
            }
        });
        await t.test('same-process panel-only COMMIT with lost ACK requires its exact audit; cache failure cannot change outcome', async st => {
            const fixture = await seed();
            const linkId = new ObjectId();
            const links = observer.collection(linkName);
            const audits = observer.collection('c3_rebuild_unreachable_removal_audit');
            await observer.createCollection(audits.collectionName);
            await links.insertOne({ _id: linkId, portalNode: fixture.id, bridgeNode: peer._id,
                name: 'fixture-held-removal', mode: 'forward', active: false }, write);
            const action = (stage, body = {}) => call(socketPath,
                `/api/cascade/rebuild/links/${linkId}/remove-unreachable/${stage}`, headers, 'POST', body);
            const preview = await action('preview');
            assert.equal(preview.body.mode, 'panel-only');
            const command = native.Db.prototype.command;
            const cut = st.mock.method(native.Db.prototype, 'command', async function (doc, opts) {
                const ack = await command.call(this, doc, opts);
                if (this.client === client && doc.commitTransaction === 1) {
                    assert.equal(ack.ok, 1);
                    assert.equal(ack.writeConcernError, undefined);
                    throw Error(marker);
                }
                return ack;
            });
            const confirmation = await action('confirm', { token: preview.body.token, panelOnly: true });
            cut.mock.restore();
            assert.equal(confirmation.body.error.code, 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN');
            assert.equal(commands.filter(row => row.name === 'commitTransaction').length, 1);
            const row = await owner();
            assert.equal(row?.mongoProof?.state, 'committed');
            assert.equal(row.heldOperation.kind, 'remove-unreachable');
            assert.equal(await links.findOne({ _id: linkId }, read), null);
            await fixture.check(false);
            const id = row.heldOperation.operationId;
            const key = { _id: row.mongoProof.audit.id };
            const audit = await audits.findOne(key, read);
            assert.equal(audit?.linkId, String(linkId));
            assert.equal(audit.mode, 'panel-only');
            assert.deepEqual(audit.completed, []);
            assert.equal((await audits.updateOne(key, { $set: { mode: 'one-sided' } }, write)).modifiedCount, 1);
            assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'not-proved', 'audit'));
            assert.deepEqual(await owner(), row);
            assert.equal((await audits.replaceOne(key, audit, write)).modifiedCount, 1);
            await st.test('audit removed before Resolve leaves the exact lock BSON and dispatches no delete', async () => {
                const rawLock = () => observer.collection(lockName).findOne({ _id: 'apply' }, { ...read, raw: true });
                const rawBefore = await rawLock();
                assert.ok(Buffer.isBuffer(rawBefore));
                // Reproduce the durable state after expiry, without waiting on the TTL monitor.
                assert.equal((await audits.deleteOne(key, write)).deletedCount, 1);
                assert.equal(await audits.findOne(key, read), null);
                try {
                    const start = commands.length;
                    const refused = await resolve(id);
                    assert.deepEqual(refused.body, protocolOutcome(id, 'not-proved', 'audit'));
                    const observed = commands.slice(start);
                    assert.equal(observed.filter(({ command }) => command.find === audits.collectionName).length, 1);
                    assert.equal(observed.filter(({ command }) => command.delete === lockName).length, 0);
                    assert.deepEqual(await rawLock(), rawBefore);
                } finally {
                    assert.equal((await audits.insertOne(audit, write)).acknowledged, true);
                }
            });
            const log = require('../../utils/logger');
            const touches = [];
            st.mock.method(serviceCache, 'invalidateAllSubscriptions', async () => {
                assert.equal(await owner(), null);
                touches.push('subscriptions');
                throw Error(marker);
            });
            st.mock.method(require('../../services/cascadeService'), '_invalidateTopologyCache', () => touches.push('topology'));
            st.mock.method(log, 'error', message => touches.push(message));
            assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'committed'));
            assert.deepEqual(touches, ['subscriptions', 'topology', '[Rebuild Resolve] Cache invalidation failed after acknowledged release']);
            assert.deepEqual(await audits.findOne(key, read), audit);
            assert.equal(await owner(), null);
            await audits.drop(); // the following existing case creates its own collection
        });
        const commits = () => commands.filter(row => row.name === 'commitTransaction');
        const handbacks = () => commands.filter(row => row.command.delete === lockName);
        function verifyCommit(id) {
            const [commit] = commits();
            assert.equal(commits().length, 1, 'no COMMIT replay');
            assert.equal(commit.database, 'admin');
            assert.equal(commit.command.writeConcern?.w, 'majority');
            assert.equal(commit.reply?.ok, 1);
            assert.equal(commit.reply.writeConcernError, undefined);
            assert.equal(commit.command.autocommit, false);
            const txn = commands.filter(row => row.command.autocommit === false);
            assert.equal(txn[0].command.find, nodeName);
            assert.equal(txn[0].command.startTransaction, true);
            assert.equal(txn[0].command.readConcern?.level, 'snapshot');
            assert.ok(txn.some(row => row.command.find === linkName && row.reply?.ok === 1));
            for (const row of txn) {
                assert.deepEqual(row.command.lsid, commit.command.lsid);
                assert.equal(String(row.command.txnNumber), String(commit.command.txnNumber));
            }
            const writes = commands.filter(row => row.name === 'findAndModify' || row.command.update === userName);
            assert.equal(writes.length, 2, 'one node DELETE and one user pull');
            const [remove, pull] = writes;
            assert.ok(txn.includes(remove) && txn.includes(pull));
            const [fence] = txn.filter(row => row.command.update === lockName);
            assert.equal(fence?.reply?.nModified, 1, 'the COMMIT must mutate the exact original singleton');
            assert.equal(remove.command.findAndModify, nodeName);
            assert.equal(remove.command.remove, true);
            assert.ok(id.equals(remove.command.query._id));
            assert.equal(pull.command.updates[0].multi, true);
            assert.ok(id.equals(pull.command.updates[0].u.$pull.nodes));
            assert.equal(pull.reply?.nModified, 2);
            assert.ok(commands.indexOf(remove) < commands.indexOf(pull) && commands.indexOf(pull) < commands.indexOf(commit));
            assert.ok(!commands.some(row => row.name === 'abortTransaction'), 'no abort after commit dispatch');
            return commit;
        }
        function verifyRelease(commit) {
            const [release] = handbacks();
            const [admission] = commands.filter(row => row.command.insert === lockName);
            assert.equal(handbacks().length, 1, 'no handback replay');
            assert.ok(commands.indexOf(commit) < commands.indexOf(release));
            assert.equal(admission.command.writeConcern?.w, 'majority');
            assert.equal(admission.command.documents[0].allowStaleUnlock, false);
            assert.deepEqual(release.command.deletes.map(x => ({ id: x.q._id, token: x.q.token, limit: x.limit })),
                [{ id: 'apply', token: admission.command.documents[0].token, limit: 0 }]);
            assert.equal(release.reply?.n, 1);
        }
        async function statusGone(id) {
            const status = await send(`${id}/status`, headers, 'GET');
            assert.equal(status.status, 404);
            assert.equal(status.headers['cache-control'], 'no-store');
            const statusRead = commands.at(-1);
            assert.equal(statusRead.command.find, nodeName);
            assert.equal(statusRead.command.readConcern?.level, 'majority');
            assert.notEqual(statusRead.command.autocommit, false);
        }

        await t.test('unauthenticated / no CSRF are inert; inactive incident link refuses without writes', async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            const incident = { _id: new ObjectId(), portalNode: fixture.id, bridgeNode: peer._id, active: false, kcpPassword: marker };
            await observer.collection(linkName).insertOne(incident, write);
            assert.equal((await send(fixture.id, { host })).status, 401);
            const noCsrf = await send(fixture.id, { host, origin, cookie: headers.cookie });
            assert.equal(noCsrf.status, 403);
            assert.equal(noCsrf.body.code, 'CSRF_TOKEN_INVALID');
            const sanitized = await send('sanitizer-control', headers, 'GET');
            assert.equal(sanitized.status, 503);
            assert.deepEqual(sanitized.body, { error: 'Internal Server Error' });
            assert.equal(commands.length, 0);
            const response = await send(fixture.id);
            assert.equal(response.status, 409);
            assert.equal(response.body.code, 'REBUILD_NODE_DEPENDENCIES_IN_USE');
            assert.deepEqual(response.body.dependencies, [{ kind: 'incident-link', id: String(incident._id) }]);
            assert.equal(commits().length, 0);
            assert.equal(commands.filter(row => row.name === 'abortTransaction').length, 1);
            assert.ok(!commands.some(row => row.name === 'findAndModify' || row.command.update === userName));
            assert.equal(await owner(), null);
            await fixture.check(false);
            assert.deepEqual(await observer.collection(linkName).findOne({ _id: incident._id }, read), incident);
            cache(false);
        });

        await t.test('each scoped link settles and audits separately before an explicit guarded node DELETE', async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            const otherPeer = { ...peer, _id: new ObjectId(), name: 'fixture-second-peer', ip: '192.0.2.3' };
            await nodes.insertOne(otherPeer, write);
            const links = observer.collection(linkName);
            const audits = observer.collection('c3_rebuild_unreachable_removal_audit');
            await observer.createCollection(audits.collectionName);
            const [first, second] = [peer, otherPeer].map((end, index) => ({
                _id: new ObjectId(), portalNode: fixture.id, bridgeNode: end._id,
                name: `fixture-link-${index}`, mode: 'forward', active: index === 0,
            }));
            await links.insertMany([first, second], write);
            const roster = async (...rows) => {
                const result = await call(socketPath, `/panel/nodes/${fixture.id}/incident-links`, headers, 'GET');
                assert.equal(result.status, 200);
                assert.equal(result.headers['cache-control'], 'no-store');
                assert.deepEqual(result.body, { nodeId: String(fixture.id), truncated: false,
                    links: rows.map(row => ({ id: String(row._id), source: String(row.portalNode), target: String(row.bridgeNode),
                        name: row.name, active: row.active })) });
            };
            const action = (row, stage, body = {}) => call(socketPath,
                `/api/cascade/rebuild/links/${row._id}/remove-unreachable/${stage}`, headers, 'POST', body);
            async function expectBlocked(...dependencies) {
                const result = await send(fixture.id);
                assert.equal(result.status, 409);
                assert.equal(result.body.code, 'REBUILD_NODE_DEPENDENCIES_IN_USE');
                assert.deepEqual(result.body.dependencies, dependencies);
                await fixture.check(false);
                assert.equal(await owner(), null);
                cache(false);
                assert.ok(!commands.some(row => row.name === 'findAndModify' || row.command.update === userName));
            }
            const incident = row => ({ kind: 'incident-link', id: String(row._id) });
            async function preview(row, dependencies = []) {
                const result = await action(row, 'preview');
                assert.equal(result.status, 200, JSON.stringify(result.body));
                assert.equal(result.body.mode, 'panel-only');
                assert.equal(result.body.linkId, String(row._id));
                assert.deepEqual(result.body.dependencies, dependencies);
                assert.deepEqual(result.body.changes, []);
                if (dependencies.length) assert.equal(result.body.token, undefined);
                else assert.match(result.body.token, /^[a-f0-9]{64}$/);
                return result.body.token;
            }
            async function settle(row, token, expectedCount) {
                const start = commands.length;
                const result = await action(row, 'confirm', { token, panelOnly: true });
                assert.equal(result.status, 200, JSON.stringify(result.body));
                assert.deepEqual(result.body, { outcome: 'panel-only', deleted: String(row._id) });
                assert.equal(await links.findOne({ _id: row._id }, read), null);
                assert.equal(await audits.countDocuments({}, read), expectedCount);
                const audit = await audits.findOne({ linkId: String(row._id) }, read);
                assert.equal(audit?.mode, 'panel-only');
                assert.equal(audit.operator, 'fixture');
                assert.deepEqual(audit.skipped, [String(row.portalNode), String(row.bridgeNode)]);
                assert.deepEqual(audit.completed, []);
                const log = commands.slice(start);
                const settlement = log.filter(row => row.command.delete === linkName || row.command.insert === audits.collectionName
                    || row.command.update === lockName && row.command.autocommit === false
                    || row.name === 'commitTransaction');
                assert.deepEqual(settlement.map(row => row.name), ['delete', 'insert', 'update', 'commitTransaction']);
                assert.equal(settlement[2].reply?.nModified, 1);
                const commit = settlement.at(-1).command;
                assert.equal(commit.writeConcern.w, 'majority');
                for (const { command, reply } of settlement) {
                    assert.equal(command.autocommit, false);
                    assert.deepEqual(command.lsid, commit.lsid);
                    assert.equal(String(command.txnNumber), String(commit.txnNumber));
                    assert.equal(reply?.ok, 1);
                }
                assert.equal(await owner(), null);
                await fixture.check(false); // Neither Confirm nor readback deletes the card.
            }

            await roster(first, second);
            await expectBlocked(incident(first), incident(second));
            const firstToken = await preview(first);
            assert.equal(await audits.countDocuments({}, read), 0);
            assert.equal(commits().length, 0);
            await settle(first, firstToken, 1);
            await roster(second);
            await expectBlocked(incident(second));

            const oldTicket = await preview(second);
            const groups = observer.collection('cascaderoutegroups');
            const group = { _id: new ObjectId(), paths: [{ linkIds: [second._id] }] };
            await groups.insertOne(group, write);
            const refused = await action(second, 'confirm', { token: oldTicket, panelOnly: true });
            assert.equal(refused.status, 409);
            assert.equal(refused.body.error.code, 'REBUILD_UNREACHABLE_IN_USE');
            const groupBlocker = { kind: 'route-group', id: String(group._id) };
            await preview(second, [groupBlocker]);
            assert.deepEqual(await links.findOne({ _id: second._id }, read), second);
            assert.equal(await audits.countDocuments({}, read), 1);
            assert.equal(commits().length, 1);
            await expectBlocked(incident(second), groupBlocker);

            // Model an explicit resolution of the group policy, not a side effect of deletion.
            await groups.deleteOne({ _id: group._id }, write);
            const replay = await action(second, 'confirm', { token: oldTicket, panelOnly: true });
            assert.equal(replay.status, 409);
            assert.equal(replay.body.error.code, 'REBUILD_UNREACHABLE_TOKEN_INVALID');
            await settle(second, await preview(second), 2);
            await roster();
            assert.ok(!commands.some(row => row.name === 'findAndModify' || row.command.update === userName));

            // The empty inventory is display only; a current writer still has priority.
            await makeLocks(observer.collection(lockName)).run(async () => {
                const held = await owner();
                assert.ok(held?.token);
                const blocked = await send(fixture.id);
                assert.equal(blocked.status, 409);
                assert.equal(blocked.body.code, 'REBUILD_BUSY');
                assert.deepEqual(await owner(), held);
                await fixture.check(false);
                cache(false);
            });

            commands.length = 0;
            const response = await send(fixture.id);
            assert.equal(response.status, 200);
            assert.deepEqual(response.body, { success: true, message: 'Нода удалена' });
            verifyRelease(verifyCommit(fixture.id));
            assert.equal(await owner(), null);
            await fixture.check(true);
            assert.deepEqual(await nodes.findOne({ _id: otherPeer._id }, read), otherPeer);
            assert.equal(await audits.countDocuments({}, read), 2);
            cache(true);
            await statusGone(fixture.id);
        });

        await t.test('stock refusal after a staged node write rolls back without marking the advisory unknown', async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            const updateMany = native.Collection.prototype.updateMany;
            let hits = 0;
            st.mock.method(native.Collection.prototype, 'updateMany', async function (filter, update, options) {
                const result = await updateMany.call(this, filter, update, options);
                if (this.client !== client || this.dbName !== dbName || this.collectionName !== userName ||
                    !options?.session?.inTransaction() || !fixture.id.equals(filter.nodes)) return result;
                assert.equal(result.modifiedCount, 2);
                hits++;
                return { ...result, acknowledged: false };
            });
            const response = await send(fixture.id);
            assert.equal(hits, 1);
            assert.equal(response.status, 409);
            assert.equal(response.body.code, 'REBUILD_NODE_DELETE_UNAVAILABLE');
            assert.equal(commits().length, 0);
            assert.equal(commands.filter(row => row.name === 'abortTransaction').length, 1);
            assert.equal(await owner(), null);
            await fixture.check(false);
            cache(false);

            const advisory = await call(socketPath, `/panel/delete-precheck/node/${fixture.id}`, headers, 'GET');
            assert.equal(advisory.status, 200);
            assert.equal(advisory.body.target.presence, 'present');
            assert.ok(!advisory.body.blockers.includes('operation-unknown'));
        });

        await t.test('clean delete commits node and user pull, releases singleton, and invalidates cache', async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            const response = await send(fixture.id);
            assert.equal(response.status, 200);
            assert.deepEqual(response.body, { success: true, message: 'Нода удалена' });
            verifyRelease(verifyCommit(fixture.id));
            assert.equal(await owner(), null);
            await fixture.check(true);
            cache(true);
            await statusGone(fixture.id);
        });

        for (const [mode, name] of [
            ['release', 'confirmed majority commit remains HTTP 200 when the lock-release reply is withheld'],
            ['commit', 'withheld commit reply stays HTTP 409 unknown despite persisted deletion and retains the fence'],
        ]) {
            await t.test(name, async st => {
                const cache = cacheFixture(st);
                const fixture = await seed();
                const gate = withholdReply(st, native, client, db, commands, mode, fixture.id);
                let retained;
                let delivered = false;
                const response = send(fixture.id).finally(() => { delivered = true; });
                try {
                    const receipt = await Promise.race([gate.arrived.promise, response.then(() => {
                        assert.fail(`HTTP completed before the synthetic ${mode} reply cut`);
                    })]);
                    assert.equal(delivered, false);
                    if (mode === 'release') {
                        assert.equal(receipt.acknowledged, true);
                        assert.equal(receipt.deletedCount, 1);
                        verifyRelease(verifyCommit(fixture.id));
                        assert.equal(await owner(), null);
                    } else {
                        assert.equal(receipt.ok, 1);
                        verifyCommit(fixture.id);
                        assert.equal(handbacks().length, 0);
                        const admitted = commands.find(row => row.command.insert === lockName).command.documents[0];
                        retained = await owner();
                        assert.equal(retained?.token, admitted.token);
                        assert.equal(retained.allowStaleUnlock, false);
                        await assert.rejects(contender(), { code: 'REBUILD_BUSY' });
                        assert.deepEqual((await resolve(retained.heldOperation.operationId)).body,
                            protocolOutcome(retained.heldOperation.operationId, 'not-proved', 'owner'));
                    }
                    await fixture.check(true); // separate driver, primary + majority
                    cache(false);
                } finally {
                    gate.resume.resolve();
                    await response;
                }
                const result = await response;
                assert.equal(gate.hits, 1);
                if (mode === 'release') {
                    assert.equal(result.status, 200);
                    assert.deepEqual(result.body, { success: true, message: 'Нода удалена', warning: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', retryAllowed: false });
                    assert.equal(await owner(), null);
                    cache(true);
                } else {
                    assert.equal(result.status, 409);
                    assert.equal(result.body.code, 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN');
                    assert.equal(result.body.retryAllowed, false);
                    assert.equal(Object.hasOwn(result.body, 'warning'), false);
                    assert.equal(handbacks().length, 0);
                    await assert.rejects(contender(), { code: 'REBUILD_BUSY' });
                    assert.deepEqual(await owner(), retained);
                    cache(false);
                    const advisory = await call(socketPath, `/panel/delete-precheck/node/${fixture.id}`, headers, 'GET');
                    assert.equal(advisory.status, 200);
                    assert.ok(advisory.body.blockers.includes('operation-unknown'));
                    assert.equal(advisory.body.operation, undefined);
                    const id = retained.heldOperation.operationId;
                    assert.deepEqual((await resolve(id)).body, protocolOutcome(id, 'committed'));
                    assert.equal(await owner(), null);
                    cache(true);
                }
                await statusGone(fixture.id);
                await fixture.check(true);
                verifyCommit(fixture.id);
                assert.equal(handbacks().length, 1);
                assert.ok(!JSON.stringify(require('../../utils/logger').getRecentLogs()).includes(marker));
            });
        }
        await t.test('ordinary transaction immediately follows same-process Resolve', async st => {
            const cache = cacheFixture(st);
            const fixture = await seed();
            assert.equal((await send(fixture.id)).status, 200);
            verifyRelease(verifyCommit(fixture.id));
            assert.equal(await owner(), null);
            await fixture.check(true);
            cache(true);
            if (process.env.C3_TEST_ARCHIVE) assert.deepEqual(readdirSync('/app/data'), []);
        });
    } finally {
        try {
            if (server) await new Promise(resolve => server.close(resolve));
        } finally {
            try { await mongoose.disconnect(); }
            finally {
                try { await independent.close(); }
                finally { rmSync(dir, { recursive: true }); }
            }
        }
    }
});
