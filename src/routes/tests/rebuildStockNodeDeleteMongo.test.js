'use strict';

// Opt in only inside a fresh, loopback-only namespace with an owned disposable
// replica set. The launcher passes the outer namespace identity, not a URI.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, readlinkSync, rmSync } = require('node:fs');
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

function mount() {
    const express = require('express');
    const session = require('express-session');
    const { sign } = require('cookie-signature');
    const { issuePanelCsrfToken } = require('../panel/csrf');
    const app = express();
    app.use(require('cors')({ origin, credentials: true }), express.json(), express.urlencoded({ extended: true }));
    const secret = 'node-delete-native-fictional-session-secret';
    const sid = 'node-delete-native-session';
    const store = new session.MemoryStore();
    const auth = { authenticated: true, adminUsername: 'fixture', cookie: { path: '/' } };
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
    app.use('/api/nodes', require('../../middleware/auth'), require('../nodes'));
    require('../../services/sshPoolService').cleanupTimer.unref();
    return { app, headers: { host, origin, cookie, 'x-csrf-token': token } };
}

function call(socketPath, id, headers, method = 'DELETE') {
    return new Promise((resolve, reject) => {
        const req = request({ socketPath, path: `/api/nodes/${id}`, method, headers, agent: false }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => {
                try {
                    const wire = Buffer.concat(chunks).toString();
                    assert.ok(!wire.includes(marker), 'private fixture detail leaked in HTTP');
                    resolve({ status: res.statusCode, body: JSON.parse(wire), headers: res.headers });
                } catch (err) { reject(err); }
            });
        });
        req.setTimeout(10_000, () => req.destroy(new Error('fixture HTTP deadline')));
        req.on('error', reject);
        req.end();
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
    const gate = { arrived: Promise.withResolvers(), resume: Promise.withResolvers(), hits: 0 };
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
                Object.keys(filter).length !== 2 || filter._id !== 'apply' || !owner || filter.token !== owner.token) {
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
    const uri = `mongodb://${endpoint}/${dbName}?directConnection=true&replicaSet=${replica}`;
    const options = { serverSelectionTimeoutMS: 1500, timeoutMS: 5000 };
    const independent = new MongoClient(uri, options);
    const { app, headers } = mount();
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
        const send = (id, h = headers, method = 'DELETE') => call(socketPath, id, h, method);
        const nodes = observer.collection(nodeName), users = observer.collection(userName);
        const owner = () => observer.collection(lockName).findOne({ _id: 'apply' }, read);
        const contender = () => makeLocks(observer.collection(lockName)).run(() => assert.fail('competing writer was admitted'));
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
                }
                await statusGone(fixture.id);
                await fixture.check(true);
                verifyCommit(fixture.id);
                assert.equal(handbacks().length, mode === 'release' ? 1 : 0);
                assert.ok(!JSON.stringify(require('../../utils/logger').getRecentLogs()).includes(marker));
            });
        }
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
