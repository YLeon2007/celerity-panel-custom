'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, readlinkSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const express = require('express');
const session = require('express-session');
const { sign } = require('cookie-signature');
const { connection, mongo, Types } = require('mongoose');
const { Server, utils } = require('ssh2');
const { fixture: mongoFixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');

const nodeId = 'a'.repeat(24);
const _id = new Types.ObjectId(nodeId);
const identityPath = `/panel/nodes/${nodeId}/portal-identity`;
const probePath = `${identityPath}/probe`;
const authority = 'identity.fixture.invalid';
const address = '127.0.0.1';
const username = 'identity-operator';
const password = 'synthetic-identity-fixture-password';
const secret = 'synthetic-identity-fixture-session';
const oldMachine = 'a1'.repeat(16);
const newMachine = 'b2'.repeat(16);
const thirdMachine = 'c3'.repeat(16);
const pendingCollection = 'c3_rebuild_relay_accounts';
const grantCollection = 'c3_rebuild_l2tp_relay_grants';
const lockCollection = 'c3_rebuild_locks';
const read = { readPreference: 'primary', readConcern: { level: 'majority' } };
const write = { writeConcern: { w: 'majority' } };
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';

function hostKey(machineId) {
    // ssh2 1.17 can truncate Ed25519 public keys with a leading zero.
    const dir = mkdtempSync(join(tmpdir(), 'hostkey-'));
    const path = join(dir, 'key');
    let privateKey;
    try {
        execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', path],
            { timeout: 5000, stdio: 'ignore' });
        privateKey = readFileSync(path, 'utf8');
    } finally {
        rmSync(dir, { recursive: true });
    }
    const parsed = utils.parseKey(privateKey);
    assert.ok(!(parsed instanceof Error));
    const digest = createHash('sha256').update(parsed.getPublicSSH()).digest();
    return { privateKey, machineId, pin: digest.toString('hex'), fingerprint: `SHA256:${digest.toString('base64').slice(0, -1)}` };
}

async function sshPeer(key, port) {
    const counts = { connections: 0, authentication: [], sessions: 0, commands: [], stdin: 0 };
    const clients = new Set();
    const server = new Server({ hostKeys: [key.privateKey] }, client => {
        clients.add(client);
        counts.connections++;
        client.on('close', () => clients.delete(client));
        client.on('error', () => {});
        client.on('authentication', ctx => {
            counts.authentication.push(ctx.method);
            if (ctx.method === 'password' && ctx.username === username && ctx.password === password) ctx.accept();
            else ctx.reject();
        });
        client.on('ready', () => client.on('session', accept => {
            counts.sessions++;
            accept().on('exec', (acceptExec, reject, info) => {
                counts.commands.push(info.command);
                if (info.command !== machineCommand) return reject();
                const stream = acceptExec();
                stream.on('data', chunk => { counts.stdin += chunk.length; });
                stream.on('error', () => {});
                stream.on('end', () => {
                    stream.exit(0);
                    stream.end(`${key.machineId}\n`);
                });
            });
        }));
    });
    server.listen(port, address);
    await once(server, 'listening');
    return { counts, port: server.address().port, async close() {
        for (const client of clients) client.end();
        await new Promise(resolve => server.close(resolve));
    } };
}

async function mountPanel(dir, fixture) {
    const { issuePanelCsrfToken } = require('../panel/csrf');
    const admin = { authenticated: true, adminUsername: username, cookie: { path: '/' } };
    const csrf = issuePanelCsrfToken({ session: admin });
    const cookie = `connect.sid=${encodeURIComponent(`s:${sign('fixture', secret)}`)}`;
    const sessions = new session.MemoryStore();
    sessions.set('fixture', admin);
    const app = express();
    app.use(express.json(), express.urlencoded({ extended: true }));
    app.use(session({ store: sessions, secret, resave: false, saveUninitialized: false }));
    app.use(require('../../middleware/i18n').i18nMiddleware);
    app.use((req, res, next) => {
        if (req.method === 'POST' && req.path === identityPath) {
            fixture.mutations++;
            if (fixture.dropReply) {
                const send = res.json;
                res.json = function (body) {
                    if (this.statusCode !== 200) return send.call(this, body);
                    fixture.dropReply = false;
                    fixture.droppedStatus = this.statusCode;
                    this.type('json');
                    this.flushHeaders();
                    this.write('{', () => this.destroy());
                    return this;
                };
            }
        }
        next();
    });
    const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const start = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
    const end = entry.indexOf("app.set('view engine'", start);
    assert.ok(start > 0 && end > start);
    new Function('app', entry.slice(start, end))(app);
    app.use('/panel', require('../panel').createPanelRouter());
    const socketPath = join(dir, 'http');
    assert.ok(Buffer.byteLength(socketPath) < 104);
    const server = app.listen(socketPath);
    await once(server, 'listening');
    fixture.closeHttp = () => new Promise(resolve => server.close(resolve));
    fixture.call = ({ method = 'GET', path = identityPath, headers, body } = {}) => new Promise((resolve, reject) => {
        const payload = body === undefined || typeof body === 'string' ? body : JSON.stringify(body);
        const req = request({ socketPath, path, method, agent: false, headers: {
            host: authority, origin: `http://${authority}`, cookie, 'x-csrf-token': csrf,
            ...(payload === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }),
            ...headers,
        } }, res => {
            let data = '';
            res.setEncoding('utf8').on('data', chunk => { data += chunk; });
            res.on('error', reject);
            res.on('end', () => {
                try {
                    resolve({ status: res.statusCode, cache: res.headers['cache-control'],
                        body: res.headers['content-type']?.includes('application/json') ? JSON.parse(data) : data });
                } catch (error) { reject(error); }
            });
        });
        req.on('error', reject);
        req.setTimeout(20_000, () => req.destroy(new Error('identity fixture HTTP timeout')));
        req.end(payload);
    });
    fixture.post = (body, tag, headers) => fixture.call({ method: 'POST', body,
        headers: { ...(tag !== undefined && { 'if-match': tag }), ...headers } });
    fixture.probe = (body = {}, headers) => fixture.call({ method: 'POST', path: probePath, body, headers });
}

const status = (reply, expected) => assert.equal(reply.status, expected, JSON.stringify(reply.body));
const error = (reply, expected, code, detail) => {
    status(reply, expected);
    assert.equal(reply.cache, 'no-store');
    assert.deepEqual(reply.body, { error: { code, ...(detail && { detail }) } });
};
const replacement = (expected, observed) => ({ replace: true, expectedPin: expected.fingerprint,
    sshHostKeySha256: observed.fingerprint });
const identity = key => ({ machineId: key.machineId, sshHostKeySha256: key.pin });

// The native fixture is explicit opt-in, and checks the kernel namespace before
// starting its own database or opening an SSH listener.
const parentNetns = process.env.C3_PORTAL_IDENTITY_PARENT_NETNS;
test('mounted portal identity with disposable MongoDB and real SSH keys', {
    skip: !parentNetns && 'requires an isolated loopback namespace and C3_MONGOD', timeout: 90_000,
}, async t => {
    assert.match(parentNetns, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parentNetns);
    const ip = (...args) => JSON.parse(execFileSync('ip', ['-j', ...args], { timeout: 1000 }));
    assert.deepEqual(ip('link', 'show').map(row => row.ifname), ['lo']);
    assert.ok(ip('link', 'show')[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);
    process.env.C3_REBUILD_ENABLED = 'true';
    const native = mongoFixture();
    t.after(() => native.stop());
    await native.start();
    native.guarded();
    const { version } = await connection.db.admin().command({ buildInfo: 1 });
    assert.equal(version, '7.0.24');
    t.diagnostic(`MongoDB ${version}, isolated loopback`);
    const observer = await new mongo.MongoClient(`mongodb://${address}:${connection.port}/${connection.name}?directConnection=true`,
        { serverSelectionTimeoutMS: 2000 }).connect();
    t.after(() => observer.close());
    const db = observer.db();
    const Node = require('../../models/hyNodeModel');
    const Settings = require('../../models/settingsModel');
    const crypto = require('../../services/cryptoService');
    const { makeLocks, nodeLockVerifier } = require('../../services/rebuildLocks');
    require('../../services/sshPoolService').cleanupTimer.unref();
    const nodes = db.collection(Node.collection.name);
    const locks = db.collection(lockCollection);
    await db.collection(Settings.collection.name).insertOne({ _id: 'settings', deployment: { completed: true } }, write);
    await db.createCollection(lockCollection);
    const raw = () => nodes.findOne({ _id }, read);
    const rawBytes = () => nodes.findOne({ _id }, { ...read, raw: true });
    const update = $set => nodes.updateOne({ _id }, { $set }, write);
    const mutations = start => native.commands.slice(start).filter(({ name }) => ['update', 'insert', 'delete', 'findAndModify'].includes(name));
    const nodeWrites = start => mutations(start).filter(({ collection }) => collection === nodes.collectionName);
    const dir = mkdtempSync(join(tmpdir(), 'pi-'));
    const fixture = { mutations: 0 };
    const first = hostKey(oldMachine);
    const second = hostKey(newMachine);
    const third = hostKey(thirdMachine);
    assert.equal(new Set([first.pin, second.pin, third.pin]).size, 3);
    let peer;
    t.after(async () => {
        await fixture.closeHttp?.();
        await peer?.close();
        rmSync(dir, { recursive: true });
    });
    await mountPanel(dir, fixture);
    peer = await sshPeer(first, 0);
    const port = peer.port;
    const endpoint = { host: address, port, username };
    const ciphertext = crypto.encrypt(password);
    const seed = async key => {
        await nodes.replaceOne({ _id }, { _id, name: 'identity fixture', ip: address, type: 'xray', active: true,
            cascadeRole: 'portal', ssh: { port, username, password: ciphertext }, ...(key && identity(key)) },
        { ...write, upsert: true });
    };
    const get = async () => {
        const result = await fixture.call();
        status(result, 200);
        assert.equal(result.cache, 'no-store');
        assert.match(result.body.endpointTag, /^"[a-f0-9]{64}"$/);
        return result.body;
    };
    const assertUnbound = async () => {
        const view = await get();
        assert.deepEqual(view, { nodeId, endpoint, endpointTag: view.endpointTag, status: 'unbound' });
        return view.endpointTag;
    };
    const assertPinned = async key => {
        const view = await get();
        assert.deepEqual(view, { nodeId, endpoint, endpointTag: view.endpointTag, status: 'pinned', pinnedFingerprint: key.fingerprint });
        const row = await raw();
        assert.deepEqual({ machineId: row.machineId, sshHostKeySha256: row.sshHostKeySha256 }, identity(key));
        assert.deepEqual(row.ssh, { port, username, password: ciphertext });
        return view.endpointTag;
    };
    const expectPinWrite = start => {
        const writes = nodeWrites(start);
        assert.equal(writes.length, 1);
        assert.equal(writes[0].writeConcern.w, 'majority');
        assert.deepEqual(writes[0].updateFields.map(fields => [...fields].sort()), [['machineId', 'sshHostKeySha256']]);
    };
    const unchanged = async (bytes, start, counts) => {
        assert.deepEqual(await rawBytes(), bytes);
        assert.deepEqual(nodeWrites(start), []);
        assert.deepEqual(peer.counts, counts);
    };
    const expectProbeOnly = (before, connects = 1) => assert.deepEqual(peer.counts,
        { ...before, connections: before.connections + connects });
    const expectAuthenticatedRead = before => assert.deepEqual(peer.counts, {
        connections: before.connections + 2, authentication: [...before.authentication, 'password'],
        sessions: before.sessions + 1, commands: [...before.commands, machineCommand], stdin: 0,
    });

    await t.test('manual fingerprint still performs one verified machine read and writes exactly two fields', async () => {
        await seed();
        const tag = await assertUnbound();
        const counts = structuredClone(peer.counts);
        const before = await raw();
        const start = native.commands.length;
        const reply = await fixture.post({ sshHostKeySha256: first.fingerprint }, tag);
        status(reply, 200);
        assert.equal(reply.cache, 'no-store');
        assert.equal(reply.body.nodeId, nodeId);
        assert.equal(reply.body.status, 'pinned');
        expectAuthenticatedRead(counts);
        expectPinWrite(start);
        assert.deepEqual(await raw(), { ...before, ...identity(first) });
        assert.equal(await locks.countDocuments(), 0);
    });

    await t.test('empty JSON auto-enrolls via two SSH connections and a majority CAS', async () => {
        await seed();
        const tag = await assertUnbound();
        const counts = structuredClone(peer.counts);
        const before = await raw();
        const start = native.commands.length;
        const reply = await fixture.post({}, tag);
        status(reply, 200);
        assert.equal(reply.cache, 'no-store');
        assert.equal(reply.body.nodeId, nodeId);
        assert.equal(reply.body.status, 'pinned');
        expectAuthenticatedRead(counts);
        expectPinWrite(start);
        assert.deepEqual(await raw(), { ...before, ...identity(first) });
        assert.equal(await locks.countDocuments(), 0);
    });

    await t.test('pinned GET returns only the public fingerprint and performs no SSH or writes', async () => {
        await seed(first);
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        const bytes = await rawBytes();
        await assertPinned(first);
        await unchanged(bytes, start, counts);
        assert.deepEqual(mutations(start), []);
    });

    await t.test('standalone probe needs a session and CSRF, and its valid empty JSON uses KEX only', async () => {
        await seed();
        const counts = structuredClone(peer.counts);
        const bytes = await rawBytes();
        const start = native.commands.length;
        status(await fixture.probe({}, { cookie: '' }), 302);
        status(await fixture.probe({}, { 'x-csrf-token': '' }), 403);
        status(await fixture.probe({}, { origin: 'http://other.invalid' }), 403);
        await unchanged(bytes, start, counts);
        const reply = await fixture.probe();
        status(reply, 200);
        assert.equal(reply.cache, 'no-store');
        assert.deepEqual(reply.body, { fingerprint: first.fingerprint, endpointTag: (await get()).endpointTag,
            pinnedFingerprint: null, changed: false });
        expectProbeOnly(counts);
        assert.deepEqual(mutations(start), []);
        const reads = native.commands.slice(start).filter(({ name, collection }) => name === 'find' && collection === nodes.collectionName);
        assert.ok(reads.length > 0);
        for (const { projection, readConcern } of reads) {
            assert.equal(readConcern?.level, 'majority');
            assert.ok(projection);
            for (const field of ['ssh', 'ssh.password', 'ssh.privateKey']) assert.equal(projection[field], undefined);
        }
        assert.deepEqual(await rawBytes(), bytes);
        assert.equal(await locks.countDocuments(), 0);
    });

    await t.test('saved pin matching the actual key returns ALREADY_SET with no authentication or write', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        error(await fixture.post({}, tag), 409, 'PORTAL_IDENTITY_ALREADY_SET');
        expectProbeOnly(counts);
        assert.deepEqual(nodeWrites(start), []);
        assert.deepEqual(await rawBytes(), bytes);
    });

    await peer.close();
    peer = await sshPeer(second, port);
    assert.equal(peer.port, port);

    await t.test('manual control sees the new key on the unchanged endpoint and reconciles a dropped reply', async () => {
        await seed();
        const tag = await assertUnbound();
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        error(await fixture.post({ sshHostKeySha256: first.fingerprint }, tag), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
        expectProbeOnly(counts);
        assert.deepEqual(nodeWrites(start), []);
        assert.deepEqual(await rawBytes(), bytes);

        const afterProbe = structuredClone(peer.counts);
        const before = await raw();
        const submissions = fixture.mutations;
        fixture.dropReply = true;
        try {
            await assert.rejects(fixture.post({ sshHostKeySha256: second.fingerprint }, tag), { code: 'ECONNRESET' });
            assert.equal(fixture.droppedStatus, 200);
        } finally { fixture.dropReply = false; }
        assert.equal((await get()).status, 'pinned');
        assert.deepEqual(await raw(), { ...before, ...identity(second) });
        assert.equal(fixture.mutations, submissions + 1);
        expectAuthenticatedRead(afterProbe);
        expectPinWrite(start);
    });

    await t.test('real key change reports only both public fingerprints without authenticating or writing', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        error(await fixture.post({}, tag), 409, 'PORTAL_IDENTITY_KEY_CHANGED',
            { pinnedFingerprint: first.fingerprint, observedFingerprint: second.fingerprint });
        expectProbeOnly(counts);
        assert.deepEqual(nodeWrites(start), []);
        assert.deepEqual(await rawBytes(), bytes);
    });

    await t.test('standalone probe on a pinned card reports the rotated fingerprint without writing', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        const reply = await fixture.probe();
        status(reply, 200);
        assert.equal(reply.cache, 'no-store');
        assert.deepEqual(reply.body, { fingerprint: second.fingerprint, endpointTag: tag,
            pinnedFingerprint: first.fingerprint, changed: true });
        expectProbeOnly(counts);
        assert.deepEqual(mutations(start), []);
        assert.deepEqual(await rawBytes(), bytes);
    });

    await t.test('replace confirmation binds both the expected saved pin and the observed new key', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        error(await fixture.post(replacement(third, second), tag), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
        assert.deepEqual(peer.counts.authentication, counts.authentication);
        assert.deepEqual(peer.counts.commands, counts.commands);
        const afterExpectedMismatch = structuredClone(peer.counts);
        error(await fixture.post(replacement(first, third), tag), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
        expectProbeOnly(afterExpectedMismatch);
        assert.deepEqual(nodeWrites(start), []);
        assert.deepEqual(await rawBytes(), bytes);
    });

    await t.test('explicit replacement reads the new machine over the new key and persists the new pair', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const before = await raw();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        const reply = await fixture.post(replacement(first, second), tag);
        status(reply, 200);
        assert.equal(reply.cache, 'no-store');
        assert.equal(reply.body.nodeId, nodeId);
        assert.equal(reply.body.status, 'pinned');
        expectAuthenticatedRead(counts);
        expectPinWrite(start);
        assert.deepEqual(await raw(), { ...before, ...identity(second) });
        await assertPinned(second);
        assert.equal(await locks.countDocuments(), 0);
    });

    await t.test('a genuine writer returns BUSY before replacement SSH', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        await makeLocks().run(async verify => {
            const locked = await locks.findOne({}, read);
            assert.ok(locked);
            error(await fixture.post(replacement(first, second), tag), 409, 'PORTAL_IDENTITY_BUSY');
            await verify();
            assert.equal((await locks.findOne({}, read)).token, locked.token);
        }, { allowStaleUnlock: false });
        await unchanged(bytes, start, counts);
        assert.equal(await locks.countDocuments(), 0);
    });

    for (const state of ['running', 'unknown']) {
        await t.test(`an unresolved Rebuild operation (${state}) prevents rotation`, async () => {
            await seed(first);
            const tag = (await get()).endpointTag;
            const operations = db.collection('rebuild_operations');
            const operationId = randomUUID();
            await operations.insertOne({ _id: operationId, kind: 'apply', status: state }, write);
            try {
                const before = await rawBytes();
                error(await fixture.post(replacement(first, second), tag), 409, 'PORTAL_IDENTITY_BUSY');
                assert.deepEqual(await rawBytes(), before);
            } finally { await operations.deleteOne({ _id: operationId }, write); }
        });
    }

    await t.test('a pending relay mutation prevents replacement before SSH', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        const pending = db.collection(pendingCollection);
        await pending.insertOne({ _id: 'pending', intentId: randomUUID() }, write);
        try {
            error(await fixture.post(replacement(first, second), tag), 409, 'REBUILD_L2TP_ACCOUNTS_BLOCKED');
            assert.equal(await pending.countDocuments({ _id: 'pending' }), 1);
        } finally {
            await pending.deleteOne({ _id: 'pending' }, write);
        }
        await unchanged(bytes, start, counts);
        assert.equal(await locks.countDocuments(), 0);
    });

    await t.test('a saved relay grant prevents replacement with IN_USE and leaves the binding intact', async () => {
        await seed(first);
        await update({ cascadeRole: 'relay' });
        const tag = (await get()).endpointTag;
        const grants = db.collection(grantCollection);
        const now = new Date();
        const grant = { _id: new Types.ObjectId(), nodeId, ...endpoint, ...identity(first), generation: randomUUID(),
            createdBy: username, confirmedBy: username, createdAt: now, confirmedAt: now };
        await grants.insertOne(grant, write);
        try {
            const counts = structuredClone(peer.counts);
            const bytes = await rawBytes();
            const start = native.commands.length;
            error(await fixture.post(replacement(first, second), tag), 409, 'PORTAL_IDENTITY_IN_USE', { bindings: ['relay-grant'] });
            assert.deepEqual(peer.counts.authentication, counts.authentication);
            assert.deepEqual(peer.counts.commands, counts.commands);
            assert.deepEqual(nodeWrites(start), []);
            assert.deepEqual(await rawBytes(), bytes);
            assert.deepEqual(await grants.findOne({ _id: grant._id }, read), grant);
        } finally {
            await grants.deleteOne({ _id: grant._id }, write);
        }
    });

    for (const [field, competingValue] of [['ssh.port', port === 65535 ? port - 1 : port + 1],
        ['ssh.password', `${ciphertext}-changed`], ['sshHostKeySha256', third.pin]]) {
        await t.test(`real Mongo CAS preserves a competing ${field} write just before replacement`, async st => {
            await seed(first);
            const tag = (await get()).endpointTag;
            let competingRow;
            let attempted = 0;
            let cas;
            const getCollection = connection.collection;
            st.mock.method(connection, 'collection', function (name, ...args) {
                const store = getCollection.call(this, name, ...args);
                if (name !== nodes.collectionName) return store;
                return new Proxy(store, { get(target, key) {
                    const method = Reflect.get(target, key);
                    if (key === 'updateOne') return async (...args) => {
                        assert.ok(nodeLockVerifier(nodeId)());
                        assert.equal((await locks.findOne({}, read)).allowStaleUnlock, false);
                        assert.equal(++attempted, 1);
                        assert.equal((await update({ [field]: competingValue })).modifiedCount, 1);
                        competingRow = await rawBytes();
                        cas = await method.apply(target, args);
                        return cas;
                    };
                    return typeof method === 'function' ? method.bind(target) : method;
                } });
            });
            const before = await raw();
            const counts = structuredClone(peer.counts);
            const start = native.commands.length;
            error(await fixture.post(replacement(first, second), tag), 412, 'PORTAL_IDENTITY_ENDPOINT_CHANGED');
            assert.equal(attempted, 1);
            assert.equal(cas.acknowledged, true);
            assert.equal(cas.matchedCount, 0);
            expectAuthenticatedRead(counts);
            assert.deepEqual(await rawBytes(), competingRow);
            const after = await raw();
            assert.equal(after.machineId, before.machineId);
            assert.equal(after.sshHostKeySha256, field === 'sshHostKeySha256' ? third.pin : first.pin);
            expectPinWrite(start);
            assert.equal(await locks.countDocuments(), 0);
        });
    }

    await t.test('malformed or extra enroll, replace and probe members cannot dispatch or write', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const bytes = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        for (const body of [[], { machineId: oldMachine }, { sshHostKeySha256: first.pin }, { replace: true },
            { expectedPin: first.fingerprint }, { ...replacement(first, second), replace: 'true' },
            { ...replacement(first, second), replace: false }, { ...replacement(first, second), expectedPin: first.pin },
            { ...replacement(first, second), sshHostKeySha256: `${second.fingerprint}=` },
            { ...replacement(first, second), extra: true }]) {
            error(await fixture.post(body, tag), 400, 'PORTAL_IDENTITY_INVALID');
        }
        status(await fixture.post('{', tag), 400);
        status(await fixture.post('x=y', tag, { 'content-type': 'application/x-www-form-urlencoded' }), 400);
        error(await fixture.post({}), 400, 'PORTAL_IDENTITY_INVALID');
        error(await fixture.post(replacement(first, second), '*'), 400, 'PORTAL_IDENTITY_INVALID');
        for (const body of [[], { sshHostKeySha256: first.fingerprint }, { replace: true }, { host: address }]) {
            error(await fixture.probe(body), 400, 'PORTAL_IDENTITY_INVALID');
        }
        status(await fixture.probe('{'), 400);
        status(await fixture.probe('x=y', { 'content-type': 'application/x-www-form-urlencoded' }), 400);
        await unchanged(bytes, start, counts);
    });

    await t.test('lost replacement response is reconciled by GET and the stale confirmation has no write authority', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const before = await raw();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        const submissions = fixture.mutations;
        fixture.dropReply = true;
        try {
            await assert.rejects(fixture.post(replacement(first, second), tag), { code: 'ECONNRESET' });
            assert.equal(fixture.droppedStatus, 200);
        } finally { fixture.dropReply = false; }
        await assertPinned(second);
        assert.equal(fixture.mutations, submissions + 1);
        expectAuthenticatedRead(counts);
        expectPinWrite(start);
        assert.deepEqual(await raw(), { ...before, ...identity(second) });
        const readback = await rawBytes();
        const afterFirst = native.commands.length;
        const afterReadback = structuredClone(peer.counts);
        error(await fixture.post(replacement(first, second), tag), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
        assert.deepEqual(peer.counts.authentication, afterReadback.authentication);
        assert.deepEqual(peer.counts.commands, afterReadback.commands);
        assert.deepEqual(nodeWrites(afterFirst), []);
        assert.deepEqual(await rawBytes(), readback);
        assert.equal(await locks.countDocuments(), 0);
    });
});
