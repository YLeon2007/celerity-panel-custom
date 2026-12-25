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
const { setTimeout: delay } = require('node:timers/promises');
const { runInNewContext } = require('node:vm');
const express = require('express');
const session = require('express-session');
const { sign } = require('cookie-signature');
const { connection, mongo, Types } = require('mongoose');
const { Server, utils } = require('ssh2');
const { fixture: mongoFixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');

const nodeId = 'a'.repeat(24);
const _id = new Types.ObjectId(nodeId);
const cardPath = `/panel/nodes/${nodeId}`;
const identityPath = `${cardPath}/portal-identity`;
const probePath = `${identityPath}/probe`;
const authority = 'identity.fixture.invalid';
const address = '127.0.0.1';
const username = 'identity-operator';
const password = 'synthetic-identity-fixture-password';
const secret = 'synthetic-identity-fixture-session';
const oldMachine = 'a1'.repeat(16);
const newMachine = 'b2'.repeat(16);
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
    app.set('views', join(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(express.json(), express.urlencoded({ extended: true }));
    app.use(session({ store: sessions, secret, resave: false, saveUninitialized: false }));
    app.use(require('../../middleware/i18n').i18nMiddleware);
    app.use((req, res, next) => {
        res.locals.c3Rebuild = process.env.C3_REBUILD_ENABLED === 'true';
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
    new Function('app', 'require', entry.slice(start, end))(app,
        require('node:module').createRequire(join(__dirname, '../../../index.js')));
    app.use(express.static(join(__dirname, '../../../public')));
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

// Execute the cache-versioned script selected by the mounted card. The DOM
// and dialog close event are modeled; all requests go through stock HTTP.
async function rotationCard(fixture) {
    const page = await fixture.call({ path: `${cardPath}?lang=ru` });
    assert.equal(page.status, 200, String(page.body).slice(0, 200));
    const section = page.body.match(/<section[^>]*data-portal-identity[^>]*>/)?.[0];
    assert.ok(section && /\bdata-rotation-only hidden\b/.test(section), 'rotation-only control is initially hidden');
    const setupHtml = page.body.match(/<div id="setupIdentityCard"[^>]*>/)?.[0];
    assert.ok(setupHtml && !/\bhidden\b/.test(setupHtml));
    assert.match(page.body, /id="btnSetup"/);
    assert.match(page.body, /<button type="submit" class="btn btn-primary" hidden>Закрепить идентичность узла<\/button>/);
    assert.doesNotMatch(section, /setupIdentityTrustSource|sshHostKeySha256/);
    const path = page.body.match(/<script src="(\/js\/rebuild-portal-identity\.js\?v=([a-f0-9]{16}))" defer>/);
    assert.ok(path);
    const script = await fixture.call({ path: path[1] });
    assert.equal(script.status, 200);
    assert.equal(createHash('sha256').update(script.body).digest('hex').slice(0, 16), path[2]);
    const attr = name => section.match(new RegExp(`data-${name}="([^"]+)"`))[1];
    const el = (children = {}, fields = {}) => Object.assign(new EventTarget(), {
        querySelector(selector) { assert.ok(children[selector], selector); return children[selector]; },
    }, fields);
    const codes = () => el({ code: el() });
    const setup = el(), formStatus = el(), pin = codes(), was = el(), now = el(), probe = el();
    const form = el({ '[data-identity-help]': el(), 'input': el(), 'button[type="submit"]': el() });
    const dialog = el({ '[data-identity-was] code': was, '[data-identity-now] code': now }, {
        open: false, showModal() { this.open = true; },
        close(value) { this.returnValue = value; this.open = false; this.dispatchEvent(new Event('close')); },
    });
    const card = el({ '[data-identity-status]': formStatus, '[data-identity-endpoint]': codes(),
        '[data-identity-confirm]': form, '[data-identity-recheck]': el({ button: el() }),
        '[data-identity-probe]': probe, '[data-identity-pinned]': pin, '[data-identity-observed]': codes(),
        '[data-identity-rotation]': dialog,
    }, { hidden: true, dataset: { nodeId: attr('node-id'), csrf: attr('csrf'), rotationOnly: '',
        messages: attr('messages').replaceAll('&#34;', '"').replaceAll('&amp;', '&') } });
    const requests = [];
    runInNewContext(script.body, {
        document: { querySelector: () => card, getElementById: () => setup },
        async fetch(path, { method, body, headers }) {
            const reply = await fixture.call({ path, method, body, headers });
            requests.push({ path, method, body: body && JSON.parse(body), tag: headers?.['If-Match'], status: reply.status });
            return { ok: reply.status === 200, status: reply.status, json: async () => reply.body };
        },
    });
    const wait = async predicate => {
        for (let i = 0; i < 240 && !predicate(); i++) await delay(20);
        assert.ok(predicate(), `card status: ${formStatus.textContent ?? 'loading'}`);
    };
    await wait(() => requests.length === 1 && !probe.disabled);
    assert.equal(requests[0].status, 404);
    assert.equal(card.hidden, true);
    assert.equal(setup.hidden, false);
    return { card, setup, probe, dialog, form, pin, was, now, requests, wait };
}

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
    const second = hostKey(oldMachine);
    const third = hostKey(oldMachine);
    const replacementMachine = { ...second, machineId: newMachine };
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

    await t.test('mounted IPv6 Detect leaves the saved BSON card and database unchanged', async t => {
        await seed(first);
        const ipv6 = '2001:db8::1', other = '2001:db8::2';
        await update({ ipv6 });
        const NodeSSH = require('../../services/nodeSSH');
        let observed, calls = 0;
        const output = value => ({ code: 0, stdout: value ? `2: eth0 inet6 ${value}/64 scope global\n` : '' });
        t.mock.method(NodeSSH.prototype, 'connectObserverOnce', async function (allow) {
            assert.equal(await allow(), true);
            return async command => {
                calls++;
                assert.match(command, /ip -6 -o addr show scope global/);
                return observed;
            };
        });
        t.mock.method(NodeSSH.prototype, 'disconnect', () => {});
        const bytes = await rawBytes(), start = native.commands.length;
        const probe = () => fixture.call({ method: 'POST', path: `${cardPath}/detect-ipv6`, body: {} });
        for (const value of [ipv6, other, '']) {
            observed = output(value);
            const reply = await probe();
            status(reply, 200);
            assert.deepEqual(reply.body, { success: true, addresses: value ? [value] : [], toolMissing: false });
            assert.deepEqual(await rawBytes(), bytes);
        }
        observed = { code: 1, stdout: '', stderr: 'private fixture detail' };
        const reply = await probe();
        status(reply, 502);
        assert.equal(JSON.stringify(reply.body).includes(observed.stderr), false);
        assert.equal(calls, 4);
        assert.deepEqual(await rawBytes(), bytes);
        assert.deepEqual(mutations(start), []);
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

    await t.test('rotation refuses a different machine after the sole identity read and never writes the card', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const before = await rawBytes();
        await peer.close();
        peer = await sshPeer(replacementMachine, port);
        try {
            const counts = structuredClone(peer.counts);
            const start = native.commands.length;
            error(await fixture.post(replacement(first, second), tag), 409, 'PORTAL_IDENTITY_MACHINE_MISMATCH');
            expectAuthenticatedRead(counts);
            assert.deepEqual(nodeWrites(start), []);
            assert.deepEqual(await rawBytes(), before);
            assert.equal(await locks.countDocuments(), 0);
        } finally {
            await peer.close();
            peer = await sshPeer(second, port);
        }
    });

    await t.test('explicit SSH key rotation reads the same machine and persists only its new key', async () => {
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

    await t.test('a linked address alias refuses key rotation before authenticated SSH', async () => {
        await seed(first);
        const tag = (await get()).endpointTag;
        const alias = await nodes.insertOne({ ip: address, type: 'hysteria', active: false }, write);
        const links = db.collection('cascadelinks');
        const link = await links.insertOne({ bridgeNode: alias.insertedId, active: true, status: 'deployed' }, write);
        const before = await rawBytes();
        const counts = structuredClone(peer.counts);
        const start = native.commands.length;
        try {
            const reply = await fixture.post(replacement(first, second), tag);
            status(reply, 409);
            assert.equal(reply.body.error.code, 'PORTAL_IDENTITY_IN_USE');
            expectProbeOnly(counts);
            assert.deepEqual(nodeWrites(start), []);
            assert.deepEqual(await rawBytes(), before);
            assert.equal(await locks.countDocuments(), 0);
        } finally {
            await links.deleteOne({ _id: link.insertedId }, write);
            await nodes.deleteOne({ _id: alias.insertedId }, write);
        }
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

    await t.test('physical Setup enrollments reach the same explicit rotation twice, without extending manual first enrollment', async () => {
        const { withNodeWrite } = require('../../services/rebuildRelayRoleGuard');
        const { connectSetupSSH, verifySetupIdentity, withSetupIdentity } = require('../../services/nodeSetupIdentity');
        const setupRead = () => fixture.call({ path: `${cardPath}/setup-identity` });
        const shapes = [{ type: 'hysteria', cascadeRole: 'standalone' },
            { type: 'xray', cascadeRole: 'standalone' },
            { type: 'xray', cascadeRole: 'portal', useCustomConfig: true },
            { type: 'xray', cascadeRole: 'bridge', active: false }];
        for (const shape of shapes) {
            await seed();
            await update({ ...shape, updatedAt: new Date() });
            const ui = shape.type === 'hysteria' ? await rotationCard(fixture) : null;
            const before = await rawBytes();
            const counts = structuredClone(peer.counts);
            const start = native.commands.length;
            error(await fixture.call(), 404, 'PORTAL_IDENTITY_INELIGIBLE');
            error(await fixture.probe(), 404, 'PORTAL_IDENTITY_INELIGIBLE');
            error(await fixture.post({ sshHostKeySha256: second.fingerprint }, '"' + '0'.repeat(64) + '"'),
                404, 'PORTAL_IDENTITY_INELIGIBLE');
            await unchanged(before, start, counts);

            const setup = await setupRead();
            status(setup, 200);
            assert.equal(setup.body.status, 'unbound');
            // Use the actual Setup producer and writer fence; stop at its
            // verified SSH session, before any installer command.
            await withNodeWrite(nodeId, (_options, node) => withSetupIdentity(node, async () => {
                await connectSetupSSH(node);
                await verifySetupIdentity(node);
            }, { tag: setup.body.cardTag, approval: { trustSource: 'fingerprint', pin: second.pin } }), { fullSetup: true });
            const enrolled = await raw();
            assert.equal(enrolled.setupIdentityTrustSource, 'fingerprint');
            const tag = await assertPinned(second);
            const page = await fixture.call({ path: `${cardPath}?lang=ru` });
            assert.equal(page.status, 200, String(page.body).slice(0, 400));
            assert.ok(/data-portal-identity[^>]*data-rotation-only/.test(page.body), 'physical node card renders the rotation-only control');
            assert.match(page.body, /id="btnSetup"/);
            assert.doesNotMatch(page.body, /setupIdentityTrustSource|"sshHostKeySha256"/);
            if (ui) {
                const counts = structuredClone(peer.counts);
                const commands = native.commands.length;
                const bytes = await rawBytes();
                process.env.CLASSIC_TOPOLOGY_LIFECYCLE_ENABLED = 'true';
                try {
                    error(await fixture.call(), 404, 'PORTAL_IDENTITY_DISABLED');
                    error(await fixture.probe(), 404, 'PORTAL_IDENTITY_DISABLED');
                    error(await fixture.post(replacement(second, third), tag), 404, 'PORTAL_IDENTITY_DISABLED');
                } finally { delete process.env.CLASSIC_TOPOLOGY_LIFECYCLE_ENABLED; }
                await unchanged(bytes, commands, counts);
            }

            await peer.close();
            peer = await sshPeer(third, port);
            const enrolledBytes = await rawBytes();
            const beforeManual = structuredClone(peer.counts);
            const beforeManualCommands = native.commands.length;
            error(await fixture.post({}, tag), 404, 'PORTAL_IDENTITY_INELIGIBLE');
            await unchanged(enrolledBytes, beforeManualCommands, beforeManual);
            assert.deepEqual((await fixture.probe()).body, { fingerprint: third.fingerprint, endpointTag: tag,
                pinnedFingerprint: second.fingerprint, changed: true });

            for (const [collection, row, binding] of [
                [nodes.collectionName, { ...identity(second), type: 'hysteria' }, 'node-card-alias'],
                [grantCollection, { nodeId }, 'relay-grant'],
                ['l2tpusers', { relayNode: _id }, 'relay-account'],
                ['topologyconfigowners', { node: _id }, 'topology-owner'],
                ['topologyexecutionenrollments', { nodeId }, 'topology-enrollment'],
                ['cascadelinks', { portalNode: _id, active: false, status: 'offline' }, 'cascade-link'],
                ['topologyoperations', { status: 'running', resourceNodeIds: [_id] }, null],
            ]) {
                const dep = db.collection(collection);
                const inserted = await dep.insertOne(row, write);
                try {
                    const auth = structuredClone(peer.counts.authentication);
                    const commands = native.commands.length;
                    error(await fixture.post(replacement(second, third), tag), 409,
                        binding ? 'PORTAL_IDENTITY_IN_USE' : 'PORTAL_IDENTITY_BUSY', binding ? { bindings: [binding] } : undefined);
                    assert.deepEqual(await rawBytes(), enrolledBytes);
                    assert.deepEqual(peer.counts.authentication, auth);
                    assert.deepEqual(nodeWrites(commands), []);
                    assert.ok(await dep.findOne({ _id: inserted.insertedId }, read));
                } finally { await dep.deleteOne({ _id: inserted.insertedId }, write); }
            }

            if (ui) {
                const { card, setup, probe, dialog, form, pin, was, now, requests, wait } = ui;
                const posts = () => requests.filter(r => r.path === identityPath && r.method === 'POST');
                card.dispatchEvent(new Event('c3:identity-refresh'));
                await wait(() => !card.hidden && !probe.disabled);
                assert.equal(setup.hidden, true);
                assert.equal(pin.querySelector('code').textContent, second.fingerprint);
                form.dispatchEvent(new Event('submit', { cancelable: true }));
                assert.deepEqual(posts(), []);
                probe.dispatchEvent(new Event('click'));
                await wait(() => dialog.open);
                assert.equal(was.textContent, second.fingerprint);
                assert.equal(now.textContent, third.fingerprint);
                assert.deepEqual(posts(), []);
                dialog.close('no');
                await wait(() => !probe.disabled);
                assert.deepEqual(posts(), []);
                assert.deepEqual(await rawBytes(), enrolledBytes);
                probe.dispatchEvent(new Event('click'));
                await wait(() => dialog.open);
                dialog.close('yes');
                await wait(() => !probe.disabled && pin.querySelector('code').textContent === third.fingerprint);
                assert.deepEqual(posts(), [{ path: identityPath, method: 'POST', body: replacement(second, third), tag, status: 200 }]);
            } else status(await fixture.post(replacement(second, third), tag), 200);
            assert.deepEqual(await raw(), { ...enrolled, ...identity(third), setupIdentityTrustSource: 'rotated' });
            const nextTag = await assertPinned(third);
            const setupAfterRotation = await setupRead();
            status(setupAfterRotation, 200);
            assert.equal(setupAfterRotation.body.pinnedFingerprint, third.fingerprint);
            assert.equal(setupAfterRotation.body.trustSource, undefined, 'do not label an explicitly rotated pin as initial trust');
            await peer.close();
            peer = await sshPeer(second, port);
            status(await fixture.post(replacement(third, second), nextTag), 200);
            await assertPinned(second);
            assert.deepEqual(await raw(), { ...enrolled, setupIdentityTrustSource: 'rotated' });
            assert.equal(await locks.countDocuments(), 0);
        }
    });

    await t.test('Rebuild Setup admits an explicit draft but refuses applied, tombstone and ambiguous alias rows before SSH', async () => {
        const { withNodeWrite } = require('../../services/rebuildRelayRoleGuard');
        const { connectSetupSSH, verifySetupIdentity, withSetupIdentity } = require('../../services/nodeSetupIdentity');
        const Link = db.collection('cascadelinks');
        await seed(second);
        const alias = await nodes.insertOne({ ip: address, type: 'hysteria', active: false }, write);
        const draft = { portalNode: alias.insertedId, bridgeNode: new Types.ObjectId(), status: 'pending', active: true, rebuildApplied: null };
        const inserted = await Link.insertOne(draft, write);
        const link = { _id: inserted.insertedId };
        const run = () => withNodeWrite(nodeId, (_options, node) => withSetupIdentity(node, async () => {
            await connectSetupSSH(node);
            await verifySetupIdentity(node);
        }), { fullSetup: true });
        try {
            const before = structuredClone(peer.counts);
            await run();
            assert.deepEqual(peer.counts.commands, [...before.commands, machineCommand]);
            const blocked = structuredClone(peer.counts);
            for (const row of [{ ...draft, rebuildApplied: { listener: alias.insertedId } }, { ...draft, rebuildDelete: true },
                { ...draft, rebuildApplied: undefined }, { ...draft, status: ['pending'] }]) {
                const replacement = Object.fromEntries(Object.entries(row).filter(([, value]) => value !== undefined));
                await Link.replaceOne(link, replacement, write);
                await assert.rejects(run(), { code: 'SETUP_IDENTITY_LINKED' });
                assert.deepEqual(peer.counts, blocked);
                assert.equal(await locks.countDocuments(), 0);
            }
        } finally {
            await Link.deleteOne(link, write);
            await nodes.deleteOne({ _id: alias.insertedId }, write);
        }
    });

    await t.test('Classic first pin uses the same Mongo node lock as a competing config writer', async () => {
        const { AsyncResource } = require('node:async_hooks');
        const { withClassicNodeConfigWrite } = require('../../services/classicNodeConfigWrite');
        const { connectSetupSSH, verifySetupIdentity, withSetupIdentity, readSetupIdentity } = require('../../services/nodeSetupIdentity');
        const { TEST_TOPOLOGY_EXECUTION_CONTEXT } = require('../../modules/relay-l2tp/domain/topologyExecutionContext');
        const Lock = require('../../modules/relay-l2tp/models/nodeOperationLockModel');
        const classicLocks = db.collection(Lock.collection.name);
        const competing = new AsyncResource('native-classic-config-writer');
        const env = { C3_REBUILD_ENABLED: 'false', PANEL_DOMAIN: TEST_TOPOLOGY_EXECUTION_CONTEXT.hostIdentity,
            L2TP_EXECUTION_ENABLED: 'true', L2TP_MIGRATIONS_ENABLED: 'true', TOPOLOGY_TEST_EXECUTION_ENABLED: 'true' };
        const prior = Object.fromEntries(Object.keys(env).map(name => [name, process.env[name]]));
        await seed();
        await update({ updatedAt: new Date() });
        const alias = await nodes.insertOne({ ip: address, type: 'hysteria', active: false }, write);
        Object.assign(process.env, env);
        try {
            const { cardTag } = await readSetupIdentity(nodeId);
            const node = await Node.findById(nodeId);
            const before = structuredClone(peer.counts);
            await withSetupIdentity(node, async () => {
                const active = await classicLocks.find({}).toArray();
                assert.deepEqual(active.map(row => String(row.node)).sort(), [nodeId, String(alias.insertedId)].sort());
                assert.ok(active.every(row => row.remoteUncertain === true));
                await assert.rejects(competing.runInAsyncScope(() => withClassicNodeConfigWrite({ nodeId: alias.insertedId,
                    kind: 'native-test-competitor' }, async () => assert.fail('competing config writer entered'))), {
                    code: 'NODE_OPERATION_LOCK_CONFLICT',
                });
                await connectSetupSSH(node);
                await verifySetupIdentity(node);
                assert.equal((await raw()).machineId, second.machineId);
                assert.equal((await raw()).setupIdentityTrustSource, 'tofu');
                assert.deepEqual((await classicLocks.find({}).toArray()).map(row => row.generation).sort(),
                    active.map(row => row.generation).sort());
                return { success: true }; // This fixture stops after the read-only identity gate.
            }, { tag: cardTag, approval: { trustSource: 'tofu' } });
            assert.deepEqual(peer.counts.commands, [...before.commands, machineCommand]);
            assert.equal(peer.counts.connections, before.connections + 1);
            assert.equal(await classicLocks.countDocuments(), 0);
            assert.equal(await locks.countDocuments(), 0);
        } finally {
            await nodes.deleteOne({ _id: alias.insertedId }, write);
            for (const [key, value] of Object.entries(prior)) {
                if (value === undefined) delete process.env[key]; else process.env[key] = value;
            }
            competing.emitDestroy();
        }
    });
});
