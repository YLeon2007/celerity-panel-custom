'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { EventEmitter } = require('node:events');
const { runInNewContext } = require('node:vm');
const { request } = require('node:http');
const { mkdtempSync, rmSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const express = require('express');
const session = require('express-session');
const { sign } = require('cookie-signature');
const { connection, Types } = require('mongoose');
const Node = require('../../models/hyNodeModel');
const Settings = require('../../models/settingsModel');
const Link = require('../../models/cascadeLinkModel');
const cache = require('../../services/cacheService');
const { i18nMiddleware } = require('../../middleware/i18n');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { makeLocks, nodeLockVerifier } = require('../../services/rebuildLocks');
const sharedProbe = require('../../services/rebuildRelayIdentityProbe');
const { createRelayIdentityProbe } = sharedProbe;
const crypto = require('../../services/cryptoService');
require('../../services/sshPoolService').cleanupTimer.unref();

const id = 'a'.repeat(24);
const path = `/panel/nodes/${id}/portal-identity`;
const host = 'fixture.invalid';
const origin = `http://${host}`;
const sessionSecret = 'portal-identity-session-fixture';
const cookie = `connect.sid=${encodeURIComponent(`s:${sign('identity', sessionSecret)}`)}`;
const admin = { authenticated: true, adminUsername: 'fixture', cookie: { path: '/' } };
const csrf = issuePanelCsrfToken({ session: admin });
const machineId = '0123456789abcdef'.repeat(2);
const marker = 'fixture-sensitive-diagnostic-and-credential';
const key = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.alloc(32, 5)]);
const changedKey = Buffer.concat([key, Buffer.from([1])]);
const fingerprint = blob => 'SHA256:' + createHash('sha256').update(blob).digest('base64').slice(0, -1);
const hexPin = createHash('sha256').update(key).digest('hex');
const owner = () => assert.ok(nodeLockVerifier(id)(), 'take the stock per-node lease inside the singleton');

async function fixture(t, action) {
    const enabled = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (enabled === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = enabled;
    });
    let lock;
    const f = { row: { _id: new Types.ObjectId(id), type: 'xray', active: true, cascadeRole: 'portal',
        ip: '192.0.2.30', ssh: { port: 2222, username: 'ops', password: crypto.encrypt(marker) } },
    events: [], reads: 0, writes: 0 };
    const held = () => { owner(); assert.equal(lock?.allowStaleUnlock, false); };
    const store = {
        async insertOne(row) {
            if (lock) throw Object.assign(new Error(marker), { code: 11000 });
            lock = row;
            return { acknowledged: true };
        },
        async findOne(filter) {
            if (!lock || (filter.token && filter.token !== lock.token) || filter.healthOnly) return null;
            return lock;
        },
        async deleteMany({ token }) {
            assert.equal(token, lock.token);
            lock = undefined;
            if (f.lostRelease) throw new Error(marker);
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const get = (row, path) => path.split('.').reduce((value, field) => value?.[field], row);
    const project = (row, fields) => {
        const result = {};
        for (const field of Object.keys(fields)) {
            const v = get(row, field);
            if (v === undefined) continue;
            if (field.startsWith('ssh.')) (result.ssh ??= {})[field.slice(4)] = v;
            else result[field] = v;
        }
        return result;
    };
    const nodes = {
        async findOne({ _id }, options) {
            f.reads++;
            assert.equal(String(_id), id);
            assert.equal(options.readConcern.level, 'majority');
            if (options.projection['ssh.password']) held();
            return f.row && project(f.row, { _id: 1, ...options.projection });
        },
        async updateOne(filter, { $set }, options) {
            held();
            f.writes++;
            assert.equal(options.writeConcern.w, 'majority');
            assert.deepEqual($set, { machineId, sshHostKeySha256: hexPin });
            f.beforeCas?.();
            assert.equal(String(filter._id), id);
            const predicates = new Map(filter.$expr.$and.map(({ $eq: [lhs, rhs] }) => (
                typeof lhs === 'string' ? [lhs.slice(1), rhs.$literal] : [lhs.$type.slice(1), undefined])));
            for (const field of ['ip', 'ssh.port', 'ssh.username', 'ssh.password', 'ssh.privateKey', 'cascadeRole', 'role',
                'type', 'active', 'useCustomConfig', 'machineId', 'sshHostKeySha256', 'ssh.machineId', 'ssh.hostKeySha256']) {
                assert.equal(predicates.has(field), true, field);
            }
            if ([...predicates].some(([field, value]) => get(f.row, field) !== value)) {
                return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            }
            Object.assign(f.row, $set);
            if (f.lostWrite) throw new Error(marker);
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    };
    const collection = connection.collection;
    t.mock.method(connection, 'collection', function (name, ...args) {
        if (name === 'c3_rebuild_locks') return store;
        if (name === Node.collection.name) return nodes;
        if (name === require('../../services/rebuildRelayDirectory').collectionName) return { findOne: async () => { held(); return null; } };
        return collection.call(this, name, ...args);
    });
    f.contender = fn => makeLocks(store).run(fn);
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed: true } }));
    t.mock.method(cache, 'getGroups', async () => []);
    const query = value => ({ select() { return this; }, populate() { return this; }, sort() { return this; }, lean() { return this; },
        then(resolve, reject) { return Promise.resolve(value).then(resolve, reject); } });
    t.mock.method(Node, 'findById', () => query(f.row && Node.hydrate({ name: 'Fixture', ...f.row })));
    t.mock.method(Node, 'find', () => query([]));
    t.mock.method(Link, 'find', () => query([]));
    t.mock.method(sharedProbe, 'createRelayIdentityProbe', () => {
        let stage = 0;
        return createRelayIdentityProbe({
            timeoutMs: 1000,
            createSocket() {
                const socket = new EventEmitter();
                socket.connect = endpoint => { held(); f.events.push(['connect', endpoint]); };
                socket.destroy = () => { f.events.push(['close']); };
                return socket;
            },
            Client: class extends EventEmitter {
                connect(config) {
                    this.stage = ++stage;
                    assert.equal(config.username, 'ops');
                    assert.equal(Object.hasOwn(config, 'password'), false);
                    assert.equal(Object.hasOwn(config, 'privateKey'), false);
                    const blob = this.stage === 2 && f.changedKey ? changedKey : key;
                    const accepted = config.hostVerifier(blob);
                    f.events.push(['key', accepted]);
                    f.afterProbe?.(this.stage);
                    if (!accepted) { assert.equal(config.authHandler(), false); return; }
                    if (!f.noHandshake) this.emit('handshake');
                    const auth = config.authHandler();
                    if (f.noHandshake) { assert.equal(auth, false); return; }
                    f.events.push(['auth', auth.type]);
                    assert.deepEqual(auth, f.auth ?? { type: 'password', username: 'ops', password: marker });
                    this.emit('ready');
                }
                exec(command, reply) {
                    assert.equal(this.stage, 2);
                    assert.equal(command, '/usr/bin/head -c 34 /etc/machine-id');
                    f.events.push(['exec']);
                    const stream = new EventEmitter();
                    stream.stderr = new EventEmitter();
                    stream.destroy = stream.stderr.destroy = () => {};
                    stream.end = (...args) => assert.deepEqual(args, []);
                    reply(null, stream);
                    stream.emit('data', Buffer.from(f.machine ?? `${machineId}\n`));
                    stream.stderr.emit('end');
                    stream.emit('close', 0);
                }
            },
        });
    });
    const app = express();
    app.set('views', join(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(express.json(), express.urlencoded({ extended: true }));
    const sessions = new session.MemoryStore();
    sessions.set('identity', admin);
    app.use(session({ store: sessions, secret: sessionSecret, resave: false, saveUninitialized: false }));
    app.use(i18nMiddleware, (_req, res, next) => { res.locals.c3Rebuild = process.env.C3_REBUILD_ENABLED === 'true'; next(); });
    const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const start = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
    const end = entry.indexOf("app.set('view engine'", start);
    assert.ok(start > 0 && end > start);
    new Function('app', entry.slice(start, end))(app);
    app.use('/panel', require('../panel').createPanelRouter());
    const dir = mkdtempSync(join(tmpdir(), 'portal-id-'));
    const socketPath = join(dir, 'http');
    const server = await new Promise((resolve, reject) => {
        const listener = app.listen(socketPath, () => resolve(listener));
        listener.once('error', reject);
    });
    f.call = ({ method = 'GET', url = path, headers, body } = {}) => new Promise((resolve, reject) => {
        if (body !== undefined && typeof body !== 'string') body = JSON.stringify(body);
        const req = request({ socketPath, path: url, method, agent: false,
            headers: { host, origin, cookie, 'x-csrf-token': csrf, ...(body === undefined ? {} : {
                'content-type': 'application/json', 'content-length': Buffer.byteLength(body),
            }), ...headers } }, res => {
            let data = '';
            res.setEncoding('utf8').on('data', part => { data += part; });
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers,
                body: res.headers['content-type']?.includes('application/json') ? JSON.parse(data) : data }));
        });
        req.on('error', reject);
        req.end(body);
    });
    f.confirm = async (value = fingerprint(key), headers, body = { sshHostKeySha256: value }) => {
        const status = await f.call();
        return f.call({ method: 'POST', body, headers: { 'if-match': status.body.endpointTag, ...headers } });
    };
    try { await action(f); }
    finally {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true });
    }
}

const error = (reply, status, code) => {
    assert.equal(reply.status, status);
    assert.deepEqual(reply.body, { error: { code } });
    assert.equal(reply.headers['cache-control'], 'no-store');
    assert.ok(!JSON.stringify(reply.body).includes(marker));
};

test('stock panel accepts an independently supplied OpenSSH fingerprint and reads back the two top-level fields', t => fixture(t, async f => {
    const initial = await f.call();
    assert.equal(initial.status, 200);
    assert.deepEqual(initial.body, { nodeId: id, status: 'unbound', endpoint: { host: '192.0.2.30', port: 2222, username: 'ops' },
        endpointTag: initial.body.endpointTag });
    assert.match(initial.body.endpointTag, /^"[a-f0-9]{64}"$/);
    assert.equal(f.events.length, 0);
    const response = await f.confirm();
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { nodeId: id, status: 'pinned' });
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.deepEqual(f.events.map(([event]) => event), ['connect', 'close', 'key', 'connect', 'key', 'auth', 'exec', 'close']);
    assert.deepEqual(f.events.filter(([e]) => e === 'connect').map(([, endpoint]) => endpoint), [
        { host: '192.0.2.30', port: 2222 }, { host: '192.0.2.30', port: 2222 },
    ]);
    assert.deepEqual(require('../../services/rebuildMainAuthority').mainCardIdentity(f.row), { machineId, sshHostKeySha256: hexPin });
    const card = Node.hydrate(f.row);
    for (const json of [card.toObject(), card.toJSON(), require('../../utils/vlessEncryption').redactNode(card)]) {
        assert.equal(Object.hasOwn(json, 'machineId'), false);
        assert.equal(Object.hasOwn(json, 'sshHostKeySha256'), false);
    }
    assert.deepEqual((await f.call()).body, { ...initial.body, status: 'pinned', pinnedFingerprint: fingerprint(key) });
    assert.equal(f.writes, 1);
    assert.equal(Node.schema.path('machineId').options.default, undefined);
    assert.equal(Node.schema.path('sshHostKeySha256').options.default, undefined);
    const validation = new Node({ ip: f.row.ip, name: 'fixture', machineId: machineId + '\n', sshHostKeySha256: '123' }).validateSync();
    assert.deepEqual(Object.keys(validation.errors).sort(), ['machineId', 'sshHostKeySha256']);
}));

test('wrong fingerprint and a key change between sessions disclose no key and send no credentials', t => fixture(t, async f => {
    error(await f.confirm(fingerprint(changedKey)), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
    assert.equal(f.events.filter(([x]) => x === 'connect').length, 1);
    f.events.length = 0;
    f.changedKey = true;
    error(await f.confirm(), 409, 'PORTAL_IDENTITY_KEY_MISMATCH');
    assert.deepEqual(f.events.map(([event]) => event), ['connect', 'close', 'key', 'connect', 'close', 'key']);
    assert.equal(f.writes, 0);
}));

test('competing writer prevents even discovery and leaves the original owner in place', t => fixture(t, async f => {
    await f.contender(async verify => {
        error(await f.confirm(), 409, 'REBUILD_BUSY');
        await verify();
        assert.deepEqual(f.events, []);
        assert.equal(f.writes, 0);
    });
}));

test('full, partial and legacy pins are never overwritten', t => fixture(t, async f => {
    f.row.machineId = machineId;
    error(await f.confirm(), 409, 'PORTAL_IDENTITY_ALREADY_SET');
    assert.deepEqual(f.events, []);
    f.row.sshHostKeySha256 = hexPin;
    error(await f.confirm(fingerprint(changedKey)), 409, 'PORTAL_IDENTITY_ALREADY_SET');
    assert.deepEqual(f.events.map(([event]) => event), ['connect', 'close', 'key']);
    assert.equal(f.row.machineId, machineId);
    assert.equal(f.row.sshHostKeySha256, hexPin);
    f.events.length = 0;
    delete f.row.machineId;
    delete f.row.sshHostKeySha256;
    f.row.ssh.hostKeySha256 = hexPin;
    error(await f.confirm(), 409, 'PORTAL_IDENTITY_ALREADY_SET');
    assert.deepEqual(f.events, []);
    assert.equal(f.writes, 0);
}));

test('stock authentication and CSRF reject before any probe or persistence', t => fixture(t, async f => {
    assert.equal((await f.confirm(undefined, { cookie: '' })).status, 302);
    assert.equal((await f.confirm(undefined, { 'x-csrf-token': 'bad' })).status, 403);
    assert.equal((await f.confirm(undefined, { origin: 'https://elsewhere.invalid' })).status, 403);
    assert.equal((await f.confirm(undefined, { 'content-type': 'application/x-www-form-urlencoded' }, 'sshHostKeySha256=x')).status, 400);
    error(await f.confirm(undefined, {}, { machineId, sshHostKeySha256: fingerprint(key) }), 400, 'PORTAL_IDENTITY_INVALID');
    error(await f.confirm(`${fingerprint(key)}=`), 400, 'PORTAL_IDENTITY_INVALID');
    error(await f.confirm(hexPin), 400, 'PORTAL_IDENTITY_INVALID');
    assert.deepEqual(f.events, []);
}));

test('stale view, pre-authentication drift and last-moment credential drift are fenced', t => fixture(t, async f => {
    const initial = await f.call();
    const confirmFromInitial = () => f.call({ method: 'POST', headers: { 'if-match': initial.body.endpointTag },
        body: { sshHostKeySha256: fingerprint(key) } });
    for (const [target, field, value] of [[f.row, 'ip', '192.0.2.31'], [f.row.ssh, 'port', 2223], [f.row.ssh, 'username', 'other']]) {
        const saved = target[field];
        target[field] = value;
        error(await confirmFromInitial(), 412, 'PORTAL_IDENTITY_ENDPOINT_CHANGED');
        target[field] = saved;
    }
    assert.deepEqual(f.events, []);
    f.afterProbe = () => { f.row.ssh.port++; };
    error(await f.confirm(), 412, 'PORTAL_IDENTITY_ENDPOINT_CHANGED');
    assert.ok(!f.events.some(([event]) => event === 'auth'));
    f.afterProbe = null;
    f.row.ssh.port = 2222;
    f.beforeCas = () => { f.row.ssh.password = 'replaced'; };
    error(await f.confirm(), 412, 'PORTAL_IDENTITY_ENDPOINT_CHANGED');
    assert.equal(f.row.machineId, undefined);
}));

test('failed KEX and malformed machine output are sanitized and cannot persist', t => fixture(t, async f => {
    f.noHandshake = true;
    const a = await f.confirm();
    assert.equal(a.status, 503);
    assert.deepEqual(a.body, { error: 'Internal Server Error' });
    assert.ok(!f.events.some(([event]) => event === 'auth'));
    f.noHandshake = false;
    f.machine = `${machineId}\nX`;
    const b = await f.confirm();
    assert.equal(b.status, 503);
    assert.equal(f.writes, 0);
}));

test('after a lost write acknowledgement GET reconciles the pin and a second POST cannot dispatch', t => fixture(t, async f => {
    f.lostWrite = true;
    const result = await f.confirm();
    assert.equal(result.status, 503);
    assert.deepEqual(result.body, { error: 'Internal Server Error' });
    assert.equal((await f.call()).body.status, 'pinned');
    error(await f.confirm(), 409, 'PORTAL_IDENTITY_ALREADY_SET');
    assert.equal(f.writes, 1);
}));

test('reads and confirmation refuse cards outside the managed Rebuild Xray roles', t => fixture(t, async f => {
    const tag = (await f.call()).body.endpointTag;
    const confirm = () => f.call({ method: 'POST', headers: { 'if-match': tag }, body: { sshHostKeySha256: fingerprint(key) } });
    for (const [key, value] of [['type', 'virtual'], ['cascadeRole', 'ordinary'], ['role', 'relay'], ['active', false], ['useCustomConfig', true]]) {
        const saved = f.row[key];
        f.row[key] = value;
        error(await f.call(), 404, 'PORTAL_IDENTITY_INELIGIBLE');
        error(await confirm(), 404, 'PORTAL_IDENTITY_INELIGIBLE');
        f.row[key] = saved;
    }
    const enabled = process.env.C3_REBUILD_ENABLED;
    try {
        process.env.C3_REBUILD_ENABLED = 'false';
        error(await f.call(), 404, 'PORTAL_IDENTITY_DISABLED');
        error(await confirm(), 404, 'PORTAL_IDENTITY_DISABLED');
    } finally { process.env.C3_REBUILD_ENABLED = enabled; }
    assert.deepEqual(f.events, []);
    assert.equal(f.writes, 0);
}));

for (const role of ['bridge', 'relay']) {
    test(`the ${role} card can pin an SSH identity without granting a relay effect`, t => fixture(t, async f => {
        f.row.cascadeRole = role;
        assert.equal((await f.call()).body.status, 'unbound');
        const result = await f.confirm();
        assert.equal(result.status, 200);
        assert.equal((await f.call()).body.status, 'pinned');
        assert.equal(f.row.cascadeRole, role);
        assert.equal(f.writes, 1);
    }));
}

test('rendered card ships the localized isolated form and reads back via the real route after a lost POST reply',
    { timeout: 10_000 }, t => fixture(t, async f => {
    const page = await f.call({ url: `/panel/nodes/${id}?lang=ru` });
    assert.equal(page.status, 200);
    const source = page.body.match(/<script src="(\/js\/rebuild-portal-identity\.js)\?v=[^"<>]+" defer>/)?.[1];
    assert.ok(source);
    const section = page.body.match(/<section[^>]*data-portal-identity[^>]*>[\s\S]*?<\/section>/)?.[0];
    assert.ok(section && page.body.indexOf(section) < page.body.indexOf('<form id="nodeForm"'));
    assert.match(section, /Закрепить идентичность узла/);
    assert.doesNotMatch(section, /\bname=|fixture-sensitive/);
    const messages = JSON.parse(section.match(/data-messages="([^"]+)"/)[1].replace(/&#34;/g, '"').replace(/&amp;/g, '&'));
    const query = (elements, extra = {}) => ({ ...extra, querySelector(selector) {
        assert.ok(selector in elements, selector);
        return elements[selector];
    } });
    const el = (hidden = false) => ({ hidden, textContent: '', handlers: new Map(),
        addEventListener(type, listener) { this.handlers.set(type, listener); } });
    const status = el(), input = el(), button = el(), recheckButton = el(), code = el();
    const form = query({ input, '[data-identity-help]': el(), 'button[type="submit"]': button }, el(true));
    const recheck = query({ button: recheckButton }, el(true));
    const endpoint = query({ code }, el(true));
    const card = query({ '[data-identity-status]': status, '[data-identity-endpoint]': endpoint,
        '[data-identity-confirm]': form, '[data-identity-recheck]': recheck, '[data-identity-probe]': el(),
        '[data-identity-pinned]': query({ code: el() }, el(true)), '[data-identity-observed]': query({ code: el() }, el(true)),
        '[data-identity-rotation]': el() }, { ...el(), dataset: {
        nodeId: section.match(/data-node-id="([^"]+)"/)[1], csrf: section.match(/data-csrf="([^"]+)"/)[1],
        messages: JSON.stringify(messages),
    } });
    const requests = [];
    let resolveStarted;
    const started = new Promise(resolve => { resolveStarted = resolve; });
    let resolveReadback;
    const readback = new Promise(resolve => { resolveReadback = resolve; });
    runInNewContext(readFileSync(join(__dirname, '../../../public', source), 'utf8'), {
        document: { ...query({ '[data-portal-identity]': card }), getElementById: () => null },
        async fetch(url, options) {
            assert.equal(url, path);
            assert.equal(options.cache, 'no-store');
            assert.equal(options.redirect, 'error');
            requests.push(options.method);
            if (options.method === 'POST') {
                assert.equal(options.headers['X-CSRF-Token'], csrf);
                assert.match(options.headers['If-Match'], /^"[a-f0-9]{64}"$/);
                assert.deepEqual(JSON.parse(options.body), { sshHostKeySha256: fingerprint(key) });
            }
            const result = await f.call({ url, ...options });
            if (options.method === 'POST') {
                assert.equal(result.status, 200);
                throw new Error('fixture dropped POST reply after commit');
            }
            if (requests.length === 1) resolveStarted();
            else resolveReadback();
            return { ok: result.status === 200, status: result.status, json: async () => result.body };
        },
    });
    await started;
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(form.hidden, false);
    assert.equal(code.textContent, 'ops@192.0.2.30:2222');
    assert.equal(status.textContent, messages.unbound);
    const submit = () => form.handlers.get('submit')({ preventDefault() {} });
    input.value = fingerprint(key);
    await Promise.all([submit(), submit()]);
    await readback;
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(requests, ['GET', 'POST', 'GET']);
    assert.equal(status.textContent, messages.pinned);
    assert.equal(recheck.hidden, true);
    assert.equal(input.value, '');
    assert.equal(f.writes, 1);
    const fresh = await f.call({ url: `/panel/nodes/${id}?lang=ru` });
    assert.equal(fresh.status, 200);
    assert.doesNotMatch(fresh.body, new RegExp(`${hexPin}|${machineId}`));
}));
