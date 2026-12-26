'use strict';

const assert = require('node:assert/strict');
const { once, EventEmitter } = require('node:events');
const { readFileSync } = require('node:fs');
const Module = require('node:module');
const test = require('node:test');
const express = require('express');
const session = require('express-session');
const RedisStore = require('connect-redis').default;
const bcrypt = require('bcryptjs');
const { WebSocket } = require('ws');

const root = require('node:path').resolve(__dirname, '..');
const source = path => readFileSync(root + '/' + path, 'utf8');
const adminId = '5f0000000000000000000001';
const otherId = '5f0000000000000000000002';
const secret = 'session-tests-only';
const password = 'synthetic-password';
const hash = bcrypt.hashSync(password, 4);
const quiet = { info() {}, warn() {}, error() {} };
const valid = { authenticated: true, adminId, adminUsername: 'owner', authVersion: 0 };
const stored = fn => ({ then(a,b) { return Promise.resolve().then(fn).then(a,b); }, collation() { return this; }, select() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; }, setOptions() { return this; }, lean() { return this; }, exec() { return Promise.resolve().then(fn); } });

function compileSlice(path, start, end, injections, suffix = '') {
    const text = source(path);
    const first = text.indexOf(start);
    const last = text.indexOf(end, first);
    assert.ok(first !== -1 && last > first, `Slice not found in ${path}`);
    return new Function('require', ...Object.keys(injections), text.slice(first, last) + '\n' + suffix)(
        Module.createRequire(root + '/' + path), ...Object.values(injections));
}

function fixtures(t, { sessionsReady = true } = {}) {
    for (const f of ['src/services/panelAdminSessions', 'src/routes/panel/auth', 'src/routes/panel/helpers', 'src/routes/panel/setupOperationEvents']) {
        try { delete require.cache[require.resolve(root + '/' + f)]; } catch (error) { if (error.code !== 'MODULE_NOT_FOUND') throw error; }
    }
    let admin = { _id: adminId, username: 'owner', passwordHash: hash, twoFactor: { enabled: true, secretEncrypted: 'fixture-totp' } };
    let unavailable = false, loseWriteAck = false;
    let gate, lookupGate, usernameGate, credentialWrites = 0;
    const writes = [];
    const additionalAdmins = new Map();
    const fresh = () => { if (unavailable) throw new Error('fixture unavailable'); return admin && structuredClone(admin); };
    const model = {
        base: require('mongoose'),
        findById: id => stored(async () => {
            const primary = fresh();
            const row = String(id) === String(primary?._id) ? primary : structuredClone(additionalAdmins.get(String(id)));
            await lookupGate?.();
            return row || null;
        }),
        findOne: filter => stored(async () => {
            const row = fresh();
            await usernameGate?.();
            return row?.username === filter.username
                && (!filter.authVersion || !Object.hasOwn(row, 'authVersion')) ? row : null;
        }),
        hasAdmin: async () => !!fresh(),
        verifyPassword: async (username, pw) => fresh()?.username === username && pw === password ? fresh() : null,
        recordSuccessfulLogin: async () => fresh(),
        recordSuccessfulLoginById: async () => fresh(),
        countDocuments: () => stored(() => admin ? 1 : 0),
        createAdmin: async (username, pw) => { await new Promise(r => setImmediate(r)); return model.createAdminWithHash(username, bcrypt.hashSync(pw, 4)); },
        createAdminWithHash: async (username, passwordHash, options) => {
            await new Promise(r => setImmediate(r));
            admin = { _id: adminId, username, passwordHash, authVersion: 0, twoFactor: options?.twoFactor ?? { enabled: false } };
            writes.push(username);
            return fresh();
        },
        updateOne: async (filter, update) => {
            credentialWrites++;
            assert.equal(String(filter._id), admin?._id);
            assert.equal(filter.username, admin?.username);
            assert.equal(filter.passwordHash, admin?.passwordHash);
            assert.equal(filter.authVersion?.$exists === false ? undefined : filter.authVersion, admin.authVersion);
            assert.equal(filter['twoFactor.enabled'], admin.twoFactor.enabled);
            assert.equal(filter['twoFactor.secretEncrypted']?.$eq ?? filter['twoFactor.secretEncrypted'], admin.twoFactor.secretEncrypted);
            admin = { ...admin, ...update.$set };
            if (loseWriteAck) throw new Error('fixture unknown write');
            return { acknowledged: true, modifiedCount: 1, matchedCount: 1 };
        },
        async changePassword(_username, next) { admin.passwordHash = await bcrypt.hash(next, 4); },
    };
    const totp = { decryptSecret: value => value, generateSecret: () => 'setup-secret', encryptSecret: value => value,
        verifyToken: async () => { await gate?.(); return true; } };
    const apiLogger = { ...quiet, logEmitter: new EventEmitter(), getRecentLogs: () => ['fixture-history'] };
    const app = express();
    const listener = require('node:http').createServer(app);
    app.use(express.json());
    const rows = new Map();
    let store, generations = 0, sessionWrites = 0, readFails = false, writeFails = false, loseSessionWrite = false;
    const redis = {
        status: 'ready',
        async get(key) { if (readFails) throw new Error('fixture Redis read failure'); return rows.get(key); },
        async set(key, value) {
            if (writeFails) throw new Error('fixture Redis write failure');
            sessionWrites++;
            if (!loseSessionWrite) rows.set(key, value);
        },
        async del(keys) { keys.forEach(key => rows.delete(key)); },
        async expire() {},
        async *scanIterator() { yield* [...rows.keys()]; },
    };
    app.use((req, res, next) => { res.render = (view, body) => res.json({ view, ...body }); next(); });
    const original = Module._load;
    Module._load = function(id, owner, ...rest) {
        if (owner?.filename.startsWith(root + '/')) {
            if (id.endsWith('/adminModel')) return model;
            if (id.endsWith('/totpService')) return totp;
            if (id.endsWith('/sshTerminal') || id.endsWith('/broadcastTerminal')) return {};
            if (id.endsWith('/utils/logger')) return apiLogger;
            // Helpers import unrelated side-effectful services (including Redis).
            if (id === 'multer') return () => ({ single: () => (_req, _res, next) => next() });
            if (id.endsWith('/classicSettings')) return null;
            if (id.endsWith('/config')) return {};
            if (id.endsWith('/package.json')) return { version: '1.6.100' };
            if (owner.filename.endsWith('/src/routes/panel/helpers.js') && id.startsWith('../../') && !id.endsWith('/panelAdminSessions')) return {};
        }
        return original.call(this, id, owner, ...rest);
    };
    let setupWs, auth, events, panelSessions, rollback, startSessions;
    try {
        panelSessions = require(root + '/src/services/panelAdminSessions');
        rollback = require(root + '/src/services/panelSessionRollback');
        const ingress = compileSlice('index.js', 'let sessionMiddleware = null;', 'app.use(cookieParser());',
            { app, session, config: { SESSION_SECRET: secret }, buildSessionCookieOptions: () => ({}), cacheService: { redis },
                panelAdminSessions: panelSessions, panelSessionSerializer: rollback.panelSessionSerializer,
                RedisStore: class extends RedisStore { constructor(options) { super(options); store = this; } } },
            'return { initSessionMiddleware, getMiddleware: () => sessionMiddleware };');
        startSessions = () => {
            ingress.initSessionMiddleware();
            const rawGenerate = store.generate;
            store.generate = req => { generations++; return rawGenerate.call(store, req); };
        };
        if (sessionsReady) startSessions();
        app.post('/fixture', (req, res) => { req.session.fixture = true; res.json({ sid: req.sessionID }); });
        compileSlice('index.js', "const Admin = require('./src/models/adminModel');", 'async function reloadSettings()',
            { app, logger: apiLogger, panelAdminSessions: panelSessions });
        const apiAuthFile = root + '/src/middleware/auth.js';
        const apiAuthModule = new Module(apiAuthFile);
        apiAuthModule.require = name => ({
            '../utils/logger': apiLogger,
            '../services/cacheService': { checkApiKeyRateLimit: async () => ({ allowed: true, limit: 2, count: 1 }) },
            '../models/apiKeyModel': { findByKey: async key => key === 'fixture-key' ? { _id: otherId, scopes: ['fixture:read'] } : null,
                findByIdAndUpdate: async () => {} },
        })[name];
        apiAuthModule._compile(source('src/middleware/auth.js'), apiAuthFile);
        const apiAuth = apiAuthModule.exports;
        app.get('/fixture-api', apiAuth, apiAuth.requireScope('fixture:read'), (req, res) => {
            res.json({ auth: req.apiKey ? 'api-key' : 'session' });
        });
        setupWs = compileSlice('index.js', 'function setupWebSocketServer(server)', 'function setupCronJobs()',
            { sessionMiddleware: (...args) => ingress.getMiddleware()(...args), WebSocketServer: require('ws').WebSocketServer,
                logger: apiLogger, panelAdminSessions: panelSessions }, 'return setupWebSocketServer;');
        setupWs(listener);
        auth = require(root + '/src/routes/panel/auth');
        events = require(root + '/src/routes/panel/setupOperationEvents');
    } finally { Module._load = original; }
    app.get('/early', (req, res) => res.status(req.session?.authenticated ? 200 : 401).end());
    app.get('/binding', (req, res) => res.json({ sid: req.sessionID, id: req.session?.adminId, version: req.session?.authVersion }));
    app.use('/panel', auth);
    const { requirePanelCsrf } = require(root + '/src/routes/panel/csrf');
    const { redirectSettingsSecurity } = require(root + '/src/routes/panel/helpers');
    const settings = express.Router();
    compileSlice('src/routes/panel/settings.js', '// POST /settings/password - Change password', '// POST /settings/totp/start',
        { router: settings, rateLimit: require('express-rate-limit'), requirePanelCsrf, panelAdminSessions: panelSessions, Admin: model,
            bcrypt: { compare: bcrypt.compare, hash: v => bcrypt.hash(v, 4) }, logger: apiLogger, redirectSettingsSecurity,
            renderSettings: (_req, res, locals) => res.render('settings', locals) });
    app.use('/panel', settings);
    listener.listen(0, '127.0.0.1');
    t.after(() => { listener.closeAllConnections(); return new Promise(resolve => listener.close(resolve)); });
    const ready = once(listener, 'listening');
    async function request(path, { body, cookie, headers = {}, method = body === undefined ? 'GET' : 'POST' } = {}) {
        await ready;
        return fetch(`http://127.0.0.1:${listener.address().port}${path}`, {
            method, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual',
            headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }), ...headers }, signal: AbortSignal.timeout(1800),
        });
    }
    async function seed(data = valid) {
        const r = await request('/fixture', { body: {} });
        const { sid } = await r.json();
        const { cookie: savedCookie } = JSON.parse(rows.get(`sess:${sid}`));
        rows.set(`sess:${sid}`, JSON.stringify({ cookie: savedCookie, ...data }));
        return { cookie: cookie(r), sid };
    }
    return { app, listener, ready, request, seed, get store() { return store; }, writes, events, panelSessions, apiLogger, rollback,
        startSessions, generations: () => generations, sessionWrites: () => sessionWrites, credentialWrites: () => credentialWrites,
        redisStatus(next) { redis.status = next; },
        readFails(next = true) { readFails = next; }, writeFails() { writeFails = true; },
        loseSessionWrite() { loseSessionWrite = true; },
        current: fresh, change(next) { admin = next; }, fail() { unavailable = true; }, pauseTotp(p) { gate = p; },
        addAdmin(row) { additionalAdmins.set(row._id, row); },
        pauseLookup(p) { lookupGate = p; }, pauseNameLookup(p) { usernameGate = p; },
        loseWriteAck() { loseWriteAck = true; } };
}
function cookie(r) { return r.headers.get('set-cookie')?.split(';', 1)[0]; }
const body = { username: 'owner', password };
const legacy = { authenticated: true, adminUsername: 'owner' };
const getStored = (f, sid) => f.panelSessions.getStoredSession(f.store, sid);
const putStored = (f, sid, row) => new Promise((resolve, reject) => f.store.set(sid, row, error => error ? reject(error) : resolve()));
const destroyStored = (f, sid) => new Promise((resolve, reject) => f.store.destroy(sid, error => error ? reject(error) : resolve()));
const probe = (f, identity) => f.request('/panel/settings/update-status',
    { ...identity, method: 'HEAD', headers: { 'X-Panel-Update-Session': '1' } });

test('parallel old-cookie HTTP requests both persist the same SID and preserve saved settings', async t => {
    const f = fixtures(t);
    const old = await f.seed({ authenticated: true, adminUsername: 'owner', language: 'ru', panelCsrfToken: 'old-token' });
    const [a, b] = await Promise.all([f.request('/binding', old), f.request('/binding', old)]);
    const expected = { sid: old.sid, id: adminId, version: 0 };
    assert.deepEqual(await a.json(), expected);
    assert.deepEqual(await b.json(), expected);
    const row = await new Promise((resolve, reject) => f.store.get(old.sid, (error, value) => error ? reject(error) : resolve(value)));
    assert.equal(row.adminId, adminId);
    assert.equal(row.authVersion, 0);
    assert.equal(row.language, 'ru');
    assert.equal(row.panelCsrfToken, 'old-token');
});

test('common HTTP gate refuses stale saves, replaced username and unavailable admin reads', async t => {
    const f = fixtures(t);
    const bound = await f.seed();
    assert.equal((await f.request('/early', bound)).status, 200, 'missing DB version means zero');
    const stale = await new Promise((resolve, reject) => f.store.get(bound.sid, (err, value) => err ? reject(err) : resolve(value)));
    f.change({ ...f.current(), authVersion: 1 });
    await assert.rejects(putStored(f, bound.sid, stale), /Panel session write refused/);
    assert.equal((await f.request('/early', bound)).status, 401, 'late save must not restore permissions');
    f.change({ ...f.current(), _id: otherId, authVersion: 0 });
    assert.equal((await f.request('/early', bound)).status, 401, 'new row with same username is unrelated');
    f.change({ ...f.current(), _id: adminId });
    f.fail();
    assert.equal((await f.request('/early', bound)).status, 401, 'Mongo unavailability cannot grant access');
});

test('legacy HTTP refuses missing, recreated, versioned and partial identities without saving', async t => {
    const f = fixtures(t);
    const initial = f.current();
    const old = await f.seed(legacy);
    const partial = await Promise.all([{ ...legacy, adminId }, { ...legacy, authVersion: 0 },
        { ...legacy, adminId: null, authVersion: null }, { ...legacy, adminUsername: 'Owner' }].map(row => f.seed(row)));
    const writes = f.sessionWrites();
    for (const row of partial) assert.equal((await f.request('/early', row)).status, 401);
    for (const admin of [null, { ...initial, authVersion: 0 }, { ...initial, authVersion: null },
        { ...initial, authVersion: 1 }, { ...initial, _id: otherId, authVersion: 0 }]) {
        f.change(admin);
        assert.equal((await f.request('/early', old)).status, 401);
    }
    f.change(initial);
    f.fail();
    assert.equal((await f.request('/early', old)).status, 401);
    assert.equal(f.sessionWrites(), writes);
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
});

test('legacy admission checks actual version absence again on the ID read', async t => {
    const f = fixtures(t);
    const old = await f.seed(legacy);
    let entered, release;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    f.pauseNameLookup(() => { entered(); return held; });
    const request = f.request('/early', old);
    await Promise.race([started, request.then(() => assert.fail('exact username read not reached'))]);
    f.change({ ...f.current(), authVersion: 0 });
    release();
    assert.equal((await request).status, 401);
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
});

test('legacy admission held at the write edge cannot outlive a password reset', async t => {
    const f = fixtures(t);
    const old = await f.seed(legacy);
    let entered, release, reads = 0;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    f.pauseLookup(() => { if (++reads === 2) { entered(); return held; } });
    const request = f.request('/early', old);
    await Promise.race([started, request.then(() => assert.fail('write-edge ID read not reached'))]);
    f.change({ ...f.current(), authVersion: 1 });
    f.panelSessions.revokeAdmin(adminId);
    release();
    assert.equal((await request).status, 401);
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
});

test('legacy authentication is not granted when its same-SID write is refused or missing', async t => {
    const f = fixtures(t);
    const old = await f.seed(legacy);
    f.loseSessionWrite();
    assert.equal((await f.request('/early', old)).status, 401);
    assert.equal((await probe(f, old)).status, 503);
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
    f.writeFails();
    assert.equal((await probe(f, old)).status, 503);
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
});

test('the common gate does not interfere with independently authorized API keys', async t => {
    const f = fixtures(t);
    const bound = await f.seed();
    f.fail();
    assert.equal((await f.request('/fixture-api', bound)).status, 401);
    const response = await f.request('/fixture-api', { ...bound, headers: { 'X-API-Key': 'fixture-key' } });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { auth: 'api-key' });
});

for (const surface of ['panel', 'api']) {
    test(`${surface}: login cannot finish TOTP after credentials change`, async t => {
        const f = fixtures(t);
        const start = await f.request(`/${surface}/login`, { body });
        const pending = cookie(start);
        assert.ok(pending, 'password step saved the pending proof');
        const endpoint = surface === 'api' ? '/api/login/totp' : '/panel/totp';
        let entered, release;
        const started = new Promise(resolve => { entered = resolve; });
        const held = new Promise(resolve => { release = resolve; });
        f.pauseTotp(() => { entered(); return held; });
        const checking = f.request(endpoint, { cookie: pending, body: { token: '123456' } });
        await Promise.race([started, checking.then(() => assert.fail('TOTP verification did not start'))]);
        f.change({ ...f.current(), authVersion: 1, passwordHash: 'next-fixture-hash' });
        release();
        const rejected = await checking;
        if (surface === 'api') assert.equal(rejected.status, 401);
        else assert.equal(rejected.headers.get('location'), '/panel/login');
        assert.equal((await f.request('/early', { cookie: cookie(rejected) || pending })).status, 401);
    });

    test(`${surface}: successful login regenerates SID and binds exact identity`, async t => {
        const f = fixtures(t);
        const start = await f.request(`/${surface}/login`, { body });
        const pending = cookie(start);
        const completed = await f.request(surface === 'api' ? '/api/login/totp' : '/panel/totp', { cookie: pending, body: { token: '123456' } });
        const loggedIn = cookie(completed);
        assert.ok(loggedIn && loggedIn !== pending, 'successful completion issues a fresh SID');
        const row = await (await f.request('/binding', { cookie: loggedIn })).json();
        assert.equal(row.id, adminId);
        assert.equal(row.version, 0);
        assert.equal((await f.request('/early', { cookie: pending })).status, 401);
        assert.equal((await f.request('/early', { cookie: loggedIn })).status, 200);
    });

    test(`${surface}: rollback does not prevent a fresh TOTP login`, async t => {
        const f = fixtures(t);
        const claim = await require('../src/services/panelAdminAdmission').withAdminBoundary(f.rollback.claimPanelRollback);
        t.after(claim.release);
        const start = await f.request(`/${surface}/login`, { body });
        const pendingCookie = cookie(start);
        assert.ok(pendingCookie);
        const result = await f.request(surface === 'api' ? '/api/login/totp' : '/panel/totp',
            { cookie: pendingCookie, body: { token: '123456' } });
        assert.equal((await f.request('/early', { cookie: cookie(result) })).status, 200);
    });

    test(`${surface}: logout removes the SID even if a valid authenticated snapshot is offered again`, async t => {
        const f = fixtures(t);
        const owner = await f.seed();
        const snapshot = await getStored(f, owner.sid);
        const logout = await f.request(`/${surface}/logout`, { ...owner, method: surface === 'api' ? 'POST' : 'GET' });
        assert.equal(logout.status, surface === 'api' ? 200 : 302);
        await assert.rejects(putStored(f, owner.sid, snapshot), /Panel session write refused/);
        assert.equal(await getStored(f, owner.sid), undefined);
    });
}

test('new installations admit exactly one no-TOTP bootstrap', async t => {
    const f = fixtures(t);
    f.change(null);
    const requests = ['first', 'second'].map(username => f.request('/panel/setup', { body: { ...body, username, passwordConfirm: password } }));
    const responses = await Promise.all(requests);
    assert.equal(f.writes.length, 1);
    assert.deepEqual(responses.map(r => r.headers.get('location')).sort(), ['/panel', '/panel/login']);
});

test('a verified bootstrap TOTP cannot create a second account after plain bootstrap wins', async t => {
    const f = fixtures(t);
    f.change(null);
    const first = await f.request('/panel/setup', { body: { ...body, username: 'first', passwordConfirm: password, enableTotp: 'on' } });
    let entered, release;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    f.pauseTotp(() => { entered(); return held; });
    const checking = f.request('/panel/totp', { cookie: cookie(first), body: { token: '123456' } });
    await Promise.race([started, checking.then(() => assert.fail('TOTP bootstrap did not start'))]);
    try {
        const winner = await f.request('/panel/setup', { body: { ...body, username: 'second', passwordConfirm: password } });
        assert.equal(winner.headers.get('location'), '/panel');
    } finally { release(); }
    assert.equal((await checking).headers.get('location'), '/panel/login');
    assert.deepEqual(f.writes, ['second']);
});

test('WebSocket upgrade admits the legacy cookie and persists the same SID', async t => {
    const f = fixtures(t);
    const old = await f.seed(legacy);
    const ws = new WebSocket(`ws://127.0.0.1:${f.listener.address().port}/ws/logs`,
        { headers: { Cookie: old.cookie }, handshakeTimeout: 1000 });
    t.after(() => ws.terminate());
    const [message] = await once(ws, 'message');
    assert.equal(JSON.parse(message).type, 'history');
    assert.equal((await getStored(f, old.sid)).adminId, adminId);
    assert.deepEqual(await (await f.request('/binding', old)).json(), { sid: old.sid, id: adminId, version: 0 });
    ws.terminate();
});

test('WebSocket upgrade discards a late Mongo result after revocation', async t => {
    const f = fixtures(t);
    const owner = await f.seed();
    let entered, release;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    f.pauseLookup(() => { entered(); return held; });
    const ws = new WebSocket(`ws://127.0.0.1:${f.listener.address().port}/ws/logs`,
        { headers: { Cookie: owner.cookie }, handshakeTimeout: 1000 });
    ws.on('error', () => {});
    t.after(() => ws.terminate());
    const result = new Promise((resolve, reject) => {
        ws.once('unexpected-response', (request, response) => { response.resume(); request.destroy(); resolve(response.statusCode); });
        ws.once('open', () => { ws.terminate(); resolve(101); });
        ws.once('error', reject);
    });
    await Promise.race([started, result.then(() => assert.fail('upgrade did not reach Mongo'))]);
    f.change({ ...f.current(), authVersion: 1 });
    f.panelSessions.revokeAdmin(adminId);
    release();
    assert.equal(await result, 401);
    assert.equal(f.apiLogger.logEmitter.listenerCount('log'), 0);
});

test('a legacy WebSocket disconnect before the write edge finishes leaves the old SID unchanged', { timeout: 3000 }, async t => {
    const f = fixtures(t);
    const old = await f.seed(legacy);
    let entered, release, sawEnd, reads = 0;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    const ended = new Promise(resolve => { sawEnd = resolve; });
    f.pauseLookup(() => { if (++reads === 2) { entered(); return held; } });
    f.listener.once('upgrade', (_req, socket) => {
        socket.once('end', sawEnd);
        socket.setTimeout(1200, () => socket.destroy());
    });
    const ws = new WebSocket(`ws://127.0.0.1:${f.listener.address().port}/ws/logs`,
        { headers: { Cookie: old.cookie }, handshakeTimeout: 1000 });
    ws.on('error', () => {});
    t.after(() => { release(); ws.terminate(); });
    await Promise.race([started, once(ws, 'close').then(() => assert.fail('write-edge ID read not reached'))]);
    ws.terminate();
    await ended;
    release();
    await f.rollback.serializePanelSessionWrite(f.store, () => {});
    assert.equal(Object.hasOwn(await getStored(f, old.sid), 'adminId'), false);
    assert.equal(f.apiLogger.logEmitter.listenerCount('log'), 0);
});

test('node Setup SSE stops and unsubscribes synchronously after admin revocation', async t => {
    const f = fixtures(t);
    const owner = await f.seed();
    const live = { status: 'running', current: { step: 'install' } };
    let unsubscribed = 0;
    f.app.get('/events', f.events.setupOperationEvents(async () => live, { pollMs: 50, subscribe: () => () => { unsubscribed++; } }));
    const response = await f.request('/events', owner);
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    assert.match(new TextDecoder().decode((await reader.read()).value), /install/);
    try {
        f.panelSessions?.revokeAdmin(adminId);
        assert.equal(unsubscribed, 1);
        assert.equal((await reader.read()).done, true);
    } finally { await reader.cancel(); }
});

test('migration SSE revocation detaches the observer without ending the import', async t => {
    const f = fixtures(t);
    const old = await f.seed();
    let ticks = 0;
    const task = { logs: [], done: false, get progress() { ticks++; return 7; } };
    const router = f.app;
    compileSlice('src/routes/panel/migration.js', '// GET /panel/migration/status/:taskId', '// POST /panel/migration/finalize',
        { router, ...f.panelSessions, migrationService: { getTask: () => task }, progressOwner: () => null });
    const response = await f.request('/migration/status/fixture', old);
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    try {
        assert.match(Buffer.from((await reader.read()).value).toString(), /"progress"/);
        f.panelSessions.revokeAdmin(adminId);
        assert.equal((await reader.read()).done, true);
        const detached = ticks;
        await new Promise(resolve => setTimeout(resolve, 450));
        assert.equal(ticks, detached, 'observer interval no longer runs');
        assert.equal(task.done, false, 'import was not cancelled');
    } finally { await reader.cancel(); }
});

test('node SNI SSE revocation aborts the observer scan and discards late results', async t => {
    const f = fixtures(t);
    const old = await f.seed();
    let report, finish, signal;
    const router = f.app;
    const sniScanner = {
        isValidIpv4: () => true,
        scanRange: options => {
            ({ signal, onResult: report } = options);
            return new Promise(resolve => { finish = resolve; });
        },
    };
    compileSlice('src/routes/panel/nodes.js', "router.post('/nodes/scan-sni'", '// POST /panel/nodes/preview-config',
        { router, ...f.panelSessions, sniScanLimiter: (_req, _res, next) => next(), sniScanner, logger: f.apiLogger });
    const response = await f.request('/nodes/scan-sni', { ...old, body: { ip: '192.0.2.1' } });
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    try {
        assert.ok(signal && !signal.aborted);
        f.panelSessions.revokeAdmin(adminId);
        assert.equal(signal.aborted, true);
        report?.({ domain: 'late.fixture' });
        finish?.([]);
        assert.equal((await reader.read()).done, true);
    } finally { await reader.cancel(); }
});

const passwordData = { currentPassword: password, newPassword: 'synthetic-replacement', confirmPassword: 'synthetic-replacement', _csrf: 'test-csrf' };
const changePassword = (f, owner, body = passwordData) => f.request('/panel/settings/password', { cookie: owner.cookie, body });

test('self password change retains the current logs stream and another admin, revoking only other SIDs of the actor', async t => {
    const f = fixtures(t);
    f.change({ ...f.current(), twoFactor: { enabled: false, secretEncrypted: 'disabled-fixture' } });
    const owner = await f.seed({ ...valid, panelCsrfToken: 'test-csrf' });
    const sameAccount = await f.seed();
    f.addAdmin({ _id: otherId, username: 'unrelated', authVersion: 0 });
    const otherAccount = await f.seed({ ...valid, adminId: otherId, adminUsername: 'unrelated' });
    const connect = async session => {
        const ws = new WebSocket(`ws://127.0.0.1:${f.listener.address().port}/ws/logs`, { headers: { Cookie: session.cookie } });
        t.after(() => ws.terminate());
        const [initial] = await once(ws, 'message');
        assert.equal(JSON.parse(initial).type, 'history');
        return ws;
    };
    const [keep, revoke, unaffected] = await Promise.all([connect(owner), connect(sameAccount), connect(otherAccount)]);
    assert.equal(f.apiLogger.logEmitter.listenerCount('log'), 3);
    const revoked = once(revoke, 'close');
    assert.match((await changePassword(f, owner)).headers.get('location'), /message=/);
    await revoked;
    assert.equal(f.apiLogger.logEmitter.listenerCount('log'), 2);
    const events = Promise.all([once(keep, 'message'), once(unaffected, 'message')]);
    f.apiLogger.logEmitter.emit('log', { msg: 'post-change' });
    for (const [event] of await events) assert.equal(JSON.parse(event).msg, 'post-change');
    keep.terminate();
    unaffected.terminate();
});

test('update HEAD distinguishes datastore readiness and auth refusal without generating a session', async t => {
    const f = fixtures(t, { sessionsReady: false });
    const assertProbe = async (identity, status) => {
        const result = await probe(f, identity);
        assert.equal(result.status, status);
        assert.equal(result.headers.get('cache-control'), 'private, no-store');
        assert.equal(cookie(result), undefined);
    };
    await assertProbe(undefined, 503);
    f.startSessions();
    const good = await f.seed();
    const old = await f.seed(legacy);
    const stale = await f.seed({ ...valid, authVersion: 1 });
    const expired = await f.seed({ ...valid, cookie: { expires: '2020-01-01T00:00:00.000Z' } });
    const missing = await f.seed();
    await destroyStored(f, missing.sid);
    const generations = f.generations();
    await assertProbe(undefined, 401);
    await assertProbe({ cookie: 'connect.sid=unsigned' }, 401);
    await assertProbe(missing, 401);
    await assertProbe(stale, 401);
    await assertProbe(expired, 401);
    await assertProbe(old, 204);
    assert.equal((await getStored(f, old.sid)).adminId, adminId);
    await assertProbe(good, 204);
    f.redisStatus('reconnecting');
    await assertProbe(good, 503);
    f.redisStatus('ready');
    f.store.emit('disconnect');
    await assertProbe(good, 503);
    f.store.emit('connect');
    f.readFails();
    await assertProbe(good, 503);
    f.readFails(false);
    f.fail();
    await assertProbe(good, 503);
    assert.equal(f.generations(), generations);
});

for (const withTotp of [false, true]) {
    test(`stock own-password ${withTotp ? 'TOTP confirmation' : 'form'} returns 409 during rollback without a write`, async t => {
        const f = fixtures(t);
        if (!withTotp) f.change({ ...f.current(), twoFactor: { enabled: false, secretEncrypted: null } });
        const owner = await f.seed({ ...valid, panelCsrfToken: 'test-csrf' });
        if (withTotp) assert.equal((await changePassword(f, owner)).headers.get('location'), '/panel/totp');
        const before = f.current();
        const claim = await require('../src/services/panelAdminAdmission').withAdminBoundary(f.rollback.claimPanelRollback);
        t.after(claim.release);
        const result = withTotp ? await f.request('/panel/totp', { ...owner, body: { token: '123456' } }) : await changePassword(f, owner);
        assert.equal(result.status, 409);
        assert.match((await result.json()).error, /rollback/);
        assert.equal(f.credentialWrites(), 0);
        assert.deepEqual(f.current(), before);
    });
}

test('self password changes preserve the exact SID and reject a stale later save under that same SID', async t => {
    const f = fixtures(t);
    f.change({ ...f.current(), twoFactor: { enabled: false, secretEncrypted: 'disabled-fixture' } });
    const owner = await f.seed({ ...valid, panelCsrfToken: 'test-csrf' });
    const other = await f.seed();
    const admission = require('../src/services/panelAdminAdmission');
    const pendingOperation = await admission.startPanelOperation({ session: valid, sessionID: owner.sid }, 'rebuild-resolve');
    t.after(pendingOperation.finish);
    const oldSnapshot = await new Promise(resolve => f.store.get(owner.sid, (_err, row) => resolve(row)));
    const result = await changePassword(f, owner);
    assert.match(result.headers.get('location'), /message=Password/);
    const live = await (await f.request('/binding', owner)).json();
    assert.equal(live.sid, owner.sid);
    assert.equal(live.version, 1);
    assert.deepEqual(await admission.withAdminBoundary(() => admission.readRevocationBlocker(f.current(), { deleting: false })),
        { operation: 'rebuild-resolve', href: '/panel/network' });
    assert.equal((await f.request('/early', other)).status, 401);
    await assert.rejects(putStored(f, owner.sid, oldSnapshot), /Panel session write refused/);
    assert.equal((await f.request('/early', owner)).status, 200, 'late save cannot overwrite the updated owner SID');
    assert.equal((await getStored(f, owner.sid)).authVersion, 1);
});

test('a confirmed password commit requires the same-SID save to succeed', async t => {
    const f = fixtures(t);
    f.change({ ...f.current(), twoFactor: { enabled: false, secretEncrypted: 'disabled-fixture' } });
    const owner = await f.seed({ ...valid, panelCsrfToken: 'test-csrf' });
    const other = await f.seed();
    f.writeFails();
    const result = await changePassword(f, owner);
    assert.match(result.headers.get('location'), /error=/);
    assert.equal(f.current().authVersion, 1);
    assert.equal((await f.request('/early', owner)).status, 401);
    assert.equal((await f.request('/early', other)).status, 401);
    assert.equal(await getStored(f, other.sid), undefined, 'advisory prune still follows the credential commit');
});

test('joined rollback sweep and guarded late saves cannot resurrect a revoked SID or an old TOTP proof', async t => {
    const f = fixtures(t);
    const revoked = await f.seed();
    const survivor = await f.seed({ ...valid, authVersion: 1 });
    const oldProof = { username: 'owner', secretEncrypted: 'fixture-totp', createdAt: Date.now() };
    const oldPanel = await f.seed({ panelTotpPending: { ...oldProof, type: 'login' } });
    const oldApi = await f.seed({ apiLogin2faPending: oldProof });
    const currentProof = { ...f.panelSessions.proofFor({ ...f.current(), authVersion: 1 }), type: 'login', createdAt: Date.now() };
    const pending = await f.seed({ panelTotpPending: currentProof });
    const removed = [revoked, oldPanel, oldApi, pending];
    const snapshots = await Promise.all(removed.map(row => getStored(f, row.sid)));
    f.change({ ...f.current(), authVersion: 1 });
    let entered, release;
    const started = new Promise(resolve => { entered = resolve; });
    const held = new Promise(resolve => { release = resolve; });
    f.pauseLookup(() => { entered(); return held; });
    const sweep = f.rollback.purgePanelSessions(f.store, { rollback: true });
    await Promise.race([started, sweep.then(() => assert.fail('sweep did not hold the write gate'))]);
    const before = f.sessionWrites();
    const attempts = removed.map((row, index) => assert.rejects(putStored(f, row.sid, snapshots[index]), /Panel session write refused/));
    release();
    await sweep;
    await Promise.all(attempts);
    assert.equal(f.sessionWrites(), before);
    for (const row of removed) assert.equal(await getStored(f, row.sid), undefined);
    assert.equal((await f.request('/early', survivor)).status, 200);
});

test('self password TOTP refuses obsolete factor proof, with exact readback on an uncertain confirmed commit', async t => {
    const f = fixtures(t);
    const owner = await f.seed({ ...valid, panelCsrfToken: 'test-csrf' });
    const token = () => f.request('/panel/totp', { ...owner, body: { token: '123456' } });
    assert.equal((await changePassword(f, owner)).headers.get('location'), '/panel/totp');
    f.change({ ...f.current(), twoFactor: { enabled: true, secretEncrypted: 'rotated-fixture' } });
    assert.match((await token()).headers.get('location'), /error=/);
    assert.equal(f.current().authVersion, undefined);
    assert.equal((await changePassword(f, owner)).headers.get('location'), '/panel/totp');
    f.loseWriteAck();
    assert.match((await token()).headers.get('location'), /message=Password/);
    assert.equal(f.current().authVersion, 1);
    assert.equal((await f.request('/early', owner)).status, 200);
});

for (const [service, opening] of [['sshTerminal', 'shell'], ['broadcastTerminal', 'exec']]) {
    test(`${service}: revocation closes a channel returned after its SSH connection was cancelled`, async () => {
        const controller = new AbortController();
        let connection, done, connDestroys = 0, channelEnds = 0;
        const visible = [];
        class Client extends EventEmitter {
            constructor() { super(); connection = this; }
            connect() {}
            end() {}
            destroy() { connDestroys++; }
            shell(_options, cb) { done = cb; }
            exec(_command, cb) { done = cb; }
        }
        const stream = Object.assign(new EventEmitter(), {
            end() { channelEnds++; }, close() { channelEnds++; }, destroy() { channelEnds++; }, stderr: new EventEmitter(),
            write() { assert.fail('Late terminal input must not reach SSH'); },
        });
        const filename = root + `/src/services/${service}.js`;
        const mod = new Module(filename);
        mod.filename = filename;
        mod.require = name => ({ ssh2: { Client }, '../utils/logger': quiet, './cryptoService': { decryptSafe: v => v } })[name];
        mod._compile(source(`src/services/${service}.js`), filename);
        const ws = { readyState: 1, send: data => visible.push(JSON.parse(data)) };
        const node = { _id: adminId, ip: '127.0.0.1', name: 'fixture', ssh: { password: 'fixture' } };
        const target = service === 'sshTerminal' ? mod.exports : new mod.exports(ws, { signal: controller.signal });
        const pending = service === 'sshTerminal' ? target.createSession('fixture', node, ws, { signal: controller.signal }).catch(() => {})
            : target.exec([node], 'fixture');
        connection.emit('ready');
        assert.equal(typeof done, 'function', `the real ${opening} was dispatched to the fake client`);
        const before = visible.length;
        controller.abort();
        try {
            assert.equal(connDestroys, 1, 'revocation must destroy the SSH connection synchronously');
        } finally { done(null, stream); }
        await pending;
        stream.emit('data', Buffer.from('late fixture output'));
        if (service === 'sshTerminal') target.write('fixture', 'ignored');
        assert.ok(channelEnds > 0, 'channel handed back after revocation must be immediately closed');
        assert.equal(visible.length, before);
    });
}
