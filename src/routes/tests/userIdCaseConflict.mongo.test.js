'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { setTimeout: pause } = require('node:timers/promises');
const { test } = require('node:test');
const express = require('express');
const session = require('express-session');
const { i18nMiddleware } = require('../../middleware/i18n');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { issuePanelCsrfToken } = require('../panel/csrf');

const texts = {
    en: 'A user with this ID already exists (case is ignored). Choose a different ID.',
    ru: 'Такой ID пользователя уже существует (регистр не учитывается). Выберите другой ID.',
    'zh-CN': '此用户 ID 已存在（不区分大小写）。请选择其他 ID。',
};
const code = 'USER_ID_CASE_CONFLICT';
const silent = { debug() {}, info() {}, warn() {}, error() {} };
const api = '/api/users';
const panel = '/panel/users';
const batch = `${api}/sync-from-main`;
const mcp = '/api/mcp';
const docs = wire => wire.text.split('\n').filter(line => line.startsWith('data: ')).map(line => JSON.parse(line.slice(6)));
const payload = wire => JSON.parse(wire.text);
const rpc = (action, userId, data) => ({ jsonrpc: '2.0', id: 1, method: 'tools/call',
    params: { name: 'manage_user', arguments: { action, userId, data } } });

async function mounted(t) {
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const User = require('../../models/hyUserModel');
    await User.init();
    const effects = [], source = {};
    const upstream = {
        async post() { return { data: { access_token: 'fixture-upstream' } }; },
        create: () => ({ get: async (_url, { params }) => {
            if (params.limit === 1) return { data: { total: source.total } };
            return { data: { users: await source.page(params.offset) } };
        } }),
    };
    const modelApiKey = {
        async findByKey(key) {
            if (!['fixture-write', 'fixture-read'].includes(key)) return null;
            return { _id: 'fixture', scopes: key === 'fixture-write' ? ['users:write', 'users:read', 'mcp:enabled'] : ['users:read', 'mcp:enabled'] };
        },
        async findByIdAndUpdate() {},
    };
    const helpers = {
        getActiveGroups: async () => [], getSettings: async () => ({}),
        async invalidateUserCache(id) { effects.push(['cache', id]); },
        async invalidateUsersBulkCache(rows) { effects.push(['bulk-cache', rows.map(row => row.userId)]); },
    };
    const stubs = {
        config: { SESSION_SECRET: 'local-synthetic', ENCRYPTION_KEY: 'local-synthetic', BASE_URL: 'http://panel.local' },
        logger: silent, syncService: {
            async addUserToAllXrayNodes(row) { effects.push(['xray', row.userId]); },
            scheduleUserAssignmentChange(id) { effects.push(['assignment', id]); },
        },
        expireScheduler: { notify() { effects.push(['expiry']); } },
        webhookService: { EVENTS: { USER_CREATED: 'created', USER_ENABLED: 'enabled', USER_DISABLED: 'disabled' },
            emit(event, row) { effects.push([event, row.userId]); } },
        helpers, cacheService: { checkApiKeyRateLimit: async () => ({ allowed: true, limit: 100, count: 1 }) },
        apiKeyModel: modelApiKey, rebuildMode: { isRebuildEnabled: () => false },
        maintenanceProgress: {}, totpService: {}, hwidDeviceService: {},
        classicSettings: { stateDirectory: os.tmpdir() },
    };
    const original = Module._load;
    const base = path.resolve(__dirname, '../..') + path.sep;
    t.mock.method(Module, '_load', function (name, parent, ...args) {
        if (parent?.filename === __filename || !parent?.filename.startsWith(base)) return original.call(this, name, parent, ...args);
        const key = path.basename(name);
        if (parent.filename.endsWith('/services/mcpService.js') && name.startsWith('../mcp/tools/') && key !== 'users') {
            return { schemas: {} };
        }
        if (name === 'axios' && parent.filename.endsWith('/marzbanMigrationService.js')) return upstream;
        if (name === '../marzbanCompat' || ['settingsModel', 'userDeviceModel'].includes(key)) return {};
        if (name === './helpers' && parent.filename.includes('/routes/panel/')) return original.call(this, name, parent, ...args);
        if (Object.hasOwn(stubs, key)) return stubs[key];
        return original.call(this, name, parent, ...args);
    });
    const sanitizerSrc = fs.readFileSync(path.join(base, '../index.js'), 'utf8')
        .split('// Sanitize error details from 500 responses in production\n')[1].split("\napp.set('view engine'")[0];
    const app = express();
    app.set('views', path.join(base, '../views'));
    app.set('view engine', 'ejs');
    app.use(express.json(), express.urlencoded({ extended: false }), session({
        secret: 'local-synthetic', resave: false, saveUninitialized: false,
    }));
    const admin = require('../../services/tests/helpers/panelAdminFixture').panelAdminFixture('fixture-admin');
    admin.mockLookup(t);
    app.get('/fixture-login', (req, res) => {
        Object.assign(req.session, admin.session);
        res.json({ csrf: issuePanelCsrfToken(req) });
    });
    app.use(i18nMiddleware, (req, res, next) => {
        Object.defineProperty(req, 'ip', { value: '192.0.2.10' });
        res.locals.c3Rebuild = false;
        res.locals.user = 'fixture-admin';
        next();
    });
    new Function('app', 'require', sanitizerSrc)(app, Module.createRequire(path.join(base, '../index.js')));
    const auth = require('../../middleware/auth');
    const panelAuth = require('../panel/helpers').requireAuth;
    app.use(api, auth, require('../users'));
    app.use(mcp, auth, require('../mcp'));
    app.use('/panel', panelAuth, require('../panel/users'), require('../panel/migration'));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'user-id-'));
    const socketPath = path.join(dir, 's');
    const server = app.listen(socketPath);
    t.after(async () => { await new Promise(resolve => server.close(resolve)); fs.rmSync(dir, { recursive: true }); });
    await once(server, 'listening');
    let cookie, csrf;
    function request(uri, body, { method, key, lang = 'en', form = false, authenticated = true } = {}) {
        const data = body && (form ? new URLSearchParams(body).toString() : JSON.stringify(body));
        const headers = { host: 'panel.local', origin: 'http://panel.local', 'accept-language': lang };
        if (authenticated && (uri.startsWith('/panel/') || key === false) && cookie) headers.cookie = cookie;
        else if (authenticated && uri.startsWith('/api/')) headers['x-api-key'] = key || 'fixture-write';
        if (csrf) headers['x-csrf-token'] = csrf;
        if (body) Object.assign(headers, {
            'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json',
            'content-length': Buffer.byteLength(data),
        });
        return new Promise((resolve, reject) => {
            const req = http.request({ socketPath, path: uri, method: method || (body ? 'POST' : 'GET'), headers, agent: false }, res => {
                let text = '';
                res.setEncoding('utf8');
                res.on('data', chunk => { text += chunk; });
                res.on('error', reject);
                res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
            });
            req.setTimeout(5000, () => req.destroy(new Error(`fixture timeout: ${uri}`)));
            req.on('error', reject);
            req.end(data);
        });
    }
    const logon = await request('/fixture-login');
    cookie = logon.headers['set-cookie'][0].split(';')[0];
    ({ csrf } = payload(logon));
    return { User, request, source, effects, mongo };
}

const jsonRefusal = (wire, lang = 'en') => {
    assert.equal(wire.status, 409, `expected REST 409, received ${wire.status}`);
    assert.deepEqual(payload(wire), { code, error: texts[lang] });
};
const mcpRefusal = (wire, lang = 'en') => {
    assert.equal(wire.status, 200);
    assert.match(wire.headers['content-type'], /^text\/event-stream/);
    const result = docs(wire).at(-1).result;
    assert.equal(result.isError, true, 'MCP should reject the new Xray-equivalent ID');
    assert.deepEqual(JSON.parse(result.content[0].text), { code: 409, errorCode: code, error: texts[lang] });
};

// One real mongod; all subtests run serially on independent identity ranges.
test('mounted HyUser creation with real Mongo', { skip: !process.env.C3_MONGOD && 'requires private disposable mongod', timeout: 50_000 }, async t => {
    const { User, request, source, effects, mongo } = await mounted(t);
    const snapshot = () => User.collection.find({}).sort({ userId: 1 }).toArray();
    const race = async (t, firstId, contend) => {
        const entered = withResolversForTest(), release = withResolversForTest();
        const insert = User.collection.insertOne;
        const hold = t.mock.method(User.collection, 'insertOne', async function (doc, ...args) {
            if (doc.userId === firstId) { entered.resolve(); await release.promise; }
            return insert.call(this, doc, ...args);
        });
        const winner = request(api, { userId: firstId, enabled: true });
        let loser, early, scans;
        try {
            await Promise.race([entered.promise, winner.then(wire => assert.fail(`first request missed insert (${wire.status})`))]);
            const start = mongo.commands.length;
            loser = contend();
            early = await Promise.race([loser.then(() => true), pause(100, false)]);
            scans = mongo.commands.slice(start).filter(entry => entry.collection === User.collection.name);
        } finally { release.resolve(); }
        const wires = await Promise.all([winner, loser]);
        hold.mock.restore();
        return { wires, early, scans };
    };
    for (const [name, first, second, loser, check] of [
        ['REST ↔ MCP', 'RaceMCP', 'racemcp', id => request(mcp, rpc('create', id, { enabled: true }), { lang: 'ru' }), wire => mcpRefusal(wire, 'ru')],
        ['REST ↔ form', 'RaceForm', 'raceform', id => request(panel, { userId: id, username: '<fixture>', enabled: 'on' }, { form: true, lang: 'zh-CN' }), wire => {
            assert.equal(wire.status, 409);
            assert.ok(wire.text.includes(texts['zh-CN']));
            assert.match(wire.text, /name="userId"[^>]+value="raceform"/);
            assert.doesNotMatch(wire.text, /<fixture>/);
        }],
        ['REST ↔ sync import', 'RaceSync', 'racesync', id => request(batch, { users: [{ userId: id, enabled: true }] }), wire => {
            assert.equal(wire.status, 409);
            assert.deepEqual(payload(wire), { created: 0, updated: 0, errors: 1, code, error: texts.en, conflicts: ['racesync'] });
        }],
    ]) await t.test(`${name}: contender cannot read or insert before first write`, async t => {
        const start = effects.length;
        const { wires, early, scans } = await race(t, first, () => loser(second));
        assert.equal(wires[0].status, 201);
        check(wires[1]);
        assert.equal(early, false);
        assert.deepEqual(scans, []);
        assert.deepEqual((await snapshot()).filter(row => [first, second].includes(row.userId)).map(row => row.userId), [first]);
        assert.deepEqual(effects.slice(start), [['cache', first], ['created', first], ['xray', first]]);
    });

    await t.test('Go simple Unicode lower is not JS lowercase, case fold, NFC or trim', async () => {
        for (const [first, second, expected] of [
            ['İ', 'i', 409], ['ΟΣ', 'οσ', 409], ['ΟΣ', 'ος', 201], ['K-key', 'k-key', 409],
            ['𐐀', '𐐨', 409], ['café', 'cafe\u0301', 201], ['straße', 'strasse', 201], ['space', 'space ', 201],
        ]) {
            if (first !== 'ΟΣ' || second === 'οσ') assert.equal((await request(api, { userId: first })).status, 201);
            const result = await request(api, { userId: second });
            assert.equal(result.status, expected, `${JSON.stringify([first, second])} should give ${expected}`);
        }
    });

    await t.test('legacy pair: no modification on refusal, exact GET and updates still work', async () => {
        await User.create([{ userId: 'Alice', password: 'private-fixture-one' }, { userId: 'alice', password: 'private-fixture-two' }]);
        const before = await snapshot();
        for (const [lang, expected] of Object.entries(texts)) {
            jsonRefusal(await request(api, { userId: 'ALICE' }, { lang }), lang);
            assert.equal(require(`../../locales/${lang}.json`).users.userIdCaseConflict, expected);
        }
        jsonRefusal(await request(api, { userId: 'Alice' }));
        assert.deepEqual(await snapshot(), before);
        for (const id of ['Alice', 'alice']) {
            assert.equal(payload(await request(`${api}/${id}`)).userId, id);
            assert.equal((await request(`${api}/${id}`, { username: `put-${id}` }, { method: 'PUT' })).status, 200);
        }
        const update = await request(batch, { users: [{ userId: 'Alice', username: 'upper' }, { userId: 'alice', username: 'lower' },
            { userId: 'ALICE', username: 'do-not-write' }, { userId: 'CleanBatch' }] });
        assert.equal(update.status, 409);
        assert.deepEqual(payload(update), { created: 1, updated: 2, errors: 1, code, error: texts.en, conflicts: ['ALICE'] });
        const raw = (await snapshot()).filter(row => ['Alice', 'alice', 'ALICE'].includes(row.userId));
        assert.deepEqual(raw.map(row => [row.userId, row.username, row.password]), [
            ['Alice', 'upper', 'private-fixture-one'], ['alice', 'lower', 'private-fixture-two'],
        ]);
    });

    await t.test('same exact ID arriving during sync import becomes an exact update', async t => {
        const id = 'SyncExact';
        const { wires, early } = await race(t, id, () => request(batch, { users: [{ userId: id, username: 'exact update' }] }));
        assert.equal(wires[0].status, 201);
        assert.deepEqual(payload(wires[1]), { created: 0, updated: 1, errors: 0 });
        assert.equal(early, false);
        assert.equal((await User.collection.findOne({ userId: id })).username, 'exact update');
    });

    await t.test('Marzban compares mapped IDs, notices late winner and skips repeated exact IDs across a fetch cohort', async () => {
        await User.create({ userId: 'İmport', password: 'private-upstream-incumbent' });
        const fetched = withResolversForTest(), release = withResolversForTest();
        source.total = 201;
        const entry = username => ({ username, status: 'active' });
        source.page = async offset => {
            if (offset) return [entry('REPEATED'), entry('i\u0307mport')];
            fetched.resolve();
            await release.promise;
            return [entry('IMPORT'), entry('İmport'), entry('LATE'), entry('Repeated')];
        };
        const start = await request('/panel/migration/start', { baseUrl: 'https://marzban.invalid', username: 'fixture', password: 'dummy' });
        assert.equal(start.status, 200);
        try {
            await fetched.promise;
            assert.equal((await request(api, { userId: 'Late' })).status, 201);
        } finally { release.resolve(); }
        const uri = `/panel/migration/status/${payload(start).taskId}?progress=1`;
        const wires = await Promise.all(Object.keys(texts).map(lang => request(uri, null, { lang })));
        for (const [index, lang] of Object.keys(texts).entries()) {
            const done = docs(wires[index]).at(-1);
            assert.equal(done.type, 'done');
            assert.deepEqual([done.success, done.imported, done.skipped, done.errors], [true, 2, 4, 0]);
            assert.equal(done.progress.work.completedWeight, 6);
            assert.equal(done.progress.work.totalWeight, 6);
            assert.equal(done.conflicts.length, 4);
            assert.ok(done.conflicts.every(row => row.code === code && row.reason === texts[lang]));
            assert.ok(done.conflicts.some(row => row.marzbanUsername === 'IMPORT'));
            assert.ok(done.conflicts.some(row => row.marzbanUsername === 'LATE'));
        }
        const rows = await snapshot();
        assert.equal(rows.find(row => row.userId === 'İmport').password, 'private-upstream-incumbent');
        assert.ok(rows.some(row => row.userId === 'i\u0307mport'));
        assert.equal(rows.some(row => ['late', 'import'].includes(row.userId)), false);
    });

    await t.test('an in-flight Marzban bulk write holds REST admission through its acknowledgement', async t => {
        source.total = 1;
        source.page = async () => [{ username: 'MarzRace', status: 'active' }];
        const entered = withResolversForTest(), release = withResolversForTest();
        const bulk = User.collection.bulkWrite;
        const stall = t.mock.method(User.collection, 'bulkWrite', async function (...args) {
            entered.resolve();
            await release.promise;
            return bulk.apply(this, args);
        });
        const start = await request('/panel/migration/start', { baseUrl: 'https://marzban.invalid', username: 'fixture', password: 'dummy' });
        assert.equal(start.status, 200);
        const uri = `/panel/migration/status/${payload(start).taskId}?progress=1`;
        const done = request(uri);
        let apiAttempt, early;
        try {
            await Promise.race([entered.promise, done.then(() => assert.fail('import did not reach bulkWrite'))]);
            apiAttempt = request(api, { userId: 'MarzRace' });
            early = await Promise.race([apiAttempt.then(() => true), pause(100, false)]);
        } finally { release.resolve(); }
        const [receipt, apiResult] = await Promise.all([done, apiAttempt]);
        stall.mock.restore();
        assert.equal(docs(receipt).at(-1).imported, 1);
        jsonRefusal(apiResult);
        assert.equal(early, false);
        assert.deepEqual((await snapshot()).filter(row => row.userId.toLowerCase() === 'marzrace').map(row => row.userId), ['marzrace']);
    });

    await t.test('permission and unrelated write failures are not case conflicts; the queue recovers', async t => {
        assert.equal((await request(api, { userId: 'NoAuth' }, { authenticated: false })).status, 401);
        assert.equal((await request(api, { userId: 'NoWrite' }, { key: 'fixture-read' })).status, 403);
        assert.equal((await request(api, { userId: 'Malformed\ud800' })).status, 400);
        assert.equal((await request(api, { userId: 123 })).status, 400);
        const existing = await User.create({ userId: 'ExistingToken', password: 'fixture' });
        const insert = User.collection.insertOne;
        const fault = t.mock.method(User.collection, 'insertOne', function (doc, ...args) {
            if (doc.userId === 'OtherIndex') doc.subscriptionToken = existing.subscriptionToken;
            if (doc.userId === 'ForeignExact' || doc.userId === 'ForeignMCP') {
                return (async () => {
                    await insert.call(this, { userId: doc.userId, subscriptionToken: `foreign-${doc.userId}` }, ...args);
                    return insert.call(this, doc, ...args);
                })();
            }
            return insert.call(this, doc, ...args);
        });
        const failed = await request(api, { userId: 'OtherIndex' });
        assert.equal(failed.status, 500);
        assert.deepEqual(payload(failed), { error: 'Internal Server Error' });
        jsonRefusal(await request(api, { userId: 'ForeignExact' }));
        mcpRefusal(await request(mcp, rpc('create', 'ForeignMCP', {})));
        fault.mock.restore();
        assert.equal((await request(api, { userId: 'OtherIndex' })).status, 201);
        const find = User.collection.find;
        const readFault = t.mock.method(User.collection, 'find', () => { throw new Error('fixture-read-failure'); });
        assert.equal((await request(api, { userId: 'ReadFault' })).status, 500);
        readFault.mock.restore();
        assert.equal(User.collection.find, find);
        assert.equal((await request(api, { userId: 'ReadFault' })).status, 201);
    });
});
