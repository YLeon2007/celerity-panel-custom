'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const Module = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const vm = require('node:vm');
const express = require('express');
const session = require('express-session');
const { originMatchesHost } = require('../panel/csrf');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');

const ID = '9b5de1fb-3333-4ff0-a12b-1191dc3bff0b';
const SECRET = 'synthetic-input-not-for-progress';
const logger = { debug() {}, info() {}, warn() {}, error() {} };

// The slice owns producers, not the shared store. Replace only that contract
// here; route code, API auth, Redis-side helpers and HTTP framing run normally.
function fixture() {
    const effects = [], progress = [];
    const admin = panelAdminFixture('synthetic-admin');
    const candidates = [{ _id: 'synthetic-id', userId: 'reenable', subscriptionToken: SECRET }];
    const pending = new Promise(() => {}); // Stock node updates are dispatched, not awaited.
    let fault, users = [];
    function call(name, ...args) {
        effects.push([name, ...args]);
        if (fault === name) throw new Error(SECRET);
    }
    const observe = {
        observeMaintenance(req, kind, plan) {
            if (!req.session?.authenticated || req.apiKey || !originMatchesHost(req) ||
                req.get('X-Rebuild-Operation-Journal') !== '1' || req.get('X-Rebuild-Operation-Id') !== ID) return;
            progress.push(['begin', kind, plan]);
            return Object.fromEntries(['stage', 'units', 'complete', 'finish'].map(event =>
                [event, (...args) => { progress.push([event, ...args]); }]));
        },
    };
    const mock = {
        panelAdminSessions: { readAdmin(candidate) {
            if (fault === 'admin-unavailable') throw new Error(SECRET);
            return fault === 'admin-revoked' ? null : admin.readAdmin(candidate);
        } },
        hyUserModel: {
            async updateMany(filter, update) {
                if (update.$set['traffic.lastUpdate']) {
                    update = { $set: { ...update.$set, 'traffic.lastUpdate': '<Date>' } };
                }
                call('updateMany', filter, update);
                return { acknowledged: true, modifiedCount: fault === 'reenable-race' && filter._id ? 0 : 1 };
            },
            find(filter, fields) {
                call('find', { ...filter, ...(filter.$or ? { $or: [null, false, '<Date>'] } : {}) }, fields);
                return { select(fields) { call('select', fields); return this; }, async lean() { return filter.$or ? candidates : users; } };
            },
            async findOneAndDelete({ userId }) {
                call('deleteUser', userId);
                return userId === 'missing' ? null : { subscriptionToken: SECRET, toObject: () => ({ userId }) };
            },
        },
        statsSnapshotModel: { async deleteMany(filter) { call('deleteSnapshots', filter); return { acknowledged: true, deletedCount: 9 }; } },
        settingsModel: { async update(update) { call('clearIngestStats', update); } },
        apiKeyModel: {
            async findByKey(key) {
                call('apiKeyLookup');
                return { _id: 'synthetic-key', keyPrefix: 'fixture', scopes: key === 'read-key' ? ['users:read'] : ['users:write'] };
            },
            async findByIdAndUpdate() { call('apiKeyTouch'); },
        },
        userDeviceModel: { async deleteMany(filter) { call('deleteDevices', filter); } },
        hwidDeviceService: { async invalidateCountCache(userId) { call('hwidCache', userId); } },
        syncService: {
            addUserToAllXrayNodes({ userId }) { call('dispatchXrayAdd', userId); return pending; },
            removeUserFromAllXrayNodes({ userId }) { call('dispatchXrayRemove', userId); return pending; },
        },
        webhookService: {
            EVENTS: { USER_DELETED: 'user-deleted', USER_ENABLED: 'user-enabled' },
            clearDeviceLimitNotified(userId) { call('clearNotification', userId); },
            emit(event, payload) { call('emit', event, payload); },
        },
        helpers: { async invalidateUserCache(userId, token) { call('userCache', userId, token); } },
        config: { SESSION_SECRET: 'synthetic-test-config', NODE_ENV: 'test' },
        logger,
        maintenanceProgress: observe,
        paths: { INCOMING_DIR: 'synthetic-spool' },
        clickhouseService: { async truncate() { call('truncate'); } },
        'fs/promises': { async rm(...args) { call('rm', ...args); }, async mkdir(...args) { call('mkdir', ...args); } },
    };
    const load = Module._load;
    const base = path.resolve(__dirname, '../..') + path.sep;
    Module._load = function (request, parent, isMain) {
        if (parent?.filename.startsWith(base)) {
            const key = path.basename(request);
            if (request === 'fs/promises' && parent.filename.endsWith('/panel/accessLogs.js')) return mock[request];
            if (Object.hasOwn(mock, key)) return mock[key];
            if (/^(hyNodeModel|serverGroupModel|cryptoService|totpService|homepageService|updateService|expireScheduler|userActivity|adminModel|realityGuardPolicy|realityGuardService|hostMetricsService)$/.test(key)) return {};
        }
        return load.call(this, request, parent, isMain);
    };

    const cache = require('../../services/cacheService');
    cache.isConnected = () => fault !== 'disconnected';
    cache.redis = {
        async del(key) {
            call('del', key);
            if (fault === 'del-user' && key === 'user:u0') throw new Error(SECRET);
            return 1;
        },
        async unlink(...keys) {
            call('unlink', ...keys);
            if (fault === 'unlink-second' && keys[0] === 'stats:100') throw new Error(SECRET);
            return keys.length;
        },
        async scan(cursor, match, pattern, count, hint) {
            call('scan', cursor, match, pattern, count, hint);
            return ['0', pattern === 'stats:*' ? Array.from({ length: 101 }, (_, i) => `stats:${i}`) : ['synthetic-cache-key']];
        },
        async flushdb() { call('flushdb'); },
    };
    cache.checkApiKeyRateLimit = async () => { call('apiKeyRate'); return { allowed: true, limit: 10, count: 1 }; };

    const app = express();
    app.use(express.json());
    app.use(session({ secret: mock.config.SESSION_SECRET, resave: false, saveUninitialized: false }));
    app.get('/fixture-login', (req, res) => {
        Object.assign(req.session, admin.session);
        res.sendStatus(204);
    });
    app.use('/panel', (req, res, next) => req.session.authenticated ? next() : res.redirect('/panel/login'));
    app.use('/panel', require('../panel/settings'), require('../panel/accessLogs'));
    app.use('/api/users', require('../../middleware/auth'), require('../users'));
    return { app, effects, progress, setFault: value => { fault = value; }, setUsers: value => { users = value; }, close: () => { Module._load = load; } };
}

test('shipped browser handlers use one stock POST with optional observer headers', async () => {
    const root = path.resolve(__dirname, '../../..');
    const source = file => fs.readFileSync(path.join(root, file), 'utf8');
    const settings = source('views/settings.ejs');
    const cases = [
        ...[
            ['resetStats', 'reset-stats'], ['flushCache', 'flush-cache'], ['resetTraffic', 'reset-traffic'],
        ].map(([name, kind]) => [kind, '/panel/settings/' + kind,
            settings.match(new RegExp(`async function ${name}\\(\\) \\{[\\s\\S]*?\\n\\}`))[0], name]),
        ['purge-access-logs', '/panel/access-logs/api/purge', source('public/js/access-logs.js')
            .split("    const purge = $('alPurge');")[1].split('    // Default the time range')[0], 'handler'],
        ['bulk-delete-users', '/api/users/bulk-delete', source('views/users.ejs')
            .match(/bulkDeleteBtn\.addEventListener\('click', async \(\) => \{[\s\S]*?\n\}\);/)[0], 'handler'],
    ];
    async function run([kind, url, script, action], { mode, canceled, lost, refused } = {}) {
        const requests = [], observed = [], ui = [];
        const headers = { 'X-Rebuild-Operation-Journal': '1', 'X-Rebuild-Operation-Id': ID };
        const button = { addEventListener(_event, action) { globals.handler = action; } };
        const confirm = () => !canceled;
        const C3Maintenance = mode ? {
            begin(value) {
                assert.equal(value, kind);
                observed.push(['begin', value]);
                return mode === 'null' ? null : {
                    id: ID,
                    headers,
                    watch() { observed.push(['watch', kind]); },
                    show(row) { observed.push(['show', JSON.parse(JSON.stringify(row))]); },
                };
            },
        } : undefined;
        const reload = () => ui.push('reload');
        const globals = {
            window: { confirm, C3Maintenance, location: { reload } },
            location: { reload },
            confirm, event: { target: button }, purge: button, bulkDeleteBtn: button,
            selectedUserIds: new Set(['fixture-a', 'fixture-b']),
            i18n: new Proxy({}, { get: (_target, key) => String(key) }), I18N: {},
            showToast: (...args) => ui.push(['toast', ...args]), toast: (...args) => ui.push(['toast', ...args]),
            refreshAll: () => ui.push('refresh'), setTimeout: fn => fn(),
            formatMessage: (template, { count }) => `${template}:${count}`,
            localStorage: { setItem: (...args) => ui.push(args) },
            async fetch(url, options) {
                requests.push([url, JSON.parse(JSON.stringify(options))]);
                if (lost) throw new Error('synthetic lost reply');
                return { ok: !refused, json: async () => ({ success: !refused, count: 2, deleted: 2 }) };
            },
        };
        vm.createContext(globals);
        await vm.runInContext(script + `\n${action}()`, globals);
        if (canceled) {
            assert.deepEqual(requests, []);
            assert.deepEqual(observed, []);
        } else {
            assert.deepEqual(requests, [[url, {
                method: 'POST', credentials: 'include',
                ...(mode === 'on' && kind !== 'bulk-delete-users' && { headers }),
                ...(kind === 'bulk-delete-users' && {
                    headers: { 'Content-Type': 'application/json', ...(mode === 'on' && headers) },
                    body: '{"userIds":["fixture-a","fixture-b"]}',
                }),
            }]]);
            const expected = mode ? [['begin', kind]] : [];
            // FLUSHDB removes sess:* from the same Redis DB. The exact POST
            // response can be the only available disposition for this tab.
            if (mode === 'on') {
                const stage = step => ({ operationId: ID, kind, current: { step }, work: { percent: null }, events: [] });
                if (kind === 'flush-cache' || kind === 'bulk-delete-users') expected.push(['show', {
                    ...stage(kind === 'flush-cache' ? 'flush-redis-cache' : 'delete-users'), status: 'running',
                }]);
                if (kind === 'flush-cache' && !lost) expected.push(['show', {
                    ...stage('flush-redis-cache'), status: refused ? 'failed' : 'succeeded',
                }]);
                else expected.push(['watch', kind]);
            }
            assert.deepEqual(observed, expected);
        }
        return ui;
    }
    for (const item of cases) {
        const stock = await run(item);
        assert.deepEqual(await run(item, { mode: 'on' }), stock);
        assert.deepEqual(await run(item, { mode: 'null' }), stock);
        assert.deepEqual(await run(item, { mode: 'on', lost: true }), await run(item, { lost: true }));
        assert.deepEqual(await run(item, { mode: 'on', canceled: true }), []);
        if (item[0] === 'flush-cache') assert.deepEqual(await run(item, { mode: 'on', refused: true }), await run(item, { refused: true }));
    }
});

test('mounted mutations keep stock wire results and effect order with and without progress', async () => {
    const f = fixture();
    const dir = fs.mkdtempSync(path.resolve(__dirname, '../../..', '.bulk-'));
    const socketPath = path.join(dir, 'http');
    const server = f.app.listen(socketPath);
    const requests = {
        traffic: '/panel/settings/reset-traffic', stats: '/panel/settings/reset-stats', flush: '/panel/settings/flush-cache',
        purge: '/panel/access-logs/api/purge', users: '/api/users/bulk-delete',
    };
    function request(url, { method = 'POST', cookie, optIn, body, headers = {} } = {}) {
        const payload = body === undefined ? '' : JSON.stringify(body);
        return new Promise((resolve, reject) => {
            const req = http.request({ socketPath, path: url, agent: false, method, headers: {
                host: 'fixture.invalid', origin: 'http://fixture.invalid', 'sec-fetch-site': 'same-origin',
                ...(cookie && { cookie }), ...(optIn && { 'X-Rebuild-Operation-Journal': '1', 'X-Rebuild-Operation-Id': ID }),
                ...(payload && { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }), ...headers,
            } }, res => {
                let data = '';
                res.setEncoding('utf8');
                res.on('data', chunk => { data += chunk; });
                res.on('end', () => resolve({ status: res.statusCode, data, cookie: res.headers['set-cookie']?.[0]?.split(';')[0] }));
            });
            req.on('error', reject);
            req.setTimeout(2000, () => req.destroy(new Error('fixture HTTP timeout')));
            req.end(payload);
        });
    }
    async function run(name, options) {
        f.effects.length = 0;
        f.progress.length = 0;
        const http = await request(requests[name], options);
        return { http, effects: f.effects.slice(), progress: f.progress.slice() };
    }
    try {
        const { cookie } = await request('/fixture-login', { method: 'GET' });
        for (const [fault, status, error] of [
            ['admin-revoked', 401, 'PANEL_SESSION_REQUIRED'], ['admin-unavailable', 503, 'PANEL_SESSION_UNAVAILABLE'],
        ]) {
            f.setFault(fault);
            for (const name of Object.keys(requests)) {
                for (const optIn of [false, true]) {
                    const reply = await run(name, { cookie, optIn, body: { userIds: ['a'] } });
                    assert.equal(reply.http.status, status, `${name}: ${fault}`);
                    assert.equal(JSON.parse(reply.http.data).error, error);
                    assert.deepEqual(reply.effects, []);
                    assert.deepEqual(reply.progress, []);
                }
            }
        }
        f.setUsers(Array.from({ length: 100 }, (_, i) => ({ userId: `u${i}`, ...(i === 0 && { subscriptionToken: SECRET }) })));
        const trafficPrefix = ['updateMany', 'find', 'updateMany', 'dispatchXrayAdd', 'emit', 'find', 'select', 'del', 'scan'];
        const cases = [
            ['traffic', undefined, undefined, trafficPrefix, ['reset-traffic', 'reset-user-traffic'], [[100, 103], [101, 103], [102, 103], [103, 103]], 'succeeded'],
            ['traffic', 'reenable-race', undefined, trafficPrefix, ['reset-traffic', 'reset-user-traffic'], [[100, 103], [101, 103], [102, 103], [103, 103]], 'unknown'],
            ['traffic', 'del-user', undefined, trafficPrefix, ['reset-traffic', 'reset-user-traffic'], [[99, 103], [100, 103], [101, 103], [102, 103]], 'unknown'],
            ['stats', undefined, undefined, ['deleteSnapshots', 'scan', 'unlink', 'unlink'], ['reset-stats', 'delete-stat-snapshots'], [[1, 2], [2, 2]], 'succeeded'],
            ['stats', 'unlink-second', undefined, ['deleteSnapshots', 'scan', 'unlink', 'unlink'], ['reset-stats', 'delete-stat-snapshots'], [[1, 2]], 'unknown'],
            ['flush', undefined, undefined, ['flushdb'], ['flush-cache', 'flush-redis-cache'], [], 'succeeded'],
            ['purge', undefined, undefined, ['truncate', 'rm', 'mkdir', 'clearIngestStats'], ['purge-access-logs', 'truncate-access-events'], [], 'succeeded'],
            ['purge', 'truncate', undefined, ['truncate', 'rm', 'mkdir', 'clearIngestStats'], ['purge-access-logs', 'truncate-access-events'], [], 'unknown'],
            ['purge', 'mkdir', undefined, ['truncate', 'rm', 'mkdir'], ['purge-access-logs', 'truncate-access-events'], [], 'failed'],
            ['stats', 'disconnected', undefined, ['deleteSnapshots'], ['reset-stats', 'delete-stat-snapshots'], [], 'unknown'],
            ['flush', 'disconnected', undefined, [], ['flush-cache', 'flush-redis-cache'], [], 'failed'],
            ['users', undefined, { userIds: [' a ', 'a', 'b'] }, ['deleteUser', 'deleteDevices', 'hwidCache', 'dispatchXrayRemove', 'userCache', 'clearNotification', 'emit', 'deleteUser'], ['bulk-delete-users', 'delete-users'], [[1, 2], [2, 2]], 'succeeded'],
            ['users', undefined, { userIds: ['missing', 'b'] }, ['deleteUser', 'deleteUser', 'deleteDevices'], ['bulk-delete-users', 'delete-users'], [[1, 2]], 'unknown'],
            ['users', 'deleteDevices', { userIds: ['a'] }, ['deleteUser', 'deleteDevices'], ['bulk-delete-users', 'delete-users'], [], 'unknown'],
        ];
        const stages = {
            traffic: ['reenable-traffic-users', 'invalidate-traffic-cache'],
            stats: ['invalidate-stats-cache'],
            purge: ['clear-access-log-spool', 'reset-access-log-counters'],
        };
        for (const [name, fault, body, prefix, [kind, firstStep], counts, status] of cases) {
            f.setFault(fault);
            const off = await run(name, { cookie, body });
            const on = await run(name, { cookie, body, optIn: true });
            assert.deepEqual(on.http, off.http, `${name}: HTTP receipt`);
            assert.equal(on.http.status, status === 'failed' ? 500 : 200);
            assert.deepEqual(on.effects, off.effects, `${name}: ordered effect receipt`);
            assert.deepEqual(off.effects.map(([event]) => event).slice(0, prefix.length), prefix);
            assert.deepEqual(off.progress, []);
            assert.deepEqual(on.progress[0], ['begin', kind, { firstStep }]);
            assert.deepEqual(on.progress.filter(([event]) => event === 'stage').map(([, step]) => step),
                fault === 'mkdir' ? stages.purge.slice(0, 1) : stages[name] || []);
            assert.deepEqual(on.progress.filter(([event]) => event === 'units').map(([, ...args]) => args), counts);
            assert.deepEqual(on.progress.at(-1), ['finish', status]);
            assert.ok(!JSON.stringify(on.progress).includes(SECRET));
        }
        f.setFault(undefined);
        const body = { userIds: ['a'] };
        for (const [key, status, sessionCookie] of [['read-key', 403], ['write-key', 200], ['write-key', 200, cookie]]) {
            const options = { body, cookie: sessionCookie, headers: { 'x-api-key': key } };
            const off = await run('users', options);
            const on = await run('users', { ...options, optIn: true });
            assert.deepEqual(on, off);
            assert.equal(on.http.status, status);
            assert.deepEqual(on.progress, []);
        }
        for (const [name, options, status] of [
            ['users', { body }, 401], ['users', { cookie, body: { userIds: [null] } }, 400], ['purge', {}, 302],
        ]) {
            const on = await run(name, { ...options, optIn: true });
            assert.equal(on.http.status, status);
            assert.deepEqual(on.effects, []);
            assert.deepEqual(on.progress, []);
        }
        for (const headers of [{ origin: 'http://other.invalid' }, { 'X-Rebuild-Operation-Id': 'malformed' }]) {
            const on = await run('flush', { cookie, optIn: true, headers });
            assert.equal(on.http.status, 200);
            assert.deepEqual(on.effects, [['flushdb']]);
            assert.deepEqual(on.progress, []);
        }
    } finally {
        await new Promise(resolve => server.close(resolve));
        fs.rmSync(dir, { recursive: true, force: true });
        f.close();
    }
});
