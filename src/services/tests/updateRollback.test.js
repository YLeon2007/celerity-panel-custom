'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const Module = require('node:module');
const { test } = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { operationFiles } = require('../../../updater/operationFiles');
const { createAdminAdmission } = require('../panelAdminAdmission');
const RedisStore = require('connect-redis').default;

const filename = require.resolve('../updateService');
const root = join(__dirname, '../../..');
const actor = { _id: 'f2f4127f290ba4db55000001', username: 'fixture-admin' };
const backupError = new Error('fixture backup failed');
const cleanupError = new Error('fixture Redis private key / error');
const binding = 'fixture-admission-binding';

function sourceAt(ref, path = 'src/services/updateService.js') {
    return execFileSync('git', ['show', `${ref}:${path}`], { cwd: root, encoding: 'utf8' });
}

function compile(file, modules, source = readFileSync(file, 'utf8')) {
    const service = new Module(file, module);
    service.filename = file;
    service.paths = module.paths;
    const native = Module.createRequire(file);
    service.require = key => Object.hasOwn(modules, key) ? modules[key] : native(key);
    service._compile(source, file);
    return service.exports;
}

function loadService(state, { source, version = '1.6.101', ...seams } = {}) {
    const before = [process.env.UPDATER_URL, process.env.UPDATER_SECRET];
    process.env.UPDATER_URL = 'http://updater.fixture.invalid';
    process.env.UPDATER_SECRET = 'fixture-only-fake-updater-secret-00';
    try {
        return compile(filename, {
            '../classicSettings': { stateDirectory: state }, '../utils/logger': { info() {}, warn() {}, error() {} },
            './cacheService': { isConnected: () => false }, '../../package.json': { version }, ...seams,
        }, source);
    } finally {
        for (const [i, key] of ['UPDATER_URL', 'UPDATER_SECRET'].entries()) {
            if (before[i] === undefined) delete process.env[key]; else process.env[key] = before[i];
        }
    }
}

function fixture(t, { cleanupFailure, failBackup, onScan, onPost, onGet, source, version } = {}) {
    const state = mkdtempSync(join(tmpdir(), 'panel-update-rollback-'));
    t.after(() => rmSync(state, { recursive: true, force: true }));
    const files = operationFiles(join(state, 'update-operations-v1'));
    const timeline = [];
    const calls = [];
    const data = new Map([
        ['sess:valid', JSON.stringify({ authenticated: true, adminUsername: actor.username })],
        ['sess:revoked', JSON.stringify({ authenticated: true, adminUsername: actor.username, authVersion: -1 })],
        ['sess:pending', JSON.stringify({ panelTotpPending: { type: 'login' } })],
        ['sess:damaged', '{bad-json'], ['unrelated-key', 'unrelated-value'],
    ]);
    const admin = createAdminAdmission({ readAdmin: () => actor });
    const cacheOps = [];
    // Real flow, filesystem receipt, admin boundary, sweep and connect-redis;
    // only the Redis commands, Mongo identity and updater transport are modeled.
    class FakeRedis {
        on() {}
        async connect() { cacheOps.push('open'); }
        disconnect() { cacheOps.push('close'); }
        async scan(cursor, flag, match) {
            cacheOps.push('scan');
            assert.deepEqual([cursor, flag, match], ['0', 'MATCH', 'sess:*']);
            if (cleanupFailure) throw cleanupError;
            await onScan?.();
            return ['0', [...data.keys()].filter(key => key.startsWith('sess:'))];
        }
        async get(key) { return data.get(key); }
        async del(keys) { for (const key of keys) data.delete(key); }
    }
    const realRollback = compile(require.resolve('../panelSessionRollback'), {
        ioredis: FakeRedis,
        './panelAdminSessions': {
            readCompatibleAdmin: async row => row.adminUsername === actor.username && row.authVersion === undefined ? actor : null,
            assertPanelAdminAuthorityAvailable: async () => {},
        },
    });
    const store = new RedisStore({ client: new FakeRedis(), prefix: 'sess:', serializer: realRollback.panelSessionSerializer });
    const req = { session: { authenticated: true, adminId: actor._id, adminUsername: actor.username, authVersion: 0 },
        sessionID: 'fixture-session', sessionStore: store };
    const rollback = { ...realRollback,
        async purgePanelSessions(actualStore, options) {
            await assert.rejects(admin.withAdminBoundary(() => {}), /non-reentrant/, 'sweep runs inside the shared boundary');
            assert.deepEqual(options, { rollback: true });
            assert.ok(actualStore === undefined || actualStore === store);
            timeline.push(actualStore ? 'sweep:request-store' : 'sweep:standalone');
            return realRollback.purgePanelSessions(actualStore, options);
        },
        claimPanelRollback() {
            timeline.push('mark');
            return realRollback.claimPanelRollback();
        },
    };
    const updater = loadService(state, {
        source, version, './panelSessionRollback': rollback, './panelAdminAdmission': admin,
        '../models/settingsModel': { get: async () => ({}) },
        './backupService': { async createBackup() {
            // An unrelated admin mutation can complete while backup is in progress.
            await admin.withAdminBoundary(() => { timeline.push('backup'); });
            if (failBackup) throw backupError;
            return { filename: 'private-backup-fixture', sizeMB: 1 };
        } },
    });
    t.mock.method(globalThis, 'fetch', async (url, opts) => {
        const address = new URL(url);
        if (opts.method === 'POST') {
            assert.equal(address.pathname, '/update');
            const payload = JSON.parse(opts.body);
            calls.push(['POST', payload]);
            timeline.push('dispatch');
            if (onPost) return onPost(payload, rollback, admin);
            return Response.json({ accepted: true, operationId: payload.requestId }, { status: 202 });
        }
        calls.push(['GET', address.pathname + address.search]);
        if (onGet) return onGet(address);
        throw new Error('no sidecar status in fixture');
    });
    return { updater, req, state, files, timeline, calls, rollback, admin, data, cacheOps };
}

async function finish(updater) {
    const deadline = performance.now() + 1500;
    do {
        const flow = updater.getUpdateFlow();
        if (flow.state !== 'running') return flow;
        await tick();
    } while (performance.now() < deadline);
    assert.fail('The real background update flow did not finish');
}

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

test('unconfirmed post-backup cleanup refuses the real direct exact flow without contacting the updater', async t => {
    const source = process.env.C3_UPDATE_ROLLBACK_RED_REF && sourceAt(process.env.C3_UPDATE_ROLLBACK_RED_REF);
    const f = fixture(t, { cleanupFailure: true, ...(source && { source }) });
    const id = randomUUID();
    f.updater.startUpdateFlow('1.6.100', { operationId: id, binding });
    const flow = await finish(f.updater);
    assert.equal(f.calls.length, 0, 'an unconfirmed sweep must never launch the updater');
    assert.deepEqual(f.timeline, ['backup', 'sweep:standalone']);
    assert.deepEqual(f.cacheOps, ['open', 'scan', 'close', 'open', 'scan', 'close', 'open', 'scan', 'close']);
    assert.equal(flow.state, 'error');
    assert.deepEqual(f.files.state(id), { operationId: id, phase: 'trigger-refused', reason: 'rollback-session-cleanup-failed' });
    assert.deepEqual(f.files.admission(id).binding, binding);
    const result = await f.updater.readExactUpdate(id);
    assert.equal(result.status, 'failed');
    assert.equal(result.current.step, 'trigger');
    assert.equal(result.reason, 'rollback-session-cleanup-failed');
    assert.doesNotMatch(JSON.stringify({ result, flow }), /private|fixture-admission-binding/);
});

test('a retry can prove cleanup and the queued admin mutation sees the mark before dispatch', async t => {
    let scans = 0, mutationStarted = false;
    const sweep = deferred();
    const unblock = deferred();
    const mutationSettled = deferred();
    const f = fixture(t, {
        async onScan() {
            if (++scans === 1) throw cleanupError;
            if (scans === 2) { sweep.resolve(); await unblock.promise; }
        },
        async onPost(payload) {
            await mutationSettled.promise;
            return Response.json({ operationId: payload.requestId, admitted: false }, { status: 409 });
        },
    });
    const id = randomUUID();
    await f.updater.startPanelUpdate(f.req, '1.6.100', { operationId: id, binding });
    await sweep.promise;
    const mutation = f.admin.withAdminBoundary(async () => {
        mutationStarted = true;
        await f.rollback.assertNoPanelRollback();
    });
    const refused = assert.rejects(mutation, { statusCode: 409, code: 'PANEL_ROLLBACK_RUNNING' })
        .finally(mutationSettled.resolve);
    try {
        await tick();
        assert.equal(mutationStarted, false, 'a sibling mutation cannot enter during the sweep');
        assert.equal((await f.updater.readExactUpdate(id)).status, 'running');
        assert.equal(f.calls.length, 0, 'the exact poll does not contact the sidecar before dispatch');
    } finally { unblock.resolve(); await refused; }
    await finish(f.updater);
    assert.deepEqual(f.timeline, ['backup', 'sweep:request-store', 'mark', 'dispatch']);
    assert.deepEqual(f.cacheOps, ['scan', 'scan', 'scan']);
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0][1].requestId, id);
    assert.equal((await f.updater.readExactUpdate(id)).status, 'failed');
    await f.admin.withAdminBoundary(f.rollback.assertNoPanelRollback);
});

test('a refused rollback leaves no mark and the same backend can retry after Redis recovers', async t => {
    let redisReady = false;
    const f = fixture(t, { onScan() { if (!redisReady) throw cleanupError; } });
    const refused = randomUUID(), retry = randomUUID();
    await f.updater.startPanelUpdate(f.req, '1.6.100', { backup: false, operationId: refused, binding });
    assert.equal((await finish(f.updater)).state, 'error');
    assert.equal((await f.updater.readExactUpdate(refused)).status, 'failed');
    assert.deepEqual(f.calls, []);
    await f.admin.withAdminBoundary(f.rollback.assertNoPanelRollback);
    redisReady = true;
    await f.updater.startPanelUpdate(f.req, '1.6.100', { backup: false, operationId: retry, binding });
    assert.equal((await finish(f.updater)).state, 'done');
    assert.deepEqual(f.calls.map(([method, request]) => [method, request.requestId]), [['POST', retry]]);
    assert.deepEqual([...f.data.keys()], ['sess:valid', 'sess:damaged', 'unrelated-key']);
    assert.equal((await f.updater.readExactUpdate(refused)).status, 'failed');
});

test('the real panel no-journal flow cleans using the request store and fences only by its private exact sidecar ID', async t => {
    let payload, startedAt, rowsAtDispatch;
    let status = 'missing';
    const wrongId = randomUUID();
    const f = fixture(t, {
        async onPost(request, rollback, admin) {
            payload = request;
            startedAt = Date.now();
            rowsAtDispatch = [...f.data];
            await assert.rejects(admin.withAdminBoundary(rollback.assertNoPanelRollback), { code: 'PANEL_ROLLBACK_RUNNING' });
            // Missing launch response does not mean the sidecar refused it.
            throw new Error('fixture lost acceptance');
        },
        onGet(address) {
            assert.equal(address.search, `?operationId=${payload.requestId}`);
            if (status === 'missing') return new Response(null, { status: 404 });
            if (status === 'unreachable') throw new Error('sidecar unavailable');
            const state = status === 'wrong-id' || status === 'wrong-version' || status === 'malformed' ? 'failed' : status;
            return Response.json({ state, operationId: status === 'wrong-id' ? wrongId : payload.requestId, startedAt,
                version: status === 'wrong-version' ? '1.6.99' : payload.version, step: 'pull', mode: 'hub',
                finishedAt: status === 'malformed' ? startedAt - 1 : Date.now() });
        },
    });
    f.data.set('sess:residual', JSON.stringify({ authenticated: true, adminUsername: actor.username, apiLogin2faPending: false }));
    f.data.set('sess:new-panel', JSON.stringify({ panelLoginChallenge: { type: 'login' } }));
    f.data.set('sess:new-api', JSON.stringify({ apiLoginChallenge: { username: actor.username } }));
    const expectedAtDispatch = [...f.data].filter(([key]) => !['sess:revoked', 'sess:pending', 'sess:residual'].includes(key));
    const flow = await f.updater.startPanelUpdate(f.req, 'v1.6.100');
    assert.equal(flow.state, 'running');
    assert.equal((await finish(f.updater)).state, 'error');
    assert.deepEqual(rowsAtDispatch, expectedAtDispatch);
    assert.deepEqual(f.timeline, ['backup', 'sweep:request-store', 'mark', 'dispatch']);
    assert.deepEqual(f.cacheOps, ['scan', 'scan']);
    assert.equal(payload.operationJournal, 1);
    assert.equal(f.files.admission(payload.requestId), null, 'sidecar fence does not create a public journal');
    assert.equal(Object.hasOwn(flow, 'operationId'), false);

    const mutation = () => f.admin.withAdminBoundary(f.rollback.assertNoPanelRollback);
    for (status of ['missing', 'unreachable', 'wrong-id', 'wrong-version', 'malformed', 'unknown', 'running']) {
        await assert.rejects(mutation(), { statusCode: 409, code: 'PANEL_ROLLBACK_RUNNING' });
    }
    const another = randomUUID();
    await f.updater.startPanelUpdate(f.req, '1.6.99', { backup: false, operationId: another, binding });
    assert.equal((await finish(f.updater)).reason, 'rollback-running');
    assert.equal((await f.updater.readExactUpdate(another)).reason, 'rollback-running');
    assert.deepEqual(f.timeline, ['backup', 'sweep:request-store', 'mark', 'dispatch']);
    status = 'failed';
    await mutation();
    assert.equal(f.calls.filter(([method]) => method === 'POST').length, 1);
    assert.ok(f.calls.filter(([method]) => method === 'GET').every(([, url]) => url === `/status?operationId=${payload.requestId}`));
});

test('a matching explicit refusal releases the guard even without a panel journal', async t => {
    const f = fixture(t, { onPost: payload => Response.json({ operationId: payload.requestId, admitted: false }, { status: 409 }) });
    f.updater.startUpdateFlow('1.6.100', { backup: false });
    assert.equal((await finish(f.updater)).state, 'error');
    assert.deepEqual(f.timeline, ['sweep:standalone', 'mark', 'dispatch']);
    assert.deepEqual(f.cacheOps, ['open', 'scan', 'scan', 'close']);
    await f.admin.withAdminBoundary(f.rollback.assertNoPanelRollback);
    assert.equal(f.calls.length, 1, 'explicit refusal does not require a follow-up GET');
});

test('a bare busy response keeps the rollback guard without authoritative exact evidence', async t => {
    const f = fixture(t, { onPost: () => Response.json({ admitted: false }, { status: 409 }) });
    const id = randomUUID();
    f.updater.startUpdateFlow('1.6.100', { backup: false, operationId: id, binding });
    assert.equal((await finish(f.updater)).state, 'error');
    assert.equal(f.files.state(id).phase, 'dispatching');
    await assert.rejects(f.admin.withAdminBoundary(f.rollback.assertNoPanelRollback), { code: 'PANEL_ROLLBACK_RUNNING' });
    assert.equal(f.calls[1][1], `/status?operationId=${id}`);
});

test('backup failure precedes rollback admission and dispatch', async t => {
    const f = fixture(t, { failBackup: true });
    const id = randomUUID();
    f.updater.startUpdateFlow('1.6.100.9', { operationId: id, binding });
    assert.equal((await finish(f.updater)).state, 'error');
    assert.deepEqual(f.timeline, ['backup']);
    assert.equal(f.calls.length, 0);
    assert.equal((await f.updater.readExactUpdate(id)).current.step, 'backup');
});

for (const version of ['1.6.101', '1.6.101.1', '2.0.0', '9007199254740993.0.0', 'not-comparable']) {
    test(`rollback safety floor handles target ${version}`, async t => {
        const f = fixture(t, { cleanupFailure: true });
        f.updater.startUpdateFlow(version, { backup: false });
        const flow = await finish(f.updater);
        const comparableCompatible = ['1.6.101', '1.6.101.1', '2.0.0'].includes(version);
        if (comparableCompatible) {
            assert.equal(flow.state, 'done');
            assert.deepEqual(f.timeline, ['dispatch']);
            assert.equal(f.calls.length, 1);
            assert.equal(f.calls[0][1].operationJournal, undefined);
        } else {
            assert.equal(flow.state, 'error');
            assert.deepEqual(f.timeline, ['sweep:standalone']);
            assert.equal(f.calls.length, 0);
        }
    });
}

test('a new same-origin panel login can read the exact cold result, but not via API auth', async t => {
    const httpFetch = globalThis.fetch;
    const f = fixture(t, { cleanupFailure: true });
    const id = randomUUID();
    f.updater.startUpdateFlow('1.6.100', { backup: false, operationId: id, binding });
    await finish(f.updater);

    const cold = loadService(f.state);
    const express = require('express');
    const session = require('express-session');
    const app = express();
    app.use(session({ secret: 'synthetic fixture only', resave: false, saveUninitialized: false }));
    app.post('/fixture-login', (req, res) => {
        req.session.authenticated = true;
        req.session.adminUsername = 'new-fixture-admin';
        res.end();
    });
    const router = compile(require.resolve('../../routes/panel/maintenanceRead'), {
        './helpers': { checkIpWhitelist: (_req, _res, next) => next() },
        '../../services/updateService': cold,
    });
    app.use('/panel', router);
    const server = app.listen(0, '127.0.0.1');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    await once(server, 'listening');
    const origin = `http://127.0.0.1:${server.address().port}`;
    const login = await httpFetch(origin + '/fixture-login', { method: 'POST' });
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const path = '/panel/settings/update-status?operationId=' + id;
    const read = (headers, address = path) => httpFetch(origin + address, { headers, signal: AbortSignal.timeout(1000) });
    const same = { cookie, origin, 'Sec-Fetch-Site': 'same-origin' };
    const allowed = await read(same);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get('cache-control'), 'no-store');
    const row = await allowed.json();
    assert.equal(row.status, 'failed');
    assert.equal(row.reason, 'rollback-session-cleanup-failed');
    assert.doesNotMatch(JSON.stringify(row), /fixture-admission-binding|new-fixture-admin/);
    for (const headers of [{}, { ...same, 'X-API-Key': 'fixture' }, { ...same, Authorization: 'Bearer fixture' },
        { ...same, origin: 'https://foreign.fixture.invalid' }, { ...same, 'Sec-Fetch-Site': 'same-site' }]) {
        assert.equal((await read(headers)).status, 404);
    }
    assert.equal((await read(same, path + '&operationId=' + randomUUID())).status, 404);
    assert.equal(f.calls.length, 0);

    // For runtimes without a Git object store the optional exact predecessor
    // check is omitted. The joined checkout should run this with its OLD pin.
    const oldRef = process.env.C3_UPDATE_ROLLBACK_OLD_REF;
    if (!oldRef) return;
    const oldVersion = JSON.parse(sourceAt(oldRef, 'package.json')).version;
    assert.equal(oldVersion, '1.6.100');
    const child = `
        const fs = require('node:fs');
        const Module = require('node:module');
        const [filename, state, id, binding, version] = process.argv.slice(1);
        const m = new Module(filename);
        m.filename = filename;
        const native = Module.createRequire(filename);
        const deps = { '../classicSettings': { stateDirectory: state }, '../../package.json': { version },
            '../utils/logger': {}, './cacheService': {} };
        m.require = key => Object.hasOwn(deps, key) ? deps[key] : native(key);
        m._compile(fs.readFileSync(0, 'utf8'), filename);
        Promise.all([m.exports.readExactUpdate(id, binding), m.exports.readExactUpdate(id, 'other')])
            .then(rows => process.stdout.write(JSON.stringify(rows)), () => process.exitCode = 1);
    `;
    const oldSource = sourceAt(oldRef);
    const [old, denied] = JSON.parse(execFileSync(process.execPath, ['-e', child, filename, f.state, id, binding, oldVersion],
        { input: oldSource, env: {}, encoding: 'utf8', timeout: 1500 }));
    assert.equal(old.status, 'failed');
    assert.equal(old.current.step, 'trigger');
    assert.equal(old.reason, undefined);
    assert.equal(denied, null);
});
