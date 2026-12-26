'use strict';

const assert = require('node:assert/strict');
const { createHmac, randomUUID } = require('node:crypto');
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const test = require('node:test');

const secret = 'synthetic-local-updater-secret-only-0000';
const serverPath = join(__dirname, '../updater/server.js');

function signature(message, ts) {
    return createHmac('sha256', secret).update(`${ts}.${message}`).digest('hex');
}

async function request(endpoint, method, wirePath, { payload, signed = null } = {}) {
    const body = payload && JSON.stringify(payload);
    const ts = Date.now().toString();
    return fetch(endpoint + wirePath, {
        method, body,
        headers: {
            'X-Updater-Ts': ts,
            'X-Updater-Signature': signature(signed ?? (body || ''), ts),
        },
        signal: AbortSignal.timeout(2000),
    });
}

function fixture(t) {
    const root = mkdtempSync(join(__dirname, '..', '.update-test-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    writeFileSync(join(root, 'compose.yml'), 'fixture-only');
    const operations = join(root, 'calls.jsonl');
    return { root, operations };
}

async function launch(t, { root, operations }, mode = 'hub', extra = {}) {
    // No Docker, Git, shell, external HTTP or inherited application env.
    const prog = `
        const fs = require('node:fs');
        require('node:child_process').execFile = (cmd, args, opts, cb) => {
            fs.appendFileSync(process.env.TEST_CALLS, JSON.stringify([cmd, args, opts.env.UPDATER_SECRET]) + '\\n');
            if (args.includes(process.env.TEST_HOLD)) return;
            if (args.includes(process.env.TEST_FAIL)) return setImmediate(cb, new Error('private failure'), '', 'raw-stderr-canary');
            if (args[0] === 'rev-parse') return setImmediate(cb, null, 'deadbeef', '');
            setImmediate(cb, null, 'raw-output-canary', 'raw-stderr-canary');
        };
        const http = require('node:http');
        const createServer = http.createServer;
        http.createServer = (...args) => {
            const server = createServer(...args);
            server.listen(0, '127.0.0.1', () => console.log('PORT=' + server.address().port));
            return server;
        };
        require(${JSON.stringify(serverPath)});
    `;
    return launchProcess(t, prog, { UPDATER_SECRET: secret, PROJECT_DIR: root, COMPOSE_FILE: 'compose.yml',
        UPDATE_MODE: mode, TEST_CALLS: operations, ...extra });
}

async function launchProcess(t, prog, env) {
    const child = spawn(process.execPath, ['-e', prog], {
        env, cwd: join(__dirname, '..'),
        stdio: ['ignore', 'pipe', 'ignore'],
    });
    const stop = async () => {
        if (child.exitCode !== null || child.signalCode !== null) return;
        const exited = once(child, 'exit');
        child.kill();
        await exited;
    };
    t.after(stop);
    const port = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('sidecar fixture start timeout')), 2000);
        let text = '';
        child.once('exit', () => { clearTimeout(timer); reject(new Error('sidecar fixture exited')); });
        child.stdout.on('data', chunk => {
            text += chunk;
            const match = text.match(/PORT=(\d+)/);
            if (match) { clearTimeout(timer); resolve(match[1]); }
        });
    });
    return { endpoint: `http://127.0.0.1:${port}`, stop };
}

const statusPath = id => `/status?operationId=${id}`;
const exactRead = (endpoint, id) => request(endpoint, 'GET', statusPath(id), { signed: `GET ${statusPath(id)}` });

// Pure stock HMAC compatibility remains; exact GET cannot use or downgrade to it.
test('sidecar verifies an exact signed GET, not a legacy signature or another ID', async t => {
    const { endpoint } = await launch(t, fixture(t));
    const id = randomUUID();
    assert.equal((await exactRead(endpoint, id)).status, 404);
    assert.equal((await request(endpoint, 'GET', statusPath(id))).status, 401);
    assert.equal((await request(endpoint, 'GET', statusPath(id), { signed: `GET ${statusPath(randomUUID())}` })).status, 401);
    assert.equal((await request(endpoint, 'GET', '/status')).status, 200);
});
async function until(probe) {
    for (let i = 0; i < 80; i++) {
        const result = await probe();
        if (result) return result;
        await delay(20);
    }
    assert.fail('Expected completion was not observed');
}

function calls(f) {
    return readFileSync(f.operations, 'utf8').trim().split('\n').map(line => JSON.parse(line));
}

for (const mode of ['hub', 'source']) {
    test(`${mode}: exact on/off has the same command and file effects`, async t => {
        const expected = mode === 'hub' ? [
            ['docker', ['compose', '-f', 'compose.yml', 'pull', 'backend'], null],
        ] : [
            ['git', ['fetch', '--tags', '--prune', '--force'], null], ['git', ['rev-parse', 'HEAD'], null],
            ['git', ['-c', 'advice.detachedHead=false', 'checkout', '--force', 'v1.7.0'], null],
            ['docker', ['compose', '-f', 'compose.yml', 'build', 'backend'], null],
        ];
        expected.push(['docker', ['compose', '-f', 'compose.yml', 'up', '-d', 'backend'], null]);

        for (const exact of [false, true]) {
            const f = fixture(t);
            const { endpoint, stop } = await launch(t, f, mode);
            const id = randomUUID();
            const payload = { version: '1.7.0', requestId: id, ...(exact ? { operationJournal: 1 } : {}) };
            const accepted = await request(endpoint, 'POST', '/update', { payload });
            assert.equal(accepted.status, 202);
            assert.equal((await accepted.json()).operationId, exact ? id : undefined);
            await until(async () => exact
                ? (await (await exactRead(endpoint, id)).json()).state === 'recreated'
                : (await (await request(endpoint, 'GET', '/status')).json()).state === 'success');
            assert.deepEqual(calls(f), expected);
            assert.equal(existsSync(join(f.root, '.env')), mode === 'hub');
            if (mode === 'hub') assert.equal(readFileSync(join(f.root, '.env'), 'utf8'), 'PANEL_TAG=1.7.0\n');

            const receipt = await exactRead(endpoint, id);
            assert.equal(receipt.status, exact ? 200 : 404);
            if (!exact) continue;
            const row = await receipt.json();
            assert.equal(row.state, 'recreated');
            assert.equal(row.step, 'recreate');
            assert.equal(row.operationId, id);
            assert.ok(row.finishedAt >= row.recreateStartedAt);
            assert.doesNotMatch(JSON.stringify(row), /raw-output-canary|raw-stderr-canary|log|error/);
            const unscoped = await (await request(endpoint, 'GET', '/status')).json();
            assert.equal(unscoped.state, 'idle');
            assert.equal(unscoped.version, null);
            assert.deepEqual(unscoped.log, []);
            assert.equal((await exactRead(endpoint, randomUUID())).status, 404);
            await stop();
            const restarted = await launch(t, f, mode);
            assert.deepEqual(await (await exactRead(restarted.endpoint, id)).json(), row);
            assert.equal((await request(restarted.endpoint, 'POST', '/update', { payload })).status, 409);
            assert.deepEqual(calls(f), expected);
        }
    });
}

test('interrupted exact admission is unknown after sidecar restart and cannot replay', async t => {
    const f = fixture(t);
    const { endpoint, stop } = await launch(t, f, 'hub', { TEST_HOLD: 'pull' });
    const id = randomUUID();
    const payload = { version: '1.7.0', requestId: id, operationJournal: 1 };
    assert.equal((await request(endpoint, 'POST', '/update', { payload })).status, 202);
    await until(() => existsSync(f.operations));
    assert.equal((await (await exactRead(endpoint, id)).json()).step, 'pull');
    await stop();
    const restarted = await launch(t, f);
    assert.equal((await (await exactRead(restarted.endpoint, id)).json()).state, 'unknown');
    assert.equal((await request(restarted.endpoint, 'POST', '/update', { payload })).status, 409);
    assert.equal(calls(f).length, 1);
});
const settingsPath = join(__dirname, '../src/routes/panel/settings.js');

function launchPanel(t, f, upstream, version, extra = {}) {
    const settingsDir = join(f.root, 'panel');
    const prog = `
        const fs = require('node:fs');
        const path = require('node:path');
        const Module = require('node:module');
        const express = require('express');
        const session = require('express-session');
        const RedisStore = require('connect-redis').default;
        const { maintenanceBinding: binding } = require('./src/services/maintenanceProgress');
        const { originMatchesHost } = require('./src/routes/panel/csrf');
        const { isOperationId } = require('./updater/operationFiles');
        const { panelAdminFixture } = require('./src/services/tests/helpers/panelAdminFixture');
        const operator = panelAdminFixture('operator', '111111111111111111111111', 1);
        const other = panelAdminFixture('other', '222222222222222222222222');
        require('./src/models/adminModel').findById = id =>
            (String(id) === other.admin._id ? other : operator).findById(id);
        const state = process.env.TEST_STATE;
        fs.mkdirSync(state, { recursive: true });
        if (process.env.TEST_VERIFY_SAVE_FAIL === '1') {
            const link = fs.linkSync;
            fs.linkSync = (from, to) => {
                if (to.endsWith('.result.json')) throw Object.assign(new Error('fixture receipt write refused'), { code: 'EIO' });
                return link(from, to);
            };
        }
        const effect = name => fs.appendFileSync(path.join(state, 'effects'), name + '\\n');
        const contract = {
            maintenanceBinding: binding,
            operationIdFromRequest: req => req.get('X-Rebuild-Operation-Journal') === '1'
                && originMatchesHost(req) && !req.get('X-API-Key') && !req.get('Authorization')
                && isOperationId(req.get('X-Rebuild-Operation-Id')) && binding(req)
                ? req.get('X-Rebuild-Operation-Id') : null,
            observeMaintenance(req, kind, { firstStep }) {
                if (!contract.operationIdFromRequest(req)) return;
                effect(kind + ':' + firstStep);
                return { stage: step => effect(kind + ':' + step), complete: () => {}, finish: status => effect(kind + ':' + status) };
            },
        };
        const original = Module._load;
        Module._load = function(id, owner, ...args) {
            const settings = owner?.filename === ${JSON.stringify(settingsPath)};
            const service = owner?.filename?.endsWith('/src/services/updateService.js');
            if ((settings || service) && id.endsWith('/utils/logger')) return { info(){}, warn(){}, error(){} };
            if (settings && id.endsWith('/config')) return {};
            if (settings && id === './helpers') return {};
            if (settings && id.endsWith('/adminModel')) return {
                verifyPassword: async (user, pw) => { effect('password'); return pw === 'synthetic-pw' && user ? {} : null; },
            };
            if (settings && id.endsWith('/maintenanceProgress')) return contract;
            if (settings && id.endsWith('/panelAdminAdmission')) return original.call(this, id, owner, ...args);
            if ((settings || service) && id.endsWith('/cacheService')) return { isConnected: () => false };
            if (settings && id.startsWith('../../') && !id.endsWith('/updateService')) return {};
            if (service && id === '../../package.json') return { version: process.env.TEST_VERSION };
            if (service && id === '../classicSettings') return { stateDirectory: state };
            if (service && id === '../models/settingsModel') return { get: async () => { effect('settings'); return {}; } };
            if (service && id === './backupService') return { createBackup: async () => {
                effect('backup');
                if (process.env.TEST_BACKUP_FAIL === '1') throw new Error('private-backup-canary');
                return { filename: 'private-file-canary', sizeMB: 1 };
            } };
            return original.call(this, id, owner, ...args);
        };
        const nativeFetch = global.fetch;
        global.fetch = async (url, opts) => {
            if (url.startsWith('https://api.github.com/')) {
                effect('releases');
                return Response.json([{ tag_name: 'v1.7.0' }]);
            }
            if (!url.startsWith(process.env.UPDATER_URL + '/')) throw new Error('Unexpected fetch');
            effect(opts.method + ' ' + url.slice(process.env.UPDATER_URL.length));
            return nativeFetch(url, opts);
        };
        const app = express(); app.use(express.json());
        const file = key => path.join(state, Buffer.from(key).toString('hex'));
        // Actual express-session and connect-redis wire/store; only the Redis
        // driver persistence is modeled by files surviving the child restart.
        app.use(session({ secret: 'fixture-express-secret', resave: false, saveUninitialized: false,
            store: new RedisStore({ prefix: 'sess:', client: {
                get: async key => fs.existsSync(file(key)) ? fs.readFileSync(file(key), 'utf8') : null,
                set: async (key, value) => fs.writeFileSync(file(key), value),
                expire: async () => 1, del: async key => fs.rmSync(file(key), { force: true }),
            } }), cookie: { maxAge: 60_000 } }));
        app.post('/fixture-session/:user', (req, res) => {
            const admin = req.params.user === 'other' ? other : operator;
            Object.assign(req.session, admin.session);
            if (req.params.user === 'stale') req.session.authVersion = 0;
            res.sendStatus(200);
        });
        app.use(require('./src/services/panelAdminSessions').validatePanelSession);
        app.use('/panel', require('./src/routes/panel/maintenanceRead'));
        app.use('/panel', (req, res, next) => req.session?.authenticated ? next() : res.sendStatus(401),
            require(${JSON.stringify(settingsPath)}));
        const server = app.listen(0, '127.0.0.1', () => console.log('PORT=' + server.address().port));
    `;
    return launchProcess(t, prog, {
        PANEL_DOMAIN: 'panel.fixture.invalid', ACME_EMAIL: 'test@example.invalid', MONGO_URI: 'mongodb://127.0.0.1:1/unused',
        ENCRYPTION_KEY: '0'.repeat(64), SESSION_SECRET: 'isolated-test-session-fixture',
        TEST_STATE: settingsDir, TEST_VERSION: version, UPDATER_URL: upstream, UPDATER_SECRET: secret, ...extra,
    });
}

async function cookie(panel, user) {
    return (await fetch(panel.endpoint + '/fixture-session/' + user, { method: 'POST' })).headers.get('set-cookie').split(';')[0];
}

function panelRequest(panel, route, { cookie, id, apply = null, check = false, extraHeaders = {} } = {}) {
    return fetch(panel.endpoint + '/panel/settings/' + route, {
        method: apply || check ? 'POST' : 'GET', body: apply ? JSON.stringify(apply) : undefined,
        headers: { 'Content-Type': 'application/json', ...(cookie ? { cookie } : {}), ...extraHeaders,
            ...(id ? { 'X-Rebuild-Operation-Journal': '1', 'X-Rebuild-Operation-Id': id } : {}) },
        signal: AbortSignal.timeout(3000),
    });
}

const exactRoute = id => 'update-status?operationId=' + id;
const applyPayload = { version: '1.7.0', currentPassword: 'synthetic-pw', backup: true };
const effects = f => readFileSync(join(f.root, 'panel', 'effects'), 'utf8').trim().split('\n');

test('panel joins prior session and sidecar receipt to actual version after backend restart', async t => {
    const f = fixture(t);
    const upstream = await launch(t, f);
    const before = await launchPanel(t, f, upstream.endpoint, '1.6.81');
    const owner = await cookie(before, 'operator');
    const otherSession = await cookie(before, 'operator');
    const otherActor = await cookie(before, 'other');
    const stale = await cookie(before, 'stale');
    const id = randomUUID();
    assert.equal((await panelRequest(before, 'apply-update', { cookie: owner, id, apply: applyPayload })).status, 202);
    const stage = await until(async () => {
        const row = await (await panelRequest(before, exactRoute(id), { cookie: owner })).json();
        return row.current?.step === 'verify-version' && row;
    });
    assert.equal(stage.status, 'running');
    assert.deepEqual([stage.work.stepNumber, stage.work.stepCount, stage.work.completedWeight, stage.work.percent], [6, 6, 5, 83]);
    assert.equal(stage.currentVersion, '1.6.81');
    assert.equal(stage.targetVersion, '1.7.0');
    assert.deepEqual(effects(f).slice(0, 5), ['password', 'releases', 'settings', 'backup', 'POST /update']);
    await before.stop();

    const wrongVersion = await launchPanel(t, f, upstream.endpoint, '1.6.82');
    const wrong = await (await panelRequest(wrongVersion, exactRoute(id), { cookie: owner })).json();
    assert.equal(wrong.status, 'running');
    assert.equal(wrong.currentVersion, '1.6.82');
    await wrongVersion.stop();

    const unwritable = await launchPanel(t, f, upstream.endpoint, '1.7.0', { TEST_VERIFY_SAVE_FAIL: '1' });
    const unverified = await (await panelRequest(unwritable, exactRoute(id), { cookie: owner })).json();
    assert.equal(unverified.status, 'running');
    assert.equal(unverified.current.step, 'verify-version');
    assert.ok(unverified.work.percent < 100);
    await unwritable.stop();

    const after = await launchPanel(t, f, upstream.endpoint, '1.7.0');
    const denied = await panelRequest(after, exactRoute(id), { cookie: stale });
    assert.equal(denied.status, 404);
    assert.deepEqual(await denied.json(), { error: 'Operation not found' });
    assert.equal((await panelRequest(after, exactRoute(id))).status, 404);
    assert.equal((await panelRequest(after, exactRoute(id), { cookie: owner, extraHeaders: { 'X-API-Key': 'ignored' } })).status, 404);
    assert.equal((await panelRequest(after, exactRoute(id), { cookie: owner, extraHeaders: { Origin: 'https://other.invalid' } })).status, 404);
    assert.equal((await panelRequest(after, exactRoute(id) + '&operationId=' + randomUUID(), { cookie: owner })).status, 404);
    assert.equal((await panelRequest(after, exactRoute(randomUUID()), { cookie: owner })).status, 404);
    const terminal = await panelRequest(after, exactRoute(id), { cookie: owner });
    assert.equal(terminal.headers.get('cache-control'), 'no-store');
    const row = await terminal.json();
    for (const fresh of [otherSession, otherActor]) {
        const resumed = await panelRequest(after, exactRoute(id), { cookie: fresh });
        assert.equal(resumed.status, 200);
        assert.deepEqual(await resumed.json(), row);
    }
    assert.equal(row.status, 'succeeded');
    assert.equal(row.operationId, id);
    assert.equal(row.currentVersion, '1.7.0');
    assert.equal(row.current.step, 'verify-version');
    assert.equal(row.work.percent, 100);
    assert.doesNotMatch(JSON.stringify(row), /private|operator|backup-canary|UPDATER_SECRET/);
    assert.equal((await panelRequest(after, 'apply-update', { cookie: owner, id, apply: applyPayload })).status, 409);
    assert.equal(effects(f).filter(name => name === 'backup' || name === 'POST /update').length, 2);
    assert.equal(effects(f).includes('GET /status'), false);
    await after.stop();

    const later = await launchPanel(t, f, upstream.endpoint, '1.7.1');
    const historical = await (await panelRequest(later, exactRoute(id), { cookie: owner })).json();
    assert.equal(historical.status, 'succeeded');
    assert.equal(historical.targetVersion, '1.7.0');
    assert.equal(historical.currentVersion, '1.7.1');
});

test('the sidecar can confirm the original update was not admitted while busy', async t => {
    const f = fixture(t);
    const updater = await launch(t, f, 'hub', { TEST_HOLD: 'pull' });
    const unrelated = randomUUID();
    assert.equal((await request(updater.endpoint, 'POST', '/update', {
        payload: { version: '1.6.80', requestId: unrelated, operationJournal: 1 },
    })).status, 202);
    await until(() => existsSync(f.operations));
    const panel = await launchPanel(t, f, updater.endpoint, '1.6.81');
    const owner = await cookie(panel, 'operator');
    const id = randomUUID();
    assert.equal((await panelRequest(panel, 'apply-update', { cookie: owner, id, apply: applyPayload })).status, 202);
    await until(async () => (await (await panelRequest(panel, exactRoute(id), { cookie: owner })).json()).status === 'failed');
    await panel.stop();
    const restarted = await launchPanel(t, f, updater.endpoint, '1.6.81');
    const row = await (await panelRequest(restarted, exactRoute(id), { cookie: owner })).json();
    assert.equal(row.operationId, id);
    assert.equal(row.status, 'failed');
    assert.equal(row.current.step, 'trigger');
    assert.notEqual(row.work.percent, 100);
    assert.equal(effects(f).filter(name => name === 'POST /update').length, 1);
    assert.equal(calls(f).length, 1);
});

test('old sidecar can still receive the update but no exact success is synthesized', async t => {
    const f = fixture(t);
    const side = await launchProcess(t, `
        const fs = require('node:fs');
        const http = require('node:http');
        const crypto = require('node:crypto');
        const server = http.createServer(async (req, res) => {
            let raw = ''; for await (const part of req) raw += part;
            const ts = req.headers['x-updater-ts'];
            const sig = crypto.createHmac('sha256', process.env.UPDATER_SECRET).update(ts + '.' + raw).digest('hex');
            fs.appendFileSync(process.env.TEST_CALLS, JSON.stringify([req.method, req.url, raw && JSON.parse(raw)]) + '\\n');
            if (req.headers['x-updater-signature'] !== sig) { res.writeHead(401).end(); return; }
            res.writeHead(req.method === 'POST' ? 202 : 200).end(JSON.stringify(req.method === 'POST'
                ? { accepted: true, version: '1.7.0' } : { state: 'success', version: '1.7.0', log: 'private-canary' }));
        });
        server.listen(0, '127.0.0.1', () => console.log('PORT=' + server.address().port));
    `, { UPDATER_SECRET: secret, TEST_CALLS: f.operations });
    const panel = await launchPanel(t, f, side.endpoint, '1.7.0');
    const owner = await cookie(panel, 'operator');
    const id = randomUUID();
    assert.equal((await panelRequest(panel, 'apply-update', { cookie: owner, id, apply: { ...applyPayload, backup: false } })).status, 202);
    const result = await until(async () => {
        const row = await (await panelRequest(panel, exactRoute(id), { cookie: owner })).json();
        return row.status === 'unknown' && row;
    });
    assert.equal(result.currentVersion, '1.7.0');
    assert.equal(result.current.step, 'trigger');
    assert.doesNotMatch(JSON.stringify(result), /private-canary/);
    assert.equal(calls(f).filter(row => row[1] === '/update').length, 1);
    assert.equal(calls(f).some(row => row[1] === '/status'), false);
    assert.equal(effects(f).includes('backup'), false);
});

test('pre-update backup failure remains local and check observation does not change effects', async t => {
    const f = fixture(t);
    const upstream = await launch(t, f);
    const panel = await launchPanel(t, f, upstream.endpoint, '1.6.81', { TEST_BACKUP_FAIL: '1' });
    const owner = await cookie(panel, 'operator');
    const id = randomUUID();
    assert.equal((await panelRequest(panel, 'apply-update', { cookie: owner, id, apply: applyPayload })).status, 202);
    const failed = await until(async () => {
        const row = await (await panelRequest(panel, exactRoute(id), { cookie: owner })).json();
        return row.status === 'failed' && row;
    });
    assert.equal(failed.current.step, 'backup');
    assert.doesNotMatch(JSON.stringify(failed), /private-backup-canary/);
    assert.equal(existsSync(f.operations), false);
    const legacy = await panelRequest(panel, 'check-updates', { cookie: owner, check: true });
    const observed = await panelRequest(panel, 'check-updates', { cookie: owner, check: true, id: randomUUID() });
    assert.equal(legacy.status, 200);
    assert.equal(observed.status, 200);
    assert.deepEqual((await legacy.json()).releases, (await observed.json()).releases);
    assert.deepEqual(effects(f).slice(4), ['releases', 'GET /status', 'update-check:fetch-releases', 'releases',
        'update-check:read-updater-status', 'update-check:succeeded']);
});

test('panel backup and dispatch order is identical without and with opt-in', async t => {
    const runs = [];
    for (const exact of [false, true]) {
        const f = fixture(t);
        const upstream = await launch(t, f);
        const panel = await launchPanel(t, f, upstream.endpoint, '1.6.81');
        const owner = await cookie(panel, 'operator');
        const accepted = await panelRequest(panel, 'apply-update', {
            cookie: owner, apply: applyPayload, ...(exact ? { id: randomUUID() } : {}),
        });
        assert.equal(accepted.status, 202);
        assert.equal(Boolean((await accepted.json()).operationId), exact);
        await until(() => existsSync(f.operations) && calls(f).length === 2);
        runs.push([effects(f), calls(f), readFileSync(join(f.root, '.env'), 'utf8')]);
    }
    assert.deepEqual(runs[0], runs[1]);
    assert.deepEqual(runs[0][0], ['password', 'releases', 'settings', 'backup', 'POST /update']);
});

test('sidecar keeps hub pull rollback order and never reports version success after failure', async t => {
    const records = [];
    for (const exact of [false, true]) {
        const f = fixture(t);
        writeFileSync(join(f.root, '.env'), 'PANEL_TAG=1.6.80\nOTHER=fixture\n');
        const { endpoint } = await launch(t, f, 'hub', { TEST_FAIL: 'pull' });
        const id = randomUUID();
        const payload = { version: '1.7.0', requestId: id, ...(exact ? { operationJournal: 1 } : {}) };
        assert.equal((await request(endpoint, 'POST', '/update', { payload })).status, 202);
        await until(async () => exact
            ? (await (await exactRead(endpoint, id)).json()).state === 'failed'
            : (await (await request(endpoint, 'GET', '/status')).json()).state === 'error');
        records.push([readFileSync(join(f.root, '.env'), 'utf8'), calls(f)]);
    }
    assert.deepEqual(records[0], records[1]);
    assert.match(records[0][0], /^PANEL_TAG=1\.6\.80\nOTHER=fixture\n/);
    assert.deepEqual(records[0][1], [['docker', ['compose', '-f', 'compose.yml', 'pull', 'backend'], null]]);
});
