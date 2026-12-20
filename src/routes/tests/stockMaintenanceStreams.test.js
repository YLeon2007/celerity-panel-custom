'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const express = require('express');

const silent = Object.freeze({ debug() {}, info() {}, warn() {}, error() {} });
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { resolve, promise }; };
const session = { authenticated: true, adminUsername: 'fixture-admin' };

// Execute the real route and import worker without loading live DB, loggers or SSH.
function load(t, routeName, deps, serviceDeps = {}) {
    const routePath = require.resolve('../panel/' + routeName);
    const servicePath = require.resolve('../../services/marzbanMigrationService');
    const helpersPath = require.resolve('../panel/helpers');
    const originals = new Map([routePath, servicePath, helpersPath].map(p => [p, require.cache[p]]));
    for (const p of originals.keys()) delete require.cache[p];
    t.after(() => { for (const [p, prior] of originals) { delete require.cache[p]; if (prior) require.cache[p] = prior; } });
    const resolve = Module._load;
    const hook = t.mock.method(Module, '_load', function (name, parent, ...rest) {
        const map = parent?.filename === routePath ? deps : parent?.filename === servicePath ? serviceDeps :
            parent?.filename === helpersPath ? {
                multer: () => ({}), ssh2: {}, '../../services/cryptoService': {}, '../../services/totpService': {},
                '../../../config': {}, '../../utils/logger': silent, '../../classicSettings': { stateDirectory: __dirname },
                '../../utils/helpers': {}, '../../utils/vlessEncryption': {},
            } : {};
        return Object.hasOwn(map, name) ? map[name] : resolve.call(this, name, parent, ...rest);
    });
    const auth = require('../panel/helpers').requireAuth;
    const router = require(routePath);
    return { router, auth, restoreHook: () => hook.mock.restore() };
}

async function mount(t, { router, auth }) {
    const app = express();
    app.use(express.json(), express.urlencoded({ extended: false }), (req, _res, next) => {
        Object.defineProperty(req, 'ip', { value: '192.0.2.10' }); // Unix sockets have no remote IP.
        if (req.get('X-Fixture-Session')) {
            req.session = session;
            req.sessionID = req.get('X-Fixture-Session');
        }
        next();
    });
    app.use('/panel', auth, router);
    const dir = fs.mkdtempSync(path.join(__dirname, '../../../.stream-'));
    // Short, private pathname Unix socket; no network or DNS.
    const socketPath = path.join(dir, 's');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => { await new Promise(resolve => server.close(resolve)); fs.rmSync(dir, { recursive: true }); });
    return (uri, { body, form, sid = 'one', origin = 'http://panel.local', onEvent } = {}) => new Promise((resolve, reject) => {
        const headers = { host: 'panel.local', origin };
        if (sid) headers['X-Fixture-Session'] = sid;
        if (body) headers['content-type'] = form ? 'application/x-www-form-urlencoded' : 'application/json';
        const req = http.request({ socketPath, path: uri, headers, agent: false, method: body ? 'POST' : 'GET' }, res => {
            let text = '', pending = '';
            const events = [];
            const result = () => ({ text, events, status: res.statusCode, headers: res.headers });
            res.setEncoding('utf8');
            res.on('data', chunk => {
                text += chunk;
                if (!res.headers['content-type']?.startsWith('text/event-stream')) return;
                pending += chunk;
                let end;
                while ((end = pending.indexOf('\n\n')) >= 0) {
                    const frame = pending.slice(0, end);
                    pending = pending.slice(end + 2);
                    const event = JSON.parse(frame.slice('data: '.length));
                    events.push(event);
                    if (onEvent?.(event) === 'stop') { resolve(result()); res.destroy(); }
                }
            });
            res.on('error', reject);
            res.on('end', () => resolve(result()));
        });
        req.setTimeout(4000, () => req.destroy(new Error(`Local fixture timed out: ${uri}`)));
        req.on('error', reject);
        req.end(body ? (form ? new URLSearchParams(body).toString() : JSON.stringify(body)) : undefined);
    });
}

const details = events => events.filter(e => e.type === 'maintenance-progress' || (e.type === 'done' && e.progress)).map(e => e.progress);
const terminal = events => events.filter(e => e.type === 'done').map(({ progress, ...event }) => event);
const dto = (detail, id, kind) => {
    assert.deepEqual(Object.keys(detail).sort(), ['current', 'events', 'kind', 'operationId', 'status', 'work']);
    assert.equal(detail.operationId, id);
    assert.equal(detail.kind, kind);
    assert.deepEqual(detail.current, { step: detail.current.step, index: 1, count: 1 });
    assert.deepEqual(Object.keys(detail.work).sort(), ['completedWeight', 'percent', 'startedAt', 'stepCount', 'stepNumber', 'totalWeight']);
    assert.deepEqual(detail.events, []);
};

test('Marzban SSE preserves the legacy receipt and measures settled fetched rows, not the advertised total', async t => {
    const latePage = deferred(), finalWrite = deferred();
    const effects = [];
    const user = username => ({ username, status: 'active' });
    const client = { get: async (_url, { params: { offset, limit } }) => {
        effects.push(['fetch', offset, limit]);
        if (limit === 1) return { data: { total: 401 } };
        if (offset === 0) return { data: { users: Array.from({ length: 100 }, (_, i) => user('user' + i)) } };
        if (offset === 200) throw new Error('private-upstream-fixture-error');
        await latePage.promise;
        return { data: { users: [user('last'), { username: 'inactive', status: 'disabled' }, null] } };
    } };
    const loaded = load(t, 'migration', {
        '../../models/settingsModel': {}, '../../services/cacheService': {}, '../../services/cryptoService': {},
        '../../services/syncService': {}, '../../utils/logger': silent, '../marzbanCompat': {},
    }, {
        axios: { post: async () => { effects.push('auth'); return { data: { access_token: 'fixture-token' } }; }, create: () => client },
        '../utils/logger': silent,
        '../models/hyUserModel': {
            find: () => ({ lean: async () => { effects.push('existing'); return []; } }),
            bulkWrite: async (batch, opt) => {
                effects.push(['write', batch.map(op => op.updateOne.filter.userId), opt]);
                if (batch.length === 1) await finalWrite.promise;
                return { upsertedCount: batch.length - (batch.length === 1 ? 0 : 1), modifiedCount: 0 };
            },
        },
    });
    const request = await mount(t, loaded);
    const start = await request('/panel/migration/start', { body: { baseUrl: 'https://fixture.invalid', username: 'fixture', password: 'private-fixture-password' } });
    assert.equal(start.status, 200);
    const { taskId } = JSON.parse(start.text);
    const uri = '/panel/migration/status/' + taskId;
    const unknown = await request('/panel/migration/status/missing?progress=1');
    assert.deepEqual(unknown.events, [{ type: 'error', message: 'Task not found' }]);
    assert.equal((await request(uri + '?progress=1', { sid: null })).headers.location, '/panel/login');
    const legacy = request(uri);
    const foreign = request(uri + '?progress=1', { sid: 'two' });
    const crossOrigin = request(uri + '?progress=1', { origin: 'https://other.invalid' });
    const observed = request(uri + '?progress=1', { onEvent(event) {
        if (event.type === 'maintenance-progress') {
            if (event.progress.work.totalWeight === null) latePage.resolve();
            if (event.progress.work.totalWeight === 103) finalWrite.resolve();
        } else if (event.type === 'progress') { // baseline control completes before the missing-meter assertion
            latePage.resolve();
            if (event.progress === 103) finalWrite.resolve();
        }
    } });
    const [oldWire, newWire, otherWire, crossWire] = await Promise.all([legacy, observed, foreign, crossOrigin]);
    assert.match(newWire.headers['content-type'], /^text\/event-stream/);
    const meter = details(newWire.events);
    assert.equal(meter.length >= 3, true, 'missing task-bound maintenance envelopes');
    meter.forEach(d => dto(d, taskId, 'marzban-migration'));
    assert.equal(meter[0].work.percent, null);
    assert.equal(meter.find(d => d.status === 'running' && d.work.totalWeight === 103).work.completedWeight, 102);
    assert.equal(meter.at(-1).status, 'failed');
    assert.equal(meter.at(-1).work.percent, 99);
    assert.equal(meter.at(-1).work.completedWeight, 103);
    assert.equal(JSON.stringify(meter).includes('private-'), false);
    for (const control of [oldWire, otherWire, crossWire]) {
        assert.deepEqual(details(control.events), []);
        assert.deepEqual(terminal(control.events), terminal(newWire.events));
        assert.equal(control.events.filter(e => e.type === 'log').length, newWire.events.filter(e => e.type === 'log').length);
    }
    assert.deepEqual(terminal(newWire.events), [{ type: 'done', success: true, error: null, imported: 100, skipped: 1, errors: 1, conflicts: [] }]);
    assert.deepEqual(effects.map(e => Array.isArray(e) && e[0] === 'write' ? [e[0], e[1].length, e[2]] : e),
        ['auth', ['fetch', 0, 1], 'existing', ['fetch', 0, 200], ['fetch', 200, 200], ['fetch', 400, 200], ['write', 100, { ordered: false }], ['write', 1, { ordered: false }]]);
});

test('native wizard POST and SSE keep create, setup, runtime sync and completion in effect order', async t => {
    const realTimeout = setTimeout;
    t.mock.method(global, 'setTimeout', (fn, ms, ...args) => {
        const timer = realTimeout(fn, ms, ...args);
        return ms === 600000 ? timer.unref() : timer;
    });
    const effects = [], syncGate = deferred(), syncEntered = deferred();
    let failSync = false;
    const nodes = new Map();
    const setup = name => async () => { effects.push(name); return { success: true, logs: [name + ' log'] }; };
    const loaded = load(t, 'wizard', {
        '../../models/hyNodeModel': {
            findOne: async () => null,
            create: async row => { effects.push('create-' + row.type); row._id = row.type; nodes.set(row._id, row); return row; },
            updateMany: async () => { effects.push('assign-group'); },
            findById: async id => nodes.get(id),
            findByIdAndUpdate: async () => { effects.push('persist-hysteria-status'); },
        },
        '../../models/hyUserModel': { findOne: async () => ({ _id: 'admin', userId: 'admin' }),
            updateOne: async () => { effects.push('update-admin'); },
            findById: async () => ({ userId: 'admin', subscriptionToken: 'private-starter-token' }) },
        '../../models/serverGroupModel': {
            findOneAndUpdate: async () => { effects.push('ensure-group'); return { _id: 'group', name: 'Fixture access' }; },
        },
        '../../models/settingsModel': {
            get: async () => ({ deployment: { completed: false } }),
            update: async values => { assert.equal(values['deployment.completed'], true); effects.push('complete'); },
        },
        '../../services/cryptoService': { encrypt: () => 'encrypted-fixture', generateNodeSecret: () => 'fixture' },
        '../../services/sshKeyService': {},
        '../../services/nodeSetup': { generateAgentToken: () => 'fixture', setupNode: setup('setup-hysteria'), setupXrayNodeWithAgent: setup('setup-xray') },
        '../../services/rebuildRelayRoleGuard': { withNodeWriterFence: fn => fn({}, async () => {}), describeRoleError: () => null },
        '../../services/rebuildLocks': {},
        '../../services/syncService': { finishXraySetup: async () => {
            effects.push('sync-xray');
            syncEntered.resolve();
            await syncGate.promise;
            if (failSync) return { success: false, xray_status: 'error', xray_verification: 'failed', logs: ['private runtime failure'] };
            return { success: true, xray_status: 'online', xray_verification: 'verified', logs: ['sync log'] };
        } },
        '../../../config': { BASE_URL: 'https://panel.invalid' }, '../../utils/logger': silent,
        './helpers': { invalidateOnboardingCache: () => { effects.push('invalidate-onboarding'); } },
        '../../utils/helpers': { invalidateGroupsCache: async () => { effects.push('invalidate-groups'); },
            invalidateNodesCache: async () => { effects.push('invalidate-nodes'); } },
    });
    const request = await mount(t, loaded);
    const submit = () => request('/panel/wizard/self-host', { form: true, body: {
        installHysteria: 'on', installXray: 'on', 'ssh.ip': '192.0.2.20', 'ssh.password': 'private-ssh-fixture',
    } });
    const post = await submit();
    assert.equal(post.status, 302);
    assert.match(post.headers.location, /^\/panel\/wizard\/progress\/[a-f0-9-]+$/);
    await syncEntered.promise;
    const id = post.headers.location.split('/').at(-1);
    const uri = post.headers.location + '/stream';
    const legacy = request(uri);
    const other = request(uri + '?progress=1', { sid: 'another' });
    let sawMeter = false;
    const observed = request(uri + '?progress=1', { onEvent(event) {
        if (event.type === 'maintenance-progress') {
            sawMeter = true;
            if (event.progress.current.step === 'sync-xray') {
                assert.equal(effects.at(-1), 'sync-xray');
                syncGate.resolve();
            }
        } else if (!sawMeter && event.type === 'log' && event.message === 'setup-xray log') syncGate.resolve();
    } });
    const [oldWire, newWire, otherWire] = await Promise.all([legacy, observed, other]);
    const meter = details(newWire.events);
    assert.deepEqual(meter.map(d => [d.current.step, d.status]), [
        ['create-nodes', 'running'], ['prepare-access', 'running'], ['setup-hysteria', 'running'],
        ['setup-xray', 'running'], ['sync-xray', 'running'], ['complete-onboarding', 'running'], ['complete-onboarding', 'succeeded'],
    ]);
    meter.forEach(d => { dto(d, id, 'onboarding-wizard'); assert.equal(d.work.percent, null); });
    assert.deepEqual(meter.map(d => d.work.stepNumber), [1, 2, 3, 4, 5, 6, 6]);
    assert.ok(meter.every(d => d.work.stepCount === 6 && Number.isFinite(Date.parse(d.work.startedAt))));
    assert.doesNotMatch(JSON.stringify(meter), /private-|Fixture access|192\.0\.2\./);
    for (const control of [oldWire, otherWire]) {
        assert.deepEqual(details(control.events), []);
        assert.deepEqual(terminal(control.events), terminal(newWire.events));
        assert.deepEqual(control.events.filter(e => e.type === 'log'), newWire.events.filter(e => e.type === 'log'));
    }
    assert.equal(terminal(newWire.events)[0].starterSubscription.token, 'private-starter-token');
    const throughSync = ['create-hysteria', 'create-xray', 'invalidate-nodes', 'ensure-group', 'assign-group',
        'update-admin', 'invalidate-groups', 'invalidate-nodes', 'setup-hysteria', 'persist-hysteria-status',
        'setup-xray', 'sync-xray'];
    assert.deepEqual(effects, [...throughSync, 'invalidate-nodes', 'complete', 'invalidate-onboarding']);

    failSync = true;
    effects.length = 0;
    nodes.clear();
    const failure = await submit();
    assert.equal(failure.status, 302);
    const failureId = failure.headers.location.split('/').at(-1);
    assert.notEqual(failureId, id);
    const failedUri = failure.headers.location + '/stream';
    const [failedOld, failedObserved] = await Promise.all([request(failedUri), request(failedUri + '?progress=1')]);
    assert.deepEqual(terminal(failedOld.events), terminal(failedObserved.events));
    assert.deepEqual(terminal(failedObserved.events), [{ type: 'done', success: false, xray_status: 'error',
        xray_verification: 'failed', starterSubscription: null }]);
    const failedMeter = details(failedObserved.events);
    failedMeter.forEach(d => dto(d, failureId, 'onboarding-wizard'));
    assert.deepEqual(failedMeter.map(d => [d.current.step, d.status]), [...meter.slice(0, 5).map(d => [d.current.step, d.status]), ['sync-xray', 'failed']]);
    assert.doesNotMatch(JSON.stringify(failedMeter), /private runtime failure/);
    assert.deepEqual(effects, [...throughSync, 'invalidate-nodes']);
    loaded.restoreHook();
});
