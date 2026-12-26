'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const express = require('express');

const silent = Object.freeze({ debug() {}, info() {}, warn() {}, error() {} });
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { resolve, promise }; };
const session = { authenticated: true, adminUsername: 'fixture-admin', adminId: '5f0000000000000000000001', authVersion: 0 };

// Execute the real route and import worker without loading live DB, loggers or SSH.
function load(t, routeName, deps, serviceDeps = {}) {
    const routePath = require.resolve('../panel/' + routeName);
    const servicePath = require.resolve('../../services/marzbanMigrationService');
    const sessionPath = require.resolve('../../services/panelAdminSessions');
    const helpersPath = require.resolve('../panel/helpers');
    const originals = new Map([routePath, servicePath, sessionPath, helpersPath].map(p => [p, require.cache[p]]));
    for (const p of originals.keys()) delete require.cache[p];
    t.after(() => { for (const [p, prior] of originals) { delete require.cache[p]; if (prior) require.cache[p] = prior; } });
    const resolve = Module._load;
    const hook = t.mock.method(Module, '_load', function (name, parent, ...rest) {
        const map = parent?.filename === routePath ? deps : parent?.filename === servicePath ? serviceDeps :
            parent?.filename === sessionPath ? {
                '../utils/logger': silent,
                '../models/adminModel': { findById(id) {
                    assert.equal(id, session.adminId);
                    return { read() { return this; }, readConcern() { return this; }, setOptions() { return this; },
                        lean() { return this; }, async exec() { return { _id: id, username: session.adminUsername, authVersion: 0 }; } };
                } },
            } : parent?.filename === helpersPath ? {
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
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stream-'));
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
            find: (_filter, projection) => ({ read(preference) {
                assert.equal(preference, 'primary');
                assert.deepEqual(projection, { userId: 1, _id: 0 });
                return this;
            }, readConcern(level) { assert.equal(level, 'local'); return this; }, lean: async () => { effects.push('existing'); return []; } }),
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
        ['auth', ['fetch', 0, 1], ['fetch', 0, 200], ['fetch', 200, 200], ['fetch', 400, 200],
            'existing', ['write', 100, { ordered: false }], 'existing', ['write', 1, { ordered: false }]]);
});
