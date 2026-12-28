'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const batchId = '11111111-1111-4111-8111-111111111111';
const operationId = '22222222-2222-4222-8222-222222222222';
const principal = { adminId: 'a'.repeat(24), authVersion: 1 };
const applyWitness = { linkId: 'a'.repeat(24), nodeIds: ['b'.repeat(24), 'c'.repeat(24)], startedAt: 1, confirmedAt: 2, ...principal };
const reply = { batchId, operationId, applied: 'settled', traffic: { main: 'unverified', geo: 'not-applicable' }, subscription: 'unverified' };

function fixture() {
    const { mountRebuildChainSubscriptionCheck } = require('../rebuildChainSubscriptionCheck');
    const handlers = new Map(), calls = [];
    const now = 100;
    const row = { status: 'succeeded', expires: now + 1, sessionId: 'session', actor: 'admin', chainCheck: applyWitness };
    const applyStatuses = new Map([[operationId, row]]);
    const Link = {};
    const read = (req, res, next) => req.scope ? next() : res.sendStatus(403);
    const chainSession = (req, res, next) => req.apiKey || !req.session?.authenticated ? res.sendStatus(403) : next();
    const lockNoStore = (_req, res, next) => { res.cacheControl = 'no-store'; res.cors = false; return next(); };
    const draftOrigin = (req, res, next) => req.sameOrigin ? next() : res.sendStatus(403);
    const router = { get(path, ...handlersForPath) { assert.equal(path, '/rebuild/chain-drafts/:batchId/checks/:operationId'); handlers.set('GET', handlersForPath); } };
    mountRebuildChainSubscriptionCheck(router, { Link, read, chainSession, lockNoStore, draftOrigin, applyStatuses,
        journalBinding: () => 'd'.repeat(64), now: () => now, liveAuthority: () => true,
        async readCheck(input) { calls.push(input); return reply; } });
    async function request(patch = {}) {
        const req = { method: 'GET', scope: true, sameOrigin: true, sessionID: 'session',
            session: { authenticated: true, adminUsername: 'admin', ...principal }, params: { batchId, operationId }, query: {}, ...patch };
        const res = { status: 200, cors: true, sendStatus(status) { this.status = status; }, json(body) { this.body = body; } };
        const stack = [...handlers.get('GET')];
        await (function next() { return stack.shift()(req, res, next); })();
        return res;
    }
    return { request, row, calls, Link };
}

test('the route checks only an exact original Apply in the same panel session and actor', async () => {
    const f = fixture();
    const result = await f.request();
    assert.equal(result.status, 200);
    assert.equal(result.cacheControl, 'no-store');
    assert.equal(result.cors, false);
    assert.deepEqual(result.body, reply);
    assert.deepEqual(f.calls, [{ Link: f.Link, owner: 'd'.repeat(64), batchId, operationId, apply: applyWitness }]);
});

test('missing scope, API key, foreign origin/actor/session, and caller-supplied selectors make zero reads', async () => {
    const f = fixture();
    for (const [options, status] of [
        [{ scope: false }, 403], [{ apiKey: true }, 403], [{ sameOrigin: false }, 403],
        [{ sessionID: 'other' }, 404], [{ session: { authenticated: true, adminUsername: 'other' } }, 404],
        [{ session: { authenticated: true, adminUsername: 'admin', ...principal, authVersion: 2 } }, 404],
        [{ method: 'HEAD' }, 404], [{ params: { batchId, operationId: `${operationId}\n` } }, 404],
        [{ query: { subscriber: 'untrusted' } }, 404],
    ]) {
        const result = await f.request(options);
        assert.equal(result.status, status);
        assert.equal(result.body, undefined);
        assert.equal(result.cacheControl, 'no-store');
    }
    assert.deepEqual(f.calls, []);
});

test('expired, unknown, or generic status without the captured scope makes zero reads', async () => {
    for (const fields of [{ expires: 100 }, { status: 'unknown' }, { chainCheck: undefined }]) {
        const f = fixture();
        Object.assign(f.row, fields);
        assert.equal((await f.request()).status, 404);
        assert.deepEqual(f.calls, []);
    }
});

test('witness construction admits only the stock link and bounded, unique report roster', () => {
    const { chainApplyWitness } = require('../rebuildChainSubscriptionCheck');
    const { linkId, nodeIds, startedAt, confirmedAt } = applyWitness;
    const nodes = nodeIds.map(nodeId => ({ nodeId, profiles: [{ profile: 'main', change: 'replace' }] }));
    assert.deepEqual(chainApplyWitness(linkId, nodes, startedAt, confirmedAt, principal), applyWitness);
    for (const args of [[linkId, nodes, 2, 2], [linkId, [nodes[0], nodes[0]], 1, 2], [linkId, [{}], 1, 2],
        [`${linkId}\n`, nodes, 1, 2], [linkId, Array.from({ length: 34 }, () => nodes[0]), 1, 2],
        [linkId, nodeIds.map(nodeId => ({ nodeId, profiles: [{ change: 'unchanged' }] })), 1, 2]]) {
        assert.equal(chainApplyWitness(...args, principal), undefined);
    }
    assert.equal(chainApplyWitness(linkId, nodes, startedAt, confirmedAt, { ...principal, authVersion: null }), undefined);
});

test('mounted exact GET reads a signed current session without Redis touch/adoption, rejects foreign origin and suppresses delivery after revocation', async t => {
    const express = require('express');
    const { request } = require('node:http');
    const { mkdtemp, rm } = require('node:fs/promises');
    const { join } = require('node:path');
    const { tmpdir } = require('node:os');
    const { createRequire } = require('node:module');
    const { sign } = createRequire(require.resolve('cookie-parser'))('cookie-signature');
    const { chainCheckSession, isChainCheckPath, mountRebuildChainSubscriptionCheck } = require('../rebuildChainSubscriptionCheck');
    const cookieSecret = 'offline-cookie-signing-fixture';
    const cookie = sid => `connect.sid=${encodeURIComponent(`s:${sign(sid, cookieSecret)}`)}`;
    const calls = [];
    const session = { authenticated: true, adminUsername: 'admin', adminId: 'a'.repeat(24), authVersion: 1 };
    let revokeDuringRead = false;
    let rotateSameSidDuringRead = false;
    let authority, leasePin;
    const store = new Proxy({ get(sid, cb) {
        calls.push('get');
        cb(null, sid === 'legacy' ? { authenticated: true, adminUsername: 'admin' } : session);
    } }, { get(target, key) {
        if (key in target) return target[key];
        calls.push(`forbidden:${String(key)}`);
        throw Error('not a permitted store call');
    } });
    const sessions = {
        getStoredSession: (source, sid) => new Promise((resolve, reject) => source.get(sid, (err, value) => err ? reject(err) : resolve(value))),
        binding: value => value.authVersion === 1 && value.adminId,
        async acquireResponseLease(input) {
            calls.push('admin-read');
            assert.deepEqual(Object.keys(input), ['session', 'sessionID']);
            authority = new AbortController();
            leasePin = { id: session.adminId, username: session.adminUsername, version: session.authVersion };
            return { admitted: true, pin: leasePin, signal: authority.signal, close: () => authority.abort() };
        },
    };
    const app = express();
    const router = express.Router({ caseSensitive: true, strict: true });
    const ingress = chainCheckSession({ store, secret: cookieSecret, sessions, redisReady: () => true });
    const allow = (_req, _res, next) => next();
    const row = { status: 'succeeded', expires: Date.now() + 10000, sessionId: 'owner', actor: 'admin', chainCheck: applyWitness };
    mountRebuildChainSubscriptionCheck(router, { Link: {}, lockNoStore: allow, read: allow, chainSession: allow, draftOrigin: allow,
        applyStatuses: new Map([[operationId, row]]), journalBinding: () => 'b'.repeat(64), async readCheck() {
            calls.push('batch-and-links');
            if (revokeDuringRead) authority.abort();
            if (rotateSameSidDuringRead) {
                leasePin.version++; // The existing same-SID rotation preserves the lease.
                assert.equal(authority.signal.aborted, false);
            }
            return { ...reply, raw: 'discarded-private-value' };
        } });
    app.use((_req, res, next) => { res.set('Access-Control-Allow-Origin', 'http://third-party.invalid'); next(); });
    const entry = require('node:fs').readFileSync(require.resolve('../../../index.js'), 'utf8');
    const first = entry.indexOf("if (rebuildEnabled) app.use('/api/cascade', (req, res, next) => {");
    const last = entry.indexOf('app.use((req, res, next) => {\n    if (panelAdminSessions.isUpdateSessionProbe(req))', first);
    assert.ok(first >= 0 && last > first, 'actual composition-root mount must exist before session middleware');
    new Function('app', 'rebuildEnabled', 'isChainCheckPath', 'rebuildChainCheckSession', 'rebuildCascadeRouter',
        entry.slice(first, last))(app, true, isChainCheckPath, ingress, { chainCheckRouter: router });
    app.use((_req, res) => { calls.push('generic-middleware'); return res.sendStatus(500); });
    const dir = await mkdtemp(join(tmpdir(), 'c3check-'));
    const socketPath = join(dir, 'x');
    let server;
    t.after(async () => {
        if (server?.listening) await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
        await rm(dir, { recursive: true, force: true });
    });
    await new Promise((resolve, reject) => { server = app.listen(socketPath, resolve).on('error', reject); });
    const path = `/api/cascade/rebuild/chain-drafts/${batchId}/checks/${operationId}`;
    const send = ({ suffix = '', method = 'GET', ...headers } = {}) => new Promise((resolve, reject) => {
        const req = request({ socketPath, agent: false, method, path: `${path}${suffix}`,
            headers: { Host: 'panel.invalid', Origin: 'http://panel.invalid', 'Sec-Fetch-Site': 'same-origin', Cookie: cookie('owner'), ...headers } }, res => {
            let body = '';
            res.setEncoding('utf8').on('data', part => { body += part; }).on('end', () => resolve({ res, body })).on('error', reject);
        });
        req.on('error', reject).end();
    });
    const check = async (options, status, ledger) => {
        calls.length = 0;
        const { res, body } = await send(options);
        assert.equal(res.statusCode, status);
        assert.equal(res.headers['cache-control'], 'no-store');
        assert.equal(res.headers['access-control-allow-origin'], undefined);
        assert.equal(res.headers['set-cookie'], undefined);
        assert.deepEqual(calls, ledger);
        if (status === 200) assert.deepEqual(JSON.parse(body), reply);
    };
    await check({}, 200, ['get', 'admin-read', 'batch-and-links']);
    await check({ suffix: '?subscriber=untrusted' }, 404, []);
    await check({ method: 'HEAD' }, 404, []);
    await check({ Origin: 'http://another.invalid' }, 403, []);
    await check({ 'X-API-Key': 'synthetic-disallowed' }, 403, []);
    await check({ Cookie: 'connect.sid=unsigned' }, 401, []);
    await check({ Cookie: cookie('legacy') }, 401, ['get']);
    await check({ Cookie: cookie('wrong-owner') }, 404, ['get', 'admin-read']);
    revokeDuringRead = true;
    await check({}, 404, ['get', 'admin-read', 'batch-and-links']);
    revokeDuringRead = false;
    rotateSameSidDuringRead = true;
    await check({}, 404, ['get', 'admin-read', 'batch-and-links']);
});
