'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { createAdminAdmission, adminAdmissionStatus } = require('../panelAdminAdmission');

const adminId = '111111111111111111111111';
const nodeId = '222222222222222222222222';
const token = '154a44ee-1d7c-469a-a1a0-d085e18384f4';
const actor = { _id: adminId, username: 'alice' };
const request = () => ({ sessionID: 'original-sid', session: { authenticated: true, adminId, authVersion: 0, adminUsername: 'alice' } });
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };
const fixture = (readLock = async () => null) => {
    let version = 0;
    const admission = createAdminAdmission({ readAdmin: async session => session.authVersion === version ? actor : null, readLock });
    return { ...admission, revoke: () => version++ };
};

for (const deleting of [true, false]) {
    test(`operation first: exact actor blocks ${deleting ? 'delete' : 'reset'} until worker ends`, async () => {
        const f = fixture();
        const pending = deferred();
        const start = f.startPanelOperation(request(), 'l2tp-install', { nodeId }, () => pending.promise);
        const revoke = f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting }));
        pending.resolve('original receipt');
        const op = await start;
        assert.equal(op.claimed, 'original receipt');
        assert.deepEqual(await revoke, { operation: 'l2tp-install', href: `/panel/l2tp#relay-${nodeId}` });
        assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker({ _id: 'another', username: 'alice' }, { deleting })), null);
        assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker({ _id: 'another', username: 'bob' }, { deleting })), null);
        op.finish(); // an unknown terminal receipt remains a receipt, not active work
        op.finish();
        assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting })), null);
    });

    test(`${deleting ? 'delete' : 'reset'} first: stale request never reaches claim`, async () => {
        const f = fixture();
        const release = deferred();
        const revoke = f.withAdminBoundary(async () => {
            assert.equal(await f.readRevocationBlocker(actor, { deleting }), null);
            await release.promise;
            f.revoke();
        });
        let effects = 0;
        const late = f.startPanelOperation(request(), 'rebuild-apply', {}, () => effects++);
        release.resolve();
        await revoke;
        await assert.rejects(late, error => adminAdmissionStatus(error) === 401);
        assert.equal(effects, 0);
    });
}

const persisted = extra => ({ _id: 'apply', token, allowStaleUnlock: false, installRecovery: {
    version: 2, phase: 'ready', ownerDigest: createHash('sha256').update(token).digest('hex'), actor: 'alice', nodeId,
    backupId: '1'.repeat(32), seal: 'a'.repeat(64), stateHash: 'b'.repeat(64), copiesHash: 'c'.repeat(64), prior: null, packagePreparation: null,
}, ...extra });

test('only stock-recoverable name-bound install receipt vetoes deletion', async () => {
    let lock = persisted();
    let reads = 0;
    const f = fixture(async () => { reads++; return lock; });
    const read = (target, deleting) => f.withAdminBoundary(() => f.readRevocationBlocker(target, { deleting }));
    assert.equal(await read(actor, false), null);
    assert.equal(reads, 0);
    const expected = { operation: 'l2tp-install-recovery', href: `/panel/l2tp#relay-${nodeId}` };
    assert.deepEqual(await read(actor, true), expected);
    assert.equal(await read({ _id: 'other', username: 'Alice' }, true), null);
    lock = persisted({ installRecoveryClaim: { id: token, phase: 'retryable' } });
    assert.deepEqual(await read(actor, true), expected);
    const brokenReceipt = persisted();
    delete brokenReceipt.installRecovery.seal;
    for (const row of [persisted({ installRecoveryClaim: { id: token, phase: 'active' } }), persisted({ installRecoveryClaim: token }),
        persisted({ token: 'not-the-generation' }), persisted({ cutover: null }), brokenReceipt,
        { ...persisted(), installRecovery: { ...persisted().installRecovery, phase: 'installing' } },
        { _id: 'apply', membershipOperation: {} }, { _id: 'apply', cutover: {} }, { _id: 'apply', binaryUpdate: {} },
        { _id: 'apply', restore: true }, { _id: 'apply', cleanupConsent: { actor: 'alice' } }]) {
        lock = row;
        assert.equal(await read(actor, true), null);
    }
});

test('unavailable reads fail closed and claim failure does not wedge the queue', async () => {
    const dbError = new Error('offline database');
    const f = fixture(async () => { throw dbError; });
    await assert.rejects(f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })), error => error === dbError);
    await assert.rejects(f.startPanelOperation(request(), 'update', {}, () => { throw dbError; }), error => error === dbError);
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false })), null);
    const denied = createAdminAdmission({ readAdmin: async () => { throw dbError; } });
    await assert.rejects(denied.startPanelOperation(request(), 'update', {}, () => assert.fail('must not claim')),
        error => adminAdmissionStatus(error) === 503);
    assert.equal(adminAdmissionStatus({ code: 'PANEL_SESSION_REQUIRED' }), undefined);
});

test('nested entry rejects instead of self-deadlocking, queued worker can still finish', async () => {
    const f = fixture();
    await assert.rejects(f.withAdminBoundary(() => f.withAdminBoundary(() => assert.fail())), /non-reentrant/);
    assert.equal(await f.withAdminBoundary(() => 'next'), 'next');
});

test('an exact admitted sidecar receipt blocks only while positively running', async () => {
    const f = fixture();
    let status = true;
    let probeCalls = 0;
    await f.startPanelOperation(request(), 'update', {}, (_finish, observeRunning) => {
        observeRunning(async () => { probeCalls++; return status; });
    });
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker({ _id: 'other', username: 'bob' }, { deleting: false })), null);
    assert.equal(probeCalls, 0);
    assert.deepEqual(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false })),
        { operation: 'update', href: '/panel/settings?tab=maintenance#updateCard' });
    status = undefined;
    await assert.rejects(f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false })), /unavailable/);
    status = false;
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false })), null);
    status = true;
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false })), null);
    assert.equal(probeCalls, 3);
});

test('real binary queue claims only after identity recheck and an unknown receipt keeps its owner', async () => {
    const { createNodeBinaryUpdates } = require('../nodeBinaryUpdates');
    const f = fixture();
    const load = deferred(), worker = deferred(), dispatched = deferred(), settled = deferred();
    const rows = new Map();
    const owner = 'original binding';
    const service = createNodeBinaryUpdates({
        loadRoster: async () => { await load.promise; return [{ _id: nodeId, name: 'node' }]; },
        resolveRelease: async () => ({ version: '26.11.9' }),
        withNode: async (_node, _op, execute) => execute({}),
        updateNode: async () => { dispatched.resolve(); await worker.promise; return { status: 'unknown' }; },
        store: { get: async (binding, id) => [...rows.values()].find(row => row.owner === binding && row._id === id),
            insert: async row => { rows.set(row._id, structuredClone(row)); },
            save: async row => { rows.set(row._id, structuredClone(row)); if (row.status === 'unknown') settled.resolve(); } },
    });
    const payload = { kind: 'xray', nodeIds: [nodeId], canaryId: nodeId };
    const start = req => service.start(owner, payload, claim => f.startPanelOperation(req, 'node-binary-update', {}, claim));
    const stale = start(request());
    await f.withAdminBoundary(async () => {
        assert.equal(await f.readRevocationBlocker(actor, { deleting: false }), null);
        f.revoke();
    });
    load.resolve();
    try { await assert.rejects(stale, error => adminAdmissionStatus(error) === 401); }
    catch (error) { worker.resolve(); throw error; }
    assert.equal(rows.size, 0);

    const current = request();
    current.session.authVersion = 1;
    const { operationId } = await start(current);
    try {
        await dispatched.promise;
        assert.equal(await f.withAdminBoundary(async () => (await f.readRevocationBlocker(actor, { deleting: false })).operation), 'node-binary-update');
        assert.equal(await service.get('another binding', operationId), null);
    } finally { worker.resolve(); }
    await settled.promise;
    await new Promise(done => setImmediate(done));
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })), null);
    assert.equal((await service.get(owner, operationId)).status, 'unknown');
});

test('L2TP mutation without opt-in journal is gated; client reply loss releases only its live marker', async () => {
    const { observedRoute } = require('../../routes/panel/rebuildRelayInstallProgress');
    const f = fixture();
    const req = { ...request(), path: `/rebuild/relays/${nodeId}/l2tp/install`, headers: {} };
    const entered = deferred(), worker = deferred();
    const dropped = new Error('fixture reply dropped');
    const action = observedRoute('l2tp-install', async () => {
        entered.resolve(); await worker.promise; throw dropped;
    }, undefined, f.runPanelOperation);
    const inFlight = action(req, {}, () => {});
    const rejection = assert.rejects(inFlight, error => error === dropped);
    try {
        await entered.promise;
        assert.deepEqual(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })),
            { operation: 'l2tp-install', href: `/panel/l2tp#relay-${nodeId}` });
    } finally { worker.resolve(); await rejection; }
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })), null);
    await f.withAdminBoundary(f.revoke);
    const replies = [];
    const res = { status: code => ({ json: body => replies.push({ code, body }) }) };
    await action(req, res, () => {});
    assert.deepEqual(replies, [{ code: 401, body: { error: { code: 'PANEL_SESSION_REQUIRED' } } }]);
    const preview = observedRoute('l2tp-retire', (_req, _res, _next, acknowledge) => { acknowledge('succeeded'); return 'preview'; },
        undefined, () => assert.fail('read-only preview must not take writer admission'));
    assert.equal(await preview({ ...req, path: `/rebuild/relays/${nodeId}/retire/preview` }, {}), 'preview');
});

test('L2TP Remove keeps the settled receipt when the redirect cannot be sent', async () => {
    const Module = require('node:module');
    const filename = require.resolve('../../routes/panel/rebuildRelayRemove');
    const isolated = new Module(filename, module);
    isolated.filename = filename;
    isolated.paths = module.paths;
    const nativeRequire = Module.createRequire(filename);
    let calls = 0;
    const events = [];
    isolated.require = id => {
        if (id === '../../services/rebuildMode') return { isRebuildEnabled: () => true };
        if (id === './rebuildL2tpObservation') return { observe: () => status => events.push(status) };
        if (id === '../../services/rebuildService') return { createRebuildService: () => ({
            confirmRemoveRelay: async id => { calls++; return { status: 'not_installed', nodeId: id }; },
        }) };
        return nativeRequire(id);
    };
    Module._extensions['.js'](isolated, filename);
    const route = isolated.exports;
    const req = { ...request(), method: 'GET', params: { id: nodeId }, headers: {}, accepts: () => 'html' };
    const ticket = route.issueRemovalTicket(req, { confirmable: true, nodeId });
    assert.ok(ticket);
    const dropped = new Error('response delivery failed');
    const res = { locals: {}, set() {}, redirect(status, href) { events.push({ status, href }); throw dropped; } };
    const submit = () => route.submitRemoval({ ...req, method: 'POST', body: { decision: 'confirm', ticket } },
        res, undefined, status => events.push(status));
    const result = await submit().then(() => null, error => error);
    assert.deepEqual(events, ['removed', 'succeeded', { status: 303, href: '/panel/l2tp' }]);
    assert.equal(result, dropped);
    assert.equal(calls, 1);
});

for (const initiallyUnavailable of [false, true]) test(`a lost update reply keeps exact actor pinned (initial read ${initiallyUnavailable ? 'unavailable' : 'running'})`, async t => {
    const { mkdtempSync, rmSync } = require('node:fs');
    const { tmpdir } = require('node:os');
    const { join } = require('node:path');
    const Module = require('node:module');
    const stateDirectory = mkdtempSync(join(tmpdir(), 'panel-admission-update-'));
    t.after(() => rmSync(stateDirectory, { recursive: true, force: true }));
    const f = fixture();
    const filename = require.resolve('../updateService');
    const isolated = new Module(filename, module);
    isolated.filename = filename;
    isolated.paths = module.paths;
    const nativeRequire = Module.createRequire(filename);
    isolated.require = id => {
        if (id === '../classicSettings') return { stateDirectory };
        if (id === '../utils/logger') return { error() {}, warn() {} };
        if (id === './cacheService') return {};
        if (id === './panelAdminAdmission') return f;
        return nativeRequire(id);
    };
    const oldUrl = process.env.UPDATER_URL, oldSecret = process.env.UPDATER_SECRET;
    process.env.UPDATER_URL = 'http://sidecar.fixture.invalid';
    process.env.UPDATER_SECRET = 'synthetic-updater-authentication-key';
    try { Module._extensions['.js'](isolated, filename); }
    finally {
        if (oldUrl === undefined) delete process.env.UPDATER_URL; else process.env.UPDATER_URL = oldUrl;
        if (oldSecret === undefined) delete process.env.UPDATER_SECRET; else process.env.UPDATER_SECRET = oldSecret;
    }
    const update = isolated.exports;
    const calls = [];
    let state = initiallyUnavailable ? 'unavailable' : 'running', startedAt;
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        calls.push([options.method, url]);
        if (options.method === 'POST') {
            assert.equal(new URL(url).pathname, '/update');
            assert.equal(JSON.parse(options.body).requestId, token);
            startedAt = Date.now();
            throw new Error('fixture transport lost accepted reply');
        }
        assert.equal(new URL(url).search, `?operationId=${token}`);
        if (state === 'unavailable') throw new Error('fixture status temporarily unavailable');
        return Response.json({ operationId: token, version: '1.9.0', state, mode: 'hub', step: 'pull', startedAt });
    });
    await update.startPanelUpdate(request(), '1.9.0', { backup: false, operationId: token, binding: 'original' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(update.getUpdateFlow().state, 'error', 'lost launch reply is not a confirmed successful dispatch');
    const read = () => f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: false }));
    if (initiallyUnavailable) await assert.rejects(read(), /temporarily unavailable/);
    state = 'running';
    assert.deepEqual(await read(), { operation: 'update', href: '/panel/settings?tab=maintenance#updateCard' });
    state = 'unknown';
    assert.equal(await read(), null);
    const receipt = await update.readExactUpdate(token);
    assert.deepEqual([receipt.operationId, receipt.kind, receipt.targetVersion, receipt.status],
        [token, 'update', '1.9.0', 'unknown']);
    assert.equal(Object.hasOwn(receipt, 'binding'), false);
    assert.equal(calls.filter(([method]) => method === 'POST').length, 1);
});

test('mounted Rebuild Resolve checks identity before its detached claim and keeps the original receipt', async () => {
    const express = require('express');
    const { routerForRebuild } = require('../../routes/cascadeRebuild');
    const { issuePanelCsrfToken } = require('../../routes/panel/csrf');
    const { request: http } = require('./helpers/rebuildPanelRequest');
    const f = fixture();
    const app = express();
    const entered = deferred(), worker = deferred();
    let effects = 0;
    const service = { async resolveMembershipOperation() {
        effects++;
        entered.resolve();
        await worker.promise;
        return { operationId: token, status: 'succeeded', applyOutcome: 'applied' };
    } };
    app.use('/api/cascade', routerForRebuild({ service, env: {}, Link: {}, Node: {}, State: {},
        operations: {}, operationSessionSecret: 'synthetic-test-key', admitPanel: f.startPanelOperation }));
    const req = request();
    const csrf = issuePanelCsrfToken(req);
    const path = `/api/cascade/rebuild/operations/${token}`;
    const send = (method, sessionID = req.sessionID) => http(app, method === 'POST' ? `${path}/resolve` : path,
        { ...req, sessionID, method, headers: { origin: 'http://panel.fixture.invalid', 'content-type': 'application/json',
            'content-length': '2', 'x-csrf-token': csrf } });
    await f.withAdminBoundary(f.revoke);
    try {
        const denied = await send('POST');
        assert.equal(denied.status, 401);
        assert.equal(effects, 0);
        assert.equal((await send('GET')).status, 404);
        req.session.authVersion++;
        const accepted = await send('POST');
        assert.equal(accepted.status, 202);
        await entered.promise;
        assert.deepEqual(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })),
            { operation: 'rebuild-resolve', href: '/panel/network' });
        assert.equal((await send('GET', 'other-sid')).status, 404);
    } finally { worker.resolve(); }
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(await f.withAdminBoundary(() => f.readRevocationBlocker(actor, { deleting: true })), null);
    assert.equal(JSON.parse((await send('GET')).body).status, 'succeeded');
    assert.equal(effects, 1);
});
