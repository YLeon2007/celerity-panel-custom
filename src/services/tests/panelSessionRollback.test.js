'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { performance } = require('node:perf_hooks');
const { setImmediate: nextTurn, setTimeout: delay } = require('node:timers/promises');
const { Types } = require('mongoose');
const Admin = require('../../models/adminModel');

const adminId = '000000000000000000000001';
const cookie = { expires: '2099-01-01T00:00:00.000Z' };
const active = { cookie, authenticated: true, adminId, adminUsername: 'panel-test-admin', authVersion: 2 };
const stale = { ...active, authVersion: 1 };
const pending = { cookie, panelTotpPending: { type: 'login' } };
const apiPending = { cookie, apiLogin2faPending: { username: active.adminUsername } };
const foreign = { cookie, language: 'en', note: 'unrelated' };
const legacy = { cookie, authenticated: true, adminUsername: active.adminUsername };
const safeRefusal = { code: 'PANEL_ROLLBACK_SESSION_CLEANUP_FAILED', message: 'Panel session cleanup could not be confirmed' };

function modelAdmin(t, { legacy = false, readError } = {}) {
    const row = { _id: new Types.ObjectId(adminId), username: active.adminUsername, ...(legacy ? {} : { authVersion: 2 }) };
    t.mock.method(Admin.collection, 'findOne', async filter => {
        if (readError) throw readError;
        return String(filter._id) === adminId || filter.username === row.username ? row : null;
    });
}

function fixture(rows, faults = {}) {
    const db = new Map(Object.entries(rows));
    const calls = { ids: 0, get: [], destroy: [] };
    const store = {
        ids(cb) {
            calls.ids++;
            if (faults.ids) return faults.ids(cb, [...db.keys()], calls.ids);
            cb(null, [...db.keys()]);
        },
        get(sid, cb) {
            calls.get.push(sid);
            if (faults.get) return faults.get(sid, cb, db.get(sid), calls.ids);
            cb(null, db.get(sid));
        },
        destroy(sid, cb) {
            calls.destroy.push(sid);
            if (faults.destroy) return faults.destroy(sid, cb, db);
            db.delete(sid);
            cb();
        },
    };
    return { store, db, calls };
}

test('rollback selectively collects and then completes a read-only verification pass', async t => {
    const { purgePanelSessions, panelSessionSerializer } = require('../panelSessionRollback');
    modelAdmin(t);
    const { store, db, calls } = fixture({ active, stale, pending, apiPending, foreign, damaged: '{' }, {
        get(_sid, cb, value) {
            let decoded;
            try { decoded = typeof value === 'string' ? panelSessionSerializer.parse(value) : value; }
            catch (error) { return cb(error); }
            cb(null, decoded);
        },
    });
    await purgePanelSessions(store, { rollback: true });
    assert.equal(calls.ids, 2);
    assert.deepEqual(calls.destroy, ['stale', 'pending', 'apiPending']);
    assert.deepEqual([...db], [['active', active], ['foreign', foreign], ['damaged', '{']]);
    assert.deepEqual(calls.get, ['active', 'stale', 'pending', 'apiPending', 'foreign', 'damaged', 'active', 'foreign', 'damaged']);
});

test('advisory pruning keeps anonymous pending rows, foreign rows and valid unmodified legacy sessions', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t, { legacy: true });
    const promoted = { ...active, authVersion: 0 };
    const { store, db, calls } = fixture({ legacy, promoted, stale, pending, apiPending, foreign });
    await purgePanelSessions(store);
    assert.equal(calls.ids, 1);
    assert.deepEqual(calls.destroy, ['stale']);
    assert.deepEqual([...db.values()], [legacy, promoted, pending, apiPending, foreign]);
    await purgePanelSessions(store, { rollback: true });
    assert.equal(calls.ids, 3);
    assert.deepEqual([...db.values()], [legacy, promoted, foreign]);
});

test('rollback drops every anonymous pending field and a stored session whose cookie is expired', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const expired = { ...active, cookie: { expires: '2000-01-01T00:00:00.000Z' } };
    const setup = { cookie, panelTotpPending: { type: 'setup' } };
    const nullProof = { cookie, apiLogin2faPending: null };
    const { store, db } = fixture({ active, expired, setup, nullProof, foreign });
    await purgePanelSessions(store, { rollback: true });
    assert.deepEqual([...db.values()], [active, foreign]);
});

test('rollback needs an available admin store even when Redis has no authenticated rows', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t, { readError: new Error('synthetic Mongo read fault') });
    const { store, db } = fixture({ pending, foreign });
    await assert.rejects(purgePanelSessions(store, { rollback: true }), safeRefusal);
    assert.deepEqual([...db.values()], [pending, foreign]);
});

test('rollback cannot claim proof from an incomplete collection or verification pass', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const incomplete = fixture({ stale, foreign }, {
        get(sid, cb, value, pass) {
            if (sid === 'foreign' && pass === 1) return cb(new Error('synthetic read fault'));
            cb(null, value);
        },
        destroy(sid, cb, db) {
            assert.equal(incomplete.calls.ids, 2);
            db.delete(sid);
            cb();
        },
    });
    await purgePanelSessions(incomplete.store, { rollback: true });
    assert.equal(incomplete.calls.ids, 3);
    assert.deepEqual(incomplete.calls.destroy, ['stale']);

    const secondPassFailure = fixture({ foreign }, {
        ids(cb, ids, pass) { cb(null, pass % 2 === 1 ? ids : undefined); },
    });
    await assert.rejects(purgePanelSessions(secondPassFailure.store, { rollback: true }), safeRefusal);
    assert.equal(secondPassFailure.calls.ids, 6);
    assert.deepEqual(secondPassFailure.calls.destroy, []);
});

test('a destroy callback alone cannot establish absence and no attempt may write during verification', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const ghost = fixture({ stale, foreign }, {
        destroy(_sid, cb) {
            assert.equal(ghost.calls.ids % 2, 1);
            cb(); // Acknowledges without changing the fixture.
        },
    });
    await assert.rejects(purgePanelSessions(ghost.store, { rollback: true }), safeRefusal);
    assert.equal(ghost.calls.ids, 6);
    assert.deepEqual(ghost.calls.destroy, ['stale', 'stale', 'stale']);
    assert.deepEqual([...ghost.db.values()], [stale, foreign]);
});

test('Redis faults, even SyntaxError, and Mongo faults are not evidence of malformed JSON', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t, { readError: new Error('synthetic Mongo read diagnostic') });
    const redis = fixture({ foreign }, { get(_sid, cb) { cb(new SyntaxError('synthetic Redis diagnostic')); } });
    const mongo = fixture({ stale, foreign });
    for (const probe of [redis, mongo]) {
        await assert.rejects(purgePanelSessions(probe.store, { rollback: true }), safeRefusal);
        assert.equal(probe.calls.ids, 3);
        assert.equal(probe.db.size, probe === redis ? 1 : 2);
    }
    assert.deepEqual(redis.calls.destroy, []);
    assert.deepEqual(mongo.calls.destroy, []);
});

test('rollback requires acknowledgment of each issued deletion', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const { store, calls, db } = fixture({ pending, foreign }, {
        destroy(_sid, cb) { cb(new Error('synthetic destroy diagnostic')); },
    });
    await assert.rejects(purgePanelSessions(store, { rollback: true }), safeRefusal);
    assert.equal(calls.ids, 3);
    assert.deepEqual(calls.destroy, ['pending', 'pending', 'pending']);
    assert.deepEqual([...db.values()], [pending, foreign]);
});

test('rollback does not accept an arbitrary store codec as proof of what OLD can read', async () => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    const { store, db, calls } = fixture({ pending });
    store.serializer = { stringify: JSON.stringify, parse: () => null };
    await assert.rejects(purgePanelSessions(store, { rollback: true }), safeRefusal);
    assert.equal(calls.ids, 0);
    assert.deepEqual([...db.values()], [pending]);
});

test('rollback refuses to classify old-authenticated rows without panel identity', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const opaque = { cookie, authenticated: 'truthy' };
    const { store, db, calls } = fixture({ pending, opaque });
    await assert.rejects(purgePanelSessions(store, { rollback: true }), safeRefusal);
    assert.equal(calls.ids, 3);
    assert.deepEqual(calls.destroy, []);
    assert.deepEqual([...db.values()], [pending, opaque]);
});

test('rollback deletes authenticated residual OLD login fields and preserves NEW-only and settings rows', async t => {
    const { purgePanelSessions } = require('../panelSessionRollback');
    modelAdmin(t);
    const oldPanel = { ...active, ...pending };
    const oldApi = { ...active, ...apiPending };
    const oldApiNull = { ...active, apiLogin2faPending: null };
    const oldPanelMalformed = { ...active, panelTotpPending: false };
    const settings = { ...active, panelTotpPending: { type: 'settings' } };
    const newPanel = { cookie, panelLoginChallenge: pending.panelTotpPending };
    const newApi = { cookie, apiLoginChallenge: apiPending.apiLogin2faPending };
    const { store, db, calls } = fixture({ oldPanel, oldApi, oldApiNull, oldPanelMalformed, settings, newPanel, newApi, foreign });
    await purgePanelSessions(store, { rollback: true });
    assert.deepEqual(calls.destroy, ['oldPanel', 'oldApi', 'oldApiNull', 'oldPanelMalformed']);
    assert.deepEqual([...db.values()], [settings, newPanel, newApi, foreign]);
});

test('rollback claims are generation-scoped and only exact false or explicit release clears the marker', async t => {
    const { claimPanelRollback, assertNoPanelRollback } = require('../panelSessionRollback');
    const blocked = { statusCode: 409, code: 'PANEL_ROLLBACK_RUNNING' };
    await assertNoPanelRollback();
    const first = claimPanelRollback();
    t.after(first.release);
    assert.ok(Object.isFrozen(first));
    await assert.rejects(assertNoPanelRollback(), blocked);
    assert.throws(claimPanelRollback, blocked);
    let observations = 0;
    first.follow(async () => {
        switch (++observations) {
        case 1: return true;
        case 2: throw new Error('synthetic sidecar fault');
        case 3: return undefined;
        default: return false;
        }
    });
    assert.equal(observations, 0);
    for (let i = 0; i < 3; i++) await assert.rejects(assertNoPanelRollback(), blocked);
    await assertNoPanelRollback();
    await assertNoPanelRollback();
    assert.equal(observations, 4);
    const next = claimPanelRollback();
    t.after(next.release);
    first.release();
    first.follow(async () => false);
    await assert.rejects(assertNoPanelRollback(), blocked);
    next.release();
    await assertNoPanelRollback();
});

test('shared 15s wall bounds hangs and cancels queued or late destruction without overtaking an issued DEL', { timeout: 20_000 }, async t => {
    const { purgePanelSessions, serializePanelSessionWrite } = require('../panelSessionRollback');
    modelAdmin(t);
    let finishGet, finishDel, freeQueue;
    const reading = fixture({ pending }, { get(_sid, cb) { finishGet = cb; } });
    const deleting = fixture({ first: pending, second: pending }, { destroy(_sid, cb) { finishDel = cb; } });
    const waiting = fixture({ pending });
    const queuedBefore = serializePanelSessionWrite(waiting.store, () => new Promise(resolveGate => { freeQueue = resolveGate; }));
    const started = performance.now();
    const refused = [reading, deleting, waiting].map(({ store }) => assert.rejects(purgePanelSessions(store, { rollback: true }), safeRefusal));
    await nextTurn();
    assert.ok(finishGet && finishDel && freeQueue);
    let deleteWriteEntered = false;
    const writeAfterIssuedDel = serializePanelSessionWrite(deleting.store, () => { deleteWriteEntered = true; });
    try {
        await Promise.all(refused);
        const elapsed = performance.now() - started;
        assert.ok(elapsed >= 14_900 && elapsed <= 16_500, `sweep elapsed ${Math.round(elapsed)} ms`);
        assert.equal(deleteWriteEntered, false);
        await serializePanelSessionWrite(reading.store, () => {});
    } finally {
        finishGet(null, pending);
        finishDel();
        freeQueue();
    }
    await Promise.all([queuedBefore, writeAfterIssuedDel, serializePanelSessionWrite(waiting.store, () => {})]);
    assert.equal(deleteWriteEntered, true);
    assert.equal(waiting.calls.ids, 0);
    assert.deepEqual(reading.calls.destroy, []);
    assert.deepEqual(deleting.calls.destroy, ['first']);
    assert.equal(deleting.calls.ids, 1);
});

const redisServer = process.env.PANEL_SESSION_ROLLBACK_REDIS_SERVER;
test('standalone node -e sweeps real Redis and closes its dedicated connection', {
    skip: !redisServer && 'PANEL_SESSION_ROLLBACK_REDIS_SERVER not provided', timeout: 12_000,
}, async t => {
    const Redis = require('ioredis');
    const dir = mkdtempSync(join(tmpdir(), 'rbs-'));
    const socket = join(dir, 'r');
    const redisUrl = `unix://${socket}`;
    const server = spawn(redisServer, ['--port', '0', '--unixsocket', socket, '--unixsocketperm', '700',
        '--dir', dir, '--save', '', '--appendonly', 'no'], {
        stdio: 'ignore', env: { ...(process.env.LD_LIBRARY_PATH && { LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH }) },
    });
    const serverExit = once(server, 'exit');
    // Avoid an unhandled rejection if spawn itself fails before cleanup joins it.
    void serverExit.catch(() => {});
    let client;
    t.after(async () => {
        try {
            client?.disconnect();
            if (server.pid && server.exitCode === null && server.signalCode === null) server.kill('SIGKILL');
            await serverExit;
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
    for (let attempt = 0; attempt < 100; attempt++) {
        client = new Redis(redisUrl, { lazyConnect: true, retryStrategy: () => null });
        client.on('error', () => {});
        try { await client.connect(); break; }
        catch { client.disconnect(); client = undefined; await delay(25); }
    }
    assert.ok(client, 'owned Redis did not become ready');
    const version = (await client.info('server')).match(/^redis_version:([^\r\n]+)/m)?.[1];
    assert.match(version, /^\d+\.\d+\.\d+$/);
    t.diagnostic(`Redis ${version}`);
    const fixtures = { 'sess:live': JSON.stringify(legacy), 'sess:stale': JSON.stringify(stale),
        'sess:pending-panel': JSON.stringify(pending), 'sess:pending-api': JSON.stringify(apiPending),
        'sess:old-login-residue': JSON.stringify({ ...legacy, apiLogin2faPending: false }),
        'sess:new-panel': JSON.stringify({ cookie, panelLoginChallenge: { type: 'login' } }),
        'sess:new-api': JSON.stringify({ cookie, apiLoginChallenge: { username: legacy.adminUsername } }),
        'sess:malformed': '{', 'sess:foreign': JSON.stringify(foreign), 'other:stale': JSON.stringify(stale) };
    for (const [key, value] of Object.entries(fixtures)) await client.set(key, value, 'EX', 120);
    const retained = ['sess:live', 'sess:malformed', 'sess:foreign', 'sess:new-panel', 'sess:new-api', 'other:stale'];
    const expirations = new Map();
    for (const key of retained) expirations.set(key, await client.pexpiretime(key));
    const cwd = resolve(__dirname, '../../..');
    const launch = () => spawn(process.execPath, ['-e', `
        const Admin = require('./src/models/adminModel');
        const { Types } = require('mongoose');
        const _id = new Types.ObjectId(${JSON.stringify(adminId)});
        const username = ${JSON.stringify(active.adminUsername)};
        Admin.collection.findOne = async filter => String(filter._id) === String(_id) || filter.username === username
            ? { _id, username } : null;
        const { purgePanelSessions } = require('./src/services/panelSessionRollback');
        purgePanelSessions(undefined, { rollback: true }).catch(() => { process.exitCode = 1; });
    `], { cwd, env: { REDIS_URL: redisUrl }, stdio: 'ignore', timeout: 8000 });
    assert.deepEqual(await once(launch(), 'exit'), [0, null]);
    assert.deepEqual((await client.keys('*')).sort(), retained.sort());
    for (const key of retained) {
        assert.equal(await client.get(key), fixtures[key]);
        assert.equal(await client.pexpiretime(key), expirations.get(key));
    }
    assert.equal((await client.client('LIST')).trim().split('\n').length, 1);

    // A real WRONGTYPE must block dispatch rather than look like malformed JSON.
    await client.lpush('sess:wrong-type', 'fixture');
    await client.set('sess:stale', fixtures['sess:stale'], 'EX', 120);
    assert.deepEqual(await once(launch(), 'exit'), [1, null]);
    assert.equal(await client.get('sess:stale'), fixtures['sess:stale']);
    assert.deepEqual(await client.lrange('sess:wrong-type', 0, -1), ['fixture']);
    assert.equal((await client.client('LIST')).trim().split('\n').length, 1);
});
