'use strict';

const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const test = require('node:test');
const Admin = require('../../models/adminModel');
const { setupOperationEvents } = require('../panel/setupOperationEvents');

function stream(t, read, timings) {
    const adminId = '5f0000000000000000000001';
    const row = { _id: adminId, username: 'fixture', authVersion: 0 };
    t.mock.method(Admin, 'findById', id => {
        assert.equal(id, adminId);
        return { read() { return this; }, readConcern() { return this; }, setOptions() { return this; },
            lean() { return this; }, async exec() { return row; } };
    });
    const session = { authenticated: true, adminUsername: 'fixture', adminId, authVersion: 0 };
    const req = { session, sessionID: 'fixture-id', get: () => undefined,
        sessionStore: { get(id, callback) { assert.equal(id, req.sessionID); callback(null, session); } } };
    // Model only transport backpressure and response lifecycle, not timing or
    // the poller. Mounted tests also run with the actual HTTP/session stack.
    const res = Object.assign(new EventEmitter(), {
        frames: [], writableNeedDrain: false, headersSent: false,
        set() {}, removeHeader() {}, flushHeaders() { this.headersSent = true; },
        status() { return this; }, end() { this.emit('close'); },
        destroy() { this.destroyed = true; this.emit('close'); },
        write(frame) { this.frames.push(frame); this.emit('frame', frame); return !this.writableNeedDrain; },
    });
    return { res, start: () => setupOperationEvents(read, timings)(req, res) };
}

test('an unchanged running snapshot emits a heartbeat instead of duplicate data', async t => {
    const { res, start } = stream(t, () => ({ status: 'running' }), { pollMs: 10, heartbeatMs: 15, lifetimeMs: 1500 });
    const keepAlive = new AbortController();
    const received = new Promise(resolve => res.on('frame', frame => { if (res.frames.length === 2) resolve(frame); }));
    const timeout = delay(1500, null, { signal: keepAlive.signal }).catch(() => null);
    start();
    try {
        assert.equal(await Promise.race([received, timeout]), ': heartbeat\n\n');
        assert.match(res.frames[0], /\nevent: setup-progress\n/);
    } finally { keepAlive.abort(); res.emit('close'); }
});

test('backpressure prevents poll overlap; a drained terminal snapshot closes the stream', async t => {
    let reads = 0, snapshot = { status: 'running' };
    const { res, start } = stream(t, () => { reads++; return snapshot; }, { pollMs: 10, lifetimeMs: 400 });
    res.writableNeedDrain = true;
    const opened = once(res, 'frame');
    const closed = once(res, 'close');
    start();
    await opened;
    snapshot = { status: 'succeeded' };
    await delay(45);
    assert.equal(reads, 1);
    res.writableNeedDrain = false;
    res.emit('drain');
    await delay(35);
    await closed;
    assert.equal(reads, 2);
    assert.match(res.frames.at(-1), /"status":"succeeded"/);
    assert.equal(res.listenerCount('drain'), 0);
});

test('lifetime destroys a stalled writer and revokes its queued drain callback', async t => {
    let reads = 0;
    const { res, start } = stream(t, () => { reads++; return { status: 'running' }; }, { pollMs: 10, lifetimeMs: 85 });
    res.writableNeedDrain = true;
    const closed = once(res, 'close');
    const keepAlive = delay(110);
    start();
    await closed;
    assert.equal(res.destroyed, true);
    assert.equal(res.listenerCount('drain'), 0);
    res.emit('drain');
    await keepAlive;
    assert.equal(reads, 1);
});

test('a source update between polls is sent before the authoritative terminal snapshot', async t => {
    let receive, subscriptions = 0;
    let snapshot = { status: 'running', setupLog: [] };
    const { res, start } = stream(t, () => snapshot, {
        pollMs: 20_000, lifetimeMs: 800,
        subscribe(_req, listener) {
            receive = listener;
            subscriptions++;
            return () => { subscriptions--; };
        },
    });
    const keepAlive = delay(900);
    const opened = once(res, 'frame');
    const closed = once(res, 'close');
    start();
    try {
        await opened;
        const lastRunning = { status: 'running', setupLog: [{ code: 'verify-ready' }] };
        assert.ok(receive, 'source subscriber');
        receive(lastRunning);
        snapshot = { ...lastRunning, status: 'succeeded' };
        await closed;
        assert.deepEqual(res.frames.map(frame => JSON.parse(frame.split('\ndata: ')[1])), [
            { status: 'running', setupLog: [] }, lastRunning, snapshot,
        ]);
        assert.equal(subscriptions, 0);
    } finally { res.emit('close'); await keepAlive; }
});

test('a queued running snapshot does not suppress a newer scoped read', async t => {
    let receive;
    let snapshot = { status: 'running', current: 'verify' };
    const { res, start } = stream(t, () => snapshot, { pollMs: 20_000, lifetimeMs: 600,
        subscribe(_req, listener) { receive = listener; },
    });
    const seen = [];
    res.on('frame', frame => seen.push(JSON.parse(frame.split('\ndata: ')[1]).current));
    const opened = once(res, 'frame');
    const keepAlive = delay(620);
    start();
    try {
        await opened;
        receive({ status: 'running', current: 'finish' });
        snapshot = { status: 'running', current: 'starter-access' };
        await delay(70);
        assert.deepEqual(seen, ['verify', 'finish', 'starter-access']);
    } finally { res.emit('close'); await keepAlive; }
});
