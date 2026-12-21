'use strict';

const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const test = require('node:test');
const { setupOperationEvents } = require('../panel/setupOperationEvents');

function stream(read, timings) {
    const session = { authenticated: true, adminUsername: 'fixture' };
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

test('an unchanged running snapshot emits a heartbeat instead of duplicate data', async () => {
    const { res, start } = stream(() => ({ status: 'running' }), { pollMs: 10, heartbeatMs: 15, lifetimeMs: 1500 });
    const keepAlive = new AbortController();
    const received = new Promise(resolve => res.on('frame', frame => { if (res.frames.length === 2) resolve(frame); }));
    const timeout = delay(1500, null, { signal: keepAlive.signal }).catch(() => null);
    start();
    try {
        assert.equal(await Promise.race([received, timeout]), ': heartbeat\n\n');
        assert.match(res.frames[0], /\nevent: setup-progress\n/);
    } finally { keepAlive.abort(); res.emit('close'); }
});

test('backpressure prevents poll overlap; a drained terminal snapshot closes the stream', async () => {
    let reads = 0, snapshot = { status: 'running' };
    const { res, start } = stream(() => { reads++; return snapshot; }, { pollMs: 10, lifetimeMs: 400 });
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

test('lifetime destroys a stalled writer and revokes its queued drain callback', async () => {
    let reads = 0;
    const { res, start } = stream(() => { reads++; return { status: 'running' }; }, { pollMs: 10, lifetimeMs: 85 });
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
