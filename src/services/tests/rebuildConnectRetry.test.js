'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');
const { createTransport } = require('../rebuildTransport');
const { CONNECT_TIMEOUT_MS } = require('../rebuildSshLimits');

const initial = { retryInitialConnect: true };
const refused = { code: 'REBUILD_L2TP_SSH_CONNECT_FAILED' };
const machineId = 'f'.repeat(32);
const error = (code, level) => Object.assign(new Error('fixture'), {code, level});

function fixture(t, {relay = true, dial, verify, read, unreachable = false}) {
    let now = 0;
    const calls = [], waits = [], checks = [], reads = [];
    const disconnect = t.mock.fn();
    t.mock.method(performance, 'now', () => now);
    t.mock.method(global, 'setTimeout', (fn, ms) => {
        waits.push(ms);
        now += ms;
        queueMicrotask(fn);
    });
    const spend = ms => { now += ms; };
    class SSH {
        connectDirectOnce(ms) { return this.connectOnce(ms, 'direct'); }
        connectApplyOnce(ms) { return this.connectOnce(ms, 'apply'); }
        async connectOnce(ms, kind) {
            calls.push({ms, kind, start: now, checks: checks.length});
            await dial?.(calls.length, ms, spend);
            return Object.assign(async cmd => {
                reads.push(cmd);
                return read ? read() : {code: 0, stdout: machineId, stderr: ''};
            }, {verifyConnection: () => true});
        }
        disconnect() { disconnect(); }
    }
    const transport = createTransport({}, SSH, {relay, mainApply: true, machineId, merged: true, unreachable,
        async verify() { checks.push(now); await verify?.(checks.length, spend); }});
    t.after(() => transport.close());
    return {transport, calls, waits, checks, reads, disconnect};
}

for (const relay of [true, false]) {
    test(`${relay ? 'relay' : 'MAIN'} retries before machine observation, rechecking authority in one deadline`, async t => {
        const f = fixture(t, {relay, dial(n, ms, spend) {
            if (n === 1) { spend(ms); throw error('SSH_ADMISSION_TIMEOUT'); }
            if (n === 2) { spend(100); throw error('ECONNRESET', 'client-socket'); }
        }});
        await f.transport.attest(initial);
        assert.deepEqual(f.waits, [250, 750]);
        assert.deepEqual(f.calls.map(row => row.checks), [1, 2, 3]);
        for (const {kind, ms, start} of f.calls) {
            assert.equal(kind, relay ? 'direct' : 'apply');
            assert.ok(Number.isSafeInteger(ms) && ms > 0 && start + ms <= CONNECT_TIMEOUT_MS);
        }
        assert.deepEqual(f.reads, ['/usr/bin/head -c 34 /etc/machine-id']);
        await assert.rejects(f.transport.attest(initial), {code: 'REBUILD_L2TP_TRANSPORT_NOT_ATTESTED'});
        assert.equal(f.calls.length, 3);
    });
}

test('three failed admissions stop before any command', async t => {
    const f = fixture(t, {dial() { throw error(undefined, 'client-timeout'); }});
    await assert.rejects(f.transport.attest(initial), refused);
    assert.equal(f.calls.length, 3);
    assert.deepEqual(f.waits, [250, 750]);
    assert.deepEqual(f.reads, []);
});

test('a ready socket at the overall deadline is closed without sending a command', async t => {
    const f = fixture(t, {dial(n, ms, spend) {
        spend(ms);
        if (n < 3) throw error('SSH_ADMISSION_TIMEOUT');
    }});
    await assert.rejects(f.transport.attest(initial), refused);
    assert.equal(f.calls.length, 3);
    assert.equal(f.calls[2].start + f.calls[2].ms, CONNECT_TIMEOUT_MS);
    assert.deepEqual(f.reads, []);
    await f.transport.close();
    assert.equal(f.disconnect.mock.callCount(), 1);
});

test('authority recheck can consume the remaining admission budget', async t => {
    const f = fixture(t, {dial() { throw error('EHOSTUNREACH'); }, verify(n, spend) {
        if (n === 2) spend(CONNECT_TIMEOUT_MS);
    }});
    await assert.rejects(f.transport.attest(initial), refused);
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.waits, [250]);
});

test('losing authority during backoff refuses the next handshake without masking the lock error', async t => {
    const f = fixture(t, {dial() { throw error('ETIMEDOUT'); }, verify(n) {
        if (n === 2) throw error('REBUILD_LOCK_LOST');
    }});
    await assert.rejects(f.transport.attest(initial), {code: 'REBUILD_LOCK_LOST'});
    assert.equal(f.calls.length, 1);
});

for (const [name, reason] of [
    ['pin', error('SSH_HOST_KEY_MISMATCH')], ['auth', error('ECONNRESET', 'client-authentication')],
    ['queue', error('SSH_ADMISSION_QUEUE_TIMEOUT')], ['unknown', error('UNKNOWN')],
]) test(`${name} failure is never retried`, async t => {
    const f = fixture(t, {dial() { throw reason; }});
    await assert.rejects(f.transport.attest(initial), name === 'pin' ? {code: 'REBUILD_L2TP_IDENTITY_CHANGED'} : refused);
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.waits, []);
});

test('an error from the first remote command cannot redial even when mapped to CONNECT_FAILED', async t => {
    const f = fixture(t, {read() { throw error('ECONNRESET'); }});
    await assert.rejects(f.transport.attest(initial), refused);
    assert.equal(f.calls.length, 1);
    assert.equal(f.reads.length, 1);
    assert.deepEqual(f.waits, []);
});

for (const unreachable of [false, true]) test(`${unreachable ? 'unreachable' : 'default recovery'} stays one-shot`, async t => {
    const f = fixture(t, {unreachable, dial() { throw error('ECONNREFUSED'); }});
    await assert.rejects(f.transport.attest(unreachable ? initial : undefined), refused);
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0].ms, CONNECT_TIMEOUT_MS);
    assert.deepEqual(f.waits, []);
});