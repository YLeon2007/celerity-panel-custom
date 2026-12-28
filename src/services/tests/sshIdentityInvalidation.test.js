'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const Module = require('node:module');
const test = require('node:test');

const clients = [];
class Client extends EventEmitter {
    connect(config) { this.config = config; clients.push(this); }
    ready() { this._sock = { writable: true, destroy() { this.writable = false; } }; this.emit('ready'); }
    end() { this.ended = true; this._sock?.destroy(); this.emit('close'); }
}
const load = Module._load;
let pool;
try {
    Module._load = function (name, ...args) { return name === 'ssh2' ? { Client } : load.call(this, name, ...args); };
    pool = require('../sshPoolService');
} finally { Module._load = load; }
const { invalidateIdentityConnections } = require('../nodeSSH');
pool.settingsLoaded = true;
test.after(() => pool.closeAll());

function fixture(id) {
    const endpoint = { ip: '192.0.2.12', port: 22, username: 'fixture' };
    const node = { _id: id, ip: endpoint.ip, ssh: { ...endpoint, password: 'fixture' } };
    return { node, first: { expectedEndpoint: endpoint, expectedHostKeySha256: 'a'.repeat(64) },
        second: { expectedEndpoint: endpoint, expectedHostKeySha256: 'b'.repeat(64) } };
}

const refused = { code: 'SSH_IDENTITY_INVALIDATED' };

test('evicts legacy and old-pin SSH sessions and keeps unrelated sessions', async () => {
    const { node, first, second } = fixture('ready-node');
    const open = async (target, pin) => {
        const pending = pool.getConnection(target, pin);
        clients.at(-1).ready();
        return pending;
    };
    const original = await open(node, first);
    const legacy = await open(node);
    const newer = await open(node, second);
    const unrelated = await open(fixture('different-node').node, first);
    invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
    assert.equal(original._sock.writable, false);
    assert.equal(legacy._sock.writable, false);
    assert.equal(await pool.getConnection(node, second), newer);
    assert.equal(await pool.getConnection(fixture('different-node').node, first), unrelated);
    assert.notEqual(await open(node, first), original); // Same digest can be legitimately enrolled again.
});

test('rotating A preserves both classic B and pinned C sockets without redialing', async () => {
    const [a, b, c] = ['isolate-A', 'isolate-B', 'isolate-C'].map(fixture);
    const open = async (card, pin) => {
        const opening = pool.getConnection(card.node, pin);
        clients.at(-1).ready();
        return opening;
    };
    const firstA = await open(a, a.first);
    const firstB = await open(b);
    const firstC = await open(c, c.first);
    const attempts = clients.length;
    invalidateIdentityConnections(a.node._id, a.first.expectedHostKeySha256);
    assert.equal(firstA._sock.writable, false);
    const [againB, againC] = await Promise.all([pool.getConnection(b.node), pool.getConnection(c.node, c.first)]);
    assert.equal(againB, firstB);
    assert.equal(againC, firstC);
    assert.ok(againB._sock.writable && againC._sock.writable);
    assert.equal(clients.length, attempts);
});

test('concurrent borrowers settle and the dial and retry timers are cancelled on rotation', { timeout: 3000 }, async t => {
    // Track only timers installed during these synchronous pool calls. Keep
    // real handles so clearing them also exercises the production lifecycle.
    const timers = new Set();
    const schedule = global.setTimeout, cancel = global.clearTimeout;
    t.mock.method(global, 'setTimeout', (...args) => {
        const timer = schedule(...args);
        timers.add(timer);
        return timer;
    });
    t.mock.method(global, 'clearTimeout', timer => {
        timers.delete(timer);
        return cancel(timer);
    });
    for (const duringRetry of [false, true]) {
        const { node, first, second } = fixture(`concurrent-${duringRetry}`);
        const before = clients.length;
        const waiters = Array.from({ length: 12 }, () => pool.getConnection(node, first));
        const settled = Promise.allSettled(waiters);
        const oldClient = clients.at(-1);
        assert.equal(clients.length, before + 1);
        assert.equal(timers.size, 1);
        if (duringRetry) oldClient.emit('error', new Error('fixture handshake failure'));
        assert.equal(timers.size, 1);
        invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
        assert.equal(timers.size, 0);
        const next = Array.from({ length: 12 }, () => pool.getConnection(node, second));
        const newClient = clients.at(-1);
        oldClient.ready();
        newClient.ready();
        for (const result of await settled) {
            assert.equal(result.status, 'rejected');
            assert.equal(result.reason.code, refused.code);
        }
        for (const result of await Promise.all(next)) assert.equal(result, newClient);
        assert.equal(clients.length, before + 2);
        assert.equal(timers.size, 0);
        assert.equal(oldClient._sock.writable, false);
    }
});

test('cancels pending borrowers and late SSH events cannot resurrect an evicted socket', async () => {
    const { node, first } = fixture('pending-node');
    const pending = assert.rejects(pool.getConnection(node, first), refused);
    const joined = assert.rejects(pool.getConnection(node, first), refused);
    const previous = clients.at(-1);
    invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
    const fresh = pool.getConnection(node, first);
    const next = clients.at(-1);
    previous.ready();
    previous.emit('error', new Error('late failure'));
    next.ready();
    await Promise.all([pending, joined]);
    assert.equal(previous._sock.writable, false);
    assert.equal(await fresh, next);
    assert.equal(await pool.getConnection(node, first), next);
});

test('invalidation after ready but before an exec borrow resumes prevents command dispatch', async () => {
    const { node, first } = fixture('dispatch-node');
    const pending = assert.rejects(pool.exec(node, 'fixture', {}, first), refused);
    const previous = clients.at(-1);
    previous.exec = () => assert.fail('invalidated connection dispatched a command');
    previous.ready();
    invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
    await pending;
});

test('invalidation cancels retry backoff and callers awaiting pool settings', async () => {
    const { node, first } = fixture('retry-node');
    const retry = assert.rejects(pool.getConnection(node, first), refused);
    clients.at(-1).emit('error', new Error('retryable'));
    const count = clients.length;
    invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
    await retry;
    const settings = withResolversForTest();
    const loadSettings = pool.loadSettings;
    try {
        pool.settingsLoaded = false;
        pool.loadSettings = () => settings.promise;
        const waiting = assert.rejects(pool.getConnection(node), refused);
        invalidateIdentityConnections(node._id, first.expectedHostKeySha256);
        settings.resolve();
        await waiting;
        assert.equal(clients.length, count);
    } finally { pool.loadSettings = loadSettings; pool.settingsLoaded = true; }
});
