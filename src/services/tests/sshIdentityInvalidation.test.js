'use strict';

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
    const settings = Promise.withResolvers();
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
