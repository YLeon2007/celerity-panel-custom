'use strict';

// Non-transport seam for the older installer/route tests. The integration
// suite uses real ssh2 peers and Mongo; here keep the real identity consumer
// and model only the persisted card and SSH protocol events.
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { createHash } = require('node:crypto');
const { Types } = require('mongoose');
const hostKey = Buffer.from('synthetic-ssh-wire-key');
const machineId = 'ab'.repeat(16);
const pin = createHash('sha256').update(hostKey).digest('hex');
const pair = Object.freeze({ machineId, sshHostKeySha256: pin });
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';

function authenticate(client, options) {
    assert.equal(options.hostVerifier(hostKey), true);
    assert.equal(options.authHandler(), false, 'no credentials until the completed handshake');
    client.emit('handshake');
    assert.equal(options.authHandler().type, 'password');
    client.emit('ready');
}

function readMachine(command, callback) {
    if (command !== machineCommand) return false;
    const channel = new EventEmitter();
    channel.stderr = new EventEmitter();
    channel.destroy = () => {};
    channel.end = () => queueMicrotask(() => {
        channel.emit('data', Buffer.from(`${machineId}\n`));
        channel.stderr.emit('end');
        channel.emit('close', 0);
    });
    callback(null, channel);
    return true;
}

function classicQuery(value) {
    const query = { read: () => query, readConcern: () => query, maxTimeMS: () => query,
        then(resolve) { return Promise.resolve(value).then(resolve); } };
    return query;
}

function cards(getCard, model = {}) {
    const name = 'hynodes';
    return { distinct: () => classicQuery([]), ...model, collection: { name }, base: { Types }, db: { collection(collectionName) {
        assert.equal(collectionName, name);
        return { async findOne({ _id }, options) {
            assert.equal(options.readPreference, 'primary');
            assert.equal(options.readConcern.level, 'majority');
            const row = getCard(String(_id));
            return row ? { ...row, ssh: { ...row.ssh } } : null;
        } };
    } } };
}

// Keep the production resolver, shared writer and lock service; model only
// storage for the mounted installer-dispatch tests.
function classicWriterFixture(t) {
    const Node = require('../../../models/hyNodeModel');
    const domain = require('../../../modules/relay-l2tp/domain/topologyExecutionContext').TEST_TOPOLOGY_EXECUTION_CONTEXT.hostIdentity;
    const flags = { C3_REBUILD_ENABLED: 'false', PANEL_DOMAIN: domain, L2TP_EXECUTION_ENABLED: 'true',
        L2TP_MIGRATIONS_ENABLED: 'true', TOPOLOGY_TEST_EXECUTION_ENABLED: 'true' };
    for (const [name, value] of Object.entries(flags)) {
        const before = process.env[name];
        process.env[name] = value;
        t.after(() => { if (before === undefined) delete process.env[name]; else process.env[name] = before; });
    }
    const Lock = require('../../../modules/relay-l2tp/models/nodeOperationLockModel');
    const locks = new Map();
    t.mock.method(Lock, 'create', async row => {
        if (locks.has(String(row.node))) throw Object.assign(new Error('fixture duplicate'), { code: 11000 });
        locks.set(String(row.node), row);
        return row;
    });
    t.mock.method(Lock, 'findOne', ({ node }) => classicQuery(locks.get(String(node)) ?? null));
    t.mock.method(Lock, 'deleteOne', async filter => {
        const row = locks.get(String(filter.node));
        const owned = row && Object.entries(filter).every(([key, value]) => row[key] === value);
        if (owned) locks.delete(String(filter.node));
        return { acknowledged: true, deletedCount: owned ? 1 : 0 };
    });
    const Operation = require('../../../modules/relay-l2tp/models/topologyOperationModel');
    t.mock.method(Operation, 'exists', async () => null);
    const native = Node.db.db;
    Node.db.db = { collection(name) {
        assert.equal(name, 'topologyconfigowners');
        return { find: () => ({ toArray: async () => [] }) };
    } };
    t.after(() => { Node.db.db = native; });
    return locks;
}

module.exports = { pair, authenticate, readMachine, cards, classicQuery, classicWriterFixture };
