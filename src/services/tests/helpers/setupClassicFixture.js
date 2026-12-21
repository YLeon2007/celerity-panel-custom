'use strict';

const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { classicQuery, cards } = require('./setupIdentityFixture');

function classicWriterFixture(t) {
    const { hostIdentity } = require('../../../modules/relay-l2tp/domain/topologyExecutionContext').TEST_TOPOLOGY_EXECUTION_CONTEXT;
    const flags = { PANEL_DOMAIN: hostIdentity, C3_REBUILD_ENABLED: 'false', L2TP_EXECUTION_ENABLED: 'true',
        L2TP_MIGRATIONS_ENABLED: 'true', TOPOLOGY_TEST_EXECUTION_ENABLED: 'true' };
    for (const [name, value] of Object.entries(flags)) {
        const before = process.env[name];
        process.env[name] = value;
        t.after(() => { if (before === undefined) delete process.env[name]; else process.env[name] = before; });
    }
    // Model persistence only: real Classic selection, lock service/repository,
    // ownership veto and setup settlement run above these seams.
    const Lock = require('../../../modules/relay-l2tp/models/nodeOperationLockModel');
    const locks = new Map();
    t.mock.method(Lock, 'create', async row => {
        const key = String(row.node);
        if (locks.has(key)) throw Object.assign(new Error('fixture duplicate'), { code: 11000 });
        const persisted = structuredClone(row);
        locks.set(key, persisted);
        return structuredClone(persisted);
    });
    t.mock.method(Lock, 'findOne', ({ node }) => ({ async lean() {
        return structuredClone(locks.get(String(node)) ?? null);
    } }));
    t.mock.method(Lock, 'deleteOne', async filter => {
        const key = String(filter.node), row = locks.get(key);
        assert.deepEqual(Object.keys(filter).sort(), ['generation', 'node', 'operationId', 'owner', 'remoteUncertain']);
        const owned = row && Object.entries(filter).every(([field, value]) => row[field] === value);
        if (owned) locks.delete(key);
        return { acknowledged: true, deletedCount: owned ? 1 : 0 };
    });
    const Operation = require('../../../modules/relay-l2tp/models/topologyOperationModel');
    t.mock.method(Operation, 'exists', async () => null);
    const native = mongoose.connection.db;
    mongoose.connection.db = { collection(name) {
        assert.equal(name, 'topologyconfigowners');
        return { find: (_query, options) => {
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(options.readConcern, { level: 'majority' });
            return { toArray: async () => [] };
        } };
    } };
    t.after(() => { mongoose.connection.db = native; });
    return locks;
}

function unlinkedSetupCard(t, getCard) {
    const Node = require('../../../models/hyNodeModel');
    const Link = require('../../../models/cascadeLinkModel');
    t.mock.method(Node.db, 'collection', cards(getCard).db.collection);
    t.mock.method(Node, 'distinct', () => classicQuery([]));
    t.mock.method(Link.collection, 'findOne', async (_query, options) => {
        assert.equal(options.readPreference, 'primary');
        assert.deepEqual(options.readConcern, { level: 'majority' });
        return null;
    });
    return Node;
}

module.exports = { classicWriterFixture, unlinkedSetupCard };
