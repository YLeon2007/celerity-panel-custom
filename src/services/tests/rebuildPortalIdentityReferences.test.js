'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { Types: { ObjectId } } = require('mongoose');
const { assertReplaceAllowed } = require('../rebuildPortalIdentityReferences');
const { relayListKey } = require('../rebuildRelayAuthorization');

const nodeId = 'a'.repeat(24), other = 'b'.repeat(24);
const machineId = 'c'.repeat(32), sshHostKeySha256 = 'd'.repeat(64);
const identity = { nodeId, machineId, sshHostKeySha256 };
const nodeIdentity = { machineId, sshHostKeySha256 };
const BUSY = 'PORTAL_IDENTITY_BUSY', IN_USE = 'PORTAL_IDENTITY_IN_USE';
const grants = 'c3_rebuild_l2tp_relay_grants', retired = 'c3_rebuild_l2tp_retired_relays';

const field = (row, path) => path.split('.').reduce((v, key) => v?.[key], row);
function values(row, parts) {
    if (!parts.length) return [row, ...(Array.isArray(row) ? row : [])];
    return Array.isArray(row) ? row.flatMap(item => values(item, parts)) : values(row?.[parts[0]], parts.slice(1));
}
function equality(a, b) { return b instanceof RegExp ? typeof a === 'string' && b.test(a)
    : b instanceof ObjectId ? a instanceof ObjectId && a.equals(b) : a === b; }
function expression(row, expr) {
    if (typeof expr === 'string' && expr.startsWith('$')) return field(row, expr.slice(1));
    if (expr.$type) {
        const value = expression(row, expr.$type);
        return value === undefined ? 'missing' : value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
    }
    if (expr.$eq) return equality(...expr.$eq.map(value => expression(row, value)));
    if (expr.$in) return expr.$in[1].some(value => equality(expression(row, expr.$in[0]), value));
    if (expr.$and) return expr.$and.every(value => expression(row, value));
    if (expr.$or) return expr.$or.some(value => expression(row, value));
    if (expr.$not) return !expression(row, expr.$not[0]);
    return expr;
}
function matches(row, filter) {
    return Object.entries(filter).every(([key, test]) => {
        if (key === '$or') return test.some(part => matches(row, part));
        if (key === '$nor') return !test.some(part => matches(row, part));
        if (key === '$and') return test.every(part => matches(row, part));
        if (key === '$expr') return expression(row, test);
        const found = values(row, key.split('.'));
        if (test?.$exists !== undefined) return found.some(value => value !== undefined) === test.$exists;
        return found.some(value => (test?.$in ?? [test]).some(expected => equality(value, expected)));
    });
}
function fixture(data = {}, fail) {
    function collection(name) {
        return {
            find(filter, options) {
                assert.equal(options.readPreference, 'primary');
                assert.deepEqual(options.readConcern, { level: 'majority' });
                assert.ok(options.projection);
                if (fail === name) throw Error('private driver diagnostics');
                const rows = (data[name] ?? []).map((row, index) => ({ _id: index, ...row }))
                    .filter(row => matches(row, filter)).slice(0, options.limit);
                return { async toArray() { return rows; } };
            },
            async findOne(filter, options) { return (await this.find(filter, options).toArray())[0] ?? null; },
        };
    }
    return { collection, db: { collection } };
}
const refusal = (code, ...bindings) => error => {
    assert.equal(error.code, code);
    assert.equal(error.message, code);
    assert.equal(error.cause, undefined);
    assert.deepEqual(error.detail, { bindings });
    return true;
};

test('key rotation refuses installed and ambiguous cascade references but not an explicit Rebuild draft', async () => {
    const draft = { portalNode: new ObjectId(nodeId), bridgeNode: new ObjectId(other), active: true,
        status: 'pending', rebuildApplied: null };
    await assertReplaceAllowed(fixture({ cascadelinks: [draft] }).db, identity);
    const { rebuildApplied, ...legacy } = draft;
    for (const row of [legacy, { ...draft, status: ['pending'] }, { ...draft, active: false },
        { ...draft, rebuildDelete: true }, { ...draft, rebuildApplied: {} },
        { ...draft, rebuildApplied: { listener: new ObjectId(nodeId) }, portalNode: other }]) {
        await assert.rejects(assertReplaceAllowed(fixture({ cascadelinks: [row] }).db, identity), refusal(IN_USE, 'cascade-link'));
    }
});

test('live physical references match by either old digest or node, with a deduplicated public inventory', async () => {
    const db = fixture({
        hynodes: [{ _id: new ObjectId(nodeId), ...nodeIdentity }, { _id: new ObjectId(other), ssh: { hostKeySha256: sshHostKeySha256 } }],
        [grants]: [{ nodeId: other, machineId }, { nodeId }],
        topologyconfigowners: [{ node: new ObjectId(other), nodeIdentity, owner: 'classic' }],
        topologyexecutionenrollments: [{ nodeId: other, nodeIdentity }],
        relayl2tpstates: [{ node: new ObjectId(other), rebuildMachineId: machineId, status: 'installed', desiredState: 'installed' }],
    });
    await assert.rejects(assertReplaceAllowed(db, identity), refusal(IN_USE,
        'node-card-alias', 'relay-grant', 'relay-state', 'topology-enrollment', 'topology-owner'));
});

test('allows the current card, completed/released work, grant audit, and immutable operation history', async () => {
    await assertReplaceAllowed(fixture({
        hynodes: [{ _id: new ObjectId(nodeId), ...nodeIdentity }],
        [retired]: [{ _id: nodeId }],
        c3_rebuild_l2tp_relay_grant_audit: [{ nodeId, ...nodeIdentity }],
        c3_rebuild_locks: [{ _id: 'apply', allowStaleUnlock: false }],
        topologyexecutionbindings: [{ nodeId, nodeIdentity, operationId: other }],
        topologyoperations: [{ _id: new ObjectId(other), resourceNodeIds: [nodeId], status: 'succeeded', heldTopologyAdmission: false }],
        topologycreateintents: [{ resourceNodeIds: [nodeId], status: 'failed' }],
        relayl2tpstates: [{ node: new ObjectId(nodeId), status: 'not_installed', desiredState: 'absent' }],
        remoteadmissions: [{ nodeId, phase: 'completed' }],
        rebuild_operations: [{ kind: 'apply', status: 'succeeded' }],
        c3_rebuild_membership_operations: [{ status: 'not-dispatched' }],
    }), identity);
});

test('unresolved Rebuild work fences rotation, including progress without a complete node roster', async () => {
    for (const status of ['unknown', 'running']) {
        await assert.rejects(assertReplaceAllowed(fixture({ rebuild_operations: [{ kind: 'apply', status }] }), identity),
            refusal(BUSY, 'rebuild-operation'));
    }
});

test('relay-local account blocks rotation even when its install row is absent', async () => {
    await assert.rejects(assertReplaceAllowed(fixture({ l2tpusers: [{ relayNode: new ObjectId(nodeId) }] }), identity),
        refusal(IN_USE, 'relay-account'));
    await assertReplaceAllowed(fixture({ l2tpusers: [{ relayNode: new ObjectId(other) }] }), identity);
});

test('retirement suppresses only the matching environment authority, while a persisted grant still vetoes', async () => {
    const previous = process.env[relayListKey];
    process.env[relayListKey] = JSON.stringify([{ ...nodeIdentity, nodeId: other, host: '192.0.2.12', port: 22, username: 'root' }]);
    try {
        await assert.rejects(assertReplaceAllowed(fixture(), identity), refusal(IN_USE, 'relay-environment'));
        await assertReplaceAllowed(fixture({ [retired]: [{ _id: other }] }), identity);
        await assert.rejects(assertReplaceAllowed(fixture({ [retired]: [{ _id: new ObjectId(other) }] }), identity),
            refusal(BUSY, 'relay-environment'));
        await assert.rejects(assertReplaceAllowed(fixture({ [retired]: [{ _id: other }], [grants]: [{ nodeId: other, machineId }] }), identity),
            refusal(IN_USE, 'relay-grant'));
    } finally {
        if (previous === undefined) delete process.env[relayListKey];
        else process.env[relayListKey] = previous;
    }
});

test('BUSY wins over live bindings and checks typed node IDs, unknown and retained operations', async () => {
    const db = fixture({
        [grants]: [{ nodeId }],
        nodeoperationlocks: [{ node: new ObjectId(nodeId), leaseUntil: new Date(0) }],
        remoteadmissions: [{ nodeId: nodeId.toUpperCase(), phase: 'recovery_required' }],
        topologyoperations: [{ nodes: [{ node: new ObjectId(nodeId) }], status: 'failed', heldTopologyAdmission: true }],
        l2tpoperations: [{ node: new ObjectId(other), plan: { nextHopNodeId: nodeId }, status: 'unknown' }],
        topologycreateintents: [{ version: 2, resourceNodeIds: [nodeId], status: 'claimed' }],
        c3_rebuild_membership_operations: [{ status: 'unknown', evidence: { version: 1, nodeId: other, peers: [[nodeId, []]] } }],
    });
    await assert.rejects(assertReplaceAllowed(db, identity), refusal(BUSY, 'l2tp-operation', 'membership-operation',
        'node-operation-lock', 'remote-admission', 'topology-intent', 'topology-operation'));
});

test('valid unrelated work is scoped away but malformed matching markers cannot prove release', async () => {
    const db = fixture({
        remoteadmissions: [{ nodeId: other, phase: 'running' }],
        topologyoperations: [{ nodes: [{ node: other }], status: 'committing' }],
        topologycreateintents: [{ version: 2, resourceNodeIds: [other], status: 'claimed' }],
        l2tpoperations: [{ node: new ObjectId(other), status: 'running' }],
        c3_rebuild_membership_operations: [{ status: 'unknown', evidence: { version: 1, nodeId: other, peers: [['e'.repeat(24), []]] } }],
    });
    await assertReplaceAllowed(db, identity);
    await assert.rejects(assertReplaceAllowed(fixture({
        remoteadmissions: [{ nodeId: [nodeId], phase: ['completed'] }],
        c3_rebuild_membership_operations: [{ status: 'unknown', evidence: { version: 50, nodeId: other } }],
        relayl2tpstates: [{ node: new ObjectId(nodeId), status: ['not_installed'], desiredState: 'absent' }],
    }), identity), refusal(BUSY, 'membership-operation', 'relay-state', 'remote-admission'));
});

test('a retained apply receipt blocks while the ordinary self apply lock does not', async () => {
    await assert.rejects(assertReplaceAllowed(fixture({
        c3_rebuild_locks: [{ _id: 'apply', membershipOperation: 'private-operation-id' }],
    }), identity), refusal(BUSY, 'rebuild-writer'));
});

test('operation binding needs a terminal operation and legacy create intent uses saved endpoints', async () => {
    await assert.rejects(assertReplaceAllowed(fixture({
        topologyexecutionbindings: [{ nodeId: other, nodeIdentity, operationId: other }],
        topologycreateintents: [{ version: 1, payload: { portalNode: other, bridgeNode: nodeId }, status: 'waiting' }],
    }), identity), refusal(BUSY, 'topology-binding', 'topology-intent'));
    await assertReplaceAllowed(fixture({
        topologycreateintents: [{ version: 1, payload: { portalNode: other, bridgeNode: 'f'.repeat(24) }, status: 'waiting' }],
    }), identity);
});

test('read or validation failures map to a stable sanitized refusal', async () => {
    await assert.rejects(assertReplaceAllowed(fixture({}, 'remoteadmissions'), identity), refusal(BUSY, 'remote-admission'));
    await assert.rejects(assertReplaceAllowed(fixture(), { ...identity, machineId: ['private'] }), refusal(BUSY, 'identity-reference'));
});
