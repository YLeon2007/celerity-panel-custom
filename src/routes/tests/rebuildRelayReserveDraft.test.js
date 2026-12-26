'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const { Duplex } = require('node:stream');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Types, mongo: { BSON } } = require('mongoose');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { createCascadeLinksRouter } = require('../cascadeLinks');
const requireAuth = require('../../middleware/auth');
const { issuePanelCsrfToken } = require('../panel/csrf');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');
const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const { createAppliedLinkScopeSnapshot, COLLECTION } = require('../../services/rebuildShortLinkScope');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { pathGroupFor } = require('../../services/rebuildPathGroup');
const { linkSnapshotBytes } = require('../../services/rebuildLinkSnapshot');
const { planRemoval } = require('../../services/rebuildRemovalPlan');

test.after(() => require('../../services/sshPoolService').closeAll());

const [P, M, R, G, S, OTHER, ANCHOR, EXIT] = Array.from({ length: 8 }, (_, i) => (i + 1).toString(16).padStart(24, '0'));
const [NEIGHBOR, NEIGHBOR_EXIT, SIBLING, SIBLING_EXIT] = [9, 10, 11, 12].map(i => i.toString(16).padStart(24, '0'));
const path = '/api/cascade/rebuild/relay-reserve/';
const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1' };
const privateValue = 'fixture-private-value';
const hex = value => String(value);
const node = (id, cascadeRole, name, i) => ({ _id: new Types.ObjectId(id), name, cascadeRole, type: 'xray',
    active: true, ip: `192.0.2.${i}`, port: 443, machineId: i.toString(16).repeat(32), sshHostKeySha256: 'a'.repeat(64),
    ssh: { privateKey: privateValue }, xray: { extraInbounds: [], realityPrivateKey: privateValue } });
function edge(id, portal, bridge, tunnelPort) {
    const row = { _id: new Types.ObjectId(id), portalNode: new Types.ObjectId(portal), bridgeNode: new Types.ObjectId(bridge),
        name: 'stock', active: true, mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelSecurity: 'none',
        tunnelEncryption: 'vless-enc', tunnelPort, tunnelUuid: `00000000-0000-4000-8000-${id.slice(-12)}`, status: 'deployed',
        rebuildApplyEpoch: 'a'.repeat(32), rebuildAppliedMainSha256: 'b'.repeat(64), realityPrivateKey: privateValue };
    return { ...row, rebuildApplied: { ...appliedLink(row), listener: row.portalNode } };
}

function request(app, url, { method, body, session, csrf, origin }) {
    return new Promise((resolve, reject) => {
        const socket = new Duplex({ read() {}, write(_chunk, _encoding, done) { done(); } });
        socket.remoteAddress = '192.0.2.100';
        const req = new IncomingMessage(socket);
        const raw = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
        Object.assign(req, { method, url, session, sessionID: session?.authenticated ? 'reserve-draft-fixture-session' : undefined, complete: true, headers: {
            host: 'panel.fixture.invalid', ...(csrf && { 'x-csrf-token': csrf }),
            ...(origin && { origin }), ...(raw && { 'content-type': 'application/json', 'content-length': String(raw.length) }),
        } });
        if (raw) req.push(raw);
        req.push(null);
        const res = new ServerResponse(req);
        res.assignSocket(socket);
        let payload;
        const json = res.end;
        res.end = function (chunk, ...args) {
            payload = chunk?.toString();
            return json.call(this, chunk, ...args);
        };
        res.on('error', reject);
        res.on('finish', () => {
            socket.destroy();
            resolve({ status: res.statusCode, cacheControl: res.getHeader('cache-control'),
                body: res.getHeader('content-type')?.startsWith('application/json') ? JSON.parse(payload) : payload });
        });
        app(req, res);
    });
}

function matches(row, filter) {
    return Object.entries(filter).every(([key, value]) => {
        if (key === '$or') return value.some(entry => matches(row, entry));
        const actual = key.split('.').reduce((v, prop) => v?.[prop], row);
        if (value?.$eq === null && actual !== null) return false;
        if (value?.$exists !== undefined) return (actual !== undefined) === value.$exists;
        if (value?.$in) return value.$in.some(entry => hex(entry) === hex(actual));
        if (value?.$ne === null) return actual != null;
        if (value?.$ne !== undefined) return hex(value.$ne) !== hex(actual);
        if (value === null) return actual == null;
        return hex(value) === hex(actual);
    });
}

function project(row, projection) {
    if (!projection) return { ...row };
    const inclusion = Object.entries(projection).some(([k, v]) => k !== '_id' && v === 1);
    if (!inclusion) return Object.fromEntries(Object.entries(row).filter(([k]) => projection[k] !== 0));
    const result = { _id: row._id };
    for (const [key, enabled] of Object.entries(projection)) {
        if (!enabled) continue;
        const parts = key.split('.');
        const leaf = parts.pop();
        const source = parts.reduce((v, p) => v?.[p], row);
        if (source && Object.hasOwn(source, leaf)) parts.reduce((v, p) => (v[p] ??= {}), result)[leaf] = source[leaf];
    }
    return result;
}

function fixture(t, { enabled = true, dual = false, missingFamily = false, staleDelay = false, withdrawnSibling = false } = {}) {
    const nodes = [node(P, 'portal', 'Portal', 1), node(M, 'relay', 'Main relay', 2), node(R, 'relay', 'Reserve', 3),
        node(G, 'bridge', 'Gateway', 4), node(S, 'relay', 'Second reserve', 5)];
    const states = [];
    let rows = [edge(ANCHOR, P, M, 10086), edge(EXIT, M, G, 10086)];
    if (dual) {
        nodes.filter(row => [M, R, G].includes(hex(row._id))).forEach((row, i) => { row.ipv6 = `2001:db8::${i + 1}`; });
        if (missingFamily) delete nodes.find(row => hex(row._id) === R).ipv6;
        const exit = rows[1];
        Object.assign(exit, { dualStack: true, ipVersion: 6, returnDelaySec: 10 });
        exit.pathGroup = pathGroupFor(exit);
        exit.rebuildAppliedPathGroup = { ...exit.pathGroup, returnDelaySec: staleDelay ? 11 : 10 };
    }
    let held = false, activeSession, working;
    const component = [P, M, G];
    const retainedSourcePins = new Map();
    if (withdrawnSibling) {
        component.push(NEIGHBOR, NEIGHBOR_EXIT);
        nodes.push(node(NEIGHBOR, 'relay', 'Neighbor', 6), node(NEIGHBOR_EXIT, 'bridge', 'Neighbor gateway', 7));
        Object.assign(rows[0], { rebuildRelayPrimaryProbe: new Types.ObjectId(EXIT), rebuildAppliedMainSha256: 'c'.repeat(64) });
        const neighborLink = edge(SIBLING, P, NEIGHBOR, 10087);
        neighborLink.geoRouting = { enabled: true, domains: ['domain:neighbor.invalid'] };
        rows.push(neighborLink, edge(SIBLING_EXIT, NEIGHBOR, NEIGHBOR_EXIT, 10086));
        retainedSourcePins.set(SIBLING, neighborLink.rebuildAppliedMainSha256);
    }
    let snapshot = createAppliedLinkScopeSnapshot({ nodes: nodes.filter(row => component.includes(hex(row._id))), links: rows,
        observed: component.flatMap(nodeId => ['main', 'bridge'].map(profile => ({ nodeId, profile,
            sha256: (withdrawnSibling && nodeId === P && profile === 'main' ? 'c' : 'b').repeat(64) }))), retainedSourcePins });
    if (withdrawnSibling) snapshot.relayReserveSourcePins = [...retainedSourcePins];
    const f = { nodes, states, writes: [], transactions: 0, lockCalls: 0, snapshotReads: 0, appliedReads: 0 };
    const collection = Link.db.collection.bind(Link.db);
    t.mock.method(Link.db, 'collection', (name, ...args) => name === COLLECTION ? {
        async findOne(filter, options) {
            assert.ok(held);
            assert.equal(options.session, activeSession);
            f.snapshotReads++;
            return filter._id === ANCHOR ? snapshot : null;
        },
    } : collection(name, ...args));
    class Session {
        inTransaction() { return this === activeSession; }
        get client() { return Link.db.getClient(); }
    }
    t.mock.method(Link.db, 'transaction', async (callback, options) => {
        assert.ok(held);
        assert.deepEqual(options, { readPreference: 'primary', readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
        f.transactions++;
        activeSession = new Session();
        working = rows.map(row => ({ ...row }));
        try {
            const result = await callback(activeSession);
            rows = working;
            f.afterCommit?.(rows);
            return result;
        } finally { activeSession = undefined; working = undefined; }
    });
    function data(Model, options) {
        if (options.session) assert.equal(options.session, activeSession);
        else if (held && options.readConcern) {
            assert.equal(options.readPreference?.mode ?? options.readPreference, 'primary');
            assert.equal(options.readConcern?.level, 'majority');
            f.appliedReads++;
        }
        return Model === Link ? options.session ? working : rows : Model === Node ? nodes : states;
    }
    for (const Model of [Link, Node, State]) {
        const read = (filter, options) => data(Model, options).filter(row => matches(row, filter)).map(row => project(row, options.projection));
        t.mock.method(Model.collection, 'find', (filter, options) => ({ toArray: async () => read(filter, options) }));
        t.mock.method(Model.collection, 'findOne', async (filter, options) => read(filter, options)[0] ?? null);
    }
    t.mock.method(Link.collection, 'insertMany', async (insert, options) => {
        assert.ok(held);
        assert.equal(options.session, activeSession);
        for (const row of insert) {
            working.push(row);
            f.writes.push('insert');
            if (f.abortAfterInsert) throw Error(privateValue);
        }
        return { acknowledged: true, insertedCount: insert.length, insertedIds: Object.fromEntries(insert.map((row, i) => [i, row._id])) };
    });
    t.mock.method(Link.collection, 'updateOne', async (filter, update, options) => {
        assert.ok(held);
        assert.equal(options.session, activeSession);
        if (f.rejectAnchorWrite) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
        const row = working.find(item => matches(item, filter));
        if (!row) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
        Object.assign(row, BSON.deserialize(BSON.serialize(update.$set)));
        f.writes.push('update');
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    t.mock.method(Link.collection, 'deleteMany', async (filter, options) => {
        assert.ok(held);
        assert.equal(options.session, activeSession);
        const removed = working.filter(row => matches(row, filter));
        working = working.filter(row => !removed.includes(row));
        f.writes.push('delete');
        return { acknowledged: true, deletedCount: removed.length };
    });
    t.mock.method(Link.prototype, 'save', () => assert.fail('ordinary save reached persistence'));
    const service = { async execute(input) {
        if (!f.checkRemoval || !input.remove) assert.fail('draft dispatched Rebuild');
        return service.locks.run(async () => {
            await planRemoval({ Link, Node, removedIds: [input.linkId] });
            assert.fail('reserved link reached removal effects');
        });
    }, prepareAppliedProfileSnapshot() { assert.fail('draft created a snapshot'); },
        locks: { async run(fn) {
            f.lockCalls++;
            if (held || f.busy) throw Object.assign(Error('busy'), { code: 'REBUILD_BUSY' });
            held = true;
            try { return await fn(async () => assert.ok(held)); }
            finally { held = false; }
        } } };
    const app = express();
    app.use(express.json());
    const admin = panelAdminFixture('fixture');
    const { startPanelOperation: admitPanel } = require('../../services/panelAdminAdmission').createAdminAdmission({ readAdmin: admin.readAdmin });
    app.use('/api/cascade', requireAuth, routerForRebuild({ env: enabled ? env : { C3_REBUILD_ENABLED: 'true' }, service, Link, Node, State, admitPanel }));
    app.use('/api/cascade/links', requireAuth, createCascadeLinksRouter({ Link, Node, deploymentEnv: env }));
    const session = { ...admin.session };
    const csrf = issuePanelCsrfToken({ session });
    f.send = (method, url, body, opts) => request(app, url, { method, body, session, csrf, origin: 'http://panel.fixture.invalid', ...opts });
    f.rows = () => rows;
    f.bytes = () => rows.map(linkSnapshotBytes);
    f.clearSnapshot = () => { snapshot = null; };
    f.changeRetainedSource = key => { snapshot.relayReserveSourcePins[0][0] = key; };
    return f;
}

const options = [{ nodeId: R, name: 'Reserve' }, { nodeId: S, name: 'Second reserve' }];

test('a settled dual exit is offered and the reserve exit is IPv6 only', async t => {
    const f = fixture(t, { dual: true });
    const read = await f.send('GET', path + M);
    assert.equal(read.status, 200);
    assert.equal(read.body.chains[0]?.linkId, ANCHOR);
    const before = linkSnapshotBytes(f.rows()[1]);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    assert.deepEqual(f.rows().slice(2).map(row => [row.ipVersion ?? 4, row.dualStack, row.pathGroup]),
        [[4, undefined, undefined], [6, undefined, undefined]]);
    assert.deepEqual(linkSnapshotBytes(f.rows()[1]), before);
});

test('dual reserve admission names an absent family and hides a pending delay change', async t => {
    await t.test('absent reserve IPv6 address', async t => {
        const f = fixture(t, { dual: true, missingFamily: true });
        const saved = await f.send('PUT', path + ANCHOR, { nodeId: R });
        assert.equal(saved.body.error?.code, 'REBUILD_RELAY_RESERVE_FAMILY_ADDRESS_REQUIRED');
        assert.deepEqual(f.writes, []);
    });
    await t.test('unapplied return delay', async t => {
        const f = fixture(t, { dual: true, staleDelay: true });
        assert.deepEqual((await f.send('GET', path + M)).body.chains, []);
    });
});

test('a second Add accepts the retained sibling receipt after Remove', async t => {
    const f = fixture(t, { dual: true, withdrawnSibling: true });
    const before = linkSnapshotBytes(f.rows().find(row => hex(row._id) === SIBLING));
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    assert.deepEqual(linkSnapshotBytes(f.rows().find(row => hex(row._id) === SIBLING)), before);
});

test('a retained receipt for a different source cannot authorize a second Add', async t => {
    const f = fixture(t, { dual: true, withdrawnSibling: true });
    f.changeRetainedSource(SIBLING_EXIT);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.deepEqual(f.writes, []);
});

test('mounted ordinary link writers refuse reserved rows, selectors and new adjacency under the writer fence', async t => {
    const f = fixture(t);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    const anchor = f.rows().find(row => hex(row._id) === ANCHOR);
    const { inboundLinkId, outboundLinkId } = anchor.rebuildRelayReserve;
    const base = '/api/cascade/links';
    const before = f.bytes();
    const writeCount = f.writes.length;
    for (const linkId of [ANCHOR, inboundLinkId]) {
        const reply = await f.send('GET', `${base}/${linkId}`);
        assert.equal(reply.status, 200);
        assert.equal(reply.body._id, hex(linkId));
        for (const field of ['rebuildRelayReserve', 'rebuildAppliedRelayReserve', 'rebuildRelayReserveFor']) {
            assert.equal(Object.hasOwn(reply.body, field), false, field);
        }
    }
    for (const linkId of [ANCHOR, EXIT, inboundLinkId, outboundLinkId]) {
        const reply = await f.send('PUT', `${base}/${linkId}`, { name: 'Change proof' });
        check(reply, 409);
        assert.equal(reply.body.error.code, 'REBUILD_EXIT_IN_USE');
    }
    check(await f.send('POST', base, { portalNodeId: R, bridgeNodeId: G, name: 'Unexpected adjacency' }), 409);
    check(await f.send('PUT', `${base}/${ANCHOR}`, { rebuildRelayReserve: null }), 400);
    f.checkRemoval = true;
    const expectedPreview = 'a'.repeat(64);
    for (const linkId of [ANCHOR, EXIT, inboundLinkId, outboundLinkId]) {
        const reply = await f.send('DELETE', `${base}/${linkId}`, { expectedPreview });
        check(reply, 409);
        assert.equal(reply.body.error.code, 'REBUILD_EXIT_IN_USE');
    }
    assert.deepEqual(f.bytes(), before);
    assert.equal(f.writes.length, writeCount);
    const unrelatedPortal = 'c'.repeat(24), unrelatedBridge = 'd'.repeat(24);
    f.nodes.push(node(unrelatedPortal, 'portal', 'Unrelated portal', 6), node(unrelatedBridge, 'bridge', 'Unrelated bridge', 7));
    const other = edge('e'.repeat(24), unrelatedPortal, unrelatedBridge, 10086);
    f.rows().push(other);
    check(await f.send('PUT', `${base}/${hex(other._id)}`, {}), 200);
    f.busy = true;
    const reply = await f.send('PUT', `${base}/${inboundLinkId}`, { name: 'Change proof' });
    assert.equal(reply.body.error.code, 'REBUILD_BUSY');
});

const chain = (desired = null, applied = null, choices = options) => ({ linkId: ANCHOR, gatewayId: G, gatewayName: 'Gateway',
    reserveNodeId: desired, appliedReserveNodeId: applied, options: choices });

function check(reply, status) {
    assert.equal(reply.status, status, JSON.stringify(reply));
    assert.equal(JSON.stringify(reply).includes(privateValue), false);
}

test('authenticated GET is read-only, no-store and returns exactly the editable chain', async t => {
    const f = fixture(t);
    check(await f.send('GET', path + M, undefined, { session: undefined, csrf: undefined }), 401);
    check(await f.send('GET', path + M, undefined, { origin: 'https://other.invalid' }), 403);
    const reply = await f.send('GET', path + M);
    check(reply, 200);
    assert.equal(reply.cacheControl, 'no-store');
    assert.deepEqual(reply.body, { chains: [chain()] });
    assert.equal(f.lockCalls, 0);
    assert.equal(f.transactions, 0);
    assert.deepEqual(f.writes, []);
});

test('the reserve routes require the TEST opt-in', async t => {
    const f = fixture(t, { enabled: false });
    check(await f.send('GET', path + M), 404);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 404);
    assert.equal(f.lockCalls, 0);
});

test('PUT requires CSRF and an exact {nodeId} JSON body', async t => {
    const f = fixture(t);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }, { csrf: undefined }), 403);
    for (const body of [{}, [], { nodeId: R, autoDeploy: true }, { nodeId: [R] }, { nodeId: `${R}\n` }]) {
        check(await f.send('PUT', path + ANCHOR, body), 400);
    }
    assert.equal(f.lockCalls, 0);
    assert.deepEqual(f.writes, []);
});

test('add reads a stock snapshot and atomically saves both dedicated encrypted draft edges', async t => {
    const f = fixture(t);
    const [anchorBefore, exitBefore] = f.rows();
    const reply = await f.send('PUT', path + ANCHOR, { nodeId: R });
    check(reply, 200);
    assert.deepEqual(reply.body, chain(R, null, [options[0]]));
    assert.deepEqual((await f.send('GET', path + M)).body, { chains: [reply.body] });
    assert.equal(f.transactions, 1);
    assert.equal(f.snapshotReads, 1);
    assert.ok(f.appliedReads > 0);
    assert.deepEqual(f.writes, ['insert', 'insert', 'update']);
    const [anchor, exit, inbound, outbound] = f.rows();
    const { rebuildRelayReserve: marker, ...remaining } = anchor;
    assert.deepEqual(linkSnapshotBytes(remaining), linkSnapshotBytes(anchorBefore));
    assert.deepEqual(linkSnapshotBytes(exit), linkSnapshotBytes(exitBefore));
    assert.deepEqual(Object.fromEntries(Object.entries(marker).map(([key, value]) => [key, hex(value)])),
        { nodeId: R, inboundLinkId: hex(inbound._id), outboundLinkId: hex(outbound._id) });
    assert.deepEqual([inbound, outbound].map(row => [hex(row.rebuildRelayReserveFor), hex(row.portalNode), hex(row.bridgeNode),
        row.tunnelEncryption, row.rebuildApplied, row.status]), [[ANCHOR, P, R, 'vless-enc', null, 'pending'], [ANCHOR, R, G, 'vless-enc', null, 'pending']]);
    assert.ok(inbound.tunnelPort > 10086);
    assert.notEqual(inbound.tunnelUuid, outbound.tunnelUuid);
});

test('mounted PUT preserves an extra inbound pinned through the same primary to the same gateway', async t => {
    const f = fixture(t);
    const portal = f.nodes.find(row => hex(row._id) === P);
    portal.xray.extraInbounds.push({ port: 8443, relayExitNodeId: new Types.ObjectId(G) });
    const before = BSON.serialize(portal);
    const reply = await f.send('PUT', path + ANCHOR, { nodeId: R });
    check(reply, 200);
    assert.equal(reply.body.reserveNodeId, R);
    assert.equal(reply.body.gatewayId, G);
    assert.deepEqual(BSON.serialize(portal), before);
    assert.deepEqual(f.writes, ['insert', 'insert', 'update']);
});

test('refusals preserve inventory across invalid snapshot, busy lock and transaction abort', async t => {
    const f = fixture(t);
    const first = f.bytes();
    f.busy = true;
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.equal(f.transactions, 0);
    f.busy = false;
    f.abortAfterInsert = true;
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.deepEqual(f.writes, ['insert']);
    assert.deepEqual(f.bytes(), first);
    f.clearSnapshot();
    f.abortAfterInsert = false;
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.deepEqual(f.writes, ['insert']);
    assert.deepEqual(f.bytes(), first);
});

test('independent readback refuses credit if committed ownership differs', async t => {
    const f = fixture(t);
    f.afterCommit = rows => { rows[2].tunnelPort += 1; };
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.equal(f.rows().length, 4);
    assert.equal(f.transactions, 1);
});

test('stale stock snapshot refuses before creating either owned link', async t => {
    const f = fixture(t);
    f.rows()[1].tunnelDomain = 'changed.invalid';
    const original = f.bytes();
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 409);
    assert.equal(f.snapshotReads, 1);
    assert.deepEqual(f.writes, []);
    assert.deepEqual(f.bytes(), original);
});

test('a late anchor write refusal rolls back the never-applied pair removal', async t => {
    const f = fixture(t);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    const original = f.bytes();
    f.rejectAnchorWrite = true;
    check(await f.send('PUT', path + ANCHOR, { nodeId: null }), 409);
    assert.deepEqual(f.writes, ['insert', 'insert', 'update', 'delete']);
    assert.deepEqual(f.bytes(), original);
});

test('a reserve with any unrelated adjacency or conflicting L2TP is unavailable', async t => {
    const f = fixture(t);
    f.rows().push({ ...edge(OTHER, R, G, 12345), active: false });
    f.states.push({ node: new Types.ObjectId(S), status: 'installed', desiredState: 'installed' });
    assert.deepEqual((await f.send('GET', path + M)).body, { chains: [chain(null, null, [])] });
    for (const nodeId of [P, M, R, G, S]) check(await f.send('PUT', path + ANCHOR, { nodeId }), 409);
    assert.deepEqual(f.writes, []);
});

test('unapplied removal deletes the pair, while applied removal retains the receipt and pair', async t => {
    const f = fixture(t);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    check(await f.send('PUT', path + ANCHOR, { nodeId: S }), 409);
    const cleared = await f.send('PUT', path + ANCHOR, { nodeId: null });
    check(cleared, 200);
    assert.deepEqual(cleared.body, chain());
    assert.equal(f.rows().length, 2);
    assert.equal(f.rows()[0].rebuildRelayReserve, null);
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    // Fixture-only Apply settlement. The draft endpoints must preserve it.
    const [anchor, , ...pair] = f.rows();
    anchor.rebuildAppliedRelayReserve = { ...anchor.rebuildRelayReserve };
    for (const row of pair) row.rebuildApplied = appliedLink(row);
    const pairBefore = pair.map(linkSnapshotBytes);
    const pending = await f.send('PUT', path + ANCHOR, { nodeId: null });
    check(pending, 200);
    assert.deepEqual(pending.body, chain(null, R, []));
    assert.deepEqual((await f.send('GET', path + M)).body, { chains: [pending.body] });
    assert.equal(f.rows()[0].rebuildRelayReserve, null);
    assert.deepEqual(f.rows()[0].rebuildAppliedRelayReserve, anchor.rebuildAppliedRelayReserve);
    assert.deepEqual(f.rows().slice(2).map(linkSnapshotBytes), pairBefore);
    for (const nodeId of [S, R]) check(await f.send('PUT', path + ANCHOR, { nodeId }), 409);
});

test('ordinary draft route refuses explicit reserve fields and edits on an owned edge', async t => {
    const f = fixture(t);
    for (const [field, value] of [['rebuildRelayReserve', null], ['rebuildAppliedRelayReserve', null],
        ['rebuildRelayReserveFor', ANCHOR], ['rebuildRelayReserve.nodeId', R]]) {
        check(await f.send('PUT', `/api/cascade/links/${ANCHOR}`, { [field]: value }), 400);
    }
    check(await f.send('PUT', path + ANCHOR, { nodeId: R }), 200);
    check(await f.send('PUT', `/api/cascade/links/${f.rows()[2]._id}`, { name: 'altered' }), 409);
    assert.deepEqual(f.writes, ['insert', 'insert', 'update']);
});
