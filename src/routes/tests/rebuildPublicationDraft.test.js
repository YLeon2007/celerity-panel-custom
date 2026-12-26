'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const auth = require('../../middleware/auth');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');

test.after(() => require('../../services/sshPoolService').closeAll());

const [portal, bridge, relay, first, second, removed, forward, relayLink] = [...'12345678'].map(ch => ch.repeat(24));
const endpoint = `/api/cascade/rebuild/portals/${portal}/publication`;
const settings = { publishMode: 'both', balancerStrategy: 'leastPing', fallback: 'block',
    probeUrl: 'https://probe.example.com/status', probeInterval: '30s' };
const flags = linkId => ({ linkId, publishInSubscription: true, subscriptionLabel: '', includeInBalancer: true });
const payload = () => ({ settings: { ...settings }, links: [flags(second), flags(first)] });
const edge = (_id, bridgeNode, options = {}) => ({ _id, portalNode: portal, bridgeNode, active: true,
    mode: 'reverse', ...options });

function fixture({ enabled = true } = {}) {
    const n = (_id, cascadeRole, name) => ({ _id, cascadeRole, name, type: 'xray', active: true });
    const f = { state: { nodes: [n(portal, 'portal', 'Portal'), n(bridge, 'bridge', 'Bridge'), n(relay, 'relay', 'Relay')],
        links: [edge(first, bridge, { status: 'online', ipVersion: 6, priority: 37, rebuildExit: null }),
            edge(second, bridge, { routeId: 3 }), edge(removed, bridge, { routeId: 1, rebuildDelete: true }),
            edge(forward, bridge, { mode: 'forward' }), edge(relayLink, relay)] }, commits: 0, rollbacks: 0, writes: [] };
    f.state.nodes[0].xray = { extraInbounds: [{ exitLinkId: first }, { relayExitNodeId: bridge }] };
    f.state.nodes[0].rebuildAppliedCascadePortal = { schema: 1, settings, exits: [{ linkId: removed, routeId: 1 }] };
    let owner = false;
    let session;
    const service = {
        locks: { async run(fn) {
            assert.equal(owner, false);
            owner = true;
            try { return await fn(async () => { assert.equal(owner, true); }); }
            finally { owner = false; }
        } },
        execute() { assert.fail('Save dispatched Rebuild'); },
    };
    const db = { async transaction(fn, options) {
        assert.equal(owner, true);
        assert.deepEqual(options, { readPreference: 'primary', readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
        session = {};
        f.draft = structuredClone(f.state);
        try {
            const result = await fn(session);
            f.state = f.draft;
            f.commits++;
            return result;
        } catch (error) {
            f.rollbacks++;
            throw error;
        } finally { session = undefined; f.draft = undefined; }
    } };
    function match(row, filter) {
        return Object.entries(filter).every(([key, value]) => {
            if (key === '$or') return value.some(clause => match(row, clause));
            if (value?.$in) return value.$in.includes(row[key]);
            if (value?.$exists !== undefined) return Object.hasOwn(row, key) === value.$exists;
            if (value?.$ne === null) return row[key] != null;
            if (value?.$ne !== undefined) return row[key] !== value.$ne;
            if (value === null) return row[key] == null;
            return row[key] === value;
        });
    }
    function model(table) {
        const find = (filter, one) => ({
            select() { return this; }, read() { return this; }, readConcern() { return this; },
            sort() { return this; }, lean() { return this; }, maxTimeMS() { return this; },
            session(value) { this.current = value; return this; },
            then(resolve, reject) {
                const rows = (this.current ? f.draft : f.state)[table].filter(row => match(row, filter));
                assert.equal(this.current, session);
                return Promise.resolve(structuredClone(one ? rows[0] : rows)).then(resolve, reject);
            },
        });
        return { db, findById: id => find({ _id: id }, true), find: filter => find(filter, false),
            async updateOne(filter, { $set }, options) {
                assert.equal(owner, true);
                assert.equal(options.session, session);
                assert.equal(options.timestamps, false);
                assert.equal(options.runValidators, true);
                if (f.refusedLink === filter._id) return { acknowledged: true, matchedCount: 0 };
                const row = f.draft[table].find(value => match(value, filter));
                assert.ok(row);
                f.writes.push([table, filter._id]);
                Object.assign(row, $set);
                return { acknowledged: true, matchedCount: 1 };
            },
        };
    }
    const env = { C3_REBUILD_ENABLED: String(enabled) };
    const app = express();
    const fixtureAdmin = panelAdminFixture('fixture');
    const { startPanelOperation: admitPanel } = require('../../services/panelAdminAdmission').createAdminAdmission({ readAdmin: fixtureAdmin.readAdmin });
    app.use('/api/cascade', auth, routerForRebuild({ env, service, Link: model('links'), Node: model('nodes'), admitPanel }));
    const admin = { ...fixtureAdmin.session };
    const csrf = issuePanelCsrfToken({ session: admin });
    f.send = async (method, body, { anonymous = false, token = csrf, path = endpoint, headers = {} } = {}) => {
        const res = await request(app, path, { method, session: anonymous ? { cookie: {} } : admin, sessionID: anonymous ? undefined : 'publication-fixture-session', body,
            headers: { ...(token && { 'x-csrf-token': token }), 'content-type': 'application/json', 'content-length': '1', ...headers } });
        return { status: res.status, body: res.body.startsWith('{') ? JSON.parse(res.body) : res.body };
    };
    return f;
}

test('publication GET reads the current bridge flag without changing the draft', async () => {
    const f = fixture();
    f.state.nodes.find(n => n._id === bridge).flag = ' 🇱🇻 ';
    const reply = await f.send('GET');
    assert.equal(reply.status, 200);
    assert.deepEqual(reply.body.links.map(row => row.bridgeFlag), ['🇱🇻', '🇱🇻']);
    assert.deepEqual(f.writes, []);
});

test('publication GET projects the draft roster and leaves a legacy portal unconfigured', async () => {
    const f = fixture();
    const reply = await f.send('GET');
    assert.equal(reply.status, 200);
    assert.deepEqual(reply.body, { portalId: portal, configured: false,
        settings: { publishMode: 'single', balancerStrategy: 'random', fallback: 'block',
            probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '1m' },
        links: [{ ...flags(second), bridgeId: bridge, bridgeName: 'Bridge', routeId: 3 },
            { ...flags(first), bridgeId: bridge, bridgeName: 'Bridge', routeId: null }] });
    assert.equal(f.commits, 0);
    assert.deepEqual(f.writes, []);
});

test('publication Save allocates stable route ids and preserves selectors, receipt, priority and status', async () => {
    const f = fixture();
    const before = structuredClone(f.state);
    const draft = payload();
    Object.assign(draft.links[1], { subscriptionLabel: '  East\n Link  ', publishInSubscription: false, includeInBalancer: false });
    const reply = await f.send('PUT', draft);
    assert.equal(reply.status, 200, JSON.stringify(reply.body));
    assert.equal(reply.body.configured, true);
    assert.deepEqual(reply.body.settings, settings);
    assert.deepEqual(reply.body.links, [
        { ...draft.links[1], subscriptionLabel: 'East Link', bridgeId: bridge, bridgeName: 'Bridge', routeId: 2 },
        { ...draft.links[0], bridgeId: bridge, bridgeName: 'Bridge', routeId: 3 },
    ]);
    assert.deepEqual(await f.send('GET'), reply);
    assert.deepEqual(f.state.nodes[0], { ...before.nodes[0], cascadePortal: settings });
    assert.deepEqual(f.state.links[0], { ...before.links[0], routeId: 2, subscriptionLabel: 'East Link',
        publishInSubscription: false, includeInBalancer: false });
    assert.deepEqual(f.state.links.slice(2), before.links.slice(2));
    assert.equal(f.commits, 1);
    assert.equal((await f.send('PUT', draft)).body.links[0].routeId, 2);
});

test('publication GET omits owned rows and Save preserves the reserved component', async () => {
    const f = fixture();
    const ownedId = 'a'.repeat(24);
    f.state.links.push(edge(ownedId, bridge, { rebuildRelayReserveFor: relayLink }));
    f.state.links.find(row => row._id === relayLink).rebuildAppliedRelayReserve = {
        nodeId: relay, inboundLinkId: ownedId, outboundLinkId: 'b'.repeat(24),
    };
    const before = structuredClone(f.state);
    const read = await f.send('GET');
    assert.equal(read.status, 200);
    assert.deepEqual(read.body.links.map(row => row.linkId), [second, first]);
    const save = await f.send('PUT', payload());
    assert.equal(save.status, 409);
    assert.deepEqual(f.state, before);
    assert.deepEqual(f.writes, []);
});

test('publication Save rejects stale, duplicate and client-selected roster entries', async () => {
    const f = fixture();
    const stale = payload();
    stale.links.pop();
    const unknown = payload();
    unknown.links[1].linkId = forward;
    const duplicate = payload();
    duplicate.links[1].linkId = second;
    const selected = payload();
    selected.links[1].routeId = 12;
    const missing = payload();
    delete missing.links[1].includeInBalancer;
    for (const [body, status, reason] of [[stale, 409, 'STALE'], [unknown, 409, 'STALE'], [duplicate, 400, 'INVALID'],
        [selected, 400, 'INVALID'], [missing, 400, 'INVALID']]) {
        const reply = await f.send('PUT', body);
        assert.equal(reply.status, status);
        assert.equal(reply.body.error.code, `REBUILD_PUBLICATION_${reason}`);
    }
    assert.equal(f.commits, 0);
    assert.deepEqual(f.writes, []);
});

test('publication Save rolls back on a late roster refusal', async () => {
    const f = fixture();
    const before = structuredClone(f.state);
    f.refusedLink = second;
    const reply = await f.send('PUT', payload());
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_PUBLICATION_STALE');
    assert.ok(f.writes.length > 0);
    assert.deepEqual(f.state, before);
    assert.equal(f.rollbacks, 1);
});

test('publication Save reserves confirmed route IDs even when a link row disappears', async () => {
    const f = fixture();
    f.state.links = f.state.links.filter(row => row._id !== removed);
    f.state.nodes[0].rebuildAppliedCascadePortal.exits.push({ linkId: first, routeId: 5 });
    const added = '9'.repeat(24);
    f.state.links.push(edge(added, bridge));
    const body = payload();
    body.links.push(flags(added));
    const reply = await f.send('PUT', body);
    assert.equal(reply.status, 200);
    assert.deepEqual(reply.body.links.map(row => [row.linkId, row.routeId]), [[added, 2], [second, 3], [first, 5]]);
});

test('publication Mongoose fields keep legacy settings absent and hide the applied receipt', () => {
    assert.equal(new Node().cascadePortal, undefined);
    const node = new Node({ cascadePortal: {}, rebuildAppliedCascadePortal: { schema: 1 } });
    assert.deepEqual(Object.keys(node.cascadePortal.toObject()).sort(), Object.keys(settings).sort());
    assert.equal(node.cascadePortal.fallback, 'block');
    assert.equal(Object.hasOwn(node.toObject(), 'rebuildAppliedCascadePortal'), false);
    assert.equal(Object.hasOwn(node.toJSON(), 'rebuildAppliedCascadePortal'), false);
    assert.equal(Node.schema.path('rebuildAppliedCascadePortal').options.select, false);
    const query = Node.findById(portal).select('_id cascadePortal +rebuildAppliedCascadePortal');
    query._applyPaths();
    assert.equal(query.projection().rebuildAppliedCascadePortal, 1);
    assert.ok(Link.schema.indexes().some(([keys, options]) => keys.portalNode === 1 && keys.routeId === 1
        && options.unique === true && options.partialFilterExpression.routeId.$type === 'number'));
    const link = new Link({ name: 'Link', portalNode: portal, bridgeNode: bridge, tunnelUuid: 'fixture' });
    assert.equal(link.publishInSubscription, true);
    assert.equal(link.includeInBalancer, true);
    assert.equal(link.routeId, undefined);
    for (const routeId of [true, '1', 0, 4096, 1.5]) {
        link.routeId = routeId;
        assert.ok(link.validateSync().errors.routeId);
    }
    link.routeId = 4095;
    assert.ok(!link.validateSync());
});

test('publication endpoints require auth, session write CSRF and Rebuild mode', async () => {
    const f = fixture();
    assert.ok([302, 401].includes((await f.send('GET', undefined, { anonymous: true })).status));
    assert.equal((await f.send('GET', undefined, { headers: { origin: 'https://other.example.com' } })).status, 403);
    assert.equal((await f.send('PUT', payload(), { token: null })).status, 403);
    assert.equal((await f.send('PUT', payload(), { headers: { origin: 'https://other.example.com' } })).status, 403);
    assert.equal((await f.send('PUT', payload(), { headers: { 'content-type': 'application/x-www-form-urlencoded' } })).status, 400);
    assert.equal((await fixture({ enabled: false }).send('GET')).status, 404);
    assert.deepEqual(f.writes, []);
});

test('publication Save rejects unsafe probe URLs and unsupported cards', async () => {
    const f = fixture();
    for (const probeUrl of ['http://probe.example.com/', 'https://name:pass@probe.example.com/', 'https://@probe.example.com/',
        'https://127.1/', 'https://[::1]/', 'https://internal.local/', 'https://probe.example.com/\n',
        'https://probe.example.com/%0D', 'https://probe.example.com\\@localhost/']) {
        const draft = payload();
        draft.settings.probeUrl = probeUrl;
        const reply = await f.send('PUT', draft);
        assert.equal(reply.status, 400, probeUrl);
        assert.equal(reply.body.error.code, 'REBUILD_PUBLICATION_INVALID');
    }
    const reply = await f.send('GET', undefined, { path: `/api/cascade/rebuild/portals/${relay}/publication` });
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_PUBLICATION_UNSUPPORTED');
    assert.deepEqual(f.writes, []);
});
