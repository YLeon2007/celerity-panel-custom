'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const mongoose = require('mongoose');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { planRelayReserveTopology } = require('../rebuildRelayReserveTopology');

const REFUSED = { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' };
const id = n => n.toString(16).padStart(24, '0');
const [P, M, R, G, S, H] = [1, 2, 3, 4, 5, 6].map(id);
const [ANCHOR, PRIMARY, INGRESS, EXIT, SIBLING, SIBLING_EXIT, OTHER] = [10, 11, 12, 13, 14, 15, 16].map(id);
const node = (_id, cascadeRole) => ({ _id, cascadeRole, active: true, type: 'xray' });
const row = (_id, portalNode, bridgeNode, fields = {}) => ({
    _id, portalNode, bridgeNode, active: true, mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless', ...fields,
});

function fixture() {
    const marker = { nodeId: R, inboundLinkId: INGRESS, outboundLinkId: EXIT };
    const anchor = row(ANCHOR, P, M, { rebuildRelayReserve: marker });
    const primaryExit = row(PRIMARY, M, G);
    const reserveIngress = row(INGRESS, P, R, { priority: 1, rebuildRelayReserveFor: ANCHOR, rebuildApplied: null });
    const reserveExit = row(EXIT, R, G, { rebuildRelayReserveFor: ANCHOR, rebuildApplied: null });
    const nodes = [node(P, 'portal'), node(M, 'relay'), node(R, 'relay'), node(G, 'bridge'), node(S, 'relay'), node(H, 'bridge')];
    const links = [anchor, primaryExit, reserveIngress, reserveExit];
    return { marker, anchor, primaryExit, reserveIngress, reserveExit, nodes, links };
}

function assertPlan(graph) {
    const result = planRelayReserveTopology(graph);
    assert.ok(result instanceof Map);
    assert.deepEqual([...result], [[ANCHOR, {
        anchor: graph.byLinkId.get(ANCHOR),
        primaryExit: graph.byLinkId.get(PRIMARY),
        reserveIngress: graph.byLinkId.get(INGRESS),
        reserveExit: graph.byLinkId.get(EXIT),
        portalId: P, primaryRelayId: M, reserveRelayId: R, gatewayId: G,
    }]]);
    for (const key of ['anchor', 'primaryExit', 'reserveIngress', 'reserveExit']) {
        const edge = result.get(ANCHOR)[key];
        assert.equal(edge, graph.byLinkId.get(edge.id));
    }
}

function rejects(change) {
    const f = fixture();
    change(f);
    assert.throws(() => compileRebuildGraph(f), REFUSED);
}

test('plans the four compiled physical edges without changing the graph or its settled sibling', () => {
    const f = fixture();
    f.links.push(row(SIBLING, P, S, { priority: 150, status: 'deployed' }),
        row(SIBLING_EXIT, S, G, { status: 'deployed' }));
    const graph = compileRebuildGraph(f);
    const before = structuredClone(graph);
    assertPlan(graph);
    assert.deepEqual(graph, before);
    assert.equal(graph.byNodeId.get(P).defaultLink.id, ANCHOR);
    assert.equal(graph.byNodeId.get(S).defaultLink.id, SIBLING_EXIT);
});

test('returns an empty Map for an unmarked graph', () => {
    const f = fixture();
    f.links = [row(ANCHOR, P, M), f.primaryExit];
    assert.deepEqual(planRelayReserveTopology(compileRebuildGraph(f)), new Map());
});

test('compiles the normal graph after the reserve draft is cleared or removed', () => {
    const f = fixture();
    f.links = [row(ANCHOR, P, M, { rebuildRelayReserve: null }), f.primaryExit];
    const CascadeLink = require('../../models/cascadeLinkModel');
    for (const links of [f.links, f.links.map(link => CascadeLink.hydrate(link))]) {
        const graph = compileRebuildGraph({ nodes: f.nodes, links });
        assert.deepEqual(planRelayReserveTopology(graph), new Map());
        assert.equal(graph.byNodeId.get(P).defaultLink.id, ANCHOR);
    }
});

test('accepts BSON and the same markers in lean rows and hydrated documents', () => {
    const f = fixture();
    const bson = value => new mongoose.Types.ObjectId(value);
    for (const link of f.links) {
        for (const key of ['_id', 'portalNode', 'bridgeNode', 'rebuildRelayReserveFor']) {
            if (Object.hasOwn(link, key)) link[key] = bson(link[key]);
        }
    }
    for (const key of Object.keys(f.marker)) f.marker[key] = bson(f.marker[key]);
    for (const card of f.nodes) card._id = bson(card._id);
    assertPlan(compileRebuildGraph(f));

    // Raw markers survive hydration before CascadeLink has typed marker paths.
    const CascadeLink = require('../../models/cascadeLinkModel');
    const hydrate = links => compileRebuildGraph({ nodes: f.nodes, links: links.map(link => CascadeLink.hydrate(link)) });
    assertPlan(hydrate(f.links));
    f.marker.unknown = {};
    assert.throws(() => planRelayReserveTopology(hydrate(f.links)), REFUSED);

    // A future typed marker can use an _id-free single nested schema.
    const oid = mongoose.Schema.Types.ObjectId;
    const Embedded = new mongoose.Schema({ nodeId: oid, inboundLinkId: oid, outboundLinkId: oid }, { _id: false });
    const Schema = new mongoose.Schema({
        portalNode: oid, bridgeNode: oid, active: Boolean, mode: String, tunnelTransport: String, tunnelProtocol: String,
        rebuildRelayReserve: Embedded, rebuildRelayReserveFor: oid,
    });
    const TypedLink = mongoose.model('RelayReserveTopologyFixture', Schema);
    delete f.marker.unknown;
    const hydrateTyped = () => compileRebuildGraph({ nodes: f.nodes, links: f.links.map(link => TypedLink.hydrate(link)) });
    assertPlan(hydrateTyped());
    f.marker.unknown = {};
    assert.throws(() => planRelayReserveTopology(hydrateTyped()), REFUSED);
});

test('refuses malformed marker shapes, nonexact IDs, and untrusted ObjectId lookalikes', () => {
    const f = fixture();
    const fake = { toHexString() { assert.fail('untrusted method was called'); } };
    for (const marker of [null, [], true, {}, Object.create(f.marker), { ...f.marker, extra: {} },
        { ...f.marker, [Symbol('extra')]: true }, { ...f.marker, nodeId: undefined }, { ...f.marker, nodeId: `${R}\n` },
        { ...f.marker, inboundLinkId: INGRESS.toUpperCase() }, { ...f.marker, outboundLinkId: { _id: EXIT } },
        { ...f.marker, nodeId: fake }, { ...f.marker, nodeId: Object.create(mongoose.Types.ObjectId.prototype) },
        Object.defineProperty({ ...f.marker }, 'nodeId', { get() { assert.fail('marker getter was called'); } }),
    ]) rejects(({ anchor }) => { anchor.rebuildRelayReserve = marker; });
    for (const owner of [null, '', 10, `${ANCHOR} `, { _id: ANCHOR }, fake]) {
        rejects(({ reserveIngress }) => { reserveIngress.rebuildRelayReserveFor = owner; });
    }
    rejects(({ anchor }) => { anchor._id = { toHexString: () => ANCHOR }; });
    rejects(({ anchor }) => { anchor.portalNode = { toHexString: () => P }; });
});

test('refuses missing, swapped, extra, orphaned and multiply claimed owned rows', () => {
    for (const change of [
        ({ marker }) => { marker.inboundLinkId = OTHER; },
        ({ marker }) => { marker.outboundLinkId = INGRESS; },
        ({ marker }) => { [marker.inboundLinkId, marker.outboundLinkId] = [marker.outboundLinkId, marker.inboundLinkId]; },
        ({ reserveIngress }) => { reserveIngress.active = false; },
        ({ reserveExit }) => { delete reserveExit.rebuildRelayReserveFor; },
        ({ anchor }) => { delete anchor.rebuildRelayReserve; },
        ({ anchor }) => { anchor.rebuildRelayReserve = null; },
        ({ reserveIngress }) => { reserveIngress.rebuildRelayReserveFor = OTHER; },
        ({ links }) => links.push(row(OTHER, P, S, { rebuildRelayReserveFor: ANCHOR })),
        ({ links, marker }) => links.push(row(OTHER, P, S, { rebuildRelayReserve: { ...marker } })),
        ({ reserveIngress, marker }) => { reserveIngress.rebuildRelayReserve = { ...marker }; },
        ({ reserveIngress }) => { reserveIngress.rebuildRelayReserve = null; },
    ]) rejects(change);
});

test('refuses the wrong roles or endpoints and reserve paths that reuse the main relay', () => {
    for (const change of [
        ({ marker }) => { marker.nodeId = M; },
        ({ marker }) => { marker.nodeId = P; },
        ({ marker }) => { marker.nodeId = G; },
        ({ anchor }) => { anchor.portalNode = S; },
        ({ reserveIngress }) => { reserveIngress.bridgeNode = S; },
        ({ reserveExit }) => { reserveExit.portalNode = S; },
        ({ reserveExit }) => { reserveExit.bridgeNode = H; },
        ({ reserveExit }) => { reserveExit.bridgeNode = M; },
        ({ primaryExit }) => { primaryExit.bridgeNode = R; },
        ({ nodes }) => { nodes.find(card => card._id === R).useCustomConfig = true; },
        ({ nodes }) => { nodes.find(card => card._id === G).type = 'hysteria'; },
    ]) rejects(change);
});

test('refuses an absent or ambiguous primary exit and other paths through the reserve relay', () => {
    for (const change of [
        ({ primaryExit }) => { primaryExit.active = false; },
        ({ links }) => links.push(row(OTHER, M, G)),
        ({ links }) => links.push(row(OTHER, M, H, { priority: 200 })),
        ({ links }) => links.push(row(OTHER, P, R)),
        ({ links }) => links.push(row(OTHER, R, H)),
    ]) rejects(change);
});

test('refuses unsupported wire and mixed routing policies on each of the four edges', () => {
    for (const name of ['anchor', 'primaryExit', 'reserveIngress', 'reserveExit']) {
        for (const policy of [
            { mode: 'forward' }, { tunnelTransport: 'kcp' }, { tunnelProtocol: 'vmess' },
            { dualStack: true }, { pathGroup: {} }, { routeId: 5 },
            { geoRouting: { enabled: true, geoip: ['ru'] } }, { lifecycle: {} },
        ]) rejects(f => Object.assign(f[name], policy));
    }
    rejects(({ anchor }) => {
        anchor.priority = 0;
        anchor.rebuildExit = { nodeId: G, relayGeo: false };
    });
});

test('validates the physical plan before routing an equivalent pinned extra through the anchor', () => {
    const f = fixture();
    f.nodes.find(card => card._id === P).xray = { extraInbounds: [{ relayExitNodeId: G }] };
    const graph = compileRebuildGraph(f);
    assert.equal(graph.relayReserves.get(ANCHOR).anchor, graph.byLinkId.get(ANCHOR));
    assert.deepEqual(graph.byNodeId.get(P).extraInboundRelayExits.get(0).path.map(edge => edge.id), [ANCHOR, PRIMARY]);
    assertPlan(graph);
});

test('allows an independent compiled inbound policy through a neighboring relay', () => {
    const f = fixture();
    f.links.push(row(SIBLING, P, S, { priority: 150 }), row(SIBLING_EXIT, S, H));
    f.nodes.find(card => card._id === P).xray = { extraInbounds: [{ relayExitNodeId: H }] };
    const graph = compileRebuildGraph(f);
    assert.deepEqual(graph.byNodeId.get(P).extraInboundRelayExits.get(0).path.map(edge => edge.id), [SIBLING, SIBLING_EXIT]);
    assertPlan(graph);
});
