'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { Types: { ObjectId } } = require('mongoose');
const { composeRebuildProfiles, ingressTag, egressTag } = require('./helpers/rebuildComposerFixture');
const { compileRebuildGraph, resolveExtraInboundRelayExit } = require('../domain/rebuildTopologyCompiler');
const { buildTransitChannels } = require('../services/rebuildTransitChannels');

const id = n => n.toString(16).padStart(24, '0');
const P = id(1), Q = id(2), R = id(3), S = id(4), WEST = id(5), EAST = id(6), RU = id(7), LOCAL = id(8);
const FIRST = id(101), MIDDLE = id(102), LAST = id(103), STOCK = id(104), GEO = id(105), DIRECT = id(106);
const exact = 'Exact-Tag.relay_2';
const error = kind => ({ code: `REBUILD_EXTRA_INBOUND_RELAY_EXIT_${kind}` });

function fixture(first = 'forward', middle = 'reverse', legacy = true) {
    const node = (n, cascadeRole) => ({ _id: id(n), cascadeRole, active: true, type: 'xray', ip: `192.0.2.${n}`,
        port: 12000 + n, xray: { inboundTag: `main-${n}`, transport: 'tcp', security: 'none', apiPort: 13000 + n } });
    const extra = (inboundTag, port, selection) => ({ id: `record-${port}`, label: `fixture ${port}`,
        inboundTag, port, transport: 'tcp', security: 'none', ...selection });
    const portal = node(1, 'portal');
    portal.xray.extraInbounds = [extra(exact, 14001), extra('duplicate-policy', 14002),
        extra('unchanged-direct', 14003, { exitLinkId: DIRECT }), extra('inherits', 14004)];
    portal.aclRules = ['reject(blocked.invalid)', 'reject(geoip:private)'];
    const edge = (n, portalNode, bridgeNode, mode, priority, fields) => ({ _id: id(n), portalNode, bridgeNode,
        active: true, mode, priority, tunnelPort: 15000 + n, tunnelEncryption: 'none',
        tunnelUuid: `00000000-0000-4000-8000-${id(n).slice(-12)}`, ...fields });
    const input = { nodes: [portal, node(2, 'portal'), node(3, 'relay'), node(4, 'relay'), node(5, 'bridge'),
        node(6, 'bridge'), node(7, 'bridge'), node(8, 'bridge')], links: [
        edge(101, P, R, first, 1, legacy ? { rebuildExit: { nodeId: EAST, relayGeo: false } } : undefined),
        edge(102, R, S, middle, 1), edge(103, S, EAST, 'reverse', 20), edge(104, S, WEST, 'forward', 10),
        edge(105, S, RU, 'forward', 30, { geoRouting: { enabled: true, domains: ['full:ru.invalid'], geoip: ['ru'] } }),
        edge(106, P, LOCAL, 'reverse', 50), edge(107, Q, R, 'forward', 10),
        edge(108, P, LOCAL, 'forward', 30, { geoRouting: { enabled: true, domains: ['full:portal.invalid'] } }),
    ] };
    input.controlPlaneAddresses = ['panel.invalid'];
    input.followRelayStates = [R, S].map(node => ({ node, desiredState: 'installed', status: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1, tproxyPort: 18000 }));
    return input;
}

const enable = (input, nodeId = EAST, index = 0) => { input.nodes[0].xray.extraInbounds[index].relayExitNodeId = nodeId; };
const config = (profiles, nodeId, profile = 'main') => profiles.find(row => row.nodeId === nodeId && row.profile === profile).config;
const bytes = profiles => JSON.stringify(profiles, null, 2);
const route = (config, tag, { domain, ip } = {}) => config.routing.rules.find(rule => rule.inboundTag?.includes(tag)
    && (!rule.domain || rule.domain.includes(domain)) && (!rule.ip || rule.ip.includes(ip)))?.outboundTag ?? config.outbounds[0].tag;
const sniffing = (conf, tag) => conf.inbounds.find(row => row.tag === tag).sniffing.routeOnly;

test('mixed IPv6 physical, retained and extra relay hops bind the same literal their dialers use', () => {
    const input = fixture('forward', 'reverse');
    enable(input);
    input.nodes[2].ipv6 = '2001:0DB8:1::3';
    input.nodes[3].ipv6 = '2001:db8:1::4';
    const baseline = bytes(composeRebuildProfiles(input));
    const [first, middle] = input.links;
    first.ipVersion = 6;
    middle.ipVersion = 6;
    const graph = compileRebuildGraph(input);
    const channels = buildTransitChannels(graph);
    const profiles = composeRebuildProfiles(input);
    for (const wire of [...graph.byLinkId.values(), ...channels.artifacts]) {
        const reverse = wire.mode === 'reverse';
        const listenerId = reverse ? wire.source : wire.target;
        const dialerId = reverse ? wire.target : wire.source;
        const listenerTag = reverse ? `rebuild-rp-conn-${wire.id.slice(-8)}` : ingressTag(wire);
        const dialerTag = reverse ? `rebuild-rp-dial-${wire.id.slice(-8)}` : egressTag(wire);
        const profile = nodeId => config(profiles, nodeId, [WEST, EAST, RU, LOCAL].includes(nodeId) ? 'bridge' : 'main');
        const listener = profile(listenerId).inbounds.find(row => row.tag === listenerTag);
        const settings = profile(dialerId).outbounds.find(row => row.tag === dialerTag).settings;
        const endpoint = reverse ? settings : settings.vnext[0];
        const ipv6 = [FIRST, MIDDLE].includes(wire.physicalId ?? wire.id);
        assert.equal(listener.listen, ipv6 ? '2001:db8:1::3' : '0.0.0.0', listenerTag);
        assert.equal(endpoint.address, ipv6 ? '2001:db8:1::3' : graph.byNodeId.get(listenerId).node.ip, dialerTag);
        assert.equal(endpoint.port, listener.port);
    }
    assert.equal(channels.artifacts.filter(wire => wire.physicalId === MIDDLE).length, 2);
    assert.equal(route(config(profiles, P), exact), egressTag(channels.artifacts.find(wire => wire.physicalId === FIRST)));
    first.ipVersion = 4;
    middle.ipVersion = 4;
    assert.equal(bytes(composeRebuildProfiles(input)), baseline, 'reroute restores every IPv4 byte and channel ID');
});

for (const [first, middle] of [['forward', 'reverse'], ['reverse', 'forward'], ['forward', 'forward'], ['reverse', 'reverse']]) {
    test(`${first}/${middle}: exact subscriber tag, terminal relay Geo before default, deduplicate channels`, () => {
        const input = fixture(first, middle);
        const baseline = composeRebuildProfiles(input);
        const stockChannels = buildTransitChannels(compileRebuildGraph(input));
        assert.equal(stockChannels.artifacts.length, 1);
        enable(input, new ObjectId(EAST));
        enable(input, EAST, 1);
        const graph = compileRebuildGraph(input);
        const policy = resolveExtraInboundRelayExit(graph, new ObjectId(P), EAST);
        assert.deepEqual(policy.path, [{ id: FIRST, source: P, target: R, mode: first },
            { id: MIDDLE, source: R, target: S, mode: middle }, { id: LAST, source: S, target: EAST, mode: 'reverse' }]);
        assert.deepEqual(policy.geoLinks, [{ id: GEO, source: S, target: RU, mode: 'forward' }]);
        const projection = graph.byNodeId.get(P).extraInboundRelayExits;
        assert.deepEqual(projection.get(0).path, policy.path);
        assert.deepEqual(projection.get(1).path, policy.path);
        const channels = buildTransitChannels(graph);
        assert.equal(channels.artifacts.length, 3);
        const firstWire = channels.artifacts.find(edge => edge.physicalId === FIRST);
        const middleWire = channels.artifacts.find(edge => edge.physicalId === MIDDLE && edge.id !== stockChannels.artifacts[0].id);
        const profiles = composeRebuildProfiles(input);
        // Canonical ordering does not depend on input rows or the BSON ID representation.
        assert.equal(bytes(profiles) === bytes(composeRebuildProfiles({ ...input,
            nodes: input.nodes.slice().reverse(), links: input.links.slice().reverse() })), true);
        const p = config(profiles, P), r = config(profiles, R), s = config(profiles, S);
        assert.equal(route(p, exact), egressTag(firstWire));
        assert.equal(route(p, 'duplicate-policy', { domain: 'full:ru.invalid' }), egressTag(firstWire));
        assert.equal(route(p, exact, { domain: 'full:portal.invalid' }), 'fwd-0000006c');
        assert.equal(route(p, exact, { domain: 'full:blocked.invalid' }), 'block');
        assert.equal(route(p, exact, { ip: 'geoip:private' }), 'block');
        assert.equal(route(p, 'API_INBOUND'), 'API');
        assert.equal(route(p, exact.toLowerCase()), 'block');
        assert.equal(route(p, 'unchanged-direct'), egressTag({ id: DIRECT, mode: 'reverse' }));
        for (const tag of ['main-1', 'inherits']) {
            assert.equal(route(p, tag), egressTag(graph.byLinkId.get(FIRST)));
            assert.equal(sniffing(p, tag), sniffing(config(baseline, P), tag));
        }
        assert.equal(sniffing(p, exact), first === 'forward' && middle === 'forward');
        if (first === 'forward') assert.equal(sniffing(r, ingressTag(firstWire)), middle === 'forward');
        assert.equal(route(r, ingressTag(firstWire)), egressTag(middleWire));
        assert.equal(route(r, ingressTag(graph.byLinkId.get(FIRST))), egressTag(stockChannels.artifacts[0]));
        assert.equal(route(r, 'rebuild-relay-ingress'), egressTag(graph.byLinkId.get(MIDDLE)));
        assert.equal(route(s, ingressTag(middleWire), { domain: 'full:ru.invalid' }), 'fwd-00000069');
        assert.equal(route(s, ingressTag(middleWire), { ip: 'geoip:ru' }), 'fwd-00000069');
        assert.equal(route(s, ingressTag(middleWire)), 'rebuild-rp-egress-00000067');
        assert.equal(route(s, ingressTag(stockChannels.artifacts[0]), { ip: 'geoip:ru' }), 'rebuild-rp-egress-00000067');
        assert.equal(route(s, ingressTag(graph.byLinkId.get(MIDDLE))), 'fwd-00000068');
        assert.equal(route(s, 'rebuild-relay-ingress', { ip: 'geoip:ru' }), 'fwd-00000069');
        assert.deepEqual(config(profiles, Q), config(baseline, Q));
        for (const nodeId of [WEST, EAST, RU, LOCAL]) assert.deepEqual(config(profiles, nodeId, 'bridge'), config(baseline, nodeId, 'bridge'));
        for (const wire of [firstWire, middleWire]) {
            const isReverse = wire.mode === 'reverse';
            const listener = config(profiles, isReverse ? wire.source : wire.target).inbounds.find(row => row.port === wire.link.tunnelPort);
            const dialer = config(profiles, isReverse ? wire.target : wire.source).outbounds
                .find(row => row.tag === (isReverse ? `rebuild-rp-dial-${wire.id.slice(-8)}` : egressTag(wire)));
            assert.ok(listener && dialer);
            const dialId = isReverse ? dialer.settings.id : dialer.settings.vnext[0].users[0].id;
            assert.equal(listener.settings.clients[0].id === dialId, true);
        }
    });
}

test('an extra can use stock routing without any new tunnel, including a multi-hop policy', () => {
    const input = fixture('forward', 'forward', false);
    const baseline = composeRebuildProfiles(input);
    enable(input, WEST);
    const graph = compileRebuildGraph(input);
    const channelPlan = buildTransitChannels(graph);
    assert.equal(channelPlan.artifacts.length, 0);
    const profiles = composeRebuildProfiles(input);
    const p = config(profiles, P);
    assert.equal(route(p, exact), egressTag(graph.byLinkId.get(FIRST)));
    const cut = p.routing.rules.findIndex(row => row.ruleTag === 'rebuild-extra-inbound-0-default');
    assert.equal(cut >= 0, true);
    p.routing.rules.splice(cut, 1);
    assert.equal(bytes(profiles) === bytes(baseline), true);
});

test('shared legacy scoped suffix is reused, while a different exit gets its own first channel', () => {
    const input = fixture('reverse', 'forward');
    input.links[0].rebuildExit.relayGeo = true;
    const baseline = composeRebuildProfiles(input);
    const old = buildTransitChannels(compileRebuildGraph(input));
    enable(input, EAST);
    const after = composeRebuildProfiles(input);
    assert.equal(buildTransitChannels(compileRebuildGraph(input)).artifacts.length, 1);
    const p = config(after, P);
    assert.equal(route(p, exact), route(p, 'main-1'));
    // This portal already carried domain for the legacy reverse ingress.
    assert.equal(sniffing(p, exact), false);
    p.routing.rules.splice(p.routing.rules.findIndex(row => row.ruleTag === 'rebuild-extra-inbound-0-default'), 1);
    assert.equal(bytes(after) === bytes(baseline), true);

    enable(input, WEST, 1);
    const next = buildTransitChannels(compileRebuildGraph(input));
    assert.equal(next.artifacts.length, 2);
    assert.ok(next.artifacts.some(edge => edge.id === old.artifacts[0].id));
    const extra = config(composeRebuildProfiles(input), P);
    assert.notEqual(route(extra, exact), route(extra, 'duplicate-policy'));
});

test('scoped pair refuses an unsupported transport, but non-TCP stock can still be reused', () => {
    const input = fixture('forward', 'forward', false);
    input.links[0].tunnelTransport = 'kcp';
    enable(input, WEST);
    assert.equal(buildTransitChannels(compileRebuildGraph(input)).artifacts.length, 0);
    enable(input, EAST);
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_SCOPED_TRANSIT_TCP_REQUIRED' });
});

test('resolver refuses invalid, unreachable and ambiguous picks without falling back to direct', () => {
    const valid = fixture();
    const graph = compileRebuildGraph(valid);
    assert.equal(resolveExtraInboundRelayExit(graph, P), null);
    assert.equal(resolveExtraInboundRelayExit(graph, P, null), null);
    for (const value of ['', false, 'A'.repeat(24), { toHexString: () => EAST }]) {
        assert.throws(() => resolveExtraInboundRelayExit(graph, P, value), error('INVALID'));
    }
    for (const target of [LOCAL, id(99)]) assert.throws(() => resolveExtraInboundRelayExit(graph, P, target), error('UNREACHABLE'));
    assert.throws(() => resolveExtraInboundRelayExit(graph, R, EAST), error('INVALID'));
    for (const [kind, change] of [
        ['INVALID', f => { f.nodes[0].xray.extraInbounds[0].exitLinkId = DIRECT; }],
        ['UNREACHABLE', f => { f.links[0].rebuildApplied = null; }],
        ['UNREACHABLE', f => { f.links[1].rebuildDelete = true; }],
        ['UNREACHABLE', f => { f.nodes[2].useCustomConfig = true; }],
        ['UNREACHABLE', f => { f.links[0].geoRouting = { enabled: true, domains: ['full:narrow.invalid'] }; }],
        ['AMBIGUOUS', f => { f.links.push({ ...f.links[0], _id: id(110), priority: 500 }); }],
        ['AMBIGUOUS', f => { f.links.push({ ...f.links[0], _id: id(111), bridgeNode: S, priority: 500 }); }],
        ['AMBIGUOUS', f => { f.links.push({ ...f.links[2], _id: id(112) }); }],
    ]) {
        const input = fixture('reverse', 'forward', false);
        enable(input);
        change(input);
        assert.throws(() => compileRebuildGraph(input), error(kind));
    }
});

test('N=0: complete 1.6.52 MAIN/BRIDGE bytes with direct selectors, portal scope and PPP', () => {
    const input = fixture();
    const baseline = bytes(composeRebuildProfiles(input));
    // Pin the representation from bd130c6a7f175ff01e4cb56fbb7bbd600ffe99f3, with no relay selector.
    assert.equal(createHash('sha256').update(baseline).digest('hex'), '7cf325f97b4fdbe13d5ad7a6e254a7a40a8d8f9c1ea4f97ed79efffa24ade177');
    enable(input, null);
    assert.equal(bytes(composeRebuildProfiles(input)) === baseline, true);
});
