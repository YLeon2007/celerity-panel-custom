'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { composeRebuildProfiles } = require('./helpers/rebuildComposerFixture');
const { compileRebuildGraph, resolveExtraInboundRelayExit, exitResolver } = require('../domain/rebuildTopologyCompiler');
const { controllerConfigs, ingressTag, egressTag } = require('../../../services/rebuildPathProfiles');
const { planPathController } = require('../../../services/rebuildPathController');
const { planCascadePublication } = require('../../../services/rebuildCascadePublication');

const id = n => n.toString(16).padStart(24, '0');
const [P, M, R, G, S, H, Q] = [1, 2, 3, 4, 5, 6, 7].map(id);
const [ANCHOR, PRIMARY, INGRESS, EXIT, NEIGHBOR, NEIGHBOR_EXIT, GEO, OTHER_INGRESS] = [10, 11, 12, 13, 14, 15, 16, 17].map(id);
const tag = (helper, id) => helper({ mode: 'reverse', id });
const ingress = id => tag(ingressTag, id);
const egress = id => tag(egressTag, id);
const balancer = `rebuild-path-group-${ANCHOR}`;
const sentinel = { ip: '192.0.2.60/32', port: 25400, network: 'tcp' };
const response = 'rebuild-path-probe-response';
const cfg = (profiles, nodeId, profile = 'main') => profiles.find(row => row.nodeId === nodeId && row.profile === profile).config;
const route = (config, inbound, flow = {}) => config.routing.rules.find(rule => rule.inboundTag?.includes(inbound)
    && (!rule.domain || rule.domain.includes(flow.domain)) && (!rule.ip || rule.ip.includes(flow.ip))
    && (!rule.port || rule.port === flow.port) && (!rule.network || rule.network === flow.network)
    && (!rule.vlessRoute || rule.vlessRoute === flow.vlessRoute));
const settings = { publishMode: 'both', balancerStrategy: 'leastPing', fallback: 'block',
    probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '45s' };

function fixture(family = 4) {
    const node = (n, cascadeRole) => ({ _id: id(n), cascadeRole, active: true, type: 'xray',
        ip: `192.0.2.${n}`, ipv6: `2001:db8::${n}`, port: 18000 + n,
        xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none' } });
    const link = (_id, portalNode, bridgeNode, properties = {}) => ({ _id, portalNode, bridgeNode, active: true,
        mode: 'reverse', tunnelTransport: 'tcp', tunnelEncryption: 'none', priority: 10,
        tunnelUuid: `129a0000-0000-4000-8000-${_id.slice(-12)}`, tunnelPort: 17000 + parseInt(_id, 16), ...properties });
    const nodes = [node(1, 'portal'), node(2, 'relay'), node(3, 'relay'), node(4, 'bridge'), node(5, 'relay'),
        node(6, 'bridge'), node(7, 'portal')];
    nodes[0].aclRules = ['reject(blocked.invalid)'];
    nodes[0].cascadePortal = settings;
    nodes[0].xray.extraInbounds = [{ port: 18100, inboundTag: 'pinned', security: 'none', relayExitNodeId: G },
        { port: 18101, inboundTag: 'neighbor', security: 'none', relayExitNodeId: H }];
    const anchor = link(ANCHOR, P, M, { ipVersion: family, returnDelaySec: 14,
        rebuildRelayReserve: { nodeId: R, inboundLinkId: INGRESS, outboundLinkId: EXIT } });
    const primary = link(PRIMARY, M, G, { ipVersion: family });
    // The reserve is already confirmed and tied at the best priority. It must
    // not become a default candidate or make the extra selector ambiguous.
    const reserveIn = link(INGRESS, P, R, { ipVersion: family, rebuildRelayReserveFor: ANCHOR });
    const reserveOut = link(EXIT, R, G, { ipVersion: family, rebuildRelayReserveFor: ANCHOR });
    const geo = link(GEO, P, H, { routeId: 7, geoRouting: { enabled: true, domains: ['full:geo.invalid'] } });
    const links = [reserveOut, anchor, reserveIn, primary, link(NEIGHBOR, P, S, { priority: 20 }), link(NEIGHBOR_EXIT, S, H),
        geo, link(OTHER_INGRESS, Q, G)];
    return { nodes, links, anchor, primary, reserveIn, reserveOut, geo };
}

function withoutReserve(input) {
    const { rebuildRelayReserve, ...anchor } = input.anchor;
    return { nodes: input.nodes, links: input.links.filter(link => !link.rebuildRelayReserveFor)
        .map(link => link === input.anchor ? anchor : link) };
}

test('withdrawn reserve probes match only the private destination across a later dual-stack edit', () => {
    const input = withoutReserve(fixture());
    const anchor = input.links.find(row => row._id === ANCHOR);
    const primary = input.links.find(row => row._id === PRIMARY);
    anchor.rebuildRelayPrimaryProbe = PRIMARY;
    const probeTag = `rebuild-path-probe-${ANCHOR}-primary`;
    const profiles = composeRebuildProfiles(input);
    const probe = cfg(profiles, P).inbounds.find(row => row.tag === probeTag);
    const bridge = cfg(profiles, G, 'bridge');
    const flow = {port: 25400, network: 'tcp'};
    assert.equal(probe.listen, '127.0.0.1');
    assert.match(probe.settings.address, /^health-[a-f\d]{48}\.invalid$/);
    assert.equal(route(bridge, ingress(PRIMARY), {...flow, domain: `full:${probe.settings.address}`}).outboundTag, response);
    assert.equal(route(bridge, ingress(PRIMARY), {...flow, ip: sentinel.ip}).outboundTag, 'freedom');
    assert.equal(route(bridge, ingress(OTHER_INGRESS), {...flow, domain: `full:${probe.settings.address}`}).outboundTag, 'freedom');
    primary.dualStack = true;
    const after = composeRebuildProfiles(input);
    assert.deepEqual(cfg(after, P), cfg(profiles, P));
    const dualBridge = cfg(after, G, 'bridge');
    for (const tag of [ingress(PRIMARY), `v6-${ingress(PRIMARY)}`]) {
        assert.equal(route(dualBridge, tag, {...flow, domain: `full:${probe.settings.address}`}).outboundTag, response);
    }
    assert.ok(controllerConfigs(after, input.links).has(M));
});

test('keeps both owned rows physical and excludes them from shared and explicit route selection', () => {
    const input = fixture();
    const graph = compileRebuildGraph({ ...input, refuseAmbiguousDefault: true });
    assert.equal(graph.byNodeId.get(P).defaultLink.id, ANCHOR);
    assert.deepEqual(graph.byNodeId.get(P).geoLinks.map(edge => edge.id), [GEO]);
    assert.equal(graph.byNodeId.get(R).defaultLink, null);
    assert.equal(graph.byNodeId.get(R).hasExit, false);
    assert.deepEqual(graph.byNodeId.get(R).incoming, [graph.byLinkId.get(INGRESS)]);
    assert.deepEqual(graph.byNodeId.get(R).outgoing, [graph.byLinkId.get(EXIT)]);
    assert.equal(exitResolver(graph.byNodeId, graph.nodeIds)(R, G), null);
    assert.deepEqual(resolveExtraInboundRelayExit(graph, P, G).path.map(edge => edge.id), [ANCHOR, PRIMARY]);
    assert.equal(graph.relayReserves.get(ANCHOR).reserveExit, graph.byLinkId.get(EXIT));
});

test('shares a fixed gateway balancer while pinning both loopback probes end to end', () => {
    for (const family of [4, 6]) {
        const input = fixture(family);
        const profiles = composeRebuildProfiles(input);
        const p = cfg(profiles, P), m = cfg(profiles, M), r = cfg(profiles, R), g = cfg(profiles, G, 'bridge');
        assert.equal(route(p, 'client-1').balancerTag, balancer);
        assert.equal(route(p, 'pinned').balancerTag, balancer);
        assert.equal(route(p, 'neighbor').outboundTag, egress(NEIGHBOR));
        assert.equal(route(p, 'pinned', { domain: 'full:blocked.invalid' }).outboundTag, 'block');
        assert.equal(route(p, 'pinned', { domain: 'full:geo.invalid' }).outboundTag, egress(GEO));
        assert.equal(route(m, ingress(ANCHOR), sentinel).outboundTag, egress(PRIMARY));
        assert.deepEqual(route(r, ingress(INGRESS), sentinel).inboundTag, [ingress(INGRESS)]);
        assert.equal(route(r, ingress(INGRESS), sentinel).outboundTag, egress(EXIT));
        assert.equal(route(r, 'client-3').outboundTag, 'block');
        assert.equal(route(g, ingress(PRIMARY), sentinel).outboundTag, response);
        assert.equal(route(g, ingress(EXIT), sentinel).outboundTag, response);
        assert.equal(route(g, ingress(OTHER_INGRESS), sentinel).outboundTag, 'block');
        assert.equal(route(g, ingress(OTHER_INGRESS)).outboundTag, 'freedom');
        assert.notEqual(route(g, ingress(PRIMARY), { ...sentinel, port: 25401 }).outboundTag, response);
        assert.equal(route(g, ingress(PRIMARY), { ...sentinel, ip: 'geoip:private' }).outboundTag, 'block');

        const manifest = controllerConfigs(profiles, input.links).get(P);
        assert.equal(manifest.groups.length, 1);
        const group = manifest.groups[0];
        assert.deepEqual(group, { groupId: ANCHOR, balancerTag: balancer, returnDelaySec: 14, paths: [
            { pathId: 'primary', family, tag: egress(ANCHOR), priority: 0, probePort: group.paths[0].probePort },
            { pathId: 'reserve', family, tag: egress(INGRESS), priority: 1, probePort: group.paths[1].probePort },
        ] });
        assert.deepEqual(planPathController({ bootId: '11111111-1111-1111-1111-111111111111',
            generation: null, config: null, running: false, enabled: false }, manifest).config, manifest);
        assert.equal(new Set(group.paths.map(path => path.probePort)).size, 2);
        for (const { pathId, tag, probePort } of group.paths) {
            const inbound = p.inbounds.find(row => row.port === probePort);
            assert.deepEqual(inbound, { tag: `rebuild-path-probe-${ANCHOR}-${pathId}`, port: probePort,
                listen: '127.0.0.1', protocol: 'dokodemo-door', settings: { address: '192.0.2.60', port: 25400, network: 'tcp' } });
            assert.equal(route(p, inbound.tag).outboundTag, tag);
        }
    }
});

test('reserve composition changes only the portal MAIN, reserve relay MAIN and gateway BRIDGE', () => {
    const input = fixture();
    const baseline = composeRebuildProfiles(withoutReserve(input));
    const desired = composeRebuildProfiles(input);
    const changed = desired.filter(row => JSON.stringify(row.config) !== JSON.stringify(cfg(baseline, row.nodeId, row.profile)));
    assert.deepEqual(changed.map(({ nodeId, profile }) => `${nodeId}:${profile}`).sort(), [`${P}:main`, `${R}:main`, `${G}:bridge`].sort());
    assert.deepEqual(composeRebuildProfiles({ nodes: [...input.nodes].reverse(), links: [...input.links].reverse() }), desired);
});

test('a neighboring dual-stack group retains its manifest, probe rules and target profiles', () => {
    const input = fixture();
    input.geo.dualStack = true;
    const prior = withoutReserve(input);
    const before = composeRebuildProfiles(prior), after = composeRebuildProfiles(input);
    const beforeManifest = controllerConfigs(before, prior.links).get(P);
    const afterManifest = controllerConfigs(after, input.links).get(P);
    assert.deepEqual(afterManifest.groups.filter(group => group.groupId === GEO), beforeManifest.groups);
    const artifacts = profiles => {
        const p = cfg(profiles, P);
        return [p.inbounds.filter(row => row.tag.includes(GEO)), p.routing.rules.filter(row => row.ruleTag?.includes(GEO)),
            p.routing.balancers.filter(row => row.tag.includes(GEO)), cfg(profiles, H, 'bridge')];
    };
    assert.deepEqual(artifacts(after), artifacts(before));
    input.reserveIn.tunnelPort = beforeManifest.groups[0].paths[0].probePort;
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_PATH_PROBE_UNAVAILABLE' });
});

test('publication excludes marked links even if a raw owned row advertises a route', () => {
    const { nodes, links, reserveIn } = fixture();
    const malformed = { ...reserveIn, bridgeNode: H, routeId: 8 };
    const projection = planCascadePublication(nodes[0], nodes, [...links, malformed]);
    assert.deepEqual(projection.exits.map(exit => exit.routeId), [7]);
});

test('composition refuses malformed ownership and different wire families', () => {
    const input = fixture();
    input.reserveOut.ipVersion = 6;
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_PATH_GROUP_INVALID' });
    input.reserveOut.ipVersion = 4;
    input.reserveOut.rebuildRelayReserveFor = PRIMARY;
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' });
});