'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { Types: { ObjectId } } = require('mongoose');
const { composeRebuildProfiles } = require('./helpers/rebuildComposerFixture');

const id = n => n.toString(16).padStart(24, '0');
const P = id(1), R = id(2), G = id(3), OTHER = id(4);
const FIRST = id(101), REVERSE = id(102), FORWARD = id(103), STOCK = id(104);
const marker = '192.0.2.60';
const balancer = group => `rebuild-path-group-${group}`;
const cfg = (profiles, nodeId, profile = 'main') => profiles.find(row => row.nodeId === nodeId && row.profile === profile).config;
const fix = () => {
    const node = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true, ip: `192.0.2.${n}`,
        ipv6: `2001:db8::${n}`, port: 18000 + n, xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none' } });
    const link = (n, portalNode, bridgeNode, mode, priority, dualStack) => ({ _id: id(n), portalNode, bridgeNode, mode,
        priority, active: true, tunnelPort: 17000 + n, tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`,
        tunnelTransport: 'tcp', tunnelEncryption: 'none', ...(dualStack && { dualStack, returnDelaySec: 13 }) });
    const nodes = [node(1, 'portal'), node(2, 'relay'), node(3, 'bridge'), node(4, 'bridge')];
    nodes[0].aclRules = ['reject(blocked.invalid)'];
    nodes[0].xray.extraInbounds = [{ port: 18100, inboundTag: 'pinned', security: 'none', relayExitNodeId: G }];
    return { nodes, links: [link(101, P, R, 'forward', 1), link(102, R, G, 'reverse', 2, true),
        link(103, P, G, 'forward', 2, true), link(104, R, OTHER, 'forward', 1)] };
};

function route(config, inboundTag, { ip, port, domain } = {}) {
    return config.routing.rules.find(rule => rule.inboundTag?.includes(inboundTag)
        && (!rule.ip || rule.ip.includes(ip)) && (!rule.port || rule.port === port)
        && (!rule.domain || rule.domain.includes(domain)));
}

test('forward and reverse dual sockets retain IPv4 identities and add exact IPv6 peers', () => {
    const input = fix();
    input.links[1].ipVersion = 6;
    const profiles = composeRebuildProfiles(input);
    const r = cfg(profiles, R), p = cfg(profiles, P), g = cfg(profiles, G, 'bridge');
    const directions = [[input.links[1], r, g, 'rebuild-rp-conn-00000066', 'rebuild-rp-dial-00000066', input.nodes[1]],
        [input.links[2], g, p, 'fwd-hop-00000067', 'fwd-00000067', input.nodes[2]]];
    for (const [edge, listener, dialer, inTag, outTag, node] of directions) {
        for (const family of [4, 6]) {
            const prefix = family === 6 ? 'v6-' : '';
            const inbound = listener.inbounds.find(row => row.tag === prefix + inTag);
            const outbound = dialer.outbounds.find(row => row.tag === prefix + outTag);
            const endpoint = outbound.settings.vnext?.[0] ?? outbound.settings;
            const account = endpoint.users?.[0] ?? endpoint;
            const address = family === 6 ? node.ipv6 : node.ip;
            assert.equal(inbound.listen, address);
            assert.equal(inbound.port, edge.tunnelPort);
            assert.deepEqual([endpoint.address, endpoint.port], [address, edge.tunnelPort]);
            assert.equal(inbound.settings.clients[0].id, account.id);
            if (family === 4) assert.equal(account.id, edge.tunnelUuid);
            else {
                assert.notEqual(account.id, edge.tunnelUuid);
                assert.equal(inbound.streamSettings.sockopt.v6only, true);
            }
            if (edge.mode === 'reverse') {
                assert.equal(inbound.settings.clients[0].reverse.tag, prefix + 'rebuild-rp-egress-00000066');
                assert.equal(outbound.settings.reverse.tag, prefix + 'rebuild-rp-ingress-00000066');
            }
        }
    }
});

test('each controller and observatory probe is pinned to its family and stops at the correct target ingress', () => {
    const input = fix();
    const profiles = composeRebuildProfiles(input);
    const { controllerConfigs } = require('../../../services/rebuildPathProfiles');
    // The projection accepts raw BSON references and is independent of link/row order.
    const raw = input.links.map(link => ({ ...link, _id: new ObjectId(link._id), portalNode: new ObjectId(link.portalNode) }));
    const controllers = controllerConfigs(profiles, raw);
    assert.deepEqual([...controllers.keys()], [P, R]);
    assert.deepEqual(controllerConfigs([...profiles].reverse(), [...raw].reverse()), controllers);
    for (const [source, groupId, baseTag, ingressTag] of [[P, FORWARD, 'fwd-00000067', 'fwd-hop-00000067'],
        [R, REVERSE, 'rebuild-rp-egress-00000066', 'rebuild-rp-ingress-00000066']]) {
        const config = cfg(profiles, source), gateway = cfg(profiles, G, 'bridge');
        const balancerTag = balancer(groupId);
        const tags = [`v6-${baseTag}`, baseTag];
        const group = controllers.get(source).groups[0];
        assert.deepEqual(controllers.get(source), { version: 1, apiPort: config.inbounds[0].port, groups: [{ groupId,
            balancerTag, returnDelaySec: 13, paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, family,
                tag: tags[priority], priority, probePort: group.paths[priority].probePort })) }] });
        assert.ok(config.api.services.includes('RoutingService'));
        assert.deepEqual(config.routing.balancers.find(b => b.tag === balancerTag), { tag: balancerTag,
            selector: [tags[0]], strategy: { type: 'leastPing' }, fallbackTag: tags[1] });
        assert.deepEqual(config.observatory.subjectSelector, tags);
        assert.equal(config.observatory.probeUrl, 'http://192.0.2.60:25400/health');
        assert.equal(new Set(group.paths.map(path => path.probePort)).size, 2);
        for (const path of group.paths) {
            const inbound = config.inbounds.find(row => row.port === path.probePort);
            assert.deepEqual(inbound, { tag: `rebuild-path-probe-${groupId}-${path.pathId}`, port: path.probePort,
                listen: '127.0.0.1', protocol: 'dokodemo-door', settings: { address: marker, port: 25400, network: 'tcp' } });
            const rule = route(config, inbound.tag);
            assert.equal(rule.outboundTag, path.tag);
            assert.equal(rule.balancerTag, undefined);
            const targetTag = (path.family === 6 ? 'v6-' : '') + ingressTag;
            const sentinel = route(gateway, targetTag, { ip: `${marker}/32`, port: 25400 });
            assert.equal(sentinel.network, 'tcp');
            assert.deepEqual(gateway.outbounds.find(item => item.tag === sentinel.outboundTag), {
                tag: 'rebuild-path-probe-response', protocol: 'blackhole', settings: { response: { type: 'http' } },
            });
            assert.notEqual(route(gateway, targetTag, { ip: `${marker}/32`, port: 25401 }).outboundTag, sentinel.outboundTag);
            assert.equal(route(gateway, targetTag, { ip: 'geoip:private' }).outboundTag, 'block');
        }
    }
    const broken = structuredClone(profiles);
    cfg(broken, R).routing.rules.find(row => row.inboundTag?.includes(`rebuild-path-probe-${REVERSE}-v6`)).outboundTag = 'block';
    assert.throws(() => controllerConfigs(broken, raw), { code: 'REBUILD_PATH_GROUP_INVALID' });
    const reservedPort = controllers.get(R).groups[0].paths[0].probePort;
    const reservedInput = { ...input, occupiedPortsByNode: { [R]: [reservedPort] } };
    const reserved = controllerConfigs(composeRebuildProfiles(reservedInput), raw);
    assert.ok(reserved.get(R).groups[0].paths.every(path => path.probePort !== reservedPort));
    assert.deepEqual(reserved.get(P), controllers.get(P));
});

test('pinned relay ingress reaches its dual balancer without changing the relay shared exit or portal ACL', () => {
    const input = fix();
    const profiles = composeRebuildProfiles(input);
    let p = cfg(profiles, P), r = cfg(profiles, R);
    assert.equal(route(p, 'pinned', { domain: 'full:blocked.invalid' }).outboundTag, 'block');
    const firstWire = route(p, 'pinned').outboundTag;
    assert.notEqual(firstWire, 'fwd-00000065');
    assert.equal(route(r, firstWire.replace(/^fwd-/, 'fwd-hop-')).balancerTag, balancer(REVERSE));
    assert.equal(route(r, 'fwd-hop-00000065').outboundTag, 'fwd-00000068');

    // A pinned *first* hop also keeps its separate policy on both families.
    input.links[0].dualStack = true;
    const withDualFirstHop = composeRebuildProfiles(input);
    p = cfg(withDualFirstHop, P);
    r = cfg(withDualFirstHop, R);
    const pinnedGroup = route(p, 'pinned').balancerTag;
    const pinned = p.routing.balancers.find(b => b.tag === pinnedGroup);
    assert.notEqual(pinnedGroup, balancer(FIRST));
    assert.equal(route(p, 'client-1').balancerTag, balancer(FIRST));
    for (const tag of [...pinned.selector, pinned.fallbackTag]) {
        const ingress = tag.replace('fwd-', 'fwd-hop-');
        assert.equal(route(r, ingress).balancerTag, balancer(REVERSE));
        assert.equal(route(r, ingress, { ip: `${marker}/32`, port: 25400 }).outboundTag, 'rebuild-path-probe-response');
    }
    const { controllerConfigs } = require('../../../services/rebuildPathProfiles');
    assert.ok(controllerConfigs(withDualFirstHop, input.links).get(P).groups.some(group => group.balancerTag === pinnedGroup));
    assert.deepEqual(composeRebuildProfiles({ nodes: [...input.nodes].reverse(), links: [...input.links].reverse() }), withDualFirstHop);
});

test('dual-group validation refuses malformed paths, unsupported transport, and unrelated same-port binds', () => {
    const input = fix();
    const edge = input.links[1];
    const compose = () => composeRebuildProfiles(input);
    edge.pathGroup = { version: 1, groupId: REVERSE, sourceNodeId: R, gatewayNodeId: G, paths: [
        { pathId: 'v6', priority: 0, hops: [{ linkId: REVERSE, family: 6 }] },
        { pathId: 'v4', priority: 1, hops: [{ linkId: REVERSE, family: 4 }] },
    ] };
    assert.doesNotThrow(compose);
    edge.pathGroup.paths.reverse();
    assert.throws(compose, { code: 'REBUILD_PATH_GROUP_INVALID' });
    edge.pathGroup.paths.reverse();
    edge.returnDelaySec = 2;
    assert.throws(compose, { code: 'REBUILD_PATH_GROUP_INVALID' });
    edge.returnDelaySec = 10;
    edge.tunnelTransport = 'kcp';
    assert.throws(compose, { code: 'REBUILD_IPV6_TRANSPORT_UNSUPPORTED' });
    edge.tunnelTransport = 'tcp';
    const ipv6 = input.nodes[2].ipv6;
    delete input.nodes[2].ipv6;
    assert.throws(compose, { code: 'REBUILD_IPV6_ADDRESS_REQUIRED' });
    input.nodes[2].ipv6 = ipv6;
    input.nodes[1].xray.apiPort = edge.tunnelPort;
    assert.throws(compose, { code: 'REBUILD_LISTENER_COLLISION' });
});

test('publication selects an entire dual group and rejects a conflicting multi-exit selector', () => {
    const { nodes, links } = fix();
    const portal = nodes[0];
    delete portal.xray.extraInbounds;
    portal.cascadePortal = { publishMode: 'both', balancerStrategy: 'leastPing', fallback: 'block',
        probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '45s' };
    const primary = { ...links[2], mode: 'reverse', routeId: 1 };
    const other = { ...links[3], portalNode: P, mode: 'reverse', priority: 3, routeId: 2 };
    const input = { nodes, links: [primary, other] };
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_PATH_GROUP_INVALID' });

    other.includeInBalancer = false;
    const p = cfg(composeRebuildProfiles(input), P);
    const rules = p.routing.rules;
    assert.equal(rules.find(rule => rule.vlessRoute === '1').balancerTag, balancer(FORWARD));
    assert.equal(rules.find(rule => rule.ruleTag === 'rebuild-cascade-publication-default').balancerTag, balancer(FORWARD));
    assert.equal(rules.find(rule => rule.vlessRoute === '2').outboundTag, 'rebuild-rp-egress-00000068');
    assert.equal(p.routing.balancers.length, 1);
});

test('disabling the dual flag restores previous single-family profile bytes', () => {
    const { nodes, links } = fix();
    const { controllerConfigs } = require('../../../services/rebuildPathProfiles');
    for (const ipVersion of [4, 6]) {
        const single = links.map(({ dualStack, returnDelaySec, ...link }) => ({ ...link, ipVersion }));
        const legacy = composeRebuildProfiles({ nodes, links: single });
        const disabled = links.map(link => ({ ...link, ipVersion, dualStack: false }));
        const result = composeRebuildProfiles({ nodes, links: disabled });
        assert.equal(JSON.stringify(result), JSON.stringify(legacy));
        assert.equal(controllerConfigs(result, disabled).size, 0);
    }
});
