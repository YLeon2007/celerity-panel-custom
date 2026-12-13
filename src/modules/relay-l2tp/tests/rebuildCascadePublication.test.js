'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { composeRebuildProfiles } = require('./helpers/rebuildComposerFixture');

const settings = { publishMode: 'both', balancerStrategy: 'random', fallback: 'block',
    probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '45s' };
const node = (id, cascadeRole, n) => ({ _id: id, name: id, type: 'xray', cascadeRole, active: true,
    ip: `192.0.2.${n}`, port: 24000 + n, xray: { apiPort: 23000 + n, inboundTag: `client-${id}` } });
const link = (id, portalNode, bridgeNode, n, fields = {}) => ({ _id: id, portalNode, bridgeNode, active: true,
    mode: 'reverse', routeId: n, tunnelPort: 13000 + n, tunnelEncryption: 'none',
    tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, ...fields });
const user = { userId: 'subscriber', xrayUuid: '00000000-0000-4000-8000-000000000201' };
const P = '000000000000000000000001', A = '000000000000000000000002', B = '000000000000000000000003';
const G = '000000000000000000000004', R = '000000000000000000000005';
const a = '00000000000000000000001a', b = '00000000000000000000001b', g = '00000000000000000000001c';
const primary = `client-${P}`;
const eg = id => `rebuild-rp-egress-${id.slice(-8)}`;
const main = (profiles, id = P, name = 'main') => profiles.find(x => x.nodeId === id && x.profile === name).config;
const first = (config, inbound, routeId = 0, dest) => config.routing.rules.find(rule => (
    (!rule.inboundTag || rule.inboundTag.includes(inbound))
    && (!rule.vlessRoute || rule.vlessRoute === String(routeId))
    && (!rule.domain || rule.domain.includes(dest)) && (!rule.ip || rule.ip.includes(dest))
));
function fixture() {
    const nodes = [node(P, 'portal', 1), node(A, 'bridge', 2), node(B, 'bridge', 3), node(G, 'bridge', 4)];
    nodes[0].xray.extraInbounds = [{ inboundTag: 'extra', port: 24999, id: 'fixture', exitLinkId: b },
        { inboundTag: 'inherit', port: 24998, id: 'fixture-inherited' }];
    nodes[0].aclRules = ['direct(all)', 'reject(denied.example.com)'];
    nodes[0].ipv6 = '2001:db8::1';
    const links = [link(a, P, A, 4, { ipVersion: 6 }), // Implicit default priority (100).
        link(b, P, B, 1, { priority: 150, publishInSubscription: false }),
        link(g, P, G, 2, { priority: 75, geoRouting: { enabled: true,
            domains: ['full:geo.example.com'], geoip: ['ru'] } })];
    return { nodes, links, usersByNode: { [P]: [user] } };
}

test('opted-in route bytes affect only the primary VLESS entrance, between ACL and Geo', () => {
    const input = fixture();
    const baseline = composeRebuildProfiles(input);
    input.nodes[0].cascadePortal = settings;
    const composed = composeRebuildProfiles(input);
    const portal = main(composed);
    const selected = id => first(portal, primary, id)?.outboundTag;
    assert.equal(selected(4), eg(a));
    assert.equal(selected(2), eg(g));
    assert.equal(first(portal, primary, 4, 'full:denied.example.com').outboundTag, 'block');
    assert.equal(first(portal, primary, 4, 'full:geo.example.com').outboundTag, eg(a));
    assert.equal(first(portal, primary, 0, 'full:geo.example.com').outboundTag, eg(g));
    assert.equal(first(portal, primary, 0, 'geoip:ru').outboundTag, eg(g));
    assert.equal(first(portal, primary, 1).balancerTag, portal.routing.balancers[0].tag);
    assert.equal(first(portal, 'extra', 4).outboundTag, eg(b));
    assert.equal(first(portal, 'inherit', 2).outboundTag, eg(a));
    assert.equal(first(portal, 'extra', 4, 'full:geo.example.com').outboundTag, eg(g));
    assert.equal(first(portal, 'API_INBOUND', 4).outboundTag, 'API');
    assert.equal(first(portal, 'rebuild-rp-conn-0000001a', 4), undefined);
    assert.deepEqual(portal.routing.rules.filter(r => r.vlessRoute).map(r => [r.vlessRoute, r.inboundTag]),
        [['2', [primary]], ['4', [primary]]]);
    assert.deepEqual(portal.inbounds, main(baseline).inbounds);
    assert.equal(portal.inbounds.find(r => r.tag === primary).settings.clients[0].id, user.xrayUuid);
    assert.equal(portal.inbounds.find(r => r.tag === 'rebuild-rp-conn-0000001a').listen, '2001:db8::1');
    assert.equal(main(composed, A, 'bridge').outbounds[1].settings.address, '2001:db8::1');
    assert.deepEqual(composed.filter(p => p.nodeId !== P), baseline.filter(p => p.nodeId !== P));
    assert.deepEqual(composeRebuildProfiles({ ...input, nodes: input.nodes.toReversed(), links: input.links.toReversed() }), composed);
});

for (const balancerStrategy of ['random', 'leastPing', 'leastLoad']) {
    test(`${balancerStrategy} uses only eligible non-Geo reverse tags and the required observer`, () => {
        const input = fixture();
        input.nodes[0].cascadePortal = { ...settings, balancerStrategy, publishMode: 'single', fallback: 'direct' };
        const portal = main(composeRebuildProfiles(input));
        const selector = [eg(b), eg(a)];
        const [balancer] = portal.routing.balancers;
        assert.equal(first(portal, primary, 4).balancerTag, balancer.tag);
        assert.ok(portal.routing.rules.every(r => r.vlessRoute === undefined));
        assert.deepEqual(balancer.selector, selector);
        assert.deepEqual(balancer.strategy, { type: balancerStrategy });
        assert.equal(balancer.fallbackTag, balancerStrategy === 'random' ? undefined : 'direct');
        assert.equal(portal.outbounds.some(o => o.tag === 'direct' && o.protocol === 'freedom'), balancerStrategy !== 'random');
        assert.equal(portal.outbounds[0].tag, 'block');
        assert.deepEqual(portal.observatory, balancerStrategy === 'leastPing' ? {
            subjectSelector: selector, probeUrl: settings.probeUrl, probeInterval: '45s', enableConcurrency: true,
        } : undefined);
        assert.deepEqual(portal.burstObservatory, balancerStrategy === 'leastLoad' ? {
            subjectSelector: selector, pingConfig: { destination: settings.probeUrl, interval: '45s', sampling: 3, timeout: '5s' },
        } : undefined);
    });
}

test('one eligible non-Geo reverse exit routes directly, with no observer or unused fallback', () => {
    const input = fixture();
    input.nodes[0].cascadePortal = { ...settings, publishMode: 'perExit', balancerStrategy: 'leastLoad', fallback: 'direct' };
    input.links[1].includeInBalancer = false;
    const portal = main(composeRebuildProfiles(input));
    assert.equal(first(portal, primary).outboundTag, eg(a));
    assert.equal(first(portal, primary, 2).outboundTag, eg(g));
    assert.equal(portal.routing.balancers, undefined);
    assert.equal(portal.burstObservatory, undefined);
    assert.equal(portal.outbounds.some(o => o.tag === 'direct'), false);
});

test('a hidden exit can still balance and the preferred default stays on inherited extras', () => {
    const input = fixture();
    input.nodes[0].cascadePortal = settings;
    input.links[0].includeInBalancer = false;
    const portal = main(composeRebuildProfiles(input));
    assert.equal(first(portal, primary).outboundTag, eg(b));
    assert.equal(first(portal, 'inherit').outboundTag, eg(a));
    assert.equal(first(portal, primary, 4).outboundTag, eg(a));
    assert.ok(portal.routing.rules.every(r => r.vlessRoute !== '1'));
});

for (const fallback of ['direct', 'block']) {
    test(`zero balancing members and leastPing runtime config use explicit ${fallback} fallback`, () => {
        const input = fixture();
        input.nodes[0].cascadePortal = { ...settings, fallback, balancerStrategy: 'leastPing' };
        const before = main(composeRebuildProfiles(input));
        assert.equal(before.routing.balancers[0].fallbackTag, fallback);
        for (const row of input.links) row.includeInBalancer = false;
        const portal = main(composeRebuildProfiles(input));
        assert.equal(first(portal, primary).outboundTag, fallback);
        assert.equal(portal.routing.balancers, undefined);
        assert.equal(portal.observatory, undefined);
        assert.equal(first(portal, primary, 4).outboundTag, eg(a));
        assert.equal(first(portal, primary, 0, 'geoip:ru').outboundTag, eg(g));
        assert.equal(first(portal, 'inherit').outboundTag, eg(a));
        assert.equal(portal.outbounds.filter(o => o.tag === fallback).length, 1);
        assert.equal(portal.outbounds[0].tag, 'block');
        if (fallback === 'direct') assert.deepEqual(portal.outbounds.find(o => o.tag === 'direct').settings.finalRules,
            [{ action: 'block', ip: ['geoip:private'] }, { action: 'allow' }]);
    });
}

test('legacy ignores publication fields and retains the implicit priority default', () => {
    const input = fixture();
    const legacy = composeRebuildProfiles(input);
    for (const row of input.links) {
        row.routeId = 0;
        row.publishInSubscription = false;
        row.includeInBalancer = false;
    }
    input.nodes[0].rebuildAppliedCascadePortal = { schema: 1, settings, exits: [] };
    const portal = main(legacy);
    assert.equal(first(portal, primary).outboundTag, eg(a));
    assert.equal(first(portal, 'extra').outboundTag, eg(b));
    assert.ok(portal.routing.rules.every(r => r.vlessRoute === undefined));
    assert.equal(portal.routing.balancers, undefined);
    assert.deepEqual(composeRebuildProfiles(input), legacy);
});

for (const mode of ['reverse', 'forward']) {
    test(`configuration preserves the preferred ${mode} relay path and its extra-inbound selector`, () => {
        const input = fixture();
        const forward = '00000000000000000000001d', gate = '00000000000000000000001e';
        const relayExit = '00000000000000000000001f';
        input.nodes.push(node(R, 'relay', 5));
        input.links.push(link(forward, P, G, 10, { mode: 'forward', routeId: 4, includeInBalancer: false, priority: 160 }),
            link(gate, P, R, 11, { mode, routeId: 4, includeInBalancer: false, priority: 10 }),
            link(relayExit, R, G, 12, { routeId: 4, includeInBalancer: false }));
        input.nodes[0].xray.extraInbounds[1].relayExitNodeId = G;
        const baseline = composeRebuildProfiles(input);
        input.nodes[0].cascadePortal = settings;
        const composed = composeRebuildProfiles(input);
        const actual = main(composed), before = main(baseline);
        assert.equal(first(actual, primary).outboundTag, mode === 'forward' ? 'fwd-0000001e' : eg(gate));
        assert.equal(first(actual, primary, 4).outboundTag, eg(a));
        assert.deepEqual(first(actual, 'inherit', 4), first(before, 'inherit', 4));
        assert.equal(actual.routing.balancers, undefined);
        assert.deepEqual(composed.filter(p => p.nodeId !== P), baseline.filter(p => p.nodeId !== P));
    });
}

test('a preferred forward exit keeps its existing route despite a publication draft', () => {
    const input = fixture();
    input.links[0].mode = 'forward';
    input.links[0].ipVersion = undefined;
    input.links[0].includeInBalancer = false;
    input.nodes[0].cascadePortal = { ...settings, fallback: 'direct' };
    const actual = main(composeRebuildProfiles(input));
    assert.equal(first(actual, primary, 4).outboundTag, 'fwd-0000001a');
    assert.equal(first(actual, primary, 2).outboundTag, eg(g));
    assert.equal(actual.routing.balancers, undefined);
    assert.ok(actual.outbounds.every(o => o.tag !== 'direct'));
});

test('composition blocks stale eligible route IDs and removes retired route rules', () => {
    const input = fixture();
    input.nodes[0].cascadePortal = settings;
    for (const routeId of [undefined, 0, 4096, '1', 4]) {
        input.links[1].routeId = routeId;
        assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_PUBLICATION_STALE' });
    }
    input.nodes[0].xray.extraInbounds = [];
    input.links[1].rebuildDelete = true;
    assert.deepEqual(main(composeRebuildProfiles(input)).routing.rules.filter(r => r.vlessRoute).map(r => r.vlessRoute), ['2', '4']);
    input.links[0].active = false;
    input.links[2].lifecycle = { state: 'deleting' };
    input.nodes[0].cascadePortal = { ...settings, fallback: 'direct' };
    const detached = main(composeRebuildProfiles(input));
    assert.equal(first(detached, primary).outboundTag, 'block');
    assert.deepEqual(detached.outbounds.map(o => o.tag), ['block']);
});
