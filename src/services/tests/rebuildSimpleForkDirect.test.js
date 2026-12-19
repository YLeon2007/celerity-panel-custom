'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const test = require('node:test');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const { composeSimpleForkReserveProfiles } = require('../rebuildSimpleForkReserveProfiles');
const { projectSimpleForkDirectPair } = require('../rebuildRelayDirect');

const id = n => n.toString(16).padStart(24, '0');
const [portal, r1, geo, fallback] = [1, 2, 4, 5].map(id);
// Same ID and TPROXY port as the stock DIRECT host fixture.
const r2 = 'c'.repeat(24);
const managed = { node: r2, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
    routingVersion: 1, tproxyPort: 12456, secretRevision: 1 };
const pair = profiles => Object.fromEntries(profiles.filter(row => row.nodeId === r2)
    .map(row => [row.profile, JSON.stringify(row.config)]));

function topology() {
    const node = (_id, cascadeRole, port) => ({ _id, cascadeRole, type: 'xray', active: true, ip: `127.0.0.${port - 18000}`,
        port, xray: { inboundTag: `client-${port}`, apiPort: port + 1000, security: 'none' } });
    const nodes = [node(portal, 'portal', 18001), node(r1, 'relay', 18002), node(r2, 'relay', 18003),
        node(geo, 'bridge', 18004), node(fallback, 'bridge', 18005)];
    const link = (n, portalNode, bridgeNode, extra) => ({ _id: id(n), portalNode, bridgeNode, active: true, mode: 'reverse',
        tunnelPort: 17000 + n, tunnelUuid: `129a0000-0000-4000-8000-${id(n).slice(-12)}`,
        tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelTransport: 'tcp', priority: 10, ...extra });
    const geoRouting = { enabled: true, domains: ['full:probe-geo.fixture.invalid'] };
    return {
        stock: { nodes, links: [link(10, portal, r1), link(11, r1, geo, { geoRouting }), link(12, r1, fallback)],
            controlPlaneAddresses: ['192.0.2.7'] },
        reserveLinks: [link(13, portal, r2, { priority: 20 }), link(14, r2, geo, { geoRouting }), link(15, r2, fallback)],
        probeTargets: { [geo]: { host: 'probe-geo.fixture.invalid' }, [fallback]: { host: 'probe-default.fixture.invalid' } },
    };
}

test('stock DIRECT accepts the exact managed simple fork and inverse, but rejects unmanaged and foreign policy', () => {
    const input = topology();
    const managedStock = { ...input.stock, followRelayStates: [managed] };
    const detached = pair(composeRebuildProfiles(managedStock));
    const ordinary = pair(composeRebuildProfiles({ ...managedStock, links: [...input.stock.links, ...input.reserveLinks] }));
    const bare = composeSimpleForkReserveProfiles(input);
    const simple = pair(bare.profiles);
    assert.equal(detached.bridge, ordinary.bridge);
    assert.notEqual(detached.main, ordinary.main);
    const attached = JSON.parse(ordinary.main);
    const stockDefault = attached.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default');
    assert.ok(stockDefault.inboundTag.includes('rebuild-relay-ingress'));
    assert.notEqual(stockDefault.outboundTag, 'block', 'ordinary managed Add also redirects the PPP handoff; it is not a drop-in profile');
    // Simply wiring SOCKS into the new fork classifier is not a stock managed policy.
    const foreign = structuredClone(attached);
    foreign.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default').ruleTag = 'rebuild-simple-fork-classify-1';
    // Positive exact fork shape: keep R2's detached PPP policy and attach the
    // extra classifier only to P→R2 transit. Never make a custom classifier a
    // shared subscriber/PPP rule. This fixture has the same domainStrategy in
    // both phases and no subscriber ACLs; it doesn't generalize those inputs.
    const configs = pairs => Object.fromEntries(Object.entries(pairs).map(([key, data]) => [key, JSON.parse(data)]));
    const scope = { kind: 'simple-fork-reserve', role: 'reserve', reserveIngressLinkId: id(13),
        geoOutboundLinkId: id(14), reserveExitLinkId: id(15) };
    const candidate = { nodeId: r2, state: managed, scope,
        bareBefore: configs(pair(bare.previousProfiles)), bareAfter: configs(simple),
        stockBefore: configs(detached), controlPlaneAddresses: input.stock.controlPlaneAddresses };
    const projected = projectSimpleForkDirectPair(candidate);
    assert.deepEqual(projected.before.map(({ profile, config }) => [profile, JSON.stringify(config)]), Object.entries(detached));
    const exact = Object.fromEntries(projected.after.map(({ profile, config }) => [profile, JSON.stringify(config)]));
    const main = JSON.parse(exact.main), idle = JSON.parse(detached.main);
    const extra = row => row.ruleTag?.startsWith('rebuild-simple-fork-classify-');
    const classification = main.routing.rules.filter(extra);
    assert.ok(classification.length > 0);
    assert.ok(classification.every(row => row.inboundTag.length === 1 && row.inboundTag[0] === 'rebuild-rp-ingress-0000000d'));
    const oldTags = new Set(idle.inbounds.map(row => row.tag));
    const oldOutputs = new Set(idle.outbounds.map(row => row.tag));
    assert.deepEqual({ ...main, inbounds: main.inbounds.filter(row => oldTags.has(row.tag)),
        outbounds: main.outbounds.filter(row => oldOutputs.has(row.tag)),
        routing: { ...main.routing, rules: main.routing.rules.filter(row => !extra(row)) } }, idle);
    assert.equal(exact.bridge, detached.bridge);
    for (const mutate of [
        next => { next.bareAfter.main.routing.domainStrategy = 'IPOnDemand'; },
        next => { next.bareAfter.main.routing.rules.find(extra).inboundTag.push('rebuild-relay-ingress'); },
        next => { next.bareAfter.main.inbounds.at(-1).listen = '::'; },
        next => { next.stockBefore.main.routing.rules.find(row => row.ruleTag === 'rebuild-policy-default').outboundTag = 'direct'; },
    ]) {
        const wrong = structuredClone(candidate);
        mutate(wrong);
        assert.throws(() => projectSimpleForkDirectPair(wrong), { code: 'REBUILD_L2TP_SIMPLE_FORK_PAIR_UNPROVED' });
    }


    const result = spawnSync('/usr/bin/python3', ['-B', join(__dirname, 'rebuildSimpleForkDirectHost.py')], {
        input: JSON.stringify({ detached, ordinary, exact, simple, foreign: { ...ordinary, main: JSON.stringify(foreign) } }),
        encoding: 'utf8', timeout: 15000, cwd: tmpdir(),
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'DIRECT: exact managed fork and ordinary inverses accepted; unmanaged and foreign policy refused\n');
});