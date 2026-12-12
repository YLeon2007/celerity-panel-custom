'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { Types: { ObjectId } } = require('mongoose');
const { composeRebuildProfiles, composeRebuildProfilesWithAccountExits } = require('./helpers/rebuildComposerFixture');
const { compileRebuildGraph } = require('../domain/rebuildTopologyCompiler');
const { buildTransitChannels } = require('../services/rebuildTransitChannels');
const { resolveAccountExit } = require('../domain/rebuildAccountExit');
const { normalizeExtraInboundExitLinkId, isExtraInboundExitLink, resolveExtraInboundExit } = require('../../../services/rebuildExtraInboundExits');

const id = n => n.toString(16).padStart(24, '0');
const uuid = n => `00000000-0000-4000-8000-${id(n).slice(-12)}`;
const P = id(1), A = id(11), B = id(12), R = id(13), G = id(14), Q = id(2);
const FALLBACK = id(100), ALT = id(101), GEO = id(102), CHAIN = id(103), SUFFIX = id(104), OTHER = id(105);
const EXTRA = 'Exact-Tag.extra_2';
const INVALID = { code: 'REBUILD_EXTRA_INBOUND_EXIT_INVALID' };
const extra = (inboundTag, port, exitFields) => ({
    id: `record-${port}`, label: `fixture ${port}`, inboundTag, port, transport: 'tcp', security: 'none', ...exitFields,
});

function fixture(exitFields) {
    const node = (key, cascadeRole, n) => ({
        _id: key, cascadeRole, active: true, type: 'xray', ip: `192.0.2.${n}`, port: 12000 + n,
        xray: { inboundTag: `main-${n}`, transport: 'tcp', security: 'none', apiPort: 13000 + n },
    });
    const portal = node(P, 'portal', 1);
    portal.aclRules = ['reject(blocked.invalid)', 'reject(geoip:private)'];
    portal.xray.extraInbounds = [extra('legacy-extra', 14001), extra(EXTRA, 14002, exitFields),
        extra('inherit-extra', 14003, { exitLinkId: null })];
    const link = (_id, portalNode, bridgeNode, n, priority, mode) => ({
        _id, portalNode, bridgeNode, active: true, mode, priority, tunnelPort: 15000 + n,
        tunnelEncryption: 'none', tunnelUuid: uuid(n),
    });
    const nodes = [portal, node(A, 'bridge', 11), node(B, 'bridge', 12), node(R, 'relay', 13),
        node(G, 'bridge', 14), node(Q, 'portal', 2)];
    const links = [link(ALT, P, B, 1, 200, 'reverse'), link(GEO, P, G, 2, 300, 'forward'),
        link(FALLBACK, P, A, 3, 10, 'forward'), link(CHAIN, P, R, 4, 400, 'reverse'),
        link(SUFFIX, R, A, 5, 20, 'forward'), link(OTHER, Q, B, 6, 50, 'forward')];
    links[1].geoRouting = { enabled: true, domains: ['full:geo.invalid'], geoip: ['ru'] };
    return { nodes, links, usersByNode: { [P]: [{ userId: 'fixture', xrayUuid: uuid(20) }] } };
}

const main = profiles => profiles.find(row => row.nodeId === P && row.profile === 'main').config;
const bytes = profiles => JSON.stringify(profiles, null, 2);
const route = (config, tag, { domain, ip } = {}) => config.routing.rules.find(rule =>
    rule.inboundTag?.includes(tag) && (!rule.domain || rule.domain.includes(domain)) && (!rule.ip || rule.ip.includes(ip)))
    ?.outboundTag ?? config.outbounds[0].tag;

test('N=0 absent and null selectors keep complete 1.6.51 profile bytes', () => {
    const input = fixture();
    delete input.nodes[0].xray.extraInbounds[2].exitLinkId;
    const original = bytes(composeRebuildProfiles(input));
    // Complete profiles from parent 57c170b1de4fff00cfae26183a15be997430fa81.
    assert.equal(createHash('sha256').update(original).digest('hex'), '64156b389a9fa445e418eeb8dd79a5073a5f039bd613a55949a0491a76e6e852');
    assert.equal(bytes(composeRebuildProfiles(fixture({ exitLinkId: null }))) === original, true);
});

for (const [mode, selectedTag] of [['reverse', 'rebuild-rp-egress-00000065'], ['forward', 'fwd-00000065']]) {
    test(`${mode} direct exit changes only the selected MAIN ingress, after protective and Geo rules`, () => {
        const input = fixture({ exitLinkId: new ObjectId(ALT) });
        input.links[0]._id = new ObjectId(ALT);
        input.links[0].mode = mode;
        const selected = composeRebuildProfiles(input);
        assert.deepEqual(selected, composeRebuildProfiles({ ...input,
            nodes: input.nodes.slice().reverse(), links: input.links.slice().reverse() }));
        const config = main(selected);
        assert.equal(route(config, EXTRA), selectedTag);
        for (const tag of ['main-1', 'legacy-extra', 'inherit-extra']) {
            assert.equal(route(config, tag), 'fwd-00000064');
        }
        assert.equal(route(config, EXTRA, { domain: 'full:geo.invalid' }), 'fwd-00000066');
        assert.equal(route(config, EXTRA, { ip: 'geoip:ru' }), 'fwd-00000066');
        assert.equal(route(config, EXTRA, { domain: 'full:geo.invalid', ip: 'geoip:private' }), 'block');
        assert.equal(route(config, EXTRA, { domain: 'full:blocked.invalid' }), 'block');
        assert.equal(route(config, 'API_INBOUND'), 'API');
        assert.equal(route(config, 'rebuild-rp-conn-00000065'), 'block');
        assert.equal(config.routing.domainStrategy, 'IPOnDemand');
        const added = config.routing.rules.splice(-2, 1)[0];
        assert.deepEqual(added, { type: 'field', ruleTag: 'rebuild-extra-inbound-1-default', inboundTag: [EXTRA], outboundTag: selectedTag });
        delete input.nodes[0].xray.extraInbounds[1].exitLinkId;
        assert.equal(bytes(selected) === bytes(composeRebuildProfiles(input)), true,
            'removing the one new rule restores every original profile byte');
    });
}

test('domain compiler refuses stale, inactive, retiring, wrong-source, relay and malformed selections', () => {
    const cases = [
        ['stale', () => ({ exitLinkId: id(999) })],
        ['inactive', f => { f.links[0].active = false; }],
        ['never-applied draft', f => { f.links[0].rebuildApplied = null; }],
        ['not explicitly active', f => { delete f.links[0].active; }],
        ['rebuild retirement', f => { f.links[0].rebuildDelete = true; }],
        ['deletion lifecycle', f => { f.links[0].lifecycle = { state: 'deleting' }; }],
        ['wrong source', () => ({ exitLinkId: OTHER })],
        ['heads to relay', () => ({ exitLinkId: CHAIN })],
        ['custom bridge', f => { f.nodes[2].useCustomConfig = true; }],
        ['wrong owner role', f => { f.nodes[3].xray.extraInbounds = [extra('relay-extra', 14004, { exitLinkId: SUFFIX })]; }],
        ...['', false, 0, {}, [ALT], `${ALT}\n`, { _id: ALT }, { toHexString: () => ALT }]
            .map((value, i) => [`malformed ${i}`, () => ({ exitLinkId: value })]),
    ];
    for (const [name, change] of cases) {
        const f = fixture({ exitLinkId: ALT });
        Object.assign(f.nodes[0].xray.extraInbounds[1], change(f));
        assert.throws(() => compileRebuildGraph(f), INVALID, name);
        assert.throws(() => composeRebuildProfiles(f), INVALID, name);
    }
});

test('selection uses a full link ID, respects excluded scope and cannot bypass a tied shared default', () => {
    const input = fixture({ exitLinkId: ALT });
    const config = main(composeRebuildProfiles(input));
    assert.equal(route(config, EXTRA), 'rebuild-rp-egress-00000065');
    assert.equal(route(config, 'main-1'), 'fwd-00000064');
    input.links[0].priority = input.links[2].priority;
    assert.throws(() => composeRebuildProfiles(input), { code: 'REBUILD_DEFAULT_EXIT_AMBIGUOUS' });
    input.nodes[0].xray.extraInbounds[1].exitLinkId = `a${ALT.slice(1)}`;
    assert.throws(() => compileRebuildGraph(input), INVALID);
    input.links = [input.links.at(-1)];
    const scope = { ...input, affectedNodeIds: [Q, B] };
    assert.equal(bytes(composeRebuildProfiles(scope)) === bytes(composeRebuildProfiles({ ...scope, nodes: scope.nodes.slice(1) })), true);
});

test('shared selector helpers agree on raw and compiled links', () => {
    const input = fixture();
    const [portal, , bridge, relay] = input.nodes;
    const [selected] = input.links;
    assert.equal(normalizeExtraInboundExitLinkId(new ObjectId(ALT)), ALT);
    assert.equal(normalizeExtraInboundExitLinkId(null), null);
    assert.equal(normalizeExtraInboundExitLinkId(), null);
    assert.throws(() => normalizeExtraInboundExitLinkId('A'.repeat(24)), INVALID);
    assert.equal(isExtraInboundExitLink(portal, { ...selected, portalNode: new ObjectId(P), bridgeNode: bridge }, bridge), true);
    assert.equal(isExtraInboundExitLink(portal, { ...selected, mode: 'forward' }, bridge), true);
    assert.equal(isExtraInboundExitLink(portal, { ...selected, mode: undefined }, bridge), true);
    for (const link of [{ ...selected, mode: null }, { ...selected, mode: 'unknown' }, { ...selected, active: false },
        { ...selected, rebuildDelete: true }, { ...selected, lifecycle: { state: 'deleting' } }]) {
        assert.equal(isExtraInboundExitLink(portal, link, bridge), false);
    }
    assert.equal(isExtraInboundExitLink(portal, selected, { ...bridge, active: false }), false);
    assert.equal(isExtraInboundExitLink(portal, selected, relay), false);
    const graph = compileRebuildGraph(input);
    assert.equal(resolveExtraInboundExit(graph, new ObjectId(P), new ObjectId(ALT)), graph.byLinkId.get(ALT));
    assert.equal(resolveExtraInboundExit(graph, P, null), null);
    assert.throws(() => resolveExtraInboundExit(graph, Q, ALT), INVALID);
});

test('multiple direct overrides preserve a scoped transit and a relay account policy byte-for-byte', () => {
    const input = fixture({ exitLinkId: ALT });
    const [portal, , , relay] = input.nodes;
    const S = id(15);
    input.nodes.push({ ...relay, _id: S, ip: '192.0.2.15' });
    const ingress = input.links.find(link => link._id === CHAIN);
    Object.assign(ingress, { priority: 5, rebuildExit: { nodeId: B, relayGeo: false } });
    const leg = (n, from, to, mode) => ({ ...input.links[0], _id: id(n), portalNode: from, bridgeNode: to,
        tunnelPort: 15000 + n, tunnelUuid: uuid(n), priority: 100, mode });
    input.links.push(leg(106, R, S, 'forward'), leg(107, S, B, 'reverse'),
        { ...leg(108, S, A, 'forward'), priority: 10 });
    delete input.links.find(link => link._id === GEO).geoRouting;
    input.followRelayStates = [{ node: R, desiredState: 'installed', status: 'installed', routingMode: 'follow-relay',
        routingVersion: 1, secretRevision: 1, tproxyPort: 18000 }];
    input.controlPlaneAddresses = ['panel.invalid'];
    input.accountExitsByRelay = { [R]: [{ ipAddress: '10.255.16.2', exit: { nodeId: A, relayGeo: false } }] };
    input.resolveAccountExit = resolveAccountExit;
    input.chainApply = true;
    portal.xray.extraInbounds[2].exitLinkId = FALLBACK;
    assert.ok(buildTransitChannels(compileRebuildGraph(input)).artifacts.length > 0);
    const selected = composeRebuildProfilesWithAccountExits(input);
    assert.equal(selected.accountPortMapByRelay.get(R).length, 1);
    const config = main(selected.profiles);
    assert.equal(config.routing.domainStrategy, 'IPIfNonMatch');
    assert.equal(route(config, EXTRA), 'rebuild-rp-egress-00000065');
    assert.equal(route(config, 'inherit-extra'), 'fwd-00000064');
    assert.equal(route(config, 'main-1'), 'rebuild-rp-egress-00000067');
    assert.equal(config.routing.rules.splice(-3, 2).length, 2);
    delete portal.xray.extraInbounds[1].exitLinkId;
    portal.xray.extraInbounds[2].exitLinkId = null;
    const inherited = composeRebuildProfilesWithAccountExits(input);
    assert.equal(bytes(selected.profiles) === bytes(inherited.profiles), true);
    assert.deepEqual(selected.accountPortMapByRelay, inherited.accountPortMapByRelay);
});
