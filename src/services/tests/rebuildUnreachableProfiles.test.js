'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { Types } = require('mongoose');
const { appliedLink } = require('../rebuildAppliedLink');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { buildUnreachableProfilePlan, verifyUnreachableProfilePlan } = require('../rebuildUnreachableProfiles');

const relay = '000000000000000000000001';
const bridge = '000000000000000000000002';
const portal = '000000000000000000000003';
const linkId = '0000000000000000deadcafe';
const otherId = '000000000000000000000005';
const uuid = '00000000-0000-4000-8000-0123456789ab';
const secret = 'fixture-private-field-never-in-preview';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const node = (_id, cascadeRole, n) => ({
    _id: new Types.ObjectId(_id), cascadeRole, type: 'xray', active: true, ip: `192.0.2.${n}`, port: 24000 + n,
    xray: { inboundTag: `${cascadeRole}-client`, security: 'none', apiPort: 23000 + n },
});
const witness = (nodeId, profiles) => ({ nodeId, mainSha256: digest(profiles.main), bridgeSha256: digest(profiles.bridge) });
const encode = (pair, changed = 'main') => ({ main: JSON.stringify(pair.main, null, changed === 'main' ? 0 : 2),
    bridge: JSON.stringify(pair.bridge, null, changed === 'bridge' ? 0 : 2) });
const fixture = ({ nodeId = relay, mode = 'reverse', protocol = 'vless', security = 'none', geoRouting,
    alter = () => {}, stock = {} } = {}) => {
    const nodes = [node(relay, 'relay', 1), node(bridge, 'bridge', 2), node(portal, 'portal', 3)];
    nodes[0].aclRules = ['reject(geoip:private)'];
    const link = { _id: new Types.ObjectId(linkId), portalNode: nodes[0]._id, bridgeNode: nodes[1]._id, active: true,
        mode, tunnelProtocol: protocol, tunnelUuid: uuid, tunnelPort: 8443, tunnelEncryption: 'none', tunnelSecurity: security,
        ...(geoRouting ? { geoRouting } : {}), ...(security === 'reality' ? {
            realityPrivateKey: secret, realityPublicKey: 'fixture-public-key', realitySni: ['fixture.invalid'], realityFingerprint: 'chrome',
        } : {}) };
    const rows = composeRebuildProfiles({ nodes, links: [link], dialerVersions: new Map([[relay, '26.11.9'], [bridge, '26.3.1']]),
        usersByNode: { [relay]: [{ userId: secret, xrayUuid: '00000000-0000-4000-8000-0123456789ac' }] }, ...stock });
    const image = id => Object.fromEntries(rows.filter(row => row.nodeId === id).map(row => [row.profile, row.config]));
    const pair = image(nodeId);
    const changed = nodeId === relay ? 'main' : 'bridge';
    alter(pair);
    const profiles = encode(pair, changed);
    Object.assign(link, { status: 'offline', rebuildApplied: appliedLink(link), rebuildApplyEpoch: 'a'.repeat(32),
        rebuildAppliedMainSha256: nodeId === relay ? digest(profiles.main) : digest(JSON.stringify(image(relay).main)) });
    return { pair, link, changed, input: { linkId, nodeId, graph: { nodes, links: [link] }, dependencies: [], profiles,
        observedAuthority: witness(nodeId, profiles) } };
};
const refuses = (input, reason) => assert.throws(() => buildUnreachableProfilePlan(input), {
    code: `REBUILD_UNREACHABLE_${reason}`,
});
const expected = {
    reverse: {
        [relay]: { type: 'inbound', tag: 'rebuild-rp-conn-deadcafe', inboundTags: ['relay-client'], outboundTag: 'rebuild-rp-egress-deadcafe' },
        [bridge]: { type: 'outbound', tag: 'rebuild-rp-dial-deadcafe', inboundTags: ['rebuild-rp-ingress-deadcafe'] },
    },
    forward: {
        [relay]: { type: 'outbound', tag: 'fwd-deadcafe', inboundTags: ['relay-client'], outboundTag: 'fwd-deadcafe' },
        [bridge]: { type: 'inbound', tag: 'fwd-hop-deadcafe', inboundTags: ['fwd-hop-deadcafe'] },
    },
};

for (const [mode, protocol, security] of [['reverse', 'vless', 'none'], ['reverse', 'vless', 'reality'], ['forward', 'vless', 'none'], ['forward', 'vmess', 'none']]) {
    for (const nodeId of [relay, bridge]) test(`subtracts actual ${mode}/${protocol}/${security} on live ${nodeId === relay ? 'relay MAIN' : 'bridge BRIDGE'}`, () => {
        const { type, tag, inboundTags, outboundTag } = expected[mode][nodeId];
        const { input, pair, changed } = fixture({ mode, nodeId, protocol, security, alter: pair => {
            const config = nodeId === relay ? pair.main : pair.bridge;
            config.outbounds.push({ tag: `${tag}-neighbor`, protocol: 'blackhole', opaque: { secret, ['__proto__']: [0, false] } });
            config.routing.rules.unshift({ type: 'field', ruleTag: 'rebuild-policy-default-neighbor', inboundTag: ['unrelated'],
                outboundTag: `${tag}-neighbor`, comment: secret });
            config.opaquePluginField = [{ private: secret, exact: [null, true, 10] }];
        } });
        const plan = buildUnreachableProfilePlan(input);
        assert.ok(plan, 'the actual applied profile yields a subtraction plan');
        const role = nodeId === relay ? 'relay' : 'bridge';
        const rules = nodeId === relay ? [outboundTag] : ['block', 'freedom'];
        assert.deepEqual(plan.changes, [{ role, profile: changed, type, tag }, ...rules.map(outboundTag => ({
            role, profile: changed, type: 'routing-rule', outboundTag,
            ...(role === 'relay' ? { tag: 'rebuild-policy-default' } : { inboundTags }),
        }))]);
        const untouched = changed === 'main' ? 'bridge' : 'main';
        assert.equal(plan.baseline[changed].bytes, input.profiles[changed]);
        assert.equal(plan.candidate[untouched].bytes, input.profiles[untouched]);
        pair[changed][`${type}s`] = pair[changed][`${type}s`].filter(row => row.tag !== tag);
        pair[changed].routing.rules = pair[changed].routing.rules.filter(row => !(rules.includes(row.outboundTag)
            && JSON.stringify(row.inboundTag) === JSON.stringify(inboundTags)));
        assert.deepEqual(JSON.parse(plan.candidate[changed].bytes), pair[changed]);
        assert.equal(plan.candidate[changed].sha256, digest(plan.candidate[changed].bytes));
        assert.deepEqual(JSON.parse(JSON.stringify(plan)), { changes: plan.changes });
        assert.ok(!JSON.stringify(plan).includes(secret));
    });
}

test('covers geo-only policy exactly without removing the block default or deny', () => {
    const { input } = fixture({ geoRouting: { enabled: true, domains: ['domain:example.invalid'], geoip: ['de'] } });
    const plan = buildUnreachableProfilePlan(input);
    assert.deepEqual(plan.changes.map(row => row.tag), [
        'rebuild-rp-conn-deadcafe', 'rebuild-policy-geo-0-domain', 'rebuild-policy-geo-0-ip',
    ]);
    const after = JSON.parse(plan.candidate.main.bytes);
    assert.equal(after.routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default').outboundTag, 'block');
    assert.ok(after.routing.rules.some(rule => rule.ip?.includes('geoip:private')));
});

test('verifies exact independent readback of both files on the same target', () => {
    const { input } = fixture();
    const plan = buildUnreachableProfilePlan(input);
    const profiles = { main: plan.candidate.main.bytes, bridge: plan.candidate.bridge.bytes };
    const verify = (bytes, authority = witness(relay, bytes), candidate = plan) =>
        verifyUnreachableProfilePlan(candidate, { profiles: bytes, observedAuthority: authority });
    assert.equal(verify(profiles), true);
    assert.equal(verify({ ...profiles, bridge: JSON.stringify(JSON.parse(profiles.bridge)) }), false);
    assert.equal(verify({ ...profiles, main: input.profiles.main }), false);
    assert.equal(verify(profiles, witness(bridge, profiles)), false);
    assert.equal(verify(profiles, input.observedAuthority), false);
    assert.equal(verify(profiles, witness(relay, profiles), { ...plan, candidate: plan.candidate }), false);
    assert.equal(verifyUnreachableProfilePlan(plan), false);
    assert.ok(Object.isFrozen(plan.candidate.main) && Object.isFrozen(plan.changes[1]));
});

const artifact = pair => pair.main.inbounds.find(row => row.tag === 'rebuild-rp-conn-deadcafe');
for (const [name, alter, reason] of [
    ['extra client on exact listener', pair => artifact(pair).settings.clients.push({ id: secret }), 'ARTIFACT_UNPROVED'],
    ['changed native reverse tag', pair => { artifact(pair).settings.clients[0].reverse.tag += '-other'; }, 'ARTIFACT_UNPROVED'],
    ['duplicated exact artifact', pair => pair.main.inbounds.push(artifact(pair)), 'ARTIFACT_UNPROVED'],
    ['listener on another port', pair => { artifact(pair).port += 1; }, 'ARTIFACT_UNPROVED'],
    ['same bind port on the other profile', pair => pair.bridge.inbounds.push({ port: '8443-8445', tag: 'opaque' }), 'LISTENER_SHARED'],
    ['fallback to the retired listener', pair => { pair.main.inbounds.find(row => row.tag === 'relay-client').settings.fallbacks = [{ dest: '127.0.0.1:8443' }]; }, 'REFERENCE_REMAINS'],
    ['routing rule with an extra selector', pair => { pair.main.routing.rules.at(-1).network = 'tcp'; }, 'RULE_UNPROVED'],
    ['scope or order change exposes a different route', pair => pair.main.routing.rules.push({ type: 'field', inboundTag: ['relay-client'], outboundTag: 'API' }), 'RULE_UNPROVED'],
    ['stray outbound reference on the other profile', pair => pair.bridge.outbounds.push({ tag: 'unrelated', proxySettings: { tag: 'rebuild-rp-egress-deadcafe' } }), 'REFERENCE_REMAINS'],
    ['opaque surviving credential alias', pair => { pair.bridge.opaque = { data: [uuid.toUpperCase()] }; }, 'REFERENCE_REMAINS'],
    ['balancer prefix selection of reverse virtual outbound', pair => { pair.bridge.routing.balancers = [{ selector: ['rebuild-rp-egress'] }]; }, 'REFERENCE_REMAINS'],
    ['an alternative case spelling of a balancer selector', pair => { pair.bridge.routing.balancers = [{ Selector: ['rebuild-rp-egress'] }]; }, 'PROFILE_UNPROVED'],
    ['bare follow-relay handoff', pair => { pair.bridge.outbounds.push({ tag: 'rebuild-l2tp-handoff', protocol: 'socks' }); }, 'DEPENDENCY'],
    ['stray cross-profile rule for selected listener', pair => pair.bridge.routing.rules.push({ inboundTag: ['rebuild-rp-conn-deadcafe'], outboundTag: 'block' }), 'REFERENCE_REMAINS'],
    ['scoped policy not owned by physical link', pair => pair.bridge.routing.rules.push({ ruleTag: 'rebuild-policy-transit-00000000-default', inboundTag: ['other'], outboundTag: 'block' }), 'DEPENDENCY'],
    ['foreign first outbound replaces the fail-closed default', pair => pair.main.outbounds.unshift({ tag: 'direct', protocol: 'freedom' }), 'RULE_UNPROVED'],
]) test(`refuses ${name}`, () => refuses(fixture({ alter }).input, reason));

test('refuses a bridge rule whose transit scope or matcher is not exactly the generated singleton', () => {
    const { input } = fixture({ nodeId: bridge, alter: pair => pair.bridge.routing.rules[0].inboundTag.push('unrelated') });
    refuses(input, 'RULE_UNPROVED');
});

for (const [name, mutate, reason] of [
    ['missing applied tuple', ({ link }) => { delete link.rebuildApplied; }, 'APPLIED_UNPROVED'],
    ['a receipt with extra fields', ({ link }) => { link.rebuildApplied.opaque = secret; }, 'APPLIED_UNPROVED'],
    ['applied listener on a different endpoint', ({ link }) => { link.rebuildApplied.listener = bridge; }, 'APPLIED_UNPROVED'],
    ['missing Apply epoch', ({ link }) => { delete link.rebuildApplyEpoch; }, 'APPLIED_UNPROVED'],
    ['saved wire edit', ({ link }) => { link.tunnelUuid = secret; }, 'APPLIED_UNPROVED'],
    ['applied MAIN pin drift', ({ link }) => { link.rebuildAppliedMainSha256 = 'b'.repeat(64); }, 'OBSERVATION_MISMATCH'],
    ['observation for another node', ({ input }) => { input.observedAuthority.nodeId = bridge; }, 'OBSERVATION_MISMATCH'],
    ['unbound BRIDGE observation', ({ input }) => { input.observedAuthority.bridgeSha256 = 'b'.repeat(64); }, 'OBSERVATION_MISMATCH'],
    ['no dependency projection', ({ input }) => { delete input.dependencies; }, 'DEPENDENCY'],
    ['external account or DIRECT dependency', ({ input }) => { input.dependencies.push({ privateDetails: secret }); }, 'DEPENDENCY'],
    ['upstream portal that needs a third write', ({ input, link }) => input.graph.links.push({ ...link, _id: otherId, portalNode: portal, bridgeNode: relay, rebuildApplied: null }), 'SHARED_TOPOLOGY'],
    ['other applied row omitted by desired compiler', ({ input, link }) => input.graph.links.push({ ...link, _id: otherId, portalNode: portal, active: false }), 'SHARED_TOPOLOGY'],
    ['another row references the live endpoint as old listener', ({ input }) => input.graph.links.push({ _id: otherId, portalNode: portal, bridgeNode: otherId, rebuildApplied: { listener: relay } }), 'SHARED_TOPOLOGY'],
    ['credential reused in unrelated inventory', ({ input, link }) => input.graph.links.push({ _id: otherId, portalNode: portal, bridgeNode: otherId, rebuildApplied: { uuid: link.tunnelUuid.toUpperCase() } }), 'SHARED_CREDENTIAL'],
    ['selected endpoint requires a different role', ({ input }) => { input.graph.nodes[1].cascadeRole = 'relay'; }, 'UNSUPPORTED_ROLES'],
    ['desired portal/account selector on physical row', ({ link }) => { link.rebuildExit = { nodeId: bridge }; }, 'DEPENDENCY'],
    ['applied portal/account selector on physical row', ({ link }) => { link.rebuildAppliedExit = { nodeId: bridge }; }, 'DEPENDENCY'],
]) test(`refuses ${name}`, () => {
    const scenario = fixture();
    mutate(scenario);
    refuses(scenario.input, reason);
});

test('refuses duplicate JSON fields without leaking a parse error or silently normalizing the file', () => {
    const { input } = fixture({ nodeId: bridge });
    input.profiles.bridge = input.profiles.bridge.replace('"log":', '"log":{"private":"' + secret + '"},"log":');
    input.observedAuthority = witness(bridge, input.profiles);
    assert.throws(() => buildUnreachableProfilePlan(input), error => error.code === 'REBUILD_UNREACHABLE_PROFILE_UNPROVED'
        && error.message === error.code && !error.stack.includes(secret) && !error.cause);
});

test('real ordinary Apply produces the exact native reverse pair and receipt used from either live end', async t => {
    const Module = require('node:module');
    const generator = require('../configGenerator');
    const { createRebuildService } = require('../rebuildService');
    const { prepareLinks } = require('../rebuildLinkKeys');
    const { profileBytes } = require('../rebuildTransport');
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const nodes = [node(relay, 'relay', 1), node(bridge, 'bridge', 2)];
    const row = { _id: new Types.ObjectId(linkId), portalNode: nodes[0]._id, bridgeNode: nodes[1]._id,
        tunnelUuid: uuid, tunnelPort: 8443, mode: 'reverse', active: true, rebuildApplied: null };
    const env = { C3_REBUILD_ENABLED: 'true', ENCRYPTION_KEY: 'synthetic-link-key-fixture-only-root' };
    const query = read => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
        session() { return this; }, async lean() { return read(); } });
    const effects = [];
    const load = Module._load;
    const servicePath = require.resolve('../rebuildService');
    t.mock.method(Module, '_load', function (request, parent, ...rest) {
        if (request === './cascadeService' && parent?.filename === servicePath) {
            return { _invalidateTopologyCache() { effects.push('cache'); } };
        }
        return load.call(this, request, parent, ...rest);
    });
    const Link = {
        find: () => query(() => [{ ...row }]),
        db: { async transaction(fn) { return fn({}); } },
        async updateOne(filter, update) {
            assert.equal(String(filter._id), linkId);
            if (update.$set.rebuildApplied) {
                assert.equal(effects.filter(effect => effect === 'readback').length, 4);
                effects.push('settle');
            }
            Object.assign(row, update.$set);
            for (const key of Object.keys(update.$unset ?? {})) delete row[key];
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    };
    const files = new Map(nodes.map(n => [String(n._id), {
        main: generator.generateXrayConfigWithApi(n, []), bridge: null,
    }]));
    const service = createRebuildService({ Link, env, Node: { find: () => query(() => nodes) },
        State: { find: () => query(() => []) }, locks: { run: fn => fn(async () => {}) },
        L2tpUser: {}, assertNoRelayAccountIntent: async () => {}, sync: { _getUsersForNode: async () => [] },
        cache: { async invalidateAllSubscriptions() {} },
        // No network, child, or stdin. Model storage of the exact images
        // published by ordinary Apply and independently read by the service.
        connect(card) {
            const target = files.get(String(card._id));
            let staged;
            let installed = false;
            return {
                requireSupportedCore: async () => {}, close: async () => {},
                async read(name) {
                    if (installed) effects.push('readback');
                    return target[name] === null ? null : JSON.parse(target[name]);
                },
                async stagePair(pair) { staged = Object.fromEntries(pair.map(p => [p.profile, profileBytes(p.config)])); },
                async putPair() { assert.ok(staged); Object.assign(target, staged); installed = true; },
            };
        },
    });
    assert.equal((await service.execute({ linkId })).allowed, true);
    assert.deepEqual(effects, ['readback', 'readback', 'readback', 'readback', 'settle', 'cache']);
    assert.equal(row.rebuildAppliedMainSha256, digest(files.get(relay).main));
    const prepared = await prepareLinks(Link, [row], { env, privateInventory: true });
    for (const [nodeId, profile, tag] of [[relay, 'main', 'rebuild-rp-conn-deadcafe'], [bridge, 'bridge', 'rebuild-rp-dial-deadcafe']]) {
        const profiles = { ...files.get(nodeId) };
        const input = { linkId, nodeId, graph: { nodes, links: [row] }, profiles, dependencies: [],
            observedAuthority: witness(nodeId, profiles) };
        refuses(input, 'PROJECTION_UNPROVED');
        refuses({ ...input, preparedLink: { _id: otherId } }, 'PROJECTION_UNPROVED');
        const plan = buildUnreachableProfilePlan({ ...input, preparedLink: prepared[0] });
        assert.deepEqual(plan.changes.map(row => row.profile), [profile, ...Array(nodeId === relay ? 1 : 2).fill(profile)]);
        assert.equal(plan.changes[0].tag, tag);
        assert.ok(!plan.candidate[profile].bytes.includes(tag));
        assert.deepEqual(files.get(nodeId), profiles);
    }
});
