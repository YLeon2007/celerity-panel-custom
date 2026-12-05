'use strict';
// Synthetic only. Feed the native fixture privately; do not use as an installed config generator.
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { buildAgentConfig } = require('../../src/services/nodeSetup');
const { prepareLinks } = require('../../src/services/rebuildLinkKeys');
const [p, b, g] = ['1', '2', '3'].map(c => c.repeat(24));
const tag = 'vless-in', extra = { inboundTag: 'vless-extra-fixture', port: 19102, transport: 'tcp', security: 'none' };
const nodes = (extraInbounds, acl) => [
    { _id:p, name:'portal', cascadeRole:'portal', type:'xray', ip:'127.0.0.1', port:19101,
        aclRules:acl ? ['reject(geoip:xy)'] : [], xray:{ inboundTag:tag, security:'tls', tlsSource:'self-signed', transport:'tcp', extraInbounds } },
    ...[b,g].map(id => ({ _id:id, name:'bridge', cascadeRole:'bridge', type:'xray', ip:'127.0.0.1' })),
];
const links = includeGeoIp => [b, g].map((id, index) => ({
    _id:String(index + 4).repeat(24), portalNode:p, bridgeNode:id, active:true, mode:'reverse',
    tunnelProtocol:'vless', tunnelTransport:'tcp', tunnelSecurity:'none', tunnelEncryption:'none',
    tunnelPort:19103 + index, tunnelUuid:`00000000-0000-4000-8000-00000000000${index + 1}`,
    ...(index && { geoRouting:{ enabled:true, domains:['full:geo.fixture.invalid'], geoip:includeGeoIp ? ['zz'] : [] } }),
}));
function pair(extras, acl) {
    const inventory = nodes(extras, acl);
    const all = composeRebuildProfiles({ nodes:inventory, links:links(acl) });
    const main = all.find(row => row.nodeId === p && row.profile === 'main').config;
    assert.equal(main.routing.domainStrategy, acl ? 'IPOnDemand' : 'IPIfNonMatch');
    assert.ok(main.routing.rules.some(r => r.ruleTag === 'rebuild-policy-geo-0-domain'));
    assert.equal(main.inbounds.filter(r => r.tag.startsWith('rebuild-rp-conn-')).length, 2);
    return { main, agent:buildAgentConfig(inventory[0], 'synthetic-main-window-token', 19105, 61000, true) };
}
const cycle = acl => ({ before:pair([], acl), after:pair([extra], acl) });

async function retainedNative(withGeo) {
    const { privateKey, publicKey } = generateKeyPairSync('x25519');
    const cover = 'cover.fixture.invalid';
    const shortId = '1029384756abcdef';
    const rows = links(true).slice(0, withGeo ? 2 : 1).map(link => ({ ...link, tunnelEncryption:'vless-enc' }));
    // Only the database query is modeled; run the actual read-only key preparation.
    const query = { select:() => query, read:() => query, readConcern:() => query, lean:async () => rows };
    const prepared = await prepareLinks({ find:() => query }, rows);
    const render = extras => {
        const inventory = nodes(extras, withGeo).slice(0, withGeo ? 3 : 2);
        Object.assign(inventory[0].xray, { security:'reality', realityDest:'127.0.0.1:19106',
            realitySni:[cover], realityPrivateKey:privateKey.export({ format:'jwk' }).d,
            realityShortIds:['', shortId] });
        const all = composeRebuildProfiles({ nodes:inventory, links:prepared });
        const config = (id, profile) => all.find(row => row.nodeId === id && row.profile === profile).config;
        const main = config(p, 'main');
        assert.equal(main.routing.domainStrategy, withGeo ? 'IPOnDemand' : 'IPIfNonMatch');
        return { main, bridges:(withGeo ? [b, g] : [b]).map(id => config(id, 'bridge')),
            agent:buildAgentConfig(inventory[0], 'synthetic-main-window-token', 19105, 61000, true) };
    };
    const before = render([]), after = render([extra]);
    assert.ok(JSON.stringify(before.bridges) === JSON.stringify(after.bridges), 'retained BRIDGE changed');
    const bridges = before.bridges;
    delete before.bridges;
    delete after.bridges;
    return { before, after, bridges, client:{ serverName:cover,
        publicKey:publicKey.export({ format:'jwk' }).x, shortId, fingerprint:'chrome' } };
}

(async () => {
    const output = { withAcl:cycle(true), withoutAcl:cycle(false) };
    if (process.argv[2] === '--retained-native') {
        output.retainedNative = await retainedNative(true);
        output.retainedNativeDefault = await retainedNative(false);
    }
    process.stdout.write(JSON.stringify(output));
})().catch(() => { process.stderr.write('membership fixture composer refused\n'); process.exitCode = 1; });
