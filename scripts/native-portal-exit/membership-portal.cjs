'use strict';
// Synthetic only. Feed the native fixture privately; do not use as an installed config generator.
const assert = require('node:assert/strict');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { buildAgentConfig } = require('../../src/services/nodeSetup');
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
process.stdout.write(JSON.stringify({ withAcl:cycle(true), withoutAcl:cycle(false) }));
