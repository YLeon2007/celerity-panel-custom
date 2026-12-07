'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');

assert.equal(process.env.NODE_ENV, 'production');
assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_ENABLED'), false);
const { composeRebuildProfiles } = require('/source/src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { ports, controlOnly } = JSON.parse(readFileSync(0, 'utf8'));

const roles = { portal: 'portal', relay: 'relay', A: 'bridge', B: 'bridge', RU: 'bridge' };
const nodes = Object.fromEntries(Object.entries(roles).map(([name, cascadeRole], i) => [name, {
    _id: String(i + 1).repeat(24), cascadeRole, ip: `127.0.0.${i + 1}`, type: 'xray', active: true,
    ...(cascadeRole === 'bridge' ? {} : { port: ports[name] }),
    xray: { apiPort: ports[`api-${name}`], transport: 'tcp', security: 'none' },
}]));
const extras = ['A', 'B'].map(name => ({
    inboundTag: `fixture-sub-${name}`, port: ports[`sub-${name}`], transport: 'tcp', security: 'none',
}));
function link(hex, source, target, priority, geoRouting) {
    return { _id: hex.repeat(24), portalNode: nodes[source]._id, bridgeNode: nodes[target]._id,
        mode: 'forward', priority, active: true, tunnelPort: ports[`link-${target}`],
        tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none',
        tunnelEncryption: 'none', tunnelUuid: randomUUID(), ...(geoRouting && { geoRouting }) };
}
// Exactly one physical portal→relay edge; no link-level exit selector. The
// compiler, not the fixture, must produce any additional channel/rules.
const links = [link('a', 'portal', 'relay', 10), link('b', 'relay', 'A', 10), link('c', 'relay', 'B', 20),
    link('d', 'relay', 'RU', 5, { enabled: true, geoip: ['ru'] })];
const user = { userId: 'fixture-subscriber', xrayUuid: randomUUID() };
// Flip the shared default once with both selectors still present, so a
// silently ignored A selector cannot pass by coincidence with inheritance.
const phases = { 'control-A': [true, false, false], 'control-B': [true, true, false],
    ...(!controlOnly && { 'selected-no-geo': [false, false, true], 'selected-geo': [true, false, true],
        'selected-geo-flipped': [true, true, true] }) };
const made = Object.fromEntries(Object.entries(phases).map(([phase, [geo, flip, select]]) => {
    const entry = { ...nodes.portal, xray: { ...nodes.portal.xray, extraInbounds: extras.map((extra, i) => ({
        ...extra, ...(select && { relayExitNodeId: nodes[i === 0 ? 'A' : 'B']._id }),
    })) } };
    const rows = composeRebuildProfiles({ nodes: [entry, ...Object.values(nodes).slice(1)],
        links: links.filter((_, i) => geo || i !== 3).map((row, i) => flip && i === 2 ? { ...row, priority: 1 } : row),
        usersByNode: { [entry._id]: [user] } });
    return [phase, Object.fromEntries(Object.entries(nodes).filter(([name]) => geo || name !== 'RU')
        .map(([name, node]) => [name, rows.find(row => row.nodeId === node._id
            && row.profile === (node.cascadeRole === 'bridge' ? 'bridge' : 'main')).config]))];
}));
process.stdout.write(JSON.stringify({ profiles: made, addresses: Object.fromEntries(Object.entries(nodes)
    .map(([name, node]) => [name, node.ip])), uuid: user.xrayUuid }));
