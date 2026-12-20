// Stock composer input for the separate subscriber fixture, not controller probes.
'use strict';
const assert = require('node:assert/strict');
const { readFileSync, readlinkSync } = require('node:fs');
const { randomUUID } = require('node:crypto');
const { composeSimpleForkReserveProfiles } = require('../../src/services/rebuildSimpleForkReserveProfiles');
const { ingressTag, egressTag } = require('../../src/services/rebuildPathProfiles');

const { parent, uid, cert, key } = JSON.parse(readFileSync(0, 'utf8'));
assert.match(parent, /^net:\[\d+\]$/);
assert.notEqual(parent, readlinkSync('/proc/self/ns/net'));
const id = n => n.toString(16).padStart(24, '0');
const [P, R1, R2, A, B, first, pA, pB, second, rA, rB] = [1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15].map(id);
const node = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true, ip: `127.0.0.${n}`,
    port: 18000 + n, xray: { inboundTag: `client-${n}`, apiPort: 19000 + n, security: 'none', accessLogs: { enabled: true } } });
const nodes = [node(1, 'portal'), node(2, 'relay'), node(3, 'relay'), node(4, 'bridge'), node(5, 'bridge')];
nodes[0].domain = 'portal.fixture.invalid';
Object.assign(nodes[0].xray, { security: 'tls', tlsSource: 'manual', manualCert: cert, manualKey: key });
const edge = (_id, portalNode, bridgeNode, extra) => ({ _id, portalNode, bridgeNode, active: true, mode: 'reverse',
    tunnelPort: [second, rB, rA].includes(_id) ? 10086 + [second, rB, rA].indexOf(_id) : 25000 + Number.parseInt(_id, 16),
    tunnelUuid: randomUUID(), tunnelSecurity: 'none',
    tunnelEncryption: 'none', tunnelTransport: 'tcp', priority: 10, ...extra });
const geoRouting = { enabled: true, domains: ['full:probe-a.fixture.invalid', 'full:geo.fixture.invalid'],
    geoip: ['198.51.100.42/32', '198.51.100.52/32'] };
const links = [edge(first, P, R1, { returnDelaySec: 3 }), edge(pA, R1, A, { geoRouting }), edge(pB, R1, B)];
const reserveLinks = [edge(second, P, R2, { priority: 20 }), edge(rA, R2, A, { priority: 20, geoRouting }), edge(rB, R2, B)];
const { profiles, previousProfiles, controllerConfigs, probes } = composeSimpleForkReserveProfiles({
    stock: { nodes, links, usersByNode: { [P]: [{ userId: 'test-subscriber', xrayUuid: uid }] } }, reserveLinks,
    probeTargets: { [A]: { host: 'probe-a.fixture.invalid', address: '198.51.100.42' },
        [B]: { host: 'probe-b.fixture.invalid', address: '198.51.100.43' } },
});
const selected = rows => Object.fromEntries(Object.entries({P, R1, R2, A, B}).map(([role, nodeId]) => [role,
    rows.find(r => r.nodeId === nodeId && r.profile === ('AB'.includes(role) ? 'bridge' : 'main')).config]));
const wrap = id => ({id, mode: 'reverse'});
const map = (ids, fn) => ids.map(x => fn(wrap(x)));
const [group] = controllerConfigs.get(P).groups;
const serving = selected(profiles);
assert.equal(serving.P.inbounds.find(i => i.tag === 'client-1').settings.clients[0].flow, 'xtls-rprx-vision');
assert.equal(JSON.stringify(selected(previousProfiles).R1), JSON.stringify(serving.R1));
const roles = new Map([[P,'P'], [R1,'R1'], [R2,'R2'], [A,'A'], [B,'B']]);
const wireRoster = [...links, ...reserveLinks].map(row => [roles.get(row.portalNode), roles.get(row.bridgeNode),
    row.tunnelPort, row._id.slice(-8)]);
process.stdout.write(JSON.stringify({ serving, wireRoster, probePorts: probes.map(p => p.probePort), balancer: group.balancerTag,
    hops: { subscriber: 'client-1', portal_egress: map([first, second], egressTag), relay_ingress: map([first, second], ingressTag),
        relay_egress: [[pA, pB], [rA, rB]].map(x => map(x, egressTag)),
        bridge_ingress: [[pA, pB], [rA, rB]].map(x => map(x, ingressTag)) } }));
