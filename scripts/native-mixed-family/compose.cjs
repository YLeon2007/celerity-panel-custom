'use strict';

const { randomBytes, randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { composeRebuildProfiles } = require('./src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { deriveX25519PublicKey, formatDecryption, formatEncryption } = require('./src/utils/xrayVlessWire');

const { mode, addresses, ports, versions } = JSON.parse(readFileSync(0, 'utf8'));
const ids = { portal: '1'.repeat(24), relay: '2'.repeat(24), bridge: '3'.repeat(24) };
const inbounds = { primary: 'fixture-primary', extra: 'fixture-extra' };
const nodes = Object.keys(ids).map(role => ({
    _id: ids[role], type: 'xray', cascadeRole: role, active: true, ip: addresses[role].v4,
    ipv6: addresses[role].v6,
    ...(role !== 'bridge' && { port: ports[role] }),
    xray: { transport: 'tcp', security: 'none', apiPort: ports[`api-${role}`], accessLogs: { enabled: true },
        ...(role === 'portal' && { inboundTag: inbounds.primary,
            extraInbounds: [{ inboundTag: inbounds.extra, port: ports.extra, transport: 'tcp', security: 'none' }],
        }),
    },
}));
function link(hex, source, target, mode, ipVersion, tunnelPort) {
    const seed = randomBytes(32);
    const row = { _id: hex.repeat(24), portalNode: ids[source], bridgeNode: ids[target], active: true, priority: 100,
        mode, ipVersion, tunnelPort, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none',
        tunnelEncryption: 'vless-enc', tunnelUuid: randomUUID(), tcpFastOpen: false };
    // Supply prepared synthetic keys using the same wire helpers as prepareLinks.
    Object.defineProperty(row, '_rebuildVless', { value: {
        decryption: formatDecryption('native', '600s', seed.toString('base64url')),
        encryption: formatEncryption('native', deriveX25519PublicKey(seed)),
    } });
    return row;
}
const uuid = randomUUID();
const publication = mode.startsWith('publication-');
const routed = {};
if (publication) {
    const { PORTAL_DEFAULTS, uuidWithRoute } = require('./src/utils/cascadePublish');
    nodes[0].cascadePortal = { ...PORTAL_DEFAULTS, publishMode: 'both', balancerStrategy: mode.slice(12) };
    nodes[0].xray.extraInbounds[0].exitLinkId = 'b'.repeat(24);
    // Reuse the middle host's slot as a second independent gateway.
    nodes[1].cascadeRole = 'bridge';
    routed.a = uuidWithRoute(uuid, 7);
    routed.b = uuidWithRoute(uuid, 301);
}
const profiles = composeRebuildProfiles({ nodes, links: publication ? [
    Object.assign(link('a', 'portal', 'relay', 'reverse', 4, ports.v4), { routeId: 7 }),
    Object.assign(link('b', 'portal', 'bridge', 'reverse', 4, ports.v6), { routeId: 301, priority: 200 }),
] : [
    link('a', 'portal', 'relay', 'forward', 4, ports.v4),
    link('b', 'relay', 'bridge', mode, 6, ports.v6),
], usersByNode: { [ids.portal]: [{ userId: 'fixture-subscriber', xrayUuid: uuid }] },
    dialerVersions: new Map(Object.entries(ids).map(([role, id]) => [id, versions[role]])),
});
process.stdout.write(JSON.stringify({ inbounds, uuid, routed,
    configs: Object.fromEntries(Object.entries(ids).map(([role, id]) => [role,
        profiles.find(p => p.nodeId === id && p.profile === (role === 'bridge' || (publication && role === 'relay') ? 'bridge' : 'main')).config])),
}));