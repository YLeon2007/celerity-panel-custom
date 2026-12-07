'use strict';

// Documentation addresses and deterministic fixture identities, never dialed.
const [source, direct, legacyLink, forwardLink, stale, relay, gateway, inlet, egress, fallback, backup] =
    [...'123456789ab'].map(n => n.repeat(24));
const [firstTag, relayTag] = ['extra-one', 'extra-two'];
const relayName = 'Relay fixture';
const gatewayName = 'East gateway';
const previewPath = '/api/cascade/rebuild/preview';
const applyPath = '/api/cascade/topology/deploy';

function topology() {
    const nodes = [[source, 'portal', 'Portal fixture'], [direct, 'bridge', 'Direct gateway'],
        [relay, 'relay', relayName], [gateway, 'bridge', gatewayName], [fallback, 'bridge', 'West gateway']]
        .map(([_id, cascadeRole, name], i) => ({ _id, cascadeRole, name, active: true, type: 'xray',
            ip: `192.0.2.${i + 10}`, port: 42000 + i,
            xray: { inboundTag: `main-${i}`, security: 'none', transport: 'tcp', apiPort: 43000 + i } }));
    nodes[0].xray.extraInbounds = [
        { id: 'first', inboundTag: firstTag, port: 44000, security: 'none', transport: 'tcp', exitLinkId: legacyLink },
        { id: 'second', inboundTag: relayTag, port: 44001, security: 'none', transport: 'tcp' },
    ];
    const links = [[inlet, source, relay, 'forward', 1], [backup, relay, fallback, 'forward', 1],
        [egress, relay, gateway, 'reverse', 2], [legacyLink, source, direct, 'reverse', 10]]
        .map(([_id, portalNode, bridgeNode, mode, priority], i) => ({ _id, portalNode, bridgeNode, mode, priority,
            active: true, tunnelPort: 45000 + i, tunnelProtocol: 'vless', tunnelSecurity: 'none',
            tunnelEncryption: 'none', tunnelUuid: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}` }));
    return { nodes, links };
}

module.exports = { source, direct, legacyLink, forwardLink, stale, relay, gateway, inlet, relayName, gatewayName,
    firstTag, relayTag, previewPath, applyPath, topology };
