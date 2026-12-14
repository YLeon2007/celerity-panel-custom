'use strict';

const { createHash } = require('node:crypto');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { deriveX25519PublicKey, formatDecryption, formatEncryption } = require('../../src/utils/xrayVlessWire');

const ids = Object.fromEntries(['portal', 'relay', 'first', 'pinned'].map((role, i) => [role, String(i + 1).repeat(24)]));
const primary = 'vless-in';
const extra = 'vless-extra-1';
const uuid = '00000000-0000-4000-8000-000000000001';
const versions = { portal: '26.3.27', relay: '26.11.9', first: '26.3.27', pinned: '26.3.27' };
const nodes = Object.entries(ids).map(([role, _id], i) => ({
    _id, cascadeRole: i < 2 ? role : 'bridge', type: 'xray', active: true,
    ip: `127.0.0.${i + 1}`, ...(role === 'relay' && { ipv6: '2001:db8:59::2' }),
    ...(i < 2 && { port: 25100 + i }),
    xray: {
        apiPort: 25110 + i, transport: 'tcp', security: 'none', accessLogs: { enabled: true },
        ...(role === 'portal' && { inboundTag: primary, extraInbounds: [{
            id: 'fixture-extra-1', inboundTag: extra, port: 25104, transport: 'tcp', security: 'none', relayExitNodeId: ids.pinned,
        }] }),
    },
}));

function makeLink(hex, source, target, mode, ipVersion, tunnelPort, priority) {
    return { _id: hex.repeat(24), portalNode: ids[source], bridgeNode: ids[target], active: true,
        mode, ipVersion, tunnelPort, priority, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none',
        tunnelEncryption: 'vless-enc', tunnelUuid: `00000000-0000-4000-8000-${hex.repeat(12)}`, tcpFastOpen: false };
}
const changingId = 'c'.repeat(24);
const links = [makeLink('a', 'portal', 'first', 'forward', 4, 25120, 10),
    makeLink('b', 'portal', 'relay', 'reverse', 4, 25121, 20),
    makeLink('c', 'relay', 'pinned', 'reverse', 4, 25122, 10)];
const usersByNode = { [ids.portal]: [{ userId: 'fixture-subscriber', xrayUuid: uuid }] };
const dialerVersions = Object.fromEntries(Object.entries(ids).map(([role, id]) => [id, versions[role]]));

function preparedLink(link) {
    const seed = createHash('sha256').update(`offline-family-fixture:${link._id}`).digest();
    return Object.defineProperty({ ...link }, '_rebuildVless', { value: {
        decryption: formatDecryption('native', '600s', seed.toString('base64url')),
        encryption: formatEncryption('native', deriveX25519PublicKey(seed)),
    } });
}

function stage(name, family, withoutPin = false) {
    const input = { nodes: structuredClone(nodes), links: links.map(link => ({ ...link,
        ...(link._id === changingId && { ipVersion: family }),
    })), usersByNode, dialerVersions };
    if (withoutPin) delete input.nodes[0].xray.extraInbounds[0].relayExitNodeId;
    const prepared = input.links.map(preparedLink);
    const profiles = composeRebuildProfiles({ ...input, links: prepared, dialerVersions: new Map(Object.entries(dialerVersions)) });
    const images = Object.fromEntries(profiles.map(({ nodeId, profile, config }) => [
        `${Object.keys(ids).find(role => ids[role] === nodeId)}-${profile}`, JSON.stringify(config),
    ]));
    return { name, family, input, preparedKeysByLink: Object.fromEntries(prepared.map(link => [link._id, link._rebuildVless])), images };
}

module.exports = {preparedLink};
if (require.main === module) process.stdout.write(JSON.stringify({ ids, versions, changingId, primary, extra, uuid,
    stages: [stage('opening-v4', 4), stage('changed-v6', 6), stage('returned-v4', 4)],
    withoutPin: stage('without-pin', 4, true),
}));
