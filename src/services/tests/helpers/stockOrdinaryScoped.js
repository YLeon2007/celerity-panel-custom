'use strict';

const { createHash } = require('node:crypto');
const { composeRebuildProfiles } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../../rebuildAppliedLink');
const { kcpApplyFingerprint } = require('../../rebuildReverseLinkHealth');
const { prepareExtraPublication } = require('../../rebuildExtraInboundPublication');

const id = n => n.toString(16).padStart(24, '0');
const [P, Q, R, S, WEST, EAST, THIRD, GEO, LOCAL, IDLE] = Array.from({ length: 10 }, (_, i) => id(i + 1));
const [FIRST, MIDDLE, , EAST_EDGE, THIRD_EDGE, GEO_EDGE] = Array.from({ length: 6 }, (_, i) => id(i + 101));
const tag = 'Exact-Extra.1';
const sha = data => createHash('sha256').update(data).digest('hex');
const row = (rows, nodeId, profile = 'main') => rows.find(f => f.nodeId === nodeId && f.profile === profile);
const conf = (rows, nodeId, profile) => JSON.parse(row(rows, nodeId, profile).bytes);
const pack = (rows, pretty) => rows.map(({ config, ...key }) => ({ ...key,
    bytes: Buffer.from(pretty ? JSON.stringify(config, null, 2) + '\n' : JSON.stringify(config)) }));

function stockFixture(prior, desired, { first = 'forward', middle = 'forward', legacy = false, sharedFirst, terminalTransport = 'tcp', inboundTag = tag, edit } = {}) {
    const nodes = [P, Q, R, S, WEST, EAST, THIRD, GEO, LOCAL, IDLE].map((nodeId, i) => ({
        _id: nodeId, name: `fixture-${i}`, cascadeRole: i < 2 ? 'portal' : i < 4 || nodeId === IDLE ? 'relay' : 'bridge',
        active: true, type: 'xray', ip: `192.0.2.${i + 1}`, port: 12000 + i,
        xray: { inboundTag: `main-${i}`, transport: 'tcp', security: 'none', apiPort: 13000 + i },
    }));
    const [portal] = nodes;
    const extras = [inboundTag, 'Other-Extra', 'Direct-Extra'].map((inboundTag, i) => ({
        id: `fixture-${i}`, inboundTag, port: 14000 + i, transport: 'tcp', security: 'none',
    }));
    extras[2].exitLinkId = id(108);
    if (sharedFirst) extras[1].relayExitNodeId = sharedFirst;
    portal.aclRules = ['reject(blocked.invalid)', 'reject(geoip:private)'];
    const links = [
        [P, R, first], [R, S, middle], [S, WEST, 'forward'], [S, EAST, 'reverse'], [S, THIRD, 'forward'],
        [S, GEO, 'forward', { domains: ['full:relay.invalid'], geoip: ['ru'] }], [Q, R, 'forward'],
        [P, LOCAL, 'reverse'], [P, LOCAL, 'forward', { domains: ['full:portal.invalid'] }],
        [Q, IDLE, 'forward'], [IDLE, WEST, 'forward'],
    ].map(([portalNode, bridgeNode, mode, geo], i) => ({
        _id: id(101 + i), portalNode, bridgeNode, mode, active: true, status: 'deployed', priority: i + 1,
        tunnelPort: 15000 + i, tunnelTransport: i === 2 ? terminalTransport : 'tcp', tunnelEncryption: 'none',
        tunnelUuid: `00000000-0000-4000-8000-${id(i + 1).slice(-12)}`,
        ...(geo && { geoRouting: { enabled: true, ...geo } }),
    }));
    if (legacy) links[0].rebuildExit = links[0].rebuildAppliedExit = { nodeId: EAST, relayGeo: false };
    const install = option => ({ ...extras[0], ...(option && { relayExitNodeId: option }) });
    const previousExtras = [install(prior), ...extras.slice(1)];
    portal.xray.extraInbounds = previousExtras;
    const usersByNode = { [P]: [{ userId: 'fixture-subscriber', xrayUuid: '00000000-0000-4000-8000-000000000042' }] };
    const composition = { nodes, links, usersByNode, followRelayStates: [R, S, IDLE].map(node => ({ node, desiredState: 'installed', status: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1, tproxyPort: 18000 })), controlPlaneAddresses: ['panel.invalid'] };
    edit?.(composition);
    const stockBefore = composeRebuildProfiles(composition);
    const current = pack(stockBefore, true).map(file => ({ ...file, sha256: sha(file.bytes), generation: `fixture:${file.nodeId}:${file.profile}` }));
    const before = current.map(({ bytes, ...pin }) => pin);
    const { update } = prepareExtraPublication(portal, row(stockBefore, P).config,
        { nodeId: P, added: extras.map(row => row.inboundTag), removed: [], edited: [] });
    Object.assign(portal, update.$set);
    portal.xray.extraInbounds = [install(desired), ...extras.slice(1)];
    for (const link of links) {
        link.rebuildApplied = appliedLink(link);
        link.rebuildAppliedMainSha256 = row(current, link.portalNode).sha256;
        link.rebuildApplyEpoch = 'a'.repeat(32);
        if (link.tunnelTransport === 'kcp') link.rebuildKcpApplied = kcpApplyFingerprint(link, link.rebuildApplyEpoch);
    }
    composition.links = links.map(({ rebuildApplied, rebuildAppliedExit, ...row }) => row);
    const target = pack(composeRebuildProfiles(composition));
    const roster = nodes.map(node => ({ id: node._id, role: node.cascadeRole,
        ...(node.cascadeRole === 'relay' && { direct: sha(`synthetic DIRECT ${node._id}`) }) }));
    return { portalId: P, inboundTag, admissionSha256: sha(JSON.stringify(['synthetic confirmation and bindings', prior, desired])),
        nodes: roster, previousExtras, links, composition, before, current, target };
}

module.exports = { stockFixture, id, P, Q, R, S, WEST, EAST, THIRD, GEO, LOCAL, IDLE, FIRST, MIDDLE, EAST_EDGE,
    THIRD_EDGE, GEO_EDGE, tag, sha, row, conf };
