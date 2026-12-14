'use strict';

const { generateKeyPairSync } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { composeRebuildProfiles } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { compileRebuildGraph } = require('../../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { appliedLink } = require('../../rebuildAppliedLink');
const { prepareExtraPublication } = require('../../rebuildExtraInboundPublication');
const { confirmedRelayExitPins, PIN_FIELD } = require('../../rebuildExtraInboundExitStore');
const { id, sha } = require('./stockOrdinaryScoped');

function syntheticProjection() {
    const nodes = ['portal', 'relay', 'bridge', 'relay', 'bridge'].map((cascadeRole, i) => ({
        _id: id(i + 1), cascadeRole, ip: `192.0.2.${i + 1}`, port: 443,
    }));
    const pinned = { inboundTag: 'vless-extra-fixture', port: 18443, relayExitNodeId: nodes[2]._id };
    const links = [[0, 1], [1, 2], [0, 3], [3, 4]].map(([from, to], i) => ({
        _id: id(i + 101), portalNode: nodes[from]._id, bridgeNode: nodes[to]._id,
        tunnelPort: 51480 + i, ipVersion: 4, mode: 'reverse', tunnelTransport: 'tcp',
        tunnelProtocol: 'vless', tunnelSecurity: 'reality',
    }));
    return { nodes, links, pinned };
}

function stockFamilyFixture(projection = syntheticProjection(), initialFamily = 4) {
    const { pinned } = projection;
    const nodes = projection.nodes.map(row => ({
        ...row, active: true, type: 'xray', port: row.port ?? 443,
        ssh: { username: 'root', port: 22, machineId: sha(row.ip).slice(0, 32), hostKeySha256: sha(row.ip) },
        xray: { inboundTag: 'vless-in', transport: 'tcp', security: 'none', apiPort: 61000 },
    }));
    const portal = nodes.find(row => row.cascadeRole === 'portal');
    const exit = projection.links.find(row => row.bridgeNode === pinned.relayExitNodeId);
    const relay = nodes.find(row => row._id === exit.portalNode);
    relay.ipv6 ??= '2001:4860::1234';
    portal.xray.extraInbounds = [{ id: 'fixture-extra', ...pinned, transport: 'tcp', security: 'none' }];
    const { privateKey, publicKey } = generateKeyPairSync('x25519');
    const links = projection.links.map((row, i) => ({
        ...row, active: true, status: 'deployed', priority: row.bridgeNode === relay._id ? 200 : 100,
        ...(row === exit && { ipVersion: initialFamily }),
        tunnelUuid: `00000000-0000-4000-8000-${id(i + 1).slice(-12)}`,
        realityDest: 'cover.invalid:443', realitySni: ['cover.invalid'], realityShortIds: ['ab12'],
        realityPrivateKey: privateKey.export({ format: 'jwk' }).d,
        realityPublicKey: publicKey.export({ format: 'jwk' }).x, realityFingerprint: 'chrome',
    }));
    const composition = { nodes, links, dialerVersions: new Map(nodes.map(row => [row._id, '26.11.9'])), usersByNode: { [portal._id]: [
        { userId: 'fixture-subscriber', xrayUuid: '00000000-0000-4000-8000-000000000042' },
    ] }, controlPlaneAddresses: ['panel.invalid', ...nodes.map(row => row.ip)] };
    const stock = composeRebuildProfiles(composition);
    const main = stock.find(row => row.nodeId === portal._id && row.profile === 'main').config;
    const graph = compileRebuildGraph(composition);
    const portalEntry = graph.byNodeId.get(portal._id);
    const paths = portalEntry.extraInboundRelayExits.get(0).path;
    const pinnedPathOnly = paths.length === 2 && paths[0].target === relay._id && paths[1].id === exit._id &&
        paths[0].id !== portalEntry.defaultLink.id;
    Object.assign(portal, prepareExtraPublication(portal, main, { nodeId: portal._id, added: [pinned.inboundTag], removed: [], edited: [] }).update.$set,
        { [PIN_FIELD]: confirmedRelayExitPins(graph, portal._id) });
    const current = stock.map(({ config, ...row }) => ({ ...row, bytes: Buffer.from(JSON.stringify(config)) }));
    const desired = links.find(row => row._id === exit._id);
    const targetFamily = initialFamily === 4 ? 6 : 4;
    const after = composeRebuildProfiles({ ...composition, links: links.map(link => link === desired ? { ...link, ipVersion: targetFamily } : link) });
    const affected = stock.filter(row => JSON.stringify(row.config) !== JSON.stringify(
        after.find(next => next.nodeId === row.nodeId && next.profile === row.profile).config)).map(({ nodeId, profile }) => [nodeId, profile]);
    // Independently undo only the two family fields, then compare the whole
    // estate. IDs, listeners' ports, client rows and policy must match.
    const suffix = String(desired._id).slice(-8);
    const listener = after.find(row => row.nodeId === relay._id && row.profile === 'main').config.inbounds
        .find(row => row.tag === `rebuild-rp-conn-${suffix}`);
    const dialer = after.find(row => row.nodeId === desired.bridgeNode && row.profile === 'bridge').config.outbounds
        .find(row => row.tag === `rebuild-rp-dial-${suffix}`);
    const changedTuple = listener.listen === (targetFamily === 6 ? relay.ipv6 : '0.0.0.0') && listener.port === desired.tunnelPort &&
        dialer.settings.address === (targetFamily === 6 ? relay.ipv6 : relay.ip) && dialer.settings.port === desired.tunnelPort;
    listener.listen = initialFamily === 6 ? relay.ipv6 : '0.0.0.0';
    dialer.settings.address = initialFamily === 6 ? relay.ipv6 : relay.ip;
    const familyFieldsOnly = changedTuple && equal(after, stock);
    for (const link of links) {
        link.rebuildApplied = appliedLink(link);
        link.rebuildAppliedMainSha256 = sha(current.find(row => row.nodeId === link.portalNode && row.profile === 'main').bytes);
        link.rebuildApplyEpoch = 'a'.repeat(32);
    }
    Object.assign(desired, { ipVersion: targetFamily, status: 'pending', rebuildDesiredEdited: true });
    const checks = [];
    const fixture = { composition, links, current, async proveIpv6Pair({ address, port, previousIpv4Profile, ...rest }) {
        checks.push({ address, port, previousIpv4Profile });
        return fixture.probeAllowed !== false && await rest.verify() !== false;
    } };
    return { fixture, checks, relay, desired, affected, familyFieldsOnly, pinnedPathOnly };
}

module.exports = { stockFamilyFixture };
