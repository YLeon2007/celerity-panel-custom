'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { composeRebuildProfiles, egressTag } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { createSerialMainAuthority } = require('../../rebuildMainAuthority');

const id = n => n.toString(16).padStart(24, '0');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const token = 'synthetic-main-observer-token';
const refused = { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };

function geoFixture({ aclRules, observeTail } = {}) {
    const [p, r, b, b6] = [1, 2, 3, 6].map((n, i) => ({
        _id: id(n), cascadeRole: ['portal', 'relay', 'relay', 'bridge'][i], type: 'xray', active: true,
        ip: `192.0.2.${n}`, port: 22000 + n,
        xray: { security: 'none', agentTls: false, agentToken: token, inboundTag: `client-${n}` },
    }));
    b.aclRules = aclRules;
    const edge = (n, from, to, mode) => ({ _id: id(100 + n), portalNode: from._id, bridgeNode: to._id,
        active: true, priority: n, mode, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelPort: 24000 + n,
        tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none' });
    const inlet = edge(1, p, r, 'reverse');
    const middle = edge(2, r, b, 'forward');
    const ordinary = edge(3, b, b6, 'reverse');
    const geo = { ...edge(4, b, b6, 'forward'), geoRouting: { enabled: true, domains: ['category-ru'], geoip: ['ru'] } };
    const network = { clientCidr: '198.51.100.0/24', tproxyPort: 20443, fwmark: 120, routeTable: 120 };
    const machineId = 'a'.repeat(32), backupId = 'b'.repeat(32);
    const state = { node: r._id, rebuildMachineId: machineId, backupId, ...network,
        rebuildInstallToken: '00000000-0000-4000-8000-000000000100',
        status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1 };
    const nodes = [p, r, b, b6], ids = nodes.map(n => n._id);
    const composition = { nodes, followRelayStates: [state], controlPlaneAddresses: nodes.map(n => n.ip),
        links: [{ ...inlet, rebuildExit: { nodeId: b6._id, relayGeo: false } }, middle, ordinary, geo] };
    const before = composeRebuildProfiles({ ...composition, links: [inlet, middle, ordinary, geo] });
    const after = composeRebuildProfiles(composition);
    const main = (rows, nodeId) => rows.find(row => row.nodeId === nodeId && row.profile === 'main').config;
    const tail = main(before, b._id);
    const egress = link => egressTag({ id: link._id, mode: link.mode });
    const defaultOutbound = egress(ordinary), geoOutbound = egress(geo);
    for (const image of [tail, main(after, b._id)]) {
        const rules = image.routing.rules.filter(rule => rule.inboundTag?.includes(b.xray.inboundTag));
        assert.deepEqual(rules.filter(rule => rule.outboundTag === geoOutbound).map(rule => rule.domain ?? rule.ip),
            [['geosite:category-ru'], ['geoip:ru']]);
        assert.equal(rules.at(-1).outboundTag, defaultOutbound);
    }
    const scoped = main(after, b._id).routing.rules.filter(rule => rule.ruleTag?.startsWith('rebuild-policy-transit-'));
    assert.equal(scoped.length, 1);
    assert.equal(scoped[0].outboundTag, defaultOutbound);
    assert.equal(scoped[0].domain, undefined);
    assert.equal(scoped[0].ip, undefined);
    const ppp = main(before, r._id).inbounds.find(row => row.tag === `relay-l2tp-${r._id}`);
    assert.equal(ppp?.port, state.tproxyPort);

    const states = new Map([[r._id, state]]), opens = new Map();
    const bindings = new Map([[r._id, { binding: { machineId, sshHostKeySha256: 'c'.repeat(64) } }]]);
    const transports = new Map(nodes.map(node => {
        const nodeId = node._id, config = main(before, nodeId);
        return [nodeId, {
            async observeMain(command) {
                if (node === b && observeTail) return observeTail(command);
                return { code: 0, stderr: '', stdout: JSON.stringify({ main: sha(JSON.stringify(config)),
                    token: sha(token), tls: false, flows: [[node.xray.inboundTag, '']] }) };
            },
            async openMainWindow(options) { opens.set(nodeId, options.bootstrap); },
        }];
    }));
    const verify = async () => true;
    const admit = createSerialMainAuthority({ env: { C3_REBUILD_CHAIN_APPLY: '1', ENCRYPTION_KEY: 'synthetic-root'.repeat(3) },
        transports, bindings, composition, admittedNodes: nodes, admittedStates: states, verifyApply: verify,
        confirmation: { before, after }, stores: { journal: {}, artifacts: {} } });
    return { admit: () => admit({ ids, nodes, states, verify }), tail, b, r, opens, defaultOutbound,
        direct: { nodeId: r._id, backupId, network } };
}

function expectedTailRoute(f, outboundTag = f.defaultOutbound) {
    return [{ inboundTag: f.b.xray.inboundTag, network: 'tcp', targetPort: 443, outboundTag, targetIP: '127.0.0.1' }];
}

module.exports = { geoFixture, expectedTailRoute, sha, token, refused };
