'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { after } = require('node:test');

process.env.PANEL_DOMAIN ||= 'test.invalid';
process.env.ACME_EMAIL ||= 'test@test.invalid';
process.env.ENCRYPTION_KEY ||= 'a'.repeat(32);
process.env.SESSION_SECRET ||= 'b'.repeat(32);
const syncService = require('../syncService');
const sshPool = require('../sshPoolService');
const HyNode = require('../../models/hyNodeModel');
const CascadeLink = require('../../models/cascadeLinkModel');
const CascadeRouteGroup = require('../../modules/relay-l2tp/models/cascadeRouteGroupModel');
const TopologyOperation = require('../../modules/relay-l2tp/models/topologyOperationModel');
const cascadeService = require('../cascadeService');
const sift = require('sift').default;
const NodeSSH = require('../nodeSSH');
const configGenerator = require('../configGenerator');
const nodeSetup = require('../nodeSetup');
const RelayL2tpState = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const cache = require('../cacheService');
after(() => sshPool.closeAll());

const FLAGS = ['L2TP_EXECUTION_ENABLED', 'L2TP_MIGRATIONS_ENABLED', 'TOPOLOGY_TEST_EXECUTION_ENABLED'];
async function withEnv(values, fn) {
    const prior = Object.fromEntries(Object.keys(values).map(key => [key, process.env[key]]));
    try {
        for (const [key, value] of Object.entries(values)) {
            if (value === undefined) delete process.env[key]; else process.env[key] = value;
        }
        return await fn();
    } finally {
        for (const [key, value] of Object.entries(prior)) {
            if (value === undefined) delete process.env[key]; else process.env[key] = value;
        }
    }
}
async function withFlags(values, fn) {
    return withEnv({ PANEL_DOMAIN: 'test.infograd.online',
        ...Object.fromEntries(FLAGS.map((key, i) => [key, values[i] ? 'true' : undefined])),
    }, fn);
}

function node(role = 'portal') {
    return { _id: '507f1f77bcf86cd799439011', name: 'test node', ip: '127.0.0.1', type: 'xray', cascadeRole: role,
        ssh: { password: 'test' }, xray: { agentToken: 'test', transport: 'tcp', security: 'reality' } };
}

let storedCard;
async function syncStoredCard(card) {
    storedCard = structuredClone(card);
    try { return await syncService.updateXrayNodeConfig(card); }
    finally { storedCard = undefined; }
}

function stubSync(t, { connected = true, linkStatuses = ['deployed'], links = [], operations = [], owners = [] } = {}) {
    const calls = { queries: [], updates: [], uploads: [], sshConnections: 0, agent: [], generated: 0, ownerReads: [] };
    // Compatibility controls model installed artifacts, not status authority.
    const installed = { inbounds: [], outbounds: [], routing: { rules: [] } };
    configGenerator.applyReversePortal(installed, links.filter(row => row.portalNode === node()._id && row.mode !== 'forward'), ['vless-in']);
    configGenerator.applyForwardChain(installed, links.filter(row => row.portalNode === node()._id && row.mode === 'forward'), ['vless-in']);
    configGenerator.applyForwardHopInbound(installed, links.filter(row => row.bridgeNode === node()._id && row.mode === 'forward'));
    const installedBytes = JSON.stringify(installed);
    // Actual helper/service/repository, local persistence seam only.
    const Lock = require('../../modules/relay-l2tp/models/nodeOperationLockModel');
    const locks = new Map();
    t.mock.method(Lock, 'create', async row => {
        if (locks.has(String(row.node))) throw Object.assign(new Error('duplicate'), { code: 11000 });
        locks.set(String(row.node), row);
        return row;
    });
    t.mock.method(Lock, 'findOne', query => ({ lean: async () => locks.get(String(query.node)) || null }));
    t.mock.method(Lock, 'deleteOne', async filter => {
        const row = locks.get(String(filter.node));
        if (!row || !Object.entries(filter).every(([key, value]) => row[key] === value)) return { deletedCount: 0 };
        locks.delete(String(filter.node));
        return { deletedCount: 1 };
    });
    // Fake native persistence only: no Mongo, model initialization or DDL.
    const priorDb = TopologyOperation.db.db;
    TopologyOperation.db.db = { collection(name) {
        assert.equal(name, 'topologyconfigowners');
        return { find(query, options) {
            calls.ownerReads.push({ query, options });
            return { toArray: async () => owners.filter(row => String(row.node) === String(query.node)) };
        } };
    } };
    t.after(() => { TopologyOperation.db.db = priorDb; });
    t.mock.method(TopologyOperation, 'exists', async query => operations.find(sift(query)) || null);
    t.mock.method(TopologyOperation, 'find', query => {
        const chain = { read: () => chain, readConcern: () => chain, maxTimeMS: () => chain,
            lean: async () => structuredClone(operations.filter(sift(query))) };
        return chain;
    });
    t.mock.method(CascadeLink, 'exists', async query => {
        calls.queries.push(query);
        return connected && linkStatuses.some(status => !query.status || query.status.$in?.includes(status))
            ? { _id: 'link-1' } : null;
    });
    t.mock.method(HyNode, 'findById', id => {
        const query = { read: () => query, readConcern: () => query, maxTimeMS: () => query,
            lean: async () => {
                assert.equal(String(id), storedCard._id);
                return structuredClone(storedCard);
            } };
        return query;
    });
    t.mock.method(HyNode, 'updateOne', async (_query, update) => { calls.updates.push(update); return {}; });
    t.mock.method(CascadeLink, 'find', query => {
        const found = links.filter(link => Object.entries(query).every(([key, value]) => {
            if (key === 'status') return value.$in ? value.$in.includes(link.status) : value.$ne !== link.status;
            return link[key] === value;
        }));
        return Object.assign(Promise.resolve(found), { populate: async () => found });
    });
    t.mock.method(RelayL2tpState, 'exists', async () => null);
    t.mock.method(CascadeRouteGroup, 'find', () => ({ lean: async () => [] }));
    t.mock.method(nodeSetup, 'reloadCcAgent', async () => {});
    t.mock.method(syncService, '_getUsersForNode', async () => [{ userId: 'u1', xrayUuid: 'uuid-1' }]);
    t.mock.method(syncService, 'checkXrayAgentHealth', async (_node, options) => {
        calls.updates.push({ $set: { status: 'online', lastSync: options.lastSync } });
        return { online: true };
    });
    for (const key of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) {
        t.mock.method(cache, key, async () => {});
    }
    t.mock.method(NodeSSH.prototype, 'connect', async () => { calls.sshConnections++; });
    t.mock.method(NodeSSH.prototype, 'disconnect', () => {});
    t.mock.method(NodeSSH.prototype, 'uploadContent', async (content, path) => { calls.uploads.push({ content, path }); });
    t.mock.method(NodeSSH.prototype, 'exec', async command => {
        const receipt = command.match(/C3_LEGACY_DONE_[a-f0-9]+/)?.[0];
        return { code: 0, stdout: (command.includes('cat /usr/local/etc/xray/config.json') ? installedBytes : '')
            + (receipt ? `\n${receipt}\n` : ''), stderr: '' };
    });
    t.mock.method(configGenerator, 'generateXrayConfigWithApi', () => {
        calls.generated++;
        return JSON.stringify({ inbounds: [], outbounds: [], routing: { rules: [] } });
    });
    t.mock.method(syncService, '_agentRequest', async (_node, method, path, payload) => {
        calls.agent.push({ method, path, payload });
        return { status: 200, data: {} };
    });
    return calls;
}

test('connected portal/relay/bridge topology owns full config, never regenerates or restarts, but syncs users', async t => {
    const calls = stubSync(t);
    await withFlags([true, true, true], async () => {
        for (const role of ['portal', 'relay', 'bridge']) {
            assert.equal(await syncStoredCard(node(role)), true);
        }
    });
    assert.equal(calls.generated, 0);
    assert.deepEqual(calls.uploads, []);
    assert.equal(calls.sshConnections, 0);
    assert.deepEqual(calls.agent.map(c => c.path), ['/sync', '/sync', '/sync']);
    for (const request of calls.agent) {
        assert.deepEqual(request.payload.users, [{ id: 'uuid-1', email: 'u1', flow: 'xtls-rprx-vision' }]);
    }
    assert.equal(calls.queries.length, 3);
    for (const query of calls.queries) {
        assert.equal(query.active, true);
        assert.deepEqual(query.status, { $in: ['staged', 'deployed', 'online'] });
        assert.deepEqual(query.$or, [{ portalNode: '507f1f77bcf86cd799439011' }, { bridgeNode: '507f1f77bcf86cd799439011' }]);
    }
});

test('managed node without agent fails closed without falling back to SSH restart', async t => {
    const calls = stubSync(t);
    const relay = node('relay');
    delete relay.xray.agentToken;
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(relay), false);
    });
    assert.equal(calls.generated, 0);
    assert.equal(calls.sshConnections, 0);
    assert.deepEqual(calls.uploads, []);
    assert.deepEqual(calls.agent, []);
    assert.equal(calls.updates.at(-1).$set.status, 'error');
    assert.match(calls.updates.at(-1).$set.lastError, /no agent token/);
});

test('managed node with failing user sync fails closed and never reports online', async t => {
    const calls = stubSync(t);
    t.mock.method(syncService, '_agentRequest', async () => { throw new Error('agent /sync unavailable'); });
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node()), false);
    });
    assert.equal(calls.generated, 0);
    assert.equal(calls.sshConnections, 0);
    assert.deepEqual(calls.uploads, []);
    assert.equal(calls.updates.at(-1).$set.status, 'error');
    assert.match(calls.updates.at(-1).$set.lastError, /agent \/sync unavailable/);
});

test('pending-only prepared portal still receives its initial classic config', async t => {
    const calls = stubSync(t, { linkStatuses: ['pending'] });
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.equal(calls.generated, 1);
    assert.equal(calls.uploads.length, 1);
    assert.equal(calls.uploads[0].path, '/usr/local/etc/xray/config.json');
    assert.deepEqual(calls.agent.map(c => c.path), ['/restart', '/sync']);
});

test('pending-only links never add reverse, forward or hop topology to initial classic config', async t => {
    const id = node()._id;
    const links = [
        { _id: 'reverse-draft', portalNode: id, bridgeNode: 'bridge-a', mode: 'reverse', active: true, status: 'pending' },
        { _id: 'forward-draft', portalNode: id, bridgeNode: 'bridge-b', mode: 'forward', active: true, status: 'pending' },
        { _id: 'hop-draft', portalNode: 'upstream', bridgeNode: id, mode: 'forward', active: true, status: 'pending' },
    ];
    const calls = stubSync(t, { linkStatuses: ['pending'], links });
    const applied = [];
    for (const method of ['applyReversePortal', 'applyForwardChain', 'applyForwardHopInbound']) {
        t.mock.method(configGenerator, method, () => { applied.push(method); });
    }
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.deepEqual(applied, []);
    assert.equal(calls.uploads.length, 1);
    assert.deepEqual(calls.agent.map(c => c.path), ['/restart', '/sync']);
});

test('legacy sync with a disabled topology flag still applies pending classic links', async t => {
    const id = node()._id;
    const links = [
        { _id: 'reverse-draft', portalNode: id, bridgeNode: 'bridge-a', mode: 'reverse', active: true, status: 'pending' },
        { _id: 'forward-draft', portalNode: id, bridgeNode: 'bridge-b', mode: 'forward', active: true, status: 'pending' },
        { _id: 'hop-draft', portalNode: 'upstream', bridgeNode: id, mode: 'forward', active: true, status: 'pending' },
    ];
    const calls = stubSync(t, { links });
    const applied = [];
    for (const method of ['applyReversePortal', 'applyForwardChain', 'applyForwardHopInbound']) {
        const generate = configGenerator[method];
        t.mock.method(configGenerator, method, (...args) => { applied.push(method); return generate(...args); });
    }
    await withFlags([true, true, false], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.deepEqual(applied, ['applyReversePortal', 'applyForwardChain', 'applyForwardHopInbound']);
    assert.equal(calls.uploads.length, 1);
});

test('forward-chain resolver excludes draft downstream hops only when status-limited', async t => {
    const id = node()._id;
    stubSync(t, { links: [
        { _id: 'first', portalNode: id, bridgeNode: 'mid', mode: 'forward', active: true, status: 'deployed' },
        { _id: 'draft', portalNode: 'mid', bridgeNode: 'end', mode: 'forward', active: true, status: 'pending' },
    ] });
    assert.deepEqual((await syncService._getForwardChainLinks(id, ['staged', 'deployed', 'online'])).map(l => l._id), ['first']);
    assert.deepEqual((await syncService._getForwardChainLinks(id)).map(l => l._id), ['first', 'draft']);
});

test('a confirmed applied link protects config even with a pending sibling', async t => {
    const id = node()._id;
    const calls = stubSync(t, { linkStatuses: ['pending', 'staged'], links: [
        { _id: 'applied', portalNode: id, bridgeNode: 'bridge-a', mode: 'reverse', active: true, status: 'staged' },
        { _id: 'draft', portalNode: id, bridgeNode: 'bridge-b', mode: 'forward', active: true, status: 'pending' },
    ] });
    const applied = [];
    for (const method of ['applyReversePortal', 'applyForwardChain', 'applyForwardHopInbound']) {
        t.mock.method(configGenerator, method, () => { applied.push(method); });
    }
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.deepEqual(applied, []);
    assert.equal(calls.generated, 0);
    assert.deepEqual(calls.uploads, []);
    assert.deepEqual(calls.agent.map(c => c.path), ['/sync']);
});

test('online applied links retain topology ownership', async t => {
    const calls = stubSync(t, { linkStatuses: ['online'] });
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node('bridge')), true);
    });
    assert.equal(calls.generated, 0);
    assert.deepEqual(calls.uploads, []);
    assert.deepEqual(calls.agent.map(c => c.path), ['/sync']);
});

test('disabled L2TP classic sync preserves its legacy result on failed agent user sync', async t => {
    const calls = stubSync(t, { connected: false });
    t.mock.method(syncService, '_agentRequest', async (_node, _method, path) => {
        if (path === '/sync') throw new Error('agent /sync unavailable');
        return { data: {} };
    });
    await withFlags([true, true, false], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.equal(calls.generated, 1);
    assert.equal(calls.uploads.length, 1);
    assert.equal(calls.updates.at(-1).$set.status, 'online');
});

test('prepared unconnected portal keeps ordinary full config upload, restart and user sync', async t => {
    const calls = stubSync(t, { connected: false });
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node()), true);
    });
    assert.equal(calls.generated, 1);
    assert.equal(calls.uploads.length, 1);
    assert.equal(calls.uploads[0].path, '/usr/local/etc/xray/config.json');
    assert.deepEqual(calls.agent.map(c => c.path), ['/restart', '/sync']);
});

test('each disabled topology flag and non-topology role retain classic sync', async t => {
    const calls = stubSync(t);
    for (let i = 0; i < FLAGS.length; i++) {
        const flags = [true, true, true]; flags[i] = false;
        await withFlags(flags, async () => {
            assert.equal(await syncStoredCard(node('relay')), true);
        });
    }
    await withFlags([true, true, true], async () => {
        assert.equal(await syncStoredCard(node('standalone')), true);
    });
    assert.equal(calls.generated, 4);
    assert.equal(calls.uploads.length, 4);
    assert.deepEqual(calls.agent.map(c => c.path), ['/restart', '/sync', '/restart', '/sync', '/restart', '/sync', '/restart', '/sync']);
    assert.deepEqual(calls.queries, []);
});

test('PROD with all TEST flags preserves legacy config even when production execution is opted in', async t => {
    const calls = stubSync(t);
    await withFlags([true, true, true], () => withEnv({
        PANEL_DOMAIN: 'lm1.infograd.online', TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'true',
    }, async () => {
        assert.equal(await syncStoredCard(node('relay')), true);
    }));
    assert.equal(calls.generated, 1, 'execution flags are not per-node adoption evidence');
    assert.equal(calls.uploads.length, 1);
    assert.deepEqual(calls.agent.map(call => call.path), ['/restart', '/sync']);
});

function legacyLinks(status) {
    const id = node()._id;
    return [
        ...Array.from({ length: 8 }, (_, i) => ({ _id: `reverse-${i}`, portalNode: id,
            bridgeNode: `exit-${i}`, mode: 'reverse', tunnelPort: 11000 + i,
            tunnelUuid: `legacy-reverse-${i}`, active: true, status })),
        { _id: 'forward-out', portalNode: id, bridgeNode: 'downstream', mode: 'forward',
            tunnelPort: 12000, tunnelUuid: 'legacy-forward', active: true, status },
        { _id: 'forward-in', portalNode: 'upstream', bridgeNode: id, mode: 'forward',
            tunnelPort: 13000, tunnelUuid: 'legacy-hop', active: true, status },
    ];
}

for (const writer of ['sync', 'cascade']) {
    test(`${writer}: all 10 online legacy PROD links remain classic-owned with every execution flag set`, async t => {
        const calls = stubSync(t, { linkStatuses: ['online'], links: legacyLinks('online') });
        for (const optIn of ['false', 'true']) {
            await withFlags([true, true, true], () => withEnv({ PANEL_DOMAIN: 'lm1.infograd.online',
                TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: optIn }, async () => {
                if (writer === 'sync') await syncStoredCard(node('relay'));
                else await cascadeService._deployPortalConfig(node('relay'));
            }));
        }
        assert.equal(calls.uploads.length, 2);
        for (const upload of calls.uploads) {
            const config = JSON.parse(upload.content);
            assert.equal(config.inbounds.length, 9, 'eight reverse links and the forward inbound stay present');
            assert.equal(config.outbounds.length, 1, 'the tenth legacy link is the forward outbound');
            assert.equal(config.inbounds[0].settings.clients[0].id, 'legacy-reverse-0');
            assert.equal(config.inbounds.at(-1).settings.clients[0].id, 'legacy-hop');
            assert.equal(config.outbounds[0].settings.vnext[0].users[0].id, 'legacy-forward');
        }
    });

    test(`${writer}: enabled TEST excludes pending reverse/forward listeners from initial config`, async t => {
        const calls = stubSync(t, { linkStatuses: ['pending'], links: legacyLinks('pending') });
        await withFlags([true, true, true], async () => {
            if (writer === 'sync') await syncStoredCard(node('relay'));
            else await cascadeService._deployPortalConfig(node('relay'));
        });
        assert.equal(calls.uploads.length, 1);
        const config = JSON.parse(calls.uploads[0].content);
        assert.deepEqual(config.inbounds, []);
        assert.deepEqual(config.outbounds, []);
    });

    test(`${writer}: PROD TEST flags do not strip pending legacy reverse/forward listeners`, async t => {
        const calls = stubSync(t, { linkStatuses: ['pending'], links: legacyLinks('pending') });
        await withFlags([true, true, true], () => withEnv({ PANEL_DOMAIN: 'lm1.infograd.online' }, async () => {
            if (writer === 'sync') await syncStoredCard(node('relay'));
            else await cascadeService._deployPortalConfig(node('relay'));
        }));
        assert.equal(calls.uploads.length, 1);
        const config = JSON.parse(calls.uploads[0].content);
        assert.deepEqual(config.inbounds.map(inbound => inbound.port), [11000, 11001, 11002, 11003, 11004, 11005, 11006, 11007, 13000]);
        assert.equal(config.inbounds.at(-1).settings.clients[0].id, 'legacy-hop');
        assert.equal(config.outbounds[0].settings.vnext[0].users[0].id, 'legacy-forward');
    });

    test(`${writer}: changing panel identity cannot hand back a recorded topology node to classic`, async t => {
        const calls = stubSync(t, { connected: false, operations: [{ status: 'succeeded',
            nodes: [{ node: node()._id, state: 'committed' }] }] });
        await withEnv({ PANEL_DOMAIN: undefined }, async () => {
            if (writer === 'sync') await syncStoredCard(node());
            else await cascadeService._deployPortalConfig(node());
        });
        assert.equal(calls.generated, 0);
        assert.deepEqual(calls.uploads, []);
    });

    test(`${writer}: durable node execution evidence protects a new PROD topology config with flags disabled`, async t => {
        const calls = stubSync(t, { connected: false, operations: [{ status: 'succeeded',
            nodes: [{ node: node()._id, state: 'committed' }] }] });
        await withFlags([false, false, false], () => withEnv({ PANEL_DOMAIN: 'lm1.infograd.online',
            TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'false' }, async () => {
            if (writer === 'sync') await syncStoredCard(node('standalone'));
            else await cascadeService._deployPortalConfig(node('standalone'));
        }));
        assert.equal(calls.generated, 0);
        assert.deepEqual(calls.uploads, []);
        assert.equal(calls.sshConnections, 0);
        assert.deepEqual(calls.agent.map(call => call.path), writer === 'sync' ? ['/sync'] : []);
    });
}

for (const writer of ['sync', 'cascade']) {
    for (const host of ['test.infograd.online', 'lm1.infograd.online', 'unknown.invalid']) {
        for (const enabled of [true, false]) {
            for (const productionOptIn of ['true', 'false']) {
                for (const status of ['pending', 'deployed']) {
                    test(`${writer}: ownership matrix ${host} TEST=${enabled} PROD=${productionOptIn} ${status}`, async t => {
                        const calls = stubSync(t, { linkStatuses: [status], links: legacyLinks(status) });
                        await withFlags([enabled, enabled, enabled], () => withEnv({ PANEL_DOMAIN: host,
                            TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: productionOptIn }, async () => {
                            if (writer === 'sync') await syncStoredCard(node('relay'));
                            else await cascadeService._deployPortalConfig(node('relay'));
                        }));
                        const testTopology = enabled && host === 'test.infograd.online';
                        if (testTopology && status === 'deployed') {
                            assert.equal(calls.generated, 0);
                            assert.deepEqual(calls.uploads, []);
                            assert.equal(calls.sshConnections, 0);
                        } else {
                            assert.equal(calls.generated, 1);
                            assert.equal(calls.uploads.length, 1);
                            const config = JSON.parse(calls.uploads[0].content);
                            assert.equal(config.inbounds.length, testTopology ? 0 : 9);
                            assert.equal(config.outbounds.length, testTopology ? 0 : 1);
                            if (!testTopology) {
                                assert.equal(config.inbounds[0].settings.clients[0].id, 'legacy-reverse-0');
                                assert.equal(config.inbounds.at(-1).settings.clients[0].id, 'legacy-hop');
                                assert.equal(config.outbounds[0].settings.vnext[0].users[0].id, 'legacy-forward');
                            }
                        }
                    });
                }
            }
        }
    }
}

for (const [name, operation, expected] of [
    ['queued plan', { status: 'queued', nodes: [{ node: node()._id, state: 'pending' }] }, true],
    ['preparing plan', { status: 'preparing', nodes: [{ node: node()._id, state: 'pending' }] }, true],
    ['uncertain failure', { status: 'failed', nodes: [{ node: node()._id, state: 'failed' }] }, true],
    ['retained terminal admission', { status: 'failed', heldTopologyAdmission: true,
        nodes: [{ node: node()._id, state: 'pending' }] }, true],
    ['prepared node', { status: 'failed', nodes: [{ node: node()._id, state: 'prepared' }] }, true],
    ['rolled-back node', { status: 'rolled_back', nodes: [{ node: node()._id, state: 'rolled_back' }] }, false],
    ['unexecuted failure', { status: 'failed', nodes: [{ node: node()._id, state: 'pending' }] }, false],
    ['foreign committed node', { status: 'succeeded', nodes: [{ node: 'foreign', state: 'committed' }] }, false],
    ['foreign state cannot join local node', { status: 'failed', nodes: [
        { node: node()._id, state: 'pending' }, { node: 'foreign', state: 'committed' }] }, false],
]) {
    test(`PROD operation evidence: ${name}`, async t => {
        stubSync(t, { connected: false, operations: [operation] });
        await withEnv({ PANEL_DOMAIN: 'lm1.infograd.online', TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'true' }, async () => {
            assert.equal(await syncService._topologyManagesNode(node()), expected);
        });
    });
}

for (const writer of ['sync', 'cascade']) {
    test(`${writer}: selected PROD legacy policy survives a later environment change`, async t => {
        const calls = stubSync(t, { linkStatuses: ['pending'], links: legacyLinks('pending') });
        t.mock.method(syncService, '_getUsersForNode', async () => {
            process.env.PANEL_DOMAIN = 'test.infograd.online';
            return [];
        });
        await withFlags([true, true, true], () => withEnv({ PANEL_DOMAIN: 'lm1.infograd.online' }, async () => {
            if (writer === 'sync') await syncStoredCard(node('relay'));
            else await cascadeService._deployPortalConfig(node('relay'));
        }));
        assert.equal(calls.uploads.length, 1);
        assert.equal(JSON.parse(calls.uploads[0].content).inbounds.length, 9);
    });

    test(`${writer}: unreadable durable ownership fails closed before generation or transport`, async t => {
        const calls = stubSync(t);
        t.mock.method(TopologyOperation, 'exists', async () => { throw new Error('ownership unavailable'); });
        await withEnv({ PANEL_DOMAIN: 'lm1.infograd.online' }, async () => {
            await assert.rejects(writer === 'sync'
                ? syncStoredCard(node())
                : cascadeService._deployPortalConfig(node()), /ownership unavailable/);
        });
        assert.equal(calls.generated, 0);
        assert.deepEqual(calls.uploads, []);
        assert.equal(calls.sshConnections, 0);
        assert.deepEqual(calls.agent, []);
    });
}

const { randomUUID } = require('node:crypto');
const { TEST_TOPOLOGY_EXECUTION_CONTEXT: TEST, PRODUCTION_TOPOLOGY_EXECUTION_CONTEXT: PROD }
    = require('../../modules/relay-l2tp/domain/topologyExecutionContext');
function adoptedOwner(context = PROD, profile = 'xray-main') {
    return { node: node()._id, profile, executionContext: context, owner: 'topology', generation: randomUUID(),
        nodeIdentity: { machineId: '1'.repeat(32), sshHostKeySha256: '2'.repeat(64) } };
}
function fakeTransfer(owners, context = PROD) {
    // Actual public transfer code; persistence/transactions and physical authority
    // below are explicitly simulated, not real Mongo or writer exclusion proof.
    const matches = query => row => Object.entries(query).every(([key, value]) =>
        require('node:util').isDeepStrictEqual(row[key], value));
    const Model = {
        collection: { indexes: async () => [{ key: { node: 1, profile: 1 }, unique: true }] },
        db: { transaction: async work => work({ simulatedSession: true }) },
        create: async rows => { owners.push(...structuredClone(rows)); },
        findOne(query) {
            const chain = { read: () => chain, readConcern: () => chain, maxTimeMS: () => chain,
                lean: async () => structuredClone(owners.find(matches(query)) || null) };
            return chain;
        },
        async findOneAndUpdate(query, update) {
            const row = owners.find(matches(query));
            if (!row) return null;
            Object.assign(row, structuredClone(update.$set));
            for (const key of Object.keys(update.$unset || {})) delete row[key];
            return structuredClone(row);
        },
    };
    const { TopologyConfigTransfer } = require('../topologyConfigTransfer');
    return new TopologyConfigTransfer({ executionContext: context, TopologyConfigOwner: Model,
        withVerifiedMaintenance: async ({ binding }, work) => work({ binding, status: 'verified',
            authority: 'external-maintenance-v1', proofId: randomUUID(), maintenanceId: randomUUID(),
            maintenance: 'held', allWriters: 'drained', oldBackend: { instanceId: 'simulated-old-backend',
                pid: 42, processStartTime: 'simulated-start', processTree: 'stopped', dispatch: 'disabled' },
            readback: { source: 'node-readback', configSha256: '3'.repeat(64), unitSha256: '4'.repeat(64),
                serviceActive: 'active', serviceEnabled: 'enabled' } }) });
}
async function writeClassic(writer, target = node('standalone')) {
    return writer === 'sync' ? syncStoredCard(target) : cascadeService._deployPortalConfig(target);
}
for (const writer of ['sync', 'cascade']) {
    test(writer + ': uncertain persisted owner fields cannot authorize classic rewrites', async t => {
        const owners = [];
        const calls = stubSync(t, { connected: false, owners });
        const service = fakeTransfer(owners);
        const initial = await service.initializeClassic({ node: node()._id, profile: 'xray-main',
            nodeIdentity: adoptedOwner().nodeIdentity });
        const adopted = await service.adopt({ node: node()._id, profile: 'xray-main',
            generation: initial.generation, proofRef: 'simulated-originals' });
        const restored = await service.handback({ node: node()._id, profile: 'xray-main',
            generation: adopted.generation, proofRef: 'simulated-restoration' });
        const corruptions = [
            row => { row.owner = 'foreign'; }, row => { delete row.owner; },
            row => { row.executionContext = TEST; }, row => { delete row.executionContext; },
            row => { row.executionContext = { ...PROD, clone: true }; },
            row => { row.executionContext = { target: 'production', hostIdentity: TEST.hostIdentity }; },
            row => { row.generation = [row.generation]; }, row => { row.generation = 'invalid'; },
            row => { row.nodeIdentity.machineId = ['1'.repeat(32)]; },
            row => { delete row.nodeIdentity.sshHostKeySha256; },
            row => { row.profile = 'unknown'; }, row => { row.profile = ['xray-main']; },
            row => { row.handbackReceipt.fromGeneration = randomUUID(); },
            row => { row.handbackReceipt.toGeneration = randomUUID(); },
            row => { row.adoptionReceipt.fromGeneration = row.adoptionReceipt.toGeneration; },
            row => { row.handbackReceipt.proofId = ['00000000-0000-0000-0000-000000000000']; },
            row => { row.handbackReceipt.verifiedAt = 'unknown'; },
            row => { row.handbackReceipt.oldPid = 0; },
            row => { row.originalSnapshot.configSha256 = ['3'.repeat(64)]; },
            row => { delete row.adoptionReceipt; }, row => { delete row.originalSnapshot; },
        ];
        await withEnv({ PANEL_DOMAIN: PROD.hostIdentity }, async () => {
            for (const corrupt of corruptions) {
                owners.splice(0, owners.length, structuredClone(restored));
                corrupt(owners[0]);
                await assert.rejects(writeClassic(writer), /CONFIG_OWNERSHIP_UNCERTAIN/, corrupt.toString());
            }
            owners.splice(0, owners.length, structuredClone(restored), structuredClone(restored));
            await assert.rejects(writeClassic(writer), /CONFIG_OWNERSHIP_UNCERTAIN/);
        });
        assert.equal(calls.generated, 0);
        assert.deepEqual(calls.uploads, []);
        assert.deepEqual(calls.agent, []);
    });

    test(writer + ': absent owner namespace remains read-only classic; both profiles conservatively veto', async t => {
        const owners = [];
        const calls = stubSync(t, { connected: false, owners });
        await withEnv({ PANEL_DOMAIN: PROD.hostIdentity }, async () => {
            assert.equal(require('mongoose').models.TopologyConfigOwner, undefined, 'reader must not register auto-DDL model');
            await writeClassic(writer);
            assert.equal(calls.uploads.length, 1);
            owners.push(adoptedOwner(PROD, 'xray-bridge'));
            await writeClassic(writer);
            assert.equal(calls.uploads.length, 1, 'unspecified writer profile must not ignore adopted bridge');
            assert.equal(require('mongoose').models.TopologyConfigOwner, undefined);
        });
        for (const { query, options } of calls.ownerReads) {
            assert.deepEqual(Object.keys(query), ['node'], 'do not filter out foreign or malformed profile/context');
            assert.equal(String(query.node), node()._id);
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(options.readConcern, { level: 'majority' });
            assert.equal(options.maxTimeMS, 5000);
            assert.equal(options.timeoutMS, 5000);
            assert.equal(options.limit, 3);
        }
    });

    test(writer + ': owner read failure and unknown result refuse all generation and transport', async t => {
        const calls = stubSync(t, { connected: false });
        for (const result of [undefined, null, {}]) {
            TopologyOperation.db.db.collection = () => ({ find: () => ({ toArray: async () => result }) });
            await assert.rejects(writeClassic(writer));
        }
        TopologyOperation.db.db.collection = () => { throw new Error('owner read unavailable'); };
        await assert.rejects(writeClassic(writer), /owner read unavailable/);
        assert.equal(calls.generated, 0);
        assert.deepEqual(calls.uploads, []);
        assert.deepEqual(calls.agent, []);
    });

    test(writer + ': owner context is selected before awaited operation read', async t => {
        const owners = [];
        const calls = stubSync(t, { connected: false, owners });
        await fakeTransfer(owners).initializeClassic({ node: node()._id, profile: 'xray-main',
            nodeIdentity: adoptedOwner().nodeIdentity });
        t.mock.method(TopologyOperation, 'exists', async () => {
            process.env.PANEL_DOMAIN = TEST.hostIdentity;
            return null;
        });
        await withEnv({ PANEL_DOMAIN: PROD.hostIdentity }, () => writeClassic(writer));
        assert.equal(calls.uploads.length, 1);
    });
}

for (const writer of ['sync', 'cascade']) {
    for (const context of [TEST, PROD]) {
        test(writer + ': public paired ' + context.target + ' handback, not a forged classic label, permits config rewrite', async t => {
            const owners = [];
            const calls = stubSync(t, { connected: false, owners });
            const service = fakeTransfer(owners, context);
            const classic = await service.initializeClassic({ node: node()._id, profile: 'xray-main',
                nodeIdentity: adoptedOwner().nodeIdentity });
            const adopted = await service.adopt({ node: node()._id, profile: 'xray-main',
                generation: classic.generation, proofRef: 'simulated-originals' });
            owners[0].owner = 'classic';
            await withFlags([false, false, false], () => withEnv({ PANEL_DOMAIN: context.hostIdentity }, async () => {
                await assert.rejects(writeClassic(writer), /CONFIG_OWNERSHIP_UNCERTAIN/);
                assert.equal(calls.generated, 0);
                owners[0].owner = 'topology';
                const handedBack = await service.handback({ node: node()._id, profile: 'xray-main',
                    generation: adopted.generation, proofRef: 'simulated-restoration' });
                assert.equal(handedBack.handbackReceipt.fromGeneration, adopted.generation);
                assert.equal(handedBack.handbackReceipt.toGeneration, handedBack.generation);
                await writeClassic(writer);
                assert.equal(calls.uploads.length, 1);
            }));
        });
    }
}

for (const writer of ['sync', 'cascade']) {
    for (const context of [TEST, PROD]) {
        test(writer + ': adopted ' + context.target + ' without operations survives flags off and edited roles', async t => {
            const calls = stubSync(t, { connected: false, owners: [adoptedOwner(context)],
                operations: [{ status: 'succeeded', nodes: [{ node: node()._id, state: 'pending' }] }] });
            await withFlags([false, false, false], () => withEnv({ PANEL_DOMAIN: context.hostIdentity,
                TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'false' }, () => writeClassic(writer)));
            assert.equal(calls.generated, 0);
            assert.deepEqual(calls.uploads, []);
            assert.equal(calls.sshConnections, 0);
            assert.deepEqual(calls.agent.map(call => call.path), writer === 'sync' ? ['/sync'] : []);
        });
    }
}

// Predicate controls only. The assembled compatible-handback suite separately
// produces these fields through the actual executor/worker/terminal settlement.
function settledHistory(owner) {
    const binding = { operationId: '507f1f77bcf86cd799439099', nodeId: String(owner.node),
        targetProfile: owner.profile, executionContext: owner.executionContext.hostIdentity,
        candidateHash: `sha256:${'a'.repeat(64)}`, backupId: 'checked-backup', owner: 'worker', attempt: 1,
        topologyRevision: 9, priorDeployedRevision: 8, generation: randomUUID(), attemptId: randomUUID(),
        bootId: randomUUID(), maintenanceId: randomUUID(), predecessorGeneration: 'none',
        commandIds: Object.fromEntries(['prepare', 'commit', 'verify', 'rollback', 'close'].map(key => [key, randomUUID()])) };
    const proof = Object.fromEntries(['operationId', 'nodeId', 'targetProfile', 'executionContext', 'candidateHash',
        'backupId', 'generation', 'attemptId', 'predecessorGeneration', 'bootId'].map(key => [key, binding[key]]));
    Object.assign(proof, { ok: true, command: 'status', commandId: binding.commandIds.close, protocolVersion: 2,
        completion: 'completed', phase: 'closed', terminal: true, ownershipRetained: true, terminalOutcome: 'verified',
        systemdJob: 'completed', serviceState: 'active:running', completedCommand: 'close' });
    const fence = Object.fromEntries(['node', 'profile', 'executionContext', 'owner', 'generation', 'nodeIdentity',
        'originalSnapshot', 'adoptionReceipt'].map(key => [key, structuredClone(owner[key])]));
    return { _id: binding.operationId, executionContext: owner.executionContext, status: 'succeeded', heldTopologyAdmission: false,
        attempts: 1, leaseOwner: 'worker', topologyRevision: 9, priorDeployedRevision: 8,
        nodes: [{ node: String(owner.node), targetProfile: owner.profile, state: 'committed', candidateHash: 'a'.repeat(64), backupId: 'checked-backup' }],
        v2Terminal: { state: 'proven', bindings: [binding], proofs: [proof], ownerFences: [fence],
            sideEffects: { usersVerified: true, attachVerified: false, pppProof: [] } } };
}
for (const context of [TEST, PROD]) test(`checked ${context.target} handback resumes ordinary Sync after its generation's terminal history`, async t => {
    const owners = [], operations = [];
    const calls = stubSync(t, { connected: true, owners, operations });
    const service = fakeTransfer(owners, context);
    const classic = await service.initializeClassic({ node: node()._id, profile: 'xray-main', nodeIdentity: adoptedOwner().nodeIdentity });
    const adopted = await service.adopt({ node: node()._id, profile: 'xray-main', generation: classic.generation, proofRef: 'originals' });
    operations.push(settledHistory(adopted));
    operations.push({ status: 'failed', heldTopologyAdmission: true, nodes: [{ node: '507f1f77bcf86cd799439098', state: 'pending' }] });
    const history = structuredClone(operations);
    await service.handback({ node: node()._id, profile: 'xray-main', generation: adopted.generation, proofRef: 'checked-originals' });
    await withFlags([true, true, true], () => withEnv({ PANEL_DOMAIN: context.hostIdentity }, async () => {
        assert.equal(await syncService._topologyManagesNode(node()), false);
        assert.equal(await writeClassic('sync', node()), true);
    }));
    assert.equal(calls.generated, 1);
    assert.equal(calls.uploads.length, 1);
    assert.deepEqual(operations, history, 'handback recognition never edits historical operation rows');
});

for (const [name, mutate] of [
    ['in-flight pending successor', (op, ops) => ops.push({ status: 'preparing', nodes: [{ node: node()._id, state: 'pending' }] })],
    ['queued successor', (op, ops) => ops.push({ status: 'queued', nodes: [{ node: node()._id, state: 'pending' }] })],
    ['retained terminal', op => { op.heldTopologyAdmission = true; }],
    ['unknown terminal', op => { op.status = 'failed'; }],
    ['terminal pending resource', op => { op.nodes[0].state = 'pending'; }],
    ['unknown pending resource', op => { op.status = 'failed'; op.nodes[0].state = 'pending'; delete op.v2Terminal; }],
    ['unknown pending neighbor history', (op, ops) => ops.push({ status: 'failed', heldTopologyAdmission: false, nodes: [{ node: node()._id, state: 'pending' }] })],
    ['prepared local node', op => { op.nodes[0].state = 'prepared'; }],
    ['failed local node', op => { op.nodes[0].state = 'failed'; }],
    ['legacy committed history', op => { delete op.v2Terminal; }],
    ['foreign old history alongside settled generation', (op, ops) => ops.push({ status: 'succeeded', nodes: [{ node: node()._id, state: 'committed' }] })],
    ['missing owner fence', op => { delete op.v2Terminal.ownerFences; }],
    ['foreign owner generation', op => { op.v2Terminal.ownerFences[0].generation = randomUUID(); }],
    ['foreign adoption receipt', op => { op.v2Terminal.ownerFences[0].adoptionReceipt.proofId = randomUUID(); }],
    ['foreign original snapshot', op => { op.v2Terminal.ownerFences[0].originalSnapshot.configSha256 = '9'.repeat(64); }],
    ['foreign physical identity', op => { op.v2Terminal.ownerFences[0].nodeIdentity.machineId = '9'.repeat(32); }],
    ['foreign canonical context', op => { op.executionContext = TEST; }],
    ['missing held-admission completion', op => { delete op.heldTopologyAdmission; }],
    ['unproven close', op => { op.v2Terminal.state = 'closing'; }],
    ['missing status readback', op => { op.v2Terminal.proofs = []; }],
    ['wrong close ID', op => { op.v2Terminal.proofs[0].commandId = randomUUID(); }],
    ['nonverified outcome', op => { op.v2Terminal.proofs[0].terminalOutcome = 'rolledback'; }],
    ['foreign binding operation', op => { op.v2Terminal.bindings[0].operationId = 'foreign-operation'; }],
    ['foreign profile', op => { op.nodes[0].targetProfile = 'xray-bridge'; }],
    ['foreign candidate', op => { op.nodes[0].candidateHash = 'b'.repeat(64); }],
    ['foreign attempt', op => { op.attempts++; }],
    ['foreign generation in other local node', (op, ops) => ops.push({ status: 'failed', nodes: [
        { node: node()._id, state: 'prepared' }, { node: 'foreign', state: 'committed' }] })],
]) test(`paired handback never waives ${name}`, async t => {
    const owners = [], operations = [];
    const calls = stubSync(t, { connected: false, owners, operations });
    const transfer = fakeTransfer(owners);
    const original = await transfer.initializeClassic({ node: node()._id, profile: 'xray-main', nodeIdentity: adoptedOwner().nodeIdentity });
    const adopted = await transfer.adopt({ node: node()._id, profile: 'xray-main', generation: original.generation, proofRef: 'originals' });
    operations.push(settledHistory(adopted));
    await transfer.handback({ node: node()._id, profile: 'xray-main', generation: adopted.generation, proofRef: 'restored' });
    mutate(operations[0], operations);
    const history = structuredClone(operations);
    await withEnv({ PANEL_DOMAIN: PROD.hostIdentity }, async () => {
        assert.equal(await syncService._topologyManagesNode(node()), true);
        await writeClassic('sync');
    });
    assert.equal(calls.generated, 0); assert.deepEqual(calls.uploads, []);
    assert.deepEqual(operations, history);
});

test('a checked handback cannot mask a later unreadable history scan', async t => {
    const owners = [], operations = [];
    const calls = stubSync(t, { connected: false, owners, operations });
    const transfer = fakeTransfer(owners);
    const original = await transfer.initializeClassic({ node: node()._id, profile: 'xray-main', nodeIdentity: adoptedOwner().nodeIdentity });
    const adopted = await transfer.adopt({ node: node()._id, profile: 'xray-main', generation: original.generation, proofRef: 'originals' });
    operations.push(settledHistory(adopted));
    await transfer.handback({ node: node()._id, profile: 'xray-main', generation: adopted.generation, proofRef: 'restored' });
    t.mock.method(TopologyOperation, 'find', () => { throw new Error('history unavailable'); });
    await withEnv({ PANEL_DOMAIN: PROD.hostIdentity }, () => assert.rejects(writeClassic('sync'), /history unavailable/));
    assert.equal(calls.generated, 0); assert.deepEqual(calls.uploads, []);
});

// Reader wiring only: live receipt validation/retirement and actual guard are
// exercised in testLegacyTopologyRelease.test.js. No physical authority here.
test('rebuild does not consult the legacy release exception for unretired history', async t => {
    const target = node('standalone');
    stubSync(t, { connected: false, owners: [], operations: [{ status: 'failed', heldTopologyAdmission: false,
        nodes: [{ node: target._id, state: 'prepared' }] }] });
    const reader = require('../testLegacyTopologyRelease');
    t.mock.method(reader, 'hasTestLegacyTopologyRelease', async () => assert.fail('legacy release bypass entered'));
    const { topologyManagesNodeConfig } = require('../topologyConfigOwnership');
    assert.equal(await topologyManagesNodeConfig(target, { C3_REBUILD_ENABLED: 'true',
        PANEL_DOMAIN: PROD.hostIdentity, TOPOLOGY_TEST_EXECUTION_ENABLED: 'false',
        TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'false' }), true);
});

for (const writer of ['sync', 'cascade']) {
    test(writer + ': exact TEST historical handoff recognition still reads the independent native owner veto', async t => {
        const target = { ...node('standalone'), _id: '6ab189dc63913ebd4a917399' };
        const owners = [];
        const calls = stubSync(t, { connected: false, owners, operations: [{ status: 'failed', heldTopologyAdmission: false,
            nodes: [{ node: target._id, state: 'prepared' }] }] });
        const reader = require('../testLegacyTopologyRelease');
        t.mock.method(reader, 'hasTestLegacyTopologyRelease', async ({ nodeId, env }) => {
            assert.equal(nodeId, target._id); assert.equal(env.TOPOLOGY_TEST_EXECUTION_ENABLED, 'false'); return true;
        });
        await withEnv({ PANEL_DOMAIN: 'lm1.infograd.online', TOPOLOGY_TEST_EXECUTION_ENABLED: 'false',
            TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'false' }, async () => {
            await writeClassic(writer, target);
            assert.equal(calls.uploads.length, 1);
            owners.push({ ...adoptedOwner(PROD), node: target._id });
            await writeClassic(writer, target);
            assert.equal(calls.uploads.length, 1, 'historical release must never supersede native topology ownership');
        });
    });
}
