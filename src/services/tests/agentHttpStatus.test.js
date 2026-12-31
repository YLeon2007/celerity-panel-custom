'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const http = require('node:http');
const { test, after } = require('node:test');

process.env.PANEL_DOMAIN ||= 'test.invalid';
process.env.ACME_EMAIL ||= 'test@test.invalid';
process.env.ENCRYPTION_KEY ||= 'a'.repeat(32);
process.env.SESSION_SECRET ||= 'b'.repeat(32);
const syncService = require('../syncService');
const sshPool = require('../sshPoolService');
const HyNode = require('../../models/hyNodeModel');
const NodeSSH = require('../nodeSSH');
const configGenerator = require('../configGenerator');
const cache = require('../cacheService');
const logger = require('../../utils/logger');
after(() => sshPool.closeAll());

async function withAgent(t, status, fn) {
    const server = http.createServer((req, res) => {
        res.writeHead(typeof status === 'function' ? status(req) : status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'private-agent-response-secret' }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    const node = { _id: '507f1f77bcf86cd799439011', type: 'xray', name: 'local test node', ip: '127.0.0.1',
        xray: { agentTls: false, agentPort: server.address().port, agentToken: 'private-agent-token' } };
    return fn(node);
}

function stubNodeSync(t, topologyManaged, getCard) {
    const updates = [];
    const info = [];
    let healthChecks = 0;
    let sshConnections = 0;
    t.mock.method(syncService, '_topologyManagesNode', async () => topologyManaged);
    t.mock.method(syncService, '_getUsersForNode', async () => [{ userId: 'u1', xrayUuid: 'uuid-1' }]);
    t.mock.method(syncService, 'checkXrayAgentHealth', async () => { healthChecks++; return { online: true }; });
    t.mock.method(HyNode, 'findById', id => {
        const query = { read: () => query, readConcern: () => query, maxTimeMS: () => query,
            lean: async () => {
                const card = getCard();
                assert.equal(String(id), card._id);
                return structuredClone(card);
            } };
        return query;
    });
    t.mock.method(HyNode, 'updateOne', async (_query, update) => { updates.push(update); return {}; });
    t.mock.method(NodeSSH.prototype, 'connect', async () => { sshConnections++; });
    t.mock.method(configGenerator, 'generateXrayConfigWithApi', () => '{}');
    t.mock.method(logger, 'info', message => { info.push(message); });
    for (const key of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) {
        t.mock.method(cache, key, async () => {});
    }
    return { updates, info, get healthChecks() { return healthChecks; }, get sshConnections() { return sshConnections; } };
}

test('agent 423 denial rejects without exposing response or credentials', async t => {
    await withAgent(t, 423, async node => {
        await assert.rejects(syncService._agentRequest(node, 'POST', '/sync', { secret: 'private-body-secret' }), error => {
            assert.match(error.message, /423/);
            assert.doesNotMatch(error.message, /private-agent-(?:response-secret|token)|private-body-secret/);
            return true;
        });
    });
});

test('agent 500 rejects with a safe HTTP status', async t => {
    await withAgent(t, 500, async node => {
        await assert.rejects(syncService._agentRequest(node, 'GET', '/info'), error => {
            assert.equal(error.code, 'AGENT_HTTP_ERROR');
            assert.match(error.message, /500/);
            assert.doesNotMatch(error.message, /private-agent-response-secret/);
            return true;
        });
    });
});

test('agent 200 remains successful', async t => {
    await withAgent(t, 200, async node => {
        const response = await syncService._agentRequest(node, 'GET', '/info');
        assert.equal(response.status, 200);
    });
});

test('Rebuild node lock holds panel user mutations until the agent is back', { timeout: 5000 }, async t => {
    const old = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (old === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = old;
    });
    const { withNodes } = require('../rebuildLocks');
    t.mock.method(require('mongoose').connection, 'collection', () => ({ async findOne() { return null; } }));
    let agentBack = false;
    const requests = [];
    await withAgent(t, req => {
        requests.push([req.method, req.url, agentBack]);
        return agentBack ? 200 : 503;
    }, async node => {
        const entered = withResolversForTest();
        const release = withResolversForTest();
        const apply = withNodes([node._id], async () => {
            entered.resolve();
            await release.promise;
        });
        await entered.promise;
        const user = { userId: 'cutover-fixture', xrayUuid: 'fixture-uuid' };
        const effects = [syncService.addXrayUser(node, user), syncService.removeXrayUser(node, user)];
        try {
            // A real HTTP round-trip while the lock is held: reads are not
            // serialized, whereas no POST/DELETE should leave this panel.
            await assert.rejects(syncService._agentRequest(node, 'GET', '/info'), { httpStatus: 503 });
            assert.deepEqual(requests, [['GET', '/info', false]]);
            agentBack = true;
        } finally {
            release.resolve();
            await apply;
            await Promise.allSettled(effects);
        }
        assert.deepEqual(await Promise.all(effects), [true, true]);
        assert.deepEqual(requests.slice(1), [['POST', '/users', true], ['DELETE', '/users/cutover-fixture', true]]);
    });
});

test('a retained cutover blocks only its panel agent writers after local lease release', { timeout: 10000 }, async t => {
    const old = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (old === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = old;
    });
    const { makeLocks, withNodes, cutoverOwner, nodeLockVerifier } = require('../rebuildLocks');
    let row;
    const blocked = { code: 'REBUILD_AGENT_WRITER_BLOCKED' };
    const requests = [];
    await withAgent(t, req => { requests.push(req.method); return 200; }, async node => {
        const store = {
            async insertOne(value) { row = structuredClone(value); return { acknowledged: true }; },
            async updateMany(filter, update) {
                assert.deepEqual(row, filter.$expr.$eq[1].$literal);
                Object.assign(row, update.$set);
                return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
            },
            async findOne(filter, options) {
                if (filter.$expr) assert.deepEqual(row, filter.$expr.$eq[1].$literal);
                else {
                    assert.deepEqual(filter, { _id: 'apply', $or: [
                        { cutover: { $exists: true } }, { membershipOperation: { $exists: true } }, { binaryUpdate: { $exists: true } },
                        { onlineDelete: { $exists: true } },
                    ] });
                    assert.equal(options.readConcern.level, 'majority');
                    assert.equal(options.readPreference, 'primary');
                    assert.deepEqual(options.projection, { _id: 0, cutoverNodes: 1, membershipNodes: 1, binaryUpdate: 1, onlineDelete: 1 });
                }
                return structuredClone(row);
            },
        };
        const failure = new Error('modeled controller loss after durable promotion');
        await assert.rejects(makeLocks(store).run((_, retain) => withNodes([node._id], async () => {
            await cutoverOwner(retain).promote({ scope: 'fixture-scope', operationId: '11111111-1111-4111-8111-111111111111',
                fenceId: '22222222-2222-4222-8222-222222222222', planDigest: 'a'.repeat(64) }, [node._id]);
            throw failure;
        })), error => error === failure);
        assert.equal(nodeLockVerifier(node._id)(), false);
        t.mock.method(require('mongoose').connection, 'collection', () => store);
        await assert.rejects(syncService._agentRequest(node, 'POST', '/users', {}), blocked);
        await assert.rejects(syncService._agentRequest(node, 'DELETE', '/users/fixture'), blocked);
        await syncService._agentRequest(node, 'GET', '/info');
        await syncService._agentRequest({ ...node, _id: '507f1f77bcf86cd799439012' }, 'POST', '/users', {});
        assert.deepEqual(requests, ['GET', 'POST']);
        assert.equal(row.allowStaleUnlock, false);
    });
});

test('agent 401 retains its unauthorized exception', async t => {
    await withAgent(t, 401, async node => {
        await assert.rejects(syncService._agentRequest(node, 'GET', '/info'), error => {
            assert.equal(error.code, 'AGENT_HTTP_ERROR');
            assert.match(error.message, /Unauthorized — check agentToken/);
            assert.doesNotMatch(error.message, /private-agent-response-secret|private-agent-token/);
            return true;
        });
    });
});

for (const operation of ['add', 'remove']) {
    test(`agent 423 ${operation} user reports failure without success log`, async t => {
        await withAgent(t, 423, async node => {
            const info = [];
            t.mock.method(logger, 'info', message => { info.push(message); });
            const user = { userId: 'u1', xrayUuid: 'uuid-1' };
            const result = operation === 'add'
                ? await syncService.addXrayUser(node, user)
                : await syncService.removeXrayUser(node, user);
            assert.equal(result, false);
            assert.equal(info.some(message => /Added user|Removed user/.test(message)), false);
        });
    });
}

test('agent HTTP 423 leaves Xray health unknown without setting node online', async t => {
    const updates = [];
    t.mock.method(HyNode, 'findOneAndUpdate', async (_query, update) => {
        updates.push(update);
        return { healthFailures: 0, status: 'online' };
    });
    await withAgent(t, 423, async node => {
        const health = await syncService.checkXrayAgentHealth(node);
        assert.equal(health.online, false);
        assert.equal(health.xrayStatus, 'unknown');
    });
    assert.equal(updates.length, 1);
    assert.equal(updates[0].$set.agentStatus, 'offline');
    assert.match(updates[0].$set.lastError, /423/);
    assert.equal(updates.some(update => update.$set?.status === 'online'), false);
});

test('managed node refuses 423 /sync without SSH fallback or false online state', async t => {
    let card;
    const calls = stubNodeSync(t, true, () => card);
    await withAgent(t, 423, async node => {
        node.ssh = { password: 'unused' };
        card = node;
        assert.equal(await syncService.updateXrayNodeConfig(node), false);
    });
    assert.equal(calls.sshConnections, 0);
    assert.equal(calls.healthChecks, 0);
    assert.equal(calls.updates.at(-1).$set.status, 'error');
    assert.match(calls.updates.at(-1).$set.lastError, /423/);
    assert.equal(calls.updates.some(update => update.$set?.status === 'online'), false);
    assert.equal(calls.info.some(message => /synced .* users via agent|sync complete/.test(message)), false);
});

test('classic node refuses agent /sync 423 without false online state', async t => {
    let card;
    const calls = stubNodeSync(t, false, () => card);
    const paths = [];
    await withAgent(t, req => { paths.push(req.url); return req.url === '/sync' ? 423 : 200; }, async node => {
        card = node;
        assert.equal(await syncService.updateXrayNodeConfig(node), false);
    });
    assert.deepEqual(paths, ['/restart', '/sync']);
    assert.equal(calls.healthChecks, 0);
    assert.equal(calls.updates.at(-1).$set.status, 'error');
    assert.equal(calls.updates.some(update => update.$set?.status === 'online'), false);
});

test('classic node refuses agent restart 423 without alternate SSH or false online state', async t => {
    let card;
    const calls = stubNodeSync(t, false, () => card);
    const paths = [];
    await withAgent(t, req => { paths.push(req.url); return req.url === '/restart' ? 423 : 200; }, async node => {
        // No SSH credentials: the agent restart must not be bypassed by a successful sync/health probe.
        card = node;
        assert.equal(await syncService.updateXrayNodeConfig(node), false);
    });
    assert.deepEqual(paths, ['/restart']);
    assert.equal(calls.sshConnections, 0);
    assert.equal(calls.healthChecks, 0);
    assert.equal(calls.updates.at(-1).$set.status, 'error');
    assert.equal(calls.updates.some(update => update.$set?.status === 'online'), false);
});
