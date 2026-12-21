'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const express = require('express');
const session = require('express-session');
const requireAuth = require('../../middleware/auth');
const Node = require('../../models/hyNodeModel');
const ApiKey = require('../../models/apiKeyModel');
const cache = require('../../services/cacheService');
const setup = require('../../services/nodeSetup');
const sync = require('../../services/syncService');
const identity = require('../../services/tests/helpers/setupIdentityFixture');
const csrf = 'a'.repeat(43);

const id = 'a'.repeat(24);
const token = 'synthetic-agent-token-not-in-loaded-node';
const ssh = { password: 'synthetic-ssh-password' };

test.after(() => require('../../services/sshPoolService').closeAll());

async function fixture(t) {
    const locks = identity.classicWriterFixture(t);
    const row = { _id: id, name: 'fixture', ip: '192.0.2.10', active: true,
        type: 'xray', cascadeRole: 'standalone', ...identity.pair, xray: {}, ssh };
    const f = { row, observations: [], reads: [], installs: [], probes: [], writes: [], health: 'online', failure: null, linked: false };
    t.mock.method(Node, 'findById', async selected => {
        f.reads.push(selected);
        return selected === id ? row : null;
    });
    t.mock.method(Node, 'findByIdAndUpdate', async (selected, update) => {
        assert.equal(selected, id);
        f.writes.push(update.$set);
    });
    t.mock.method(Node, 'findOneAndUpdate', async (filter, update) => {
        assert.equal(filter._id, id);
        assert.equal(filter['xray.agentToken'] === token, true, 'health write needs the provisioned token');
        f.writes.push(update.$set);
        return { status: update.$set.status, lastError: update.$set.lastError };
    });
    for (const method of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) {
        t.mock.method(cache, method, async () => {});
    }
    t.mock.method(require('../../models/settingsModel'), 'get', async () => ({ deployment: { completed: true } }));
    const Link = require('../../models/cascadeLinkModel');
    t.mock.method(Link, 'countDocuments', async () => 0);
    t.mock.method(Link.collection, 'findOne', async (filter, options) => {
        assert.equal(filter.$or.length, 7);
        assert.deepEqual(options.readConcern, { level: 'majority' });
        return f.linked ? { _id: id } : null;
    });
    t.mock.method(Node, 'distinct', () => identity.classicQuery([]));
    t.mock.method(ApiKey, 'findByKey', async key => key === 'fixture-invalid' ? null : ({ _id: id, keyPrefix: 'fixture', rateLimit: 10,
        scopes: key === 'fixture-mcp-only' ? ['mcp:enabled'] : key === 'fixture-node-writer' ? ['nodes:write'] : [] }));
    t.mock.method(ApiKey, 'findByIdAndUpdate', async () => {});
    t.mock.method(cache, 'checkApiKeyRateLimit', async () => ({ allowed: true, limit: 10, count: 1 }));
    for (const method of ['setupXrayNode', 'setupXrayNodeWithAgent', 'setupNode']) {
        t.mock.method(setup, method, async (node, options) => {
            assert.equal(node, row);
            assert.equal(locks.get(id)?.owner, 'classic-portal-bridge');
            f.installs.push([method, options]);
            if (f.failure) return { success: false, error: f.failure, logs: ['install failed'] };
            return { success: true, logs: ['installed'], useTlsFiles: true,
                ...(method === 'setupXrayNodeWithAgent' && { agentToken: token }) };
        });
    }
    t.mock.method(sync, '_agentRequest', async (target, method, path) => {
        f.probes.push([method, path]);
        assert.equal(target.xray.agentToken === token, true, 'probe needs the provisioned token');
        return { status: 200, data: path === '/xray-health' ? { xray_status: f.health } : {} };
    });

    const app = express();
    app.use(express.json(), session({ secret: 'fixture-session-secret', resave: false, saveUninitialized: false }));
    app.post('/fixture/session', (req, res) => {
        Object.assign(req.session, { authenticated: true, adminUsername: 'fixture', panelCsrfToken: csrf });
        res.sendStatus(204);
    });
    app.use('/panel', require('../panel'));
    const observer = require('../../services/panelOperationObserver');
    const observe = observer.observePanelOperation;
    t.mock.method(observer, 'observePanelOperation', (req, kind, options) => {
        f.observations.push(kind);
        return observe(req, kind, options);
    });
    const apiRoute = require.resolve('../nodes');
    const cachedApi = require.cache[apiRoute];
    delete require.cache[apiRoute];
    try { app.use('/api/nodes', requireAuth, require(apiRoute)); }
    finally {
        if (cachedApi) require.cache[apiRoute] = cachedApi;
        else delete require.cache[apiRoute];
    }
    app.use('/api/mcp', requireAuth, require('../mcp'));
    const readCards = identity.cards(selected => selected === id ? row : null).db.collection;
    const otherCollection = Node.db.collection.bind(Node.db);
    t.mock.method(Node.db, 'collection', name => name === Node.collection.name ? readCards(name) : otherCollection(name));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-'));
    const socketPath = path.join(dir, 's');
    const server = app.listen(socketPath);
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        fs.rmSync(dir, { recursive: true });
    });
    await once(server, 'listening');
    const post = (uri, body, headers = {}) => new Promise((resolve, reject) => {
        const request = http.request({ socketPath, path: uri, method: 'POST', agent: false, headers: {
            host: 'panel.local', 'content-type': 'application/json', ...headers,
        } }, response => {
            let text = '';
            response.setEncoding('utf8');
            response.on('data', chunk => { text += chunk; });
            response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, text }));
        });
        request.setTimeout(3000, () => request.destroy(new Error('Setup fixture timed out')));
        request.on('error', reject);
        request.end(JSON.stringify(body));
    });
    const login = await post('/fixture/session', {});
    assert.equal(login.status, 204);
    const [cookie] = login.headers['set-cookie'][0].split(';');
    f.send = async (surface, { selected = id, body = {}, auth = 'session', csrfToken = csrf,
        withCookie = auth === 'session', origin = 'http://panel.local', keyHeader = 'authorization' } = {}) => {
        const headers = { origin };
        if (csrfToken) headers['x-csrf-token'] = csrfToken;
        if (withCookie) headers.cookie = cookie;
        if (auth && auth !== 'session') headers[keyHeader] = keyHeader === 'authorization' ? `Bearer ${auth}` : auth;
        let path = `/${surface}/nodes/${selected}/setup`;
        if (surface === 'mcp') {
            path = '/api/mcp';
            body = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'manage_node',
                arguments: { action: 'setup', id: selected, ...body } } };
        }
        const { status, headers: responseHeaders, text } = await post(path, body, headers);
        // This fixture never opens the installer transport. Its read-only
        // admission must release the exact generation on every return.
        assert.equal(locks.size, 0);
        assert.equal(text.includes(token) || text.includes(ssh.password), false, 'setup must not expose secrets');
        if (responseHeaders['content-type']?.startsWith('text/event-stream')) {
            const line = text.split('\n\n').find(event => event.startsWith('event: message\n'));
            const rpc = JSON.parse(line.split('\n')[1].slice('data: '.length));
            assert.equal(rpc.id, 1);
            const { content, isError } = rpc.result;
            const contentText = content[0].text;
            return { status, isError: !!isError,
                body: contentText.startsWith('{') ? JSON.parse(contentText) : contentText };
        }
        return { status, body: responseHeaders['content-type']?.includes('json') ? JSON.parse(text) : null };
    };
    return f;
}

for (const surface of ['panel', 'api', 'mcp']) {
    test(`${surface} setup follows the persisted Xray role and verifies only non-bridges`, async t => {
        const f = await fixture(t);
        if (surface === 'panel') {
            const override = await f.send(surface, { body: { cascadeRole: 'bridge' } });
            assert.equal(override.status, 400);
            assert.equal(override.body.code, 'SETUP_IDENTITY_INVALID');
            assert.deepEqual(f.installs, []);
        }
        for (const role of ['standalone', 'portal', 'relay', 'bridge']) {
            f.row.cascadeRole = role;
            const res = await f.send(surface, { body: surface === 'mcp'
                ? { data: { cascadeRole: 'bridge' } } : surface === 'api' ? { cascadeRole: 'bridge' } : {} });
            assert.equal(res.status, 200, `${role} setup status`);
            assert.equal(res.body.success, true);
            const bridge = role === 'bridge';
            assert.deepEqual(f.installs.splice(0), [bridge
                ? ['setupXrayNode', { restartService: false, exitOnly: true }]
                : ['setupXrayNodeWithAgent', { restartService: true }]]);
            assert.deepEqual(f.probes.splice(0), bridge ? [] : [['GET', '/xray-health'], ['GET', '/info']]);
            assert.equal(f.writes.pop().status, bridge ? 'offline' : 'online');
            assert.deepEqual(f.reads.splice(0), [id]);
            if (bridge) {
                assert.equal(res.body.xray_status, undefined);
                assert.ok(res.body.logs.some(log => log.includes('Create a cascade link')));
            } else assert.equal(res.body.xray_status, 'online');
        }
    });
}

test('REST and MCP preserve restart options, setup errors, and Hysteria options', async t => {
    const f = await fixture(t);
    for (const surface of ['api', 'mcp']) {
        const send = (opts = {}) => f.send(surface, { body: surface === 'api' ? opts : { setupOptions: opts } });
        f.health = 'offline';
        const failedCheck = await send();
        assert.equal(failedCheck.status, surface === 'api' ? 502 : 200);
        assert.equal(failedCheck.body.success, false);
        if (surface === 'mcp') {
            assert.equal(failedCheck.isError, true);
            assert.equal(failedCheck.body.code, 502);
        }
        const deferred = await send({ restartService: false });
        assert.equal(deferred.status, 200);
        assert.equal(deferred.body.success, true);
        assert.match(deferred.body.warning, /service restart was not requested/);
        assert.deepEqual(f.installs.splice(0), [
            ['setupXrayNodeWithAgent', { restartService: true }], ['setupXrayNodeWithAgent', { restartService: false }],
        ]);
        assert.equal(f.probes.splice(0).length, 4);
        f.failure = 'fixture installer refused';
        const failedInstall = await send();
        assert.equal(failedInstall.status, surface === 'api' ? 500 : 200);
        assert.deepEqual(failedInstall.body, { success: false, error: f.failure, logs: ['install failed'] });
        assert.equal(f.writes.pop().status, 'error');
        assert.deepEqual(f.probes, []);
        f.failure = null;
        f.installs.length = 0;
        f.row.type = 'hysteria';
        const opts = { installHysteria: false, setupPortHopping: false, restartService: false };
        const hysteria = await send(opts);
        assert.deepEqual(hysteria.body, { success: true, logs: ['installed'] });
        assert.deepEqual(f.installs.splice(0), [['setupNode', opts]]);
        assert.equal(f.writes.pop().useTlsFiles, true);
        f.row.type = 'xray';
    }
});

test('Classic incident links refuse panel, REST and MCP before dispatch', async t => {
    const f = await fixture(t);
    f.linked = true;
    for (const surface of ['panel', 'api', 'mcp']) {
        const result = await f.send(surface);
        assert.equal(result.status, surface === 'mcp' ? 200 : 409);
        if (surface === 'mcp') assert.equal(result.isError, true);
        assert.equal(result.body.code, 'SETUP_IDENTITY_CLASSIC_LINKED');
    }
    assert.deepEqual([f.installs, f.probes, f.writes], [[], [], []]);
});

test('REST Setup checks cookie CSRF before observation, node lookup or installer dispatch', async t => {
    const f = await fixture(t);
    const cases = [
        [{ csrfToken: null }, 'CSRF_TOKEN_INVALID'],
        [{ csrfToken: 'z'.repeat(43) }, 'CSRF_TOKEN_INVALID'],
        [{ origin: 'http://cross-origin.invalid' }, 'CSRF_ORIGIN_INVALID'],
        [{ csrfToken: null, auth: 'fixture-mcp-only', withCookie: true }, 'CSRF_TOKEN_INVALID'],
    ];
    for (const [args, code] of cases) {
        const result = await f.send('api', args);
        assert.equal(result.status, 403);
        assert.equal(result.body.code, code);
    }
    assert.deepEqual([f.observations, f.reads, f.installs, f.probes, f.writes], [[], [], [], [], []]);
    assert.equal((await f.send('api')).body.success, true);
    assert.equal((await f.send('api', { auth: 'fixture-mcp-only', withCookie: true })).body.success, true);
    assert.deepEqual(f.observations, ['node-setup', 'node-setup']);
    assert.equal(f.installs.length, 2);
});

test('REST Setup preserves scoped explicit keys without CSRF, including with an ambient cookie', async t => {
    const f = await fixture(t);
    assert.equal((await f.send('api', { csrfToken: null, auth: 'fixture-mcp-only' })).status, 403);
    assert.equal((await f.send('api', { auth: 'fixture-invalid', withCookie: true })).status, 401);
    assert.deepEqual([f.observations, f.reads, f.installs], [[], [], []]);
    for (const args of [{}, { withCookie: true, keyHeader: 'x-api-key' }]) {
        const result = await f.send('api', { auth: 'fixture-node-writer', csrfToken: null, ...args });
        assert.equal(result.status, 200);
        assert.equal(result.body.success, true);
    }
    assert.equal(f.installs.length, 2);
});

test('REST and MCP Setup cannot enroll a new SSH identity', async t => {
    const f = await fixture(t);
    delete f.row.machineId;
    delete f.row.sshHostKeySha256;
    const approval = { identity: { trustOnFirstUse: true } };
    for (const [surface, options] of [
        ['api', { body: approval }],
        ['api', { body: approval, auth: 'fixture-node-writer', csrfToken: null }],
        ['mcp', { body: { setupOptions: approval } }],
    ]) {
        const result = await f.send(surface, options);
        assert.equal(result.status, surface === 'api' ? 409 : 200);
        if (surface === 'mcp') assert.equal(result.isError, true);
        assert.equal(result.body.code, 'SETUP_IDENTITY_APPROVAL_REQUIRED');
    }
    assert.deepEqual([f.installs, f.probes, f.writes], [[], [], []]);
});

test('REST and MCP keep auth, scope, node selection, and unsupported-node refusals', async t => {
    const f = await fixture(t);
    assert.equal((await f.send('api', { auth: null })).status, 401);
    assert.equal((await f.send('api', { auth: 'fixture-mcp-only' })).status, 403);
    assert.equal((await f.send('mcp', { auth: null })).status, 401);
    assert.equal((await f.send('mcp', { auth: 'fixture-no-scopes' })).status, 403);
    const deniedTool = await f.send('mcp', { auth: 'fixture-mcp-only' });
    assert.equal(deniedTool.isError, true);
    assert.equal(deniedTool.body, 'Missing scope: nodes:write');
    assert.deepEqual(f.reads, []);

    const other = 'b'.repeat(24);
    assert.equal((await f.send('api', { selected: other })).status, 404);
    assert.equal((await f.send('mcp', { selected: other })).body.code, 404);
    assert.deepEqual(f.reads, [other, other]);
    f.row.ssh = undefined;
    assert.equal((await f.send('api')).status, 400);
    assert.equal((await f.send('mcp')).body.error, 'SSH credentials not configured');
    f.row.type = 'virtual';
    assert.equal((await f.send('api')).body.error, 'SSH credentials not configured for this node');
    f.row.ssh = ssh;
    assert.equal((await f.send('api')).body.error, 'Virtual nodes have no remote server to set up');
    f.row.ssh = undefined;
    assert.equal((await f.send('mcp')).body.error, 'Virtual nodes have no remote server to set up');
    assert.deepEqual([f.installs, f.probes, f.writes], [[], [], []]);
});