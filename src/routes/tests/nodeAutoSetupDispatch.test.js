'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const express = require('express');
const session = require('express-session');
const requireAuth = require('../../middleware/auth');
const Node = require('../../models/hyNodeModel');
const ApiKey = require('../../models/apiKeyModel');
const cache = require('../../services/cacheService');
const setup = require('../../services/nodeSetup');
const sync = require('../../services/syncService');
const identity = require('../../services/tests/helpers/setupIdentityFixture');
const { persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
const csrf = 'a'.repeat(43);

const id = 'a'.repeat(24);
const token = 'synthetic-agent-token-not-in-loaded-node';
const ssh = { password: 'synthetic-ssh-password' };

test.after(() => require('../../services/sshPoolService').closeAll());

async function fixture(t, { attest = false } = {}) {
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
    if (attest) {
        const { Client } = require('ssh2');
        const noDispatch = () => assert.fail('installer fixture cannot send SSH commands');
        t.mock.method(Client.prototype, 'connect', function (options) {
            this._protocol = { _kexinit: undefined, _queue: undefined, session: noDispatch, exec: noDispatch, channelData: noDispatch };
            this._chanMgr = { add: noDispatch, remove: noDispatch };
            queueMicrotask(() => identity.authenticate(this, options));
        });
        t.mock.method(Client.prototype, 'exec', function (command, callback) { assert.ok(identity.readMachine(command, callback)); });
        t.mock.method(Client.prototype, 'end', function () { this.emit('close'); });
        t.mock.method(Client.prototype, 'destroy', function () { this.end(); });
    }
    for (const method of ['setupXrayNode', 'setupXrayNodeWithAgent', 'setupNode']) {
        t.mock.method(setup, method, async (node, options) => {
            assert.equal(node, row);
            assert.equal(locks.get(id)?.owner, 'classic-portal-bridge');
            f.installs.push([method, options]);
            options.progress?.log?.('ssh-opening');
            if (attest) await require('../../services/nodeSetupIdentity').connectSetupSSH(node);
            options.progress?.log?.(`${token}\nignored`);
            await f.installGate;
            if (f.failure) return { success: false, error: f.failure, logs: ['install failed'] };
            options.progress?.log?.('ssh-ready');
            return { success: true, logs: ['installed'], useTlsFiles: true,
                ...(method === 'setupXrayNodeWithAgent' && { agentToken: token }) };
        });
    }
    t.mock.method(sync, '_agentRequest', async (target, method, path) => {
        f.probes.push([method, path]);
        assert.equal(target.xray.agentToken === token, true, 'probe needs the provisioned token');
        return { status: 200, data: path === '/xray-health' ? { xray_status: f.health } : {} };
    });

    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const app = express();
    app.use(express.json(), session({ secret: 'fixture-session-secret', resave: false, saveUninitialized: false }));
    app.post('/fixture/session', (req, res) => {
        Object.assign(req.session, { ...admin.session, panelCsrfToken: csrf });
        res.sendStatus(204);
    });
    app.post('/fixture/logout', (req, res) => req.session.destroy(() => res.sendStatus(204)));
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
    const send = (uri, body, headers = {}, { method = 'POST', onChunk } = {}) => new Promise((resolve, reject) => {
        const request = http.request({ socketPath, path: uri, method, agent: false, headers: {
            host: 'panel.local', 'content-type': 'application/json', ...headers,
        } }, response => {
            let text = '';
            response.setEncoding('utf8');
            response.on('data', chunk => { text += chunk; onChunk?.(text); });
            response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, text }));
        });
        request.setTimeout(3000, () => request.destroy(new Error('Setup fixture timed out')));
        request.on('error', reject);
        request.end(body === undefined ? undefined : JSON.stringify(body));
    });
    f.login = async () => {
        const login = await send('/fixture/session', {});
        assert.equal(login.status, 204);
        return login.headers['set-cookie'][0].split(';')[0];
    };
    const cookie = await f.login();
    f.read = (uri, headers, options) => send(uri, undefined, { cookie, ...headers }, { method: 'GET', ...options });
    f.logout = () => send('/fixture/logout', {}, { cookie });
    f.send = async (surface, { selected = id, body = {}, auth = 'session', csrfToken = csrf,
        withCookie = auth === 'session', origin = 'http://panel.local', keyHeader = 'authorization', journal } = {}) => {
        const headers = { origin };
        if (journal) Object.assign(headers, { 'x-rebuild-operation-journal': '1', 'x-rebuild-operation-id': journal });
        if (csrfToken) headers['x-csrf-token'] = csrfToken;
        if (withCookie) headers.cookie = cookie;
        if (auth && auth !== 'session') headers[keyHeader] = keyHeader === 'authorization' ? `Bearer ${auth}` : auth;
        let path = `/${surface}/nodes/${selected}/setup`;
        if (surface === 'mcp') {
            path = '/api/mcp';
            body = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'manage_node',
                arguments: { action: 'setup', id: selected, ...body } } };
        }
        const { status, headers: responseHeaders, text } = await send(path, body, headers);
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

test('journal opt-in strips raw Setup responses but preserves typed refusals and legacy behavior', async t => {
    const f = await fixture(t);
    const setupFailed = 'fixture-private raw installer error';
    f.failure = setupFailed;
    const legacy = await f.send('panel');
    assert.equal(legacy.status, 500);
    assert.equal(legacy.body.error, setupFailed);
    assert.deepEqual(legacy.body.logs, ['install failed']);
    // Privacy opt-in is independent of whether journal admission succeeds.
    const optedIn = await f.send('panel', { journal: 'unavailable' });
    assert.equal(optedIn.status, 500);
    assert.equal(optedIn.body.success, false);
    assert.equal(optedIn.body.logs, undefined);
    assert.notEqual(optedIn.body.error, setupFailed);
    const refused = await f.send('panel', { journal: 'unavailable', body: { unknown: true } });
    assert.equal(refused.body.code, 'SETUP_IDENTITY_INVALID');
    assert.equal(refused.body.logs, undefined);
    f.failure = null;
    f.health = 'unknown';
    const unverified = await f.send('panel', { journal: 'unavailable' });
    assert.equal(unverified.body.success, false);
    assert.equal(unverified.body.xray_verification, 'unavailable');
    assert.equal(unverified.body.logs, undefined);
});

function journalFixture(t) {
    const journal = persistence();
    const model = require('../../models/rebuildOperationModel');
    const native = model.db.db;
    const collection = native.collection.bind(native);
    t.mock.method(native, 'collection', name => name === 'rebuild_operations' ? journal.collection : collection(name));
    native.command = journal.db.command;
    t.after(() => { delete native.command; });
    return journal;
}

const frame = /^id: ([a-f0-9]{64})\nevent: setup-progress\ndata: (.+)\n\n$/;
const cardEvents = (operation, node = id) => `/panel/nodes/${node}/setup/${operation}/events`;

async function waitForOpening(journal, operation, installs) {
    const deadline = performance.now() + 2000;
    do {
        if (journal.rows.get(operation)?.setupLog[0]?.code === 'ssh-opening') return;
        await delay(10);
    } while (performance.now() < deadline);
    assert.fail(`Setup never published its opening log entry (installer=${installs.length}, observer=${Object.keys(installs[0]?.[1]?.progress ?? {}).join(',')}, recorded=${Object.keys(journal.rows.get(operation) ?? {}).join(',')}, inserts=${journal.commands.length}, updates=${journal.writes.length})`);
}

test('mounted card stream observes live and terminal snapshots on the original id without repeating Setup', async t => {
    const f = await fixture(t, { attest: true }), journal = journalFixture(t), operation = randomUUID();
    const path = cardEvents(operation);
    const gate = withResolversForTest();
    f.installGate = gate.promise;
    const setup = f.send('panel', { journal: operation });
    try {
        await waitForOpening(journal, operation, f.installs);
        const otherKind = randomUUID();
        const journalPath = path.replace(/\/events$/, '/journal');
        const snapshot = await f.read(journalPath);
        assert.equal(snapshot.status, 200);
        assert.match(snapshot.headers['cache-control'], /no-store/);
        assert.equal(JSON.parse(snapshot.text).operationId, operation);
        assert.equal(JSON.parse(snapshot.text).status, 'running');
        assert.equal((await f.read(journalPath, { cookie: await f.login() })).status, 404);
        assert.equal((await f.read(journalPath.replace(id, 'b'.repeat(24)))).status, 404);
        journal.rows.set(otherKind, { ...journal.rows.get(operation), _id: otherKind, kind: 'preview' });
        for (const [uri, headers] of [
            [path, { cookie: await f.login() }], [path, { cookie: '' }], [path, { authorization: 'Bearer fixture-key' }],
            [path, { origin: 'http://other.invalid' }], [cardEvents(operation, 'b'.repeat(24))],
            [cardEvents(operation.toUpperCase())], [cardEvents(randomUUID())], [cardEvents(otherKind)],
        ]) {
            const denied = await f.read(uri, headers);
            assert.equal(denied.status, 404);
            assert.doesNotMatch(denied.headers['content-type'] ?? '', /event-stream/);
        }
        const head = await f.read(path, {}, { method: 'HEAD' });
        assert.equal(head.status, 200);
        assert.equal(head.text, '');
        assert.equal(head.headers['content-type'], undefined);

        const initial = withResolversForTest();
        const stream = f.read(path, {}, { onChunk(text) { if (text.includes('\n\n')) initial.resolve(text); } });
        void stream.catch(initial.reject);
        const started = frame.exec(await initial.promise);
        assert.ok(started);
        assert.deepEqual(JSON.parse(started[2]).setupLog, journal.rows.get(operation).setupLog);
        assert.equal(JSON.parse(started[2]).status, 'running');
        gate.resolve();
        const accepted = await setup;
        assert.equal(accepted.body.success, true);
        assert.equal(accepted.body.logs, undefined);
        const completed = await stream;
        assert.match(completed.headers['content-type'], /^text\/event-stream\b/);
        assert.match(completed.headers['cache-control'], /no-store/);
        const terminal = frame.exec(completed.text.slice(started[0].length));
        assert.ok(terminal);
        assert.notEqual(terminal[1], started[1]);
        assert.doesNotMatch(completed.text, /ignored|private|passw|binding|agentToken/);
        const owner = journal.rows.get(operation).binding;
        assert.deepEqual(JSON.parse(terminal[2]), await journal.operations.get(operation, owner, { setupNodeId: id }));
        assert.equal(Object.hasOwn(await journal.operations.get(operation, owner), 'setupLog'), false);
        assert.equal(JSON.parse(terminal[2]).status, 'succeeded');
        assert.deepEqual(JSON.parse((await f.read(journalPath)).text), JSON.parse(terminal[2]));
        assert.equal((await f.read(path, { 'last-event-id': terminal[1] })).text, '');
        assert.equal((await f.read(path, { 'last-event-id': started[1] })).text, terminal[0]);
        assert.equal(f.installs.length, 1);
        assert.equal(journal.commands.length, 1);
    } finally { gate.resolve(); await setup; }
});

test('an open card stream rechecks the actual session store before delivering later progress', async t => {
    const f = await fixture(t, { attest: true }), journal = journalFixture(t), operation = randomUUID();
    const gate = withResolversForTest();
    f.installGate = gate.promise;
    const setup = f.send('panel', { journal: operation });
    try {
        await waitForOpening(journal, operation, f.installs);
        const initial = withResolversForTest();
        const stream = f.read(cardEvents(operation), {}, { onChunk(text) { if (text.includes('\n\n')) initial.resolve(text); } });
        void stream.catch(initial.reject);
        const started = await initial.promise;
        assert.ok(frame.test(started));
        assert.equal((await f.logout()).status, 204);
        gate.resolve();
        assert.equal((await setup).body.success, true);
        assert.equal((await stream).text, started);
        assert.equal((await f.read(cardEvents(operation))).status, 404);
        assert.equal(f.installs.length, 1);
    } finally { gate.resolve(); await setup; }
});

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