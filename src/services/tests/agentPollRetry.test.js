'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { test } = require('node:test');
const sync = require('../syncService');
const logger = require('../../utils/logger');
const HyNode = require('../../models/hyNodeModel');
const cache = require('../cacheService');

const TOKEN = 'fixture-secret-not-for-logs';
const node = (port, overrides) => ({ _id: 'fixture-a', name: 'fixture', type: 'xray', status: 'offline',
    ip: '127.0.0.1', xray: { agentToken: TOKEN, agentTls: false, agentPort: port, ...overrides } });

async function server(t, listener, tls) {
    const instance = (tls ? https.createServer(tls, listener) : http.createServer(listener)).listen(0, '127.0.0.1');
    await once(instance, 'listening');
    t.after(() => new Promise(resolve => { instance.close(resolve); instance.closeAllConnections(); }));
    return instance.address().port;
}

async function unusedPort() {
    const socket = net.createServer().listen(0, '127.0.0.1');
    await once(socket, 'listening');
    const { port } = socket.address();
    await new Promise(resolve => socket.close(resolve));
    return port;
}

function countDials(t, port, firstAlternate) {
    const original = net.Socket.prototype.connect;
    const sockets = [];
    t.mock.method(net.Socket.prototype, 'connect', function (...args) {
        const options = Array.isArray(args[0]) ? args[0][0] : args[0];
        if (options?.port === port || Number(options?.port) === port) {
            sockets.push(this);
            if (firstAlternate && sockets.length === 1) options.port = firstAlternate;
        }
        return original.apply(this, args);
    });
    return sockets;
}

function body(res) {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ users: {}, node: { tx: 0, rx: 0 } }));
}

for (const path of ['/stats', '/online']) test(`${path}: retries one refused connection on a fresh socket`, async t => {
    const delivered = [];
    const port = await server(t, (req, res) => { delivered.push([req.method, req.url, req.headers.authorization]); body(res); });
    const sockets = countDials(t, port, await unusedPort());
    const reply = await sync._agentRequest(node(port), 'GET', path);
    assert.equal(reply.status, 200);
    assert.deepEqual(delivered, [['GET', path, `Bearer ${TOKEN}`]]);
    assert.equal(sockets.length, 2);
    assert.notEqual(sockets[0], sockets[1]);
});

test('TLS handshake failure retries once; no HTTP handler received credentials', async t => {
    let requests = 0;
    const port = await server(t, (_req, res) => { requests++; body(res); });
    const sockets = countDials(t, port);
    await assert.rejects(sync._agentRequest(node(port, { agentTls: true }), 'GET', '/stats'),
        { code: 'ERR_SSL_WRONG_VERSION_NUMBER' });
    assert.equal(sockets.length, 2);
    assert.equal(requests, 0);
});

test('HTTPS success sends the authenticated request exactly once after handshake', async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-poll-tls-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-noenc', '-days', '1', '-subj', '/CN=fixture', '-keyout', 'key.pem', '-out', 'cert.pem'], { cwd: dir, stdio: 'ignore' });
    const delivered = [];
    const port = await server(t, (req, res) => { delivered.push(req.headers.authorization); body(res); },
        { key: fs.readFileSync(path.join(dir, 'key.pem')), cert: fs.readFileSync(path.join(dir, 'cert.pem')) });
    assert.equal((await sync._agentRequest(node(port, { agentTls: true }), 'GET', '/stats')).status, 200);
    assert.deepEqual(delivered, [`Bearer ${TOKEN}`]);
});

test('post-dispatch reset, partial body and HTTP error never replay resetting stats', async t => {
    const delivered = [];
    const port = await server(t, (req, res) => {
        delivered.push(req.url);
        if (delivered.length === 1) return req.socket.destroy();
        if (delivered.length === 2) {
            res.writeHead(200, { 'Content-Length': 32 });
            res.write('{}', () => req.socket.destroy());
            return;
        }
        res.writeHead(503).end(TOKEN);
    });
    const sockets = countDials(t, port);
    for (let i = 1; i <= 3; ++i) {
        await assert.rejects(sync._agentRequest(node(port), 'GET', '/stats'));
        assert.equal(sockets.length, i);
        assert.equal(delivered.length, i);
    }
});

test('unrelated agent GET keeps its original single-attempt semantics', async t => {
    const port = await unusedPort();
    const sockets = countDials(t, port);
    await assert.rejects(sync._agentRequest(node(port), 'GET', '/info'), { code: 'ECONNREFUSED' });
    assert.equal(sockets.length, 1);
});

test('terminal stats failures log safe codes and escalate per node; success resets the streak', async t => {
    const good = await server(t, (_req, res) => body(res));
    const bad = await unusedPort();
    const log = [];
    for (const level of ['warn', 'error']) t.mock.method(logger, level, message => log.push([level, message]));
    const a = node(bad);
    const b = { ...node(bad), _id: 'fixture-b' };
    for (const n of [a, b, a, a]) await sync.collectXrayTrafficStats(n);
    await sync.collectXrayTrafficStats(node(good));
    await sync.collectXrayTrafficStats(a);
    assert.deepEqual(log.map(([level]) => level), ['warn', 'warn', 'warn', 'error', 'warn']);
    assert.equal(log.every(([, text]) => text.includes('ECONNREFUSED') && !text.includes(TOKEN)), true);
});

test('online failures are counted once per poll; a stats success does not mask them', async t => {
    let onlineFails = true;
    const p = await server(t, (req, res) => req.url === '/online' && onlineFails ? req.socket.destroy() : body(res));
    const n = { ...node(p), _id: 'online-fixture', status: 'online' };
    t.mock.method(HyNode, 'find', () => Object.assign(Promise.resolve([n]), {
        select: () => ({ lean: async () => [n] }),
    }));
    t.mock.method(cache, 'setXrayOnlineUsers', async () => {});
    t.mock.method(HyNode, 'updateOne', async () => ({ matchedCount: 1 }));
    const log = [];
    for (const level of ['warn', 'error']) t.mock.method(logger, level, text => log.push([level, text]));
    await sync.collectXrayTrafficStats(n);
    await sync.collectXrayAgentOnlineStates();
    await sync.collectXrayTrafficStats(n);
    onlineFails = false;
    await sync.collectXrayAgentOnlineStates();
    onlineFails = true;
    await sync.collectXrayTrafficStats(n);
    assert.deepEqual(log.filter(([, text]) => text.includes('/online')).map(([level]) => level), ['warn', 'warn', 'error', 'warn']);
    assert.ok(log.filter(([, text]) => text.includes('/online')).every(([, text]) => text.includes('ECONNRESET')));
});
