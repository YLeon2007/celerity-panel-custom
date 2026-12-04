'use strict';

const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const net = require('node:net');
const test = require('node:test');
const { getSystemErrorMap } = require('node:util');
const { Client, Server } = require('ssh2');
const { probeUnreachableEndpoint: probe } = require('../rebuildUnreachableProbe');

const unknown = 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED';
const busy = 'REBUILD_UNREACHABLE_PROBE_BUSY';
const card = () => ({ type: 'xray', ip: '192.0.2.1', ssh: { port: 2222 } });
const secret = 'synthetic-sensitive-diagnostic';
const errnos = new Map([...getSystemErrorMap()].map(([errno, [name]]) => [name, errno]));
function connectError(code, extra) {
    return Object.assign(new Error(secret), {
        code, errno: errnos.get(code), syscall: 'connect', address: card().ip, port: card().ssh.port, ...extra,
    });
}
function refused(pending, code = unknown) {
    return assert.rejects(pending, error => {
        assert.equal(error.code, code);
        assert.equal(error.message, code);
        assert.equal(error.cause, undefined);
        assert.ok(!error.stack.includes(secret));
        return true;
    });
}

function connected(socket, { host: address, port }) {
    Object.defineProperties(socket, { remoteAddress: { value: address }, remotePort: { value: port } });
    socket.emit('connect');
}

function mockBoundary(t, dial, kex) {
    const sockets = [], attempts = [], sessions = [];
    t.mock.method(net.Socket.prototype, 'connect', function (options) {
        sockets.push(this);
        attempts.push(options);
        dial(this, options);
        return this;
    });
    t.mock.method(Client.prototype, 'connect', function (config) {
        sessions.push({ client: this, config });
        kex?.(this, config);
        return this;
    });
    return { sockets, attempts, sessions };
}

function completeKex(client, config) {
    assert.equal(config.hostVerifier(Buffer.from([1])), true);
    client.emit('handshake');
}

function closed(sockets) {
    assert.ok(sockets.length > 0);
    for (const socket of sockets) {
        assert.equal(socket.closed, true);
        // The scope must still absorb late error events without exposing them.
        socket.emit('error', new Error(secret));
    }
}

test('each call dials only the snapshotted SSH tuple and completes KEX without credentials', async t => {
    const node = card();
    const f = mockBoundary(t, (socket, options) => {
        node.ip = '192.0.2.20';
        node.ssh.port = 2022;
        connected(socket, options);
    }, completeKex);
    for (const field of ['username', 'password', 'privateKey']) {
        Object.defineProperty(node.ssh, field, { get() { assert.fail(`read ${field}`); } });
    }
    for (const field of ['domain', 'xray', 'status', 'lastError']) {
        Object.defineProperty(node, field, { get() { assert.fail(`read ${field}`); } });
    }
    assert.equal(await probe(node, { host: '198.51.100.1', port: 3322, lookup: assert.fail, sock: {} }), 'reachable');
    assert.equal(await probe(card()), 'reachable');
    assert.equal(f.attempts.length, 2);
    assert.notEqual(f.sockets[0], f.sockets[1]);
    assert.notEqual(f.sessions[0].client, f.sessions[1].client);
    for (const [i, { config }] of f.sessions.entries()) {
        assert.equal(f.attempts[i].host, '192.0.2.1');
        assert.equal(f.attempts[i].port, 2222);
        assert.equal(f.attempts[i].family, 4);
        assert.equal(f.attempts[i].autoSelectFamily, false);
        assert.equal(config.sock, f.sockets[i]);
        assert.equal(config.username, '');
        assert.equal(config.authHandler(), false);
        for (const field of ['password', 'privateKey', 'agent']) assert.equal(config[field], undefined);
    }
    closed(f.sockets);
});

test('only exact native connect-stage outage codes yield unreachable', async t => {
    let error;
    const f = mockBoundary(t, socket => queueMicrotask(() => socket.emit('error', error)));
    for (const code of ['EHOSTUNREACH', 'ENETUNREACH', 'ETIMEDOUT']) {
        error = connectError(code);
        assert.equal(await probe(card()), 'unreachable');
    }
    for (const code of ['ECONNREFUSED', 'ECONNRESET', 'ENETDOWN', 'EACCES', 'EADDRNOTAVAIL',
        'ENOTFOUND', 'EAI_AGAIN', 'SSH_ADMISSION_QUEUE_TIMEOUT', 'SSH_ADMISSION_TIMEOUT', 'ETIMEDOUT_EXTRA']) {
        error = connectError(code);
        await refused(probe(card()));
    }
    for (const extra of [{ syscall: 'read' }, { address: '192.0.2.20' }, { port: 22 },
        { errno: undefined }, { errno: errnos.get('ECONNREFUSED') }, { level: 'client-timeout' }]) {
        error = connectError('ETIMEDOUT', extra);
        await refused(probe(card()));
    }
    for (const generic of [new Error('connect ETIMEDOUT'), new AggregateError([connectError('ENETUNREACH')]),
        new DOMException('expired', 'TimeoutError'), { code: 'EHOSTUNREACH' }]) {
        error = generic;
        await refused(probe(card()));
    }
    assert.equal(f.sessions.length, 0);
    closed(f.sockets);
});

test('setup, wrong peer, prior close, SSH errors and incomplete KEX never mean offline', async t => {
    let dial = () => { throw connectError('ENETUNREACH'); };
    let kex;
    const f = mockBoundary(t, (...args) => dial(...args), (...args) => kex(...args));
    await refused(probe(card()));
    dial = socket => connected(socket, { host: '192.0.2.20', port: 2222 });
    await refused(probe(card()));
    dial = socket => { socket.destroy(); };
    await refused(probe(card()));
    // An already settled socket must not start even a late KEX.
    connected(f.sockets.at(-1), f.attempts.at(-1));
    assert.equal(f.sessions.length, 0);
    dial = connected;
    for (const error of [connectError('EHOSTUNREACH'), connectError('ETIMEDOUT', { level: 'client-authentication' }),
        connectError(3), connectError('SSH_HOST_KEY_MISMATCH'), connectError('REBUILD_XRAY_VERSION_UNKNOWN')]) {
        kex = (client, config) => {
            assert.equal(config.hostVerifier(Buffer.from([1])), true);
            client.emit('error', error);
            client.emit('handshake'); // Late success cannot supersede an error.
        };
        await refused(probe(card()));
    }
    kex = (_, config) => config.sock.emit('error', connectError('ENETUNREACH'));
    await refused(probe(card()));
    kex = (client, config) => {
        assert.equal(config.hostVerifier(Buffer.alloc(0)), false);
        client.emit('handshake');
    };
    await refused(probe(card()));
    kex = client => client.emit('end');
    await refused(probe(card()));
    closed(f.sockets);
});

test('ambiguous cards and bounds fail before dialing; only missing port defaults to 22', async t => {
    const f = mockBoundary(t, connected, completeKex);
    for (const ip of [null, '', 'node.example', '127.1', '127.0.0.1\n', 'http://127.0.0.1', '[::1]', 'fe80::1%lo',
        '/tmp/ssh.sock', '0.0.0.0', '0.1.2.3', '::0', '::ffff:0.0.0.0', '255.255.255.255', '224.0.0.1', 'ff01::a']) {
        await refused(probe({ ip }));
    }
    for (const ssh of [null, 'ssh', [], { port: null }, { port: '22' }, { port: 0 }, { port: 65536 }, { port: 22.5 }]) {
        await refused(probe({ ...card(), ssh }));
    }
    await refused(probe({ ...card(), type: 'virtual' }));
    await refused(probe({ get ip() { throw connectError('EHOSTUNREACH'); } }));
    for (const options of [null, 1, [], { timeoutMs: 0 }, { timeoutMs: '12' }, { timeoutMs: Infinity }, { timeoutMs: 30001 }]) {
        await refused(probe(card(), options));
    }
    assert.equal(f.attempts.length, 0);
    assert.equal(await probe({ ip: '0:0:0:0:0:0:0:1' }), 'reachable');
    assert.equal(f.attempts.length, 1);
    assert.equal(f.attempts[0].port, 22);
    assert.equal(f.attempts[0].family, 6);
});

test('dial and KEX deadlines and slot saturation refuse, close and free capacity', async t => {
    let dial = () => {};
    let kex = () => {};
    const f = mockBoundary(t, (...args) => dial(...args), (...args) => kex(...args));
    const stalled = Array.from({ length: 3 }, () => refused(probe(card(), { timeoutMs: 30 })));
    await refused(probe(card()), busy);
    assert.equal(f.attempts.length, 3);
    await Promise.all(stalled);
    closed(f.sockets);
    dial = connected;
    await refused(probe(card(), { timeoutMs: 30 }));
    assert.equal(f.sessions.length, 1);
    closed(f.sockets);
    kex = completeKex;
    assert.equal(await probe(card()), 'reachable');
});

test('a native closed local port refuses rather than confirming offline', async () => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await refused(probe({ ip: '127.0.0.1', ssh: { port } }, { timeoutMs: 1000 }));
});

test('real loopback SSH KEX closes the original peer before userauth or any channel', async t => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' } });
    let connections = 0, authService = 0, authentication = 0, sessions = 0, closedPeer;
    const server = new Server({ hostKeys: [privateKey], debug(message) {
        if (message.includes('Inbound: Received SERVICE_REQUEST (ssh-userauth)')) authService++;
    } }, peer => {
        connections++;
        // Forced close can race the peer's final KEX writes and emit EPIPE
        // before close. Wait for close itself, not events.once's error race.
        peer.on('error', () => {});
        closedPeer = new Promise(resolve => peer.once('close', resolve));
        peer.on('authentication', ctx => { authentication++; ctx.reject(); });
        peer.on('session', () => { sessions++; });
    });
    server.listen(0, '127.0.0.1');
    t.after(() => new Promise(resolve => server.close(resolve)));
    await once(server, 'listening');
    const node = { ip: '127.0.0.1', ssh: { port: server.address().port } };
    assert.equal(await probe(node, { timeoutMs: 1500 }), 'reachable');
    assert.ok(closedPeer);
    await closedPeer;
    assert.deepEqual({ connections, authService, authentication, sessions },
        { connections: 1, authService: 0, authentication: 0, sessions: 0 });
});
