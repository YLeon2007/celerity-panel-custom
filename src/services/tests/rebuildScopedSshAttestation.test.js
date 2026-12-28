'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { Duplex } = require('node:stream');
const { Client, Server, utils } = require('ssh2');

// Keep credentials and log sinks local to the fixture. NodeSSH still sets
// up the host verifier, waits for ready, and owns every exec channel.
require.cache[require.resolve('../../utils/logger')] = { exports: { debug() {}, info() {}, warn() {}, error() {} } };
require.cache[require.resolve('../cryptoService')] = { exports: { decryptSafe: value => value } };
const NodeSSH = require('../nodeSSH');
const pool = require('../sshPoolService');
const { createBoundRelayTransport, createMainApplyTransport, createTransport } = require('../rebuildTransport');
const { createOperationTiming, withOperationTiming } = require('../rebuildOperationTiming');
test.after(() => pool.closeAll());

const nodeId = 'a'.repeat(24), machineId = 'b'.repeat(32);
const hostKey = Buffer.from('fixture host key');
const pin = createHash('sha256').update(hostKey).digest('hex');
const endpoint = { ip: '192.0.2.42', port: 22, username: 'test' };
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';
const refused = { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };

function fixture(t) {
    const dials = [];
    const pendingConnections = [];
    t.mock.method(Client.prototype, 'connect', function (config) {
        assert.deepEqual([config.host, config.port, config.username], Object.values(endpoint));
        assert.equal(config.password, 'fixture password');
        const { key, machine } = pendingConnections.shift();
        const connection = { client: this, commands: [], machine, input: [], onExec: null };
        dials.push(connection);
        const socket = this._sock = Object.assign(new EventEmitter(), {
            writable: true, destroyed: false,
            destroy: () => this.end(),
        });
        this.end = () => {
            if (socket.destroyed) return;
            socket.destroyed = true;
            this.emit('close');
        };
        this.exec = (command, done) => {
            connection.commands.push(command);
            const stream = Object.assign(new EventEmitter(), {
                stderr: new EventEmitter(), destroy() {},
                write(data, callback) {
                    connection.input.push(data);
                    callback?.();
                    return true;
                },
                end() { queueMicrotask(finish); },
            });
            const finish = () => {
                stream.emit('data', command === machineCommand ? `${connection.machine}\n` : 'observed\n');
                stream.stderr.emit('end');
                stream.emit('close', 0);
            };
            done(null, stream);
            if (connection.onExec) connection.onExec(command, finish);
            else if (command !== 'stdin probe') queueMicrotask(finish);
        };
        queueMicrotask(() => {
            if (config.hostVerifier(key)) this.emit('ready');
            else this.emit('error', new Error('host verification refused'));
        });
    });
    function open({ reuse = true, key = hostKey, machine = machineId, verify } = {}) {
        pendingConnections.push({ key, machine });
        const card = { _id: nodeId, ip: endpoint.ip, ssh: { port: endpoint.port, username: endpoint.username,
            password: 'fixture password' } };
        const transport = createTransport(card, NodeSSH, {
            mainApply: true, machineId, verify: async () => {}, verifyMainBinding: verify ?? (async () => true),
            sshOptions: { expectedHostKeySha256: pin, expectedEndpoint: endpoint }, reuseScopedAttestation: reuse,
        });
        t.after(() => transport.close());
        return transport;
    }
    t.mock.method(pool, 'getConnection', () => assert.fail('attested read consulted the SSH pool'));
    return { dials, open };
}

const observed = { code: 0, stdout: 'observed\n', stderr: '' };

test('concurrent scoped reads use one admitted socket and one measured machine-ID check per operation', async t => {
    const { dials, open } = fixture(t);
    let firstChecks = 0, secondChecks = 0;
    const first = open({ verify: async () => { firstChecks++; return true; } });
    const second = open({ verify: async () => { secondChecks++; return true; } });
    const firstTiming = createOperationTiming(), secondTiming = createOperationTiming();
    await Promise.all([[first, firstTiming], [second, secondTiming]].map(([transport, timing]) =>
        withOperationTiming({ timing }, async () => {
            await transport.attest();
            assert.deepEqual(await Promise.all([transport.observeOrdinaryScopedPath('read A'),
                transport.observeOrdinaryScopedPath('read B')]), [observed, observed]);
        })));
    assert.deepEqual([firstChecks, secondChecks], [6, 6]);
    assert.equal(dials.length, 2);
    assert.notEqual(dials[0].client._sock, dials[1].client._sock);
    for (const connection of dials) assert.deepEqual(connection.commands, [machineCommand, 'read A', 'read B']);
    for (const timing of [firstTiming, secondTiming]) assert.equal(
        timing.finish().find(event => event.metric === 'attest-machine' && event.nodeId === nodeId)?.count, 1);
});

test('connection loss and rotation refuse stale reads and fresh admission reattests', async t => {
    const { dials, open } = fixture(t);
    const original = open();
    await original.attest();
    assert.deepEqual(await original.observeOrdinaryScopedPath('first read'), observed);
    dials[0].client.end();
    await assert.rejects(() => original.observeOrdinaryScopedPath('stale read'), refused);
    assert.deepEqual(dials[0].commands, [machineCommand, 'first read']);

    const replacement = open();
    await replacement.attest();
    assert.deepEqual(await replacement.observeOrdinaryScopedPath('fresh read'), observed);
    NodeSSH.invalidateIdentityConnections(nodeId, pin);
    await assert.rejects(() => replacement.observeOrdinaryScopedPath('rotated read'), refused);
    assert.deepEqual(dials[1].commands, [machineCommand, 'fresh read']);

    const wrongMachine = open({ machine: 'c'.repeat(32) });
    await assert.rejects(() => wrongMachine.attest(), { code: 'REBUILD_L2TP_MACHINE_ID_MISMATCH' });
    await assert.rejects(() => wrongMachine.observeOrdinaryScopedPath('wrong machine read'), refused);
    assert.deepEqual(dials[2].commands, [machineCommand]);

    const wrongKey = open({ key: Buffer.from('rotated fixture key') });
    await assert.rejects(() => wrongKey.attest(), { code: 'REBUILD_L2TP_SSH_CONNECT_FAILED' });
    assert.deepEqual(dials[3].commands, []);
});

test('a stale channel reply and loss of authority at the stdin gate are refused', async t => {
    const { dials, open } = fixture(t);
    let verifies = 0, closed = false;
    const input = Buffer.alloc(65);
    const transport = open({ verify: async () => !closed && ++verifies !== 3 });
    await transport.attest();
    await assert.rejects(() => transport.observeOrdinaryScopedPath('stdin probe', input, 1000));
    assert.equal(verifies, 3);
    assert.deepEqual(dials[0].input, []);
    const dispatched = withResolversForTest();
    let finish;
    dials[0].onExec = (command, done) => {
        if (command === machineCommand) return done();
        finish = done;
        dispatched.resolve();
    };
    const rejecting = assert.rejects(() => transport.observeOrdinaryScopedPath('read in flight'));
    await dispatched.promise;
    closed = true;
    dials[0].client.end();
    finish();
    await rejecting;
    await assert.rejects(() => transport.observeOrdinaryScopedPath('late read'), refused);
    assert.deepEqual(dials[0].commands, [machineCommand, 'stdin probe', 'read in flight']);
});

test('a writable replacement socket on the same client cannot inherit attestation', async t => {
    const { dials, open } = fixture(t);
    const transport = open();
    await transport.attest();
    const { client, commands } = dials[0];
    client._sock = { writable: true, destroyed: false };
    await assert.rejects(() => transport.observeOrdinaryScopedPath('wrong socket read'), refused);
    assert.deepEqual(commands, [machineCommand]);
});

test('other transports retain machine-ID brackets', async t => {
    const { dials, open } = fixture(t);
    const transport = open({ reuse: false });
    await transport.attest();
    dials[0].machine = 'c'.repeat(32);
    await assert.rejects(() => transport.observeOrdinaryScopedPath('legacy read'), { code: 'REBUILD_L2TP_MACHINE_ID_MISMATCH' });
    assert.deepEqual(dials[0].commands, [machineCommand, machineCommand]);
});

test('ordinary and bound relay readers reuse an authenticated SSH2 connection through the stock factories', { timeout: 5000 }, async t => {
    const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'pem', type: 'pkcs1' });
    const digest = createHash('sha256').update(utils.parseKey(key).getPublicSSH()).digest('hex');
    const sessions = [];
    const server = new Server({ hostKeys: [key] }, connection => {
        const session = { logins: 0, commands: [] };
        sessions.push(session);
        connection.on('error', () => {});
        connection.on('authentication', ctx => {
            if (ctx.method === 'password' && ctx.username === endpoint.username && ctx.password === 'fixture password') {
                session.logins++;
                ctx.accept();
            } else ctx.reject(['password']);
        });
        connection.on('ready', () => connection.on('session', accept => {
            accept().on('exec', (acceptExec, _reject, { command }) => {
                session.commands.push(command);
                const channel = acceptExec();
                channel.write(command === machineCommand ? `${machineId}\n` : observed.stdout);
                channel.exit(0);
                channel.end();
            });
        }));
    });
    const connect = Client.prototype.connect;
    const closes = [];
    t.mock.method(Client.prototype, 'connect', function (config) {
        const socket = () => new Duplex({
            allowHalfOpen: false,
            read() {},
            write(bytes, _encoding, callback) {
                const data = Buffer.from(bytes);
                setImmediate(() => { if (!this.peer.destroyed) this.peer.push(data); callback(); });
            },
            final(callback) { if (!this.peer.destroyed) this.peer.push(null); callback(); },
            destroy(error, callback) { if (!this.peer.destroyed) this.peer.push(null); callback(error); },
        });
        const local = socket(), remote = socket();
        local.peer = remote;
        remote.peer = local;
        closes.push(once(remote, 'close'));
        t.after(() => { local.destroy(); remote.destroy(); });
        server.injectSocket(remote);
        return connect.call(this, { ...config, sock: local });
    });
    const card = { _id: nodeId, ip: endpoint.ip, ssh: { ...endpoint, password: 'fixture password' } };
    const identity = { machineId, sshHostKeySha256: digest };
    const verify = async () => true;
    const ordinary = createMainApplyTransport(card, identity, verify, true);
    const bound = createBoundRelayTransport(card, {
        binding: { nodeId, host: endpoint.ip, port: endpoint.port, username: endpoint.username, ...identity },
        merged: true,
    }, verify, undefined, verify, true, true);
    const readers = [ordinary, bound];
    try {
        await Promise.all(readers.map(async reader => {
            await reader.attest();
            assert.deepEqual(await Promise.all(['read 1', 'read 2'].map(command => reader.observeOrdinaryScopedPath(command))),
                [observed, observed]);
        }));
        assert.deepEqual(sessions, readers.map(() => ({ logins: 1, commands: [machineCommand, 'read 1', 'read 2'] })));
    } finally {
        await Promise.all(readers.map(reader => reader.close()));
        await Promise.all(closes);
    }
});
