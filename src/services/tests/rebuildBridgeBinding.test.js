'use strict';

const assert = require('node:assert/strict');
const { generateKeyPairSync, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { test } = require('node:test');
const { Client, Server, utils } = require('ssh2');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { observeVerifiedBridgeBinding } = require('../rebuildBridgeBinding');
const { createBridgeBindingTransport, createMainApplyTransport, profileSha256 } = require('../rebuildTransport');
const { makeLocks, withNodes } = require('../rebuildLocks');
Object.assign(process.env, { PANEL_DOMAIN: 'panel.invalid', ACME_EMAIL: 'fixture@panel.invalid',
    ENCRYPTION_KEY: 'fixture-only-encryption-key-do-not-use', SESSION_SECRET: 'fixture-session' });
const cryptoService = require('../cryptoService');
require('../sshPoolService').cleanupTimer.unref();

const nodeId = 'a'.repeat(24), machineId = 'b'.repeat(32);
const readMachine = '/usr/bin/head -c 34 /etc/machine-id';
const testContext = 'test.infograd.online';
const refused = { code: 'REBUILD_BRIDGE_BINDING_UNPROVED' };
const closeUnconfirmed = { code: 'REBUILD_BRIDGE_BINDING_CLOSE_UNCONFIRMED' };
const copy = row => BSON.deserialize(BSON.serialize(row));

function fixture(endpoint, sshHostKeySha256) {
    const card = { _id: new ObjectId(nodeId), ip: endpoint.ip, type: 'xray', active: true, cascadeRole: 'bridge',
        ssh: { port: endpoint.port, username: endpoint.username, password: cryptoService.encrypt('synthetic-fixture-password') } };
    let grants = [{ _id: randomUUID(), nodeId, targetProfile: 'xray-bridge', executionContext: testContext,
        endpoint, nodeIdentity: { machineId, sshHostKeySha256 }, ownerGeneration: randomUUID(),
        predecessorGeneration: randomUUID(), bootId: randomUUID(), proofId: randomUUID(), maintenanceId: randomUUID() }];
    const reads = [], lockReads = [];
    let lock;
    const store = {
        async insertOne(row) { assert.equal(lock, undefined); lock = row; return { acknowledged: true }; },
        async findOne(filter, options) {
            lockReads.push(options);
            assert.equal(filter._id, 'apply');
            return lock?.token === filter.token ? lock : null;
        },
        async deleteMany(filter) {
            if (lock?.token !== filter.token) return { acknowledged: true, deletedCount: 0 };
            lock = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const assertRead = options => {
        assert.equal(options.timeoutMS, 5000);
        assert.equal(options.readPreference, 'primary');
        assert.deepEqual(options.readConcern, { level: 'majority' });
        assert.ok(lock);
    };
    const collections = {
        hynodes: { async findOne(filter, options) {
            assertRead(options); assert.equal(filter._id.toHexString(), nodeId); reads.push('card'); return copy(card);
        } },
        topologyexecutionenrollments: { find(filter, options) {
            assertRead(options); assert.deepEqual(filter, { nodeId }); assert.equal(options.limit, 2);
            reads.push('enrollment'); return { async toArray() { return grants.map(copy); } };
        } },
    };
    const Node = { collection: { name: 'hynodes' }, db: { db: { collection(name) {
        assert.ok(collections[name]); return collections[name];
    } }, collection(name) { assert.equal(name, 'c3_rebuild_locks'); return store; } } };
    const locks = makeLocks(store);
    const observe = () => observeVerifiedBridgeBinding({ Node, nodeId });
    return { Node, card, reads, lockReads, get grants() { return grants; }, set grants(rows) { grants = rows; },
        observe, locks, run: () => locks.run(() => withNodes([nodeId], observe)),
        supersedeLock() { lock = { ...lock, token: randomUUID() }; } };
}

test('native BRIDGE enrollment and original stock Apply writer on real loopback SSH', { timeout: 20000 }, async t => {

    const previousDomain = process.env.PANEL_DOMAIN;
    process.env.PANEL_DOMAIN = testContext;
    t.after(() => {
        if (previousDomain === undefined) delete process.env.PANEL_DOMAIN;
        else process.env.PANEL_DOMAIN = previousDomain;
    });
    const hostKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'pem', type: 'pkcs1' });
    const sshHostKeySha256 = profileSha256(utils.parseKey(hostKey).getPublicSSH());
    const peers = [], clients = new Set();
    let onExec;
    const server = new Server({ hostKeys: [hostKey] }, connection => {
        clients.add(connection);
        const peer = { auth: [], commands: [], closed: new Promise(resolve => connection.once('close', resolve)) };
        peers.push(peer);
        connection.on('error', () => {});
        connection.on('close', () => clients.delete(connection));
        connection.on('authentication', ctx => {
            peer.auth.push(ctx.method);
            if (ctx.username === 'root' && ctx.method === 'password' && ctx.password === 'synthetic-fixture-password') ctx.accept();
            else ctx.reject(['password']);
        });
        connection.on('ready', () => connection.on('session', acceptSession => {
            acceptSession().on('exec', (accept, reject, { command }) => {
                peer.commands.push(command);
                if (command !== readMachine) return reject(); // No shell, writer, or fixture-side real command execution.
                const stdout = onExec?.(peer.commands.length) ?? `${machineId}\n`;
                const channel = accept();
                channel.exit(0);
                channel.end(stdout);
            });
        }));
    });
    t.after(async () => {
        for (const client of clients) client.end();
        await new Promise(resolve => server.close(resolve));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const make = () => fixture({ ip: '127.0.0.1', port: server.address().port, username: 'root' }, sshHostKeySha256);
    const last = () => peers.at(-1);

    await t.test('ordinary Apply transport authenticates the same pretrusted pin and machine', async () => {
        const f = make();
        await f.locks.run(verify => withNodes([nodeId], async () => {
            const stock = createMainApplyTransport(f.card, f.grants[0].nodeIdentity, verify);
            try { await stock.attest(); assert.equal(await stock.verifyMainConnection(), true); }
            finally { await stock.close(); }
        }));
        await last().closed;
        assert.deepEqual(last().commands, [readMachine]);
        assert.ok(last().auth.includes('password'));
    });
    await t.test('observer returns an opaque generation only after the original authenticated socket closes', async t => {
        const f = make(), count = peers.length;
        const connect = Client.prototype.connect;
        let localCloses = 0;
        t.mock.method(Client.prototype, 'connect', function (...args) {
            const result = connect.apply(this, args);
            this._sock.once('close', () => { localCloses++; });
            return result;
        });
        const result = await f.run();
        assert.equal(localCloses, 1);
        await last().closed;
        assert.deepEqual(Object.keys(result), ['generation']);
        assert.match(result.generation, /^[a-f0-9]{64}$/);
        assert.ok(Object.isFrozen(result));
        assert.equal(peers.length - count, 1);
        assert.deepEqual(last().commands, [readMachine, readMachine]);
        assert.ok(last().auth.includes('password'));
        assert.ok(f.reads.length > 4 && f.lockReads.length > 4);
        assert.ok(f.lockReads.every(options => options?.readConcern.level === 'majority'));
        // Same physical identity, new enrollment generation must invalidate a previous observation.
        f.grants[0].ownerGeneration = randomUUID();
        assert.notEqual((await f.run()).generation, result.generation);
    });
    const beforeConnect = [
        ['no enrollment, even with legacy card pins', f => { Object.assign(f.card, f.grants[0].nodeIdentity); f.grants = []; }],
        ['wrong node', f => { f.grants[0].nodeId = 'c'.repeat(24); }],
        ['wrong profile', f => { f.grants[0].targetProfile = 'xray-main'; }],
        ['wrong context', f => { f.grants[0].executionContext = 'lm1.infograd.online'; }],
        ['duplicate enrollment', f => { f.grants.push(f.grants[0]); }],
        ['wrong endpoint', f => { f.grants[0].endpoint.port++; }],
        ['wrong login', f => { f.grants[0].endpoint.username = 'nobody'; }],
        ['malformed key', f => { f.grants[0].nodeIdentity.sshHostKeySha256 = ''; }],
        ['absent machine ID', f => { delete f.grants[0].nodeIdentity.machineId; }],
        ['missing native proof', f => { delete f.grants[0].proofId; }],
        ['conflicting card alias', f => { f.card.ssh.hostKeySha256 = 'd'.repeat(64); }],
        ['relabeled card', f => { f.card.cascadeRole = 'relay'; }],
        ['custom config', f => { f.card.useCustomConfig = true; }],
    ];
    for (const [label, mutate] of beforeConnect) await t.test(`pre-dial refusal: ${label}`, async () => {
        const f = make(), count = peers.length;
        mutate(f);
        await assert.rejects(f.run(), refused);
        assert.equal(peers.length, count);
    });
    await t.test('pre-dial refusal: missing original singleton or node lock', async () => {
        const f = make(), count = peers.length;
        await assert.rejects(withNodes([nodeId], f.observe), refused);
        await assert.rejects(f.locks.run(f.observe), refused);
        await assert.rejects(f.locks.run(() => withNodes(['c'.repeat(24)], f.observe)), refused);
        assert.equal(peers.length, count);
    });
    await t.test('enrollment changed while awaiting a direct slot: no dial or credentials', async t => {
        const f = make(), count = peers.length;
        const SSH = require('../nodeSSH'), acquire = SSH._acquireDirectSlot;
        let entries = 0;
        t.mock.method(SSH, '_acquireDirectSlot', async function (...args) {
            await acquire.apply(this, args);
            entries++;
            f.grants[0].ownerGeneration = randomUUID();
        });
        await assert.rejects(f.run(), refused);
        assert.equal(entries, 1);
        assert.equal(peers.length, count);
    });
    await t.test('wrong raw host key never reaches authentication; no retry', async () => {
        const f = make(), count = peers.length;
        f.grants[0].nodeIdentity.sshHostKeySha256 = 'f'.repeat(64);
        await assert.rejects(f.run(), refused);
        await last().closed;
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().auth, []);
        assert.deepEqual(last().commands, []);
    });
    await t.test('failed pinned admission waits for the original local close event', async t => {
        const f = make(), count = peers.length;
        f.grants[0].nodeIdentity.sshHostKeySha256 = 'f'.repeat(64);
        const connect = Client.prototype.connect;
        let closeSeen = false;
        t.mock.method(Client.prototype, 'connect', function (...args) {
            const result = connect.apply(this, args);
            this._sock.once('close', () => { closeSeen = true; });
            return result;
        });
        await assert.rejects(f.run(), refused);
        assert.equal(closeSeen, true, 'refusal must follow the original socket close event');
        await last().closed;
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().auth, []);
        assert.deepEqual(last().commands, []);
    });
    await t.test('failed pinned admission with failed destroy refuses unconfirmed cleanup', async t => {
        const f = make(), count = peers.length;
        f.grants[0].nodeIdentity.sshHostKeySha256 = 'f'.repeat(64);
        const connect = Client.prototype.connect;
        let failures = 0;
        t.mock.method(Client.prototype, 'connect', function (...args) {
            const result = connect.apply(this, args), socket = this._sock, destroy = socket.destroy;
            t.mock.method(socket, 'destroy', function (...args) {
                if (++failures === 1) {
                    destroy.apply(this, args);
                    throw new Error('fixture destroy acknowledgement lost');
                }
                return destroy.apply(this, args);
            });
            return result;
        });
        await assert.rejects(f.run(), closeUnconfirmed);
        await last().closed;
        assert.ok(failures > 0);
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().auth, []);
        assert.deepEqual(last().commands, []);
    });
    await t.test('BRIDGE close failure is sticky across concurrent and later calls', async t => {
        const f = make(), count = peers.length;
        const bridge = createBridgeBindingTransport(f.card, f.grants[0].nodeIdentity, async () => true);
        assert.deepEqual(Object.keys(bridge).sort(), ['attest', 'close', 'verify']);
        await bridge.attest();
        assert.equal(await bridge.verify(), true);
        const end = Client.prototype.end;
        let requests = 0;
        t.mock.method(Client.prototype, 'end', function (...args) {
            requests++;
            end.apply(this, args);
            throw new Error('fixture close acknowledgement lost');
        });
        const first = bridge.close(), concurrent = bridge.close();
        let firstError;
        await Promise.all([
            assert.rejects(first, error => { firstError = error; return true; }),
            assert.rejects(concurrent),
        ]);
        await assert.rejects(bridge.close(), error => error === firstError);
        await assert.rejects(bridge.verify());
        await assert.rejects(bridge.attest());
        await last().closed;
        assert.equal(requests, 1);
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().commands, [readMachine, readMachine]);
    });
    await t.test('authenticated observation refuses if the original socket close is not witnessed', async t => {
        const f = make(), count = peers.length;
        const connect = Client.prototype.connect;
        let originalSocket, deliverClose;
        t.mock.method(Client.prototype, 'connect', function (...args) {
            const result = connect.apply(this, args);
            const socket = originalSocket = this._sock, emit = socket.emit;
            t.mock.method(socket, 'emit', function (event, ...args) {
                if (event === 'close') { deliverClose = () => emit.call(this, event, ...args); return true; }
                return emit.call(this, event, ...args);
            });
            return result;
        });
        try {
            await assert.rejects(f.run(), closeUnconfirmed);
            assert.equal(originalSocket?.destroyed, true);
            assert.equal(typeof deliverClose, 'function');
        } finally { deliverClose?.(); }
        await last().closed;
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().commands, [readMachine, readMachine]);
    });
    for (const [label, fault, cmds] of [
        ['machine mismatch at admission', () => 'e'.repeat(32), 1],
        ['machine mismatch after admission', (_f, n) => n === 2 ? 'e'.repeat(32) : undefined, 2],
        ['grant generation change after the first authenticated read', f => { f.grants[0].ownerGeneration = randomUUID(); }, 1],
        ['card credentials change on the second read', (f, n) => { if (n === 2) f.card.ssh.password = 'synthetic-new-value'; }, 2],
        ['original singleton superseded during SSH', f => f.supersedeLock(), 1],
    ]) await t.test(`same-socket refusal: ${label}`, async () => {
        const f = make(), count = peers.length;
        onExec = n => fault(f, n);
        try { await assert.rejects(f.run(), refused); }
        finally { onExec = undefined; }
        await last().closed;
        assert.equal(peers.length, count + 1);
        assert.deepEqual(last().commands, Array(cmds).fill(readMachine));
    });
});
