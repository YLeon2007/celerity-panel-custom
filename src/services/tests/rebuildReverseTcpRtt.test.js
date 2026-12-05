'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID, generateKeyPairSync } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { performance } = require('node:perf_hooks');
const net = require('node:net');
const { Server, utils } = require('ssh2');
const { minimumSrtt, readReverseTcpRtt } = require('../rebuildReverseTcpRtt');
const { createReverseObserver, projectLinkHealth } = require('../rebuildReverseLinkHealth');
const cryptoService = require('../cryptoService');
const pool = require('../sshPoolService');

process.env.C3_REBUILD_ENABLED = 'true';
test.after(() => pool.closeAll());

const port = 43119;
const linkId = '1'.repeat(24), listener = '2'.repeat(24), dialer = '3'.repeat(24);
const uuid = randomUUID();
const password = randomUUID();
const storedPassword = cryptoService.encrypt(password);
const peerIp = '192.0.2.2';
const command = `ss -Htni state established "( sport = :${port} )"`;
const sample = `0 0 192.0.2.1:${port} 192.0.2.2:51111\n\t cubic rtt:25.123/4 minrtt:1\n`;
const positive = (path, established = true) => {
    const { searchParams } = new URL(path, 'http://localhost');
    return { status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
        version: 1, linkId, port, challenge: searchParams.get('challenge'), established,
    }) };
};

function fixture(readLatency, role = 'relay') {
    const node = { _id: listener, ip: '192.0.2.1', cascadeRole: role, active: true, type: 'xray',
        ssh: { port: 22, username: 'root', password: storedPassword, hostKeySha256: 'a'.repeat(64) },
        xray: { agentToken: 'fixture-token' } };
    let row = { _id: linkId, portalNode: listener, bridgeNode: dialer, name: 'reverse', mode: 'reverse',
        active: true, status: 'deployed', updatedAt: new Date(1), tunnelProtocol: 'vless', tunnelTransport: 'tcp',
        tunnelSecurity: 'reality', tunnelPort: port, tunnelUuid: uuid, latencyMs: 99,
        rebuildApplied: { mode: 'reverse', protocol: 'vless', listener, port, uuid } };
    const state = { node, peerIp, request: positive, writes: [], get row() { return row; }, set row(value) { row = value; } };
    const query = read => ({ select() { return this; }, sort() { return this; }, maxTimeMS() { return this; },
        limit() { return this; }, lean: async () => structuredClone(read()) });
    const Link = {
        find: () => query(() => [row]),
        findOne: () => query(() => row),
        async updateOne(filter, update, options) {
            assert.equal(filter._id, linkId);
            assert.equal(filter.portalNode, listener);
            assert.deepEqual(filter.updatedAt, row.updatedAt);
            assert.deepEqual(filter.$expr.$cond[1].$let.in.$and, [
                { $eq: [{ $size: '$$fields' }, 5] },
                { $setEquals: ['$$fields', { $literal: Object.entries(row.rebuildApplied).map(([k, v]) => ({ k, v })) }] },
            ]);
            assert.deepEqual(filter.rebuildReverseObservation, row.rebuildReverseObservation ?? { $exists: false });
            assert.equal(options.timestamps, false);
            assert.equal(options.runValidators, true);
            assert.deepEqual(Object.keys(update.$set), ['rebuildReverseObservation']);
            state.writes.push(update.$set.rebuildReverseObservation);
            if (filter.rebuildApplyEpoch?.$exists === false ? row.rebuildApplyEpoch !== undefined
                : filter.rebuildApplyEpoch !== row.rebuildApplyEpoch) return { acknowledged: true, matchedCount: 0 };
            row = { ...row, ...update.$set };
            return { acknowledged: true, matchedCount: 1 };
        },
    };
    const Node = { findOne(filter) {
        if (filter._id === dialer) return query(() => ({ ip: state.peerIp }));
        assert.equal(filter._id, listener);
        assert.deepEqual(filter.cascadeRole.$in, ['portal', 'relay']);
        return query(() => state.node);
    } };
    state.observer = createReverseObserver({ Link, Node, readLatency, request: async (receiver, path) => {
        assert.equal(receiver._id, listener);
        return state.request(path);
    } });
    return state;
}

for (const role of ['portal', 'relay']) test(`periodic ${role} observation publishes srtt only for fresh established proof`, async t => {
    let calls = 0;
    const f = fixture(async (node, tunnelPort, ip) => {
        calls++;
        assert.equal(node._id, listener);
        assert.equal(node.cascadeRole, role);
        assert.equal(tunnelPort, port);
        assert.equal(ip, peerIp);
        return 25.123;
    }, role);
    await f.observer.sweep();
    const proof = f.row.rebuildReverseObservation;
    assert.equal(proof.established, true);
    assert.equal(proof.latencyMs, 25.123);
    assert.equal(calls, 1);
    assert.equal(f.row.latencyMs, 99, 'top-level legacy field is untouched');
    const fresh = projectLinkHealth(f.row, true);
    assert.equal(fresh.status, 'online');
    assert.equal(fresh.latencyMs, 25.123);
    assert.equal(Object.hasOwn(fresh, 'rebuildReverseObservation'), false);
    for (const at of [+proof.observedAt - 1, +proof.observedAt + 90_000]) {
        const clock = t.mock.method(Date, 'now', () => at);
        const expired = projectLinkHealth(f.row, true);
        clock.mock.restore();
        assert.equal(expired.latencyMs, null);
        assert.equal(expired.status, 'deployed');
    }
    assert.equal(projectLinkHealth({ ...f.row, rebuildApplyEpoch: 'a'.repeat(32) }, true).latencyMs, null);
});

test('per-socket parser takes the smallest srtt, not rttvar or minrtt', () => {
    const many = Array.from({ length: 1000 }, (_, i) => sample.replace('25.123', String(1001 - i))).join('');
    const mapped = `0 0 [::ffff:192.0.2.1]:${port} [::ffff:192.0.2.2]:51112\n\t cubic rtt:0.124/0.003\n`;
    const ipv6 = `ESTAB 0 0 [2001:db8::1]:${port} [2001:db8::2]:51113 cubic rtt:0.125/0.002\n`;
    assert.equal(minimumSrtt(sample, port, peerIp), 25.123);
    assert.equal(minimumSrtt(many, port, peerIp), 2);
    assert.equal(minimumSrtt(many + mapped + ipv6, port, peerIp), 0.124);
    assert.equal(minimumSrtt(ipv6, port, '2001:db8::2'), 0.125);
});

test('empty, wrong local port, wrong state and unrelated diagnostics cannot yield a sample', () => {
    const adjacent = `0 0 192.0.2.1:14311 192.0.2.2:${port}\n\t cubic rtt:0.001/0\n`;
    const wrongStates = ['SYN-RECV', 'LISTEN', 'FIN-WAIT-1', 'TIME-WAIT'].map(state => ` ${state} ${sample}`).join('');
    const notSrtt = sample.replace('rtt:25.123/4', 'rtt:25.123/4ms');
    const wrongPeer = sample.replace(peerIp, '192.0.2.3').replace('25.123', '0.001');
    const orphan = '\t cubic rtt:0.002/0.003\n';
    for (const text of ['', adjacent, wrongStates, notSrtt, orphan, wrongPeer, sample.replace('rtt:25.123/4', 'rtt:0/0')]) {
        assert.equal(minimumSrtt(text, port, peerIp), null);
    }
    assert.equal(minimumSrtt(sample + adjacent + wrongStates + orphan + notSrtt + wrongPeer, port, peerIp), 25.123);
});

test('only a strictly valid applied reverse TCP tuple admits the agent and SSH probes', async () => {
    let calls = 0;
    const f = fixture(() => { calls++; return 5; });
    f.request = () => { calls++; throw Error('unexpected agent read'); };
    const original = f.row;
    for (const invalid of [0, 65536, 2.5, String(port), `${port}; true`, null, undefined]) {
        f.row = { ...original, tunnelPort: invalid, rebuildApplied: { ...original.rebuildApplied, port: invalid } };
        assert.equal(await f.observer.manual(linkId), false);
        assert.equal(await readReverseTcpRtt(f.node, invalid, peerIp), null);
    }
    for (const change of [{ tunnelTransport: 'kcp' }, { mode: 'forward' }, { status: 'pending' },
        { rebuildApplied: null }, { rebuildApplied: { ...original.rebuildApplied, listener: dialer } },
        { rebuildApplied: { ...original.rebuildApplied, port: port + 1 } }]) {
        f.row = { ...original, ...change };
        assert.equal(await f.observer.manual(linkId), false);
        assert.equal(projectLinkHealth(f.row, true).latencyMs, change.mode === 'forward' ? 99 : null);
    }
    assert.equal(calls, 0);
    assert.deepEqual(f.writes, []);
});

test('SSH failure or missing RTT does not change status; failed agent proof clears latency and skips SSH', async () => {
    let calls = 0, read = () => 9;
    const f = fixture(() => { calls++; return read(); });
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
    for (read of [() => null, async () => { throw Error('advisory failure'); }, () => Infinity]) {
        assert.equal(await f.observer.manual(linkId), true);
        assert.equal(f.row.rebuildReverseObservation.latencyMs, null);
        assert.equal(projectLinkHealth(f.row, true).status, 'online');
        assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    }
    f.request = path => positive(path, false);
    assert.equal(await f.observer.manual(linkId), false);
    assert.equal(calls, 4);
    assert.equal(f.row.rebuildReverseObservation.latencyMs, null);
    assert.equal(projectLinkHealth(f.row, true).status, 'deployed');
});

test('re-Apply during SSH rejects the old publication, even on the exact same port', { timeout: 2000 }, async () => {
    const entered = Promise.withResolvers(), release = Promise.withResolvers();
    const f = fixture(() => { entered.resolve(); return release.promise; });
    const work = f.observer.manual(linkId);
    await entered.promise;
    f.row = { ...f.row, rebuildApplyEpoch: 'd'.repeat(32) };
    release.resolve(24.25);
    assert.equal(await work, false);
    assert.equal(f.writes.length, 1);
    assert.equal(f.row.rebuildReverseObservation, undefined);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
});

test('receiver or SSH card changes during SSH cannot publish stale RTT', async () => {
    for (const [change, status] of [
        [node => { node.ip = '192.0.2.3'; }, 'deployed'],
        [node => { node.ssh.port = 2222; }, 'online'],
        [node => { node.ssh.hostKeySha256 = 'b'.repeat(64); }, 'online'],
        [node => { node.sshHostKeySha256 = 'b'.repeat(64); }, 'online'],
        [node => { delete node.ssh.hostKeySha256; }, 'online'],
    ]) {
        const f = fixture(() => {
            change(f.node);
            return 24.25;
        });
        assert.equal(await f.observer.manual(linkId), status === 'online');
        assert.equal(f.row.rebuildReverseObservation.latencyMs, null);
        assert.equal(projectLinkHealth(f.row, true).status, status);
    }
});

test('changing or losing the actual dialer discards only the advisory sample', async () => {
    const f = fixture((node, listenerPort, ip) => {
        assert.equal(node._id, listener);
        assert.equal(listenerPort, port);
        assert.equal(ip, peerIp);
        f.peerIp = '192.0.2.3';
        return 0.125;
    });
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    f.peerIp = undefined;
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).status, 'online');
});

test('native ss listener layout: IPv4 and mapped IPv4, two dialer sockets and an unrelated peer', async t => {
    for (const host of ['127.0.0.1', '::']) {
        const sockets = new Set();
        const server = net.createServer(socket => sockets.add(socket));
        t.after(() => { for (const socket of sockets) socket.destroy(); return new Promise(resolve => server.close(resolve)); });
        server.listen(0, host);
        await once(server, 'listening');
        const port = server.address().port;
        const sources = ['127.0.0.2', '127.0.0.2', '127.0.0.3'];
        for (const localAddress of sources) {
            const accepted = once(server, 'connection');
            const client = net.createConnection({ host: '127.0.0.1', port, localAddress });
            sockets.add(client);
            await Promise.all([accepted, once(client, 'connect')]);
        }
        const stdout = execFileSync('ss', ['-Htni', 'state', 'established', `( sport = :${port} )`], { encoding: 'utf8' });
        assert.equal((stdout.match(/rtt:/g) || []).length, 6, 'three native srtt and three minrtt leaves');
        assert.ok(host === '::' ? stdout.includes('::ffff:') : !stdout.includes('::ffff:'));
        const srtt = minimumSrtt(stdout, port, sources[0]);
        assert.ok(srtt > 0);
        assert.equal(minimumSrtt(stdout, port, '::ffff:7f00:2'), srtt);
        assert.ok(minimumSrtt(stdout, port, sources.at(-1)) > 0);
        assert.equal(minimumSrtt(stdout, port, '127.0.0.4'), null);
    }
});

test('stock periodic sweep and health route publish latencyMs through the real Mongoose schema', async t => {
    const express = require('express');
    const { Types: { ObjectId }, mongo: { BSON } } = require('mongoose');
    const applyProjection = require('mongoose/lib/helpers/projection/applyProjection');
    const { request } = require('./helpers/rebuildPanelRequest');
    const Link = require('../../models/cascadeLinkModel');
    const Node = require('../../models/hyNodeModel');
    const cascade = require('../cascadeService');
    const f = fixture();
    const row = { ...f.row, _id: new ObjectId(linkId), portalNode: new ObjectId(listener), bridgeNode: new ObjectId(dialer),
        rebuildApplied: { ...f.row.rebuildApplied, listener: new ObjectId(listener) } };
    const read = (doc, { projection } = {}) => applyProjection(BSON.deserialize(BSON.serialize(doc)),
        Object.values(projection ?? {}).includes(1) ? { _id: 1, ...projection } : projection);
    t.mock.method(Link.collection, 'find', () => ({ toArray: async () => [read(row)] }));
    t.mock.method(Link.collection, 'findOne', async (filter, options) => {
        assert.equal(String(filter._id), linkId);
        return read(row, options);
    });
    t.mock.method(Node.collection, 'findOne', async (filter, options) => {
        if (String(filter._id) === dialer) return read({ _id: new ObjectId(dialer), ip: peerIp }, options);
        assert.equal(String(filter._id), listener);
        assert.equal(options.projection.sshHostKeySha256, 1);
        assert.equal(options.projection['ssh.hostKeySha256'], 1);
        return read({ ...f.node, _id: new ObjectId(listener) }, options);
    });
    t.mock.method(Link.collection, 'updateOne', async (filter, { $set }) => {
        assert.equal(String(filter._id), linkId);
        if ($set.status === 'pending') return { acknowledged: true, modifiedCount: 0 }; // Not an unapplied draft.
        if ($set.status === 'deployed') { // Existing explicit-health cleanup of top-level legacy telemetry.
            assert.equal($set.latencyMs, null);
            assert.equal($set.lastHealthCheck, null);
        } else {
            assert.deepEqual(Object.keys($set), ['rebuildReverseObservation']);
        }
        Object.assign(row, BSON.deserialize(BSON.serialize($set)));
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    t.mock.method(require('../syncService'), 'readRebuildReverseObservation', async (_node, path) => positive(path));
    const ssh = t.mock.method(require('../nodeSSH').prototype, 'execObserverOnce', async function (cmd) {
        assert.equal(String(this.node._id), listener);
        assert.equal(this.node.cascadeRole, 'relay');
        assert.ok(this.node.ssh.password === storedPassword);
        assert.equal(cmd, command);
        return { code: 0, stdout: sample, stderr: '' };
    });
    await cascade.healthCheckRebuildReverse();
    assert.equal(ssh.mock.callCount(), 1);
    assert.equal(row.rebuildReverseObservation.latencyMs, 25.123);
    assert.equal(row.latencyMs, 99);
    assert.equal(row.status, 'deployed');

    const app = express();
    app.use('/cascade', require('../../routes/cascade'));
    const response = await request(app, `/cascade/links/${linkId}/health`, { method: 'GET', session: { authenticated: true } });
    assert.equal(response.status, 200);
    assert.equal(response.headers['cache-control'], 'no-store');
    const { healthy, status, latencyMs, ...rest } = JSON.parse(response.body);
    assert.deepEqual({ healthy, status, latencyMs }, { healthy: true, status: 'online', latencyMs: 25.123 });
    assert.deepEqual(Object.keys(rest).sort(), ['lastHealthCheck', 'observationExpiresAt']);
});

test('actual loopback SSH: stored pin, refusal before auth, and one deadline for the advisory RTT',
    { timeout: 22_000 }, async t => {
        const { privateKey: hostKey } = generateKeyPairSync('rsa', { modulusLength: 2048,
            privateKeyEncoding: { type: 'pkcs1', format: 'pem' } });
        const pin = createHash('sha256').update(utils.parseKey(hostKey).getPublicSSH()).digest('hex');
        let outcome;
        let auth = 0, passwordAuth = 0;
        let nativePort;
        const overflowClosed = Promise.withResolvers();
        const delayedExec = Promise.withResolvers(), lateClosed = Promise.withResolvers();
        const retryAuth = Promise.withResolvers();
        let rejectFirstAuth = true;
        const received = [], clients = new Set(), finished = [];
        const server = new Server({ hostKeys: [hostKey] }, client => {
            clients.add(client);
            client.on('error', () => {});
            finished.push(new Promise(resolve => client.once('close', () => { clients.delete(client); resolve(); })));
            client.on('authentication', ctx => {
                auth++;
                if (ctx.method !== 'password') return ctx.reject(['password']);
                passwordAuth++;
                if (ctx.password !== password) return ctx.reject(['password']);
                if (outcome === 'retry' && rejectFirstAuth) {
                    rejectFirstAuth = false;
                    retryAuth.resolve(() => ctx.reject());
                    return;
                }
                // Spend a real part of the same budget before ready.
                if (outcome === 'timeout') setTimeout(() => ctx.accept(), 1200);
                else ctx.accept();
            }).on('ready', () => client.on('session', accept => accept().on('exec', (acceptExec, _reject, info) => {
                received.push(info.command);
                if (outcome === 'timeout') return; // Do not acknowledge the exec request.
                if (outcome === 'late ack') {
                    delayedExec.resolve(() => {
                        const channel = acceptExec();
                        channel.once('close', lateClosed.resolve);
                        channel.resume();
                        channel.write(sample);
                    });
                    return;
                }
                const channel = acceptExec();
                if (outcome === 'overflow') {
                    channel.once('close', overflowClosed.resolve);
                    channel.resume(); // ssh2 emits server close after readable end.
                    channel.stderr.write(Buffer.alloc(1024 * 1024 + 1));
                    return; // Only the probe's output cap can close this channel promptly.
                }
                if (outcome === 'native') {
                    assert.equal(info.command, `ss -Htni state established "( sport = :${nativePort} )"`);
                    channel.write(execFileSync('ss', ['-Htni', 'state', 'established', `( sport = :${nativePort} )`]));
                    channel.exit(0);
                    return channel.end();
                }
                if (outcome !== 'empty') channel.write(sample);
                channel.exit(outcome === 'nonzero' ? 3 : 0);
                channel.end();
            })));
        });
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        t.after(() => { for (const client of clients) client.end(); return new Promise(resolve => server.close(resolve)); });
        const pooled = t.mock.method(pool, 'getConnection', async () => assert.fail('unexpected pool use'));
        for (const [kind, top, nested, expected, dial, exec] of [
            ['mismatch', '0'.repeat(64), undefined, null, 1, 0],
            ['malformed nested pin', undefined, 'not-a-pin', null, 0, 0],
            ['conflicting aliases', pin, '0'.repeat(64), null, 0, 0],
            ['malformed pin', 'not-a-pin', undefined, null, 0, 0],
            ['top-level pin', pin, undefined, 25.123, 1, 1],
            ['nested pin', undefined, pin, 25.123, 1, 1],
            ['empty', pin, undefined, null, 1, 1],
            ['nonzero', pin, undefined, null, 1, 1],
            ['timeout', pin, undefined, null, 1, 1],
        ]) {
            await t.test(kind, async () => {
                outcome = kind;
                const f = fixture(readReverseTcpRtt);
                f.node.ip = '127.0.0.1';
                f.node.ssh.port = server.address().port;
                f.node.sshHostKeySha256 = top;
                f.node.ssh.hostKeySha256 = nested;
                const before = { connections: finished.length, commands: received.length, auth, passwordAuth };
                const start = performance.now();
                assert.equal(await f.observer.manual(linkId), true);
                const elapsed = performance.now() - start;
                if (kind === 'timeout') assert.ok(elapsed >= 4700 && elapsed < 5700, `combined deadline: ${elapsed} ms`);
                if (finished.length > before.connections) await finished.at(-1);
                assert.equal(finished.length - before.connections, dial, 'fresh connections');
                assert.equal(auth - before.auth, exec ? 2 : 0, 'authentication requests');
                assert.equal(passwordAuth - before.passwordAuth, exec, 'password requests');
                assert.deepEqual(received.slice(before.commands), Array(exec).fill(command));
                const health = projectLinkHealth(f.row, true);
                assert.equal(health.status, 'online');
                assert.equal(health.latencyMs, expected);
            });
        }
        assert.equal(pooled.mock.callCount(), 0);
        pooled.mock.restore();
        const Settings = require('../../models/settingsModel');
        const settings = t.mock.method(Settings, 'findById', async id => {
            assert.equal(id, 'settings');
            return null;
        });
        const createSettings = t.mock.method(Settings, 'create', async () => assert.fail('RTT made a settings write'));
        const previouslyLoaded = pool.settingsLoaded;
        pool.settingsLoaded = false;
        try {
            outcome = 'no pin';
            const f = fixture(readReverseTcpRtt);
            delete f.node.ssh.hostKeySha256;
            f.node.ip = '127.0.0.1';
            f.node.ssh.port = server.address().port;
            const before = { connections: finished.length, commands: received.length };
            for (let i = 0; i < 2; i++) {
                assert.equal(await f.observer.manual(linkId), true);
                assert.equal(projectLinkHealth(f.row, true).latencyMs, 25.123);
            }
            assert.equal(settings.mock.callCount(), 2, 'a missing row stays uninitialized for ordinary management');
            assert.equal(pool.settingsLoaded, false);
            assert.equal(createSettings.mock.callCount(), 0);
            assert.equal(finished.length - before.connections, 1, 'uses one ordinary pool connection');
            assert.deepEqual(received.slice(before.commands), [command, command]);
            assert.equal(await readReverseTcpRtt({ ...f.node, ssh: { ...f.node.ssh, port: 1 } }, port, peerIp), null);
            assert.equal(received.length - before.commands, 2, 'old pooled endpoint cannot run the command');
            outcome = 'no pin';
            const simultaneous = received.length;
            assert.deepEqual(await Promise.all([
                readReverseTcpRtt(f.node, port, peerIp), readReverseTcpRtt(f.node, port, peerIp),
            ]), [25.123, 25.123], 'simultaneous links on the same listener each reach the shared SSH transport');
            assert.deepEqual(received.slice(simultaneous), [command, command]);
            outcome = 'overflow';
            const overflowing = performance.now();
            assert.equal(await readReverseTcpRtt(f.node, port, peerIp), null);
            await overflowClosed.promise;
            assert.ok(performance.now() - overflowing < 4200, 'cap closed the channel before its deadline');
            outcome = 'no pin';
            assert.equal(await readReverseTcpRtt(f.node, port, peerIp), 25.123, 'overflow closed only the probe channel');

            const carrier = net.createServer();
            carrier.listen(0, '127.0.0.1');
            await once(carrier, 'listening');
            nativePort = carrier.address().port;
            const peer = net.createConnection({ host: '127.0.0.1', port: nativePort, localAddress: '127.0.0.2' });
            try {
                await once(peer, 'connect');
                outcome = 'native';
                assert.ok(await readReverseTcpRtt(f.node, nativePort, '127.0.0.2') > 0, 'real pool SSH + kernel TCP_INFO');
                assert.equal(await readReverseTcpRtt(f.node, nativePort, '127.0.0.3'), null);
            } finally {
                peer.destroy();
                await new Promise(resolve => carrier.close(resolve));
            }
            assert.equal(finished.length - before.connections, 1);

            outcome = 'late ack';
            const commandCount = received.length;
            const started = performance.now();
            const probe = readReverseTcpRtt(f.node, port, peerIp);
            const reply = await delayedExec.promise;
            assert.equal(await probe, null);
            assert.ok(performance.now() - started < 5700);
            assert.equal(await readReverseTcpRtt(f.node, port, peerIp), null);
            assert.equal(received.length, commandCount + 1, 'never queue behind an unacknowledged exec');
            reply();
            await lateClosed.promise;
            outcome = 'no pin';
            assert.equal(await readReverseTcpRtt(f.node, port, peerIp), 25.123, 'late channel disposal permits a fresh probe');
            assert.equal(finished.length - before.connections, 1);

            pool.removeConnection(listener);
            outcome = 'retry';
            const retries = finished.length;
            const first = readReverseTcpRtt(f.node, port, peerIp);
            const rejectAuth = await retryAuth.promise;
            pool.settingsLoaded = true; // Model ordinary startup settings having loaded.
            const management = pool.getConnection(f.node);
            // With the observer first, an ordinary borrower must still get
            // the stock authentication retry, not the observer wait policy.
            rejectAuth();
            assert.ok((await management)._sock.writable);
            assert.equal(await first, 25.123);
            assert.equal(finished.length - retries, 2, 'one ordinary retry');
        } finally {
            pool.removeConnection(listener);
            pool.settingsLoaded = previouslyLoaded;
        }
    });

test('forward health continues to use TCP handshake latency to the bridge', async t => {
    const cascade = require('../cascadeService');
    const Link = require('../../models/cascadeLinkModel');
    const Node = require('../../models/hyNodeModel');
    const f = fixture();
    const forward = { ...f.row, mode: 'forward' };
    const server = net.createServer(socket => socket.end());
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => server.close(resolve)));
    forward.tunnelPort = server.address().port;
    t.mock.method(Node, 'findById', async id => { assert.equal(id, dialer); return { ip: '127.0.0.1' }; });
    const measure = t.mock.method(cascade, '_measureTcpLatency');
    const update = t.mock.method(Link, 'updateOne', async () => ({ acknowledged: true, matchedCount: 1 }));
    t.mock.method(require('../webhookService'), 'emit', () => {});
    assert.equal(await cascade.healthCheckLink(forward), true);
    assert.deepEqual(measure.mock.calls.map(call => call.arguments), Array(2).fill(['127.0.0.1', forward.tunnelPort]));
    const [, { $set }] = update.mock.calls[0].arguments;
    assert.equal($set.status, 'online');
    assert.ok(Number.isInteger($set.latencyMs) && $set.latencyMs >= 0);
    assert.equal(projectLinkHealth({ ...forward, ...$set }, true).latencyMs, $set.latencyMs);
});
