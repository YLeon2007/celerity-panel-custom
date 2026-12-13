'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID, generateKeyPairSync } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: pause, setImmediate: flush } = require('node:timers/promises');
const { Client, Server, utils } = require('ssh2');
const { performance } = require('node:perf_hooks');
const net = require('node:net');
const { minimumSrtt, readReverseTcpRtt, readReverseTcpRttSample } = require('../rebuildReverseTcpRtt');
const { createReverseObserver, projectLinkHealth, reverseSample } = require('../rebuildReverseLinkHealth');
const cryptoService = require('../cryptoService');
const pool = require('../sshPoolService');
const NodeSSH = require('../nodeSSH');
const logger = require('../../utils/logger');

process.env.C3_REBUILD_ENABLED = 'true';
test.after(() => pool.closeAll());

const port = 43119;
const linkId = '1'.repeat(24), listener = '2'.repeat(24), dialer = '3'.repeat(24);
const uuid = randomUUID();
const password = randomUUID();
const storedPassword = cryptoService.encrypt(password);
const peerIp = '192.0.2.2';
const command = 'ss -Htni state established';
const sample = `0 0 192.0.2.1:${port} 192.0.2.2:51111\n\t cubic rtt:25.123/4 minrtt:1\n`;
const positive = (path, established = true) => {
    const { searchParams } = new URL(path, 'http://localhost');
    return { status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
        version: 1, linkId, port, challenge: searchParams.get('challenge'), established,
    }) };
};

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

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
        async validate(update, paths) {
            assert.deepEqual(paths, ['rebuildReverseObservation']);
            assert.deepEqual(Object.keys(update), paths);
        },
        collection: {
            async findOne(filter, options) {
                assert.deepEqual(filter, { _id: linkId });
                assert.deepEqual(options.projection, { rebuildApplied: 1, rebuildReverseObservation: 1 });
                return structuredClone({ rebuildApplied: row.rebuildApplied,
                    ...(Object.hasOwn(row, 'rebuildReverseObservation') && { rebuildReverseObservation: row.rebuildReverseObservation }) });
            },
            async updateOne(filter, update, options) {
                assert.equal(filter._id, linkId);
                assert.equal(filter.portalNode, listener);
                assert.deepEqual(filter.updatedAt, row.updatedAt);
                assert.deepEqual(Object.entries(filter.rebuildApplied), Object.entries(row.rebuildApplied));
                assert.deepEqual(filter['rebuildApplied.0'], { $exists: false });
                assert.equal(filter.$expr, undefined);
                assert.deepEqual(filter.rebuildReverseObservation, row.rebuildReverseObservation ?? { $exists: false });
                assert.deepEqual(Object.keys(options), ['maxTimeMS']);
                assert.ok(options.maxTimeMS > 0);
                assert.deepEqual(Object.keys(update.$set), ['rebuildReverseObservation']);
                state.writes.push(update.$set.rebuildReverseObservation);
                if (filter.rebuildApplyEpoch?.$exists === false ? row.rebuildApplyEpoch !== undefined
                    : filter.rebuildApplyEpoch !== row.rebuildApplyEpoch) return { acknowledged: true, matchedCount: 0 };
                if (filter.ipVersion?.$exists === false ? row.ipVersion !== undefined
                    : filter.ipVersion !== row.ipVersion) return { acknowledged: true, matchedCount: 0 };
                row = { ...row, ...update.$set };
                return { acknowledged: true, matchedCount: 1 };
            },
        },
    };
    const Node = { findOne(filter) {
        if (filter._id === dialer) return query(() => ({ ip: state.peerIp, ipv6: state.peerIpv6 }));
        assert.equal(filter._id, listener);
        assert.deepEqual(filter.cascadeRole.$in, ['portal', 'relay']);
        return query(() => state.node);
    } };
    state.observer = createReverseObserver({ Link, Node, readLatency: readLatency && (async (...args) => {
        const value = await readLatency(...args);
        return typeof value === 'number' ? { latencyMs: value, latencyObservedAt: new Date(Date.now()) } : value;
    }), request: async (receiver, path) => {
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
    await flush(); // Finish the already-admitted, in-memory-only advisory read.
    const proof = f.row.rebuildReverseObservation;
    assert.equal(proof.established, true);
    assert.equal(proof.latencyMs, null, 'cron publishes its one legacy proof before SSH');
    assert.equal(f.writes.length, 1);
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

test('reverse IPv6 proof and RTT are scoped to the selected address family', async () => {
    const reads = [];
    const f = fixture((node, tunnelPort, peer, local) => { reads.push([node.ip, tunnelPort, peer, local]); return 7; });
    assert.equal(await f.observer.manual(linkId), true);
    const v4 = f.row;
    reads.length = 0;
    f.row = { ...f.row, ipVersion: 6 };
    assert.equal(projectLinkHealth(f.row, true).status, 'deployed', 'old positive proof is stale');
    assert.equal(await f.observer.manual(linkId), false, 'IPv6 requires a versioned Apply');
    f.row.rebuildApplyEpoch = 'a'.repeat(32);
    assert.equal(await f.observer.manual(linkId), false, 'the receiver must have a selected IPv6');
    assert.deepEqual(reads, []);
    f.node.ipv6 = '2001:db8::1';
    f.peerIpv6 = '2001:db8::2';
    assert.equal(await f.observer.manual(linkId), true);
    assert.deepEqual(reads, [[f.node.ip, port, f.peerIpv6, f.node.ipv6]]);
    assert.equal(projectLinkHealth({ ...f.row, ipVersion: 4 }, true).status, 'deployed');
    assert.equal(projectLinkHealth({ ...v4, ipVersion: 4 }, true).status, 'online', 'explicit IPv4 preserves legacy proof identity');
    const applied = f.row;
    f.request = path => {
        f.row = { ...f.row, ipVersion: 4 };
        return positive(path);
    };
    assert.equal(await f.observer.manual(linkId), false, 'CAS must reject a family change during the agent sample');
    assert.equal(f.row.rebuildReverseObservation, applied.rebuildReverseObservation);
});

test('IPv6 SRTT requires both socket addresses, even with the same port and peer', () => {
    const expected = '2001:db8::1', peer = '2001:db8::2';
    const other = `0 0 [2001:db8::9]:${port} [${peer}]:51113 cubic rtt:0.1/0.02\n`;
    const right = other.replace('::9', '::1').replace('0.1/', '10.5/');
    assert.equal(minimumSrtt(other, port, peer, expected), null);
    assert.equal(minimumSrtt(other + right, port, peer, expected), 10.5);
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

test('a skipped RTT cycle retains the original timestamp through three minutes without extending health', async t => {
    const start = 1_800_000_000_000;
    let now = start;
    t.mock.method(Date, 'now', () => now);
    let calls = 0, read = () => 9;
    const f = fixture(() => { calls++; return read(); });
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
    now += 91_000;
    assert.equal(projectLinkHealth(f.row, true).status, 'deployed', 'retained RTT does not extend agent liveness');
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    for (read of [() => null, async () => { throw Error('advisory failure'); }, () => Infinity]) {
        assert.equal(await f.observer.manual(linkId), true);
        assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
        assert.equal(reverseSample(f.row).latencyAt, start);
        assert.equal(f.row.rebuildReverseObservation.latencyMs, null, 'OLD must not read retained RTT as fresh');
        assert.equal(+f.row.rebuildReverseObservation.observedAt, now);
        now += 1000;
    }
    f.request = path => positive(path, false);
    assert.equal(await f.observer.manual(linkId), false);
    assert.equal(calls, 4);
    assert.equal(projectLinkHealth(f.row, true).status, 'deployed');
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    f.request = positive;
    read = () => null;
    now = start + 180_000;
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
    now++;
    assert.equal(projectLinkHealth(f.row, true).status, 'online');
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(f.row.rebuildReverseObservation.latencyMs, null);
    assert.equal(reverseSample(f.row).latencyAt, undefined);
});

test('a missing sample does not retain RTT across applied generation, dial tuple or node binding changes', async t => {
    let now = 1_800_000_000_000;
    t.mock.method(Date, 'now', () => now);
    for (const change of [
        f => { f.row.rebuildApplyEpoch = 'd'.repeat(32); },
        f => { f.row.updatedAt = new Date(now); },
        f => { f.row.rebuildApplied.port = f.row.tunnelPort = port + 1; f.request = path => {
            const response = positive(path);
            response.data = JSON.stringify({ ...JSON.parse(response.data), port: port + 1 });
            return response;
        }; },
        f => { f.node.ip = '192.0.2.4'; },
        f => { f.peerIp = '192.0.2.4'; },
        f => { f.node.ssh.hostKeySha256 = 'b'.repeat(64); },
        f => { f.node.ssh.password = cryptoService.encrypt(randomUUID()); },
    ]) {
        let sampleMs = 9;
        const f = fixture(() => sampleMs);
        assert.equal(await f.observer.manual(linkId), true);
        assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
        now += 1000;
        change(f);
        sampleMs = null;
        assert.equal(await f.observer.manual(linkId), true);
        assert.equal(projectLinkHealth(f.row, true).status, 'online');
        assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
        assert.equal(reverseSample(f.row).latencyAt, undefined);
    }
});

test('a cache sample predating a dialer binding change cannot repopulate the RTT', async t => {
    const start = 1_800_000_000_000;
    let now = start, captured = start;
    t.mock.method(Date, 'now', () => now);
    const f = fixture(() => ({ latencyMs: 9, latencyObservedAt: new Date(captured) }));
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
    captured += 1000; // Another link took a snapshot before this peer changed.
    now += 2000;
    f.peerIp = '192.0.2.4';
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    now += 1000;
    f.peerIp = peerIp;
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
    now += 1000;
    captured = now;
    assert.equal(await f.observer.manual(linkId), true);
    assert.equal(projectLinkHealth(f.row, true).latencyMs, 9);
});

test('Apply display pause does not extend the RTT lifetime or publish through a held lock', async t => {
    const { connection } = require('mongoose');
    const { duringHealthApply, pausedLinkHealth } = require('../rebuildLinkHealthPublication');
    const start = 1_800_000_000_000;
    let now = start, ms = 9, lockAttempts = 0;
    t.mock.method(Date, 'now', () => now);
    const f = fixture(() => ms);
    assert.equal(await f.observer.manual(linkId), true);
    ms = null;
    now += 170_000;
    assert.equal(await f.observer.manual(linkId), true); // fresh health, older RTT
    const before = f.row;
    const oldFlag = process.env.C3_REBUILD_REMOVE_UNREACHABLE;
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    t.after(() => {
        if (oldFlag === undefined) delete process.env.C3_REBUILD_REMOVE_UNREACHABLE;
        else process.env.C3_REBUILD_REMOVE_UNREACHABLE = oldFlag;
    });
    const findOne = t.mock.fn(async filter => {
        assert.deepEqual(filter, { _id: 'apply', healthOnly: true });
        return null; // The competing Apply owner does not match the health-only filter.
    });
    t.mock.method(connection, 'collection', name => {
        assert.equal(name, 'c3_rebuild_locks');
        return { findOne, async insertOne() { lockAttempts++; throw Object.assign(new Error('fixture busy'), { code: 11000 }); } };
    });
    const projection = reverseSample(before);
    await duringHealthApply(async () => {
        assert.equal(pausedLinkHealth(projection, now).latencyMs, 9);
        assert.equal(await f.observer.manual(linkId), false);
        assert.equal(f.row, before, 'busy publication must not replace the proof');
        now = start + 180_001;
        const paused = pausedLinkHealth(projection, now);
        assert.equal(paused.status, 'online');
        assert.equal(paused.checkedAt, start + 170_000);
        assert.equal(paused.latencyMs, null);
    });
    assert.equal(lockAttempts, 1);
    assert.equal(findOne.mock.callCount(), 1);
    assert.equal(f.writes.length, 2);
});

test('re-Apply during SSH rejects the old publication, even on the exact same port', { timeout: 2000 }, async () => {
    const entered = deferred(), release = deferred();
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
    const start = 1_800_000_000_000;
    let now = start, monotonic = performance.now(), stdout = sample;
    t.mock.method(Date, 'now', () => now);
    t.mock.method(performance, 'now', () => monotonic);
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
            assert.ok(BSON.serialize({ proof: filter.rebuildReverseObservation }).equals(BSON.serialize({
                proof: row.rebuildReverseObservation ?? { $exists: false },
            })), 'native CAS includes the full ordered observation preimage');
        }
        Object.assign(row, BSON.deserialize(BSON.serialize($set)));
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    t.mock.method(require('../syncService'), 'readRebuildReverseObservation', async (_node, path) => positive(path));
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async function () {
        assert.equal(String(this.node._id), listener);
        assert.ok(this.node.ssh.password === storedPassword);
        return { code: 0, stdout, stderr: '' };
    });
    await cascade.healthCheckRebuildReverse();
    await flush();
    assert.equal(ssh.mock.callCount(), 1);
    assert.equal(row.rebuildReverseObservation.latencyMs, null);
    assert.equal(projectLinkHealth(row, true).latencyMs, 25.123);
    assert.equal(row.latencyMs, 99);
    assert.equal(row.status, 'deployed');

    const app = express();
    app.use('/cascade', require('../../routes/cascade'));
    const health = () => request(app, `/cascade/links/${linkId}/health`, { method: 'GET', session: { authenticated: true } });
    now += 50_000;
    monotonic += 50_000;
    const response = await health();
    assert.equal(response.status, 200);
    assert.equal(response.headers['cache-control'], 'no-store');
    const { healthy, status, latencyMs, ...rest } = JSON.parse(response.body);
    assert.deepEqual({ healthy, status, latencyMs }, { healthy: true, status: 'online', latencyMs: 25.123 });
    assert.deepEqual(Object.keys(rest).sort(), ['lastHealthCheck', 'observationExpiresAt']);
    assert.equal(ssh.mock.callCount(), 1, 'explicit health uses the cached snapshot');
    assert.equal(+row.rebuildReverseObservation.observedAt, now);
    assert.equal(reverseSample(row).latencyAt, start);
    assert.equal(row.rebuildReverseObservation.latencyMs, null);
    assert.equal(Object.hasOwn(await Link.findById(row._id).lean(), 'rebuildReverseObservation'), false);
    const scoped = await Link.findById(row._id).select('+rebuildReverseObservation').lean();
    assert.equal(Object.hasOwn(Link.hydrate(scoped).toJSON(), 'rebuildReverseObservation'), false);
    assert.equal(+Link.hydrate(scoped).get('rebuildReverseObservation.observedAt'), now, 'real strict ODM preserves the proof Date');

    // Same listener and port after Apply: the pre-Apply cached snapshot must
    // not repopulate the new generation even when authenticated health succeeds.
    row.updatedAt = new Date(now);
    row.rebuildApplyEpoch = 'e'.repeat(32);
    delete row.rebuildReverseObservation;
    now++;
    assert.equal(JSON.parse((await health()).body).latencyMs, null);
    assert.equal(ssh.mock.callCount(), 1);
    assert.equal(reverseSample(row).latencyAt, undefined);

    now = start + 60_000;
    monotonic += 10_000;
    assert.equal(JSON.parse((await health()).body).latencyMs, 25.123);
    assert.equal(ssh.mock.callCount(), 2);
    const captured = now;
    now += 121_000;
    monotonic += 121_000;
    stdout = '';
    assert.equal(JSON.parse((await health()).body).latencyMs, 25.123, 'expired snapshot plus empty SSH retains recent RTT');
    assert.equal(reverseSample(row).latencyAt, captured);
    now = captured + 180_001;
    monotonic += 59_001;
    assert.equal(projectLinkHealth(row, true).latencyMs, null, 'read-time expiry does not require a health publication');
    assert.equal(JSON.parse((await health()).body).latencyMs, null, 'empty cache cannot resurrect the old timestamp');
    assert.equal(ssh.mock.callCount(), 3);
    assert.equal(reverseSample(row).latencyAt, undefined);
});

// Real ssh2 on both ends. Behaviour is assigned per accepted connection so a
// held management handshake and a complete advisory exec can overlap.
async function sshPeer(t, script) {
    const { privateKey: hostKey } = generateKeyPairSync('rsa', { modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' } });
    const parsedKey = utils.parseKey(hostKey);
    const pin = createHash('sha256').update(parsedKey.getPublicSSH()).digest('hex');
    const dials = [];
    const server = new Server({ hostKeys: [hostKey] }, client => {
        const dial = { client, closed: deferred(), auth: [], commands: [] };
        const behavior = script(dials.length);
        dials.push(dial);
        client.on('error', () => {});
        client.once('close', dial.closed.resolve);
        client.on('authentication', ctx => {
            dial.auth.push(ctx.method);
            if (ctx.method === 'password' && ctx.password === password) {
                if (behavior.password) return behavior.password(ctx);
                return ctx.accept();
            }
            if (behavior.publickey && ctx.method === 'publickey' && ctx.key.data.equals(parsedKey.getPublicSSH())) {
                if (!ctx.signature || parsedKey.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) return ctx.accept();
            }
            ctx.reject(behavior.publickey ? ['publickey'] : ['password']);
        }).on('ready', () => client.on('session', accept => accept().on('exec', (ack, _reject, info) => {
            dial.commands.push(info.command);
            if (behavior.exec) return behavior.exec(ack, info);
            const channel = ack();
            channel.write(sample);
            channel.exit(0);
            channel.end();
        })));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => { for (const { client } of dials) client.end(); return new Promise(resolve => server.close(resolve)); });
    const card = (id = randomUUID()) => ({ _id: id, ip: '127.0.0.1',
        ssh: { username: 'root', port: server.address().port, password: storedPassword } });
    return { pin, hostKey, dials, card };
}

function withManagement(t) {
    const saved = { loaded: pool.settingsLoaded, ...pool.config };
    const { loaded, ...config } = saved;
    pool.settingsLoaded = true;
    Object.assign(pool.config, { enabled: true, maxRetries: 1, connectTimeout: 3000 });
    t.after(() => {
        for (const key of pool.connections.keys()) pool.removeConnection(key);
        Object.assign(pool.config, config);
        pool.settingsLoaded = loaded;
    });
}

for (const stillConnecting of [false, true]) test(`failed advisory dial cannot replace ${stillConnecting ? 'connecting' : 'ready'} management`,
    { timeout: 4000 }, async t => {
        withManagement(t);
        const advisoryAuth = deferred(), managementAuth = deferred();
        const peer = await sshPeer(t, index => ({ password: ctx => {
            if (index === 0) return advisoryAuth.resolve(() => ctx.reject());
            if (index === 1) return managementAuth.resolve(() => ctx.accept());
            ctx.accept(); // Record any unexpected extra dial without hanging the regression.
        } }));
        const node = peer.card();
        const advisory = readReverseTcpRtt(node, port, peerIp);
        (await advisoryAuth.promise)();
        await peer.dials[0].closed.promise;
        const management = new NodeSSH(node);
        const connecting = management.connect();
        const ready = await managementAuth.promise;
        if (!stillConnecting) { ready(); await connecting; }
        const entry = pool.connections.get(node._id);
        assert.equal(Boolean(entry.connecting), stillConnecting);
        // Cross exactly the historical advisory-origin 500 ms retry backoff.
        await pause(675);
        const count = peer.dials.length;
        const preserved = pool.connections.get(node._id) === entry;
        if (stillConnecting) { ready(); await connecting; }
        const owner = pool.connections.get(node._id).client;
        const rtt = await advisory;
        assert.equal(preserved, true, 'management entry was replaced');
        assert.equal(count, 2, 'a failed advisory must not dial again');
        assert.equal(rtt, null);
        assert.equal((await management.exec('fixture management read')).stdout, sample);
        assert.ok(pool.connections.get(node._id).client === owner);
        assert.deepEqual(peer.dials.map(dial => dial.commands), [[], ['fixture management read']]);
    });

test('actual management backoff remains independent while a separate advisory becomes ready', { timeout: 4000 }, async t => {
    withManagement(t);
    const managementAuth = deferred(), retryAuth = deferred(), advisoryExec = deferred();
    const retrying = deferred();
    const warn = logger.warn;
    t.mock.method(logger, 'warn', function (message) {
        if (message.includes('[SSHPool]') && message.includes('retry 1/1')) retrying.resolve();
        return warn.call(this, message);
    });
    const peer = await sshPeer(t, index => ({ password: [ctx => managementAuth.resolve(() => ctx.reject()),
        ctx => ctx.accept(), ctx => retryAuth.resolve(() => ctx.accept())][index], exec: index === 1 ? ack => {
        advisoryExec.resolve(() => {
            const channel = ack();
            channel.exit(0);
            channel.end(sample);
        });
    } : undefined }));
    const node = peer.card();
    const management = new NodeSSH(node);
    const connecting = management.connect();
    (await managementAuth.promise)();
    await retrying.promise;
    const backoff = pool.connections.get(node._id);
    assert.equal(backoff.connecting, true);
    assert.ok(backoff.promise);
    const advisory = readReverseTcpRtt(node, port, peerIp);
    const completeExec = await advisoryExec.promise;
    const ready = await retryAuth.promise;
    const pending = pool.connections.get(node._id);
    assert.notEqual(pending, backoff);
    assert.ok(pending.connecting);
    completeExec();
    assert.equal(await advisory, 25.123);
    await peer.dials[1].closed.promise;
    assert.ok(pool.connections.get(node._id) === pending);
    ready();
    await connecting;
    assert.equal(peer.dials.length, 3);
    assert.equal((await management.exec('fixture management read')).stdout, sample);
    assert.deepEqual(peer.dials.map(dial => dial.commands), [[], [command], ['fixture management read']]);
});

test('a cold RTT call never initializes the management singleton', () => {
    const poolPath = require.resolve('../sshPoolService');
    const rttPath = require.resolve('../rebuildReverseTcpRtt');
    execFileSync(process.execPath, ['-e', `
        const assert = require('node:assert/strict');
        const { Client } = require('ssh2');
        const [rttPath, poolPath] = process.argv.slice(1);
        let calls = 0;
        Client.prototype.connect = () => { calls++; throw new Error('fixture dial refusal'); };
        (async () => {
            assert.equal(require.cache[poolPath], undefined);
            const { readReverseTcpRtt } = require(rttPath);
            const node = { _id: 'fixture', ip: '127.0.0.1', ssh: { password: 'fixture-only' } };
            assert.equal(await readReverseTcpRtt(node, 43119, '127.0.0.2'), null);
            assert.equal(calls, 1);
            assert.ok(!require.cache[poolPath], 'RTT initialized the management singleton');
        })().catch(error => { process.stderr.write(error.message); process.exit(1); });
    `, rttPath, poolPath], { timeout: 2500 });
});

test('native SSH checks stored pins before auth, uses card credentials, and never touches the pool',
    { timeout: 8000 }, async t => {
        const peer = await sshPeer(t, index => ({ publickey: index === 4 }));
        const poolCalls = ['getConnection', 'loadSettings', 'createConnection', 'exec', 'removeConnection', 'hostKeyOptions', 'hostKeyConfig']
            .map(method => t.mock.method(pool, method));
        const originalConfig = { ...pool.config };
        const loaded = pool.settingsLoaded;
        const startDirect = t.mock.method(NodeSSH, '_acquireDirectSlot');
        for (const [kind, top, nested, expected, auth, dial] of [
            ['mismatch', '0'.repeat(64), undefined, null, [], 1],
            ['malformed nested pin', undefined, 'not-a-pin', null, [], 0],
            ['conflicting aliases', peer.pin, '0'.repeat(64), null, [], 0],
            ['malformed pin', 'not-a-pin', undefined, null, [], 0],
            ['top-level pin', peer.pin, undefined, 25.123, ['none', 'password'], 1],
            ['nested pin', undefined, peer.pin, 25.123, ['none', 'password'], 1],
            ['no pin', undefined, undefined, 25.123, ['none', 'password'], 1],
            ['private key', peer.pin, undefined, 25.123, ['none', 'publickey', 'publickey'], 1],
        ]) await t.test(kind, async () => {
            const node = peer.card();
            node.sshHostKeySha256 = top;
            node.ssh.hostKeySha256 = nested;
            if (kind === 'private key') node.ssh.privateKey = cryptoService.encrypt(peer.hostKey);
            const before = peer.dials.length;
            assert.equal(await readReverseTcpRtt(node, port, peerIp), expected);
            assert.equal(peer.dials.length - before, dial);
            if (dial) {
                const connection = peer.dials.at(-1);
                await connection.closed.promise;
                assert.deepEqual(connection.auth, auth);
                assert.deepEqual(connection.commands, expected ? [command] : []);
            }
        });
        for (const call of poolCalls) assert.equal(call.mock.callCount(), 0);
        assert.deepEqual(pool.config, originalConfig);
        assert.equal(pool.settingsLoaded, loaded);
        assert.equal(pool.connections.size, 0);
        assert.equal(startDirect.mock.callCount(), 0);
    });

test('one shared receiver snapshot: all local ports, dialer matching, TTL, exact card binding', async t => {
    let now = performance.now();
    t.mock.method(performance, 'now', () => now);
    const otherPort = port + 1;
    const other = `ESTAB 0 0 [::ffff:192.0.2.1]:${otherPort} [::ffff:192.0.2.2]:51113 cubic rtt:8.2/1\n`;
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async () => ({ code: 0, stdout: sample + other, stderr: '' }));
    const node = { ...fixture().node, _id: randomUUID() };
    assert.deepEqual(await Promise.all([
        readReverseTcpRtt(node, port, peerIp), readReverseTcpRtt(structuredClone(node), otherPort, '::ffff:c000:202'),
        readReverseTcpRtt(node, otherPort, '192.0.2.3'), readReverseTcpRtt(node, port + 2, peerIp),
    ]), [25.123, 8.2, null, null]);
    assert.equal(ssh.mock.callCount(), 1);
    now += 59_999;
    assert.equal(await readReverseTcpRtt(node, otherPort, peerIp), 8.2);
    assert.equal(ssh.mock.callCount(), 1);
    now += 1;
    assert.equal(await readReverseTcpRtt(node, port, peerIp), 25.123);
    assert.equal(ssh.mock.callCount(), 2);
    for (const [object, key, value] of [[node, 'ip', '192.0.2.4'], [node.ssh, 'port', 2222],
        [node.ssh, 'username', 'fixture'], [node.ssh, 'password', cryptoService.encrypt(randomUUID())],
        [node.ssh, 'privateKey', cryptoService.encrypt(randomUUID())], [node.ssh, 'hostKeySha256', 'b'.repeat(64)],
        [node.ssh, 'hostKeySha256', undefined]]) {
        const before = ssh.mock.callCount();
        object[key] = value;
        assert.equal(await readReverseTcpRtt(node, otherPort, peerIp), 8.2);
        assert.equal(ssh.mock.callCount() - before, 1, `new snapshot after ${key} changed`);
    }
    node.ssh.hostKeySha256 = 'invalid';
    assert.equal(await readReverseTcpRtt(node, otherPort, peerIp), null);
    assert.equal(ssh.mock.callCount(), 9, 'invalid pin cannot use the cached no-pin snapshot');
});

test('11 links across four listeners share four SSH snapshots, with per-port and peer attribution', async t => {
    const hold = deferred();
    const listeners = Array.from({ length: 4 }, () => ({ ...fixture().node, _id: randomUUID() }));
    const links = Array.from({ length: 11 }, (_, i) => ({ node: listeners[i % 4], port: port + i, ms: i + 1 }));
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async function () {
        await hold.promise;
        const stdout = links.filter(l => l.node._id === this.node._id)
            .map(l => sample.replace(String(port), String(l.port)).replace('25.123', String(l.ms))).join('');
        return { code: 0, stdout, stderr: '' };
    });
    const pending = links.map(l => readReverseTcpRtt(structuredClone(l.node), l.port, peerIp));
    hold.resolve();
    let values;
    try { values = await Promise.all(pending); } finally {
        t.diagnostic(`links=${links.length} nonNull=${values?.filter(x => x !== null).length} sshSnapshots=${ssh.mock.callCount()}`);
    }
    assert.deepEqual(values, links.map(l => l.ms));
    assert.equal(ssh.mock.callCount(), 4);
    assert.equal(await readReverseTcpRtt(listeners[0], port, '192.0.2.3'), null);
});

test('RTT overload is FIFO and bounded; queued work expires without any late SSH', { timeout: 6500 }, async t => {
    const nodes = Array.from({ length: 22 }, () => ({ ...fixture().node, _id: randomUUID() }));
    const position = new Map(nodes.map((node, i) => [node._id, i]));
    const entered = nodes.map(deferred), held = nodes.map(deferred);
    const order = [];
    let active = 0, peak = 0;
    const reply = { code: 0, stdout: sample, stderr: '' };
    t.mock.method(NodeSSH.prototype, 'readTcpInfo', async function () {
        const i = position.get(this.node._id);
        active++;
        peak = Math.max(peak, active);
        order.push(i);
        entered[i].resolve();
        await held[i].promise;
        active--;
        return reply;
    });
    const start = performance.now();
    const pending = nodes.map(node => readReverseTcpRtt(node, port, peerIp));
    const joined = readReverseTcpRtt(structuredClone(nodes[4]), port, peerIp);
    const rotated = node => ({ ...node, ssh: { ...node.ssh, port: 2222 } });
    try {
        assert.deepEqual(order, [0, 1, 2, 3]);
        assert.equal(await readReverseTcpRtt(rotated(nodes[0]), port, peerIp), null);
        assert.equal(await readReverseTcpRtt(rotated(nodes[4]), port, peerIp), null);
        assert.deepEqual(await Promise.all(pending.slice(20)), [null, null], 'backlog is capped at 16 distinct listeners');
        nodes[0].ssh.port = 2222;
        held[0].resolve();
        await entered[4].promise;
        assert.deepEqual(order, [0, 1, 2, 3, 4]);
        assert.equal(await pending[0], null, 'active caller with a changed card cannot consume old RTT');
        held[4].resolve();
        await entered[5].promise;
        assert.equal(await pending[4], 25.123);
        assert.equal(await joined, 25.123);
        assert.deepEqual(await Promise.all(pending.slice(6, 20)), Array(14).fill(null));
        const elapsed = performance.now() - start;
        assert.ok(elapsed >= 2900 && elapsed < 3800, `slot timeout measured at ${elapsed}ms`);
        t.diagnostic(`peak=${peak} admitted=${order.length} timedOut=14 overflow=2 queueMs=${elapsed.toFixed(1)}`);
    } finally {
        for (const entry of held) entry.resolve();
        await Promise.all(pending);
    }
    assert.equal(peak, 4);
    assert.deepEqual(order, [0, 1, 2, 3, 4, 5], 'timed-out requests must not start after slots release');
    assert.equal(await readReverseTcpRtt(nodes[6], port, peerIp), 25.123, 'a later explicit request can use the slot');
    assert.deepEqual(order, [0, 1, 2, 3, 4, 5, 6]);
});

test('RTT errors warn at most once per node in ten minutes and never expose raw diagnostics', async t => {
    const marker = randomUUID();
    const warn = t.mock.method(logger, 'warn', () => {}), error = t.mock.method(logger, 'error', () => {});
    let now = performance.now();
    t.mock.method(performance, 'now', () => now);
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async () => { throw new Error(marker); });
    const a = { ...fixture().node, _id: randomUUID() }, b = { ...a, _id: randomUUID() };
    for (const node of [a, a, b]) assert.equal(await readReverseTcpRtt(node, port, peerIp), null);
    assert.equal(ssh.mock.callCount(), 2, 'negative results are cached per node');
    assert.equal(warn.mock.callCount(), 2);
    now += 540_000;
    assert.equal(await readReverseTcpRtt(a, port, peerIp), null);
    assert.equal(ssh.mock.callCount(), 3);
    assert.equal(warn.mock.callCount(), 2);
    now += 60_000;
    assert.equal(await readReverseTcpRtt(a, port, peerIp), null);
    assert.equal(warn.mock.callCount(), 3);
    assert.equal(error.mock.callCount(), 0);
    assert.ok(warn.mock.calls.every(call => !JSON.stringify(call.arguments).includes(marker)));
});

test('actual SSH returns kernel TCP_INFO via one fixed read across two ports', { timeout: 5000 }, async t => {
    const peer = await sshPeer(t, () => ({ exec: (ack, info) => {
        assert.equal(info.command, command);
        const channel = ack();
        channel.write(execFileSync('ss', ['-Htni', 'state', 'established']));
        channel.exit(0);
        channel.end();
    } }));
    const ports = [];
    for (const localAddress of ['127.0.0.2', '127.0.0.3']) {
        const server = net.createServer();
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        ports.push(server.address().port);
        const socket = net.createConnection({ host: '127.0.0.1', port: ports.at(-1), localAddress });
        t.after(() => { socket.destroy(); return new Promise(resolve => server.close(resolve)); });
        await once(socket, 'connect');
    }
    const node = peer.card();
    assert.ok(await readReverseTcpRtt(node, ports[0], '127.0.0.2') > 0);
    assert.ok(await readReverseTcpRtt(node, ports[1], '127.0.0.3') > 0);
    assert.equal(await readReverseTcpRtt(node, ports[1], '127.0.0.2'), null);
    assert.equal(peer.dials.length, 1);
    await peer.dials[0].closed.promise;
    assert.deepEqual(peer.dials[0].commands, [command]);
});

test('SSH errors, capped output, and missing RTT do not suppress agent publication', { timeout: 9000 }, async t => {
    const execs = [ack => ack().end(), ack => { const c = ack(); c.exit(0); c.end(); },
        ack => { const c = ack(); c.stderr.write('fixture stderr'); c.exit(0); c.end(sample); },
        ack => { const c = ack(); c.exit(3); c.end(sample); },
        ack => { const c = ack(); c.resume(); c.stderr.write(Buffer.alloc(1024 * 1024 + 1)); }];
    const peer = await sshPeer(t, index => ({ exec: execs[index] }));
    for (let i = 0; i < execs.length; i++) {
        const f = fixture(readReverseTcpRttSample);
        f.node = { ...f.node, ...peer.card() };
        // The observation fixture asserts the linked receiver id.
        f.node._id = listener;
        // Vary the observed SSH card to invalidate any cached empty snapshot.
        f.node.ssh.password = cryptoService.encrypt(password);
        const started = performance.now();
        assert.equal(await f.observer.manual(linkId), true);
        assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
        assert.equal(projectLinkHealth(f.row, true).status, 'online');
        assert.equal(peer.dials.length, i + 1);
        await peer.dials.at(-1).closed.promise;
        assert.ok(performance.now() - started < 3600, 'failed/empty probe disposes without waiting for timeout');
    }
});

test('native SSH gives readiness and unacknowledged exec independent five-second budgets', { timeout: 9000 }, async t => {
    const connects = t.mock.method(Client.prototype, 'connect');
    const execSeen = deferred();
    const peer = await sshPeer(t, () => ({
        password: ctx => setTimeout(() => ctx.accept(), 1200),
        exec: () => execSeen.resolve(performance.now()),
    }));
    const f = fixture(readReverseTcpRttSample);
    Object.assign(f.node, peer.card(listener));
    f.node.ssh.hostKeySha256 = peer.pin;
    const probe = f.observer.manual(linkId);
    const ackRequested = await execSeen.promise;
    assert.equal(await probe, true);
    const elapsed = performance.now() - ackRequested;
    assert.ok(elapsed >= 4700 && elapsed < 5700, `exec timeout took ${elapsed}ms`);
    assert.equal(connects.mock.callCount(), 1);
    assert.equal(connects.mock.calls[0].arguments[0].readyTimeout, 5000);
    await peer.dials[0].closed.promise;
    assert.deepEqual(peer.dials[0].commands, [command]);
    assert.equal(projectLinkHealth(f.row, true).status, 'online');
    assert.equal(projectLinkHealth(f.row, true).latencyMs, null);
});

test('forward IPv6 health probes the exact receiver from the pinned dialer', async t => {
    const cascade = require('../cascadeService');
    const Link = require('../../models/cascadeLinkModel');
    const Node = require('../../models/hyNodeModel');
    const f = fixture();
    const forward = { ...f.row, mode: 'forward', ipVersion: 6, rebuildApplyEpoch: 'a'.repeat(32),
        rebuildApplied: { ...f.row.rebuildApplied, mode: 'forward', listener: dialer } };
    const receiver = { _id: dialer, active: true, type: 'xray', ip: '192.0.2.2', ipv6: '2001:db8::2' };
    t.mock.method(Node, 'findById', async id => id === dialer ? receiver : f.node);
    const panelProbe = t.mock.method(cascade, '_measureTcpLatency', async () => 999);
    const remote = t.mock.method(NodeSSH.prototype, 'execObserverOnce', async function (command, limits) {
        assert.equal(this.node._id, listener);
        assert.match(command, /\/dev\/tcp\/2001:db8::2\/43119/);
        assert.ok(limits.timeout <= 5000);
        return { code: 0, stdout: '', stderr: '' };
    });
    const update = t.mock.method(Link, 'updateOne', async () => ({ acknowledged: true, matchedCount: 1 }));
    t.mock.method(require('../webhookService'), 'emit', () => {});
    assert.equal(await cascade.healthCheckLink(forward), true);
    assert.equal(panelProbe.mock.callCount(), 0);
    assert.equal(remote.mock.callCount(), 1);
    const [filter, { $set }] = update.mock.calls[0].arguments;
    assert.equal(filter.ipVersion, 6);
    assert.equal(filter.rebuildApplyEpoch, forward.rebuildApplyEpoch);
    assert.equal($set.status, 'online');
    assert.equal($set.latencyMs, null, 'SSH overhead is not the tunnel RTT');
    for (const ipVersion of [4, 6]) {
        const previous = { ...forward, status: 'deployed', ipVersion, lastHealthCheck: new Date(999), latencyMs: 32 };
        const view = projectLinkHealth(previous, true);
        assert.equal(view.lastHealthCheck, null);
        assert.equal(view.latencyMs, null);
    }
    assert.equal(await cascade.healthCheckLink({ ...forward, rebuildDesiredEdited: true }), false);
    assert.equal(remote.mock.callCount(), 1);
    delete receiver.ipv6;
    assert.equal(await cascade.healthCheckLink(forward), false);
    assert.equal(remote.mock.callCount(), 1);
    assert.equal(panelProbe.mock.callCount(), 0);
});

test('Classic refuses IPv6 at single and chain entry points before writes', async t => {
    const cascade = require('../cascadeService');
    const link = { ipVersion: 6, mode: 'forward' };
    t.mock.method(cascade, '_buildChainOrder', async () => ({ orderedLinks: [link] }));
    const update = t.mock.method(require('../../models/cascadeLinkModel'), 'updateOne', async () => {
        assert.fail('Classic must not write for an IPv6 link');
    });
    assert.equal((await cascade.deployLink(link)).code, 'CLASSIC_IPV6_REBUILD_ONLY');
    assert.equal((await cascade.deployChain('synthetic')).code, 'CLASSIC_IPV6_REBUILD_ONLY');
    assert.equal(update.mock.callCount(), 0);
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
