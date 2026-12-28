'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { Resolver } = require('node:dns/promises');
const Module = require('node:module');
const { performance } = require('node:perf_hooks');
const test = require('node:test');
const { setImmediate: flush } = require('node:timers/promises');
const { isDeepStrictEqual: same } = require('node:util');
const Link = require('../../models/cascadeLinkModel');
const NodeSSH = require('../nodeSSH');
const { readReverseTcpRttSample } = require('../rebuildReverseTcpRtt');
const health = require('../rebuildReverseLinkHealth');

const root = require('node:path').resolve(__dirname, '../../..');
function loadOld(spec) {
    const file = require.resolve(spec);
    const mod = new Module(file, module);
    mod.filename = file;
    mod.require = Module.createRequire(file);
    const relative = require('node:path').relative(root, file);
    mod._compile(execFileSync('git', ['show', `bd130c6a7f175ff01e4cb56fbb7bbd600ffe99f3:${relative}`], { cwd: root, encoding: 'utf8' }), file);
    return mod.exports;
}
const old = loadOld('../rebuildReverseLinkHealth');
const oldRtt = loadOld('../rebuildReverseTcpRtt').readReverseTcpRtt;
const start = 1_800_000_000_000;
let fixtureSeq = 0;
const uuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const a = '192.0.2.220', b = '192.0.2.221';
const rawProof = row => row.rebuildReverseObservation;

function fixture(t, size, portals) {
    const { Types: { ObjectId }, mongo: { BSON } } = require('mongoose');
    const Node = require('../../models/hyNodeModel');
    const driverOptions = [];
    // Keep real Mongoose projections, query options and validation. Only the
    // collection = network boundary is modeled; no Mongo server or SSH dial.
    const base = 1000 * ++fixtureSeq;
    const id = n => (n + base).toString(16).padStart(24, '0');
    const rows = Array.from({ length: size }, (_, i) => {
        const portalNode = new ObjectId(id(100 + i % portals)), bridgeNode = new ObjectId(id(200 + i));
        const port = 43000 + i;
        return { _id: new ObjectId(id(i + 1)), portalNode, bridgeNode, updatedAt: new Date(start - 5000), active: true,
            status: 'deployed', mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality',
            tunnelPort: port, tunnelUuid: uuid, rebuildApplied: { mode: 'reverse', listener: portalNode, protocol: 'vless', port, uuid } };
    });
    const nodes = new Map(rows.flatMap(({ portalNode, bridgeNode }, i) => [
        [String(portalNode), { _id: portalNode, ip: `192.0.2.${100 + i % portals}`, active: true, type: 'xray', cascadeRole: 'portal',
            xray: { agentToken: 'fixture-agent' }, ssh: { password: 'fixture-only' } }],
        [String(bridgeNode), { _id: bridgeNode, active: true, ip: a }],
    ]));
    const byId = id => rows.find(row => String(id) === String(row._id));
    const clone = row => row && BSON.deserialize(BSON.serialize(row));
    const read = (row, { projection } = {}) => row && require('mongoose/lib/helpers/projection/applyProjection')(clone(row),
        Object.values(projection ?? {}).includes(1) ? { _id: 1, ...projection } : projection);
    const controls = { peer: node => node, waitAgent: async () => {}, writes: [], driverOptions, byId, rows, nodes };
    t.mock.method(Link.collection, 'find', (filter, options) => {
        driverOptions.push({ kind: 'page', options });
        return { toArray: async () => rows.filter(row => !filter._id?.$gt || String(row._id) > String(filter._id.$gt))
            .slice(0, options.limit).map(row => read(row, options)) };
    });
    t.mock.method(Link.collection, 'findOne', async (filter, options) => {
        driverOptions.push({ kind: 'link', options });
        return read(byId(filter._id), options);
    });
    t.mock.method(Node.collection, 'findOne', async ({ _id }, options) => {
        const node = nodes.get(String(_id));
        const kind = node?.cascadeRole ? 'receiver' : 'peer';
        driverOptions.push({ kind, options });
        return read(kind === 'receiver' ? node : await controls.peer(node), options);
    });
    t.mock.method(Link.collection, 'updateOne', async (filter, { $set }) => {
        const row = byId(filter._id), proof = filter.rebuildReverseObservation;
        const override = await controls.beforeWrite?.();
        if (override) return override;
        if ((proof?.$exists === false ? Object.hasOwn(row, 'rebuildReverseObservation') :
            !BSON.serialize({ proof }).equals(BSON.serialize({ proof: rawProof(row) }))) ||
            !same(filter.updatedAt, row.updatedAt) ||
            (filter.rebuildApplyEpoch?.$exists === false ? Object.hasOwn(row, 'rebuildApplyEpoch') : filter.rebuildApplyEpoch !== row.rebuildApplyEpoch))
            return { acknowledged: true, matchedCount: 0 };
        assert.deepEqual(Object.keys($set), ['rebuildReverseObservation']);
        assert.ok(BSON.serialize({ receipt: filter.rebuildApplied }).equals(BSON.serialize({ receipt: row.rebuildApplied })));
        Object.assign(row, clone($set));
        controls.writes.push({ row: String(row._id), at: Date.now() - start });
        return { acknowledged: true, matchedCount: 1 };
    });
    controls.make = (service = health, readLatency = readReverseTcpRttSample) => service.createReverseObserver({ Link, Node, readLatency,
        request: async (_node, path) => {
            const { pathname, searchParams } = new URL(path, 'http://fixture.invalid');
            const linkId = pathname.split('/').at(-1);
            await controls.waitAgent();
            return { status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
                version: 1, linkId, port: Number(searchParams.get('port')), established: true, challenge: searchParams.get('challenge'),
            }) };
        } });
    return controls;
}

function clock(t) {
    let time = 0;
    const events = [];
    t.mock.method(Date, 'now', () => start + time);
    t.mock.method(performance, 'now', () => time);
    return {
        wait: ms => new Promise(resolve => events.push({ at: time + ms, resolve })),
        async tick(to) {
            for (;;) {
                await flush();
                events.sort((l, r) => l.at - r.at);
                if (!events.length || events[0].at > to) break;
                const event = events.shift();
                time = event.at;
                event.resolve();
            }
            time = to;
            await flush();
        },
        get ms() { return time; },
    };
}

const ssLine = (port, peer, ms = 9) => `ESTAB 0 0 192.0.2.100:${port} ${peer}:51000 cubic rtt:${ms}/1\n`;

for (const [label, service] of [['OLD', old], ['candidate', health]]) {
    test(`${label}: eleven slow links still refresh liveness at the 60s cron tick`, async t => {
        const c = clock(t);
        const f = fixture(t, 11, 11);
        const delays = [2500, 2600, 9900, 9900, 9900, 2500, 2600, 9900, 9900, 9900, 9900];
        f.waitAgent = () => c.wait(11_000);
        t.mock.method(NodeSSH.prototype, 'readTcpInfo', async function () {
            const i = f.rows.findIndex(row => String(row.portalNode) === String(this.node._id));
            await c.wait(delays[i]);
            return { code: 0, stderr: '', stdout: ssLine(f.rows[i].tunnelPort, a) };
        });
        const observer = f.make(service, service === old ? oldRtt : readReverseTcpRttSample);
        const ended = [];
        for (const tick of [0, 30_000, 60_000, 90_000]) {
            await c.tick(tick);
            observer.sweep().then(() => ended.push([tick, c.ms]));
        }
        await c.tick(90_001);
        const row = f.rows[0];
        const first = f.writes.filter(w => w.row === String(row._id)).map(w => w.at);
        t.diagnostic(JSON.stringify({ ended, first, at: c.ms, status: service.projectLinkHealth(row, true).status }));
        assert.equal(service.projectLinkHealth(row, true).status, 'online', 'the first proof must not lapse at 90.001s');
        assert.ok(first[1] > 60_000 && first[1] < 90_001);
        assert.deepEqual(ended[1], [0, service === old ? 48_100 : 33_000]);
        await c.tick(160_000);
    });
}

test('six unchanged OLD proofs can share one current-identity snapshot across batches', async t => {
    const c = clock(t);
    const f = fixture(t, 6, 1);
    const baseline = f.make(old, async () => 4);
    for (const row of f.rows) assert.equal(await baseline.manual(row._id), true);
    await c.tick(1000);
    f.waitAgent = () => c.wait(11_000);
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async () => {
        await c.wait(2500);
        return { code: 0, stderr: '', stdout: f.rows.map(row => ssLine(row.tunnelPort, a)).join('') };
    });
    const work = f.make().sweep();
    await c.tick(30_000);
    await work;
    const values = f.rows.map(row => health.projectLinkHealth(row, true).latencyMs);
    t.diagnostic(JSON.stringify({ values, snapshots: ssh.mock.callCount() }));
    assert.equal(ssh.mock.callCount(), 1);
    assert.deepEqual(values, Array(6).fill(9));
    assert.equal(rawProof(f.rows.at(-1)).latencyMs, null, 'OLD must not interpret a pre-captured RTT as a fresh measurement');
});

test('periodic 11/4: acknowledge 11 proofs, collect 4 snapshots, and read bindings from primary', async t => {
    const { ReadPreference } = require('mongoose').mongo;
    const c = clock(t);
    const f = fixture(t, 11, 4);
    f.waitAgent = () => c.wait(11_000);
    const ssh = t.mock.method(NodeSSH.prototype, 'readTcpInfo', async function () {
        const links = f.rows.filter(row => String(row.portalNode) === String(this.node._id));
        assert.ok(links.some(rawProof), 'SSH starts only after a durable proof acknowledgement');
        await c.wait(9900);
        return { code: 0, stderr: '', stdout: links.map(row => ssLine(row.tunnelPort, a, row.tunnelPort - 42999)).join('') };
    });
    const work = f.make().sweep();
    await c.tick(33_000);
    await work;
    await c.tick(45_000);
    assert.equal(f.writes.length, 11);
    assert.equal(ssh.mock.callCount(), 4);
    assert.deepEqual(f.rows.map(row => health.projectLinkHealth(row, true).latencyMs), f.rows.map((_, i) => i + 1));
    assert.ok(f.rows.every(row => rawProof(row).latencyMs === null && health.projectLinkHealth(row, true).status === 'online'));
    for (const { kind, options } of f.driverOptions) {
        assert.equal(ReadPreference.fromOptions({ readPreference: 'secondaryPreferred', ...options })?.mode, 'primary', kind);
        const paths = Object.keys(options?.projection ?? {});
        assert.ok(!paths.some(path => paths.some(other => other.startsWith(`${path}.`))), kind);
        if (kind === 'peer' || options?.timeoutMS !== undefined) assert.equal(options.timeoutMS, 2000, kind);
    }
    assert.equal(f.driverOptions.filter(({ kind, options }) => kind === 'link' && options.timeoutMS === 2000).length, 11);
    t.diagnostic(`links=${f.writes.length} portals=${ssh.mock.callCount()} primaryReads=${f.driverOptions.length}`);
});

const peerFixtures = [
    ['DNS pins the six A-matched connections among 93 connections of another peer', 'mixed.example.test.', [a], [],
        [...Array.from({ length: 6 }, (_, i) => [a, 30 + i]), ...Array.from({ length: 93 }, () => [b, 2])], 30],
    ['DNS matches A and AAAA, ignoring faster foreign connections', 'dual.example.test.', [a], ['2001:db8::4'],
        [[a, 31], ['[2001:db8::4]', 27], [b, 2]], 27],
    ['DNS with no matching answer accepts one distinct ESTAB peer', 'nat.example.test.', [a], [], [[b, 24], [b, 21]], 21],
    ['DNS with no matching answer rejects multiple peers', 'multi.example.test.', [a], [], [[b, 21], ['192.0.2.9', 5]], null],
    ['DNS failure does not authorize fallback', 'unavailable.example.test.', null, null, [[b, 21]], null],
    ['a partial DNS answer still matches an explicit address', 'partial.example.test.', null, ['2001:db8::4'],
        [['[2001:db8::4]', 36], [b, 2]], 36],
    ['a partial DNS answer cannot authorize fallback', 'partial.example.test.', [a], null, [[b, 21]], null],
    ['DNS with no A or AAAA answers does not authorize fallback', 'empty.example.test.', [], [], [[b, 21]], null],
    ['RFC1918 uses one distinct ESTAB peer across multiple sockets', '192.168.5.21', [], [], [[a, 28], [a, 24]], 24],
    ['CGNAT matches IPv4-mapped card IP for one peer', '::ffff:100.127.0.4', [], [], [[a, 25]], 25],
    ['NAT does not assume a unique peer when another lacks RTT', '10.24.5.3', [], [], [[a, 21], [b, null]], null],
    ['an unparseable peer at the listener also defeats uniqueness', '172.16.3.5', [], [], [[a, 21], ['*', null]], null],
    ['a matched peer without RTT does not permit a fallback', '192.168.5.25', [], [], [['192.168.5.25', null], [a, 21]], null],
    ['a public literal with several different peers is not substituted', '198.51.100.3', [], [], [[a, 21], [b, 12]], null],
    ['a public literal with just one different peer is not substituted', '198.51.100.3', [], [], [[a, 21]], null],
];
for (const [title, dialer, ipv4, ipv6, peers, expected] of peerFixtures) test(title, async t => {
    const f = fixture(t, 1, 1);
    clock(t);
    const [row] = f.rows;
    const absolute = name => name.endsWith('.') ? name : `${name}.`;
    const answer = values => async name => {
        assert.equal(absolute(name), absolute(dialer));
        if (!values?.length) throw Object.assign(new Error('fixture DNS result'), { code: values ? 'ENODATA' : 'ETIMEOUT' });
        return values;
    };
    const v4 = t.mock.method(Resolver.prototype, 'resolve4', answer(ipv4));
    const v6 = t.mock.method(Resolver.prototype, 'resolve6', answer(ipv6));
    f.peer = node => ({ ...node, ip: dialer });
    t.mock.method(NodeSSH.prototype, 'readTcpInfo', async () => ({ code: 0, stderr: '', stdout: peers.map(([ip, ms], i) => {
        // Another local port has an unrelated socket and is out of scope.
        const line = `0 0 192.0.2.1:${row.tunnelPort} ${ip}:${51000 + i}\n`;
        return ms === null ? line : `${line}\t cubic rtt:${ms}/1\n`;
    }).join('') + ssLine(row.tunnelPort + 1, '192.0.2.222', 1) }));
    assert.equal(await f.make().manual(row._id), true);
    const view = health.projectLinkHealth(row, true);
    assert.equal(view.status, 'online');
    assert.equal(view.latencyMs, expected);
    assert.equal(v4.mock.callCount(), dialer.endsWith('.test.') ? 1 : 0);
    assert.equal(v6.mock.callCount(), v4.mock.callCount());
});

for (const replace of ['Apply', 'OLD', 'superseding candidate']) test(`late RTT cannot attach after ${replace}`, { timeout: 2000 }, async t => {
    const c = clock(t);
    const f = fixture(t, 1, 1);
    const [row] = f.rows;
    const held = withResolversForTest();
    let reads = 0;
    const observer = f.make(health, async () => {
        const ms = ++reads === 1 ? 9 : 12;
        if (ms === 9) await held.promise;
        return { latencyMs: ms, latencyObservedAt: new Date(Date.now()) };
    });
    await observer.sweep();
    await flush();
    assert.equal(reads, 1);
    assert.equal(f.writes.length, 1);
    assert.equal(health.projectLinkHealth(row, true).status, 'online');
    assert.equal(health.projectLinkHealth(row, true).latencyMs, null);
    const previous = rawProof(row);
    await c.tick(1000);
    if (replace === 'Apply') row.rebuildApplyEpoch = 'e'.repeat(32);
    else if (replace === 'OLD') assert.equal(await f.make(old, async () => 6).manual(row._id), true);
    else assert.equal(await observer.manual(row._id), true);
    const replacement = rawProof(row), count = f.writes.length;
    held.resolve();
    await flush();
    assert.equal(f.writes.length, count, 'background makes no durable write');
    assert.equal(rawProof(row), replacement);
    assert.equal(health.projectLinkHealth(row, true).status, replace === 'Apply' ? 'deployed' : 'online');
    assert.equal(health.projectLinkHealth(row, true).latencyMs, replace === 'superseding candidate' ? 12 : null);
    // Check whether stale work was committed to memory, not just hidden by
    // the replacement row's read-time fence.
    const oldRow = { ...row, rebuildReverseObservation: previous };
    delete oldRow.rebuildApplyEpoch;
    assert.equal(health.projectLinkHealth(oldRow, true).latencyMs, null);
});

test('periodic RTT requires an acknowledged exact CAS and verified publication', async t => {
    const { connection } = require('mongoose');
    const f = fixture(t, 1, 1);
    let probes = 0;
    const observer = f.make(health, () => { probes++; });
    for (const ack of [{ acknowledged: false, matchedCount: 1 }, { acknowledged: true, matchedCount: 0 }]) {
        f.beforeWrite = () => ack;
        await observer.sweep();
    }
    const restore = { C3_REBUILD_ENABLED: process.env.C3_REBUILD_ENABLED, C3_REBUILD_REMOVE_UNREACHABLE: process.env.C3_REBUILD_REMOVE_UNREACHABLE };
    t.after(() => { for (const [key, value] of Object.entries(restore)) {
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
    } });
    process.env.C3_REBUILD_ENABLED = 'true';
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    let locks = 0;
    const findOne = t.mock.fn(async filter => {
        assert.deepEqual(filter, { _id: 'apply', healthOnly: true });
        return null;
    });
    t.mock.method(connection, 'collection', name => {
        assert.equal(name, 'c3_rebuild_locks');
        return { findOne, async insertOne() { locks++; throw Object.assign(Error('held'), { code: 11000 }); } };
    });
    f.beforeWrite = undefined;
    await observer.sweep();
    await flush();
    assert.equal(locks, 1);
    assert.equal(findOne.mock.callCount(), 1);
    assert.equal(probes, 0);
    assert.equal(f.writes.length, 0);
    assert.equal(rawProof(f.rows[0]), undefined);
});

for (const mode of ['manual', 'periodic']) for (const cut of ['first', 'recheck']) {
    test(`${mode}: transient ${cut} peer read preserves visible RTT and its timestamp`, async t => {
        const c = clock(t);
        const f = fixture(t, 1, 1);
        const [row] = f.rows;
        let sample = 9;
        const observer = f.make(health, async () => sample && { latencyMs: sample, latencyObservedAt: new Date(Date.now()) });
        const observe = async () => {
            if (mode === 'manual') assert.equal(await observer.manual(row._id), true);
            else { await observer.sweep(); await flush(); }
            assert.equal(rawProof(row).established, true);
        };
        await observe();
        assert.equal(health.projectLinkHealth(row, true).latencyMs, 9);
        sample = null;
        await c.tick(60_000);
        let reads = 0;
        f.peer = node => {
            if (++reads === (cut === 'first' ? 1 : 2)) throw Error('fixture transient read error');
            return node;
        };
        await observe();
        assert.equal(health.projectLinkHealth(row, true).latencyMs, 9, 'read errors do not erase or hide the fresh last-good on a still-online link');
        await c.tick(70_000);
        f.peer = node => node;
        await observe();
        assert.equal(health.projectLinkHealth(row, true).latencyMs, 9, 'empty next snapshot must not erase a still-fresh last-good');
        assert.equal(health.reverseSample(row).latencyAt, start);
        await c.tick(180_000);
        await observe();
        assert.equal(health.projectLinkHealth(row, true).latencyMs, 9);
        await c.tick(180_001);
        assert.equal(health.projectLinkHealth(row, true).latencyMs, null);
        assert.equal(health.projectLinkHealth(row, true).status, 'online');
    });
}

test('periodic health acknowledgement must not blink a fresh RTT while SSH waits', { timeout: 2000 }, async t => {
    const c = clock(t);
    const f = fixture(t, 1, 1);
    const [row] = f.rows;
    const waiting = withResolversForTest();
    let reads = 0;
    const observer = f.make(health, async () => ++reads === 1
        ? { latencyMs: 9, latencyObservedAt: new Date(Date.now()) } : waiting.promise);
    await observer.sweep();
    await flush();
    assert.equal(health.projectLinkHealth(row, true).latencyMs, 9);
    await c.tick(60_000);
    try {
        await observer.sweep();
        await flush();
        assert.equal(reads, 2);
        assert.equal(f.writes.length, 2);
        assert.equal(health.projectLinkHealth(row, true).status, 'online');
        assert.equal(health.projectLinkHealth(row, true).latencyMs, 9, 'pending SSH is not a new latency observation');
        assert.equal(health.reverseSample(row).latencyAt, start);
    } finally {
        waiting.resolve(null);
        await flush();
    }
});

test('confirmed peer change discards last-good and rejects a pre-captured A after A → B → A', async t => {
    const c = clock(t);
    const f = fixture(t, 1, 1);
    const [row] = f.rows;
    let captured = start, reads = 0;
    const observer = f.make(health, async (_node, _port, peer) => {
        reads++;
        return peer === a ? { latencyMs: 9, latencyObservedAt: new Date(captured) } : null;
    });
    assert.equal(await observer.manual(row._id), true);
    assert.equal(health.projectLinkHealth(row, true).latencyMs, 9);
    await c.tick(5000);
    f.peer = () => ({ ip: b });
    assert.equal(await observer.manual(row._id), true);
    assert.equal(health.projectLinkHealth(row, true).latencyMs, null);
    await c.tick(6000);
    f.peer = () => null;
    assert.equal(await observer.manual(row._id), true);
    assert.equal(reads, 2, 'a confirmed missing peer does not allow an unattributed probe');
    await c.tick(7000);
    f.waitAgent = () => c.wait(11_000);
    const work = observer.manual(row._id);
    await c.tick(8000);
    captured = Date.now(); // Another link caches A before this link returns to it.
    f.peer = node => node;
    await c.tick(18_000);
    assert.equal(await work, true);
    assert.equal(health.projectLinkHealth(row, true).latencyMs, null);
    await c.tick(19_000);
    f.waitAgent = async () => {};
    captured = Date.now();
    assert.equal(await observer.manual(row._id), true);
    assert.equal(health.projectLinkHealth(row, true).latencyMs, 9);
});
