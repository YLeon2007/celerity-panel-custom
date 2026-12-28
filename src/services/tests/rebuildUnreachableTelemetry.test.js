'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { readlinkSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const { mongo: { BSON, MongoServerError, ObjectId } } = require('mongoose');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { makeLocks, persistUnreachableIntent } = require('../rebuildLocks');
const { createUnreachableFlow } = require('../rebuildUnreachableFlow');
const { createUnreachableSnapshot } = require('../rebuildUnreachableSnapshot');
const { createUnreachableSettlement } = require('../rebuildUnreachableSettlement');

const auth = { actor: 'fixture.admin' };
const image = bytes => ({ bytes, sha256: createHash('sha256').update(bytes).digest('hex') });
const run = (name, fn) => test(name, {
    timeout: 25_000, skip: !process.env.C3_MONGOD && 'requires an owned mongod in a private loopback namespace',
}, async t => {
    assert.match(process.env.C3_UNREACHABLE_PARENT_NETNS ?? '', /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_UNREACHABLE_PARENT_NETNS);
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const old = [process.env.C3_REBUILD_ENABLED, process.env.C3_REBUILD_REMOVE_UNREACHABLE];
    process.env.C3_REBUILD_ENABLED = 'true';
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    t.after(() => ['C3_REBUILD_ENABLED', 'C3_REBUILD_REMOVE_UNREACHABLE'].forEach((key, i) => {
        if (old[i] === undefined) delete process.env[key];
        else process.env[key] = old[i];
    }));
    const db = fixture();
    t.after(() => db.stop());
    await db.start();
    const { CascadeLink: Link, HyNode: Node } = db.models;
    const cascade = require('../cascadeService');
    t.mock.method(require('../webhookService'), 'emit', () => {});
    const [portalNode, bridgeNode, otherNode, _id, reverseId] = Array.from({ length: 5 }, () => new ObjectId());
    await Node.collection.insertMany([portalNode, bridgeNode, otherNode].map((_id, i) => ({
        _id, ip: `127.0.0.${i + 1}`, name: `fixture-${i}`, active: true, type: 'xray', cascadeRole: i === 0 ? 'relay' : 'bridge',
        xray: { agentToken: 'fixture-token' },
    })));
    const raw = { _id, portalNode, bridgeNode, name: 'forward', mode: 'forward', active: true, status: 'deployed',
        tunnelPort: 13001, tunnelTransport: 'tcp', tunnelUuid: randomUUID(), updatedAt: new Date(1) };
    const reverse = { ...raw, _id: reverseId, name: 'reverse', bridgeNode: otherNode, mode: 'reverse', status: 'online',
        tunnelPort: 13002, tunnelUuid: randomUUID(), tunnelSecurity: 'reality', tunnelProtocol: 'vless', latencyMs: 5 };
    reverse.rebuildApplied = { listener: portalNode, mode: 'reverse', protocol: 'vless', port: reverse.tunnelPort, uuid: reverse.tunnelUuid };
    await Link.collection.insertMany([raw, reverse]);
    const linkId = String(_id);
    const locks = makeLocks();
    const lockStore = db.connection.collection('c3_rebuild_locks');
    const owner = () => lockStore.findOne({ _id: 'apply' });
    const read = (_id = raw._id) => Link.collection.findOne({ _id }, { raw: true });
    const readFields = async _id => BSON.deserialize(await read(_id));
    const check = async (_id = raw._id) => cascade.healthCheckLink(await Link.findById(_id));
    const edit = fields => Link.collection.updateOne({ _id }, fields);
    const audit = db.connection.db.collection('c3_rebuild_unreachable_removal_audit');
    await audit.createIndex({ linkId: 1 });
    await fn({ db, Link, Node, cascade, linkId, raw, reverseId, locks, lockStore, owner, read, readFields, check, edit, audit,
        build(overrides = {}) {
            return createUnreachableFlow({
                locks, gate() {}, snapshot: createUnreachableSnapshot({ Link, Node }),
                probe: async node => node._id.equals(portalNode) ? 'reachable' : 'unreachable',
                getDependencies: async () => [],
                settle: createUnreachableSettlement({ Link }),
                persistIntent: (record, { retain }) => persistUnreachableIntent(retain, record),
                invalidate() {},
                async openHost(node) {
                    return { plan: { nodeId: String(node._id), changes: [{ role: 'relay', profile: 'main', type: 'outbound' }],
                        baseline: { main: image('before'), bridge: image('same') },
                        candidate: { main: image('after'), bridge: image('same') } },
                    async apply({ beforeEffect }) { await beforeEffect(); return true; }, async close() {} };
                },
                ...overrides,
            });
        },
    }, t);
});

run('ordinary telemetry across Preview, Confirm host work and settlement preserves the exact raw CAS', async (f, t) => {
    const { cascade, linkId, read, readFields, check, owner, reverseId } = f;
    const entered = withResolversForTest(), release = withResolversForTest();
    let blockTcp = true;
    t.mock.method(cascade, '_measureTcpLatency', async () => {
        if (blockTcp) { entered.resolve(); await release.promise; }
        return 12;
    });
    const agent = t.mock.method(require('../syncService'), 'readRebuildReverseObservation', async (_node, path) => {
        const url = new URL(path, 'http://127.0.0.1');
        return { status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
            version: 1, linkId: String(reverseId), port: 13002, challenge: url.searchParams.get('challenge'), established: true,
        }) };
    });
    let settlementBefore, confirmBytes, confirmReverse, hostChecks = 0;
    const settle = createUnreachableSettlement({ Link: f.Link });
    const flow = f.build({
        async openHost(node) {
            return { plan: { nodeId: String(node._id), changes: [{ role: 'relay', profile: 'main', type: 'outbound' }],
                baseline: { main: image('before'), bridge: image('same') },
                candidate: { main: image('after'), bridge: image('same') } },
            async apply({ beforeEffect, verify }) {
                await beforeEffect();
                await cascade.healthCheckRebuildReverse();
                assert.equal(agent.mock.callCount(), 2, 'reverse probe runs, but only final publication contends');
                await cascade.healthCheckAll(); // Forward cron and bulk clearOldReverseHealth.
                assert.equal(await check(reverseId), false); // Manual clear + reverse observation.
                assert.equal(await check(), false);
                assert.deepEqual(await read(), confirmBytes);
                assert.deepEqual(await read(reverseId), confirmReverse);
                assert.equal(await verify(), true);
                hostChecks++;
                return true;
            }, async close() {} };
        },
        async settle(input) {
            settlementBefore = input.before;
            return settle({ ...input, assertUnused: async session => {
                assert.equal(await input.assertUnused(session), true); // Pins real transaction snapshot.
                assert.equal(await check(), false);
                assert.deepEqual(await read(), confirmBytes);
                return true;
            } });
        },
    });
    const inflight = check();
    await entered.promise;
    const before = await read();
    try {
        assert.equal(await owner(), null, 'TCP I/O has no Rebuild lock');
        const preview = await flow.preview(linkId, auth);
        blockTcp = false;
        release.resolve();
        assert.equal(await inflight, true);
        assert.equal((await readFields()).status, 'online');
        await cascade.healthCheckAll();
        assert.equal((await readFields(reverseId)).status, 'deployed', 'legacy cleanup actually published');
        await cascade.healthCheckRebuildReverse();
        assert.equal((await readFields(reverseId)).rebuildReverseObservation.established, true);
        // Ensure the cleanup's in-Confirm path has an actual row to change.
        await f.Link.collection.updateOne({ _id: reverseId }, { $set: { latencyMs: 8 } });
        confirmBytes = await read();
        confirmReverse = await read(reverseId);
        assert.notDeepEqual(confirmBytes, before);
        assert.deepEqual(await flow.confirm(linkId, { ...auth, token: preview.token }), { outcome: 'deleted', deleted: linkId });
        assert.equal(hostChecks, 1);
        assert.deepEqual(settlementBefore, confirmBytes, 'native delete used full fresh raw bytes, including telemetry');
        assert.equal(BSON.deserialize(settlementBefore).updatedAt.getTime(), f.raw.updatedAt.getTime(), 'telemetry never rewrites revision');
        assert.equal(await read(), null);
        assert.equal(await f.audit.countDocuments({ linkId }), 1);
        assert.equal(await owner(), null);
    } finally { release.resolve(); await inflight; }
});

run('business, typed BSON and non-applied status drift still invalidate consent', async f => {
    const flow = f.build();
    const before = await f.read();
    for (const [key, value] of [
        ['status', 'pending'], ['status', 'error'], ['updatedAt', new Date(2)], ['tunnelPort', new BSON.Double(f.raw.tunnelPort)],
        ['createdAt', new Date(3)], ['rebuildApplied', null], ['rebuildDesiredEdited', true],
    ]) {
        const p = await flow.preview(f.linkId, auth);
        await f.edit({ $set: { [key]: value } });
        assert.notDeepEqual(await f.read(), before, key);
        await assert.rejects(flow.confirm(f.linkId, { ...auth, token: p.token }), { code: 'REBUILD_PREVIEW_CHANGED' }, key);
        await f.Link.collection.replaceOne({ _id: f.raw._id }, BSON.deserialize(before, { promoteValues: false }));
    }
    assert.equal(await f.audit.countDocuments(), 0);
    assert.equal(await f.owner(), null);
});

run('a writer bypassing exclusion after Confirm capture cannot refresh the raw CAS', async f => {
    let writes = 0;
    const flow = f.build({
        async settle(input) {
            // Change only advisory data after acknowledged host Apply and
            // settlement intent, before the transaction pins its snapshot.
            const ack = await f.edit({ $set: { lastHealthCheck: new Date(5) } });
            writes += ack.modifiedCount;
            return createUnreachableSettlement({ Link: f.Link })(input);
        },
    });
    const preview = await flow.preview(f.linkId, auth);
    await assert.rejects(flow.confirm(f.linkId, { ...auth, token: preview.token }), { code: 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN' });
    assert.equal(writes, 1);
    assert.equal((await f.readFields()).lastHealthCheck.getTime(), 5);
    assert.equal(await f.audit.countDocuments(), 0);
    assert.equal((await f.owner()).removeUnreachable.phase, 'settlement-intent');
});

run('publication loss is not a probe failure or a clean busy skip; feature-off keeps the legacy path', async (f, t) => {
    const { cascade, Link, lockStore, owner, check, readFields, edit } = f;
    t.mock.method(cascade, '_measureTcpLatency', async () => 12);
    // Both samples read the same already-online row; only the first may
    // publish even though status and business revision stay identical.
    await edit({ $set: { status: 'online', lastHealthCheck: new Date(4) } });
    const stale = await Link.findById(f.raw._id);
    assert.equal(await check(), true);
    assert.equal(await cascade.healthCheckLink(stale), false);
    const beforeStatusChange = await Link.findById(f.raw._id);
    await edit({ $set: { status: 'pending' } });
    assert.equal(await cascade.healthCheckLink(beforeStatusChange), false);
    assert.equal((await readFields()).status, 'pending');
    await edit({ $set: { status: 'deployed' } });
    const original = Link.updateOne;
    const update = t.mock.method(Link, 'updateOne', async (...args) => {
        const result = await original.apply(Link, args);
        assert.equal(result.matchedCount, 1);
        throw new Error('synthetic lost publication ACK');
    });
    await assert.rejects(check(), { code: 'REBUILD_HEALTH_PUBLICATION_UNCONFIRMED' });
    assert.equal(update.mock.callCount(), 1, 'no fallback status:error write');
    assert.ok(await owner(), 'original exclusion remains after an ambiguous write');
    assert.equal((await readFields()).status, 'online');
    update.mock.restore();
    await lockStore.deleteMany({ _id: 'apply' }); // Owned fixture disposal only.

    const deleteMany = lockStore.deleteMany;
    const dropAck = t.mock.method(lockStore, 'deleteMany', async (...args) => {
        await deleteMany.apply(lockStore, args);
        throw new Error('synthetic lost release ACK');
    });
    await assert.rejects(check(), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED' });
    assert.equal(dropAck.mock.callCount(), 1);
    assert.equal(await owner(), null, 'readback absence does not upgrade lost release ACK');
    dropAck.mock.restore();

    await edit({ $set: { status: 'deployed', updatedAt: new Date(1) } });
    process.env.C3_REBUILD_REMOVE_UNREACHABLE = 'true'; // Not the strict opt-in.
    await f.locks.run(async () => {
        assert.equal(await check(), true, 'legacy health does not contend on Rebuild lock');
        assert.ok((await readFields()).updatedAt.getTime() > 1, 'legacy timestamps are unchanged');
    });
});

run('scheduled link health recovers from Mongo code 50 on the first cycle at the stale cutoff', async (f, t) => {
    const { cascade, db, Link, lockStore, owner, read, readFields, raw } = f;
    const start = Date.now();
    let now = start, latency = 12;
    t.mock.method(Date, 'now', () => now);
    const locks = makeLocks();
    t.mock.method(cascade, '_measureTcpLatency', async () => latency);
    const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});

    const deletes = [];
    const client = db.connection.getClient();
    const recordDelete = ({ commandName, command }) => {
        if (commandName === 'delete' && command.delete === lockStore.name) deletes.push(command);
    };
    client.on('commandStarted', recordDelete);
    t.after(() => client.off('commandStarted', recordDelete));

    const ownersAtWrite = [];
    const nativeUpdate = Link.collection.updateOne.bind(Link.collection);
    const write = t.mock.method(Link.collection, 'updateOne', async (...args) => {
        ownersAtWrite.push(await owner());
        const result = await nativeUpdate(...args);
        // Let the real write land, then give the publisher the ambiguous result.
        if (ownersAtWrite.length === 1) throw new MongoServerError({
            code: 50, codeName: 'MaxTimeMSExpired', errmsg: 'fixture publication deadline expired',
        });
        return result;
    });
    const sweep = () => cascade.healthCheckAll(); // The link sweep invoked by the minute cron.

    await assert.rejects(sweep(), { code: 'REBUILD_HEALTH_PUBLICATION_UNCONFIRMED' });
    assert.ok(warn.mock.calls.some(({ arguments: args }) => args[0] === '[Rebuild] Link health write failed: code=50'));
    assert.equal(write.mock.callCount(), 1, 'the failed cycle must not replay or publish status:error');
    const orphan = await owner();
    assert.ok(orphan);
    assert.deepEqual(orphan, ownersAtWrite[0]);
    const first = await readFields();
    assert.equal(first.status, 'online');
    assert.equal(first.latencyMs, 12);
    assert.equal(+first.lastHealthCheck, start);
    const afterFirst = await read();
    const deletesBeforeRecovery = deletes.length;

    latency = 37;
    now = start + 119_999;
    await sweep();
    assert.equal(write.mock.callCount(), 1, 'the fresh orphan still excludes publication');
    assert.equal(deletes.length, deletesBeforeRecovery);
    assert.deepEqual(await owner(), orphan);
    assert.deepEqual(await read(), afterFirst);
    assert.equal((await locks.status()).stale, false);

    now = start + 120_000;
    const statusAtCutoff = await locks.status();
    await sweep();
    assert.equal(write.mock.callCount(), 2, 'the first eligible scheduler cycle must publish a new sample');
    assert.deepEqual(statusAtCutoff, { locked: true, stale: false });
    assert.deepEqual(orphan, { _id: 'apply', token: orphan.token, heartbeat: new Date(start),
        allowStaleUnlock: false, healthOnly: true });
    assert.notEqual(ownersAtWrite[1]?.token, orphan.token);
    assert.equal(ownersAtWrite[1]?.healthOnly, true);
    const reclamation = deletes[deletesBeforeRecovery];
    assert.deepEqual(reclamation?.deletes, [{ q: { _id: 'apply', token: orphan.token,
        $expr: { $eq: ['$$ROOT', { $literal: orphan }] } }, limit: 0, collation: { locale: 'simple' } }]);
    assert.equal(reclamation.writeConcern.w, 'majority');
    const recovered = await readFields();
    assert.equal(recovered.status, 'online');
    assert.equal(recovered.latencyMs, 37);
    assert.equal(+recovered.lastHealthCheck, now);
    assert.equal(+recovered.updatedAt, +raw.updatedAt);
    assert.equal(await owner(), null);

    // Even a much older unmarked Apply owner must survive health admission.
    const applyFailure = new Error('fixture ordinary Apply outcome unknown');
    await assert.rejects(locks.run(async (_, retain) => { retain(); throw applyFailure; }), applyFailure);
    const ordinaryOwner = await owner();
    assert.ok(ordinaryOwner);
    assert.equal(Object.hasOwn(ordinaryOwner, 'healthOnly'), false);
    now += 10 * 60 * 60 * 1000;
    assert.deepEqual(await locks.status(), { locked: true, token: ordinaryOwner.token, stale: true });
    const deletesBeforeBusy = deletes.length;
    const afterRecovery = await read();
    await sweep();
    assert.equal(write.mock.callCount(), 2);
    assert.equal(deletes.length, deletesBeforeBusy);
    assert.deepEqual(await owner(), ordinaryOwner);
    assert.deepEqual(await read(), afterRecovery);
});

run('only an Apply-blocked publication retains same-generation map color beyond real TTL', async (f, t) => {
    const { cascade, Link, locks, raw, reverseId, readFields, check, edit } = f;
    const { duringHealthApply } = require('../rebuildLinkHealthPublication');
    const { describe, pause, latency } = require('../../../public/js/network-link-state');
    const { attentionStatus } = require('../../../public/js/network/src/core/model');
    const labels = require('../../locales/ru.json').network.linkState;
    const start = Date.now();
    let now = start;
    const clock = t.mock.method(Date, 'now', () => now);
    t.mock.method(cascade, '_measureTcpLatency', async () => 12);
    t.mock.method(require('../syncService'), 'readRebuildReverseObservation', async (_node, path) => {
        const url = new URL(path, 'http://localhost');
        return { status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
            version: 1, linkId: url.pathname.split('/').at(-1), port: Number(url.searchParams.get('port')),
            challenge: url.searchParams.get('challenge'), established: true,
        }) };
    });
    const find = async id => (await cascade.getTopology()).edges.find(e => e.data.linkId === String(id)).data;
    const drawer = edge => describe(edge, labels, undefined, undefined, { now }).text;
    const busy = work => locks.run(() => duringHealthApply(work));
    const forward = raw._id;
    const checks = async id => assert.equal(await check(id), false);
    try {
        await edit({ $set: { rebuildApplied: { mode: 'forward', protocol: 'vless', listener: raw.bridgeNode, port: raw.tunnelPort,
            uuid: raw.tunnelUuid }, rebuildApplyEpoch: 'a'.repeat(32) } });
        await Link.collection.updateOne({ _id: reverseId }, { $set: { rebuildApplyEpoch: 'b'.repeat(32) } });
        const controlId = new ObjectId();
        const control = { ...await readFields(reverseId), _id: controlId, tunnelPort: 13003, tunnelUuid: randomUUID() };
        Object.assign(control.rebuildApplied, { port: control.tunnelPort, uuid: control.tunnelUuid });
        await Link.collection.insertOne(control);
        await cascade.healthCheckAll();
        await cascade.healthCheckRebuildReverse();
        const initial = await find(reverseId);
        assert.equal(initial.status, 'online');
        assert.equal(initial.observationExpiresAt, start + 90_000);
        assert.equal((await find(forward)).status, 'online');
        assert.equal((await find(controlId)).status, 'online');
        assert.equal(initial.healthPause, undefined);
        await locks.run(() => checks(reverseId)); // An unrelated lock is not evidence.
        assert.equal((await find(reverseId)).healthPause, undefined);
        now += 1;
        await busy(async () => {
            const first = await find(reverseId);
            assert.equal(first.status, 'online');
            assert.equal(pause(first, now).status, 'online');
            assert.match(drawer(first), /✅ Работает.*проверка приостановлена на время применения/);
            assert.equal((await find(controlId)).healthPause.until, start + 45_001);
            now += 30_000;
            await checks(reverseId);
            await cascade.healthCheckAll();
            const stored = await readFields(reverseId);
            assert.equal(+stored.rebuildReverseObservation.observedAt, start);
            now = start + 125_000;
            const paused = await find(reverseId);
            assert.equal(paused.status, 'deployed');
            assert.equal(paused.observationExpiresAt, undefined);
            assert.equal(attentionStatus('link', paused, now), 'deployed');
            assert.equal(latency(paused, now), null);
            assert.deepEqual(Object.keys(paused.healthPause).sort(), ['checkedAt', 'latencyMs', 'status', 'until']);
            assert.equal(pause(paused, now).status, 'online');
            assert.match(drawer(paused), /✅ Работает.*проверка приостановлена на время применения/);
            assert.equal(pause(await find(forward), now).latencyMs, 12);
            const stale = await find(controlId);
            assert.equal(stale.healthPause, undefined, 'a stale unblocked link must not inherit the pause');
            assert.match(drawer(stale), /^Нет свежих данных · последняя проверка \d{2}:\d{2}$/);
            // An edit or an epoch-only replacement on the same endpoints invalidates the old stamp.
            for (const [key, value] of [['updatedAt', new Date(2)], ['rebuildApplyEpoch', 'c'.repeat(32)]]) {
                await Link.collection.updateOne({ _id: reverseId }, { $set: { [key]: value } });
                assert.equal((await find(reverseId)).healthPause, undefined, key);
                await Link.collection.updateOne({ _id: reverseId }, { $set: { [key]: stored[key] } });
            }
        });
        now += 10_000;
        assert.equal((await find(reverseId)).healthPause.until, start + 200_000);
        assert.match(drawer(await find(reverseId)), /проверка приостановлена на время применения/);
        assert.equal(await check(reverseId), true);
        assert.equal((await find(reverseId)).healthPause, undefined, 'first acknowledged publication replaces the retained sample');
        assert.equal((await find(reverseId)).status, 'online');
        assert.ok((await find(forward)).healthPause, 'one link publishing does not resume a sibling');
        now = start + 200_000;
        assert.equal((await find(forward)).healthPause, undefined, 'bounded release grace');
        await busy(async () => { await cascade.healthCheckAll(); assert.equal((await find(forward)).healthPause, undefined); });
        process.env.C3_REBUILD_REMOVE_UNREACHABLE = 'true';
        await busy(async () => assert.equal((await find(reverseId)).healthPause, undefined));
    } finally { clock.mock.restore(); }
});
