'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { setImmediate: tick } = require('node:timers/promises');
const test = require('node:test');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { createRebuildOperationStore } = require('../../services/rebuildOperationStore');
const { base, mount, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');

const portal = '1'.repeat(24), relay = '2'.repeat(24), linkId = 'a'.repeat(24);
const deploy = base + '/topology/deploy';
const opaque = 'b'.repeat(64);
const post = (app, id, options = {}) => app.send(deploy, { method: 'POST', id, body: { expectedPreview: opaque, linkId }, ...options });
const deferred = () => Promise.withResolvers();
async function terminal(app, id) {
    for (let i = 0; i < 50; i++) {
        const response = await app.poll(id);
        if (response.status === 200 && response.body.status !== 'running') return response.body;
        await tick();
    }
    assert.fail('journal did not settle');
}

function ordinary() {
    const link = { _id: linkId, portalNode: portal, bridgeNode: relay, active: true };
    const fixtureUuid = 'e10ffaa0-ec04-4469-9606-7f5eb64dee40';
    const pair = id => ['main', 'bridge'].map(profile => ({ nodeId: id, profile, config: { inbounds: [],
        outbounds: [{ tag: 'blackhole' }], fixtureUuid, other: 'private-config-key' } }));
    const active = new Map([portal, relay].map(id => [id, pair(id)]));
    const calls = [], hooks = {};
    const d = { global: fn => fn(async () => {}), withNodes: (_, fn) => fn(), links: async () => [link],
        build: async ids => ({ candidates: ids.flatMap(pair) }), nodeName: id => id === portal ? 'Портал 1' : 'Relay 2',
        read: async (id, profile, before) => structuredClone(await hooks.read?.(id, profile, before) ?? active.get(id).find(row => row.profile === profile).config),
        stagePair: async id => { calls.push(['stage', id]); },
        prepareActivation: async () => { calls.push(['prepared']); },
        persistKeys: async () => { calls.push(['keys']); },
        putPair: async (id, pair) => { calls.push(['put', id]); active.set(id, structuredClone(pair)); await hooks.put?.(id); },
        finish: async () => { calls.push(['finish']); await hooks.finish?.(); },
    };
    const service = { execute: req => runRebuild(d, req) };
    return { service, calls, hooks, d, fixtureUuid };
}

test('mounted lost reply: real runGraph continues, poll sees distinct node phases, duplicate never reenters', async t => {
    const f = ordinary(), store = persistence(), id = randomUUID();
    const app = await mount(t, f.service, store.operations);
    const body = { linkId, expectedPreview: (await f.service.execute({ linkId, preview: true })).previewId };
    const gate = deferred(), started = deferred();
    f.hooks.put = async node => { if (node === portal) { started.resolve(); await gate.promise; } };
    const write = post(app, id, { body });
    const lost = assert.rejects(write.result, /fixture client dropped|socket hang up/);
    await started.promise;
    let status;
    for (let i = 0; i < 50; i++) {
        await tick();
        status = await app.poll(id);
        if (status.body.current?.step === 'publish') break;
    }
    assert.equal(status.headers['cache-control'], 'no-store');
    assert.equal(status.headers['access-control-allow-origin'], undefined);
    assert.equal(status.body.status, 'running');
    assert.equal(status.body.total, 12);
    assert.deepEqual(status.body.current, { step: 'publish', nodeName: 'Портал 1', index: 1, count: 2 });
    assert.equal(status.body.events.some(e => e.step === 'publish' && e.result === 'succeeded'), false);
    assert.equal((await app.poll(id, 'other')).status, 404);
    assert.equal((await app.poll(id, 'actor')).status, 404);
    assert.equal((await app.poll(id, 'api')).status, 403);
    const duplicate = await app.send(base + `/links/${linkId}/deploy`, { method: 'POST', id, body }).result;
    assert.equal(duplicate.body.error.code, 'REBUILD_APPLY_ID_IN_USE');
    write.req.destroy(Error('fixture client dropped'));
    await lost;
    gate.resolve();
    const reader = await mount(t, f.service, store.newStore());
    for (let i = 0; i < 50; i++) {
        status = await reader.poll(id);
        if (status.body.status === 'succeeded') break;
    }
    assert.deepEqual([status.body.status, status.body.completed, status.body.total, status.body.percent], ['succeeded', 12, 12, 100]);
    assert.deepEqual(Object.keys(status.body).sort(), ['completed', 'current', 'events', 'kind', 'operationId', 'percent', 'status', 'total']);
    for (const phase of ['prepare', 'publish', 'verify']) assert.deepEqual(status.body.events.filter(e =>
        e.step === phase && e.nodeName && e.result === 'succeeded').map(e => [e.nodeName, e.index, e.count]), [['Портал 1', 1, 2], ['Relay 2', 2, 2]]);
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'succeeded' });
    assert.equal((await reader.status(id)).status, 404);
    assert.equal((await app.poll(id, 'same', 'https://wrong.invalid')).status, 403);
    assert.deepEqual(f.calls, [['stage', portal], ['stage', relay], ['prepared'], ['keys'], ['put', portal], ['put', relay], ['finish']]);
    for (const payload of [JSON.stringify(status.body), JSON.stringify([...store.rows.values()])]) {
        for (const secret of [portal, relay, linkId, body.expectedPreview, f.fixtureUuid, 'private-config-key', 'fixture-private-'])
            assert(!payload.includes(secret));
    }
    assert.equal(store.commands.length, 1);
});

test('opt-in only after the existing auth/CSRF and Apply admission: legacy ID lookup unchanged', async t => {
    const store = persistence(), calls = [];
    const app = await mount(t, { execute: async input => {
        calls.push(input); return { allowed: true, previewId: input.expectedPreview };
    } }, store.operations);
    for (const [options, status] of [[{ csrf: 'bad' }, 403], [{ session: 'anonymous' }, 401], [{ session: 'api' }, 400]]) {
        const id = randomUUID();
        assert.equal((await post(app, id, options).result).status, status);
        assert.equal((await app.poll(id)).status, 404);
    }
    const legacy = randomUUID();
    const receipt = await post(app, legacy, { journal: false }).result;
    assert.equal(receipt.body.operationId, legacy);
    assert.deepEqual((await app.status(legacy)).body, { operationId: legacy, status: 'succeeded' });
    assert.equal((await app.poll(legacy)).status, 404);
    assert.equal(store.commands.length, 0);
    assert.equal(calls.length, 1);
    assert.equal(Object.hasOwn(calls[0], 'progress'), false);

    for (const [method, path, fields, kind] of [
        ['POST', base + '/chain/deploy', { linkId }, 'apply'],
        ['POST', base + `/links/${linkId}/deploy`, {}, 'apply'],
        ['POST', deploy, { nodeId: portal, acceptClientChanges: opaque }, 'apply'],
        ['DELETE', base + `/links/${linkId}`, {}, 'delete'],
    ]) {
        const expectedPreview = opaque.repeat(2), id = randomUUID();
        const write = await app.send(path, { method, id, body: { ...fields, expectedPreview } }).result;
        assert.equal(write.status, 200);
        assert.equal(write.body.previewId, expectedPreview);
        if (kind === 'delete') {
            assert.equal(write.body.deleted, linkId);
            assert.equal((await app.status(id)).status, 404);
        } else assert.equal(write.body.operationId, id);
        assert.equal((await terminal(app, id)).kind, kind);
    }
    assert.equal(calls[3].nodeId, portal);
    assert.equal(calls[3].acceptClientChanges, opaque);
    assert.equal(calls[4].remove, true);
    assert.equal(calls[4].linkId, linkId);
});

test('delete runs the graph; a failed readback is red/unknown and never an existing Apply receipt', async t => {
    const f = ordinary(), store = persistence(), id = randomUUID();
    const app = await mount(t, f.service, store.operations);
    const expectedPreview = (await f.service.execute({ linkId, preview: true, remove: true })).previewId;
    f.d.nodeName = () => f.fixtureUuid;
    f.hooks.read = (_id, _profile, before) => before ? undefined : { wrong: true };
    const reply = await app.send(base + `/links/${linkId}`, { method: 'DELETE', id, body: { expectedPreview } }).result;
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_READBACK_MISMATCH');
    const p = await terminal(app, id);
    assert.equal(p.kind, 'delete');
    assert.equal(p.status, 'unknown');
    assert.equal(p.error, 'readback-mismatch');
    assert.deepEqual(p.current, { step: 'verify', nodeName: null, index: 1, count: 2 });
    assert(p.percent < 100);
    assert(!JSON.stringify([p, ...store.rows.values()]).includes(f.fixtureUuid));
    assert.equal((await app.status(id)).status, 404);
    assert.equal(Object.hasOwn(store.rows.get(id), 'expiresAt'), false);
});

test('journal insert and terminal ACK faults cannot change the acknowledged business reply', async t => {
    const store = persistence(), f = ordinary();
    const app = await mount(t, f.service, store.operations);
    const expectedPreview = (await f.service.execute({ linkId, preview: true })).previewId;
    const body = { linkId, expectedPreview };
    for (const mode of ['lostInsert', 'lostTerminal']) {
        const id = randomUUID();
        store.faults.lostInsert = mode === 'lostInsert';
        store.faults.afterUpdate = state => { if (state.status !== 'running') throw Error('fixture-private journal ACK'); };
        const result = await post(app, id, { body }).result;
        assert.equal(result.status, 200);
        assert.equal(result.body.previewId, expectedPreview);
        assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'succeeded' });
        assert.equal((await app.poll(id)).body.status, mode === 'lostInsert' ? 'running' : 'succeeded');
    }
    assert.equal(f.calls.filter(([action]) => action === 'finish').length, 2);
});

test('retention keeps 50 settled details per owner and never prunes running or uncertain rows', async () => {
    const { operations, rows, advance } = persistence();
    const binding = 'f'.repeat(64), active = randomUUID(), unknown = randomUUID(), foreign = randomUUID();
    const ids = Array.from({ length: 52 }, randomUUID);
    operations.track(active, binding, 'apply');
    await operations.track(unknown, binding, 'apply').finish('unknown');
    await operations.track(foreign, 'e'.repeat(64), 'apply').finish('succeeded');
    for (const id of ids) {
        advance(1);
        await operations.track(id, binding, 'apply').finish('succeeded');
    }
    assert.equal([...rows.values()].filter(row => row.finishedAt && row.binding === binding).length, 50);
    assert.equal(rows.has(ids[0]), false);
    assert.equal(rows.has(foreign), true);
    assert.equal(Object.hasOwn(rows.get(active), 'expiresAt'), false);
    assert.equal(Object.hasOwn(rows.get(unknown), 'expiresAt'), false);
    const newest = ids.at(-1), ttlMs = 30 * 24 * 60 * 60 * 1000;
    assert.equal(+rows.get(newest).expiresAt - +rows.get(newest).finishedAt, ttlMs);
    advance(ttlMs);
    assert.equal(await operations.get(newest, binding), null);
    assert.equal((await operations.get(active, binding)).status, 'unknown');
    assert.equal((await operations.get(unknown, binding)).status, 'unknown');
});

test('native Mongo journal survives a fresh reader and enforces settled retention', { skip: !process.env.C3_MONGOD }, async t => {
    const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const model = require('../../models/rebuildOperationModel');
    await model.init();
    const binding = 'd'.repeat(64), uncertain = randomUUID();
    let ms = Date.now();
    const writer = createRebuildOperationStore({ now: () => new Date(ms) });
    await writer.track(uncertain, binding, 'delete').finish('unknown');
    const settled = [];
    for (let i = 0; i < 51; i++) {
        settled.push(randomUUID()); ms++;
        await writer.track(settled.at(-1), binding, 'apply').finish('succeeded');
    }
    const reader = createRebuildOperationStore();
    assert.equal((await reader.get(settled.at(-1), binding)).percent, 100);
    assert.equal(await reader.get(settled[0], binding), null);
    assert.equal((await reader.get(uncertain, binding)).status, 'unknown');
    const collection = mongo.connection.db.collection(model.collection.name);
    assert.equal(await collection.countDocuments({ binding, status: 'succeeded' }), 50);
    assert.equal((await collection.indexes()).find(index => index.key.expiresAt === 1)?.expireAfterSeconds, 0);
    assert(mongo.commands.some(c => c.name === 'insert' && c.collection === model.collection.name && c.writeConcern?.w === 'majority'));
});
