'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash, randomUUID } = require('node:crypto');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { saveRebuildChainDraft, readRebuildChainDraft, cancelRebuildChainDraft } = require('../rebuildChainDraft');
const { readRelayReserveDraft, saveRelayReserveDraft } = require('../rebuildRelayReserveDraft');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, COLLECTION } = require('../rebuildShortLinkScope');
const { transactOnce } = require('../rebuildRelayInstallTransaction');
const { appliedLink } = require('../rebuildAppliedLink');
const { makeLocks } = require('../rebuildLocks');

const [P, R1, R2, B, A] = [1, 2, 3, 4, 5].map(i => i.toString(16).padStart(24, '0'));
const oid = value => new ObjectId(value);
const text = value => String(value);
const refused = { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' };
const write = { writeConcern: { w: 'majority' } };
const read = { readPreference: 'primary', readConcern: { level: 'majority' } };
const owner = 'a'.repeat(64);
const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1' };
const edge = (portalNodeId, bridgeNodeId, options) => ({ portalNodeId, bridgeNodeId, tunnelSecurity: 'none', ...options });
const selectors = { enabled: true, domains: ['domain:geo.invalid', 'full:second.invalid'], geoip: ['198.51.100.0/24', 'ru'] };
const draft = () => ({ batchId: randomUUID(), portalId: P, relayIds: [R1], gatewayIds: [B, A], reserveRelayId: R2,
    links: [edge(P, R1), edge(R1, B), edge(R1, A, { tunnelPort: 10087, geoRouting: selectors })] });

function card(id, role, i) {
    return { _id: oid(id), name: `${role} ${i}`, type: 'xray', active: true, cascadeRole: role, port: 443,
        ip: `192.0.2.${i}`, ipv6: `2001:db8::${i}`, machineId: String(i).repeat(32), sshHostKeySha256: 'a'.repeat(64),
        xray: { apiPort: 61000, security: 'none', transport: 'tcp', inboundTag: 'client' } };
}

test('simple fork draft and dedicated reserve save/read/withdraw use native Mongo transactions', {
    skip: !process.env.C3_MONGOD && 'requires the private Mongo replica-set fixture', timeout: 40_000,
}, async t => {
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node, RelayL2tpState: State } = mongo.models;
    const service = { locks: makeLocks(), execute() { assert.fail('draft dispatched a native operation'); } };
    const models = { Link, Node, State, service, env, allowSimpleFork: true };
    const cards = [card(P, 'portal', 1), card(R1, 'relay', 2), card(R2, 'relay', 3), card(B, 'bridge', 4), card(A, 'bridge', 5)];
    await Node.collection.insertMany(cards, write);
    const rows = () => Link.collection.find({}, read).sort({ _id: 1 }).toArray();
    const unavailable = draft();
    unavailable.links[2].ipVersion = 6;
    await Node.collection.updateOne({ _id: oid(R2) }, { $unset: { ipv6: '' } }, write);
    await assert.rejects(saveRebuildChainDraft(models, owner, unavailable), { code: 'REBUILD_RELAY_RESERVE_FAMILY_ADDRESS_REQUIRED' });
    await Node.collection.updateOne({ _id: oid(R2) }, { $set: { ipv6: cards[2].ipv6 } }, write);
    assert.deepEqual(await rows(), []);
    const saved = await saveRebuildChainDraft(models, owner, draft());
    assert.equal(saved.reserveRelayId, R2);
    assert.equal(saved.linkIds.length, 3);
    assert.deepEqual(await readRebuildChainDraft(models, owner, saved.batchId), saved);
    const pending = await rows();
    assert.deepEqual(saved.linkIds.map(id => {
        const row = pending.find(row => text(row._id) === id);
        assert.equal(row.rebuildApplied, null);
        assert.ok(!Object.hasOwn(row, 'rebuildRelayReserve') && !Object.hasOwn(row, 'rebuildRelayReserveFor'));
        return [text(row.portalNode), text(row.bridgeNode)];
    }), [[P, R1], [R1, B], [R1, A]]);
    const [linkId, defaultId, geoId] = saved.linkIds;
    await assert.rejects(saveRelayReserveDraft(models, linkId, { nodeId: R2 }), refused);
    assert.deepEqual(await rows(), pending, 'reserve cannot precede the ordinary stock settlement');
    await assert.rejects(saveRelayReserveDraft(models, linkId, { nodeId: R2, geoOutboundLinkId: geoId }), { code: 'REBUILD_INVALID_REQUEST' });

    // Supply the existing stock receipt without invoking Apply or a host.
    for (const row of pending) {
        const $set = { status: 'deployed', rebuildApplied: appliedLink(row), rebuildAppliedMainSha256: 'e'.repeat(64),
            rebuildApplyEpoch: 'f'.repeat(32) };
        await Link.collection.updateOne({ _id: row._id }, { $set }, write);
    }
    // A legacy Geo row can have only one of the selector arrays. Copy omission,
    // spelling and order, not the compiler's normalized selector projection.
    await Link.collection.updateOne({ _id: oid(geoId) }, { $set: { ipVersion: 6,
        geoRouting: { enabled: true, domains: ['full:second.invalid', 'geo-category'] } } }, write);
    const stock = await rows();
    const stockGeo = stock.find(row => text(row._id) === geoId).geoRouting;
    // Verify the actual Mongo null result and the real private-field query
    // projection before any snapshot record is seeded.
    assert.equal(Object.hasOwn((await readRelayReserveDraft(models, R1)).chains[0], 'snapshotMissing'), false);
    await assert.rejects(saveRelayReserveDraft(models, linkId, { nodeId: R2 }), { code: 'REBUILD_RESERVE_SNAPSHOT_MISSING' });
    assert.deepEqual(await rows(), stock);
    assert.equal(await Link.db.db.collection(COLLECTION).findOne({}, read), null);
    const installed = cards.filter(row => text(row._id) !== R2);
    const snapshotInput = { nodes: installed, links: stock, observed: installed.flatMap(card =>
        ['main', 'bridge'].map(profile => ({ nodeId: text(card._id), profile, sha256: 'e'.repeat(64) }))) };
    const snapshot = createAppliedLinkScopeSnapshot(snapshotInput);
    const snapshots = createLinkScopeSnapshotStore({ Link });
    const firstCommand = mongo.commands.length;
    assert.equal(await snapshots.read(snapshotInput), null);
    const captured = await transactOnce(Link, Node, session => snapshots.stage({ ...snapshotInput, session, insertOnly:true }));
    const { generation, ...evidence } = captured;
    assert.match(generation, /^[a-f0-9]{32}$/);
    assert.deepEqual(evidence, snapshot);
    assert.deepEqual(await snapshots.read(snapshotInput), captured);
    await assert.rejects(transactOnce(Link, Node, session => snapshots.stage({ ...snapshotInput, session, insertOnly:true })), refused);
    assert.deepEqual(await snapshots.read(snapshotInput), captured);
    const captureCommands = mongo.commands.slice(firstCommand);
    assert.equal(captureCommands.filter(c => c.name === 'insert' && c.collection === COLLECTION).length,1);
    assert.equal(captureCommands.filter(c => c.name === 'commitTransaction').length,1);
    assert.equal(captureCommands.filter(c => c.name === 'abortTransaction').length,1);
    const majorityFinds = captureCommands.filter(c => c.collection === COLLECTION && c.name === 'find' && c.autocommit === undefined);
    assert.equal(majorityFinds.length,3);
    assert.ok(majorityFinds.every(c => c.readConcern?.level === 'majority' &&
        (c.readPreference === undefined || c.readPreference.mode === 'primary') && c.filterFields.join(',') === '_id'));
    const { allowSimpleFork: _optIn, ...legacyOnly } = models;
    assert.deepEqual(await readRelayReserveDraft(legacyOnly, R1), { chains: [] });
    await assert.rejects(saveRelayReserveDraft(legacyOnly, linkId, { nodeId: R2 }), refused);
    assert.deepEqual(await rows(), stock);
    const option = { nodeId: R2, name: 'relay 3' };
    const dto = (reserveNodeId, appliedReserveNodeId, options = [option]) => ({ linkId, gatewayId: B, gatewayName: 'bridge 4',
        geoGatewayId: A, geoGatewayName: 'bridge 5', reserveNodeId, appliedReserveNodeId, options });
    assert.deepEqual(await readRelayReserveDraft(models, R1), { chains: [dto(null, null)] });
    const open = await saveRelayReserveDraft(models, linkId, { nodeId: R2 });
    assert.deepEqual(open, dto(R2, null));
    assert.deepEqual(await readRelayReserveDraft(models, R1), { chains: [open] });
    const attached = await rows();
    const anchor = attached.find(row => text(row._id) === linkId);
    const marker = Object.fromEntries(Object.entries(anchor.rebuildRelayReserve).map(([key, value]) => [key, text(value)]));
    const owned = attached.filter(row => text(row.rebuildRelayReserveFor) === linkId);
    assert.deepEqual(Object.keys(marker).sort(), ['geoOutboundLinkId', 'inboundLinkId', 'nodeId', 'outboundLinkId']);
    assert.equal(marker.nodeId, R2);
    assert.equal(owned.length, 3);
    const byId = new Map(owned.map(row => [text(row._id), row]));
    const pair = [marker.inboundLinkId, marker.outboundLinkId, marker.geoOutboundLinkId].map(id => byId.get(id));
    assert.deepEqual(pair.map(row => [text(row.portalNode), text(row.bridgeNode), row.ipVersion ?? 4, row.rebuildApplied]),
        [[P, R2, 4, null], [R2, B, 4, null], [R2, A, 6, null]]);
    assert.deepEqual(pair[2].geoRouting, stockGeo);
    assert.notEqual(pair[1].tunnelPort, pair[2].tunnelPort);
    assert.deepEqual(attached.filter(row => [defaultId, geoId].includes(text(row._id))), stock.filter(row => [defaultId, geoId].includes(text(row._id))));
    const graphInput = { links: attached, nodes: cards, refuseAmbiguousDefault: true };
    const graph = compileRebuildGraph({ ...graphInput, allowSimpleFork: true });
    const plan = graph.relayReserves.get(linkId);
    assert.deepEqual([plan.primaryExit.id, plan.reserveExit.id, plan.primaryGeoExit.id, plan.reserveGeoExit.id, plan.geoGatewayId],
        [defaultId, marker.outboundLinkId, geoId, marker.geoOutboundLinkId, A]);
    assert.throws(() => composeRebuildProfiles(graphInput), refused, 'ordinary composer must not consume the fork plan');
    assert.deepEqual(await saveRelayReserveDraft(models, linkId, { nodeId: R2 }), open, 'retry keeps the exact roster');
    assert.deepEqual(await rows(), attached);

    const geoLink = byId.get(marker.geoOutboundLinkId);
    for (const [update, code] of [
        [{ $set: { 'geoRouting.domains': [...stockGeo.domains].reverse() } }, refused],
        [{ $set: { 'geoRouting.extra': 'not a supported selector' } }, refused],
        [{ $set: { active: false } }, refused],
        [{ $set: { ipVersion: 4 } }, { code: 'REBUILD_PATH_GROUP_INVALID' }],
        [{ $set: { tunnelPort: pair[1].tunnelPort } }, refused],
        [{ $unset: { rebuildRelayReserveFor: '' } }, refused],
    ]) {
        await Link.collection.updateOne({ _id: geoLink._id }, update, write);
        const tampered = await rows();
        await assert.rejects(readRelayReserveDraft(models, R1), code);
        await assert.rejects(saveRelayReserveDraft(models, linkId, { nodeId: null }), code);
        assert.deepEqual(await rows(), tampered);
        await Link.collection.replaceOne({ _id: geoLink._id }, geoLink, write);
    }
    for (const corrupt of [
        { ...anchor.rebuildRelayReserve, extra: {} },
        { ...anchor.rebuildRelayReserve, geoOutboundLinkId: null },
        { ...anchor.rebuildRelayReserve, geoOutboundLinkId: anchor.rebuildRelayReserve.outboundLinkId },
        { ...anchor.rebuildRelayReserve, outboundLinkId: anchor.rebuildRelayReserve.geoOutboundLinkId,
            geoOutboundLinkId: anchor.rebuildRelayReserve.outboundLinkId },
    ]) {
        await Link.collection.updateOne({ _id: anchor._id }, { $set: { rebuildRelayReserve: corrupt } }, write);
        const malformed = await rows();
        await assert.rejects(readRelayReserveDraft(models, R1), refused);
        await assert.rejects(saveRelayReserveDraft(models, linkId, { nodeId: null }), refused);
        assert.deepEqual(await rows(), malformed);
    }
    await Link.collection.replaceOne({ _id: anchor._id }, anchor, write);
    assert.deepEqual(await saveRelayReserveDraft(models, linkId, { nodeId: null }), dto(null, null));
    assert.deepEqual((await rows()).map(row => { if (text(row._id) === linkId) delete row.rebuildRelayReserve; return row; }), stock);
    await saveRelayReserveDraft(models, linkId, { nodeId: R2 });
    const [appliedAnchor] = (await rows()).filter(row => text(row._id) === linkId);
    await Link.collection.updateOne({ _id: appliedAnchor._id }, { $set: { rebuildAppliedRelayReserve: appliedAnchor.rebuildRelayReserve } }, write);
    for (const row of (await rows()).filter(row => text(row.rebuildRelayReserveFor) === linkId)) {
        await Link.collection.updateOne({ _id: row._id }, { $set: { rebuildApplied: appliedLink(row) } }, write);
    }
    const beforeWithdraw = await rows();
    const withdrawn = await saveRelayReserveDraft(models, linkId, { nodeId: null });
    assert.deepEqual(withdrawn, dto(null, R2, []));
    assert.deepEqual(await readRelayReserveDraft(models, R1), { chains: [withdrawn] });
    assert.deepEqual(await rows(), beforeWithdraw.map(row => text(row._id) === linkId ? { ...row, rebuildRelayReserve: null } : row));
    await assert.rejects(cancelRebuildChainDraft(models, owner, saved.batchId), { code: 'REBUILD_CHAIN_DRAFT_CHANGED' });
    assert.ok(mongo.commands.some(c => c.name === 'commitTransaction' && c.writeConcern?.w === 'majority'));
});


test('chain draft cancellation preserves the lock, transaction and readback protocol with progress', async t => {
    const batchId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const member = { _id: oid(R1), portalNode: oid(P), bridgeNode: oid(B),
        rebuildApplied: null, status: 'pending', active: true, autoDeploy: false };
    const bytes = BSON.serialize(member);
    const saved = { _id: batchId, owner, version: 1, state: 'saved', reserveRelayId: null,
        members: [{ _id: member._id, digest: createHash('sha256').update(bytes).digest('hex') }] };
    let events;
    t.mock.method(require('../cascadeService'), '_invalidateTopologyCache', () => events.push('invalidate'));
    async function cancel(tracked) {
        events = [];
        let row = saved, link = member, lock, active;
        const stages = [], plans = [];
        const scope = (options, work) => {
            if (options.session) assert.equal(options.session, session);
            return work();
        };
        const session = {
            transaction: { transition() { events.push('transition'); active = false; } },
            startTransaction(options) { events.push(['begin', options]); active = true; },
            inTransaction() { return active; },
            async abortTransaction() { events.push('abort'); active = false; },
            async endSession() { events.push('end'); },
        };
        const store = {
            async insertOne(row, opts) { events.push(['lock', row.allowStaleUnlock, opts]); lock = row; return { acknowledged: true }; },
            async findOne({ _id, token }, opts) {
                events.push(['verify-lock', _id, opts]); assert.equal(token, lock.token); return lock;
            },
            async deleteMany({ _id, token }) {
                events.push(['unlock', _id]); assert.equal(token, lock.token); lock = undefined;
                return { acknowledged: true, deletedCount: 1 };
            },
        };
        const drafts = {
            async findOne(filter, options) { return scope(options, () => {
                events.push(['read-draft', filter, !!options.session]); return row;
            }); },
            async replaceOne(filter, next, options) { return scope(options, () => {
                events.push(['tombstone', filter, next]); row = next;
                return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
            }); },
        };
        const db = {
            collection() { return store; }, db: { collection() { return drafts; } },
            async startSession() { events.push('session'); return session; },
            getClient() { return { db(name) { return { async command(cmd, options) { return scope(options, () => {
                events.push(['commit', name, cmd]); return { ok: 1 };
            }); } }; } }; },
        };
        const query = (name, filter, rows) => ({ select() { return this; }, session(value) { assert.equal(value, session); return this; },
            maxTimeMS() { return this; }, async lean() { events.push([name, filter]); return rows; } });
        const Link = { db, find: filter => query('links', filter, link ? [link] : []), collection: {
            find(filter, options) { return { async toArray() { return scope(options, () => {
                events.push(['read-links', filter, !!options.session, options.raw]); return link ? [bytes] : [];
            }); } }; },
            async deleteMany(filter, options) { return scope(options, () => {
                events.push(['delete-links', filter]); assert.ok(link); link = undefined;
                return { acknowledged: true, deletedCount: 1 };
            }); },
        } };
        const Node = { db, find: filter => query('nodes', filter, []) };
        const progress = tracked ? { advance: step => stages.push(step), plan: steps => plans.push(steps) } : undefined;
        const result = await cancelRebuildChainDraft({ Link, Node, State: { db }, service: { locks: makeLocks(store) }, progress }, owner, batchId);
        assert.equal(lock, undefined);
        assert.equal(link, undefined);
        assert.deepEqual(result, { batchId, deleted: true });
        assert.deepEqual(stages, tracked ? ['draft-save', 'verify', 'finish'] : []);
        assert.deepEqual(plans, tracked ? [stages] : []);
        return { events, result, row };
    }
    assert.deepEqual(await cancel(true), await cancel(false));
});
