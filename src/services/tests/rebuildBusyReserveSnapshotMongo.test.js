'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { relayReserveOpening } = require('../rebuildRelayReserveScope');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, COLLECTION } = require('../rebuildShortLinkScope');
const { transactOnce } = require('../rebuildRelayInstallTransaction');
const { settleRelayReserve } = require('../rebuildRelayReserveSettlement');
const { appliedLink } = require('../rebuildAppliedLink');

const sid = n => n.toString(16).padStart(24, '0');
const [P, R1, R2, A, B, C, OWN, PA, RA, RB, RI, SA, SB] = [1, 2, 3, 4, 5, 6, 9, 12, 13, 14, 8, 16, 17].map(sid);
const read = { readPreference: 'primary', readConcern: { level: 'majority' } };
const write = { writeConcern: { w: 'majority' } };
const sha = config => createHash('sha256').update(JSON.stringify(config)).digest('hex');
const text = value => String(value);
const key = row => `${row.nodeId}:${row.profile}`;
const geoRouting = { enabled: true, domains: ['domain:geo.fixture.invalid'] };
const directState = { node: R2, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1,
    tproxyPort: 12456, secretRevision: 1, routeGroup: null, activePathKey: null };
const marker = { nodeId: new ObjectId(R2), inboundLinkId: new ObjectId(RI), outboundLinkId: new ObjectId(SA), geoOutboundLinkId: new ObjectId(SB) };
const owned = [RI, SA, SB];
const codes = { refused: { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED' }, mismatch: { code: 'REBUILD_READBACK_MISMATCH' } };

function build() {
    const card = (id, cascadeRole, i) => ({ _id: new ObjectId(id), type: 'xray', active: true, cascadeRole,
        ip: `192.0.2.${i}`, machineId: String(i).repeat(32), sshHostKeySha256: 'a'.repeat(64), port: 443,
        xray: { apiPort: 61000, security: 'none', transport: 'tcp', inboundTag: 'client' } });
    const nodes = [card(P, 'portal', 1), card(R1, 'relay', 2), card(R2, 'relay', 3),
        card(A, 'bridge', 4), card(B, 'bridge', 5), card(C, 'bridge', 6)];
    const link = (id, source, target, tunnelPort, extra) => ({ _id: new ObjectId(id), portalNode: new ObjectId(source),
        bridgeNode: new ObjectId(target), active: true, mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless',
        tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelUuid: `0826c8bb-aac5-4d72-8da5-${id.slice(-12)}`, tunnelPort, status: 'pending',
        priority: 100, ...extra });
    const rawPortal = [link(PA, P, R1, 10200), link(RA, R1, A, 10201), link(RB, R1, B, 10202, { geoRouting })];
    const rawOwn = [link(OWN, R2, C, 10300)];
    const rawOwned = [link(RI, P, R2, 10400, { priority: 110 }), link(SA, R2, A, 10401), link(SB, R2, B, 10402, { geoRouting })]
        .map(row => ({ ...row, rebuildRelayReserveFor: new ObjectId(PA), rebuildApplied: null }));
    const portalNodes = nodes.filter(n => [P, R1, A, B].includes(text(n._id)));
    const ownNodes = nodes.filter(n => [R2, C].includes(text(n._id)));
    const stock = (nodes, links, states = []) => ({ nodes, links, followRelayStates: states, controlPlaneAddresses: ['192.0.2.7'] });
    const compose = input => composeRebuildProfiles(input);
    const withReceipts = (rows, candidates) => rows.map(row => ({ ...row, status: 'deployed', rebuildApplied: appliedLink(row),
        rebuildApplyEpoch: '1'.repeat(32), rebuildAppliedMainSha256: sha(candidates.find(p => key(p) === `${row.portalNode}:main`).config) }));
    const observe = candidates => candidates.map(p => ({ nodeId: p.nodeId, profile: p.profile, sha256: sha(p.config) }));
    const portal = withReceipts(rawPortal, compose(stock(portalNodes, rawPortal)));
    const own = withReceipts(rawOwn, compose(stock(ownNodes, rawOwn, [directState])));
    const detached = [...compose(stock(portalNodes, portal)), ...compose(stock(ownNodes, own, [directState]))];
    // Fixture-only profile overlay. This exercises exact existing v2 snapshot
    // receipts, not a new network composer or the physical DIRECT writer.
    const attached = detached.map(p => [P, R2].includes(p.nodeId) && p.profile === 'main'
        ? { ...p, config: { ...p.config, remarks: 'fictional changed MAIN' } } : p);
    const detachedObserved = observe(detached), attachedObserved = observe(attached);
    const selected = (rows, nodes) => rows.filter(row => nodes.some(node => text(node._id) === text(row.portalNode)));
    const render = (rows, nodes, candidates, observed, states, retainedSourcePins) => {
        const includes = p => nodes.some(node => text(node._id) === p.nodeId);
        return createAppliedLinkScopeSnapshot({ nodes, links: rows, candidates: candidates.filter(includes),
            observed: observed.filter(includes), composition: { followRelayStates: states }, retainedSourcePins });
    };
    const primary = render(portal, portalNodes, detached, detachedObserved, []);
    const secondary = render(own, ownNodes, detached, detachedObserved, [directState]);
    const profiles = adding => detachedObserved.map((p, i) => ({ nodeId: p.nodeId, profile: p.profile,
        beforeSha256: (adding ? p : attachedObserved[i]).sha256, afterSha256: (adding ? attachedObserved[i] : p).sha256 }));
    const plan = (direction, snapshot, additionalPredecessor, overridden) => ({ simple: true, directNodeId: R2, direction,
        linkId: PA, ownedLinkIds: owned, snapshotId: snapshot._id, profiles: profiles(direction === 'add'),
        snapshotTransition: { nodes, additionalPredecessor,
            successors(rows, observed) {
                if (overridden) return overridden(rows, observed);
                if (direction === 'add') return [render(rows, nodes, attached, observed, [directState],
                    new Map([[OWN, own[0].rebuildAppliedMainSha256]]))];
                return [render(selected(rows, portalNodes), portalNodes, detached, observed, []),
                    render(selected(rows, ownNodes), ownNodes, detached, observed, [directState])];
            } } });
    return { nodes, ownNodes, portalNodes, detached, attached, detachedObserved, attachedObserved, primary, secondary, own, plan,
        portal, rawOwned, rows: [...portal.map(row => text(row._id) === PA ? { ...row, rebuildRelayReserve: marker } : row), ...own, ...rawOwned] };
}

test('busy DIRECT snapshots merge and split in the same real transaction as reserve rows', { timeout: 75_000 }, async t => {
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node } = mongo.models;
    const stock = build();
    const snapshots = Link.db.collection(COLLECTION);
    const store = createLinkScopeSnapshotStore({ Link });
    const readRows = (session) => Link.collection.find({}, session ? { session } : read).sort({ _id: 1 }).toArray();
    const readSnaps = () => snapshots.find({}, read).sort({ _id: 1 }).toArray();
    const snapshotRead = (nodes, links) => store.read({ nodes, links });
    await Node.collection.insertMany(stock.nodes, write);
    await Link.collection.insertMany(stock.rows, write);
    // Use the ordinary snapshot stage for the two detached components. Actual
    // observed profile digests are generated independently of the writer.
    const seed = (nodes, links, followRelayStates) => transactOnce(Link, Node, session => store.stage({ nodes, links, session,
        insertOnly: true, observed: stock.detachedObserved.filter(p => nodes.some(n => text(n._id) === p.nodeId)),
        candidates: stock.detached.filter(p => nodes.some(n => text(n._id) === p.nodeId)), composition: { followRelayStates } }));
    const originalPrimary = await seed(stock.portalNodes, stock.portal, []);
    const originalSecondary = await seed(stock.ownNodes, stock.own, [directState]);
    for (const [stored, expected] of [[originalPrimary, stock.primary], [originalSecondary, stock.secondary]]) {
        const { generation, ...profileEvidence } = stored;
        assert.match(generation, /^[a-f0-9]{32}$/);
        assert.deepEqual(profileEvidence, expected);
    }
    const settle = async (plan, snapshot, observed, extra) => settleRelayReserve({ Link, Node, plan, snapshot,
        rows: await readRows(), observed, verify() {}, readScope: readRows, ...extra });
    const initialRows = await readRows(), initialSnaps = await readSnaps();
    const add = stock.plan('add', originalPrimary, originalSecondary);
    const selectedAdd = () => settle(add, originalPrimary, stock.attachedObserved);
    // A third record at the canonical new key may not be adopted or overwritten.
    await snapshots.insertOne({ _id: RI, alien: 'fixture' }, write);
    await assert.rejects(selectedAdd, codes.refused);
    assert.deepEqual(await readRows(), initialRows);
    assert.deepEqual((await readSnaps()).find(row => row._id === RI), { _id: RI, alien: 'fixture' });
    await snapshots.deleteOne({ _id: RI }, write);
    // The second predecessor is just as exact as the portal predecessor.
    await snapshots.updateOne({ _id: OWN }, { $set: { 'followRelayStates.0.secretRevision': new BSON.Double(1) } }, write);
    await assert.rejects(selectedAdd, codes.refused);
    assert.deepEqual(await readRows(), initialRows);
    await snapshots.replaceOne({ _id: OWN }, originalSecondary, write);
    assert.deepEqual(await readSnaps(), initialSnaps);
    const drift = stock.attachedObserved.map(pin => key(pin) === `${R2}:main` ? { ...pin, sha256: 'f'.repeat(64) } : pin);
    await assert.rejects(settle(add, originalPrimary, drift), codes.mismatch);
    assert.deepEqual(await readRows(), initialRows);
    assert.deepEqual(await readSnaps(), initialSnaps);
    let checks = 0;
    await assert.rejects(settle(add, originalPrimary, stock.attachedObserved, { async readScope(session) {
        if (++checks === 2) {
            assert.equal(session.inTransaction(), true);
            const change = await snapshots.updateOne({ _id: RI }, { $set: { fixtureDrift: true } }, { session });
            assert.equal(change.modifiedCount, 1);
        }
        return readRows(session);
    } }), codes.mismatch);
    assert.equal(checks, 2);
    assert.deepEqual(await readRows(), initialRows);
    assert.deepEqual(await readSnaps(), initialSnaps);
    const opened = mongo.commands.length;
    await assert.rejects(settle(add, originalPrimary, stock.attachedObserved, { async checkBeforeCommit() {
        // Reads on another session cannot see uncommitted reserve/link writes.
        assert.deepEqual(await readRows(), initialRows);
        assert.deepEqual(await readSnaps(), initialSnaps);
        throw Object.assign(new Error('fixture veto after verified writes'), { code: 'FIXTURE_VETO' });
    } }), { code: 'FIXTURE_VETO' });
    assert.deepEqual(await readRows(), initialRows);
    assert.deepEqual(await readSnaps(), initialSnaps);
    const rollback = mongo.commands.slice(opened);
    assert.equal(rollback.filter(c => c.name === 'abortTransaction').length, 1);
    assert.equal(rollback.filter(c => c.name === 'commitTransaction').length, 0);
    assert.ok(rollback.some(c => c.name === 'insert' && c.collection === COLLECTION && c.autocommit === false));
    const begin = mongo.commands.length;
    await selectedAdd();
    const addCommands = mongo.commands.slice(begin);
    const [shared] = await readSnaps();
    assert.equal((await readSnaps()).length, 1);
    assert.equal(shared._id, RI);
    const attachedRows = await readRows();
    assert.deepEqual(shared.links.map(p => p[0]), attachedRows.map(row => text(row._id)));
    assert.deepEqual(await snapshotRead(stock.nodes, attachedRows), shared);
    assert.deepEqual(attachedRows.find(row => text(row._id) === OWN), initialRows.find(row => text(row._id) === OWN));
    const assertTransaction = commands => {
        const commits = commands.filter(c => c.name === 'commitTransaction');
        assert.equal(commits.length, 1);
        assert.equal(commits[0].writeConcern.w, 'majority');
        const writes = commands.filter(c => ['insert', 'update', 'delete'].includes(c.name));
        assert.ok(writes.some(c => c.collection === COLLECTION) && writes.some(c => c.collection === Link.collection.name));
        assert.ok(writes.every(c => c.autocommit === false && c.lsid === commits[0].lsid && c.txnNumber === commits[0].txnNumber));
        const confirmation = commands.slice(commands.indexOf(commits[0]) + 1).filter(c => c.collection === COLLECTION && c.name === 'find');
        assert.equal(confirmation.length, 3);
        assert.ok(confirmation.every(c => c.readConcern?.level === 'majority' && c.autocommit === undefined));
    };
    assertTransaction(addCommands);
    await Link.collection.updateOne({ _id: new ObjectId(PA) }, { $unset: { rebuildRelayReserve: '' } }, write);
    const remove = stock.plan('remove', shared);
    await snapshots.insertOne({ _id: OWN, alien: 'fixture' }, write);
    const removeBefore = await readRows();
    await assert.rejects(settle(remove, shared, stock.detachedObserved), codes.refused);
    assert.deepEqual(await readRows(), removeBefore);
    await snapshots.deleteOne({ _id: OWN }, write);
    const removeStart = mongo.commands.length;
    await settle(remove, shared, stock.detachedObserved);
    assertTransaction(mongo.commands.slice(removeStart));
    const finalRows = await readRows();
    const final = await readSnaps();
    assert.equal(final.length, 2);
    assert.equal(await snapshots.findOne({ _id: RI }, read), null);
    const ownAfterRemove = await snapshotRead(stock.ownNodes, [finalRows.find(row => text(row._id) === OWN)]);
    const { generation: ownGeneration, ...ownEvidence } = ownAfterRemove;
    assert.match(ownGeneration, /^[a-f0-9]{32}$/);
    assert.notEqual(ownGeneration, originalSecondary.generation);
    assert.deepEqual(ownEvidence, stock.secondary);
    assert.deepEqual(await snapshotRead(stock.portalNodes, finalRows.filter(row => text(row._id) !== OWN)), final.find(s => s._id === PA));
    assert.ok(finalRows.every(row => !owned.includes(text(row._id))));

    // Model one intervening own Apply by publishing its changed receipt and
    // current shared snapshot together through the ordinary v2 stage. Remove
    // must use this exact current row, not the previously consumed preimage.
    const portal = final.find(p => p._id === PA);
    await Link.collection.updateOne({ _id: new ObjectId(PA) }, { $set: { rebuildRelayReserve: marker } }, write);
    await Link.collection.insertMany(stock.rawOwned, write);
    await settle(stock.plan('add', portal, ownAfterRemove), portal, stock.attachedObserved);
    const ownApplyEpoch = 'a'.repeat(32);
    const ownMain = stock.attachedObserved.find(pin => key(pin) === `${R2}:main`).sha256;
    const currentShared = await transactOnce(Link, Node, async session => {
        await Link.collection.updateOne({ _id: new ObjectId(OWN) }, { $set: { rebuildApplyEpoch: ownApplyEpoch,
            rebuildAppliedMainSha256: ownMain } }, { session });
        return store.stage({ nodes: stock.nodes, links: await readRows(session), session, observed: stock.attachedObserved,
            candidates: stock.attached, composition: { followRelayStates: [directState] } });
    });
    const refreshedOwn = (await readRows()).find(row => text(row._id) === OWN);
    await Link.collection.updateOne({ _id: new ObjectId(PA) }, { $unset: { rebuildRelayReserve: '' } }, write);
    await assert.rejects(settle(stock.plan('remove', shared), shared, stock.detachedObserved), codes.refused);
    const finalCommit = mongo.commands.length;
    await assert.rejects(settle(stock.plan('remove', currentShared), currentShared, stock.detachedObserved, { async readScope(session) {
        if (!session) throw Object.assign(new Error('fixture lost postcommit readback'), { code: 'FIXTURE_LOST_READBACK' });
        return readRows(session);
    } }), { code: 'FIXTURE_LOST_READBACK' });
    const finalCommands = mongo.commands.slice(finalCommit);
    assert.equal(finalCommands.filter(c => c.name === 'commitTransaction').length, 1);
    assert.equal(finalCommands.filter(c => c.name === 'abortTransaction').length, 0);
    const splitOwn = (await readRows()).find(row => text(row._id) === OWN);
    assert.notEqual(splitOwn.rebuildApplyEpoch, ownApplyEpoch);
    assert.equal(splitOwn.rebuildAppliedMainSha256, stock.secondary.links[0][2]);
    assert.deepEqual({ ...splitOwn, rebuildApplyEpoch: ownApplyEpoch, rebuildAppliedMainSha256: ownMain }, refreshedOwn);
    const { generation: splitGeneration, ...splitEvidence } = await snapshotRead(stock.ownNodes, [splitOwn]);
    assert.match(splitGeneration, /^[a-f0-9]{32}$/);
    assert.notDeepEqual(splitEvidence, stock.secondary);
    assert.equal((await readSnaps()).length, 2);
});

test('reserve opening keeps idle R2 and identifies both disjoint busy DIRECT predecessors', () => {
    const stock = build();
    const nodes = stock.nodes.filter(node => text(node._id) !== C);
    const links = stock.rows.filter(row => text(row._id) !== OWN);
    const idle = relayReserveOpening({ nodes, links, linkId: PA });
    assert.equal(idle.simple, true);
    assert.equal(idle.busy, undefined);
    const busy = relayReserveOpening({ nodes: stock.nodes, links: stock.rows, linkId: PA });
    assert.deepEqual(busy.snapshotNodes, idle.snapshotNodes);
    assert.deepEqual(busy.snapshotLinks, idle.snapshotLinks);
    assert.deepEqual(busy.busy.nodes, stock.ownNodes);
    assert.deepEqual(busy.busy.links.map(row => text(row._id)), [OWN]);
    const graph = compileRebuildGraph({ nodes: stock.nodes, links: stock.rows, allowSimpleFork: true, refuseAmbiguousDefault: true });
    assert.deepEqual(graph.relayReserves.get(PA).own.edges.map(row => row.id), [OWN]);
});
