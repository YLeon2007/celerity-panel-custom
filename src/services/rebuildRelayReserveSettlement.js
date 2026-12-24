'use strict';

const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { BSON } = require('mongoose').mongo;
const { appliedLink } = require('./rebuildAppliedLink');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { COLLECTION, UNPROVED, checkBusyReserveSnapshotPartition } = require('./rebuildShortLinkScope');
const { transactOnce } = require('./rebuildRelayInstallTransaction');

const id = row => String(row._id);
const readOptions = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const need = (condition, code = UNPROVED) => { if (!condition) throw Object.assign(new Error(code), { code }); };
const badge = row => [row.status, row.rebuildDesiredEdited];
const match = (rows, expected) => equal(rows.slice().sort((a, b) => id(a).localeCompare(id(b))).map(row => [linkSnapshotBytes(row), badge(row)]),
    expected.slice().sort((a, b) => id(a).localeCompare(id(b))).map(row => [linkSnapshotBytes(row), badge(row)]));
const bySlot = (a, b) => a.nodeId.localeCompare(b.nodeId) || a.profile.localeCompare(b.profile);
const exactBson = raw => BSON.deserialize(raw, { promoteValues: false });
const busySnapshotCaptures = new WeakMap();

async function captureBusyReserveSnapshots({ Link, snapshot, additionalPredecessor, verify }) {
    const records = additionalPredecessor === undefined ? [snapshot] : [snapshot, additionalPredecessor];
    const store = Link.db.collection(COLLECTION);
    const images = new Map();
    await verify();
    for (const record of records) {
        need(typeof record?._id === 'string' && /^[a-f0-9]{24}$/.test(record._id) && !images.has(record._id));
        const raw = await store.findOne({ _id: record._id }, { ...readOptions, raw: true });
        // Only the planner uses the promoted view. Pin the bytes returned by
        // Mongo, not a new encoding of that (potentially lossy) JS view.
        if (!Buffer.isBuffer(raw) || !equal(BSON.deserialize(raw), record)) break;
        images.set(record._id, Buffer.from(raw));
    }
    await verify();
    if (images.size !== records.length) return null;
    const capture = Object.freeze({});
    busySnapshotCaptures.set(capture, { db: Link.db, verify, images });
    return capture;
}

function busySnapshotPreimages(Link, plan, snapshot, capture, verify) {
    const adding = plan.direction === 'add';
    const { additionalPredecessor } = plan.snapshotTransition;
    need(plan.simple === true && snapshot._id === plan.snapshotId &&
        (adding ? additionalPredecessor && additionalPredecessor._id !== snapshot._id :
            plan.direction === 'remove' && additionalPredecessor === undefined));
    const held = busySnapshotCaptures.get(capture);
    const records = adding ? [snapshot, additionalPredecessor] : [snapshot];
    need(held?.db === Link.db && held.verify === verify && held.images.size === records.length && records.every(record => {
        const bytes = held.images.get(record._id);
        return bytes !== undefined && equal(BSON.deserialize(bytes), record);
    }));
    return held.images;
}

async function sameRawSnapshots(store, images, keys, opts) {
    for (const _id of keys) {
        const bytes = images.get(_id);
        const raw = await store.findOne({ _id }, { ...opts, raw: true });
        if (bytes === undefined ? raw !== null : !Buffer.isBuffer(raw) || !raw.equals(bytes)) return false;
    }
    return true;
}

async function matchesBusyReserveBeforeDispatch({ Link, plan, snapshot, snapshotCapture, rows, ownLinks, verify }) {
    const expected = busySnapshotPreimages(Link, plan, snapshot, snapshotCapture, verify);
    // The stock snapshot constructor keys each component by its smallest
    // link ID. Use the planner's already-proven disjoint own component;
    // successor key calculation needs no simulated post-write observation.
    const scopeKey = links => links.map(id).sort()[0];
    const excluded = new Set([...plan.ownedLinkIds, ...ownLinks.map(id)]);
    const successors = plan.direction === 'add' ? [scopeKey(rows)] : [scopeKey(rows.filter(row => !excluded.has(id(row)))), scopeKey(ownLinks)];
    need(successors.every(key => typeof key === 'string' && /^[a-f0-9]{24}$/.test(key)) &&
        new Set(successors).size === successors.length);
    const store = Link.db.collection(COLLECTION);
    await verify();
    const matches = await sameRawSnapshots(store, expected, new Set([...expected.keys(), ...successors]), readOptions);
    await verify();
    return matches;
}

function busySnapshotImages(plan, snapshot, rows, expected, observed) {
    const { nodes, additionalPredecessor, successors } = plan.snapshotTransition;
    const adding = plan.direction === 'add';
    const owned = new Set(plan.ownedLinkIds);
    const anchor = rows.find(row => id(row) === plan.linkId);
    const marker = adding ? anchor?.rebuildRelayReserve : anchor?.rebuildAppliedRelayReserve;
    const branch = marker && [marker.inboundLinkId, marker.outboundLinkId, marker.geoOutboundLinkId].map(String);
    need(plan.simple === true && (adding || plan.direction === 'remove') && snapshot._id === plan.snapshotId &&
        typeof successors === 'function' && !!marker && String(marker.nodeId) === plan.directNodeId &&
        owned.size === 3 && new Set(branch).size === 3 && branch.every(id => owned.has(id)) &&
        rows.filter(row => owned.has(id(row)) && String(row.rebuildRelayReserveFor) === plan.linkId).length === owned.size &&
        (adding ? !!additionalPredecessor && anchor.rebuildAppliedRelayReserve == null
            : additionalPredecessor === undefined && anchor.rebuildRelayReserve == null));
    const opening = adding ? [snapshot, additionalPredecessor] : [snapshot];
    const planned = field => plan.profiles.map(({ nodeId, profile, [field]: sha256 }) => ({ nodeId, profile, sha256 }));
    checkBusyReserveSnapshotPartition({ plan, nodes, records: opening, split: adding, predecessor: true,
        links: adding ? rows.filter(row => !owned.has(id(row))) : rows, profiles: planned('beforeSha256') });
    need(equal(planned('afterSha256').sort(bySlot),
        observed.map(({ nodeId, profile, sha256 }) => ({ nodeId, profile, sha256 })).sort(bySlot)), 'REBUILD_READBACK_MISMATCH');
    const closing = successors(expected, observed);
    checkBusyReserveSnapshotPartition({ plan, nodes, records: closing, split: !adding, links: expected, profiles: observed });
    // Only BSON snapshots can cross this boundary; no callback may change
    // the pre/post images while the transaction or held verification awaits.
    return structuredClone([opening, closing]);
}

async function settleRelayReserve({ Link, Node, plan, snapshot, snapshotCapture, rows, observed, verify, readScope, beforeCommit, checkBeforeCommit }) {
    const anchors = new Set([plan.linkId, ...plan.ownedLinkIds]);
    const settled = new Map();
    const removed = [];
    const epoch = randomBytes(16).toString('hex');
    const optionsFor = session => session ? { session, timeoutMS: 5000 } : readOptions;
    const busy = plan.snapshotTransition !== undefined;
    const oldBytes = busy && busySnapshotPreimages(Link, plan, snapshot, snapshotCapture, verify);
    for (const row of rows.filter(row => anchors.has(id(row)))) {
        if (plan.direction === 'remove' && id(row) !== plan.linkId) {
            removed.push(row);
            continue;
        }
        const main = observed.find(pin => pin.nodeId === String(row.portalNode) && pin.profile === 'main');
        need(main);
        const update = { status: 'deployed', lastError: '', rebuildApplyEpoch: epoch,
            rebuildApplied: { ...appliedLink(row), listener: row.portalNode }, rebuildAppliedMainSha256: main.sha256 };
        if (id(row) === plan.linkId) {
            update.rebuildAppliedRelayReserve = plan.direction === 'add' ? row.rebuildRelayReserve : null;
            if (plan.direction === 'remove' && !plan.simple) {
                const primaryExit = rows.find(row => id(row) === plan.primaryExitLinkId);
                need(primaryExit);
                update.rebuildRelayPrimaryProbe = primaryExit._id;
            }
        }
        const next = { ...row, ...update };
        delete next.rebuildDesiredEdited;
        delete next.rebuildReverseObservation;
        settled.set(id(row), { row, update, next, unset: { rebuildDesiredEdited: '', rebuildReverseObservation: '' } });
    }
    if (busy && plan.direction === 'remove') {
        // An intervening Apply may have refreshed R2's own source receipt to
        // the *shared* MAIN. Rebase only that proven receipt generation, not
        // any desired data, to the independently observed detached MAIN.
        const pin = plan.profiles.find(row => row.nodeId === plan.directNodeId && row.profile === 'main');
        const main = observed.find(row => row.nodeId === plan.directNodeId && row.profile === 'main');
        need(pin && main);
        for (const row of rows) if (!anchors.has(id(row)) && String(row.portalNode) === plan.directNodeId &&
            row.rebuildAppliedMainSha256 === pin.beforeSha256 && pin.beforeSha256 !== main.sha256) {
            need(row.rebuildKcpApplied == null);
            const update = { rebuildApplyEpoch: epoch, rebuildAppliedMainSha256: main.sha256 };
            const next = { ...row, ...update };
            delete next.rebuildReverseObservation;
            settled.set(id(row), { row, update, next, unset: { rebuildReverseObservation: '' } });
        }
    }
    const expected = rows.filter(row => !removed.includes(row)).map(row => settled.get(id(row))?.next ?? row);
    // Busy Add/Remove have different source pins and a different partition
    // from the single-snapshot transition. Do not build that unused image.
    const [oldRecords, newRecords] = busy ? busySnapshotImages(plan, snapshot, rows, expected, observed)
        : [[snapshot], [{ ...plan.successorSnapshot(expected, observed) }]];
    for (const record of newRecords) {
        // This is not a fresh binary observation of every member of the new graph.
        record.generation = epoch;
        delete record.coreIdentities;
    }
    const store = Link.db.collection(COLLECTION);
    const old = new Map(oldRecords.map(record => [record._id, record]));
    const next = new Map(newRecords.map(record => [record._id, record]));
    const checkSnapshots = async (images, keys, opts, code) => {
        for (const _id of keys) {
            const record = images.get(_id);
            const row = await store.findOne({ _id }, busy ? { ...opts, raw: true } : opts);
            need(record === undefined ? row === null : busy ? Buffer.isBuffer(row) &&
                equal(exactBson(row), exactBson(BSON.serialize(record))) : equal(row, record), code);
        }
    };
    const readback = async session => {
        const opts = optionsFor(session);
        const fresh = await readScope(session);
        need(match(fresh, expected), 'REBUILD_READBACK_MISMATCH');
        await checkSnapshots(next, new Set([...next.keys(), ...old.keys()]), opts, 'REBUILD_READBACK_MISMATCH');
    };
    await transactOnce(Link, Node, async session => {
        await verify();
        const options = optionsFor(session);
        need(match(await readScope(session), rows), 'REBUILD_LINK_CHANGED');
        const openingKeys = new Set([...old.keys(), ...next.keys()]);
        if (busy) need(await sameRawSnapshots(store, oldBytes, openingKeys, options));
        else await checkSnapshots(old, openingKeys, options);
        for (const { row, update, unset } of settled.values()) {
            await verify();
            const result = await Link.collection.updateOne({ _id: row._id }, { $set: update, $unset: unset }, options);
            need(result.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1, 'REBUILD_LINK_CHANGED');
        }
        if (removed.length) {
            await verify();
            const result = await Link.collection.deleteMany({ _id: { $in: removed.map(row => row._id) },
                rebuildRelayReserveFor: settled.get(plan.linkId).row._id }, options);
            need(result.acknowledged === true && result.deletedCount === removed.length, 'REBUILD_LINK_CHANGED');
        }
        await verify();
        for (const [_id, record] of next) {
            if (old.has(_id)) {
                const result = await store.replaceOne({ _id }, record, options);
                need(result.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1);
            } else {
                const result = await store.insertOne(record, options);
                need(result.acknowledged === true && result.insertedId === _id);
            }
        }
        for (const _id of old.keys()) if (!next.has(_id)) {
            const result = await store.deleteMany({ _id }, options);
            need(result.acknowledged === true && result.deletedCount === 1);
        }
        await readback(session);
        await verify();
        await checkBeforeCommit?.();
    }, beforeCommit);
    await verify();
    await readback();
    await verify();
    return expected;
}

module.exports = { captureBusyReserveSnapshots, matchesBusyReserveBeforeDispatch, settleRelayReserve, sameReserveLinkRows: match };
