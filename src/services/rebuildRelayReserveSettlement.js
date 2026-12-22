'use strict';

const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { appliedLink } = require('./rebuildAppliedLink');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { COLLECTION, UNPROVED } = require('./rebuildShortLinkScope');
const { transactOnce } = require('./rebuildRelayInstallTransaction');

const id = row => String(row._id);
const readOptions = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const need = (condition, code = UNPROVED) => { if (!condition) throw Object.assign(new Error(code), { code }); };
const badge = row => [row.status, row.rebuildDesiredEdited];
const match = (rows, expected) => equal(rows.slice().sort((a, b) => id(a).localeCompare(id(b))).map(row => [linkSnapshotBytes(row), badge(row)]),
    expected.slice().sort((a, b) => id(a).localeCompare(id(b))).map(row => [linkSnapshotBytes(row), badge(row)]));

async function settleRelayReserve({ Link, Node, plan, snapshot, rows, observed, verify, readScope, beforeCommit, checkBeforeCommit }) {
    const anchors = new Set([plan.linkId, ...plan.ownedLinkIds]);
    const settled = new Map();
    const removed = [];
    const epoch = randomBytes(16).toString('hex');
    const optionsFor = session => session ? { session, timeoutMS: 5000 } : readOptions;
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
        settled.set(id(row), { row, update, next });
    }
    const expected = rows.filter(row => !removed.includes(row)).map(row => settled.get(id(row))?.next ?? row);
    const nextSnapshot = { ...plan.successorSnapshot(expected, observed), generation: epoch };
    // The new graph has a different roster. Its normal profile settlement
    // is not a fresh binary observation of all members of that roster.
    delete nextSnapshot.coreIdentities;
    const store = Link.db.collection(COLLECTION);
    const oldSelector = { _id: snapshot._id };
    const target = { _id: nextSnapshot._id };
    const moved = nextSnapshot._id !== snapshot._id;
    const readback = async session => {
        const opts = optionsFor(session);
        const fresh = await readScope(session);
        need(match(fresh, expected), 'REBUILD_READBACK_MISMATCH');
        need(equal(await store.findOne(target, opts), nextSnapshot), 'REBUILD_READBACK_MISMATCH');
        if (moved) need(await store.findOne(oldSelector, opts) === null, 'REBUILD_READBACK_MISMATCH');
    };
    await transactOnce(Link, Node, async session => {
        await verify();
        const options = optionsFor(session);
        need(match(await readScope(session), rows), 'REBUILD_LINK_CHANGED');
        need(equal(await store.findOne(oldSelector, options), snapshot));
        if (moved) need(await store.findOne(target, options) === null);
        for (const { row, update } of settled.values()) {
            await verify();
            const result = await Link.collection.updateOne({ _id: row._id }, { $set: update,
                $unset: { rebuildDesiredEdited: '', rebuildReverseObservation: '' } }, options);
            need(result.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1, 'REBUILD_LINK_CHANGED');
        }
        if (removed.length) {
            await verify();
            const result = await Link.collection.deleteMany({ _id: { $in: removed.map(row => row._id) },
                rebuildRelayReserveFor: settled.get(plan.linkId).row._id }, options);
            need(result.acknowledged === true && result.deletedCount === removed.length, 'REBUILD_LINK_CHANGED');
        }
        await verify();
        if (moved) {
            const inserted = await store.insertOne(nextSnapshot, options);
            need(inserted.acknowledged === true && inserted.insertedId === nextSnapshot._id);
            const deleted = await store.deleteMany(oldSelector, options);
            need(deleted.acknowledged === true && deleted.deletedCount === 1);
        } else {
            const result = await store.replaceOne(target, nextSnapshot, options);
            need(result.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1);
        }
        await readback(session);
        await verify();
        await checkBeforeCommit?.();
    }, beforeCommit);
    await verify();
    await readback();
    await verify();
}

module.exports = { settleRelayReserve, sameReserveLinkRows: match };
