'use strict';

const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { Types: { ObjectId } } = require('mongoose');
const { applyWriterVerifier, cutoverOwner, nodeLockVerifier, withIdleNodes, withNodes } = require('./rebuildLocks');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { withoutNodeTelemetry } = require('./rebuildMainPublicationEvidence');
const { openCoreReadback, supportedCore } = require('./rebuildCoreReadback');
const { COLLECTION, coreScopeLinks, snapshotRefusal } = require('./rebuildShortLinkScope');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { assertRealityFingerprint, realityEndpoints } = require('./rebuildRealityFingerprint');
const { STATUS_COLLECTION, majority, hex, readCoreSnapshotStatus,
    CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN } = require('./rebuildCoreSnapshotStatus');

const MAX_NODES = 16, MAX_LINKS = 128, MAX_INCIDENT_ROWS = 256;
const fail = code => Object.assign(new Error(code), { code });
const need = (ok, code = CORE_SNAPSHOT_MISMATCH) => { if (!ok) throw fail(code); };
const id = value => value instanceof ObjectId ? value.toHexString() : value;
const fields = ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener', 'rebuildAppliedRelayReserve.nodeId'];
const unapplied = row => row.rebuildApplied === null && row.status === 'pending' && !row.lifecycle && !row.rebuildDelete &&
    !row.rebuildApplyEpoch && !row.rebuildAppliedMainSha256 && !row.rebuildAppliedRelayReserve && !row.rebuildKcpApplied &&
    !row.rebuildAppliedExit && !row.rebuildAppliedPathGroup && !row.classicLifecycleGrant;

function coreSuccessor({ snapshot, nodeId, previousCore, currentCore, opening, closing, generation = randomBytes(16).toString('hex') }) {
    need(supportedCore(previousCore) && supportedCore(currentCore), CORE_SNAPSHOT_UNSUPPORTED);
    need(previousCore.digest !== currentCore.digest && hex(generation, 32));
    const before = new Map(opening), after = new Map(closing);
    need(before.size === opening.length && after.size === closing.length && before.size === after.size &&
        equal(before.get(nodeId), previousCore) && equal(after.get(nodeId), currentCore));
    if (Object.hasOwn(snapshot, 'coreIdentities')) need(equal(snapshot.coreIdentities, opening));
    for (const [peer, core] of before) {
        need(supportedCore(core) && supportedCore(after.get(peer)), CORE_SNAPSHOT_UNSUPPORTED);
        if (peer !== nodeId) need(equal(core, after.get(peer)));
    }
    for (const [peer, version] of snapshot.versions) need(before.get(peer)?.version === version);
    return { ...snapshot, generation, coreIdentities: closing,
        versions: snapshot.versions.map(row => row[0] === nodeId ? [nodeId, currentCore.version] : row) };
}

function assertCompatibleCoreSnapshot(snapshot, nodes, links, closing) {
    const versions = new Map(closing.map(([peer, core]) => [peer, core.version]));
    const roles = new Map(nodes.map(node => [id(node._id), node.cascadeRole]));
    for (const row of links) if (row.tunnelSecurity === 'reality') {
        for (const endpoint of Object.values(realityEndpoints(row))) need(snapshot.versions.some(([peer]) => peer === endpoint));
        // Check the stock compiler's version-dependent option gate using
        // exact settled inputs, not mutable desired options.
        try { assertRealityFingerprint(row, versions, roles); }
        catch { throw fail(CORE_SNAPSHOT_UNSUPPORTED); }
    }
}

// Expand only through positive applied descriptors. Include *all* incident
// rows privately in the census so removal markers, endpoint aliases, edits
// and newly attached applied edges cannot change across the original owner.
async function census(Link, Node, nodeId, session) {
    const opts = session ? { session, timeoutMS: 5000 } : majority;
    const members = new Set([nodeId]), visited = new Set(), incident = new Map(), applied = new Map();
    while (visited.size !== members.size) {
        const batch = [...members].filter(member => !visited.has(member));
        batch.forEach(member => visited.add(member));
        const values = batch.flatMap(member => [new ObjectId(member), member]);
        const rows = await Link.collection.find({ $or: fields.map(field => ({ [field]: { $in: values } })) }, opts)
            .limit(MAX_INCIDENT_ROWS + 1).toArray();
        need(rows.length <= MAX_INCIDENT_ROWS, CORE_SNAPSHOT_UNSUPPORTED);
        for (const row of rows) {
            incident.set(id(row._id), row);
            if (unapplied(row)) continue;
            need(row.rebuildApplied && ['pending', 'deployed', 'online', 'offline'].includes(row.status), CORE_SNAPSHOT_UNSUPPORTED);
            const endpoints = [row.portalNode, row.bridgeNode].map(id);
            need(endpoints.every(value => hex(value, 24)));
            if (!endpoints.some(member => members.has(member))) {
                // A reserve selector can return the primary anchor before the
                // physical reserve legs. It must not connect components on its own.
                need(members.has(id(row.rebuildAppliedRelayReserve?.nodeId)));
                continue;
            }
            endpoints.forEach(member => members.add(member));
            applied.set(id(row._id), row);
        }
        need(members.size <= MAX_NODES && incident.size <= MAX_INCIDENT_ROWS && applied.size <= MAX_LINKS, CORE_SNAPSHOT_UNSUPPORTED);
    }
    // A reserve reference is valid for this census only when the physical
    // walk also visited the referenced anchor. Keep all such rows in the fence.
    need([...incident].every(([key, row]) => unapplied(row) || applied.has(key)));
    const ids = [...members].sort();
    const sorted = map => [...map].sort(([left], [right]) => left.localeCompare(right)).map(([, row]) => row);
    const nodes = await Node.collection.find({ _id: { $in: ids.map(value => new ObjectId(value)) } }, opts).sort({ _id: 1 }).toArray();
    need(equal(nodes.map(node => id(node._id)), ids));
    const links = sorted(applied);
    return { ids, nodes, links, scopeId: id(links[0]?._id) ?? nodeId,
        image: [nodes.map(withoutNodeTelemetry), sorted(incident).map(row => [linkSnapshotBytes(row), row.rebuildDesiredEdited,
            unapplied(row) ? 'draft' : row.status === 'pending' ? 'edited' : 'applied'])] };
}

const exact = row => ({ _id: row._id, $expr: { $eq: ['$$ROOT', { $literal: row }] } });
const outcome = reason => ({ status: 'review-required', reason });
const noSnapshot = () => ({ status: 'not-applicable' });
const calls = new WeakMap();

// A newer scope snapshot adds a binary witness; older snapshots keep their
// existing ordinary/reserve eligibility rules. Never fall back to the old
// numeric-only exception after a proven successor contradicts live bytes.
async function verifyPublishedCoreSnapshot(snapshot, nodes, verify, db) {
    if (!snapshot || !Object.hasOwn(snapshot, 'coreIdentities')) return;
    try {
        const owner = applyWriterVerifier(db);
        const ordered = nodes.slice().sort((a, b) => id(a._id).localeCompare(id(b._id)));
        const local = ordered.map(node => nodeLockVerifier(id(node._id)));
        const guard = async () => {
            need(local.every(held => held()), 'REBUILD_LOCK_LOST');
            need(await verify() !== false, 'REBUILD_LOCK_LOST');
            await owner();
            need(local.every(held => held()), 'REBUILD_LOCK_LOST');
            return true;
        };
        need(hex(snapshot.generation, 32) && ordered.length <= MAX_NODES && ordered.length > 0 &&
            equal(snapshot.coreIdentities.map(([peer]) => peer), ordered.map(node => id(node._id))));
        const deadline = performance.now() + 90_000;
        for (const [i, node] of ordered.entries()) {
            need(performance.now() < deadline);
            const identity = mainCardIdentity(node), peer = id(node._id);
            need(identity.machineId && identity.sshHostKeySha256);
            const reader = openCoreReadback(node, identity, guard);
            try {
                const value = await reader.observe();
                need(equal([peer, value.core], snapshot.coreIdentities[i]) && value.profiles.every(([sha], index) =>
                    snapshot.profiles.find(pin => pin.nodeId === peer && pin.profile === ['main', 'bridge'][index])?.sha256 === sha));
            } finally { await reader.close(); }
        }
        await guard();
        need(performance.now() < deadline);
    } catch (error) {
        if (error.code === 'REBUILD_LOCK_LOST') throw error;
        throw snapshotRefusal(error.code === CORE_SNAPSHOT_UNSUPPORTED ? error.code : CORE_SNAPSHOT_MISMATCH);
    }
}

// The capability is minted only by the awaited opening below. This named
// entry point is also usable by a caller that passes its opaque scope token.
async function reattestAfterCoreUpdate({ nodeId, previousCore, currentCore, selectedIdentity, scope }) {
    const run = calls.get(scope);
    need(run && run.nodeId === nodeId && !run.pending, CORE_SNAPSHOT_UNSUPPORTED);
    run.pending = run.finish({ previousCore, currentCore, selectedIdentity });
    return run.pending;
}

// Enter BEFORE the updater acquires a singleton node queue or dispatches any
// core update. The caller already holds the original non-stale Apply lock;
// use the same `retain` and keep this callback awaited through update+finish.
// Diagnostic insufficiency does not prevent a separately safe core update.
async function withCoreUpdateSnapshotScope({ nodeId, retain, Link = require('../models/cascadeLinkModel'),
    Node = require('../models/hyNodeModel') }, work) {
    need(hex(nodeId, 24) && Link.db && Link.db === Node.db && cutoverOwner(retain)?.nonStale === true &&
        !nodeLockVerifier(nodeId)(), 'REBUILD_LOCK_LOST');
    const db = Link.db, owner = applyWriterVerifier(db);
    const snaps = db.collection(COLLECTION), diagnostics = db.collection(STATUS_COLLECTION);
    await owner();
    let initial, censusFailure;
    try { initial = await census(Link, Node, nodeId); }
    catch (error) {
        // With no roster there is no component-wide ownership. No update may
        // enter from here; a missing/invalid graph is not a singleton proof.
        throw fail(error.code === CORE_SNAPSHOT_UNSUPPORTED ? CORE_SNAPSHOT_UNSUPPORTED : CORE_SNAPSHOT_MISMATCH);
    }
    return (withIdleNodes ?? withNodes)(initial.ids, async () => {
        const local = initial.ids.map(nodeLockVerifier);
        const verify = async () => {
            need(local.every(held => held()), 'REBUILD_LOCK_LOST');
            await owner();
            need(local.every(held => held()), 'REBUILD_LOCK_LOST');
            return true;
        };
        const fresh = async session => {
            await verify();
            const current = await census(Link, Node, nodeId, session);
            need(current.scopeId === initial.scopeId && equal(current.ids, initial.ids) && equal(current.image, initial.image));
            await verify();
            return current;
        };
        const storeRead = session => snaps.findOne({ _id: initial.scopeId }, session ? { session, timeoutMS: 5000 } : majority);
        await fresh();
        const snapshot = await storeRead();
        need(snapshot === null || snapshot.generation === undefined || hex(snapshot.generation, 32), CORE_SNAPSHOT_UNSUPPORTED);
        const before = snapshot?.generation ?? null;
        const attempt = randomBytes(16).toString('hex');
        const marker = reason => ({ _id: initial.scopeId, nodeId, before, attempt, reason });
        const previousMarker = await diagnostics.findOne({ _id: initial.scopeId }, majority);
        const remember = async (reason, prior = previousMarker) => {
            await verify();
            const next = marker(reason);
            // Use multi-write commands (not retryable insertOne/updateOne).
            // _id uniqueness makes the absent-predecessor upsert a single
            // no-replace attempt even if a foreign row appears concurrently.
            const ack = prior === null ? await diagnostics.updateMany({ _id: next._id }, { $setOnInsert: next },
                { upsert: true, writeConcern: { w: 'majority' }, timeoutMS: 5000, collation: { locale: 'simple' } })
                : await diagnostics.updateMany(exact(prior), { $set: { nodeId, before, attempt, reason } },
                    { writeConcern: { w: 'majority' }, timeoutMS: 5000, collation: { locale: 'simple' } });
            need(ack.acknowledged === true && (prior === null ? ack.upsertedCount === 1 && ack.upsertedId === next._id : ack.matchedCount === 1));
            const observed = await diagnostics.findOne({ _id: next._id }, majority);
            need(equal(observed, next));
            await verify();
            // Mongo's whole BSON document equality also binds field order.
            return observed;
        };
        // Two fresh closing observations of every profile use the stock exact
        // byte reader (not a JSON re-render), each on an attested SSH channel.
        const sample = async () => {
            const deadline = performance.now() + 90_000;
            const observed = [];
            for (const card of initial.nodes) {
                need(performance.now() < deadline, CORE_SNAPSHOT_UNSUPPORTED);
                const identity = mainCardIdentity(card);
                need(identity.machineId && identity.sshHostKeySha256, CORE_SNAPSHOT_UNSUPPORTED);
                const reader = openCoreReadback(card, identity, verify);
                let value;
                try { value = await reader.observe(); }
                finally { await reader.close(); }
                const peer = id(card._id);
                need(supportedCore(value.core), CORE_SNAPSHOT_UNSUPPORTED);
                need(value.profiles.every(([sha], index) => snapshot.profiles.find(pin => pin.nodeId === peer &&
                    pin.profile === ['main', 'bridge'][index])?.sha256 === sha));
                observed.push([peer, value]);
            }
            need(performance.now() < deadline, CORE_SNAPSHOT_UNSUPPORTED);
            await verify();
            return observed;
        };
        let opening, stock;
        if (initial.links.length) {
            try {
                need(previousMarker?.reason !== CORE_SNAPSHOT_UNKNOWN || previousMarker.before !== before && previousMarker.attempt !== before,
                    CORE_SNAPSHOT_UNKNOWN);
                if (snapshot !== null) {
                    stock = coreScopeLinks(snapshot, initial.nodes, initial.links);
                    opening = await sample();
                    await fresh();
                    need(equal(await storeRead(), snapshot));
                }
            } catch (error) {
                if (error.code === 'REBUILD_LOCK_LOST' || error.code === CORE_SNAPSHOT_UNKNOWN) throw error;
                censusFailure = error.code === CORE_SNAPSHOT_UNSUPPORTED ? error.code : CORE_SNAPSHOT_MISMATCH;
            }
        }
        const finish = async ({ previousCore, currentCore, selectedIdentity }) => {
            if (!initial.links.length) return noSnapshot();
            let attempted = false, pending = false, pendingMarker;
            try {
                await fresh();
                const selected = initial.nodes.find(row => id(row._id) === nodeId);
                const pin = mainCardIdentity(selected);
                need(selectedIdentity && equal(selectedIdentity, pin) && pin.machineId && pin.sshHostKeySha256);
                if (censusFailure) throw fail(censusFailure);
                need(equal(await storeRead(), snapshot));
                // Confirmed absence has no predecessor to reattest. Leave
                // diagnostics alone so the normal first Capture can run.
                if (snapshot === null) {
                    await verify();
                    return noSnapshot();
                }
                const first = await sample(), second = await sample();
                need(equal(first, second));
                const original = new Map(opening);
                for (const [peer, value] of second) {
                    need(equal(value.profiles, original.get(peer)?.profiles));
                    if (peer !== nodeId) need(equal(value, original.get(peer)));
                }
                const cores = rows => rows.map(([id, value]) => [id, value.core]);
                const successor = coreSuccessor({ snapshot, nodeId, previousCore, currentCore,
                    opening: cores(opening), closing: cores(second), generation: attempt });
                assertCompatibleCoreSnapshot(snapshot, initial.nodes, stock, successor.coreIdentities);
                await fresh();
                // Pending is a display fence, not a retry ticket. A lost
                // insert/update acknowledgement retains the original owner.
                pending = true;
                pendingMarker = await remember(CORE_SNAPSHOT_UNKNOWN);
                await transactOnce(Link, Node, async session => {
                    await fresh(session);
                    need(equal(await storeRead(session), snapshot));
                    const filter = { ...exact(snapshot), version: snapshot.version,
                        generation: snapshot.generation === undefined ? { $exists: false } : snapshot.generation };
                    const result = await snaps.updateMany(filter, { $set: { generation: attempt,
                        versions: successor.versions, coreIdentities: successor.coreIdentities } },
                    { session, timeoutMS: 5000, collation: { locale: 'simple' } });
                    need(result.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1);
                    need(equal(await storeRead(session), successor));
                    await fresh(session);
                }, () => { attempted = true; });
                await fresh();
                need(equal(await storeRead(), successor));
                await verify();
                const cleared = await diagnostics.deleteMany(exact(pendingMarker),
                    { writeConcern: { w: 'majority' }, timeoutMS: 5000, collation: { locale: 'simple' } });
                need(cleared.acknowledged === true && cleared.deletedCount === 1 &&
                    await diagnostics.findOne({ _id: initial.scopeId }, majority) === null);
                await verify();
                return { status: 'reattested' };
            } catch (error) {
                const reason = error.code === CORE_SNAPSHOT_UNSUPPORTED ? error.code : CORE_SNAPSHOT_MISMATCH;
                if (!attempted) {
                    try {
                        // An unconfirmed initial marker write is not a known
                        // predecessor and cannot be repaired by another write.
                        if (!pending || pendingMarker) {
                            await remember(reason, pendingMarker ?? previousMarker);
                            return outcome(reason);
                        }
                    } catch { /* Fence unknown status publication too. */ }
                }
                retain();
                // Throw so the original lock unwinds as retained rather than
                // reporting an ordinary lock handback failure on success.
                throw fail(CORE_SNAPSHOT_UNKNOWN);
            }
        };
        const scope = Object.freeze({});
        const capability = { nodeId, finish, pending: undefined };
        calls.set(scope, capability);
        try {
            await verify();
            const result = await work(Object.freeze({ reattestAfterCoreUpdate: input => reattestAfterCoreUpdate({ ...input, scope }) }));
            // A caller cannot swallow an unknown settlement and report a
            // normal result, or hand back before the one-shot request exits.
            if (capability.pending) await capability.pending;
            return result;
        } finally {
            calls.delete(scope);
            // Keep the lease until the original one-shot request settles,
            // even if its caller fails to await it before leaving the scope.
            if (capability.pending) await capability.pending.catch(() => {});
        }
    });
}

module.exports = { withCoreUpdateSnapshotScope, reattestAfterCoreUpdate, readCoreSnapshotStatus,
    coreSuccessor, assertCompatibleCoreSnapshot, verifyPublishedCoreSnapshot,
    CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN };
