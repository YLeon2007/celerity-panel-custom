'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { applyWriterVerifier, cutoverOwner, nodeLockVerifier, REBUILD_LOCK_COLLECTION } = require('./rebuildLocks');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { createCutoverArtifactStore } = require('./rebuildTransitCutoverArtifacts');
const { mainPublicationImage } = require('./rebuildMainPublicationEvidence');
const { appliedLink } = require('./rebuildAppliedLink');
const { matchesMembership, proveManagedMembership } = require('./rebuildClientChanges');
const { appliedExtraRows, prepareExtraPublication, managedInboundSha256, publicationField } = require('./rebuildExtraInboundPublication');

const mainPin = 'rebuildAppliedMainSha256';
const timeoutMS = 5000;
const collation = { locale: 'simple' };
const majority = { readPreference: 'primary', readConcern: { level: 'majority' } };
const raw = session => ({ raw: true, timeoutMS, collation, ...(session ? { session } : majority) });
const refused = (code = 'REBUILD_EXTRA_SETTLEMENT_REFUSED') => Object.assign(new Error(code), { code, retryAllowed: false });
const need = ok => { if (!ok) throw refused(); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = (str, n) => typeof str === 'string' && str.length === n && /^[a-f0-9]+$/.test(str);
const uuid = str => typeof str === 'string' && str.length === 36 && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(str);
const typed = { promoteValues: false, bsonRegExp: true };
const mutatesOne = ack => ack?.acknowledged === true && ack.matchedCount === 1 && ack.modifiedCount === 1;
const exact = row => ({ _id: row._id, $expr: { $eq: ['$$ROOT', { $literal: row }] } });
const bson = row => BSON.serialize(row);
const image = row => bson(Object.fromEntries(Object.keys(row).sort().map(key => [key, row[key]])));
function decode(bytes) {
    need(Buffer.isBuffer(bytes) && bytes.length <= 8 * 1024 * 1024);
    const row = BSON.deserialize(bytes, typed);
    need(bson(row).equals(bytes));
    return row;
}
function profile(bytes) {
    need(Buffer.isBuffer(bytes) && bytes.length <= 8 * 1024 * 1024 && Buffer.from(bytes.toString('utf8')).equals(bytes));
    const data = JSON.parse(bytes.toString('utf8'));
    need(Array.isArray(data?.inbounds));
    return data;
}

// Private, intentionally unmounted seam for one selected connected Portal.
// Input comes from the confirmed planner under the ordinary Apply owner and
// all frozen component leases, never from a request. verifyEstate({session,
// selectedMainSha256}) requalifies the frozen graph, cards, users and readonly
// host observations (session mode is DB-only). Only the selected receipt and
// outbound MAIN pins can differ after publication. Node/Link require the very same
// DB/driver as Apply. No dispatcher, recovery writer, or inverse lives here.
//
// The missing host adapter must independently verify the durable *two-file*
// terminal and drained writer handback to the still-exclusive panel owner
// before readTerminal returns {id, sha256, hostHead}. The pin opens the exact
// authenticated artifact under the original identity. Neither an exit status,
// a visible row, a serial MAIN ACK nor a boolean can substitute for it.
async function beginExtraInboundSettlement({ Node, Link, retain, nodeId, nodeIds, beforeCard, beforeMain, afterMain, bridge,
    change, estateSha256, agentBefore, agentAfter, directory, key, verifyEstate, readTerminal, invalidate } = {}) {
    try {
        need([verifyEstate, readTerminal, invalidate].every(fn => typeof fn === 'function'));
        const db = Node?.db;
        need(db?.db && db === Link?.db);
        const verifyWriter = applyWriterVerifier(db);
        const owner = cutoverOwner(retain);
        need(owner && hex(nodeId, 24) && Array.isArray(nodeIds) && nodeIds.length >= 2 && nodeIds.length <= 128 &&
            new Set(nodeIds).size === nodeIds.length && nodeIds.includes(nodeId) && nodeIds.every(id => hex(id, 24)) &&
            [estateSha256, agentBefore, agentAfter].every(value => hex(value, 64)) && agentBefore !== agentAfter);
        const ids = [...nodeIds].sort(), owns = ids.map(nodeLockVerifier), held = () => need(owns.every(fn => fn()));
        held();
        const id = new ObjectId(nodeId);
        const nodes = db.db.collection(Node.collection.name), links = db.db.collection(Link.collection.name);
        const locks = db.collection(REBUILD_LOCK_COLLECTION);
        const artifacts = createCutoverArtifactStore({ directory, key });
        need(Buffer.isBuffer(beforeCard) && beforeCard.length <= 8 * 1024 * 1024);
        const oldBytes = Buffer.from(beforeCard);
        const old = decode(oldBytes), card = BSON.deserialize(oldBytes);
        need(card._id instanceof ObjectId && card._id.equals(id) && card.active === true && card.type === 'xray' &&
            card.cascadeRole === 'portal' && (card.useCustomConfig === undefined || card.useCustomConfig === false));
        const before = profile(beforeMain), after = profile(afterMain), fixed = profile(bridge);
        const oldSha = digest(beforeMain), newSha = digest(afterMain), bridgeSha = digest(bridge);
        need(oldSha !== newSha && change?.nodeId === nodeId && [change.added, change.removed, change.edited].every(Array.isArray) &&
            change.edited.length === 0 && change.added.length + change.removed.length === 1);
        const kind = change.added.length ? 'added' : 'removed', tag = change[kind][0];
        const inbound = (kind === 'added' ? after : before).inbounds.find(row => row.tag === tag);
        const primaryTag = card.xray?.inboundTag || 'vless-in';
        const prior = appliedExtraRows(card);
        const snapshot = prior.length ? { v: 1, ip: card.ip, extras: prior } : undefined;
        const desired = card.xray?.extraInbounds ?? [];
        need(Array.isArray(desired) && equal(desired.map(row => row.inboundTag).sort(),
            [...prior.map(row => row.tag).filter(current => kind !== 'removed' || current !== tag),
                ...change.added].sort()));
        need(equal(snapshot, card[publicationField]) && prior.every(row =>
            before.inbounds.filter(i => i.tag === row.tag && managedInboundSha256(i) === row.inboundSha256).length === 1));
        need(inbound?.protocol === 'vless' && ['tls', 'reality', 'none'].includes(inbound.streamSettings?.security) &&
            proveManagedMembership({ primaryTag, ip: card.ip, desired, applied: snapshot }, { kind, tag, inbound }) &&
            matchesMembership(before, after, fixed, { kind, tag, inbound }, primaryTag));
        const publication = prepareExtraPublication(card, after, change)?.update;
        need(publication);
        const next = { ...old };
        if (publication.$set) Object.assign(next, BSON.deserialize(bson(publication.$set), typed));
        else delete next[publicationField];

        const checkEstate = async (sha, session) => {
            held();
            need(await verifyEstate(Object.freeze({ session, selectedMainSha256: sha })) === true);
            held();
        };
        const cardBytes = session => nodes.findOne({ _id: id }, raw(session));
        async function selectedLinks(sha, session) {
            const rows = new Map();
            const cursor = links.find({ portalNode: id, $or: [{ active: true }, { rebuildDelete: true }] },
                { ...raw(session), limit: 129, batchSize: 16, sort: { _id: 1 } });
            let size = 0;
            try {
                for await (const bytes of cursor) {
                    need(Buffer.isBuffer(bytes) && (size += bytes.length) <= 8 * 1024 * 1024 && rows.size < 128);
                    const row = decode(bytes), visible = BSON.deserialize(bytes), expected = appliedLink(visible);
                    need(row._id instanceof ObjectId && row.portalNode instanceof ObjectId && row.portalNode.equals(id) &&
                        row.bridgeNode instanceof ObjectId && !row.bridgeNode.equals(id) && ids.includes(String(row.bridgeNode)) &&
                        visible.active === true && !visible.rebuildDelete && visible.lifecycle == null &&
                        ['forward', 'reverse'].includes(expected.mode) && ['vless', 'vmess'].includes(expected.protocol) &&
                        Number.isInteger(expected.port) && expected.port >= 1 && expected.port <= 65535 && uuid(expected.uuid) &&
                        equal(visible.rebuildApplied, expected) &&
                        visible[mainPin] === sha && hex(visible.rebuildApplyEpoch, 32) && !rows.has(String(row._id)));
                    rows.set(String(row._id), row);
                }
            } finally { await cursor.close(); }
            need(rows.size > 0);
            return rows;
        }
        const linkImages = (rows, sha) => [...rows].map(([key, row]) => [key, digest(mainPublicationImage({ ...row, [mainPin]: sha }))]);
        await checkEstate(oldSha);
        need(oldBytes.equals(await cardBytes()));
        const admittedLinks = linkImages(await selectedLinks(oldSha), oldSha);
        const operationId = randomUUID();
        // Distinct from stock serial MAIN's scope==operationId dialect. Its
        // no-dispatch inspector/release path must never adopt our owner row.
        const identity = Object.freeze({ scope: `extra:${operationId}`, operationId, fenceId: randomUUID(), planDigest:
            digest(Buffer.from(JSON.stringify(['rebuild-extra-panel-v1', nodeId, ids, kind, tag, estateSha256,
                oldSha, newSha, bridgeSha, agentBefore, agentAfter, digest(oldBytes), digest(image(next)), admittedLinks]))) });
        const ctx = { plan: identity, step: { id: 'terminal-extra' } };
        const readArtifact = pin => artifacts.read(ctx, 'confirmed', pin);
        const observe = async () => {
            const receipt = await readTerminal(identity);
            need(receipt && Reflect.ownKeys(receipt).length === 3);
            const { id, sha256, hostHead } = receipt;
            need(uuid(id) && hex(sha256, 64) && hex(hostHead, 64));
            const pin = { id, sha256 };
            const bytes = Buffer.from(JSON.stringify(['rebuild-extra-terminal-v1', nodeId, oldSha, newSha,
                agentBefore, agentAfter, hostHead, 'applied-and-drained']));
            const check = () => need(readArtifact(pin).equals(bytes));
            check();
            return check;
        };
        const verifyPublication = async (terminal, underLeases) => {
            terminal();
            if (underLeases) await checkEstate(newSha);
            need(image(decode(await cardBytes())).equals(image(next)) && equal(
                linkImages(await selectedLinks(newSha), oldSha), admittedLinks));
            terminal();
            return true;
        };
        const stage = async (session, terminal) => {
            await reservation.verify();
            await checkEstate(oldSha, session);
            need(oldBytes.equals(await cardBytes(session)));
            const rows = await selectedLinks(oldSha, session);
            need(equal(linkImages(rows, oldSha), admittedLinks));
            const opts = { session, timeoutMS, collation };
            terminal();
            // A read-only test of the singleton is not a native write fence.
            // Take the exact promoted row in this transaction with a real
            // mutation, then restore it before commit. No new durable fields
            // or generation; rollback leaves the promoted row intact as well.
            const fenced = { ...ownerRow, heartbeat: new Date(ownerRow.heartbeat.getTime() + 1) };
            need(mutatesOne(await locks.updateMany(exact(ownerRow), { $set: { heartbeat: fenced.heartbeat } }, opts)));
            need(mutatesOne(await nodes.updateMany(exact(old), publication, opts)));
            for (const row of rows.values()) {
                need(mutatesOne(await links.updateMany(exact(row), { $set: { [mainPin]: newSha } }, opts)));
            }
            need(image(decode(await cardBytes(session))).equals(image(next)) && equal(
                linkImages(await selectedLinks(newSha, session), oldSha), admittedLinks));
            need(mutatesOne(await locks.updateMany(exact(fenced), { $set: { heartbeat: ownerRow.heartbeat } }, opts)));
            await reservation.verify();
            held();
        };
        await verifyWriter();
        const reservation = await owner.promote(identity, ids);
        // Capture only the original promoted row, bracketed by checks of the
        // operation's actual process-local capability. Never export its token.
        const ownerRow = await locks.findOne({ _id: 'apply', cutover: identity }, { ...majority, timeoutMS, collation });
        need(ownerRow?._id === 'apply' && uuid(ownerRow.token) && ownerRow.heartbeat instanceof Date &&
            Number.isFinite(ownerRow.heartbeat.getTime()) && ownerRow.allowStaleUnlock === false &&
            equal(ownerRow.cutover, identity) && equal(ownerRow.cutoverNodes, ids) && Object.keys(ownerRow).length === 6);
        await reservation.verify();
        held();
        let consumed = false;
        return Object.freeze({ identity,
            async verify() { held(); await reservation.verify(); held(); },
            async settle() {
                need(!consumed);
                consumed = true;
                let commit;
                try {
                    held();
                    await reservation.verify();
                    await checkEstate(oldSha);
                    const terminal = await observe();
                    await transactOnce(Node, Link, session => stage(session, terminal), () => {
                        held();
                        terminal();
                        commit = 'attempted';
                    }, () => { commit = 'acknowledged'; });
                    // The final recheck runs after the caller's node leases
                    // unwind, while its durable singleton is still held.
                    await reservation.settle(() => verifyPublication(terminal, true), () => verifyPublication(terminal, false));
                    await invalidate();
                    return true;
                } catch {
                    // Never hand back on an unknown commit (even if visible),
                    // or replace a confirmed commit with a retryable refusal.
                    retain();
                    throw refused(commit === 'acknowledged' ? 'REBUILD_EXTRA_COMMITTED_CLEANUP_FAILED' :
                        commit === 'attempted' ? 'REBUILD_EXTRA_COMMIT_UNCONFIRMED' : undefined);
                }
            },
        });
    } catch { throw refused(); }
}

module.exports = { beginExtraInboundSettlement };
