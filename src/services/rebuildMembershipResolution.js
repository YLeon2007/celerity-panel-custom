'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { publicationField } = require('./rebuildExtraInboundPublication');
const { validFence } = require('./rebuildMembershipWriterFence');
const { profileBytes } = require('./rebuildTransport');
const { legacyCollection, legacyJournal } = require('./rebuildLegacyMembershipJournal');

const collectionName = 'c3_rebuild_membership_operations'; // no TTL for unresolved writer ownership
const read = { readConcern: { level: 'majority' }, readPreference: 'primary', timeoutMS: 5000 };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const digest = value => sha(linkSnapshotBytes({ value }));
const missing = () => Object.assign(new Error('REBUILD_MEMBERSHIP_EVIDENCE_MISSING'), {code:'REBUILD_MEMBERSHIP_EVIDENCE_MISSING'});
const need = value => { if (!value) throw missing(); };
const hex = (value, len) => typeof value === 'string' && value.length === len && /^[0-9a-f]+$/.test(value);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?![\s\S])/.test(value);
const terminal = status => ['succeeded', 'not-dispatched'].includes(status);
const disposition = (operationId, status, reason) => ({
    operationId, status, applyOutcome: status === 'succeeded' ? 'applied' : status,
    ...(status === 'unknown' && reason && { reason }),
});
const profile = (row, name) => row.find(entry => entry.profile === name)?.config;

function profileEvidence({ pair, pins, nodeId, observed, agentConfig, successor }) {
    const selected = pins.get(nodeId);
    need(selected?.length === 2 && selected[0][0] === observed.main && observed.agentConfigPin.sha256 === agentConfig.beforeSha256);
    return {
        before: { main: selected[0][0], bridge: selected[1][0], agent: agentConfig.beforeSha256, flows: digest(observed.flows) },
        // Digests come only from the original exact write buffers. The reader
        // may never assign an expected target retrospectively.
        target: { main: sha(profileBytes(profile(pair, 'main'))), bridge: sha(profileBytes(profile(pair, 'bridge'))),
            agent: sha(agentConfig.after), flows: digest(successor) },
        peers: [...pins].filter(([id]) => id !== nodeId).sort(([a], [b]) => a.localeCompare(b)),
        originalXray: digest(observed.xray),
    };
}

function classify(evidence, observation) {
    if (!equal(evidence.peers, observation.peers) || equal(evidence.before, evidence.target)) return 'unknown';
    const originalXray = evidence.originalXray === observation.xray;
    if (equal(evidence.before, observation.image) && (originalXray || observation.xrayLoadedMain === true)) return 'not-dispatched';
    if (equal(evidence.target, observation.image) && !originalXray && observation.xrayLoadedMain === true) return 'succeeded';
    return 'unknown';
}

function evidenceValid(e) {
    const image = value => value && Object.keys(value).length === 4 && ['main','bridge','agent','flows'].every(key => hex(value[key], 64));
    const generation = value => Array.isArray(value) && value.length === 3 && value.every(n =>
        typeof n === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(n));
    const pins = pair => Array.isArray(pair) && pair.length === 2 && pair.every(pin => Array.isArray(pin) && pin.length === 2 &&
        hex(pin[0], 64) && generation(pin[1]));
    return e?.version === 1 && hex(e.nodeId, 24) && image(e.before) && image(e.target) && e.before.main !== e.target.main &&
        hex(e.originalXray, 64) && validFence(e.writerFence) && hex(e.business, 64) && hex(e.hosts, 64) && hex(e.preview, 64) &&
        Array.isArray(e.peers) && e.peers.length > 0 && e.peers.length < 128 && e.peers.every(row => Array.isArray(row) &&
            row.length === 2 && hex(row[0], 24) && row[0] !== e.nodeId && pins(row[1])) &&
        new Set(e.peers.map(([id]) => id)).size === e.peers.length &&
        e.publication && ['add','drop'].includes(e.publication.kind) && tag(e.publication.tag) && hex(e.publication.sha256, 64);
}

function publicationDescriptor(change, update) {
    const kind = change.added.length === 1 && !change.removed.length ? 'add' : change.removed.length === 1 && !change.added.length ? 'drop' : '';
    const selectedTag = (kind === 'add' ? change.added : change.removed)[0];
    need(kind && change.edited.length === 0 && tag(selectedTag) && update);
    return { kind, tag: selectedTag, sha256: digest(update) };
}

const publicationPreimage = card => Object.hasOwn(card, publicationField) ? [card[publicationField]] : [];

function createMembershipResolution({ Link, Node, locks, invalidate, observe, settle, observeLegacy }) {
    const collection = () => {
        // Use Mongoose's collection wrapper as for the stock exact lock, and
        // verify the same database in its pin/recovery methods.
        need(Link.db === Node.db && Link.db?.db);
        return Link.db.db.collection(collectionName);
    };
    const get = (id, binding) => collection().findOne({ _id: id, binding }, read);
    const receipt = id => collection().findOne({ _id:id }, read);
    const legacyRows = () => Link.db.db.collection(legacyCollection);
    const unknown = (id, reason, profiles) => ({...disposition(id,'unknown',reason),
        ...(Array.isArray(profiles) && {profiles: ['main','bridge','agent','peer'].filter(name => profiles.includes(name))})});
    async function resolveLegacy(id, binding, prior) {
        if (!binding || !observeLegacy) return unknown(id,'evidence-missing');
        // This branch is entered only by the authenticated nodes:write Resolve
        // route. A replacement session can recover a proved legacy owner.
        // A null receipt already proves absence at this pre-lock read.
        if (prior === undefined) prior = await receipt(id);
        if (prior) return prior.legacy === true && terminal(prior.status) ? disposition(id,prior.status) : unknown(id,'evidence-missing');
        const old = await legacyRows().findOne({_id:id},read);
        if (!legacyJournal(old,new Date())) return unknown(id,'evidence-missing');
        const verdict = await locks.withMembershipRecovery(Link.db,id,async fence => {
            const landed = await receipt(id);
            if (landed) return landed.legacy === true && terminal(landed.status) ? landed.status : 'evidence-missing';
            const verdict = await observeLegacy(old,fence.verify);
            if (!terminal(verdict.status)) return verdict;
            const {status,settle:work} = verdict;
            need(typeof work === 'function');
            try {
                await transactOnce(Link,Node,async session => {
                    await fence.verify(session);
                    need(await legacyRows().findOne({_id:id,$expr:{$eq:['$$ROOT',{$literal:old}]}},{session}));
                    await work(session);
                    need((await collection().insertOne({_id:id,binding,status,legacy:true,
                        ownerDigest:fence.ownerDigest,finishedAt:new Date()},{session}))?.acknowledged === true);
                    await fence.release(session);
                });
            } catch { /* Independent receipt decides a lost commit acknowledgment. */ }
            const saved = await receipt(id);
            if (saved?.legacy !== true || saved.status !== status || saved.ownerDigest !== fence.ownerDigest) return 'unconfirmed';
            if (status === 'succeeded') try { await invalidate(); } catch { /* publication committed */ }
            return status;
        },old);
        if (terminal(verdict)) return disposition(id,verdict);
        if (typeof verdict === 'string') {
            const saved = await receipt(id);
            return saved?.legacy === true && terminal(saved.status) ? disposition(id,saved.status) : unknown(id,verdict);
        }
        return unknown(id,verdict?.reason ?? 'unconfirmed',verdict?.profiles);
    }
    const valid = (row, fence) => row?.status === 'unknown' && row.ownerDigest === fence.ownerDigest && evidenceValid(row.evidence) &&
        equal([...row.evidence.peers.map(([id]) => id),row.evidence.nodeId].sort(), fence.nodes);
    const filter = row => ({ _id: row._id, binding: row.binding, status:'unknown', ownerDigest: row.ownerDigest,
        $expr: { $eq: ['$$ROOT', { $literal: row }] } });
    async function finish(row, fence, status, work) {
        need(valid(row, fence) && terminal(status));
        try {
            await transactOnce(Link, Node, async session => {
                await fence.verify(session);
                need(await collection().findOne(filter(row), {session}));
                if (work) await work(session);
                const ack = await collection().updateOne(filter(row), { $set: {status, finishedAt: new Date()}, $unset: {evidence:''} }, { session });
                need(ack?.acknowledged === true && ack.modifiedCount === 1);
                await fence.release(session);
            });
        } catch { /* The exact majority receipt decides an ambiguous commit. */ }
        const result = await get(row._id, row.binding);
        if (result?.status !== status || result.ownerDigest !== row.ownerDigest || result.evidence !== undefined)
            throw Object.assign(new Error('REBUILD_MEMBERSHIP_SETTLEMENT_UNCONFIRMED'), {code:'REBUILD_MEMBERSHIP_SETTLEMENT_UNCONFIRMED'});
        if (status === 'succeeded') {
            try { await invalidate(); } catch { /* The durable publication already committed. */ }
        }
    }
    return {
        async open(owner, context, evidence) {
            need(evidenceValid(evidence));
            if (await collection().findOne({_id:context.id},read))
                throw Object.assign(new Error('REBUILD_APPLY_ID_IN_USE'), {code:'REBUILD_APPLY_ID_IN_USE'});
            let row;
            const fence = await owner.pin(Link.db, context.id, [...evidence.peers.map(([id]) => id), evidence.nodeId], async (ownerDigest, bind) => {
                row = { _id: context.id, binding: context.binding, status: 'unknown', ownerDigest, evidence, openedAt: new Date() };
                await transactOnce(Link, Node, async session => {
                    await bind(session);
                    need((await collection().insertOne(row, { session }))?.acknowledged === true);
                });
            });
            need(equal(await get(row._id, row.binding), row));
            return {
                verify: () => fence.verify(),
                async finish(status, work) {
                    await finish(row, fence, status, work);
                    owner.released();
                },
            };
        },
        async get(id, binding) {
            const row = await get(id, binding);
            if (!row || (!terminal(row.status) && (row.status !== 'unknown' || !evidenceValid(row.evidence)))) return null;
            if (row.status === 'unknown' && locks.membershipActive?.(id)) return null;
            return disposition(id, row.status);
        },
        async resolve(id, binding) {
            const undecided = reason => unknown(id,reason);
            try {
                if (!binding) return undecided('evidence-missing');
                // Resolve is a panel-admin action, not access to the original
                // session's journal. Keep the stored binding for settlement.
                const owned = await get(id, binding);
                const original = owned ?? await receipt(id);
                if (!original || (!owned && original.legacy === true)) return await resolveLegacy(id,binding,original);
                if (terminal(original?.status)) {
                    if (original.status === 'succeeded' && !original.legacy) try { await invalidate(); } catch { /* durable terminal */ }
                    return disposition(id, original.status);
                }
                if (!evidenceValid(original.evidence)) return undecided('evidence-missing');
                const result = await locks.withMembershipRecovery(Link.db, id, async fence => {
                    const row = await get(id, original.binding);
                    if (terminal(row?.status)) return row.status;
                    if (!valid(row, fence)) return 'evidence-missing';
                    const e = row.evidence;
                    const current = await observe(e, fence.verify);
                    if (current.reason) return current.reason;
                    const status = classify(e, current);
                    if (!terminal(status)) return 'mismatch';
                    await finish(row, fence, status, session => settle({ e, current, session, applied: status === 'succeeded' }));
                    return status;
                });
                return terminal(result) ? disposition(id, result) : undecided(result);
            } catch (error) {
                return undecided(error?.code === 'REBUILD_MEMBERSHIP_EVIDENCE_MISSING' ? 'evidence-missing' : 'unconfirmed');
            }
        },
    };
}

module.exports = { classify, profileEvidence, createMembershipResolution, publicationDescriptor, publicationPreimage, digest };
