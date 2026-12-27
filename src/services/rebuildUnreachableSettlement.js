'use strict';

const { randomUUID } = require('node:crypto');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { transactOnce } = require('./rebuildRelayInstallTransaction');

const auditCollection = 'c3_rebuild_unreachable_removal_audit';
const timeoutMS = 5000;
const invalid = 'REBUILD_UNREACHABLE_SETTLEMENT_INVALID';
const unavailable = 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE';
const changed = 'REBUILD_LINK_CHANGED';
const consentChanged = 'REBUILD_PREVIEW_CHANGED';
const inUse = 'REBUILD_UNREACHABLE_IN_USE';

class Refusal extends Error {
    constructor(code) { super(code); this.code = code; }
}

class UnreachableSettlementUnknownError extends Error {
    constructor() {
        super('REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN');
        this.name = 'UnreachableSettlementUnknownError';
        this.code = this.message;
    }
}

function requireThat(condition, code = invalid) {
    if (!condition) throw new Refusal(code);
}

function decodeExact(bytes) {
    try {
        const row = BSON.deserialize(bytes, { promoteValues: false, bsonRegExp: true });
        if (BSON.serialize(row).equals(bytes)) return row;
    } catch { /* Malformed or unrepresentable BSON is not a CAS operand. */ }
    throw new Refusal(invalid);
}

async function guard(check, code, onError = code, allowedRefusal = code) {
    let result;
    try { result = await check(); }
    catch (error) { throw new Refusal([code, allowedRefusal].includes(error?.code) ? error.code : onError); }
    if (result === false) throw new Refusal(code);
    requireThat(result === undefined || result === true, onError);
}

function checkedCount(reply) {
    const empty = value => value === undefined || (Array.isArray(value) && value.length === 0);
    requireThat(reply?.ok === 1 && reply.code === undefined && reply.writeConcernError === undefined &&
        empty(reply.writeErrors) && empty(reply.errorLabels) && (reply.n === 0 || reply.n === 1), unavailable);
    return reply.n;
}

// Internal settlement, not admission or remote execution. Pass a private copy
// of the complete `findOne(..., { raw: true })` Buffer from the confirmed link.
// skipped/completed are disjoint arrays of lowercase endpoint ObjectId strings;
// completed certifies caller-verified reachable-side cleanup, not a request
// to dispatch it. operator may be the authenticated server-side username only.
// Caller holds the original writer exclusion through return, including for
// writers of dependencies (Mongo snapshot reads do not exclude phantoms).
// Both guards are read-only and resolve true or undefined on success.
// assertUnused(session) uses this same session and returns false (or throws
// REBUILD_UNREACHABLE_IN_USE) on dependency drift, or throws
// REBUILD_PREVIEW_CHANGED on advisory drift; other errors fail closed.
// verify() checks the original lock/fence and throws or returns false on loss.
// Caller owns retention after unknown COMMIT or an earlier possible remote
// effect. Never retry it.
function createUnreachableSettlement({ Link }) {
    return async function settle({ before, skipped, completed, operator, verify, assertUnused, proof }) {
        let commitState;
        try {
            requireThat(Buffer.isBuffer(before) && before.length >= 5 && before.length <= 1024 * 1024 &&
                typeof verify === 'function' && typeof assertUnused === 'function');
            const bytes = Buffer.from(before);
            const row = decodeExact(bytes);
            const { _id, portalNode, bridgeNode } = row;
            requireThat([_id, portalNode, bridgeNode].every(value => value instanceof ObjectId) && !portalNode.equals(bridgeNode));
            const endpoints = [portalNode.toHexString(), bridgeNode.toHexString()];
            requireThat(Array.isArray(skipped) && Array.isArray(completed) && skipped.length >= 1 &&
                skipped.length + completed.length === 2);
            const nodes = [...skipped, ...completed];
            requireThat(nodes.length === 2 && endpoints.every(id => nodes.includes(id)));
            // Snapshot only bounded and allowlisted audit facts. No preimage,
            // host/address, profile, key material, verifier data or error text.
            const mode = skipped.length === 2 ? 'panel-only' : 'one-sided';
            requireThat(!proof || mode === 'panel-only', unavailable);
            const auditId = randomUUID();
            const audit = { _id: auditId, schemaVersion: 1, action: 'remove-unreachable', at: new Date(),
                linkId: _id.toHexString(), portalNodeId: endpoints[0], bridgeNodeId: endpoints[1], mode,
                skipped: nodes.slice(0, skipped.length), completed: nodes.slice(skipped.length) };
            if (typeof operator === 'string' && /^[a-zA-Z0-9_.@-]{1,64}(?![\s\S])/.test(operator)) audit.operator = operator;

            const db = Link?.db?.db, name = Link?.collection?.name;
            requireThat(db && typeof name === 'string' && name.length > 0 && name !== auditCollection, unavailable);
            const links = db.collection(name);
            await transactOnce(Link, Link, async session => {
                await guard(() => assertUnused(session), inUse, unavailable, consentChanged);
                const current = await links.findOne({ _id }, { session, raw: true, timeoutMS });
                // The full-document predicate alone can conflate BSON numeric
                // types. Raw equality pins every byte; a write to this same
                // row after the snapshot conflicts with the transactional delete.
                requireThat(current !== null, changed);
                requireThat(Buffer.isBuffer(current), unavailable);
                requireThat(bytes.equals(current), changed);
                await guard(verify, 'REBUILD_LOCK_LOST');
                const options = { session, timeoutMS, raw: false, promoteValues: true, promoteLongs: true, useBigInt64: false };
                const q = { _id, $expr: { $eq: ['$$ROOT', { $literal: row }] } };
                const deleted = await db.command({ delete: name, deletes: [{ q, limit: 1, collation: { locale: 'simple' } }] }, options);
                requireThat(checkedCount(deleted) === 1, changed);
                // Native commands expose n; insertOne can report a generated
                // insertedId even if the response did not acknowledge one insert.
                const inserted = await db.command({ insert: auditCollection, documents: [audit] }, options);
                requireThat(checkedCount(inserted) === 1, unavailable);
                await guard(verify, 'REBUILD_LOCK_LOST');
                if (proof) await proof.seal(Link.db, session, audit);
            }, () => { commitState = 'attempted'; }, () => { commitState = 'acknowledged'; proof?.committed(); });
            return { removed: true, mode, auditId };
        } catch (error) {
            // There is no post-error readback path that can upgrade the ACK.
            // Never return the native error (it may carry the BSON predicate).
            if (commitState === 'acknowledged') throw new Refusal('REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED');
            if (commitState === 'attempted') throw new UnreachableSettlementUnknownError();
            if (error instanceof Refusal) throw error;
            throw new Refusal(error?.code === 112 ? changed : unavailable);
        }
    };
}

module.exports = { createUnreachableSettlement, UnreachableSettlementUnknownError };
