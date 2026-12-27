'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');

const version = 'mongo-only-v1';
const kinds = new Set(['draft-save', 'draft-cancel', 'node-delete', 'remove-unreachable']);
const identifier = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const uuid = id => typeof id === 'string' && id.length === 36 && identifier.test(id);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const auditName = 'c3_rebuild_unreachable_removal_audit';
const read = { timeoutMS: 5000, readPreference: 'primary', readConcern: { level: 'majority' }, collation: { locale: 'simple' } };
const write = { timeoutMS: 5000, writeConcern: { w: 'majority' }, collation: read.collation };
const error = code => Object.assign(new Error(code), { code });
const lost = () => error('REBUILD_LOCK_LOST');
const exact = row => ({ _id: 'apply', token: row.token, $expr: { $eq: ['$$ROOT', { $literal: row }] } });
const one = (ack, key) => ack?.acknowledged === true && ack[key] === 1;
const shape = (o, keys) => o && Object.getPrototypeOf(o) === Object.prototype && Reflect.ownKeys(o).length === keys.length &&
    keys.every(k => Object.hasOwn(o, k));
const validAudit = a => shape(a, ['id', 'sha256']) && uuid(a.id) && typeof a.sha256 === 'string' &&
    a.sha256.length === 64 && /^[a-f0-9]+$/.test(a.sha256);
const valid = row => {
    if (!shape(row, ['_id', 'token', 'heartbeat', 'allowStaleUnlock', 'heldOperation', 'mongoProof']) ||
        row._id !== 'apply' || row.allowStaleUnlock !== false || !uuid(row.token) ||
        !(row.heartbeat instanceof Date) || !Number.isFinite(+row.heartbeat) ||
        !shape(row.heldOperation, ['kind', 'operationId']) || !kinds.has(row.heldOperation.kind) ||
        !uuid(row.heldOperation.operationId) || row.heldOperation.operationId === row.token) return false;
    const p = row.mongoProof;
    const needsAudit = p?.state === 'committed' && row.heldOperation.kind === 'remove-unreachable';
    return shape(p, needsAudit ? ['version', 'state', 'audit'] : ['version', 'state']) &&
        p.version === version && ['pending', 'committed'].includes(p.state) && (!needsAudit || validAudit(p.audit));
};

// A stored marker, operation ID or ClientSession cannot mint this capability.
const writers = new WeakMap();
const writersByStore = new WeakSet();
const mongoOnlyWriter = retain => writers.get(retain);
const resolveChecks = Object.freeze(['row', 'owner', 'audit', 'delete-ack']);

function createMongoOnlyLocks({ store, sameDb, wrapWriter, releaseOrphanHealth }) {
    const native = () => {
        const db = store.conn;
        if (!sameDb(db) || !db.db?.collection || !db.getClient?.()) throw lost();
        return db;
    };
    const observe = filter => store.findOne(filter, read);
    async function run(row, fn, reclaim) {
        if (writersByStore.has(store)) throw error('REBUILD_BUSY');
        const db = native();
        let live = false, retained = false, attemptedSeal = false, next, completed = false;
        const retain = () => { retained = true; };
        const verify = async () => {
            if (!live || !equal(await observe(exact(row)), row) || !live) throw lost();
            return true;
        };
        writersByStore.add(store);
        try {
            row.mongoProof = { version, state: 'pending' };
            if (!valid(row)) throw lost();
            const duplicate = Symbol('acknowledged duplicate');
            const insert = async () => {
                // No retryable insert; require the server count, not a client-generated ID.
                const reply = await db.db.command({ insert: store.name, documents: [row], writeConcern: write.writeConcern },
                    { timeoutMS: write.timeoutMS });
                if (reply?.ok !== 1 || reply.writeConcernError !== undefined || reply.errorLabels?.length) throw lost();
                if (reply.n === 0 && Array.isArray(reply.writeErrors) && reply.writeErrors.length === 1 &&
                    reply.writeErrors[0]?.index === 0 && reply.writeErrors[0]?.code === 11000) throw duplicate;
                if (reply.n !== 1 || reply.writeErrors?.length) throw lost();
            };
            try { await insert(); }
            catch (first) {
                if (first !== duplicate) throw lost();
                // Preserve ordinary health handback; it is not part of Resolve.
                if (!reclaim || !await releaseOrphanHealth()) throw error('REBUILD_BUSY');
                try { await insert(); }
                catch (second) {
                    if (second !== duplicate) throw lost();
                    throw error('REBUILD_BUSY');
                }
            }
            // No heartbeat can race the terminal update. Only the update in
            // the business transaction fences a resolver in another process.
            live = true;
            writers.set(retain, Object.freeze({
                async seal(connection, session, audit) {
                    if (!live || retained || attemptedSeal || connection !== db || !session?.inTransaction() ||
                        session.client !== db.getClient()) throw lost();
                    attemptedSeal = true;
                    const proof = { ...row.mongoProof, state: 'committed' };
                    if (row.heldOperation.kind === 'remove-unreachable') {
                        if (audit?.action !== 'remove-unreachable' || audit.mode !== 'panel-only' || !uuid(audit._id) ||
                            audit.skipped?.length !== 2 || audit.completed?.length !== 0) throw lost();
                        const { BSON } = require('mongoose').mongo;
                        proof.audit = { id: audit._id, sha256: digest(BSON.serialize(audit)) };
                    } else if (audit !== undefined) throw lost();
                    const successor = { ...row, mongoProof: proof };
                    if (!valid(successor) || !equal(await store.findOne(exact(row), { session, timeoutMS: 5000,
                        collation: read.collation }), row) || !live || retained) throw lost();
                    const ack = await store.updateMany(exact(row), { $set: { mongoProof: proof } },
                        { session, timeoutMS: 5000, collation: read.collation });
                    if (!one(ack, 'matchedCount') || ack.modifiedCount !== 1 || !live || retained) throw lost();
                    next = successor;
                },
                committed() {
                    if (!live || !next || retained) throw lost();
                    row = next;
                    next = undefined;
                    attemptedSeal = false;
                },
            }));
            try {
                await verify();
                const result = await wrapWriter(verify, () => fn(verify, retain));
                completed = true;
                return result;
            } finally {
                let finished = false;
                try {
                    // Unknown COMMIT remains for explicit Resolve, even if a
                    // later read could see it. Never infer a lost delete ACK.
                    if (!retained && !attemptedSeal) {
                        await verify();
                        finished = one(await store.deleteMany(exact(row), write), 'deletedCount');
                    }
                } catch { /* keep the primary exception */ }
                if (completed && !finished) throw error('REBUILD_LOCK_RELEASE_UNCONFIRMED');
            }
        } finally {
            live = false;
            writers.delete(retain);
            writersByStore.delete(store);
        }
    }

    async function resolve(operationId, invalidateCommitted) {
        let check = 'row', kind;
        const result = (outcome, check) => ({ operationId, outcome, retryAllowed: false, ...(check && { check }) });
        try {
            if (!uuid(operationId)) return result('not-proved', check);
            if (writersByStore.has(store)) return result('not-proved', 'owner');
            const db = native();
            const row = await observe({ _id: 'apply' });
            if (!valid(row) || row.heldOperation.operationId !== operationId) return result('not-proved', check);
            const { state, audit } = row.mongoProof;
            if (audit) {
                check = 'audit';
                const raw = await db.db.collection(auditName).findOne({ _id: audit.id }, { ...read, raw: true });
                if (!Buffer.isBuffer(raw) || digest(raw) !== audit.sha256) return result('not-proved', check);
            }
            if (writersByStore.has(store)) return result('not-proved', 'owner');
            check = 'delete-ack';
            // Exact singleton, one majority delete, no retryable-write replay.
            // A pending winner deletes the very document the business
            // transaction MUST modify: that transaction can no longer commit.
            if (!one(await store.deleteMany(exact(row), write), 'deletedCount')) return result('not-proved', check);
            if (state === 'pending') return result('not-committed');
            kind = row.heldOperation.kind;
        } catch { return result('not-proved', check); }
        try { await invalidateCommitted?.(kind); }
        catch { require('../utils/logger').error('[Rebuild Resolve] Cache invalidation failed after acknowledged release'); }
        return result('committed');
    }
    return { run, resolve, inspect: valid };
}

module.exports = { createMongoOnlyLocks, mongoOnlyWriter, resolveChecks };
