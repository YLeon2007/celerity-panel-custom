'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { TextDecoder } = require('node:util');

const MAIN_DRIFT_COLLECTION = 'c3maindrift';
const MARK_UNCONFIRMED = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
const WRITE = { writeConcern: { w: 'majority' }, timeoutMS: 2_000, collation: { locale: 'simple' } };
const READ = { readConcern: { level: 'majority' }, readPreference: 'primary', timeoutMS: 750, collation: { locale: 'simple' } };
const STATUSES = new Set(['unknown', 'awaiting', 'matched', 'drift', 'read_failed']);
const BASELINE = /^[a-f0-9]{64}$/;
const TOKEN = /^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}(?![\s\S])/;
const isToken = value => typeof value === 'string' && TOKEN.test(value);
const isOperationId = value => isToken(value) && !/^[a-f0-9]{64}$/i.test(value);
const refusal = () => Object.assign(new Error(MARK_UNCONFIRMED), { code: MARK_UNCONFIRMED });
const collection = db => db.collection(MAIN_DRIFT_COLLECTION);
// Expression equality is scalar equality, unlike a query that also matches
// array elements. Writes/confirmation/reset advance the baseline generation;
// observations advance only their own CAS token and cannot veto a writer mark.
const exact = (field, value) => ({ $eq: [`$${field}`, { $literal: value }] });
const atRevision = (_id, revision) => ({ _id, $expr: exact('revision', revision) });
function atObservation(_id, snapshot) {
    const filter = atRevision(_id, snapshot.revision);
    if (!Object.hasOwn(snapshot, 'observationRevision')) {
        return { ...filter, observationRevision: { $exists: false } };
    }
    return { _id, $expr: { $and: [filter.$expr, exact('observationRevision', snapshot.observationRevision)] } };
}
// An impossible match makes the upsert insert-only; unique _id rejects a race.
const insertOnly = _id => ({ _id, revision: { $in: [] } });
const tickets = new WeakMap();
let binding;

// No model registration, DDL or I/O at import. The bootstrap owns mode changes
// and must await resetMainDrift before allowing untracked writers after disable.
function configureMainDrift(db, { enabled } = {}) {
    binding = enabled === true ? { db } : undefined;
}
const isMainDriftEnabled = () => binding !== undefined;

function nodeIdOf(value) {
    const id = value?._bsontype === 'ObjectId' ? value.toHexString() : value;
    return isToken(id) ? id : undefined;
}

function validNodeIds(nodeIds, strict) {
    if (!Array.isArray(nodeIds)) throw refusal();
    const ids = new Set();
    for (const nodeId of nodeIds) {
        const id = nodeIdOf(nodeId);
        if (id) ids.add(id);
        else if (strict) throw refusal();
    }
    return [...ids];
}

// Mark the complete write set before its first effect, inside the caller's
// existing writer exclusion. A ticket is diagnostic, not a writer mutex.
async function beginMainWrite(nodeIds, options = {}) {
    const current = binding;
    if (!current) return null;
    try {
        const ids = validNodeIds(nodeIds, true);
        if (!ids.length) return null;
        const revision = randomUUID();
        const rows = collection(current.db);
        const { source, operationId } = options;
        const $set = { revision, status: 'unknown', time: new Date(), operationId: isOperationId(operationId) ? operationId : revision };
        // Reset the current comparison, not the last affirmative mismatch.
        const $unset = { expected: '', basis: '', observationRevision: '' };
        // Internal caller labels only; never derive these from a MAIN image.
        if (isToken(source)) $set.source = source;
        else $unset.source = '';
        // The unique native _id means this multi-form operation targets at most
        // one row. The driver's updateMany is not eligible for retryable writes.
        // All original ACKs are required; visible rows cannot replace lost ACKs.
        const marks = await Promise.allSettled(ids.map(async id => {
            const predecessor = await rows.findOne({ _id: id }, { ...READ, projection: { revision: 1 } });
            const insert = predecessor === null;
            if (binding !== current || (!insert && (predecessor?._id !== id || !isToken(predecessor.revision)))) throw refusal();
            const filter = insert ? insertOnly(id) : atRevision(id, predecessor.revision);
            // Mongo may not copy _id from an impossible predicate into its upsert.
            const update = insert ? { $set, $unset, $setOnInsert: { _id: id } } : { $set, $unset };
            const ack = await rows.updateMany(filter, update, { ...WRITE, upsert: insert });
            if (ack?.acknowledged !== true || !(insert
                ? ack.matchedCount === 0 && ack.modifiedCount === 0 && ack.upsertedCount === 1 && ack.upsertedId === id
                : ack.matchedCount === 1 && ack.modifiedCount === 1 && ack.upsertedCount === 0 && ack.upsertedId === null)) throw refusal();
        }));
        if (binding !== current || marks.some(mark => mark.status !== 'fulfilled')) throw refusal();
        const ticket = Object.freeze(Object.create(null));
        tickets.set(ticket, { current, revision, ids: new Set(ids) });
        return ticket;
    } catch {
        // A mark may already be durable, including on timeout. Never clean it up.
        throw refusal();
    }
}

// Include the full ordered router and the sections that determine what its
// rules actually match/reach: inbound selectors (including sniff/fallback),
// ordered outbound/default targets, reverse and internal API tags, DNS/fake DNS,
// and observers used by balancers. Exclude logging, stats, and unrelated knobs.
// The projection itself never leaves this function's call chain; Mongo sees
// only the versioned digest, not config keys, topology/credentials, or clients.
const ROUTING_SECTIONS = new Set([
    'api', 'burstObservatory', 'dns', 'fakedns', 'inbounds', 'observatory', 'outbounds', 'reverse', 'routing', 'transport',
]);

function isRecord(value) {
    if (value === null || typeof value !== 'object') return false;
    const prototype = Object.getPrototypeOf(value);
    return prototype === null || prototype === Object.prototype;
}

function ownValue(object, key) {
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Invalid MAIN image');
    return descriptor.value;
}

function canonical(value, position) {
    if (Array.isArray(value)) {
        const items = [];
        for (let index = 0; index < value.length; index++) {
            items.push(canonical(ownValue(value, index), position === 'inbounds' ? 'inbound' : undefined));
        }
        return `[${items.join(',')}]`;
    }
    if (isRecord(value)) {
        const keys = Object.keys(value).filter(key => position === 'root' ? ROUTING_SECTIONS.has(key)
            : position !== 'inbound-settings' || key !== 'clients').sort();
        if (position === 'root' && !keys.length) throw new TypeError('Invalid MAIN image');
        // Emit keys directly: __proto__ is data, and even integer keys keep
        // their chosen order instead of being reordered by a new JS object.
        return `{${keys.map(key => {
            const child = position === 'root' && key === 'inbounds' ? 'inbounds'
                : position === 'inbound' && key === 'settings' ? 'inbound-settings' : undefined;
            return `${JSON.stringify(key)}:${canonical(ownValue(value, key), child)}`;
        }).join(',')}}`;
    }
    if (value === null || typeof value === 'string' || typeof value === 'boolean' || Number.isFinite(value)) {
        return JSON.stringify(value);
    }
    throw new TypeError('Invalid MAIN image');
}

function fingerprint(image) {
    if (image instanceof Uint8Array) image = new TextDecoder('utf-8', { fatal: true }).decode(image);
    if (typeof image === 'string') image = JSON.parse(image);
    if (!isRecord(image)) throw new TypeError('Invalid MAIN image');
    return createHash('sha256').update('c3-main-routing-v1\0').update(canonical(image, 'root')).digest('hex');
}

async function confirmMainWrite(ticket, nodeId, image, basis = 'publication') {
    try {
        const mark = tickets.get(ticket);
        if (!mark || binding !== mark.current || (basis !== 'publication' && basis !== 'readback')) return;
        const id = nodeIdOf(nodeId);
        if (!mark.ids.has(id)) return;
        const expected = fingerprint(image);
        // Both kinds of confirmation supply the baseline, not an observation.
        await collection(mark.current.db).updateMany(atRevision(id, mark.revision), {
            $set: { revision: randomUUID(), expected, basis, status: 'awaiting', time: new Date() },
            $unset: { observationRevision: '' },
        }, { ...WRITE, upsert: false });
    } catch { /* An unavailable diagnostic must not fail a checked business write. */ }
}

const identity = value => value;

async function readMainForDrift(nodeId, readFn, select = identity) {
    const current = binding;
    let id, snapshot;
    if (current) {
        try {
            id = nodeIdOf(nodeId);
            if (id) snapshot = await collection(current.db).findOne({ _id: id }, {
                ...READ, projection: { revision: 1, observationRevision: 1, expected: 1, operationId: 1 },
            });
        } catch { /* No usable pre-I/O snapshot. */ }
    }

    async function recordStatus(value, failed) {
        try {
            if (!current || binding !== current || !id) return;
            if (snapshot === null && failed) {
                // A failed read can be shown even before the first write, but
                // an absent preimage cannot authorize touching a later row.
                await collection(current.db).updateMany(insertOnly(id), {
                    $setOnInsert: { _id: id },
                    $set: { revision: randomUUID(), status: 'read_failed', time: new Date() },
                }, { ...WRITE, upsert: true });
                return;
            }
            if (snapshot?._id !== id || !isToken(snapshot.revision)
                || (Object.hasOwn(snapshot, 'observationRevision') && !isToken(snapshot.observationRevision))) return;
            const hasBaseline = typeof snapshot.expected === 'string' && BASELINE.test(snapshot.expected);
            // Missing baseline (including a crashed or unconfirmed writer) is
            // not a license to adopt the observed file or compare an old one.
            let status = failed ? 'read_failed' : 'unknown';
            if (!failed && hasBaseline) {
                try { status = fingerprint(await select(value)) === snapshot.expected ? 'matched' : 'drift'; }
                catch { status = 'read_failed'; } // Preserve the business return.
            }
            if (binding !== current) return;
            const time = new Date();
            const $set = { observationRevision: randomUUID(), status, time };
            // An affirmative mismatch replaces the one saved observation. Use
            // the operation responsible for the compared baseline, not the next
            // writer's operation. Neither the observed digest nor bytes are saved.
            if (status === 'drift' && isOperationId(snapshot.operationId)) {
                $set.lastDrift = { operationId: snapshot.operationId, time };
            }
            // A stale read cannot overwrite an accepted observation or another
            // generation. Showing a read failure never spends a writer ticket.
            await collection(current.db).updateMany(atObservation(id, snapshot), { $set }, { ...WRITE, upsert: false });
        } catch { /* Optional diagnostic; do not replace the original outcome. */ }
    }

    let value;
    try { value = await readFn(); }
    catch (error) {
        await recordStatus(undefined, true);
        throw error;
    }
    await recordStatus(value, false);
    return value;
}

// Explicit maintenance operation; not gated on the feature being enabled.
// The restore/disable caller must sequence this before resuming writers and,
// for restore, after any import that could recreate the diagnostics collection.
async function resetMainDrift(db, source) {
    try {
        if (source !== 'restore' && source !== 'mode-disabled') throw refusal();
        const ack = await collection(db).updateMany({}, {
            $set: { revision: randomUUID(), status: 'unknown', source },
            $unset: { expected: '', basis: '', observationRevision: '', operationId: '', time: '', lastDrift: '' },
        }, { ...WRITE, upsert: false });
        if (ack?.acknowledged !== true || !Number.isSafeInteger(ack.matchedCount) || ack.matchedCount < 0
            || ack.modifiedCount !== ack.matchedCount || ack.upsertedCount !== 0 || ack.upsertedId !== null) throw refusal();
    } catch { throw refusal(); }
}

function projectObservation({ operationId, time }) {
    return {
        ...(isOperationId(operationId) && { operationId }),
        ...(time instanceof Date && Number.isFinite(time.getTime()) && { time: time.toISOString() }),
    };
}

async function listMainDrift(nodeIds) {
    let ids;
    try { ids = validNodeIds(nodeIds, false); } catch { return []; }
    const current = binding;
    const byId = new Map();
    if (current && ids.length) {
        try {
            const rows = await collection(current.db).find({ _id: { $in: ids } }, {
                ...READ, projection: { status: 1, operationId: 1, time: 1, lastDrift: 1 },
            }).toArray();
            if (binding === current) for (const row of rows) {
                if (!STATUSES.has(row.status)) continue;
                const details = projectObservation(row);
                if (row.status === 'drift' && (!details.operationId || !details.time)) continue;
                // A later independent match describes the current baseline only.
                // Keep the previous detection separate, unless already shown as active.
                const lastDrift = row.status !== 'drift' && isRecord(row.lastDrift) ? projectObservation(row.lastDrift) : undefined;
                byId.set(row._id, { status: row.status, ...details,
                    ...(lastDrift?.operationId && lastDrift.time && { lastDrift }) });
            }
        } catch { /* ad-hoc status is optional */ }
    }
    return ids.map(nodeId => ({ nodeId, ...(byId.get(nodeId) ?? { status: 'unknown' }) }));
}

module.exports = {
    MAIN_DRIFT_COLLECTION, MARK_UNCONFIRMED, configureMainDrift, isMainDriftEnabled,
    beginMainWrite, confirmMainWrite, readMainForDrift, resetMainDrift, listMainDrift,
};
