'use strict';

const CORE_SNAPSHOT_UNSUPPORTED = 'REBUILD_CORE_SNAPSHOT_UNSUPPORTED';
const CORE_SNAPSHOT_MISMATCH = 'REBUILD_CORE_SNAPSHOT_MISMATCH';
const CORE_SNAPSHOT_UNKNOWN = 'REBUILD_CORE_SNAPSHOT_UNKNOWN';
const CORE_SNAPSHOT_UNREACHABLE = 'REBUILD_CORE_SNAPSHOT_UNREACHABLE';
const REASONS = new Set([CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN]);
const STATUS_COLLECTION = 'c3_rebuild_core_snapshot_status';
const majority = Object.freeze({ readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 });
const hex = (value, size) => typeof value === 'string' && value.length === size && /^[a-f0-9]+$/.test(value);
const mismatchNames = new WeakMap();
const validMismatchName = name => typeof name === 'string' && name.length > 0 && name.length <= 128 &&
    !/[\p{Cc}\p{Cf}]/u.test(name);
function coreMismatchOnNode(name) {
    const error = Object.assign(new Error(CORE_SNAPSHOT_MISMATCH), { code: CORE_SNAPSHOT_MISMATCH });
    if (typeof name === 'string' && validMismatchName(name.trim())) mismatchNames.set(error, name.trim());
    return error;
}
const coreMismatchName = error => mismatchNames.get(error);
const validRow = row => row && hex(row._id, 24) && hex(row.nodeId, 24) && hex(row.attempt, 32) &&
    (row.before === null || hex(row.before, 32)) && REASONS.has(row.reason);
const canRecheckCoreSnapshot = (row, snapshot, nodeId) => Boolean(snapshot && validRow(row) &&
    row._id === snapshot._id && row.nodeId === nodeId && row.before === (snapshot.generation ?? null) &&
    (snapshot.generation === undefined || hex(snapshot.generation, 32)) &&
    (row.reason === CORE_SNAPSHOT_MISMATCH || row.reason === CORE_SNAPSHOT_UNSUPPORTED));

async function coreSnapshotReasonForScope(db, snapshot, session) {
    const row = await db.collection(STATUS_COLLECTION).findOne({ _id: snapshot._id },
        session ? { session, timeoutMS: 5000 } : majority);
    if (row === null) return;
    if (!validRow(row)) return CORE_SNAPSHOT_UNKNOWN;
    if (row.before === (snapshot.generation ?? null) || row.attempt === snapshot.generation) return row.reason;
}

// Card read: observation only. Never expose core/profile digests, the original
// generation, or the component roster. An unknown result is not a retry permit.
async function readCoreSnapshotCard({ nodeId, Node = require('../models/hyNodeModel') }) {
    if (!hex(nodeId, 24)) return {};
    const db = Node.db;
    const rows = await db.collection(STATUS_COLLECTION).find({ nodeId }, majority).limit(17).toArray();
    if (rows.length > 16 || rows.some(row => !validRow(row) || row.nodeId !== nodeId)) return { reason: CORE_SNAPSHOT_UNKNOWN };
    const { COLLECTION } = require('./rebuildShortLinkScope');
    const relevant = [];
    for (const row of rows) {
        const snap = await db.collection(COLLECTION).findOne({ _id: row._id }, { ...majority, projection: { generation: 1 } });
        if (row.before === (snap?.generation ?? null) || row.attempt === snap?.generation) {
            if (row.reason === CORE_SNAPSHOT_UNKNOWN) return { reason: CORE_SNAPSHOT_UNKNOWN };
            relevant.push({ reason: row.reason, canRecheck: canRecheckCoreSnapshot(row, snap, nodeId) });
        }
    }
    if (relevant.length > 1) return { reason: CORE_SNAPSHOT_UNKNOWN };
    return relevant[0] ?? {};
}

async function readCoreSnapshotStatus(input) { return (await readCoreSnapshotCard(input)).reason; }

module.exports = { coreSnapshotReasonForScope, readCoreSnapshotStatus, readCoreSnapshotCard, canRecheckCoreSnapshot, STATUS_COLLECTION, majority, hex,
    CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN, CORE_SNAPSHOT_UNREACHABLE,
    coreMismatchOnNode, coreMismatchName, validMismatchName };
