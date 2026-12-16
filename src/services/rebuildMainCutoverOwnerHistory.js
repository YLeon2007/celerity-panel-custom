'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const maxHistory = 512;
const options = { readPreference: 'primary', timeoutMS: 5000 };
const localRead = { ...options, readConcern: { level: 'local' } };
const timestamp = value => value?._bsontype === 'Timestamp' && typeof value.compare === 'function';
const date = value => value instanceof Date && Number.isFinite(+value);
const BUSINESS_COLLECTION = 'c3_rebuild_scoped_business';

// A deployed owner starts as the ordinary singleton. Promotion drains the
// heartbeat, then adds the cutover identity and complete roster in one CAS.
function promotedOnce(row, entries, committed) {
    const [insert, ...updates] = entries;
    const initial = insert?.o;
    if (entries.length < 2 || entries.length > maxHistory || insert.op !== 'i' || !insert.ui ||
        !date(initial?.heartbeat) || typeof initial.allowStaleUnlock !== 'boolean' ||
        !equal(initial, { _id: 'apply', token: row.token, heartbeat: initial.heartbeat,
            allowStaleUnlock: initial.allowStaleUnlock }) || !timestamp(insert.ts) || insert.ts.compare(committed) > 0) return false;

    let heartbeat = initial.heartbeat;
    let previous = insert.ts;
    for (const [index, entry] of updates.entries()) {
        if (entry.op !== 'u' || !equal(entry.o2, { _id: 'apply' }) || !equal(entry.ui, insert.ui) ||
            !timestamp(entry.ts) || entry.ts.compare(previous) <= 0 || entry.ts.compare(committed) > 0) return false;
        previous = entry.ts;
        if (index === updates.length - 1) {
            if (+heartbeat !== +row.heartbeat) return false;
            const diff = { i: { cutover: row.cutover, cutoverNodes: row.cutoverNodes },
                ...(initial.allowStaleUnlock && { u: { allowStaleUnlock: false } }) };
            // MongoDB may log the full postimage when it is smaller than the
            // delta. Either form must encode precisely this single transition.
            return equal(entry.o, { $v: 2, diff }) || equal(entry.o, row);
        }
        const next = entry.o?.diff?.u?.heartbeat;
        if (!date(next) || +next <= +heartbeat || !equal(entry.o, { $v: 2, diff: { u: { heartbeat: next } } })) return false;
        heartbeat = next;
    }
    return false;
}

function committedBusiness(entry, row, namespace, receipts, head) {
    const ops = entry?.o?.applyOps;
    if (entry?.op !== 'c' || entry.o.partialTxn || entry.o.prepare || !entry.lsid ||
        !Array.isArray(ops) || ops.length < 3 || ops.length > 132) return false;
    const ownerOps = ops.filter(op => op.ns === namespace);
    const changes = date => ({ $v: 2, diff: { u: { heartbeat: date } } });
    const boundedHeartbeat = (op, heartbeat) => op?.op === 'u' && equal(op.o2, { _id: 'apply' }) && equal(op.o, changes(heartbeat));
    const saved = ops.filter(op => op.ns === receipts);
    return ownerOps.length === 2 && ownerOps[0] === ops[0] && ownerOps[1] === ops.at(-1) &&
        boundedHeartbeat(ownerOps[0], new Date(+row.heartbeat + 1)) && boundedHeartbeat(ownerOps[1], row.heartbeat) &&
        saved.length === 1 && saved[0].op === 'i' && saved[0].o?._id === row.cutover.operationId &&
        equal(saved[0].o.identity, row.cutover) && saved[0].o.head === head;
}

async function mainCutoverHistory(db, lockName, row, appliedHead) {
    const { client, databaseName } = db;
    const namespace = `${databaseName}.${lockName}`;
    const oplog = client.db('local').collection('oplog.rs');
    const status = await client.db('admin').command({ replSetGetStatus: 1 }, options);
    const point = status?.optimes?.lastCommittedOpTime;
    if (status?.myState !== 1 || !timestamp(point?.ts) || point.t === undefined) return false;
    const start = await oplog.findOne({ ns: namespace, op: 'i', 'o._id': 'apply',
        'o.token': row.token, ts: { $lte: point.ts } }, { ...localRead, sort: { ts: 1 } });
    if (!timestamp(start?.ts)) return false;

    // Include commands that can mutate or replace the collection without a
    // direct CRUD entry. A command or another owner breaks this narrow proof.
    const entries = await oplog.find({ ts: { $gte: start.ts, $lte: point.ts }, $or: [
        { ns: namespace },
        { op: 'c', 'o.applyOps.ns': namespace },
        { op: 'c', ns: `${databaseName}.$cmd`, $or: [
            { 'o.drop': lockName }, { 'o.create': lockName }, { 'o.dropDatabase': { $exists: true } },
        ] },
        { op: 'c', $or: [{ 'o.renameCollection': namespace }, { 'o.to': namespace }] },
    ] }, localRead).sort({ ts: 1 }).limit(maxHistory + 1).toArray();
    // Pin both ends of the interval. A rolled-over insert or a primary with
    // a different oplog branch cannot silently shorten the replay.
    if (!equal(entries[0], start) ||
        !await oplog.findOne({ ts: point.ts, t: point.t }, { ...localRead, projection: { ts: 1 } })) return false;
    const last = entries.at(-1);
    const published = appliedHead !== undefined && committedBusiness(last, row, namespace,
        `${databaseName}.${BUSINESS_COLLECTION}`, appliedHead);
    const promotion = published ? entries.slice(0, -1) : entries;
    if (!promotedOnce(row, promotion, point.ts) || (published && (!timestamp(last.ts) ||
        last.ts.compare(promotion.at(-1).ts) <= 0 || last.ts.compare(point.ts) > 0 ||
        last.o.applyOps.filter(op => op.ns === namespace).some(op => !equal(op.ui, start.ui))))) return false;
    return { oplog, start: start.ts, point, databaseName, published };
}

const nodeTelemetry = new Set(['status', 'lastError', 'lastSync', 'xrayVersion', 'agentVersion', 'agentStatus',
    'agentLastSeen', 'onlineUsers', 'maxOnlineUsers', 'healthFailures', 'traffic', 'updatedAt']);
const linkTelemetry = new Set(['status', 'lastError', 'lastHealthCheck', 'latencyMs', 'updatedAt', 'rebuildReverseObservation', 'rebuildPathObservation']);

function telemetryOnly(change, allowed) {
    if (change?.$v !== 2 || !change.diff || Object.keys(change).length !== 2) return false;
    const entries = Object.entries(change.diff);
    return entries.length > 0 && entries.every(([section, fields]) => {
        if (['u', 'i', 'd'].includes(section))
            return fields && Object.getPrototypeOf(fields) === Object.prototype && Object.keys(fields).every(field => allowed.has(field));
        // A nested patch to an allowlisted field cannot touch a business key.
        return section.startsWith('s') && allowed.has(section.slice(1));
    });
}

async function proveUnchangedCutoverBusiness(db, lockName, row, scope) {
    const history = await mainCutoverHistory(db, lockName, row);
    if (!history || !Array.isArray(scope) || scope.length !== 2) return false;
    const { oplog, start, point, databaseName } = history;
    const policies = new Map(scope.map(({ collection, ids }, i) => [
        `${databaseName}.${collection}`, { ids: new Set(ids), telemetry: i === 0 ? nodeTelemetry : linkTelemetry },
    ]));
    const names = [...policies.keys()], collections = scope.map(entry => entry.collection);
    if (policies.size !== 2) return false;
    const entries = await oplog.find({ ts: { $gt: start, $lte: point.ts }, $or: [
        { ns: { $in: names } }, { op: 'c', 'o.applyOps.ns': { $in: names } },
        { op: 'c', ns: `${databaseName}.$cmd`, $or: [{ 'o.drop': { $in: collections } },
            { 'o.create': { $in: collections } }, { 'o.dropDatabase': { $exists: true } }] },
        { op: 'c', $or: [{ 'o.renameCollection': { $in: names } }, { 'o.to': { $in: names } }] },
    ] }, localRead).sort({ ts: 1 }).limit(4097).toArray();
    if (entries.length > 4096 || !await oplog.findOne({ ts: point.ts, t: point.t }, { ...localRead, projection: { ts: 1 } })) return false;
    // Under a promoted owner the original physical roster cannot be replaced.
    // Refuse collection rewrites, deletion or insertion, including a row now
    // absent from the census. For other updates use the exact retained IDs.
    return entries.every(entry => {
        const policy = policies.get(entry.ns);
        return policy && entry.op === 'u' && entry.o2?._id?._bsontype === 'ObjectId' &&
            (!policy.ids.has(String(entry.o2._id)) || telemetryOnly(entry.o, policy.telemetry));
    });
}

const proveMainCutoverOwner = async (...args) => {
    const history = await mainCutoverHistory(...args);
    return history && (history.published ? 'published' : 'original');
};
module.exports = { proveMainCutoverOwner, proveUnchangedCutoverBusiness, BUSINESS_COLLECTION };
