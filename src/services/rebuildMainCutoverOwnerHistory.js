'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const maxHistory = 512;
const options = { readPreference: 'primary', timeoutMS: 5000 };
const localRead = { ...options, readConcern: { level: 'local' } };
const timestamp = value => value?._bsontype === 'Timestamp' && typeof value.compare === 'function';
const date = value => value instanceof Date && Number.isFinite(+value);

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

async function proveMainCutoverOwner(db, lockName, row) {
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
    return promotedOnce(row, entries, point.ts);
}

module.exports = { proveMainCutoverOwner };
