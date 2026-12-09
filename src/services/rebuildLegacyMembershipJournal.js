'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const date = value => value instanceof Date && Number.isFinite(+value);
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const sha = /^[a-f0-9]{64}$/;
const minDrainMs = 120_000;
const maxHistory = 512;
const legacyCollection = 'rebuild_operations';
const sequence = [
    ['snapshot', 'started'], ['snapshot', 'succeeded'], ['servers', 'started'], ['servers', 'succeeded'],
    ['prepare', 'started'], ['prepare', 'succeeded'], ['publish', 'started'], ['publish', 'unknown'],
];
const phase = step => ({step, nodeName:null, index:1, count:1});
const legacyOwner = row => row?._id === 'apply' && typeof row.token === 'string' && uuid.test(row.token) &&
    row.allowStaleUnlock === false && date(row.heartbeat) && Object.keys(row).length === 4;
function legacyJournal(row, now) {
    if (typeof row?._id !== 'string' || !uuid.test(row._id) || typeof row.binding !== 'string' || !sha.test(row.binding) ||
        row.kind !== 'apply' || row.status !== 'unknown' || row.error !== 'unconfirmed' || row.total !== 0 || row.completed !== 0 ||
        !date(row.finishedAt) || !date(row.expiresAt) || +row.expiresAt <= +now || !equal(row.current, phase('publish')) ||
        !Array.isArray(row.events) || row.events.length !== sequence.length || row.revision < sequence.length-1) return false;
    if (Object.hasOwn(row,'target') || (Object.hasOwn(row,'preimage') && (!row.preimage ||
        typeof row.preimage.nodeId !== 'string' || !/^[a-f0-9]{24}$/.test(row.preimage.nodeId) ||
        !['main','bridge','agent'].every(key => typeof row.preimage[key] === 'string' && sha.test(row.preimage[key]))))) return false;
    return sequence.every(([step,result], i) => {
        const entry = row.events[i];
        if (!date(entry?.at) || +entry.at > +row.finishedAt || i && +entry.at < +row.events[i-1].at) return false;
        return equal(entry, {...phase(step), at:entry.at, result, ...(result==='unknown' && {error:'unconfirmed'})});
    });
}

// The successful snapshot event runs only inside the original Apply callback.
// An insertion followed solely by heartbeats brackets that callback under one
// uninterrupted singleton owner. Missing/capped history cannot grant recovery.
function legacyOwnerMatches(row, owner, entries, committed) {
    if (!legacyOwner(owner) || !Array.isArray(entries) || entries.length < 2 || entries.length > maxHistory || !committed) return false;
    const [insert,...updates] = entries;
    if (insert.op !== 'i' || !legacyOwner(insert.o) || insert.o.token !== owner.token ||
        +insert.o.heartbeat < +row.events[0].at || +insert.o.heartbeat >= +row.events[1].at ||
        +owner.heartbeat <= +row.events[1].at || +owner.heartbeat > +row.finishedAt) return false;
    let time = +insert.o.heartbeat;
    let previous = insert.ts;
    if (previous?.compare(committed) > 0) return false;
    for (const entry of updates) {
        const heartbeat = entry.o?.diff?.u?.heartbeat;
        if (entry.op !== 'u' || entry.o2?._id !== 'apply' || !date(heartbeat) || +heartbeat <= time ||
            !equal(entry.o, {$v:2,diff:{u:{heartbeat}}}) || !entry.ts || entry.ts.compare(previous) <= 0 ||
            entry.ts.compare(committed) > 0) return false;
        time = +heartbeat;
        previous = entry.ts;
    }
    return time === +owner.heartbeat;
}

async function proveLegacyOwner(db, row, owner, now = new Date()) {
    if (!legacyOwner(owner) || !legacyJournal(row, now)) return 'evidence-missing';
    if (+now - +row.finishedAt < minDrainMs) return 'busy';
    const client = db.client;
    const namespace = `${db.databaseName}.c3_rebuild_locks`;
    const opts = {readPreference:'primary',timeoutMS:5000};
    const oplog = client.db('local').collection('oplog.rs');
    const {optimes} = await client.db('admin').command({replSetGetStatus:1},opts);
    const committed = optimes?.lastCommittedOpTime?.ts;
    if (!committed) return 'evidence-missing';
    const start = await oplog.findOne({ns:namespace,op:'i','o._id':'apply','o.token':owner.token,
        wall:{$gte:row.events[0].at,$lte:row.finishedAt},ts:{$lte:committed}},opts);
    if (!start) return 'evidence-missing';
    const range = {ts:{$gte:start.ts,$lte:committed}};
    const entries = await oplog.find({...range,ns:namespace},opts).sort({ts:1}).limit(maxHistory+1).toArray();
    const transaction = await oplog.findOne({...range,op:'c','o.applyOps.ns':namespace},opts);
    return !transaction && legacyOwnerMatches(row,owner,entries,committed) ? undefined : 'evidence-missing';
}

module.exports = { legacyCollection, legacyJournal, legacyOwner, legacyOwnerMatches, proveLegacyOwner };
