'use strict';

const { createProgress, initial, kinds, errors, maxEvents, projectStage, projectWork, results, statuses, unit,
    isSetupNodeId } = require('./rebuildOperationProgress');
const { projectOperationTransitRefusal } = require('./rebuildOrdinaryScopedRefusals');
const { projectObservation } = require('./rebuildOrdinaryApplyObservation');
const { projectTiming } = require('./rebuildOperationTiming');
const { projectSetupLog } = require('./setupOperationLog');
const { markJournal } = require('./rebuildInFlight');
const {uuid,projectStages,actions}=require('./rebuildOrdinaryRecovery');
const {isDeepStrictEqual}=require('node:util');

const history = 50;
const ttlMs = 30 * 24 * 60 * 60 * 1000;
const staleMs = 60 * 60 * 1000;
const recoveryHistory = 256, recoveryPage = 24;
const recoveryIndex = 'ordinary_recovery_slot_unique';
const opts = { timeoutMS: 3500 };
const write = { ...opts, writeConcern: { w: 'majority', j: true } };
const read = { ...opts, readConcern: { level: 'majority' }, readPreference: 'primary' };
const date = value => value instanceof Date && Number.isFinite(value.getTime());
const expiry = at => new Date(+at + ttlMs);
const projectError = error => errors.includes(error) ? error : 'unconfirmed';
const openRecovery = (at,kind={$in:['apply','delete']}) => ({kind,status:{$in:['running','unknown']},expiresAt:{$gt:at},
    ordinaryRecoveryStages:{$exists:true}});
const recoveryProjection = {_id:1,kind:1,status:1,updatedAt:1,finishedAt:1,expiresAt:1,ordinaryRecoveryStages:1,deleteRelease:1};
const slotFilter = {ordinaryRecoverySlot:{$exists:true}};
const slotKey = {ordinaryRecoverySlot:1};

async function slotIndexReady(db, collection) {
    const name = collection.collectionName;
    const readIndex = async () => (await db.runCursorCommand({listIndexes:name,includeBuildUUIDs:true},
        {...opts,readPreference:'primary'}).toArray()).find(row => (row.spec ?? row).name === recoveryIndex);
    const exact = index => index?.name === recoveryIndex && index.unique === true && !index.sparse && !index.hidden &&
        !index.prepareUnique && !Object.hasOwn(index,'buildUUID') && !Object.hasOwn(index,'expireAfterSeconds') &&
        (!index.collation || isDeepStrictEqual(index.collation,{locale:'simple'})) &&
        isDeepStrictEqual(index.key,slotKey) && isDeepStrictEqual(index.partialFilterExpression,slotFilter);
    const existing = await readIndex();
    if (existing) return exact(existing); // Neither replace a foreign definition nor adopt a live build.
    // PROD disables autoIndex/autoCreate. The journal insert above this path has
    // already established the namespace. Provision only this index, on demand,
    // and never start or wait for DDL as part of panel startup.
    const ack = await db.command({createIndexes:name,indexes:[{name:recoveryIndex,key:slotKey,unique:true,
        partialFilterExpression:slotFilter,collation:{locale:'simple'}}],writeConcern:write.writeConcern},opts);
    if (ack?.ok !== 1 || ack.writeConcernError || ack.writeConcernErrors?.length || ack.writeErrors?.length) return false;
    return exact(await readIndex());
}

async function occupiedSlots(collection, at) {
    const load = () => collection.find(slotFilter,{...read,hint:recoveryIndex,
        projection:{ordinaryRecoverySlot:1,kind:1,updatedAt:1,expiresAt:1}}).limit(recoveryHistory+1).toArray();
    let rows = await load();
    const oldest = new Date(+at - ttlMs);
    const expired = rows.filter(row => uuid(row._id) && ['apply','delete'].includes(row.kind) && date(row.expiresAt) &&
        +row.expiresAt<=+at && date(row.updatedAt) && +row.updatedAt<=+oldest).map(row => row._id);
    if (expired.length) {
        // Recheck both dates in the atomic delete: a late heartbeat may win
        // the race. Once deleted, the old journal writer cannot revive it
        // (updates never upsert). Do not depend on an installed TTL index.
        const ack = await collection.deleteMany({_id:{$in:expired},kind:{$in:['apply','delete']},...slotFilter,
            expiresAt:{$lte:at},updatedAt:{$lte:oldest},$expr:{$and:[
                {$eq:[{$type:'$expiresAt'},'date']},{$eq:[{$type:'$updatedAt'},'date']},
            ]}},write);
        if (ack?.acknowledged !== true) return null;
        rows = await load();
    }
    const slots = new Set(rows.map(row => row.ordinaryRecoverySlot));
    return rows.length===slots.size && [...slots].every(slot => Number.isInteger(slot)&&slot>=0&&slot<recoveryHistory)
        ? slots : null;
}

function recoveryRecord(row,at){
    if(!uuid(row?._id)||!date(row.updatedAt)||!date(row.expiresAt)||+row.expiresAt<=+at||
        !(row.status==='running'||row.status==='unknown'&&date(row.finishedAt)))return null;
    const nodes=projectStages(row.ordinaryRecoveryStages);
    if(!nodes)return null;
    return {nodes,status:row.status,updatedAt:+row.updatedAt,expiresAt:+row.expiresAt,
        waitUntil:row.status==='running'?+row.updatedAt+staleMs:null};
}

function createRebuildOperationStore({ connect = defaultConnection, now = () => new Date(), monotonicNow } = {}) {
    let legacyExpiry;
    function backfillLegacyExpiry(collection) {
        // Old sessions may never write again. Give their original timestamps
        // the same TTL, once per store, without modifying outcome or revision.
        legacyExpiry ??= collection.updateMany({ expiresAt: { $exists: false }, updatedAt: { $type: 'date' },
            status: { $in: ['running', 'unknown'] } }, [{ $set: { expiresAt: { $add: ['$updatedAt', ttlMs] } } }], write)
            .then(ack => { if (ack?.acknowledged !== true) legacyExpiry = undefined; }, () => { legacyExpiry = undefined; });
        return legacyExpiry;
    }
    async function prune(collection, binding) {
        const filter = { binding, updatedAt: { $type: 'date' }, $or: [
            { status: { $in: ['succeeded', 'failed'] } },
            { status: 'unknown', ordinaryRecoveryStages: { $exists: false } },
            { status: 'running', ordinaryRecoveryStages: { $exists: false }, updatedAt: { $lte: new Date(+now() - staleMs) } },
        ] };
        const [cut] = await collection.find(filter, { ...read, projection: { updatedAt: 1 } })
            .sort({ updatedAt: -1, _id: -1 }).skip(history - 1).limit(1).toArray();
        // Recheck inactivity at deletion: a heartbeat may have renewed the row.
        if (cut) await collection.deleteMany({ $and: [filter, { $or: [
            { updatedAt: { $lt: cut.updatedAt } },
            { updatedAt: cut.updatedAt, _id: { $lt: cut._id } },
        ] }] }, write);
    }
    return {
        track(id, binding, kind, { firstStep, nodeId } = {}) {
            let finished = false, heartbeat, ordinaryObservation;
            const setupTarget = kind === 'node-setup' && isSetupNodeId(nodeId) ? { nodeId } : {};
            // Exactly one original insert owns this advisory stream. A missing
            // ACK or duplicate disables this stream, never the business write.
            const opened = Promise.resolve().then(async () => {
                const { db, collection } = connect();
                const at = now(), current = initial(firstStep);
                const ack = await db.command({ insert: collection.collectionName, ordered: true,
                    documents: [{ _id: id, binding, kind, ...setupTarget, status: 'running', current: { ...current, startedAt: at }, completed: 0, total: 0, work: { stepNumber: 1 },
                        events: [{ at, ...current, result: 'started' }], ...(setupTarget.nodeId && { setupLog: [] }),
                        revision: 0, updatedAt: at, expiresAt: expiry(at) }],
                    writeConcern: write.writeConcern }, opts);
                if (ack?.ok === 1 && ack.n === 1 && !ack.writeConcernError && !ack.writeConcernErrors?.length && !ack.writeErrors?.length) {
                    markJournal(observerHandle);
                    if (!finished) heartbeat = setInterval(progress.heartbeat, staleMs / 4).unref();
                    return {db,collection};
                }
            }).catch(() => undefined);
            const progress = createProgress(async state => {
                const journal = await opened;
                if (!journal) return;
                const {collection} = journal;
                const inactive = state.status !== 'running';
                const update = { ...state, expiresAt: expiry(state.updatedAt), ...(inactive && { finishedAt: state.updatedAt }),
                    ...(state.status === 'unknown' && ordinaryObservation && { ordinaryObservation }) };
                const ack = await collection.updateMany({ _id: id, binding, status: 'running', revision: { $lt: state.revision } },
                    { $set: update, ...(['failed','succeeded'].includes(state.status)&&{$unset:{ordinaryRecoverySlot:''}}) }, write);
                if (inactive && ack?.acknowledged === true && ack.matchedCount === 1) {
                    await backfillLegacyExpiry(collection);
                    await prune(collection, binding);
                }
            }, now, { timed: kind === 'apply' || kind === 'preview', monotonicNow, firstStep, setup: !!setupTarget.nodeId });
            const { heartbeat: _heartbeat, finish, ...observer } = progress;
            const observerHandle = { ...observer, async saveOrdinaryStages(rows) {
                const nodes=projectStages(rows);
                if(!['apply','delete'].includes(kind)||finished||!uuid(id)||!nodes)return false;
                const journal=await opened;
                if(!journal||finished)return false;
                const {db,collection}=journal;
                // A delayed write after loss of its ACK must not exceed the
                // limit. Check the unique slot index, then let Mongo arbitrate
                // duplicates even when the majority snapshot is behind.
                try { if(!await slotIndexReady(db,collection))return false; }
                catch { return false; }
                // Rows from the preceding 1.7.1 candidate have no slot. They
                // consume capacity until expiry, and their population cannot
                // grow under the single active, upgraded panel.
                const at=now();
                const legacy=await collection.countDocuments({...openRecovery(at),ordinaryRecoverySlot:{$exists:false},deleteRelease:{$exists:false}},
                    {...read,limit:recoveryHistory});
                if(!Number.isSafeInteger(legacy)||legacy<0||legacy>=recoveryHistory||finished)return false;
                const slots=await occupiedSlots(collection,at);
                if(!slots||slots.size+legacy>=recoveryHistory||finished)return false;
                const slot=Array.from({length:recoveryHistory-legacy},(_,i)=>i).find(i=>!slots.has(i));
                if(slot===undefined||finished)return false;
                const filter={_id:id,binding,kind,status:'running',expiresAt:{$gt:now()}};
                const ack=await collection.updateMany({...filter,ordinaryRecoveryStages:{$exists:false}},
                    {$set:{ordinaryRecoveryStages:nodes,ordinaryRecoverySlot:slot}},write);
                if(ack?.acknowledged!==true||ack.matchedCount!==1||ack.modifiedCount!==1)return false;
                const saved=await collection.findOne(filter,{...read,projection:{_id:0,ordinaryRecoveryStages:1,ordinaryRecoverySlot:1}});
                return !finished&&saved?.ordinaryRecoverySlot===slot&&isDeepStrictEqual(projectStages(saved.ordinaryRecoveryStages),nodes);
            }, finish(disposition, transitRefusal, observation) {
                if (!finished && kind === 'apply' && disposition === 'unknown') ordinaryObservation = projectObservation(observation);
                finished = true;
                clearInterval(heartbeat);
                return finish(disposition, transitRefusal);
            } };
            return observerHandle;
        },
        async listOrdinaryRecovery(after){
            const {collection}=connect(), at=now();
            const filter={...openRecovery(at),...(after&&{_id:{$gt:after}})};
            const rows=await collection.find(filter,{...read,projection:recoveryProjection})
                .sort({_id:1}).limit(recoveryPage+1).toArray();
            const page=rows.slice(0,recoveryPage), cursor=page.at(-1)?._id;
            return {operations:page.flatMap(row=>{
                const record=recoveryRecord(row,at);
                return record?[{operationId:row._id,status:record.status,updatedAt:record.updatedAt,...(row.kind==='delete'&&{kind:'delete'}),
                    nodes:record.nodes.map(({nodeId})=>({nodeId}))}]:[];
            }),next:rows.length>recoveryPage&&uuid(cursor)?cursor:null};
        },
        async readOrdinaryRecovery(id,kind='apply'){
            if(!uuid(id))return null;
            const {collection}=connect(), at=now();
            const row=await collection.findOne({_id:id,...openRecovery(at,kind)},{...read,
                projection:{...recoveryProjection,ordinaryRecoveryDispatch:1}});
            const record=recoveryRecord(row,now());
            if(!record)return null;
            if(kind==='delete'&&['committed','not-committed'].includes(row.deleteRelease))record.deleteRelease=row.deleteRelease;
            record.claimed=(nodeId,action)=>excludesAction(action).some(other=>Object.hasOwn(row.ordinaryRecoveryDispatch?.[nodeId]??{},other));
            return record;
        },
        async claimOrdinaryRecovery(id,row,action,kind='apply'){
            if(!uuid(id)||!projectStages([row])||!Object.hasOwn(actions,action)||action==='observe')return false;
            const {collection}=connect(), claim=`ordinaryRecoveryDispatch.${row.nodeId}.${action}`;
            const filter={_id:id,...openRecovery(now(),kind),ordinaryRecoveryStages:{$elemMatch:row},
                ...(kind==='delete'&&{deleteRelease:{$exists:false}})};
            const ack=await collection.updateMany({...filter,...Object.fromEntries(excludesAction(action).map(other=>
                [`ordinaryRecoveryDispatch.${row.nodeId}.${other}`,{$exists:false}]))},{$set:{[claim]:true}},write);
            // No adoption on lost ACK. A durable intent can require manual
            // inspection even when process death preceded the actual send.
            if(ack?.acknowledged!==true||ack.matchedCount!==1||ack.modifiedCount!==1)return false;
            return !!await collection.findOne({...filter,[claim]:true},{...read,projection:{_id:1}});
        },
        async recordDeleteRelease(id,outcome,session,db){
            const journal=connect();
            if(journal.db!==db.db||!session?.inTransaction()||!uuid(id)||!['committed','not-committed'].includes(outcome))return false;
            const result=await journal.collection.updateMany({_id:id,...openRecovery(now(),'delete'),deleteRelease:{$exists:false}},
                {$set:{deleteRelease:outcome},$unset:{ordinaryRecoverySlot:''}},{session});
            return result?.acknowledged===true&&result.matchedCount===1&&result.modifiedCount===1;
        },
        // Private selector, never included in the regular journal projection.
        async getOrdinaryRecoveryStages(id,binding) {
            if(!uuid(id)||typeof binding!=='string'||!binding)return null;
            const {collection}=connect();
            const row=await collection.findOne({_id:id,binding,kind:'apply'}, {...read,projection:{_id:0,
                status:1,updatedAt:1,finishedAt:1,expiresAt:1,ordinaryRecoveryStages:1}});
            const at=+now();
            if(!date(row?.expiresAt)||+row.expiresAt<=at)return null;
            if(!(row.status==='unknown'&&date(row.finishedAt)||row.status==='running'&&date(row.updatedAt)&&
                +row.updatedAt+staleMs<=at))return null;
            const nodes=projectStages(row.ordinaryRecoveryStages);
            return nodes?{nodes,expiresAt:+row.expiresAt}:null;
        },
        // Private provenance for a read-only observation. Never project it in the public journal.
        async getOrdinaryObservation(id, binding) {
            const { collection } = connect();
            const row = await collection.findOne({ _id: id, binding }, { ...read, projection: {
                _id: 0, kind: 1, status: 1, expiresAt: 1, finishedAt: 1, ordinaryObservation: 1,
            } });
            if (row?.kind === 'apply' && row.status === 'unknown' && date(row.finishedAt) &&
                date(row.expiresAt) && +row.expiresAt > +now()) return projectObservation(row.ordinaryObservation);
        },
        async get(id, binding, { setupNodeId } = {}) {
            if (setupNodeId !== undefined && !isSetupNodeId(setupNodeId)) return null;
            const scopedSetup = setupNodeId !== undefined;
            const scope = scopedSetup ? { kind: 'node-setup', nodeId: setupNodeId } : {};
            const { collection } = connect();
            const row = await collection.findOne({ _id: id, binding, ...scope }, { ...read, projection: { _id: 0, kind: 1, status: 1, current: 1,
                error: 1, transitRefusal: 1, updatedAt: 1, expiresAt: 1, completed: 1, total: 1, work: 1, events: 1, nodeId: 1,
                ...(scopedSetup && { setupLog: 1 }) } });
            const at = now();
            if (!row || !kinds.includes(row.kind)) return null;
            if (scopedSetup && (row.kind !== scope.kind || row.nodeId !== scope.nodeId)) return null;
            const expiresAt = date(row.expiresAt) ? row.expiresAt : date(row.updatedAt) ? expiry(row.updatedAt) : null;
            if (!expiresAt || +expiresAt <= +at) return null;
            const stale = row.status === 'running' && (!date(row.updatedAt) || +at - +row.updatedAt >= staleMs);
            const status = stale || !statuses.includes(row.status) ? 'unknown' : row.status;
            const disposition = status === 'failed' && row.error === 'refused' ? 'refused'
                : row.status === 'unknown' && row.error === 'unconfirmed' ? 'unknown' : undefined;
            const transitRefusal = projectOperationTransitRefusal(row.transitRefusal, disposition);
            const total = unit(row.total) ? row.total : 0;
            const completed = unit(row.completed) ? Math.min(row.completed, total) : 0;
            const percent = total ? Math.floor(100 * completed / total) : 0;
            const events = (Array.isArray(row.events) ? row.events.slice(-maxEvents) : []).flatMap(event => {
                if (!date(event?.at)) return [];
                if (event.type !== undefined) {
                    const timing = projectTiming(event);
                    return timing ? [{ at: event.at.toISOString(), ...timing }] : [];
                }
                const phase = projectStage(event);
                if (!phase || !results.includes(event.result)) return [];
                return [{ at: event.at.toISOString(), ...phase, result: event.result,
                    ...(['failed', 'unknown'].includes(event.result) && { error: projectError(event.error) }) }];
            });
            return { operationId: id, kind: row.kind, status, completed, total,
                percent: row.kind === 'node-setup' && status !== 'succeeded' ? Math.min(99, percent) : percent,
                ...(row.kind === 'node-setup' && isSetupNodeId(row.nodeId) && { nodeId: row.nodeId }),
                ...(scopedSetup && { setupLog: projectSetupLog(row.setupLog) }),
                current: projectStage(row.current) || initial(), events,
                ...(row.work && { work: { ...projectWork({ ...row, status }),
                    ...(date(row.current?.startedAt) && { startedAt: row.current.startedAt.toISOString() }) } }),
                ...(transitRefusal && { transitRefusal }),
                ...(['failed', 'unknown'].includes(status) && { error: stale ? 'unconfirmed' : projectError(row.error) }) };
        },
    };
}

function defaultConnection() {
    const model = require('../models/rebuildOperationModel');
    const db = model.db.db;
    return { db, collection: db.collection(model.collection.name) };
}

// A proved restart may be followed by a separately confirmed Complete.
// Do not dispatch an alternative verb around any other unresolved claim.
function excludesAction(action) {
    return action==='complete'?['complete','return']:['complete','return','restart'];
}

module.exports = { createRebuildOperationStore, journalReceiptTtl: ttlMs };
