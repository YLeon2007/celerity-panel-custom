'use strict';

const { createProgress, initial, kinds, errors, maxEvents, projectStage, projectWork, results, statuses, unit,
    isSetupNodeId } = require('./rebuildOperationProgress');
const { projectOperationTransitRefusal } = require('./rebuildOrdinaryScopedRefusals');
const { projectObservation } = require('./rebuildOrdinaryApplyObservation');
const { projectTiming } = require('./rebuildOperationTiming');
const { projectSetupLog } = require('./setupOperationLog');
const { markJournal } = require('./rebuildInFlight');
const {uuid,projectStages}=require('./rebuildOrdinaryRecovery');
const {isDeepStrictEqual}=require('node:util');

const history = 50;
const ttlMs = 30 * 24 * 60 * 60 * 1000;
const staleMs = 60 * 60 * 1000;
const opts = { timeoutMS: 3500 };
const write = { ...opts, writeConcern: { w: 'majority', j: true } };
const read = { ...opts, readConcern: { level: 'majority' }, readPreference: 'primary' };
const date = value => value instanceof Date && Number.isFinite(value.getTime());
const expiry = at => new Date(+at + ttlMs);
const projectError = error => errors.includes(error) ? error : 'unconfirmed';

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
            { status: { $in: ['succeeded', 'failed', 'unknown'] } },
            { status: 'running', updatedAt: { $lte: new Date(+now() - staleMs) } },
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
                    return collection;
                }
            }).catch(() => undefined);
            const progress = createProgress(async state => {
                const collection = await opened;
                if (!collection) return;
                const inactive = state.status !== 'running';
                const update = { ...state, expiresAt: expiry(state.updatedAt), ...(inactive && { finishedAt: state.updatedAt }),
                    ...(state.status === 'unknown' && ordinaryObservation && { ordinaryObservation }) };
                const ack = await collection.updateMany({ _id: id, binding, status: 'running', revision: { $lt: state.revision } },
                    { $set: update }, write);
                if (inactive && ack?.acknowledged === true && ack.matchedCount === 1) {
                    await backfillLegacyExpiry(collection);
                    await prune(collection, binding);
                }
            }, now, { timed: kind === 'apply' || kind === 'preview', monotonicNow, firstStep, setup: !!setupTarget.nodeId });
            const { heartbeat: _heartbeat, finish, ...observer } = progress;
            const observerHandle = { ...observer, async saveOrdinaryStages(rows) {
                const nodes=projectStages(rows);
                if(kind!=='apply'||finished||!uuid(id)||!nodes)return false;
                const collection=await opened;
                if(!collection||finished)return false;
                const filter={_id:id,binding,kind:'apply',status:'running',expiresAt:{$gt:now()}};
                const ack=await collection.updateMany({...filter,ordinaryRecoveryStages:{$exists:false}},
                    {$set:{ordinaryRecoveryStages:nodes}},write);
                if(ack?.acknowledged!==true||ack.matchedCount!==1||ack.modifiedCount!==1)return false;
                const saved=await collection.findOne(filter,{...read,projection:{_id:0,ordinaryRecoveryStages:1}});
                return !finished&&isDeepStrictEqual(projectStages(saved?.ordinaryRecoveryStages),nodes);
            }, finish(disposition, transitRefusal, observation) {
                if (!finished && kind === 'apply' && disposition === 'unknown') ordinaryObservation = projectObservation(observation);
                finished = true;
                clearInterval(heartbeat);
                return finish(disposition, transitRefusal);
            } };
            return observerHandle;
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

module.exports = { createRebuildOperationStore, journalReceiptTtl: ttlMs };
