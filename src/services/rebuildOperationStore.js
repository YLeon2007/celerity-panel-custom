'use strict';

const { createProgress, initial, kinds, errors, maxEvents, projectStage, results, statuses, unit } = require('./rebuildOperationProgress');

const history = 50;
const ttlMs = 30 * 24 * 60 * 60 * 1000;
const staleMs = 60 * 60 * 1000;
const opts = { timeoutMS: 3500 };
const write = { ...opts, writeConcern: { w: 'majority', j: true } };
const read = { ...opts, readConcern: { level: 'majority' }, readPreference: 'primary' };
const date = value => value instanceof Date && Number.isFinite(value.getTime());
const projectError = error => errors.includes(error) ? error : 'unconfirmed';

function createRebuildOperationStore({ connect = defaultConnection, now = () => new Date() } = {}) {
    async function prune(collection, binding) {
        const filter = { binding, finishedAt: { $exists: true }, status: { $in: ['succeeded', 'failed'] } };
        const [cut] = await collection.find(filter, { ...read, projection: { finishedAt: 1 } })
            .sort({ finishedAt: -1, _id: -1 }).skip(history - 1).limit(1).toArray();
        if (cut) await collection.deleteMany({ ...filter, $or: [
            { finishedAt: { $lt: cut.finishedAt, $exists: true } },
            { finishedAt: cut.finishedAt, _id: { $lt: cut._id } },
        ] }, write);
    }
    return {
        track(id, binding, kind) {
            // Exactly one original insert owns this advisory stream. A missing
            // ACK or duplicate disables this stream, never the business write.
            const opened = Promise.resolve().then(async () => {
                const { db, collection } = connect();
                const at = now(), current = initial();
                const ack = await db.command({ insert: collection.collectionName, ordered: true,
                    documents: [{ _id: id, binding, kind, status: 'running', current, completed: 0, total: 0,
                        events: [{ at, ...current, result: 'started' }], revision: 0, updatedAt: at }],
                    writeConcern: write.writeConcern }, opts);
                if (ack?.ok === 1 && ack.n === 1 && !ack.writeConcernError && !ack.writeConcernErrors?.length && !ack.writeErrors?.length) {
                    return collection;
                }
            }).catch(() => undefined);
            return createProgress(async state => {
                const collection = await opened;
                if (!collection) return;
                const settled = state.status === 'succeeded' || state.status === 'failed';
                const update = { ...state, ...(settled && { finishedAt: state.updatedAt, expiresAt: new Date(+state.updatedAt + ttlMs) }) };
                const ack = await collection.updateMany({ _id: id, binding, status: 'running', revision: { $lt: state.revision } },
                    { $set: update }, write);
                if (settled && ack?.acknowledged === true && ack.matchedCount === 1) await prune(collection, binding);
            }, now);
        },
        async get(id, binding) {
            const { collection } = connect();
            const row = await collection.findOne({ _id: id, binding }, { ...read, projection: { _id: 0, kind: 1, status: 1, current: 1,
                error: 1, updatedAt: 1, expiresAt: 1, completed: 1, total: 1, events: 1 } });
            const at = now();
            if (!row || !kinds.includes(row.kind) || (date(row.expiresAt) && +row.expiresAt <= +at)) return null;
            const stale = row.status === 'running' && (!date(row.updatedAt) || +at - +row.updatedAt >= staleMs);
            const status = stale || !statuses.includes(row.status) ? 'unknown' : row.status;
            const total = unit(row.total) ? row.total : 0;
            const completed = unit(row.completed) ? Math.min(row.completed, total) : 0;
            const events = (Array.isArray(row.events) ? row.events.slice(-maxEvents) : []).flatMap(event => {
                const phase = projectStage(event);
                if (!phase || !date(event.at) || !results.includes(event.result)) return [];
                return [{ at: event.at.toISOString(), ...phase, result: event.result,
                    ...(['failed', 'unknown'].includes(event.result) && { error: projectError(event.error) }) }];
            });
            return { operationId: id, kind: row.kind, status, completed, total, percent: total ? Math.floor(100 * completed / total) : 0,
                current: projectStage(row.current) || initial(), events,
                ...(['failed', 'unknown'].includes(status) && { error: stale ? 'unconfirmed' : projectError(row.error) }) };
        },
    };
}

function defaultConnection() {
    const model = require('../models/rebuildOperationModel');
    const db = model.db.db;
    return { db, collection: db.collection(model.collection.name) };
}

module.exports = { createRebuildOperationStore };
