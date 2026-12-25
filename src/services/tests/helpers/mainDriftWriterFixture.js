'use strict';

const assert = require('node:assert/strict');
const drift = require('../../mainDrift');

// Persistence is modeled at the native collection boundary; writers and the
// routing projection/CAS remain real. A mark can land yet lose its ACK.
function mainDriftWriterFixture(t, { beforeMark, loseMarkAck = false } = {}) {
    const rows = new Map(), events = [];
    const expr = (row, value) => value.$and ? value.$and.every(part => expr(row, part))
        : row[value.$eq[0].slice(1)] === value.$eq[1].$literal;
    const project = (row, projection) => structuredClone(Object.fromEntries(
        Object.entries(row).filter(([key]) => key === '_id' || projection[key])));
    const collection = {
        async findOne({ _id }, { projection }) {
            if (projection.expected) events.push({ kind: 'observe', id: _id });
            const row = rows.get(_id);
            return row ? project(row, projection) : null;
        },
        find({ _id: { $in: ids } }, { projection }) {
            return { toArray: async () => ids.filter(id => rows.has(id)).map(id => project(rows.get(id), projection)) };
        },
        async updateMany(filter, update, options) {
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            if (Object.keys(filter).length === 0) {
                assert.equal(options.upsert, false);
                for (const row of rows.values()) {
                    Object.assign(row, update.$set);
                    for (const key of Object.keys(update.$unset || {})) delete row[key];
                }
                return { acknowledged: true, matchedCount: rows.size, modifiedCount: rows.size,
                    upsertedCount: 0, upsertedId: null };
            }
            const id = filter._id;
            const kind = Object.hasOwn(update.$unset ?? {}, 'expected') ? 'mark'
                : Object.hasOwn(update.$set, 'expected') ? 'confirm' : 'status';
            if (kind === 'mark') await beforeMark?.(id);
            const row = rows.get(id);
            const matched = !!row && (!filter.$expr || expr(row, filter.$expr))
                && (!filter.observationRevision || Object.hasOwn(row, 'observationRevision') === filter.observationRevision.$exists)
                && (!filter.revision?.$in || filter.revision.$in.includes(row.revision));
            const upserted = !matched && options.upsert;
            if (upserted) {
                assert.equal(update.$setOnInsert?._id, id);
                if (row) throw Object.assign(new Error('fixture duplicate key'), { code: 11000 });
            }
            if (matched || upserted) {
                const next = { _id: id, ...row, ...update.$set };
                for (const key of Object.keys(update.$unset || {})) delete next[key];
                rows.set(id, next);
            }
            events.push({ kind, id, ...update.$set });
            if (loseMarkAck && kind === 'mark') throw new Error('fixture lost majority ACK');
            return { acknowledged: true, matchedCount: Number(matched), modifiedCount: Number(matched),
                upsertedCount: Number(upserted), upsertedId: upserted ? id : null };
        },
    };
    const db = { collection(name) {
        assert.equal(name, drift.MAIN_DRIFT_COLLECTION);
        return collection;
    } };
    drift.configureMainDrift(db, { enabled: true });
    t.after(() => drift.configureMainDrift(undefined, { enabled: false }));
    return { db, drift, events, rows };
}

module.exports = { mainDriftWriterFixture };
