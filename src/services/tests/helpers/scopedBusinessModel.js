'use strict';

const assert = require('node:assert/strict');
const { mongo: { BSON } } = require('mongoose');
const { makeLocks, REBUILD_LOCK_COLLECTION } = require('../../rebuildLocks');
const { FIRST, EAST_EDGE, sha } = require('./stockOrdinaryScoped');

const raw = value => BSON.serialize(value);
const typed = value => BSON.deserialize(value, { promoteValues: false, bsonRegExp: true });
const same = (a, b) => raw({ a }).equals(raw({ a: b }));
const field = (row, path) => path.split('.').reduce((value, key) => value?.[key], row);
const matches = (doc, filter) => Object.entries(filter).every(([k, v]) => {
    if (k === '$or') return v.some(clause => matches(doc, clause));
    if (k === '$expr') { assert.equal(v.$eq[0], '$$ROOT'); return same(doc, v.$eq[1].$literal); }
    if (v?.$in) {
        const value = field(doc, k), candidates = Array.isArray(value) ? value : [value];
        return candidates.some(candidate => v.$in.some(item => same(item, candidate)));
    }
    if (v?.$exists !== undefined) return Object.hasOwn(doc, k) === v.$exists;
    return same(doc[k], v);
});
const copy = row => typed(raw(row));
const clone = map => new Map([...map].map(([id, row]) => [id, copy(row)]));
const update = (doc, { $set, $unset }) => {
    const next = { ...doc, ...copy($set ?? {}) };
    for (const key of Object.keys($unset ?? {})) delete next[key];
    return next;
};

function dbModel(cards, links, fault) {
    const current = { nodes: new Map(cards.map(card => [String(card._id), copy(card)])), links: new Map(links.map(row => [String(row._id), copy(row)])),
        [REBUILD_LOCK_COLLECTION]: new Map(), c3_rebuild_scoped_business: new Map(),
        c3_rebuild_applied_profile_snapshots: new Map() };
    const trace = [], commits = [], session = {
        inTransaction: () => session.active,
        startTransaction(options) { assert.deepEqual(options, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' }, readPreference: 'primary' });
            session.active = true; session.rows = Object.fromEntries(Object.entries(current).map(([k, rows]) => [k, clone(rows)])); },
        transaction: { transition(status) { assert.equal(status, 'TRANSACTION_COMMITTED'); session.active = false; } },
        async abortTransaction() { trace.push('abort'); session.active = false; },
        async endSession() { assert.equal(session.active, false); trace.push('end'); },
    };
    let faulted = false;
    const collections = Object.fromEntries(Object.keys(current).map(name => {
        const table = options => {
            if (options?.session) { assert.equal(options.session, session); assert.ok(session.active); return session.rows[name]; }
            return current[name];
        };
        const results = (filter, options) => {
            if (name === 'nodes' || name === 'links') {
                assert.equal(options.raw, true);
                if (!options.session) {
                    assert.equal(options.readPreference, 'primary'); assert.deepEqual(options.readConcern, { level: 'majority' });
                    if (commits.length && !faulted && name === 'links') {
                        faulted = true;
                        if (fault === 'health') current.links.get(FIRST).latencyMs = new BSON.Int32(96);
                        if (fault === 'postimage') current.links.get(FIRST).rebuildAppliedMainSha256 = sha('wrong business postimage');
                    }
                }
            }
            return [...table(options).values()].filter(doc => matches(doc, filter)).map(doc => options?.raw ? raw(doc) : BSON.deserialize(raw(doc)));
        };
        return [name, {
            name, async findOne(filter, opts) { return results(filter, opts)[0] ?? null; },
            find(filter, opts) { return { async *[Symbol.asyncIterator]() { yield* results(filter, opts); }, async close() {} }; },
            async insertOne(doc, opts) {
                const rows = table(opts);
                if (rows.has(doc._id)) throw Object.assign(Error('duplicate fixture row'), { code: 11000 });
                rows.set(doc._id, copy(doc));
                return { acknowledged: true, insertedId: doc._id };
            },
            async replaceOne(filter, doc, opts) {
                assert.equal(name,'c3_rebuild_applied_profile_snapshots');
                const rows = table(opts);
                assert.equal(filter._id,doc._id);
                const exists = rows.has(doc._id);
                assert.ok(exists || opts.upsert);
                rows.set(doc._id, copy(doc));
                return {acknowledged:true,matchedCount:Number(exists),upsertedCount:Number(!exists),
                    upsertedId:exists?null:doc._id};
            },
            async updateMany(filter, delta, opts) {
                if (opts?.session && name === 'links' && fault === 'cas' && String(filter._id) === EAST_EDGE) {
                    session.rows.links.get(EAST_EDGE).foreign = true;
                }
                let count = 0, modifiedCount = 0;
                const rows = table(opts);
                for (const [key, doc] of rows) if (matches(doc, filter)) {
                    const result = update(doc, delta);
                    rows.set(key, result); count++; modifiedCount += Number(!same(doc, result));
                    trace.push(opts?.session ? `write:${key}` : name === REBUILD_LOCK_COLLECTION ? 'promote' : `draft:${key}`);
                }
                return { acknowledged: true, matchedCount: count, modifiedCount };
            },
            updateOne(filter, delta, opts) { return this.updateMany(filter, delta, opts); },
            async deleteMany(filter, opts) {
                const rows = table(opts), keys = [...rows].filter(([, doc]) => matches(doc, filter)).map(([key]) => key);
                for (const key of keys) rows.delete(key);
                if (keys.length) trace.push('release-owner');
                return { acknowledged: true, deletedCount: keys.length };
            },
        }];
    }));
    const client = { db(name) { assert.equal(name, 'admin'); return { async command(cmd, opts) {
        assert.equal(opts.session, session); assert.deepEqual(cmd.writeConcern, { w: 'majority', wtimeout: 5000 });
        assert.equal(cmd.commitTransaction, 1);
        for (const name of Object.keys(current)) current[name] = session.rows[name];
        commits.push(cmd); trace.push('commit');
        if (fault === 'commit') throw Error('commit reply lost');
        return { ok: 1 };
    } }; } };
    session.client = client;
    const db = { collection: name => collections[name], getClient: () => client, startSession: async () => session };
    return { trace, commits, current, session, Node: { db, collection: collections.nodes }, Link: { db, collection: collections.links },
        locks: makeLocks(collections[REBUILD_LOCK_COLLECTION]), get owner() { return current[REBUILD_LOCK_COLLECTION].get('apply'); } };
}

module.exports = { dbModel, clone, copy, raw, same };
