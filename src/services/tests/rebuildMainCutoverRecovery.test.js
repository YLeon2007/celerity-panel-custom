'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { AsyncResource } = require('node:async_hooks');
const { createHash, randomUUID } = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { appendFileSync, mkdtempSync, renameSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { makeLocks, cutoverOwner, withNodes, withNode, nodeLockVerifier } = require('../rebuildLocks');
const { createFileCutoverJournal, createScopedCutoverExecutor, reserveOrdinaryCutover } = require('../rebuildTransitCutoverJournal');

const roster = ['a'.repeat(24), 'b'.repeat(24)];
const lockName = 'c3_rebuild_locks';
const majority = { writeConcern: { w: 'majority' } };
const read = { readConcern: { level: 'majority' }, readPreference: 'primary' };
const lost = { code: 'REBUILD_LOCK_LOST' };
const absent = { code: 'REBUILD_MAIN_CUTOVER_NOT_RETAINED' };
const deferred = () => {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { resolve, promise };
};

async function seed(db, directory, operationId, { heartbeat = false, allowStaleUnlock = false, nodes = roster, live } = {}) {
    const identity = { scope: operationId, operationId, fenceId: randomUUID(), planDigest: 'c'.repeat(64) };
    const journal = createFileCutoverJournal({ directory });
    const pins = { before: { id: randomUUID(), sha256: '3'.repeat(64) }, desired: { id: randomUUID(), sha256: '4'.repeat(64) } };
    const now = Date.now();
    let current = now;
    const locks = makeLocks(db.collection(lockName), () => current, { cutoverJournalDirectory: directory });
    if (heartbeat) {
        // Trigger the actual periodic callback while keeping its ordering
        // deterministic. Promotion must drain it before issuing the CAS.
        const orig = global.setInterval;
        global.setInterval = (fn, delay, ...args) => delay === 15000 ? orig(() => {
            current = now + 10;
            fn(...args);
        }, 10) : orig(fn, delay, ...args);
        try { await retain(); } finally { global.setInterval = orig; }
    } else await retain();

    async function retain() {
        await assert.rejects(locks.run((_, retain) => withNodes(roster, async () => {
            if (heartbeat) {
                const deadline = Date.now() + 2000;
                while (+(await db.collection(lockName).findOne({ _id: 'apply' }, read)).heartbeat === now) {
                    assert.ok(Date.now() < deadline);
                    await new Promise(resolve => setTimeout(resolve, 10));
                }
            }
            const owner = await cutoverOwner(retain).promote(identity, nodes);
            const executor = createScopedCutoverExecutor({ journal, adapter: {
                verifyFence: () => owner.verify(), capture: () => pins, captureMainPublication: () => pins,
                dispatch(_ctx, submit) { return submit(check => check('agent-stop', null, () => { throw Error('lost stop ACK'); })); },
                verify() { assert.fail('no successful submission'); }, prove: () => true,
                verifyTerminal() { assert.fail('no host terminal state'); }, observe() { assert.fail('no reconciliation'); },
            } });
            assert.equal((await executor.execute({ ...identity,
                steps: [{ id: 'fixture-main', phase: 'prepare', window: 'main-agent' }] })).status, 'unknown');
            await live?.(identity);
            throw Error('fixture retained');
        }), { allowStaleUnlock }), { message: 'fixture retained' });
    }
}

// Run an actual original panel-owner lifetime in a separate Node process.
if (process.argv[2] === '--seed') {
    (async () => {
        const mongoose = require('mongoose');
        const [uri, directory, id] = process.argv.slice(3);
        assert.match(uri, /^mongodb:\/\/127\.0\.0\.1:\d+\/c3_installed_edit_[a-f0-9]{32}\?replicaSet=c3_edit_\d+$/);
        const db = await mongoose.createConnection(uri, { serverSelectionTimeoutMS: 5000 }).asPromise();
        try { await seed(db, directory, id, { heartbeat: true }); } finally { await db.close(); }
    })().catch(err => { console.error(err); process.exitCode = 1; });
} else {
    test('real Mongo adopts applied publication history and commits receipt with exact owner deletion',
        { skip: !process.env.C3_MONGOD, timeout: 45_000 }, async t => {
            const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
            t.after(() => mongo.stop());
            await mongo.start();
            const db = mongo.connection, store = db.collection(lockName);
            const { BUSINESS_COLLECTION, proveMainCutoverOwner } = require('../rebuildMainCutoverOwnerHistory');
            const { transactOnce } = require('../rebuildRelayInstallTransaction');
            const directory = mkdtempSync(join(tmpdir(), 'rebuild-main-applied-recovery-'));
            t.after(() => rmSync(directory, { recursive: true, force: true }));
            const locks = makeLocks(store, Date.now, { cutoverJournalDirectory: directory });
            const journal = createFileCutoverJournal({ directory });
            const id = randomUUID(), identity = { scope: id, operationId: id, fenceId: randomUUID(), planDigest: 'c'.repeat(64) };
            const seal = () => ({ id: randomUUID(), sha256: 'e'.repeat(64) });
            const step = { id: 'step-1', phase: 'cutover', nodeId: roster[0], beforeSha256: '3'.repeat(64), afterSha256: '4'.repeat(64) };
            const receipt = db.db.collection(BUSINESS_COLLECTION), terminal = db.db.collection('fixture_applied_terminal');
            let head;
            await assert.rejects(locks.run((_, retain) => withNodes(roster, async () => {
                await cutoverOwner(retain).promote(identity, roster);
                await reserveOrdinaryCutover(journal, { ...identity, steps: [step] }, tx => {
                    tx.record({ type: 'barrier', phase: 'prepared', proof: seal() });
                    tx.record({ type: 'intent', direction: 'forward', stepId: step.id, before: seal(), desired: seal(), generation: seal() });
                    tx.record({ type: 'ack', confirmed: seal() });
                    tx.record({ type: 'barrier', phase: 'cutover', proof: seal() });
                    tx.record({ type: 'finish', status: 'applied', proof: seal() });
                    head = tx.state().head;
                });
                const owner = await store.findOne({ _id: 'apply' }, read);
                assert.equal(await proveMainCutoverOwner(db.db, lockName, owner, head), 'original');
                await transactOnce({ db }, { db }, async session => {
                    const update = heartbeat => store.updateMany({ _id: 'apply' }, { $set: { heartbeat } }, { session });
                    assert.equal((await update(new Date(+owner.heartbeat + 1))).modifiedCount, 1);
                    await receipt.insertOne({ _id: id, identity, head }, { session });
                    assert.equal((await update(owner.heartbeat)).modifiedCount, 1);
                });
                assert.equal(await proveMainCutoverOwner(db.db, lockName, owner, head), 'published');
                assert.equal(await proveMainCutoverOwner(db.db, lockName, owner, '0'.repeat(64)), false);
                throw Error('fixture retained');
            }), { allowStaleUnlock: false }), { message: 'fixture retained' });
            await assert.rejects(locks.withMainCutoverRecovery(db, id, async ({ commitApplied }) => {
                return commitApplied(async session => {
                    await terminal.insertOne({ _id: id, status: 'applied' }, { session });
                    throw Error('fixture abort');
                });
            }), { message: 'fixture abort' });
            assert.equal(await terminal.findOne({ _id: id }, read), null);
            assert.deepEqual((await store.findOne({ _id: 'apply' }, read)).cutover, identity);
            assert.equal(await locks.withMainCutoverRecovery(db, id, async ({ commitApplied, businessPublished }) => {
                assert.equal(businessPublished, true);
                return commitApplied(session => terminal.insertOne({ _id: id, status: 'applied' }, { session }));
            }), true);
            assert.deepEqual(await terminal.findOne({ _id: id }, read), { _id: id, status: 'applied' });
            assert.equal(await store.findOne({ _id: 'apply' }, read), null);
            assert.equal(journal.read(id).head, head);
        });

    test('detached MAIN recovery uses the original owner, holds its roster and releases after a durable app receipt',
        { skip: !process.env.C3_MONGOD, timeout: 45_000 }, async t => {
            const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
            t.after(() => mongo.stop());
            await mongo.start();
            const db = mongo.connection, lock = db.collection(lockName), native = db.db;
            const receipts = native.collection('fixture_main_terminal');
            const directory = mkdtempSync(join(tmpdir(), 'rebuild-main-recovery-'));
            t.after(() => rmSync(directory, { recursive: true, force: true }));
            const locks = makeLocks(lock, Date.now, { cutoverJournalDirectory: directory });
            const id = randomUUID();
            const { port, database, replicaSet } = mongo.lifecycle;
            await promisify(execFile)(process.execPath, [__filename, '--seed',
                `mongodb://127.0.0.1:${port}/${database}?replicaSet=${replicaSet}`, directory, id], { timeout: 12_000 });
            const retained = await lock.findOne({ _id: 'apply' }, read);
            assert.deepEqual(retained.cutoverNodes, roster);
            const inside = deferred(), proceed = deferred();
            let proofCalls = 0, callbacks = 0;
            const resolve = async () => {
                const prior = await receipts.findOne({ _id: id }, read);
                try {
                    return await locks.withMainCutoverRecovery(db, id, async ({ identity, roster: nodes, verify, release }) => {
                        callbacks++;
                        assert.deepEqual(identity, retained.cutover);
                        assert.deepEqual(nodes, roster);
                        assert.ok(roster.every(node => nodeLockVerifier(node)()));
                        assert.equal(await verify(), true);
                        inside.resolve();
                        await proceed.promise;
                        const result = { _id: id, status: 'succeeded' };
                        if (!prior) await receipts.insertOne(result, majority);
                        assert.equal(await release(async () => {
                            proofCalls++;
                            assert.equal(await verify(), true);
                            assert.deepEqual(await lock.findOne({ _id: 'apply' }, read), retained);
                            return (await receipts.findOne({ _id: id }, read))?.status === 'succeeded';
                        }), true);
                        await assert.rejects(verify(), lost);
                        return result;
                    });
                } catch (err) {
                    if (prior && err.code === absent.code) return prior;
                    throw err;
                }
            };
            const pending = resolve();
            await Promise.race([inside.promise, pending]);
            await assert.rejects(locks.withMainCutoverRecovery(db, id, () => assert.fail('second resolver')), { code: 'REBUILD_BUSY' });
            await assert.rejects(locks.run(() => assert.fail('competing writer')), { code: 'REBUILD_BUSY' });
            await assert.rejects(locks.runRestore(() => assert.fail('competing restore')), { code: 'REBUILD_BUSY' });
            await assert.rejects(locks.unlock(retained.token), { code: 'REBUILD_LOCK_NOT_STALE' });
            const queued = withNode(roster[0], async () => {
                assert.equal(await lock.findOne({ _id: 'apply' }, read), null);
                assert.equal((await receipts.findOne({ _id: id }, read))?.status, 'succeeded');
            });
            proceed.resolve();
            const result = { _id: id, status: 'succeeded' };
            assert.deepEqual(await pending, result);
            await queued;
            assert.deepEqual(await resolve(), result);
            assert.deepEqual([callbacks, proofCalls], [1, 1]);
        });

    test('MAIN recovery rejects invalid evidence, row drift and ambiguous release',
        { skip: !process.env.C3_MONGOD, timeout: 45_000 }, async t => {
            const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
            t.after(() => mongo.stop());
            await mongo.start();
            const db = mongo.connection, lock = db.collection(lockName);
            const directory = mkdtempSync(join(tmpdir(), 'rebuild-main-recovery-'));
            t.after(() => rmSync(directory, { recursive: true, force: true }));
            const locks = makeLocks(lock, Date.now, { cutoverJournalDirectory: directory });
            const row = () => lock.findOne({ _id: 'apply' }, read);
            const adjust = (patch, options = majority) => lock.updateOne({ _id: 'apply' }, { $set: patch }, options);
            const remove = () => lock.deleteOne({ _id: 'apply' }, majority);
            const refuse = () => assert.fail('entered recovery without the retained owner');
            const deleteCount = () => mongo.commands.filter(command => command.name === 'delete' && command.collection === lockName).length;
            const journalPath = id => join(directory, `cutover-${createHash('sha256').update(id).digest('hex')}.jsonl`);

            await t.test('typed input and a legacy protected row', async () => {
                const id = randomUUID();
                await assert.rejects(locks.withMainCutoverRecovery({}, id, refuse), lost);
                await assert.rejects(locks.withMainCutoverRecovery(db, `${id}\n`, refuse), lost);
                await assert.rejects(locks.withMainCutoverRecovery(db, [id], refuse), lost);
                await assert.rejects(locks.withMainCutoverRecovery(db, id, {}), lost);
                const legacy = { _id: 'apply', token: randomUUID(), heartbeat: new Date(0), allowStaleUnlock: false };
                await lock.insertOne(legacy, majority);
                const deletes = deleteCount();
                await assert.rejects(locks.withMainCutoverRecovery(db, id, refuse), lost);
                assert.deepEqual(await row(), legacy);
                assert.equal(deleteCount(), deletes);
                await remove();
            });

            await t.test('live owner, wrong operation, and reentrant node lease', async () => {
                const id = randomUUID();
                // Create the challenger outside the original owner's leases.
                const probe = new AsyncResource('independent recovery');
                try {
                    await seed(db, directory, id, { async live() {
                        await assert.rejects(probe.runInAsyncScope(() => locks.withMainCutoverRecovery(db, id, refuse)),
                            { code: 'REBUILD_BUSY' });
                    } });
                } finally { probe.emitDestroy(); }
                await assert.rejects(locks.withMainCutoverRecovery(db, randomUUID(), refuse), lost);
                await withNode(roster[0], () => assert.rejects(locks.withMainCutoverRecovery(db, id, refuse), lost));
                await remove();
            });

            await t.test('promotion must have the original insertion, sole promotion and exact journal', async t => {
                const mutations = {
                    async 'reinserted same bytes'() { const old = await row(); await remove(); await lock.insertOne(old, majority); },
                    async 'only a promoted insert'() {
                        const old = { ...await row(), token: randomUUID() };
                        await remove();
                        await lock.insertOne(old, majority);
                    },
                    async 'reordered roster'() { await adjust({ cutoverNodes: [...roster].reverse() }); },
                    async 'missing journal'(id) { renameSync(journalPath(id), `${journalPath(id)}.moved`); },
                    async 'torn journal'(id) { appendFileSync(journalPath(id), '{'); },
                    async 'transaction changed and restored the row'() {
                        const session = await db.startSession();
                        try {
                            await session.withTransaction(async () => {
                                const old = await row();
                                await adjust({ heartbeat: new Date(+old.heartbeat + 1) }, { session });
                                await adjust({ heartbeat: old.heartbeat }, { session });
                            }, majority);
                        } finally { await session.endSession(); }
                    },
                };
                for (const [name, mutate] of Object.entries(mutations)) await t.test(name, async () => {
                    const id = randomUUID();
                    await seed(db, directory, id);
                    await mutate(id);
                    const expected = await row(), deletes = deleteCount();
                    await assert.rejects(locks.withMainCutoverRecovery(db, id, refuse), lost);
                    assert.deepEqual(await row(), expected);
                    assert.equal(deleteCount(), deletes);
                    await remove();
                });
            });

            await t.test('refused proof retains original owner and blocks queued writer', async () => {
                const id = randomUUID();
                await seed(db, directory, id, { allowStaleUnlock: true });
                const retained = await row(), deletes = deleteCount();
                const inside = deferred(), proceed = deferred();
                const recovery = locks.withMainCutoverRecovery(db, id, async ({ release }) => {
                    inside.resolve();
                    await proceed.promise;
                    await assert.rejects(release(true), lost);
                    await release(() => ({ status: 'succeeded' }));
                });
                const rejected = assert.rejects(recovery, lost);
                await Promise.race([inside.promise, recovery]);
                const queued = assert.rejects(withNode(roster[0], refuse), { code: 'REBUILD_AGENT_WRITER_BLOCKED' });
                proceed.resolve();
                await Promise.all([rejected, queued]);
                assert.deepEqual(await row(), retained);
                assert.equal(deleteCount(), deletes);
                await remove();
            });

            await t.test('verify detects a changed and restored lock after admission', async () => {
                const id = randomUUID();
                await seed(db, directory, id);
                const retained = await row(), deletes = deleteCount();
                await assert.rejects(locks.withMainCutoverRecovery(db, id, async ({ verify }) => {
                    await adjust({ heartbeat: new Date(+retained.heartbeat + 1) });
                    await adjust({ heartbeat: retained.heartbeat });
                    await verify();
                }), lost);
                assert.deepEqual(await row(), retained);
                assert.equal(deleteCount(), deletes);
                await remove();
            });

            for (const loseAck of [false, true]) await t.test(loseAck ? 'lost delete acknowledgement' : 'CAS drift after proof', async () => {
                const id = randomUUID();
                await seed(db, directory, id);
                const retained = await row(), deletes = deleteCount();
                const original = lock.deleteMany;
                lock.deleteMany = async (filter, options) => {
                    assert.deepEqual(filter.$expr, { $eq: ['$$ROOT', { $literal: retained }] });
                    assert.equal(options.writeConcern.w, 'majority');
                    if (!loseAck) await adjust({ heartbeat: new Date(+retained.heartbeat + 1) });
                    const ack = await original.call(lock, filter, options);
                    if (loseAck) throw Error('fixture lost acknowledgement');
                    return ack;
                };
                try {
                    await assert.rejects(locks.withMainCutoverRecovery(db, id, ({ release }) => release(async () => true)),
                        loseAck ? { code: 'REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED' } : lost);
                    assert.equal(deleteCount(), deletes + 1);
                    if (loseAck) {
                        assert.equal(await row(), null);
                        await assert.rejects(locks.withMainCutoverRecovery(db, id, refuse), absent);
                        assert.equal(deleteCount(), deletes + 1);
                    } else assert.deepEqual(await row(), { ...retained, heartbeat: new Date(+retained.heartbeat + 1) });
                } finally { lock.deleteMany = original; }
                await remove();
            });
        });
}
