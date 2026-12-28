'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { randomUUID } = require('node:crypto');
const { fixture } = require('./helpers/rebuildRetainedMainFixture');

const inspect = locks => locks.status({ inspectCutover: true });
const blocked = { code: 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' };
const uncertain = { code: 'REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED' };
const released = { locked: false, outcome: 'not-dispatched', retryAllowed: false };
const ticket = async locks => (await inspect(locks)).cutover.releaseTicket;

for (const scenario of ['missing', 'legacy-v2', 'checkpoint', 'torn', 'symlink', 'mismatched', 'wrong-mode']) {
    test(`no operator release of ${scenario} evidence even long after the old lease`, async t => {
        const f = await fixture(t, scenario);
        if (scenario === 'torn') fs.appendFileSync(f.file, '{');
        if (scenario === 'symlink') { fs.renameSync(f.file, f.file + '.saved'); fs.symlinkSync(f.file + '.saved', f.file); }
        if (scenario === 'mismatched') f.row().cutover.fenceId = randomUUID();
        if (scenario === 'wrong-mode') fs.chmodSync(f.file, 0o644);
        const before = structuredClone(f.row());
        const locks = f.fresh();
        assert.deepEqual(await inspect(locks), { locked: true, stale: false, cutover: scenario === 'checkpoint'
            ? { phase: 'unknown', checkpoint: 'agent-stop' } : { phase: 'unavailable' } });
        await assert.rejects(locks.releaseCutover('a'.repeat(64)), blocked);
        await assert.rejects(locks.unlock(before.token), { code: 'REBUILD_LOCK_NOT_STALE' });
        await assert.rejects(locks.run(() => assert.fail('Apply bypass')), { code: 'REBUILD_BUSY' });
        assert.deepEqual(f.row(), before);
        assert.deepEqual(f.deletes, []);
    });
}

test('readable terminal bytes do not confer release without exact inode and parent fsync', async t => {
    const f = await fixture(t), releaseTicket = await ticket(f.locks);
    const fsync = fs.fsyncSync;
    t.mock.method(fs, 'fsyncSync', fd => {
        if (fs.fstatSync(fd).isDirectory()) throw new Error('modeled directory fsync failure');
        return fsync(fd);
    });
    assert.deepEqual(await inspect(f.locks), { locked: true, stale: false, cutover: { phase: 'not-dispatched' } });
    await assert.rejects(f.locks.releaseCutover(releaseTicket), blocked);
    assert.equal(f.deletes.length, 0);
    assert(f.row());
});

test('the exact stored generation and journal are checked again at admission and at delete', async t => {
    const f = await fixture(t), releaseTicket = await ticket(f.locks);
    const before = structuredClone(f.row());
    f.row().heartbeat = new Date(1);
    await assert.rejects(f.locks.releaseCutover(releaseTicket), blocked);
    assert.equal(f.deletes.length, 0);
    const freshTicket = await ticket(f.locks);
    assert.notEqual(freshTicket, releaseTicket);
    f.hooks.beforeDelete = row => { row.cutoverNodes = ['b'.repeat(24)]; };
    await assert.rejects(f.locks.releaseCutover(freshTicket), blocked);
    assert.equal(f.deletes.length, 1);
    assert.deepEqual(f.deletes[0], {
        filter: { _id: 'apply', token: before.token, $expr: { $eq: ['$$ROOT', { $literal: { ...before, heartbeat: new Date(1) } }] } },
        options: { writeConcern: { w: 'majority' }, collation: { locale: 'simple' }, timeoutMS: 5000 },
    });
    assert.deepEqual(f.row().cutoverNodes, ['b'.repeat(24)]);
    fs.appendFileSync(f.file, 'torn after inspection');
    await assert.rejects(f.locks.releaseCutover(freshTicket), blocked);
    assert.equal(f.deletes.length, 1);
});

test('concurrent confirmations cannot submit a second delete; new Apply needs a new click', async t => {
    const f = await fixture(t), releaseTicket = await ticket(f.locks);
    const started = withResolversForTest(), finish = withResolversForTest();
    f.hooks.beforeDelete = async () => { started.resolve(); await finish.promise; };
    const pending = f.locks.releaseCutover(releaseTicket);
    await started.promise;
    try {
        await assert.rejects(f.fresh().releaseCutover(releaseTicket), blocked);
        assert.equal(await ticket(f.locks), undefined);
        await assert.rejects(f.locks.run(() => assert.fail('entered before delete')), { code: 'REBUILD_BUSY' });
    } finally { finish.resolve(); }
    assert.deepEqual(await pending, released);
    await assert.rejects(f.locks.releaseCutover(releaseTicket), blocked);
    assert.equal(f.deletes.length, 1);
    assert.equal(await f.locks.run(() => 'entered'), 'entered');
});

for (const when of ['beforeDelete', 'afterDelete']) test(`lost delete reply (${when}) never counts as released or retries`, async t => {
    const f = await fixture(t), releaseTicket = await ticket(f.locks), before = structuredClone(f.row());
    f.hooks[when] = () => { throw new Error('acknowledgement unconfirmed'); };
    await assert.rejects(f.locks.releaseCutover(releaseTicket), uncertain);
    assert.equal(f.deletes.length, 1);
    assert.deepEqual(f.row(), when === 'beforeDelete' ? before : null);
});

test('local replica set: legacy journal release uses one majority non-retryable exact-row delete',
    { skip: !process.env.C3_MONGOD }, async t => {
        const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
        t.after(() => mongo.stop());
        await mongo.start();
        const collection = mongo.connection.collection('c3_rebuild_locks');
        const f = await fixture(t, 'not-dispatched', collection);
        const before = await collection.findOne({ _id: 'apply' });
        const wire = [];
        mongo.connection.getClient().on('commandStarted', event => {
            if (event.commandName === 'delete' && event.command.delete === 'c3_rebuild_locks') wire.push(event.command);
        });
        const releaseTicket = await ticket(f.locks);
        assert.match(releaseTicket, /^[a-f0-9]{64}$/);
        assert.deepEqual(await f.fresh().releaseCutover(releaseTicket), released);
        assert.equal(await collection.findOne({ _id: 'apply' }, { readConcern: { level: 'majority' } }), null);
        assert.equal(wire.length, 1);
        assert.equal(wire[0].txnNumber, undefined);
        assert.equal(wire[0].writeConcern.w, 'majority');
        assert.deepEqual(wire[0].deletes, [{ q: { _id: 'apply', token: before.token, $expr: { $eq: ['$$ROOT', { $literal: before }] } },
            limit: 0, collation: { locale: 'simple' } }]);
    });
