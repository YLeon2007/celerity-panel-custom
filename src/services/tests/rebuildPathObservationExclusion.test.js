'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { makeLocks, withNode } = require('../rebuildLocks');

const source = '000000000000000000000001';
const other = '000000000000000000000002';
function latch() {
    let open;
    const wait = new Promise(resolve => { open = resolve; });
    return { open, wait };
}
function fixture() {
    let owner = null;
    const store = {
        async findOne(filter) {
            return owner && (!filter.token || owner.token === filter.token) ? owner : null;
        },
        async insertOne(row) {
            assert.equal(owner, null);
            owner = row;
            return { acknowledged: true };
        },
        async deleteMany(filter) {
            assert.equal(owner?.token, filter.token);
            owner = null;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    return { locks: makeLocks(store), current: () => owner, retain: () => { owner = { _id: 'apply' }; } };
}

test('a busy source, an active Apply and a durable owner each skip observation', async () => {
    const { locks, retain } = fixture();
    const dial = () => assert.fail('observer opened despite an owner');
    await withNode(source, async () => {
        assert.equal(await locks.withIdlePathSource(source, dial), undefined);
        assert.equal(await locks.withIdlePathSource(other, () => 1), 1);
    });
    await locks.run(async () => {
        assert.equal(await locks.withIdlePathSource(source, dial), undefined);
    });
    retain();
    assert.equal(await locks.withIdlePathSource(source, dial), undefined);
});

test('Apply waits for the existing reader to close and disallows further admission', async () => {
    const { locks, current } = fixture();
    const entered = latch(), close = latch();
    const trace = [];
    let canRead;
    const read = locks.withIdlePathSource(source, async allowed => {
        canRead = allowed;
        assert.equal(allowed(), true);
        trace.push('open');
        entered.open();
        await close.wait;
        trace.push('close');
    });
    await entered.wait;
    try {
        const apply = locks.run(async () => trace.push('apply'));
        assert.equal(canRead(), false);
        assert.equal(await locks.withIdlePathSource(other, () => assert.fail('late admission')), undefined);
        assert.equal(current(), null);
        assert.deepEqual(trace, ['open']);
        close.open();
        await Promise.all([read, apply]);
        assert.deepEqual(trace, ['open', 'close', 'apply']);
        assert.equal(await locks.withIdlePathSource(source, () => 'reopened'), 'reopened');
    } finally { close.open(); }
});

test('an arriving node writer revokes further reads and joins the existing close', async () => {
    const { locks } = fixture();
    const entered = latch(), close = latch();
    const trace = [];
    let canRead;
    const read = locks.withIdlePathSource(source, async allowed => {
        canRead = allowed;
        trace.push('open');
        entered.open();
        await close.wait;
        trace.push('close');
    });
    await entered.wait;
    try {
        const writer = withNode(source, () => trace.push('write'));
        assert.equal(canRead(), false);
        assert.deepEqual(trace, ['open']);
        close.open();
        await Promise.all([read, writer]);
        assert.deepEqual(trace, ['open', 'close', 'write']);
    } finally { close.open(); }
});
