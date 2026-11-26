'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createHash, randomUUID } = require('node:crypto');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { makeLocks, cutoverOwner } = require('../../rebuildLocks');
const { createFileCutoverJournal, createScopedCutoverExecutor } = require('../../rebuildTransitCutoverJournal');

// Model the raw collection only. Write actual promoted rows and persisted v3
// journal events with the ordinary ownership and append APIs, no forged proof.
async function fixture(t, scenario = 'not-dispatched', nativeStore) {
    const directory = fs.mkdtempSync(path.join(tmpdir(), 'rebuild-lock-main-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    let row;
    const hooks = {}, deletes = [];
    const matches = filter => row && Object.entries(filter).every(([key, value]) => key === '$expr'
        ? isDeepStrictEqual(value, { $eq: ['$$ROOT', { $literal: row }] }) : row[key] === value);
    const store = nativeStore ?? {
        async insertOne(value) {
            if (row) throw Object.assign(new Error('fixture duplicate'), { code: 11000 });
            row = structuredClone(value);
            return { acknowledged: true };
        },
        async findOne(filter) { return matches(filter) ? structuredClone(row) : null; },
        async updateMany(filter, { $set }) {
            const matchedCount = Number(!!matches(filter));
            if (matchedCount) Object.assign(row, structuredClone($set));
            return { acknowledged: true, matchedCount, modifiedCount: matchedCount };
        },
        async deleteMany(filter, options) {
            deletes.push({ filter, options });
            await hooks.beforeDelete?.(row);
            const deletedCount = Number(!!matches(filter));
            if (deletedCount) row = null;
            hooks.afterDelete?.();
            return { acknowledged: true, deletedCount };
        },
        async deleteOne(filter) {
            const { heartbeat, cutover, $expr, ...selectors } = filter;
            assert.deepEqual($expr, { $eq: ['$allowStaleUnlock', true] });
            assert.deepEqual(cutover, { $exists: false });
            const deletedCount = Number(!!matches(selectors) && !Object.hasOwn(row, 'cutover') &&
                row.allowStaleUnlock === true && row.heartbeat <= heartbeat.$lte);
            if (deletedCount) row = null;
            return { acknowledged: true, deletedCount };
        },
    };
    const now = () => 200000;
    const fresh = () => makeLocks(store, now, { cutoverJournalDirectory: directory });
    const scope = randomUUID();
    const identity = { scope, operationId: scope, fenceId: randomUUID(), planDigest: 'c'.repeat(64) };
    const plan = { ...identity, steps: [{ id: 'relay-private-label', phase: 'prepare',
        ...(scenario !== 'legacy-v2' && { window: 'main-agent' }) }] };
    const journal = createFileCutoverJournal({ directory });
    const file = path.join(directory, `cutover-${createHash('sha256').update(scope).digest('hex')}.jsonl`);
    const mainPins = () => ({ before: { id: randomUUID(), sha256: '3'.repeat(64) }, desired: { id: randomUUID(), sha256: '4'.repeat(64) } });
    const old = makeLocks(store, () => 0);
    await assert.rejects(old.run(async (_, retain) => {
        const owner = await cutoverOwner(retain).promote(identity, ['a'.repeat(24)]);
        if (scenario !== 'missing') {
            const executor = createScopedCutoverExecutor({ journal, adapter: {
                verifyFence: () => owner.verify(),
                capture() {
                    if (scenario !== 'checkpoint') throw new Error('fixture pre-handoff failure');
                    return mainPins();
                },
                captureMainPublication: mainPins,
                dispatch(_ctx, submit) { return submit(check => check('agent-stop', null, () => { throw new Error('lost stop ACK'); })); },
                verify() { assert.fail('no successful submission'); },
                prove: () => true,
                verifyTerminal() { assert.fail('no host terminal state'); },
                observe() { assert.fail('no reconciliation'); },
            } });
            const result = await executor.execute(plan);
            assert.equal(result.status, scenario === 'checkpoint' ? 'unknown' : 'not-dispatched');
        }
        // The old caller retained the exact promoted row after unwinding.
        throw new Error('fixture retained');
    }), { message: 'fixture retained' });
    return { locks: fresh(), fresh, row: () => row, identity, file, deletes, hooks, directory };
}

module.exports = { fixture };
