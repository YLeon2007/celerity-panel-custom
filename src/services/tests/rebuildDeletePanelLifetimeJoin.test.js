'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, rmSync, existsSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { setImmediate: nextTurn } = require('node:timers/promises');
const { test } = require('node:test');
const deferred = require('../../../scripts/test-helpers/with-resolvers.cjs');

const modes = ['proved', 'failed', 'not started'];
const [mode, directory] = process.argv.slice(2);
if (mode === undefined) {
    for (const name of modes) test(`online DELETE panel lifetime: ${name}`, { timeout: 8000 }, () => {
        // A lifetime pin is process-owned. Each case gets a fresh module and
        // inode; remove the private path only after the owning child exits.
        const scratch = mkdtempSync(join(tmpdir(), 'c3-delete-lifetime-'));
        try {
            const env = { PATH: process.env.PATH, TMPDIR: tmpdir() };
            const child = spawnSync(process.execPath, [__filename, name, scratch], { env, encoding: 'utf8', timeout: 6500 });
            assert.ifError(child.error);
            assert.equal(child.signal, null);
            assert.equal(child.status, 0, child.stdout + child.stderr);
        } finally { rmSync(scratch, { recursive: true, force: true }); }
    });
} else test(mode, { timeout: 5000 }, async t => {
    assert.ok(modes.includes(mode) && directory.startsWith(`${tmpdir()}/c3-delete-lifetime-`));
    const fs = require('node:fs/promises');
    const firstStat = fs.statfs, started = deferred(), resume = deferred();
    let attempts = 0;
    t.mock.method(fs, 'statfs', async (path, ...args) => {
        if (path === directory) {
            attempts++;
            started.resolve();
            await resume.promise;
            if (mode === 'failed') throw Error('fixture: lifetime filesystem unavailable');
        }
        return firstStat(path, ...args);
    });
    const { startPanelLifetime, panelLifetimePin } = require('../rebuildDeletePanelLifetime');
    const { processPin } = require('../rebuildOnlineDeleteRecovery');
    const { makeLocks, withNodes, onlineDeleteOwner } = require('../rebuildLocks');
    const nodeIds = ['1'.repeat(24), '2'.repeat(24)];
    const digest = 'a'.repeat(64);
    let row, persisted;
    const exact = filter => {
        assert.equal(filter._id, 'apply');
        assert.equal(filter.token, row.token);
        if (filter.$expr) assert.deepEqual(filter.$expr.$eq, ['$$ROOT', { $literal: row }]);
    };
    const store = {
        async insertOne(value) { assert.equal(row, undefined); row = structuredClone(value); return { acknowledged: true }; },
        async findOne(filter) { exact(filter); return structuredClone(row); },
        async updateMany(filter, update) {
            exact(filter);
            row = { ...row, ...update.$set };
            persisted = structuredClone(row);
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
        async deleteMany(filter) { exact(filter); row = undefined; return { acknowledged: true, deletedCount: 1 }; },
    };
    const db = { collection: () => store };
    const opening = processPin();
    assert.equal(opening.lifetime, undefined);
    const startup = mode === 'not started' ? undefined : startPanelLifetime(directory);
    if (startup) await started.promise;
    const pinEntry = deferred();
    const action = makeLocks(store).run((_verify, retain) => withNodes(nodeIds, () => {
        pinEntry.resolve();
        return onlineDeleteOwner(retain)(db, { operationId: randomUUID(), linkId: '3'.repeat(24), linkVersion: digest,
            stageDigest: digest, nodes: nodeIds.map(nodeId => ({ nodeId, before: digest, after: digest, card: digest,
                bound: true, phase: 'ready' })), writer: opening, drained: false, db: 'open' });
    }), { allowStaleUnlock: false, onlineDelete: true });
    try {
        await Promise.race([pinEntry.promise, action]);
        await nextTurn();
        if (startup) assert.equal(persisted?.onlineDelete?.db, undefined, 'durable owner created while startup attempt is pending');
    } finally {
        resume.resolve();
        await startup;
        await action;
    }
    assert.equal(row, undefined);
    assert.equal(attempts, mode === 'not started' ? 0 : 1);
    if (mode === 'proved') {
        assert.equal(await startup, true);
        assert.ok(panelLifetimePin());
        assert.deepEqual(persisted.onlineDelete.writer, { ...opening, lifetime: panelLifetimePin() });
    } else {
        assert.equal(await startup, mode === 'failed' ? false : undefined);
        assert.deepEqual(persisted.onlineDelete.writer, opening);
        assert.equal(existsSync(join(directory, '.rebuild-online-delete-panel.lock')), false);
    }
});
