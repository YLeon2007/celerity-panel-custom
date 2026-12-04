'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const cp = require('node:child_process');
const { EventEmitter } = require('node:events');
const Module = require('node:module');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { gzipSync } = require('node:zlib');
const { connection, mongo: { BSON } } = require('mongoose');
const { makeLocks } = require('../rebuildLocks');

const lockName = 'c3_rebuild_locks';
const dbName = 'restore_fixture';
const deferred = () => Promise.withResolvers();
const nativeExec = cp.execFile, nativeSpawn = cp.spawn;
const marker = 'raw-fixture-error-must-not-escape';

async function fixture(t, body) {
    const dir = fs.mkdtempSync(join(tmpdir(), 'restore-fence-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const dump = join(dir, 'hysteria-backup-legacy', dbName);
    fs.mkdirSync(dump, { recursive: true });
    for (const name of ['ordinary', 'empty', lockName, 'long'.repeat(29)]) {
        fs.writeFileSync(join(dump, `${name}.bson.gz`), gzipSync(name === 'empty' ? Buffer.alloc(0) : BSON.serialize({ _id: 'apply', origin: 'archive' })));
        fs.writeFileSync(join(dump, `${name}.metadata.json.gz`), gzipSync(JSON.stringify({ indexes: [], collectionName: name, type: 'collection' })));
    }
    fs.writeFileSync(join(dump, 'prelude.json.gz'), gzipSync(JSON.stringify({ ServerVersion: '7.0.0', ToolVersion: '100.13.0' })));
    const archive = join(dir, 'hysteria-backup-fixture.tar.gz');
    function pack() { cp.execFileSync('tar', ['-czf', archive, '-C', dir, 'hysteria-backup-legacy']); }
    pack();
    let row = null;
    const state = { dispatch: [], deletes: 0, reads: 0, child: { exit: 0, signal: null } };
    const matches = f => row && f._id === row._id && (!f.token || f.token === row.token) &&
        (!f.$expr || JSON.stringify(row) === JSON.stringify(f.$expr.$eq[1].$literal));
    const store = {
        async insertOne(next, options) {
            if (row) throw Object.assign(new Error(marker), { code: 11000 });
            if (next.restore === true) assert.equal(options.writeConcern.w, 'majority');
            row = structuredClone(next);
            return { acknowledged: true };
        },
        async findOne(filter, opts) {
            if (filter.$expr) assert.equal(opts.readConcern.level, 'majority');
            if (++state.reads === state.badReadAt) throw new Error(marker);
            return matches(filter) ? structuredClone(row) : null;
        },
        async deleteMany(filter, options) {
            state.deletes++;
            if (row?.restore === true) {
                assert.equal(options.writeConcern.w, 'majority');
                assert.ok(filter.$expr, 'handback uses exact original row');
            }
            if (state.badRelease) throw new Error(marker);
            if (!matches(filter)) return { acknowledged: true, deletedCount: 0 };
            row = null;
            if (state.lostReleaseReply) throw new Error(marker);
            return { acknowledged: true, deletedCount: 1 };
        },
        async deleteOne() { return { acknowledged: true, deletedCount: 0 }; },
    };
    t.mock.method(connection, 'collection', name => { assert.equal(name, lockName); return store; });
    const oldDb = connection.db;
    connection.db = { databaseName: dbName };
    t.after(() => { connection.db = oldDb; });
    const observeInput = async (args, callback) => {
        state.dispatch.push({ leafs: fs.readdirSync(args.at(-1)).sort(), row: structuredClone(row), args });
        await state.pause?.promise;
        callback();
    };
    const execFile = (cmd, args, ...rest) => {
        if (cmd !== 'mongorestore') return nativeExec(cmd, args, ...rest);
        const cb = rest.at(-1);
        void observeInput(args, () => cb(state.child.exit === 0 ? null : new Error(marker), '', ''));
        return new EventEmitter();
    };
    const spawn = (cmd, args, options) => {
        if (cmd !== 'mongorestore') return nativeSpawn(cmd, args, options);
        const proc = new EventEmitter();
        void observeInput(args, () => {
            if (state.child.error) proc.emit('error', new Error(marker));
            proc.emit('close', state.child.exit, state.child.signal);
        });
        return proc;
    };
    // Use the exact production composition. RED can load the immutable parent
    // blob under the original filename with the same child interception.
    const filename = require.resolve('../backupService');
    const instance = new Module(filename, module);
    instance.filename = filename;
    instance.paths = module.paths;
    instance.require = id => id === 'child_process' ? { execFile, spawn } : Module.prototype.require.call(instance, id);
    instance._compile(process.env.C3_RESTORE_PARENT_BLOB ? cp.execFileSync('git', [
        'show', 'ec34c70f77c50b422301a5aa1831935f06b3bf51:src/services/backupService.js',
    ], { encoding: 'utf8' }) : fs.readFileSync(filename, 'utf8'), filename);
    const service = instance.exports;
    await body({ service, restore: () => service.restoreUploadedBackup(archive, 'legacy.tgz'), archive, dump, pack, dir, state,
        locks: makeLocks(store), getOwner: () => row,
        waitDispatch: async () => {
            for (let i = 0; i < 1000 && !state.dispatch.length; i++) await new Promise(r => setTimeout(r, 2));
            assert.ok(state.dispatch.length, 'restore never reached the original child boundary');
        } });
}

const hasCode = code => e => e.code === code && !e.message.includes(marker);

test('existing Rebuild owner blocks historical upload before destructive dispatch', async t => fixture(t, async f => {
    await f.locks.run(async () => {
        const owner = f.getOwner();
        await assert.rejects(f.restore(), hasCode('REBUILD_BUSY'));
        assert.deepEqual(f.getOwner(), owner);
        assert.equal(f.state.dispatch.length, 0);
    }, { allowStaleUnlock: false });
}));

test('restore wins under the shared owner and physically strips historical admission even for a child ignoring filters', async t => fixture(t, async f => {
    f.state.pause = deferred();
    const doing = f.restore();
    void doing.catch(() => {});
    try {
        await f.waitDispatch();
        const entered = f.state.dispatch[0];
        assert.deepEqual(entered.leafs, ['empty', 'long'.repeat(29), 'ordinary'].flatMap(n => [`${n}.bson.gz`, `${n}.metadata.json.gz`]).sort());
        assert.ok(entered.args.includes('--drop'));
        assert.ok(entered.args.includes(`${dbName}.${lockName}`));
        assert.equal(entered.row._id, 'apply');
        assert.equal(entered.row.allowStaleUnlock, false);
        assert.deepEqual(f.getOwner(), entered.row);
        await assert.rejects(f.locks.run(() => assert.fail('Rebuild entered while restore held the writer')), hasCode('REBUILD_BUSY'));
        await assert.rejects(f.restore(), hasCode('REBUILD_BUSY'));
    } finally { f.state.pause.resolve(); await doing; }
    assert.equal(f.getOwner(), null);
    assert.equal(f.state.dispatch.length, 1);
    assert.equal(await f.locks.run(async () => 7), 7);
}));

for (const fault of ['nonzero', 'signal', 'child-error', 'readback', 'failed-handback', 'lost-handback-reply']) {
    test(`restore ${fault} is unknown and never replays the child or delete`, async t => fixture(t, async f => {
        const { state } = f;
        if (fault === 'nonzero') state.child.exit = 1;
        if (fault === 'signal') state.child = { exit: null, signal: 'SIGTERM' };
        if (fault === 'child-error') state.child = { exit: null, signal: null, error: true };
        if (fault === 'readback') state.badReadAt = 2;
        if (fault === 'failed-handback') state.badRelease = true;
        if (fault === 'lost-handback-reply') state.lostReleaseReply = true;
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_UNCONFIRMED'));
        assert.equal(state.dispatch.length, 1);
        assert.equal(state.deletes, fault.endsWith('handback') || fault === 'lost-handback-reply' ? 1 : 0);
        if (fault === 'lost-handback-reply') {
            // Server applied the irrevocable delete *after* confirmed child success;
            // an absent row cannot turn this response into a success receipt.
            assert.equal(f.getOwner(), null);
        } else {
            assert.deepEqual(f.getOwner(), state.dispatch[0].row);
            assert.equal(f.getOwner().allowStaleUnlock, false);
            const fresh = f.locks;
            assert.deepEqual(await fresh.status(), { locked: true, stale: false });
            await assert.rejects(fresh.run(() => assert.fail('unknown released')), hasCode('REBUILD_BUSY'));
        }
    }));
}

test('ambiguous namespace paths and garbage after a valid gzip never dispatch or acquire', async t => fixture(t, async f => {
    const refuse = async () => {
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
        assert.equal(f.getOwner(), null);
        assert.deepEqual(f.state.dispatch, []);
    };
    fs.appendFileSync(f.archive, Buffer.concat([Buffer.from([0]), gzipSync(Buffer.from('unexpected suffix'))]));
    await refuse();
    const alias = join(f.dump, 'c3_rebuild%5flocks.bson.gz');
    fs.copyFileSync(join(f.dump, `${lockName}.bson.gz`), alias);
    f.pack();
    await refuse();
    fs.unlinkSync(alias);
    fs.symlinkSync(`${lockName}.bson.gz`, join(f.dump, 'different.bson.gz'));
    f.pack();
    await refuse();
    fs.unlinkSync(join(f.dump, 'different.bson.gz'));
    fs.writeFileSync(join(f.dump, 'ordinary.metadata.json.gz'), gzipSync(JSON.stringify({ collectionName: lockName, indexes: [] })));
    f.pack();
    await refuse();
}));
