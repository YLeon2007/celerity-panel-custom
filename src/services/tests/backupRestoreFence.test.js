'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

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
const driftName = 'c3maindrift';
const dbName = 'restore_fixture';
const deferred = () => withResolversForTest();
const nativeExec = cp.execFile, nativeSpawn = cp.spawn;
const marker = 'raw-fixture-error-must-not-escape';

async function fixture(t, body, reducedLimit) {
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
    const state = { dispatch: [], inserts: 0, deletes: 0, reads: 0, resets: 0, child: { exit: 0, signal: null },
        drift: { _id: 'drift-node', expected: 'a'.repeat(64), basis: 'readback', status: 'matched', revision: 'old', operationId: 'old-op' } };
    const matches = f => row && f._id === row._id && (!f.token || f.token === row.token) &&
        (!f.$expr || JSON.stringify(row) === JSON.stringify(f.$expr.$eq[1].$literal));
    const store = {
        async insertOne(next, options) {
            state.inserts++;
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
    connection.db = { databaseName: dbName, collection(name) {
        assert.equal(name, driftName);
        return { async updateMany(filter, { $set, $unset }, opts) {
            ++state.resets;
            assert.equal(row?.restore, true, 'the exact restore admission must precede invalidation');
            assert.ok(state.reads > 0, 'require the stock owner readback before invalidation');
            assert.deepEqual(filter, {});
            assert.equal(opts.writeConcern.w, 'majority');
            assert.equal(opts.upsert, false);
            await state.pauseReset?.promise;
            Object.assign(state.drift, $set);
            for (const key of Object.keys($unset)) delete state.drift[key];
            if (state.lostResetReply) throw new Error(marker);
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1, upsertedCount: 0, upsertedId: null };
        } };
    } };
    t.after(() => { connection.db = oldDb; });
    const observeInput = async (args, callback) => {
        const leafs = fs.readdirSync(args.at(-1)).sort();
        const metadata = leafs.includes('ordinary.metadata.json.gz') ? fs.readFileSync(join(args.at(-1), 'ordinary.metadata.json.gz')) : null;
        state.dispatch.push({ leafs, row: structuredClone(row), drift: structuredClone(state.drift), args, metadata });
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
        if (state.noBinary) {
            state.dispatch.push({ row: structuredClone(row) });
            return nativeSpawn(cmd, args, { ...options, env: { PATH: dir } });
        }
        const proc = new EventEmitter();
        void observeInput(args, () => {
            if (state.child.error) proc.emit('error', new Error(marker));
            proc.emit('exit', state.child.exit, state.child.signal);
            void (async () => {
                await state.beforeClose?.promise;
                proc.emit('close', state.child.exit, state.child.signal);
            })();
        });
        return proc;
    };
    // Use the exact production composition. RED can load the immutable parent
    // blob under the original filename with the same child interception.
    const filename = require.resolve('../backupService');
    const instance = new Module(filename, module);
    instance.filename = filename;
    instance.paths = module.paths;
    instance.require = id => {
        if (id === 'child_process') return { execFile, spawn };
        if (id === './backupRestoreArchive' && reducedLimit) {
            // Exercise the real budget branches without staging GiB in CI.
            const archiveFile = require.resolve('../backupRestoreArchive');
            const archiveModule = new Module(archiveFile, module);
            archiveModule.filename = archiveFile;
            archiveModule.paths = module.paths;
            const [name, value] = reducedLimit;
            const declaration = new RegExp(`^const ${name} = [^;]+;`, 'gm');
            const src = fs.readFileSync(archiveFile, 'utf8');
            assert.equal([...src.matchAll(declaration)].length, 1);
            archiveModule._compile(src.replace(declaration, `const ${name} = ${value};`), archiveFile);
            return archiveModule.exports;
        }
        return Module.prototype.require.call(instance, id);
    };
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

test('restore progress advances only after archive validation, fenced child close and handback', async t => fixture(t, async f => {
    const transitions = [];
    const tracker = {
        stage(step) { transitions.push(step); },
        complete() { transitions.push('complete'); },
        finish(status) { transitions.push(status); },
    };
    assert.equal(typeof f.service.trackRestore, 'function', 'restore service must expose the observational cleanup scope');
    const observation = f.service.trackRestore(tracker);
    f.state.beforeClose = deferred();
    const doing = f.service.restoreUploadedBackup(f.archive, 'legacy.tgz', observation);
    void doing.catch(() => {});
    try {
        await f.waitDispatch();
        assert.deepEqual(transitions, ['complete', 'extract-validate', 'complete', 'restore']);
        assert.deepEqual(f.getOwner(), f.state.dispatch[0].row);
        assert.equal(f.state.deletes, 0);
    } finally { f.state.beforeClose.resolve(); await doing; }
    observation.finish('succeeded');
    assert.equal(f.getOwner(), null);
    assert.deepEqual(transitions, ['complete', 'extract-validate', 'complete', 'restore', 'complete', 'cleanup', 'complete', 'succeeded']);
}));

test('restore observer does not confirm a cleanup that could not remove a temporary file', async t => fixture(t, async f => {
    const transitions = [];
    const observation = f.service.trackRestore({
        stage: step => transitions.push(step),
        complete: () => transitions.push('complete'),
        finish: status => transitions.push(status),
    });
    await observation.cleanup(async () => { throw new Error('fixture removal refused'); });
    await observation.cleanup(async () => {});
    observation.finish('succeeded');
    assert.deepEqual(transitions, ['cleanup', 'failed']);
}));

test('restore preserves original metadata bytes and ordered compound index keys', async t => fixture(t, async f => {
    const original = gzipSync(String.raw`{"indexes":[{"key":{"z":{"$numberInt":"1"},"0":{"$numberInt":"-1"}},"name":"z_1_0_-1"}],"collectionName":"ordinary","options":{"validator":{"label":"} \" {"}},"type":"collection"}`);
    fs.writeFileSync(join(f.dump, 'ordinary.metadata.json.gz'), original);
    f.pack();
    await f.restore();
    assert.deepEqual(f.state.dispatch[0].metadata, original);
}));

test('restore rejects ambiguous metadata before admission instead of rewriting it', async t => fixture(t, async f => {
    for (const input of [
        String.raw`{"collectionName":"ordinary","collection\u004eame":"ordinary"}`,
        String.raw`{"collectionName":"ordinary","indexes":[{"key":{"0":1,"\u0030":-1}}]}`,
    ]) {
        fs.writeFileSync(join(f.dump, 'ordinary.metadata.json.gz'), gzipSync(input));
        f.pack();
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
        assert.equal(f.state.inserts, 0);
        assert.equal(f.state.dispatch.length, 0);
    }
}));

test('ordinary collection metadata and encoded leaf aliases cannot target the diagnostics namespace', async t => fixture(t, async f => {
    for (const meta of [JSON.stringify({ collectionName: driftName }), JSON.stringify({ COLLECTIONNAME: driftName }),
        JSON.stringify({ options: { viewOn: driftName } })]) {
        fs.writeFileSync(join(f.dump, 'ordinary.metadata.json.gz'), gzipSync(meta));
        f.pack();
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
    }
    fs.unlinkSync(join(f.dump, 'ordinary.metadata.json.gz'));
    fs.copyFileSync(join(f.dump, 'ordinary.bson.gz'), join(f.dump, 'c3main%64rift.bson.gz'));
    f.pack();
    await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
    assert.equal(f.state.inserts, 0);
    assert.equal(f.state.resets, 0);
    assert.equal(f.state.dispatch.length, 0);
}));

test('existing Rebuild owner blocks historical upload before destructive dispatch', async t => fixture(t, async f => {
    await f.locks.run(async () => {
        const owner = f.getOwner();
        await assert.rejects(f.restore(), hasCode('REBUILD_BUSY'));
        assert.deepEqual(f.getOwner(), owner);
        assert.equal(f.state.dispatch.length, 0);
    }, { allowStaleUnlock: false });
}));

test('restore omits historical admins BSON and metadata but still stages other collections', async t => fixture(t, async f => {
    const archiveMember = name => join(f.dump, name);
    const adminMetadata = gzipSync(JSON.stringify({ collectionName: 'admins' }));
    fs.writeFileSync(archiveMember('admins.metadata.json.gz'), adminMetadata);
    fs.copyFileSync(archiveMember('ordinary.bson.gz'), archiveMember('admins.bson.gz'));
    f.pack();
    await f.restore();
    const [{ leafs, args }] = f.state.dispatch;
    assert.equal(leafs.some(name => name.startsWith('admins.')), false, 'protected files must not reach the child');
    assert.ok(leafs.includes('ordinary.bson.gz'));
    assert.ok(args.flatMap((arg, i) => arg === '--nsExclude' ? [args[i + 1]] : []).includes(`${dbName}.admins`));
}));

test('restore wins under the shared owner and physically strips historical admission even for a child ignoring filters', async t => fixture(t, async f => {
    fs.copyFileSync(join(f.dump, `${lockName}.bson.gz`), join(f.dump, `${driftName}.bson.gz`));
    fs.writeFileSync(join(f.dump, `${driftName}.metadata.json.gz`), gzipSync(JSON.stringify({ collectionName: driftName })));
    f.pack();
    f.state.pause = deferred();
    const doing = f.restore();
    void doing.catch(() => {});
    try {
        await f.waitDispatch();
        const entered = f.state.dispatch[0];
        assert.deepEqual(entered.leafs, ['empty', 'long'.repeat(29), 'ordinary'].flatMap(n => [`${n}.bson.gz`, `${n}.metadata.json.gz`]).sort());
        assert.ok(entered.args.includes('--drop'));
        assert.ok(entered.args.includes(`${dbName}.${lockName}`));
        assert.ok(entered.args.includes(`${dbName}.${driftName}`));
        assert.equal(entered.drift.status, 'unknown');
        assert.equal(entered.drift.expected, undefined);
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

test('restore of an older backup waits for majority baseline invalidation before dispatch', async t => fixture(t, async f => {
    f.state.pauseReset = deferred();
    const doing = f.restore();
    void doing.catch(() => {});
    try {
        for (let i = 0; i < 100 && !f.state.resets && !f.state.dispatch.length; i++) await new Promise(r => setTimeout(r, 5));
        assert.equal(f.state.resets, 1);
        assert.equal(f.state.dispatch.length, 0);
        assert.equal(f.state.drift.status, 'matched');
    } finally { f.state.pauseReset.resolve(); await doing; }
    const baseline = f.state.dispatch[0].drift;
    assert.notEqual(baseline.revision, 'old');
    assert.deepEqual(baseline, { _id: 'drift-node', revision: baseline.revision, source: 'restore', status: 'unknown' });
}));

test('lost acknowledgement of baseline invalidation does not start or replay restore', async t => fixture(t, async f => {
    f.state.lostResetReply = true;
    await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_UNCONFIRMED'));
    assert.equal(f.state.drift.status, 'unknown', 'the modeled reset was applied despite lost acknowledgement');
    assert.equal(f.state.dispatch.length, 0);
    assert.equal(f.state.resets, 1);
    assert.equal(f.state.deletes, 0);
    assert.equal(f.getOwner().restore, true);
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
        assert.equal(state.drift.expected, undefined);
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

for (const badRelease of [false, true]) {
    test(`actual ENOENT spawn is pre-effect; ${badRelease ? 'failed' : 'confirmed'} handback is distinct`, async t => fixture(t, async f => {
        f.state.noBinary = true;
        f.state.badRelease = badRelease;
        await assert.rejects(f.restore(), hasCode(badRelease ? 'BACKUP_RESTORE_UNCONFIRMED' : 'BACKUP_RESTORE_NOT_STARTED'));
        assert.equal(f.state.dispatch.length, 1);
        assert.equal(f.state.deletes, 1);
        assert.deepEqual(f.getOwner(), badRelease ? f.state.dispatch[0].row : null);
    }));
}

test('shutdown fences restore admission and joins close, not exit', async t => fixture(t, async f => {
    f.state.beforeClose = deferred();
    const restoring = f.restore();
    void restoring.catch(() => {});
    let stopped;
    try {
        await f.waitDispatch();
        let drained = false;
        stopped = f.service.stopRestoreWrites().then(() => { drained = true; });
        const owner = f.getOwner();
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_STOPPING'));
        assert.equal(f.state.inserts, 1);
        assert.equal(f.state.deletes, 0);
        assert.deepEqual(f.getOwner(), owner);
        assert.equal(drained, false);
    } finally {
        f.state.beforeClose.resolve();
        await restoring;
        await stopped;
    }
    assert.equal(f.getOwner(), null);
    assert.equal(f.state.deletes, 1);
}));

test('refuses an oversized compressed archive and a FIFO before admission', async t => fixture(t, async f => {
    fs.truncateSync(f.archive, 500 * 1024 * 1024 + 1);
    await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
    fs.unlinkSync(f.archive);
    cp.execFileSync('mkfifo', [f.archive]);
    await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
    assert.equal(f.state.inserts, 0);
    assert.deepEqual(f.state.dispatch, []);
}));

test('stock empty document and BSON length/document split across inflate chunks', async t => fixture(t, async f => {
    const large = BSON.serialize({ filler: 'a'.repeat(16_367) });
    assert.equal(large.length, 16_385);
    // The second length crosses a 16 KiB inflate boundary; its payload
    // crosses the next boundary too. Include a framed empty document.
    const first = BSON.serialize({ filler: 'b'.repeat(16_363) });
    assert.equal(first.length, 16_381);
    const plain = Buffer.concat([first, large, BSON.serialize({}), BSON.serialize({ arr: [1, { n: 3 }], binary: Buffer.from([0, 1]) })]);
    const gzip = gzipSync(plain);
    gzip[3] = 8; // optional RFC 1952 file name (as produced by gzip tools)
    fs.writeFileSync(join(f.dump, 'ordinary.bson.gz'), Buffer.concat([gzip.subarray(0, 10), Buffer.from('ordinary.bson\0'), gzip.subarray(10)]));
    f.pack();
    assert.deepEqual(await f.restore(), { success: true });
    assert.equal(f.state.dispatch.length, 1);
}));

for (const limit of [['MAX_TAR_BYTES', 2048], ['MAX_COLLECTION_GZIP_BYTES', 20],
    ['MAX_COLLECTION_BYTES', 21], ['MAX_SELECTED_BYTES', 100]]) {
    test(`${limit[0]} budget refuses a valid archive before admission`, async t => fixture(t, async f => {
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
        assert.equal(f.state.inserts, 0);
        assert.deepEqual(f.state.dispatch, []);
    }, limit));
}

const doc = BSON.serialize({ n: 1, nested: { x: true } });
const validGzip = gzipSync(doc);
const flip = (bytes, offset) => {
    const copy = Buffer.from(bytes);
    copy[offset] ^= 1;
    return copy;
};
for (const [fault, contents] of Object.entries({
    'not gzip': Buffer.from('not gzip'),
    'gzip truncated': validGzip.subarray(0, -1),
    'gzip CRC mismatch': flip(validGzip, validGzip.length - 8),
    'gzip size mismatch': flip(validGzip, validGzip.length - 4),
    'gzip suffix': Buffer.concat([validGzip, Buffer.from([0]), validGzip]),
    'gzip extra member': Buffer.concat([validGzip, gzipSync(Buffer.alloc(0))]),
    'BSON trailing fragment': gzipSync(Buffer.concat([doc, doc.subarray(0, 3)])),
    'BSON overdeclared document': gzipSync(doc.subarray(0, -1)),
    'BSON oversized document': gzipSync(Buffer.from([1, 0, 0, 1])),
    'BSON bad terminator': gzipSync(flip(doc, doc.length - 1)),
    'BSON invalid nested boolean': gzipSync(Buffer.from(doc).fill(2, doc.length - 3, doc.length - 2)),
    'BSON early terminator': gzipSync(Buffer.from(doc).fill(0, 4, 5)),
})) {
    test(`rejects selected ${fault} before admission or dispatch`, async t => fixture(t, async f => {
        fs.writeFileSync(join(f.dump, 'ordinary.bson.gz'), contents);
        f.pack();
        await assert.rejects(f.restore(), hasCode('BACKUP_RESTORE_INVALID_ARCHIVE'));
        assert.equal(f.state.inserts, 0);
        assert.deepEqual(f.state.dispatch, []);
    }));
}
