'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { initializeRebuildMainStorage, inspectRebuildMainStorage, PATHS } = require('../rebuildMainStorage');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const REFUSED = { code: 'REBUILD_MAIN_STORAGE_REFUSED' };

function fixture(t) {
    const temp = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'c3-main-storage-'));
    t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
    const data = path.join(temp, 'data'), root = path.join(data, 'rebuild-main');
    fs.mkdirSync(data, { mode: 0o755 });
    return { data, root, journal: path.join(root, 'journal'), artifacts: path.join(root, 'artifacts') };
}
const metadata = p => {
    const { dev, ino, mode, uid, gid, ctimeNs } = fs.lstatSync(p, { bigint: true });
    return { dev, ino, mode, uid, gid, ctimeNs };
};

test('MAIN authority and startup share the fixed absolute storage paths', () => {
    assert.strictEqual(require('../rebuildMainAuthority').PATHS, PATHS);
    assert.deepEqual(PATHS, {
        journal: '/app/data/rebuild-main/journal', artifacts: '/app/data/rebuild-main/artifacts',
    });
});

test('Preview checks the same private state directory without creating or repairing it', t => {
    const f = fixture(t);
    const before = metadata(f.data);
    inspectRebuildMainStorage(f.data);
    assert.deepEqual(metadata(f.data), before);
    assert.deepEqual(fs.readdirSync(f.data), []);
    initializeRebuildMainStorage(f.data);
    const paths = Object.values(f);
    const pins = paths.map(metadata);
    inspectRebuildMainStorage(f.data);
    assert.deepEqual(paths.map(metadata), pins);
    fs.chmodSync(f.journal, 0o750);
    assert.throws(() => inspectRebuildMainStorage(f.data), REFUSED);
    assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
    assert.equal(fs.statSync(f.journal).mode & 0o7777, 0o750);
});

test('creates private directories usable by the stores and leaves existing state alone on restart', t => {
    const f = fixture(t);
    const base = fs.statSync(f.data);
    initializeRebuildMainStorage(f.data);
    assert.deepEqual(fs.readdirSync(f.root).sort(), ['artifacts', 'journal']);
    assert.equal(fs.statSync(f.data).mode, base.mode);
    assert.equal(fs.statSync(f.data).uid, base.uid);
    for (const p of [f.root, f.journal, f.artifacts]) {
        const st = fs.lstatSync(p);
        assert.ok(st.isDirectory());
        assert.equal(st.mode & 0o7777, 0o700);
        assert.equal(st.uid, process.geteuid());
    }
    createFileCutoverJournal({ directory: f.journal });
    createCutoverArtifactStore({ directory: f.artifacts, key: Buffer.alloc(32, 1) });
    for (const leaf of [f.journal, f.artifacts]) fs.writeFileSync(path.join(leaf, 'retained'), 'original', { mode: 0o600 });
    const paths = [...Object.values(f), ...[f.journal, f.artifacts].map(leaf => path.join(leaf, 'retained'))];
    const before = paths.map(metadata);
    initializeRebuildMainStorage(f.data);
    assert.deepEqual(paths.map(metadata), before);
    for (const leaf of [f.journal, f.artifacts]) assert.equal(fs.readFileSync(path.join(leaf, 'retained'), 'utf8'), 'original');
});

test('refuses a missing data mount or a noncanonical path instead of provisioning it', t => {
    const { data } = fixture(t);
    fs.rmdirSync(data);
    assert.throws(() => initializeRebuildMainStorage(data), REFUSED);
    assert.equal(fs.existsSync(data), false);
    assert.throws(() => initializeRebuildMainStorage('data'), REFUSED);
    fs.mkdirSync(data);
    assert.throws(() => initializeRebuildMainStorage(`${data}/.`), REFUSED);
    assert.deepEqual(fs.readdirSync(data), []);
});

for (const [name, mode] of [['root', 0o755], ['journal', 0o1700], ['artifacts', 0o750]]) {
    test(`refuses an existing ${name} with mode ${mode.toString(8)} without fixing it`, t => {
        const f = fixture(t);
        initializeRebuildMainStorage(f.data);
        fs.chmodSync(f[name], mode);
        const before = Object.values(f).map(metadata);
        assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
        assert.deepEqual(Object.values(f).map(metadata), before);
    });
}

test('checks effective ownership on an existing leaf, without adopting or modifying it', t => {
    const f = fixture(t);
    initializeRebuildMainStorage(f.data);
    const before = metadata(f.artifacts);
    const fstat = fs.fstatSync;
    // Model a foreign UID on this inode only; runs without chown/capabilities.
    t.mock.method(fs, 'fstatSync', (fd, options) => {
        const info = fstat(fd, options);
        if (info.dev === before.dev && info.ino === before.ino) info.uid = before.uid + 1n;
        return info;
    });
    assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
    assert.deepEqual(metadata(f.artifacts), before);
});

for (const name of ['data', 'root', 'journal', 'artifacts']) {
    test(`refuses a pre-existing symlink at ${name} without touching its target`, t => {
        const f = fixture(t);
        initializeRebuildMainStorage(f.data);
        const target = `${f[name]}.outside`;
        fs.renameSync(f[name], target);
        fs.symlinkSync(target, f[name]);
        const before = [f[name], target].map(metadata);
        assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
        assert.deepEqual([f[name], target].map(metadata), before);
    });
}

test('refuses a dangling symlink instead of creating its target', t => {
    const f = fixture(t);
    initializeRebuildMainStorage(f.data);
    fs.rmdirSync(f.journal);
    const missing = `${f.data}.absent`;
    fs.symlinkSync(missing, f.journal);
    assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
    assert.equal(fs.readlinkSync(f.journal), missing);
    assert.equal(fs.existsSync(missing), false);
});

test('a replaced ancestor cannot redirect creation and startup refuses the changed path', t => {
    const f = fixture(t);
    const relocated = `${f.data}.original`, outside = `${f.data}.outside`;
    fs.mkdirSync(outside);
    const mkdir = fs.mkdirSync;
    let swapped = false;
    t.mock.method(fs, 'mkdirSync', (name, options) => {
        if (!swapped) {
            swapped = true;
            fs.renameSync(f.data, relocated);
            fs.symlinkSync(outside, f.data);
        }
        return mkdir(name, options);
    });
    assert.throws(() => initializeRebuildMainStorage(f.data), REFUSED);
    assert.ok(swapped);
    assert.deepEqual(fs.readdirSync(outside), []);
});
