'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const entry = path.resolve(__dirname, '../../../index.js');

// Load the real entry with synthetic dotenv and a private stand-in for the
// data mount. Stop at the first Mongo import, before any DB/Redis/HTTP work.
const probe = `
const assert = require('node:assert/strict');
const Module = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const [entry, data, enabled] = process.argv.slice(1);
const load = Module._load;
let lifetimeStarted = false;
Module._load = function(id, parent) {
    if (id === 'dotenv') return { config() {
        if (enabled === 'on' || enabled === 'classic') process.env.C3_REBUILD_CHAIN_APPLY = '1';
    } };
    if (parent?.filename === entry && id === './src/services/rebuildMainStorage') {
        assert.equal(enabled, 'on', 'inactive startup must not prepare MAIN storage');
        const value = load.apply(this, arguments);
        return { ...value, initializeRebuildMainStorage(...args) {
            assert.deepEqual(args, [], 'shipping startup must use the fixed default, not cwd or env');
            return value.initializeRebuildMainStorage(data);
        } };
    }
    if (parent?.filename === entry && id === './src/services/rebuildDeletePanelLifetime') {
        const value=load.apply(this, arguments);
        return { startPanelLifetime(...args) {
            assert.deepEqual(args, [], 'shipping startup must use the fixed data directory');
            lifetimeStarted = true;
            return enabled === 'contended' ? new Promise(() => {}) : value.startPanelLifetime(data);
        } };
    }
    if (parent?.filename === entry && id === 'mongoose') {
        if (enabled === 'contended') assert.equal(lifetimeStarted, true);
        for (const leaf of ['journal', 'artifacts']) {
            const st = fs.lstatSync(path.join(data, 'rebuild-main', leaf), { throwIfNoEntry: false });
            if (enabled === 'on') {
                assert.ok(st?.isDirectory(), leaf + ' missing before Mongo import');
                assert.equal(st.mode & 0o7777, 0o700);
                assert.equal(st.uid, process.geteuid());
            } else assert.equal(st, undefined);
        }
        console.log('MONGO_IMPORT_REACHED');
        process.exit(0);
    }
    return load.apply(this, arguments);
};
require(entry);
`;

function run(t, enabled, prepare) {
    const cwd = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'c3-main-startup-'));
    t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
    const data = path.join(cwd, 'mounted-data');
    fs.mkdirSync(data);
    prepare?.(data);
    const result = spawnSync(process.execPath, ['-e', probe, entry, data, enabled], {
        cwd, encoding: 'utf8', timeout: 5000,
        env: {
            PANEL_DOMAIN: 'panel.fixture.invalid', ACME_EMAIL: 'unit@fixture.invalid',
            ENCRYPTION_KEY: 'fixture-only'.repeat(3), SESSION_SECRET: 'fixture-only',
            C3_REBUILD_ENABLED: enabled === 'classic' ? 'false' : 'true',
        },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(fs.existsSync(path.join(cwd, 'data')), false, 'must not fall back to cwd/data');
    return result;
}

test('MAIN Apply initializes both directories during real startup before Mongo import', t => {
    const result = run(t, 'on');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /MONGO_IMPORT_REACHED/);
});

test('unsafe MAIN storage refuses startup before Mongo import', t => {
    let journal;
    const result = run(t, 'on', data => {
        fs.mkdirSync(path.join(data, 'rebuild-main'), { mode: 0o700 });
        journal = path.join(data, 'rebuild-main', 'journal');
        fs.writeFileSync(journal, 'preserve');
    });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /REBUILD_MAIN_STORAGE_REFUSED/);
    assert.doesNotMatch(result.stdout, /MONGO_IMPORT_REACHED/);
    assert.equal(fs.readFileSync(journal, 'utf8'), 'preserve');
});

for (const enabled of ['off', 'classic']) {
    test(`${enabled} startup does not prepare MAIN storage`, t => {
        const result = run(t, enabled);
        assert.equal(result.status, 0, result.stderr);
        assert.match(result.stdout, /MONGO_IMPORT_REACHED/);
    });
}

test('startup continues before a pending DELETE lifetime acquisition resolves', t => {
    const result = run(t, 'contended');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /MONGO_IMPORT_REACHED/);
});
