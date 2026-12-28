'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const cp = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const path = require('node:path');
const { Readable } = require('node:stream');
const vm = require('node:vm');
const { gzipSync } = require('node:zlib');
const { test } = require('node:test');
const express = require('express');
const mongoose = require('mongoose');
const { S3Client } = require('@aws-sdk/client-s3');

const host = 'panel.fixture.invalid';
const dbName = 'backup_progress_fixture';
const mongoUri = `mongodb://unused.invalid/${dbName}`;
const archiveName = 'hysteria-backup-archive.tar.gz';
const boundary = 'OfflineBackupProgressBoundary';
const nativeExec = cp.execFile;

function call(socketPath, method, route, { id, body, upload, session = 'owner' } = {}) {
    const bytes = upload ? Buffer.concat([
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="backup"; filename="legacy.tgz"\r\nContent-Type: application/gzip\r\n\r\n`),
        upload, Buffer.from(`\r\n--${boundary}--\r\n`),
    ]) : body ? Buffer.from(JSON.stringify(body)) : Buffer.alloc(0);
    const headers = { host, origin: `http://${host}`, 'sec-fetch-site': 'same-origin', cookie: `fixture=${session}` };
    if (id) Object.assign(headers, { 'x-rebuild-operation-journal': '1', 'x-rebuild-operation-id': id });
    if (bytes.length) Object.assign(headers, { 'content-length': bytes.length,
        'content-type': upload ? `multipart/form-data; boundary=${boundary}` : 'application/json' });
    return new Promise((resolve, reject) => {
        const request = http.request({ socketPath, method, path: route, headers, agent: false }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => {
                const payload = Buffer.concat(chunks);
                resolve({ status: res.statusCode, headers: res.headers,
                    body: res.headers['content-type']?.includes('json') ? JSON.parse(payload) : payload });
            });
        });
        request.on('error', reject);
        request.end(bytes);
    });
}

// Genuine Express/multipart/archive I/O over AF_UNIX. No Mongo process or
// network S3: intercept just native tool dispatch, the lock store, and SDK send.
test('mounted backup/restore keep the stock wire and effects with observation off and on', { timeout: 12000 }, async t => {
    const root = fs.mkdtempSync(path.join(__dirname, '../../../.bkp-'));
    const socket = path.join(root, 'http.sock');
    const backupDir = path.join(root, 'backups');
    const source = path.join(root, 'archive-root', dbName);
    fs.mkdirSync(source, { recursive: true });
    fs.mkdirSync(backupDir);
    const bson = gzipSync(mongoose.mongo.BSON.serialize({ _id: 'ordinary' }));
    const metadata = gzipSync(JSON.stringify({ collectionName: 'ordinary', indexes: [], type: 'collection' }));
    fs.writeFileSync(path.join(source, 'ordinary.bson.gz'), bson);
    fs.writeFileSync(path.join(source, 'ordinary.metadata.json.gz'), metadata);
    const archivePath = path.join(backupDir, archiveName);
    cp.execFileSync('tar', ['-czf', archivePath, '-C', root, 'archive-root']);
    const archive = fs.readFileSync(archivePath);
    const serviceFile = require.resolve('../../services/backupService');
    const settings = { deployment: { completed: true }, backup: { keepLast: 1, s3: {
        enabled: false, prefix: 'backups', bucket: 'fixture', accessKeyId: 'fixture-key', secretAccessKey: 'fixture', keepLast: 1,
    } } };
    const effects = [];
    const errors = [];
    const logSink = { info() {}, warn() {}, error(message) { errors.push(message); }, debug() {} };
    let settingsOffline = false;
    let offlineSettingsReads = 0;
    const settingsModel = { get: async () => {
        if (settingsOffline) {
            offlineSettingsReads++;
            throw new Error('fixture Mongo settings unavailable');
        }
        return settings;
    }, update: async () => { effects.push('settings-update'); } };
    const oldTmp = process.env.TMPDIR;
    process.env.TMPDIR = root;
    let server;
    t.after(async () => {
        if (server?.listening) {
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
        }
        if (oldTmp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = oldTmp;
        fs.rmSync(root, { recursive: true, force: true });
    });
    const conf = { MONGO_URI: mongoUri, SESSION_SECRET: 'fixture-session-secret', ENCRYPTION_KEY: 'fixture-key-32-bytes-minimum-0000' };
    const originalLoad = Module._load;
    let common;
    const admin = panelAdminFixture('fixture-admin');
    let revoked = false;
    t.mock.method(Module, '_load', function (id, parent, isMain) {
        if (id.endsWith('/utils/logger')) return logSink;
        if (/(?:^|\/)classicSettings$/.test(id)) return { stateDirectory: root, dataDirectory: root, logsDirectory: root };
        if (/(?:^|\/)config$/.test(id) && id.startsWith('.') && parent?.filename.includes('/src/')) return conf;
        if (id.endsWith('/models/settingsModel')) return settingsModel;
        if (id === '../models/adminModel' && parent?.filename.endsWith('/panelAdminSessions.js')) return {
            findById: selected => admin.findById(revoked ? null : selected),
        };
        if (id.endsWith('/maintenanceProgress') && id.startsWith('.') && common) return common;
        if (parent?.filename === serviceFile && id === 'path') return { ...path, join: (...parts) =>
            parts[1] === '../../backups' ? backupDir : path.join(...parts) };
        if (parent?.filename === serviceFile && id === './cryptoService') return { decryptSafe: value => value };
        if (parent?.filename === serviceFile && id === 'child_process') return { execFile, spawn: cp.spawn };
        return originalLoad.call(this, id, parent, isMain);
    });
    common = require(process.env.C3_BACKUP_PROGRESS_HELPER || '../../services/maintenanceProgress');
    t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-01-02T03:04:05Z') });
    function execFile(cmd, argv, cb) {
        if (cmd === 'tar') {
            // The protection-member unlink changes the directory mtime; keep
            // the fixture's first and second archive bytes deterministic.
            fs.utimesSync(path.join(argv[3], argv[4], dbName), 1, 1);
            return nativeExec(cmd, argv, cb);
        }
        assert.equal(cmd, 'mongodump');
        effects.push('dump');
        assert.deepEqual(argv, ['--uri', mongoUri, '--out', argv[3], '--gzip']);
        const dir = path.join(argv[3], dbName);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'ordinary.bson.gz'), bson);
        fs.writeFileSync(path.join(dir, 'ordinary.metadata.json.gz'), metadata);
        fs.writeFileSync(path.join(dir, 'c3_rebuild_locks.bson.gz'), bson);
        for (const leaf of fs.readdirSync(dir)) fs.utimesSync(path.join(dir, leaf), 1, 1);
        fs.utimesSync(dir, 1, 1);
        fs.utimesSync(argv[3], 1, 1);
        queueMicrotask(() => cb(null, '', ''));
    }
    let putFails = false;
    let rotationFails = false;
    t.mock.method(S3Client.prototype, 'send', async command => {
        const kind = command.constructor.name;
        effects.push(kind);
        if (kind === 'PutObjectCommand') {
            for await (const _ of command.input.Body) { /* drain the real archive stream */ }
            if (putFails) throw new Error('fixture S3 refused');
            return {};
        }
        if (kind === 'GetObjectCommand') return { Body: Readable.from([archive]) };
        if (kind === 'ListObjectsV2Command') {
            if (rotationFails) throw new Error('fixture S3 rotation failed');
            return { Contents: [] };
        }
        assert.fail(`unexpected S3 command ${kind}`);
    });
    let row, reads, handback, failHandback = false;
    const oldDb = mongoose.connection.db;
    mongoose.connection.db = { databaseName: dbName, collection(name) {
        assert.equal(name, 'c3maindrift');
        return { async updateMany(_filter, _update, opts) {
            assert.equal(opts.writeConcern.w, 'majority');
            return { acknowledged: true, matchedCount: 0, modifiedCount: 0, upsertedCount: 0, upsertedId: null };
        } };
    } };
    t.after(() => { mongoose.connection.db = oldDb; });
    const collection = mongoose.connection.collection;
    t.mock.method(mongoose.connection, 'collection', function (name, ...args) {
        if (name !== 'c3_rebuild_locks') return collection.call(this, name, ...args);
        return {
            async insertOne(data) {
                assert.equal(row, undefined);
                assert.equal(data.allowStaleUnlock, false);
                effects.push('insert'); row = data; reads = 0;
                return { acknowledged: true };
            },
            async findOne(filter) {
                effects.push('read');
                assert.equal(filter.token, row?.token);
                if (++reads === 2 && handback) {
                    handback.arrived.resolve();
                    await handback.release.promise;
                }
                return row;
            },
            async deleteMany(filter) {
                effects.push('delete');
                assert.deepEqual(filter.$expr.$eq[1].$literal, row);
                if (failHandback) throw new Error('fixture lost restore handback');
                row = undefined;
                return { acknowledged: true, deletedCount: 1 };
            },
        };
    });
    t.mock.method(cp, 'spawn', (cmd, argv, opts) => {
        assert.equal(cmd, 'mongorestore');
        effects.push('restore');
        assert.deepEqual(argv, ['--uri', mongoUri, '--drop', '--gzip', '--stopOnError', '--writeConcern', '{"w":"majority"}',
            '--nsExclude', `${dbName}.c3_rebuild_locks`, '--nsExclude', `${dbName}.c3maindrift`, '--nsExclude', `${dbName}.admins`,
            '--db', dbName, argv.at(-1)]);
        assert.deepEqual(opts, { stdio: 'ignore' });
        assert.deepEqual(fs.readdirSync(argv.at(-1)).sort(), ['ordinary.bson.gz', 'ordinary.metadata.json.gz']);
        assert.deepEqual(fs.readFileSync(path.join(argv.at(-1), 'ordinary.bson.gz')), bson);
        const child = new EventEmitter();
        queueMicrotask(() => child.emit('close', 0, null));
        return child;
    });
    const app = express();
    app.use(express.json());
    const entry = fs.readFileSync(path.join(__dirname, '../../../index.js'), 'utf8');
    app.use((req, _res, next) => {
        if (req.headers.cookie !== 'fixture=anonymous') {
            req.sessionID = req.headers.cookie;
            req.session = { ...admin.session };
        }
        next();
    });
    require('../../services/sshPoolService').cleanupTimer.unref();
    const appRequire = Module.createRequire(path.join(__dirname, '../../../index.js'));
    const entryMount = (code, context = {}) => new Function('app', ...Object.keys(context), code)(app, ...Object.values(context));
    const begin = entry.indexOf('const { version: appVersion }');
    const end = entry.indexOf('app.use(countRequest);', begin);
    assert.ok(begin >= 0 && end > begin);
    entryMount(entry.slice(begin, end), { require: appRequire, rebuildEnabled: false });
    const sanitizer = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
    const viewEngine = entry.indexOf("app.set('view engine'", sanitizer);
    assert.ok(sanitizer >= 0 && viewEngine > sanitizer);
    entryMount(entry.slice(sanitizer, viewEngine));
    const marzbanCompat = require('../marzbanCompat');
    const compatMount = entry.match(/^app\.use\(marzbanCompat\);$/m);
    const panelMount = entry.match(/^app\.use\('\/panel', panelRoutes\);$/m);
    assert.ok(compatMount && panelMount);
    entryMount(compatMount[0], { marzbanCompat });
    entryMount(panelMount[0], { panelRoutes: require('../panel') });
    server = app.listen(socket);
    await once(server, 'listening');
    const post = (url, opts) => call(socket, 'POST', `/panel${url}`, opts);
    const poll = (id, kind, session) => call(socket, 'GET', `/panel/maintenance/operations/${id}?kind=${kind}`, { session });
    const project = r => ({ status: r.status, body: r.body, disposition: r.headers['content-disposition'],
        s3: r.headers['x-celerity-s3-status'], s3Error: r.headers['x-celerity-s3-error'] });
    const clearPublished = () => {
        for (const name of fs.readdirSync(backupDir)) if (name.startsWith('celerity-backup-')) fs.unlinkSync(path.join(backupDir, name));
        fs.writeFileSync(archivePath, archive);
        fs.utimesSync(archivePath, 1, 1);
    };
    for (const [url, s3, fails, stockEffects, s3RotationFails = false] of [
        ['/backup', false, false, ['dump', 'settings-update']],
        ['/backup', true, true, ['dump', 'PutObjectCommand', 'settings-update']],
        ['/settings/create-backup', true, true, ['dump', 'PutObjectCommand', 'settings-update']],
        ['/settings/create-backup', true, false, ['dump', 'PutObjectCommand', 'ListObjectsV2Command', 'ListObjectsV2Command', 'settings-update']],
        ['/settings/create-backup', true, false, ['dump', 'PutObjectCommand', 'ListObjectsV2Command', 'ListObjectsV2Command', 'settings-update'], true],
    ]) {
        settings.backup.s3.enabled = s3;
        putFails = fails;
        rotationFails = s3RotationFails;
        const id = randomUUID();
        let stock;
        for (const observe of [false, true]) {
            clearPublished();
            effects.length = 0;
            const reply = await post(url, { id: observe ? id : undefined });
            assert.equal(reply.status, 200, `${url}: ${errors.join(' / ')}`);
            if (!observe) stock = project(reply); else assert.deepEqual(project(reply), stock);
            assert.deepEqual(effects, stockEffects);
            assert.equal(fs.existsSync(archivePath), false, 'old local file rotated even with failed S3');
            const observed = await poll(id, 'backup');
            assert.equal(observed.status, observe ? 200 : 404);
            if (observe) {
                assert.equal(observed.body.status, fails || s3RotationFails ? 'failed' : 'succeeded');
                assert.equal(observed.body.current.step, 'rotation');
                assert.equal(observed.body.work.percent, null);
            }
        }
    }
    clearPublished();
    for (const [url, opts, prefix] of [
        ['/restore', { upload: archive }, []],
        ['/settings/restore-backup', { body: { source: 'local', identifier: archiveName } }, []],
        ['/settings/restore-backup', { body: { source: 's3', identifier: `backups/${archiveName}` } }, ['GetObjectCommand']],
    ]) {
        const id = randomUUID();
        let stock;
        for (const observe of [false, true]) {
            handback = { arrived: withResolversForTest(), release: withResolversForTest() };
            effects.length = 0;
            const pending = post(url, { ...opts, id: observe ? id : undefined });
            try {
                await Promise.race([handback.arrived.promise, pending.then(r => assert.fail(`unexpected early restore response: ${r.status}`))]);
                assert.equal(row.restore, true);
                t.mock.timers.tick(31_000);
                marzbanCompat.invalidate();
                settingsOffline = true;
                const held = await poll(id, 'restore');
                assert.equal(held.status, observe ? 200 : 404);
                assert.equal(held.headers['cache-control'], 'no-store');
                if (observe) {
                    assert.equal(held.body.operationId, id);
                    assert.equal(held.body.status, 'running');
                    assert.equal(held.body.current.step, 'restore');
                    assert.equal(held.body.work.percent, null);
                    assert.equal((await poll(id, 'backup')).status, 404);
                    assert.equal((await poll(id, 'restore', 'different-session')).status, 404);
                    assert.equal((await poll(id, 'restore', 'anonymous')).status, 404);
                    assert.equal((await poll(randomUUID(), 'restore')).status, 404);
                }
                assert.equal(offlineSettingsReads, 0, 'receipt must bypass all cold Mongo Settings middleware');
                assert.deepEqual(effects, [...prefix, 'insert', 'read', 'restore', 'read']);
            } finally { settingsOffline = false; handback.release.resolve(); }
            const reply = await pending;
            assert.equal(reply.status, 200);
            if (!observe) stock = project(reply); else assert.deepEqual(project(reply), stock);
            assert.deepEqual(effects, [...prefix, 'insert', 'read', 'restore', 'read', 'delete']);
            assert.equal(row, undefined);
            assert.deepEqual(fs.readdirSync(path.join(root, 'backup-uploads')), []);
            assert.equal(fs.readdirSync(root).some(n => /celerity-(?:s3-)?restore-/.test(n)), false);
            if (observe) {
                const done = await poll(id, 'restore');
                assert.equal(done.body.current.step, 'cleanup');
                assert.equal(done.body.status, 'succeeded');
            }
        }
    }
    for (const observe of [false, true]) {
        const id = randomUUID();
        effects.length = 0;
        revoked = true;
        let refused;
        try { refused = await post('/restore', { upload: archive, id: observe ? id : undefined }); }
        finally { revoked = false; }
        assert.equal(refused.status, 401);
        assert.deepEqual(refused.body, { error: 'PANEL_SESSION_REQUIRED' });
        assert.deepEqual(effects, []);
        assert.deepEqual(fs.readdirSync(path.join(root, 'backup-uploads')), []);
        const receipt = await poll(id, 'restore');
        assert.equal(receipt.status, observe ? 200 : 404);
        if (observe) assert.equal(receipt.body.status, 'failed');
    }
    handback = undefined;
    failHandback = true;
    const unknownId = randomUUID();
    const ambiguous = await post('/settings/restore-backup', { id: unknownId, body: { source: 'local', identifier: archiveName } });
    assert.equal(ambiguous.status, 409);
    assert.equal(ambiguous.body.code, 'BACKUP_RESTORE_UNCONFIRMED');
    assert.equal(ambiguous.body.retryAllowed, false);
    assert.equal(row.restore, true);
    assert.equal((await poll(unknownId, 'restore')).body.status, 'unknown');
    assert.equal((await post('/settings/restore-backup', { id: randomUUID(), body: { source: 'bad', identifier: 'bad' } })).status, 400);
});

test('both shipped backup UIs send the journal ID on their stock requests only', async () => {
    const root = path.join(__dirname, '../../..');
    const browser = fs.readFileSync(path.join(root, 'public/js/backup-actions.js'), 'utf8');
    const settings = fs.readFileSync(path.join(root, 'views/settings.ejs'), 'utf8');
    for (const enabled of [false, true]) {
        const actions = [];
        const requests = [];
        const btn = {};
        const file = { name: 'legacy.tgz' };
        const id = randomUUID();
        const window = { URL: { createObjectURL: () => 'blob:fixture', revokeObjectURL() {} } };
        if (enabled) window.C3Maintenance = { begin(kind) {
            const action = { kind, watched: false };
            actions.push(action);
            return { headers: { 'X-Rebuild-Operation-Journal': '1', 'X-Rebuild-Operation-Id': id },
                watch() { action.watched = true; } };
        } };
        const ctx = vm.createContext({ window, i18n: { backupCreated: '{filename} {size}', restoreConfirm: 'Confirm' },
            showToast() {}, loadBackupsList() {}, setTimeout() {}, confirm: () => true,
            document: { getElementById: () => btn, createElement: () => ({ click() {} }),
                body: { appendChild() {}, removeChild() {} } },
            FormData: class { append(key, data) { this[key] = data; } },
            fetch: async (url, options) => {
                requests.push({ url, ...options });
                return { ok: true, headers: new Map(), blob: async () => ({}),
                    json: async () => ({ success: true, filename: file.name, size: 1 }) };
            },
        });
        vm.runInContext(browser, ctx);
        for (const name of ['createBackupNow', 'restoreBackup']) {
            vm.runInContext(settings.match(new RegExp(`^async function ${name}\\([^\\n]*\\n[\\s\\S]*?^}`, 'm'))[0], ctx);
        }
        await window.CelerityBackupActions.downloadBackup();
        await window.CelerityBackupActions.restoreBackupFromFile({ files: [file] }, { reload: false });
        await ctx.createBackupNow();
        await ctx.restoreBackup('local', file.name);
        assert.deepEqual(requests.map(r => [r.method, r.url, r.credentials]), [
            ['POST', '/panel/backup', 'include'], ['POST', '/panel/restore', 'include'],
            ['POST', '/panel/settings/create-backup', 'include'], ['POST', '/panel/settings/restore-backup', 'include'],
        ]);
        assert.equal(requests[1].body.backup, file);
        assert.equal(requests[3].headers['Content-Type'], 'application/json');
        assert.deepEqual(JSON.parse(requests[3].body), { source: 'local', identifier: file.name });
        assert.deepEqual(actions.map(a => [a.kind, a.watched]), enabled ? [
            ['backup', true], ['restore', true], ['backup', true], ['restore', true],
        ] : []);
        for (const r of requests) assert.equal(r.headers?.['X-Rebuild-Operation-Id'], enabled ? id : undefined);
    }
});

test('restore confirmations explain admin preservation in every locale and in the upload fallback', async () => {
    const root = path.join(__dirname, '../../..');
    const browser = fs.readFileSync(path.join(root, 'public/js/backup-actions.js'), 'utf8');
    const assetTag = `/js/backup-actions.js?v=${createHash('sha256').update(browser).digest('hex').slice(0, 16)}`;
    const { renderFile } = require('ejs');
    for (const [lang, message] of Object.entries({
        en: /Administrators, their passwords and two-factor authentication \(2FA\) will not change\./,
        ru: /Учётные записи администраторов, их пароли и двухфакторная аутентификация \(2FA\) не изменятся\./,
        'zh-CN': /管理员账号、密码和双重身份验证（2FA）保持不变。/,
    })) {
        const locales = require(`../../locales/${lang}.json`);
        assert.match(locales.dashboard.restoreConfirm, message);
        assert.match(locales.settings.restoreConfirm, message);
        assert.match(locales.backup.confirmRestore, message);
        assert.match(locales.dashboard.restoreConfirm, /\{filename\}/);
        const t = key => key.split('.').reduce((value, segment) => value?.[segment], locales) || key;
        const dashboard = await renderFile(path.join(root, 'views/dashboard.ejs'), { t, lang, locales, stats: { nodes: {}, users: {} }, nodes: [] });
        const settings = await renderFile(path.join(root, 'views/settings.ejs'), {
            lang, locales, t, title: locales.settings.title, page: 'settings', message: null, error: null, appVersion: 'fixture',
            admin: { username: 'fixture', twoFactor: { enabled: false } }, csrfToken: 'fixture-csrf',
            settings: {}, config: { MONGO_URI: 'mongodb://fixture/' }, ssl: {}, apiKeys: [], validScopes: [], webhookEvents: [],
            baseUrl: 'http://panel.test', topHwidUsers: [], homepageInfo: {}, migrationGroups: [], marzbanCfg: {}, accessLogNodes: [], realityGuardEnabled: false,
        });
        for (const html of [dashboard, settings]) assert.ok(html.includes(`${assetTag}"`));
        assert.ok(dashboard.includes(`restoreConfirm: ${JSON.stringify(locales.dashboard.restoreConfirm)}`));
        assert.ok(settings.includes(`restoreUploadConfirm: ${JSON.stringify(locales.dashboard.restoreConfirm)}`));
        assert.ok(settings.includes(`restoreConfirm: ${JSON.stringify(locales.settings.restoreConfirm)}`));
    }
    const window = {};
    const ctx = vm.createContext({ window, confirm(message) {
        assert.match(message, /"example\.tgz"/);
        assert.match(message, /Administrators, their passwords and two-factor authentication \(2FA\) will not change\./);
        return false;
    } });
    vm.runInContext(browser, ctx);
    assert.equal(await window.CelerityBackupActions.restoreBackupFromFile({ files: [{ name: 'example.tgz' }] }), false);
});
