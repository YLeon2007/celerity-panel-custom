'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

// Opt-in: a checked runner owns a scratch Mongo replica in a loopback-only
// netns. Never accept an arbitrary database URI or an existing external server.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const cp = require('node:child_process');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { createHash } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const { request } = require('node:http');
const { gunzipSync, gzipSync } = require('node:zlib');
const express = require('express');
const mongoose = require('mongoose');
const { ObjectId, MongoClient } = mongoose.mongo;

const port = '27357';
const dbName = 'restore_fence_fixture';
const uri = `mongodb://127.0.0.1:${port}/${dbName}?directConnection=true&replicaSet=restore-fence-fixture`;
const enabled = process.env.C3_RESTORE_FIXTURE_PARENT;
const lockName = 'c3_rebuild_locks';
const driftName = 'c3maindrift';
const adminName = 'admins';
const authority = 'panel.fixture.invalid';
const csrf = 'x'.repeat(43);
const portal = new ObjectId('a'.repeat(24)), bridge = new ObjectId('b'.repeat(24)), link = new ObjectId('c'.repeat(24));
const linkPath = `/api/cascade/rebuild/links/${link}/remove-unreachable`;
const boundary = 'OfflineBackupFenceMultipartFixture';
const fixtureArchive = 'hysteria-backup-native-restore-fixture.tar.gz';
const upload = '/panel/restore', stored = '/panel/settings/restore-backup';
const sha = buffer => createHash('sha256').update(buffer).digest('hex');
const defer = () => withResolversForTest();
const nativeSpawn = cp.spawn;
const waitForGate = (gate, response, label) => Promise.race([
    gate.arrived.promise,
    response.then(({ status, body }) => assert.fail(`${label} returned before its gate: ${status} ${JSON.stringify(body)}`)),
]);

function call(socketPath, path, data, { method = 'POST', signed = true, sid = 'authenticated' } = {}) {
    const multipart = Buffer.isBuffer(data);
    const bytes = multipart ? Buffer.concat([Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="backup"; filename="legacy.tgz"\r\nContent-Type: application/gzip\r\n\r\n`),
        data, Buffer.from(`\r\n--${boundary}--\r\n`)]) : Buffer.from(JSON.stringify(data));
    return new Promise((resolve, reject) => {
        const req = request({ socketPath, path, method, agent: false, headers: { host: authority, origin: `http://${authority}`,
            cookie: `offline=${signed ? sid : 'anonymous'}`, 'x-csrf-token': csrf,
            'content-type': multipart ? `multipart/form-data; boundary=${boundary}` : 'application/json', 'content-length': bytes.length,
        } }, res => {
            const parts = [];
            res.on('data', part => parts.push(part));
            res.on('error', reject);
            res.on('end', () => {
                const text = Buffer.concat(parts).toString();
                resolve({ status: res.statusCode, body: text.startsWith('{') ? JSON.parse(text) : text,
                    ...(res.headers.location && { location: res.headers.location }) });
            });
        });
        req.on('error', reject);
        req.end(bytes);
    });
}

test('stock restore routes and 1.6.49 Confirm share the native Mongo/Tools fence in both orders', { skip: !enabled, timeout: 35_000 }, async t => {
    assert.match(enabled, /^net:\[\d+\]$/);
    assert.notEqual(fs.readlinkSync('/proc/self/ns/net'), enabled);
    const ip = (...args) => JSON.parse(cp.execFileSync('/usr/sbin/ip', ['-j', ...args]));
    assert.deepEqual(ip('link', 'show').map(row => row.ifname), ['lo']);
    assert.ok(ip('link', 'show')[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);
    assert.equal(process.env.MONGO_URI, uri);
    const dir = fs.mkdtempSync(join(tmpdir(), 'rstr-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const backupDir = join(__dirname, '../../../backups');
    assert.equal(fs.existsSync(backupDir), false, 'run in a clean disposable worktree/archive');
    t.after(() => fs.rmSync(backupDir, { recursive: true, force: true }));
    await mongoose.connect(uri, { autoCreate: false, autoIndex: false, monitorCommands: true, serverSelectionTimeoutMS: 1800 });
    t.after(() => mongoose.disconnect());
    const independent = new MongoClient(uri);
    t.after(() => independent.close());
    const observer = independent.db(dbName), db = mongoose.connection.db;
    const hello = await db.command({ hello: 1 });
    assert.deepEqual(hello.hosts, [`127.0.0.1:${port}`]);
    assert.equal(hello.setName, 'restore-fence-fixture');
    assert.deepEqual(await db.listCollections().toArray(), []);
    const { version: mongoVersion } = await db.admin().buildInfo();

    const lock = db.collection(lockName), business = db.collection('restore_business');
    const drift = db.collection(driftName);
    const Admin = require('../../models/adminModel');
    assert.equal(Admin.collection.name, adminName);
    const admins = db.collection(adminName);
    const bcrypt = require('bcryptjs');
    const archivedAdmin = { _id: new ObjectId(), username: 'fixture-admin', authVersion: 0,
        passwordHash: await bcrypt.hash('fixture-historical-password', 4), twoFactor: { enabled: false, secretEncrypted: null, enabledAt: null } };
    const deletedAdmin = { ...archivedAdmin, _id: new ObjectId(), username: 'fixture-deleted-admin' };
    const currentAdmin = { ...archivedAdmin, authVersion: 2, passwordHash: await bcrypt.hash('fixture-current-password', 4),
        twoFactor: { enabled: true, secretEncrypted: 'fixture-current-factor', enabledAt: new Date('2026-01-02T03:04:05.000Z') } };
    await admins.insertMany([archivedAdmin, deletedAdmin]);
    await admins.createIndex({ username: 1 }, { unique: true });
    const driftId = String(portal);
    const archivedDrift = { _id: driftId, status: 'matched', revision: 'historical', basis: 'readback', expected: 'a'.repeat(64) };
    await drift.insertOne(archivedDrift);
    const empty = db.collection('restore_empty');
    const { collection: linkModel } = require('../../models/cascadeLinkModel');
    const { collection: nodeModel } = require('../../models/hyNodeModel');
    const links = db.collection(linkModel.name);
    // Explicitly unapplied, as in the mounted Confirm fixture; a legacy row
    // without this evidence is conservatively blocked before Confirm.
    const row = { _id: link, portalNode: portal, bridgeNode: bridge, name: 'fixture', mode: 'forward', active: true, rebuildApplied: null };
    await db.collection(nodeModel.name).insertMany([
        { _id: portal, name: 'fixture-P', type: 'xray', cascadeRole: 'portal', active: true, ip: '192.0.2.1' },
        { _id: bridge, name: 'fixture-B', type: 'xray', cascadeRole: 'bridge', active: true, ip: '192.0.2.2' },
    ]);
    await links.insertOne(row);
    await db.createCollection('c3_rebuild_unreachable_removal_audit');
    await lock.insertMany([{ _id: 'apply', token: 'old-snapshot-owner', allowStaleUnlock: true, heartbeat: new Date(0) },
        { _id: 'inert', value: 'historical' }]);
    await business.insertOne({ _id: 'backup-row', slug: 'copied' });
    await business.createIndex({ slug: 1 }, { unique: true });
    await db.createCollection(empty.collectionName);
    const long = db.collection('long'.repeat(29));
    await long.insertOne({ _id: 'from-backup' });
    const dump = join(dir, 'native');
    const legacyDump = cp.spawnSync('mongodump', ['--uri', uri, '--out', dump, '--gzip'], { timeout: 8_000 });
    assert.equal(legacyDump.status, 0);
    assert.equal(legacyDump.signal, null);
    const prelude = fs.readFileSync(join(dump, dbName, 'prelude.json.gz'));
    assert.ok(prelude.length);
    fs.mkdirSync(backupDir);
    const historical = join(backupDir, fixtureArchive);
    cp.execFileSync('tar', ['-czf', historical, '-C', dir, 'native']);
    const tar = file => cp.execFileSync('tar', ['-tzf', file], { encoding: 'utf8' });
    assert.match(tar(historical), /c3_rebuild_locks\.bson\.gz/);
    assert.match(tar(historical), /c3_rebuild_locks\.metadata\.json\.gz/);
    assert.match(tar(historical), /c3maindrift\.bson\.gz/);
    assert.match(tar(historical), /c3maindrift\.metadata\.json\.gz/);
    assert.match(tar(historical), /\/admins\.bson\.gz\n/);
    assert.match(tar(historical), /\/admins\.metadata\.json\.gz\n/);
    assert.match(tar(historical), /prelude\.json\.gz/);
    const bytes = fs.readFileSync(historical);
    const withoutAdmins = join(dir, 'no-admins.tar.gz');
    cp.execFileSync('tar', ['--exclude=native/' + dbName + '/admins.*', '-czf', withoutAdmins, '-C', dir, 'native']);
    assert.doesNotMatch(tar(withoutAdmins), /\/admins\./);
    const stockSizes = { archive: bytes.length, tar: gunzipSync(bytes, { maxOutputLength: 1024 * 1024 }).length,
        largestSelectedBsonGzip: 0, selectedBson: 0 };
    for (const file of fs.readdirSync(join(dump, dbName))) {
        if (!file.endsWith('.bson.gz') || [lockName, driftName, adminName].some(name => file === `${name}.bson.gz`)) continue;
        const entry = fs.readFileSync(join(dump, dbName, file));
        stockSizes.largestSelectedBsonGzip = Math.max(stockSizes.largestSelectedBsonGzip, entry.length);
        stockSizes.selectedBson += gunzipSync(entry, { maxOutputLength: 1024 * 1024 }).length;
    }

    await lock.deleteMany({});
    await lock.insertOne({ _id: 'inert', value: 'live' });
    await business.drop();
    await business.insertOne({ _id: 'live-row', slug: 'not in dump' });
    await empty.insertOne({ _id: 'will-drop' });
    await long.insertOne({ _id: 'will-drop' });
    assert.equal((await admins.replaceOne({ _id: currentAdmin._id }, currentAdmin)).matchedCount, 1);
    assert.equal((await admins.deleteOne({ _id: deletedAdmin._id })).deletedCount, 1);
    const lockInfo = () => observer.listCollections({ name: lockName }, { nameOnly: false }).next();
    const majority = { readConcern: { level: 'majority' } };
    const adminInfo = async () => (await observer.listCollections({ name: adminName }).next()).info.uuid.toString();
    const adminUUID = await adminInfo();
    const expectAdminsUnchanged = async () => {
        assert.deepEqual(await observer.collection(adminName).find({}, majority).toArray(), [currentAdmin]);
        assert.equal(await adminInfo(), adminUUID);
        assert.equal((await admins.listIndexes().toArray()).find(index => index.name === 'username_1').unique, true);
    };
    const readOwner = () => observer.collection(lockName).findOne({ _id: 'apply' }, majority);
    const expectInert = async () => assert.deepEqual(await observer.collection(lockName).findOne({ _id: 'inert' }, majority), { _id: 'inert', value: 'live' });
    const uuid = (await lockInfo()).info.uuid.toString();
    const driftUUID = async () => (await observer.listCollections({ name: driftName }).next()).info.uuid.toString();
    const driftCollectionUUID = await driftUUID();
    const liveDrift = { ...archivedDrift, revision: 'live', expected: 'b'.repeat(64), operationId: 'live-op' };
    const seedLiveDrift = () => drift.replaceOne({ _id: driftId }, liveDrift, { writeConcern: { w: 'majority' } });
    await seedLiveDrift();
    const readDrift = () => observer.collection(driftName).findOne({ _id: driftId }, majority);
    const expectInvalidDrift = async () => {
        const actual = await readDrift();
        assert.match(actual.revision, /^[a-f0-9-]{36}$/);
        assert.deepEqual(actual, { _id: driftId, status: 'unknown', revision: actual.revision, source: 'restore' });
        assert.equal(await driftUUID(), driftCollectionUUID);
    };

    let pause, nativeResult, lastInput;
    const childLog = [];
    t.mock.method(cp, 'spawn', (cmd, args, opts) => {
        if (cmd !== 'mongorestore') return nativeSpawn(cmd, args, opts);
        assert.deepEqual(args.flatMap((arg, index) => arg === '--nsExclude' ? [args[index + 1]] : []),
            [`${dbName}.${lockName}`, `${dbName}.${driftName}`, `${dbName}.${adminName}`]);
        const gate = pause;
        assert.ok(gate, 'unexpected (including duplicate) destructive dispatch');
        pause = null;
        lastInput = fs.readdirSync(args.at(-1));
        assert.ok(!lastInput.some(name => name.startsWith(`${adminName}.`)), 'admins BSON and metadata must never reach the native child');
        gate.arrived.resolve();
        const result = new EventEmitter();
        void (async () => {
            await gate.start.promise;
            const child = nativeSpawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
            gate.proc.resolve(child);
            const buffers = [];
            child.stdout.on('data', b => buffers.push(b));
            child.stderr.on('data', b => buffers.push(b));
            child.on('error', e => result.emit('error', e));
            const [code, signal] = await once(child, 'close');
            nativeResult = { code, signal };
            const output = Buffer.concat(buffers);
            childLog.push({ label: gate.label, ...nativeResult, bytes: output.length, digest: sha(output), ordinal: childLog.length + 1 });
            // A real child exited; delay only delivery to the stock consumer.
            gate.exited.resolve();
            await gate.finish.promise;
            result.emit('close', code, signal);
        })().catch(e => { gate.exited.reject(e); result.emit('error', e); result.emit('close', null, null); });
        return result;
    });
    const newGate = label => (pause = { label, ...Object.fromEntries(['arrived', 'start', 'proc', 'exited', 'finish'].map(k => [k, defer()])) });
    let s3Source = historical;
    const { S3Client } = require('@aws-sdk/client-s3');
    t.mock.method(S3Client.prototype, 'send', async command => {
        assert.equal(command.input.Key, `backups/${fixtureArchive}`);
        return { Body: fs.createReadStream(s3Source) };
    });
    const Settings = require('../../models/settingsModel');
    // Model only settings/session supplies and S3 delivery, not lock storage,
    // tool input, routing, auth, response transform, or Confirm settlement.
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed: true }, backup: { s3: {
        enabled: true, prefix: 'backups', bucket: 'offline-fixture', accessKeyId: 'fixture', secretAccessKey: 'fixture',
    } } }));
    t.mock.method(Settings, 'update', async () => {});
    require('../../services/sshPoolService').cleanupTimer.unref();
    const { makeLocks } = require('../../services/rebuildLocks');
    const lockStore = mongoose.connection.collection(lockName);
    const installedUpdate = lockStore.updateMany.bind(lockStore);
    let settlement, failHandback;
    const deleteMany = lockStore.deleteMany.bind(lockStore);
    t.mock.method(lockStore, 'deleteMany', async (filter, options) => {
        if (failHandback && filter.$expr?.$eq[1]?.$literal?.restore === true) {
            failHandback.attempts++;
            assert.equal(options.writeConcern.w, 'majority');
            throw new Error('fixture-lost-delete-before-mongo');
        }
        return deleteMany(filter, options);
    });
    t.mock.method(lockStore, 'updateMany', async (filter, update, opts) => {
        const result = await installedUpdate(filter, update, opts);
        if (settlement && update.$set?.removeUnreachable?.phase === 'settlement-intent') {
            settlement.arrived.resolve();
            await settlement.release.promise;
        }
        return result;
    });
    const commands = [];
    const monitored = mongoose.connection.getClient();
    monitored.on('commandStarted', ({ commandName, command, requestId }) => {
        if (commandName === 'commitTransaction' || command.insert === lockName || command.delete === lockName || command.update === driftName) {
            commands.push({ commandName, requestId, concern: command.writeConcern?.w, deleteLimit: command.deletes?.[0]?.limit,
                restore: command.documents?.[0]?.restore === true, drift: command.update === driftName });
        }
    });
    monitored.on('commandSucceeded', ({ requestId, reply }) => {
        const entry = commands.find(c => c.requestId === requestId);
        if (entry) entry.n = reply.n;
    });
    const app = express();
    app.use(express.json());
    const index = fs.readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const first = index.indexOf('app.use((req, res, next) => {', index.indexOf('// Sanitize error details from 500 responses'));
    const end = index.indexOf("app.set('view engine'", first);
    assert.ok(first > 0 && end > first);
    new Function('app', index.slice(first, end))(app);
    const sessions = require('../../services/panelAdminSessions');
    const { purgePanelSessions } = require('../../services/panelSessionRollback');
    const store = new (require('express-session').MemoryStore)();
    // Model Redis persistence with express-session's JSON-backed store. Keep
    // all authentication, authority reads and rollback selection unmocked.
    store.ids = callback => store.all((error, rows) => callback(error, Object.keys(rows)));
    const storeCall = (method, ...args) => new Promise((resolve, reject) =>
        store[method](...args, (error, result) => error ? reject(error) : resolve(result)));
    const asSession = admin => ({ authenticated: true, adminId: String(admin._id), adminUsername: admin.username,
        authVersion: admin.authVersion, panelCsrfToken: csrf, cookie: { expires: new Date(Date.now() + 300_000).toISOString() } });
    for (const [sid, session] of [['authenticated', asSession(currentAdmin)], ['revoked-version', asSession(archivedAdmin)],
        ['deleted-admin', asSession(deletedAdmin)], ['unrelated', { preference: 'fixture' }]]) await storeCall('set', sid, session);
    app.use((req, _res, next) => {
        req.sessionID = req.headers.cookie?.slice('offline='.length);
        req.sessionStore = store;
        storeCall('get', req.sessionID).then(session => { req.session = session; next(); }, next);
    });
    // Optional runner-supplied bytes from the pinned predecessor, not a
    // mounted predecessor app or a deployed downgrade. Exercise only its
    // protected route refusal after the real cleanup has run.
    const oldSource = process.env.C3_RESTORE_FIXTURE_OLD_HELPERS;
    let oldGuardSHA256;
    if (oldSource) {
        const source = fs.readFileSync(oldSource, 'utf8');
        const match = source.match(/^const requireAuth = \(req, res, next\) => \{[\s\S]*?^};$/m);
        assert.ok(match, 'the pinned OLD authorization middleware must compile');
        const oldAuth = new Function(`${match[0]}\nreturn requireAuth;`)();
        oldGuardSHA256 = sha(Buffer.from(match[0]));
        app.get('/fixture-old-admin', oldAuth, (_req, res) => res.json({ authorized: true }));
    }
    app.use(sessions.validatePanelSession);
    const { requireAuth } = require('../panel/helpers');
    app.get('/fixture-admin', requireAuth, (_req, res) => res.json({ authorized: true }));
    app.use('/api/nodes', require('../../middleware/auth'), require('../nodes'));
    app.use('/api/cascade', require('../../middleware/auth'), require('../cascadeRebuild').routerForRebuild());
    const panel = require('../panel');
    let legacyPanel;
    app.use('/panel', (req, res, next) => {
        const router = process.env.C3_REBUILD_ENABLED === 'true' ? panel : (legacyPanel ??= panel.createPanelRouter());
        return router(req, res, next);
    });
    const socket = join(dir, 'http.sock');
    const server = app.listen(socket);
    t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
    await once(server, 'listening');
    const post = (path, data, opts) => call(socket, path, data, opts);
    const authCheck = (sid, old = false) => post(old ? '/fixture-old-admin' : '/fixture-admin', {}, { method: 'GET', sid });
    const expectAuth = async (old = false) => {
        assert.deepEqual(await authCheck('authenticated', old), { status: 200, body: { authorized: true } });
        for (const sid of ['revoked-version', 'deleted-admin']) {
            const refusal = await authCheck(sid, old);
            assert.equal(refusal.status, 302);
            assert.equal(refusal.location, '/panel/login');
        }
    };
    const preview = async () => {
        const result = await post(`${linkPath}/preview`, {});
        assert.equal(result.status, 200, JSON.stringify(result.body));
        assert.equal(result.body.mode, 'panel-only');
        assert.deepEqual(result.body.dependencies, [], 'fixture must reach the confirmation gate');
        assert.match(result.body.token, /^[a-f0-9]{64}$/);
        return { token: result.body.token, panelOnly: true };
    };
    const from = source => post(stored, { source, identifier: source === 'local' ? fixtureArchive : `backups/${fixtureArchive}` });
    const busy = response => { assert.equal(response.status, 409, JSON.stringify(response.body)); assert.equal(response.body.code, 'REBUILD_BUSY'); };
    const ownerBusy = async () => assert.rejects(makeLocks().run(() => assert.fail('writer entered')), { code: 'REBUILD_BUSY' });
    assert.equal((await post(upload, bytes, { signed: false })).status, 302);
    assert.equal((await post(stored, { source: 'local', identifier: fixtureArchive }, { signed: false })).status, 302);

    // Keep the outer tar.gz genuine and corrupt only one selected stream.
    // Assert no writer admission and no child invocation, not just exit failure.
    const memberPath = join(dump, dbName, 'restore_business.bson.gz');
    const originalMember = fs.readFileSync(memberPath);
    const badCrc = Buffer.from(originalMember);
    badCrc[badCrc.length - 8] ^= 1;
    const malformedDoc = gunzipSync(originalMember);
    malformedDoc[4] = 0;
    const preflightCommands = commands.length;
    try {
        for (const [kind, damaged] of [
            ['crc', badCrc],
            ['suffix', Buffer.concat([originalMember, Buffer.from([0]), originalMember])],
            ['document', gzipSync(malformedDoc)],
        ]) {
            fs.writeFileSync(memberPath, damaged);
            cp.execFileSync('tar', ['-czf', historical, '-C', dir, 'native']);
            const response = await (kind === 'crc' ? post(upload, fs.readFileSync(historical)) : from(kind === 'suffix' ? 'local' : 's3'));
            assert.equal(response.status, 400, JSON.stringify(response.body));
            assert.equal(response.body.code, 'BACKUP_RESTORE_INVALID_ARCHIVE');
            assert.equal(commands.length, preflightCommands);
            assert.deepEqual(childLog, []);
            assert.equal(await readOwner(), null);
            assert.deepEqual(await readDrift(), liveDrift);
            assert.equal((await lockInfo()).info.uuid.toString(), uuid);
            await expectInert();
            assert.deepEqual(await observer.collection(business.collectionName).find({}, majority).toArray(), [{ _id: 'live-row', slug: 'not in dump' }]);
        }
    } finally {
        fs.writeFileSync(memberPath, originalMember);
        fs.writeFileSync(historical, bytes);
    }

    const firstTicket = await preview();
    const one = settlement = { arrived: defer(), release: defer() };
    const confirming = post(`${linkPath}/confirm`, firstTicket);
    try {
        await waitForGate(one, confirming, 'first Confirm');
        const owner = await readOwner();
        assert.equal(owner.removeUnreachable.phase, 'settlement-intent');
        busy(await post(upload, bytes));
        busy(await from('local'));
        busy(await from('s3'));
        assert.deepEqual(await readOwner(), owner);
        assert.deepEqual(await readDrift(), liveDrift);
        assert.equal(await links.countDocuments({ _id: link }), 1);
        assert.deepEqual(childLog, []);
    } finally { one.release.resolve(); }
    assert.deepEqual(await confirming, { status: 200, body: { outcome: 'panel-only', deleted: String(link) } });
    settlement = null;
    assert.equal(await readOwner(), null);
    await links.insertOne(row);
    const secondTicket = await preview();

    const restoredSources = [];
    const expectBusinessRestored = async () => {
        assert.deepEqual(await observer.collection(business.collectionName).find({}, majority).toArray(), [{ _id: 'backup-row', slug: 'copied' }]);
        assert.equal((await business.listIndexes().toArray()).find(i => i.name === 'slug_1').unique, true);
        assert.equal(await empty.countDocuments(), 0);
        assert.ok(await db.listCollections({ name: empty.collectionName }).next());
        assert.deepEqual(await long.find().toArray(), [{ _id: 'from-backup' }]);
    };
    const restored = async label => {
        assert.equal(await readOwner(), null);
        await expectAdminsUnchanged();
        await expectBusinessRestored();
        await expectAuth();
        restoredSources.push(label);
    };
    const gate = newGate('local-historical');
    const restoring = from('local');
    try {
        await waitForGate(gate, restoring, 'local restore');
        const owner = await readOwner();
        assert.equal(owner.restore, true);
        assert.equal(owner.allowStaleUnlock, false);
        assert.deepEqual(lastInput.filter(name => name.includes(lockName) || name.includes(driftName) || name === 'prelude.json.gz'), []);
        assert.deepEqual(commands.filter(c => c.drift).map(c => [c.concern, c.n]), [['majority', 1]]);
        await expectInvalidDrift();
        assert.equal((await lockInfo()).info.uuid.toString(), uuid);
        await expectInert();
        await ownerBusy();
        const nodeDelete = await post(`/api/nodes/${bridge}`, {}, { method: 'DELETE' });
        assert.equal(nodeDelete.status, 409, JSON.stringify(nodeDelete.body));
        assert.equal(await db.collection(nodeModel.name).countDocuments({ _id: bridge }), 1);
        const cin = await post(`${linkPath}/confirm`, secondTicket);
        assert.equal(cin.status, 409, JSON.stringify(cin.body));
        assert.equal(cin.body.error.code, 'REBUILD_BUSY');
        gate.start.resolve();
        await gate.exited.promise;
        assert.deepEqual(nativeResult, { code: 0, signal: null });
        assert.deepEqual(await readOwner(), owner);
        assert.equal((await lockInfo()).info.uuid.toString(), uuid);
        await expectInvalidDrift();
        await expectInert();
        await ownerBusy();
        busy(await post(upload, bytes));
        await expectAdminsUnchanged();
        await expectBusinessRestored();
    } finally { gate.start.resolve(); gate.finish.resolve(); }
    assert.equal((await restoring).status, 200);
    await restored(gate.label);
    const restoreDeletes = commands.filter(c => c.commandName === 'delete' && c.concern === 'majority' && c.deleteLimit === 0);
    assert.ok(restoreDeletes.length >= 1);
    const restoreAcquisitions = commands.filter(c => c.restore);
    assert.equal(restoreAcquisitions.length, 5, 'each refused request also makes one unique-index admission attempt');
    assert.ok(restoreAcquisitions.every(c => c.concern === 'majority'));
    assert.equal(restoreAcquisitions.filter(c => c.n === 1).length, 1, 'only the original restore acquired');

    // Exercise the feature-off stock composition for restore, and prove that
    // the producer no longer publishes transient locking state in new backups.
    process.env.C3_REBUILD_ENABLED = 'false';
    const service = require('../../services/backupService');
    await makeLocks().run(async () => {
        const created = await service.createBackup({ backup: { keepLast: 7 } });
        assert.equal(fs.statSync(created.path).mode & 0o777, 0o600);
        const archiveMembers = tar(created.path);
        assert.ok(!archiveMembers.includes(lockName));
        assert.ok(!archiveMembers.includes(driftName));
        assert.match(archiveMembers, /restore_business\.metadata\.json\.gz/);
        const bsonMember = archiveMembers.split('\n').find(name => name.endsWith('/admins.bson.gz'));
        assert.ok(bsonMember, 'new backup must still contain admins BSON');
        assert.match(archiveMembers, /\/admins\.metadata\.json\.gz\n/);
        const packed = cp.execFileSync('tar', ['-xOzf', created.path, bsonMember]);
        assert.deepEqual(mongoose.mongo.BSON.deserialize(gunzipSync(packed)), currentAdmin);
    }, { allowStaleUnlock: false });
    for (const [label, send] of [
        ['s3-historical', () => from('s3')],
        ['upload-historical', () => post(upload, bytes)],
        ['s3-without-admins', () => { s3Source = withoutAdmins; return from('s3'); }],
    ]) {
        await seedLiveDrift();
        await business.insertOne({ _id: label, slug: 'must be replaced' });
        const next = newGate(label);
        const pending = send();
        try {
            await waitForGate(next, pending, label);
            await expectInvalidDrift();
            next.start.resolve();
            await next.exited.promise;
            assert.deepEqual(nativeResult, { code: 0, signal: null });
            await expectInert();
        } finally { next.start.resolve(); next.finish.resolve(); }
        assert.equal((await pending).status, 200);
        await restored(label);
    }
    assert.equal(String((await Admin.verifyPassword(currentAdmin.username, 'fixture-current-password'))._id), String(currentAdmin._id));
    assert.equal(await Admin.verifyPassword(currentAdmin.username, 'fixture-historical-password'), null);
    assert.equal(await Admin.verifyPassword(deletedAdmin.username, 'fixture-historical-password'), null);
    for (const sid of ['revoked-version', 'deleted-admin']) assert.ok(await storeCall('get', sid), 'candidate refusal did not remove the stored SID');
    await purgePanelSessions(store, { rollback: true });
    assert.deepEqual((await storeCall('ids')).sort(), ['authenticated', 'unrelated']);
    assert.deepEqual(await storeCall('get', 'unrelated'), { preference: 'fixture' });
    await expectAdminsUnchanged();
    await expectAuth();
    if (oldGuardSHA256) await expectAuth(true);

    // Failure after handoff: a genuine native child killed before its first
    // event loop turn cannot be treated as no-dispatch. Fresh clients still
    // find the same non-expiring owner; stale-unlock is not a recovery path.
    await seedLiveDrift();
    const last = newGate('upload-interrupted');
    const unknown = post(upload, bytes);
    let retained;
    try {
        await waitForGate(last, unknown, 'upload restore');
        retained = await readOwner();
        last.start.resolve();
        const proc = await last.proc.promise;
        assert.ok(proc.kill('SIGKILL'));
        await last.exited.promise;
        assert.deepEqual(nativeResult, { code: null, signal: 'SIGKILL' });
    } finally { last.start.resolve(); last.finish.resolve(); }
    const response = await unknown;
    assert.equal(response.status, 409);
    assert.equal(response.body.code, 'BACKUP_RESTORE_UNCONFIRMED');
    assert.equal(response.body.retryAllowed, false);
    assert.deepEqual(await readOwner(), retained);
    await expectInvalidDrift();
    await ownerBusy();
    await assert.rejects(makeLocks(undefined, () => Date.now() + 3600_000).unlock(retained.token), { code: 'REBUILD_LOCK_NOT_STALE' });
    await expectInert();
    // Isolate the handback fault from the already-proven retained owner. This
    // fixture-only delete is NOT a supported panel recovery path.
    assert.equal((await lock.deleteOne({ _id: 'apply', token: retained.token })).deletedCount, 1);
    failHandback = { attempts: 0 };
    const handbackGate = newGate('local-handback-fault');
    const handbackRequest = from('local');
    let beforeHandback;
    try {
        await waitForGate(handbackGate, handbackRequest, 'handback restore');
        beforeHandback = await readOwner();
        handbackGate.start.resolve();
        await handbackGate.exited.promise;
        assert.deepEqual(nativeResult, { code: 0, signal: null });
        assert.deepEqual(await readOwner(), beforeHandback);
    } finally { handbackGate.start.resolve(); handbackGate.finish.resolve(); }
    const handback = await handbackRequest;
    assert.equal(handback.status, 409);
    assert.equal(handback.body.code, 'BACKUP_RESTORE_UNCONFIRMED');
    assert.equal(handback.body.retryAllowed, false);
    assert.equal(failHandback.attempts, 1);
    assert.deepEqual(await readOwner(), beforeHandback);
    await ownerBusy();
    await expectInert();
    assert.equal((await lockInfo()).info.uuid.toString(), uuid);
    await expectAdminsUnchanged();
    console.log(JSON.stringify({ fixture: 'native-restore', mongoVersion, stockSizes, preludeSHA256: sha(prelude),
        lockUUIDUnchanged: true, adminUUIDUnchanged: true, adminRows: 1, authVersion: currentAdmin.authVersion,
        currentPasswordOnly: true, factorUnchanged: true, deletedAdminAbsent: true, restoredSources,
        revokedAndDeletedDenied: true, downgradeRemovedSIDs: 2, oldGuardSHA256, childLog }));
});
