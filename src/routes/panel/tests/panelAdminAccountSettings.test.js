'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const { mkdtempSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { createHash } = require('node:crypto');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { Types } = require('mongoose');
const Admin = require('../../../models/adminModel');
const { createAdminAdmission } = require('../../../services/panelAdminAdmission');

const ACTOR = '000000000000000000000001';
const TARGET = '000000000000000000000002';
const BASE = '/panel/settings/admins';
const csrf = 'csrf-for-current-session';
const session = (adminId = ACTOR, authVersion = 0) => ({ authenticated: true, adminId, authVersion,
    adminUsername: 'deliberately-not-the-current-username', panelCsrfToken: csrf });
const row = (id, username, options = {}) => ({ _id: new Types.ObjectId(id), username,
    passwordHash: 'private-hash', twoFactor: { enabled: false, secretEncrypted: 'private-ciphertext' }, ...options });

async function wire(t, service, { initialSession = session(), panelRouter, sessionStore } = {}) {
    const { createAdminAccountsRouter } = require('../admins');
    const dir = mkdtempSync(join(tmpdir(), 'c3aa-'));
    const path = join(dir, 'p');
    let activeSession = initialSession;
    let activeSid = 'private-fixture-sid';
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
        // Session store is modeled; headers other than Cookie do not bind authority.
        if (activeSession && req.headers.cookie === 'fixture=present') {
            req.session = activeSession;
            req.sessionID = activeSid;
            req.sessionStore = sessionStore;
        }
        next();
    });
    if (panelRouter) app.use('/panel', panelRouter);
    else app.use(BASE, createAdminAccountsRouter({ accounts: service }));
    const server = await new Promise((resolve, reject) => {
        const listener = app.listen(path, () => resolve(listener));
        listener.once('error', reject);
    });
    t.after(async () => {
        try { await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
        finally { rmSync(dir, { recursive: true, force: true }); }
    });
    return {
        setSession(value) { activeSession = value; },
        setSid(value) { activeSid = value; },
        send(method = 'GET', suffix = '', body, headers = {}) {
            const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
            return new Promise((resolve, reject) => {
                const req = request({ socketPath: path, agent: false, path: BASE + suffix, method,
                    headers: { host: 'panel.test', origin: 'http://panel.test', cookie: 'fixture=present',
                        ...(bytes && { 'content-type': 'application/json', 'content-length': bytes.length }), ...headers } }, res => {
                    let received = '';
                    res.setEncoding('utf8');
                    res.on('data', chunk => { received += chunk; });
                    res.on('end', () => {
                        try {
                            const body = res.headers['content-type']?.startsWith('application/json') ? JSON.parse(received) : null;
                            resolve({ status: res.statusCode, headers: res.headers, body });
                        }
                        catch (error) { reject(error); }
                    });
                    res.on('error', reject);
                });
                req.on('error', reject);
                req.end(bytes);
            });
        },
    };
}

function mockCollection(t, name, impl) {
    const original = Admin.collection[name];
    Admin.collection[name] = impl;
    t.after(() => { Admin.collection[name] = original; });
}

function fixture(t, { rows = [row(ACTOR, 'real-actor'), row(TARGET, 'friend')], readLock = async () => null, ...deps } = {}) {
    const { createAdminAccounts } = require('../../../services/panelAdminAccounts');
    const state = new Map(rows.map(item => [String(item._id), item]));
    const reads = [];
    const writes = [];
    const revoked = [];
    const audits = [];
    let held = false;
    const clone = item => item && { ...item, twoFactor: { ...item.twoFactor } };
    async function readAdmin(owner) {
        const current = state.get(owner.adminId);
        return current && (current.authVersion ?? 0) === owner.authVersion ? clone(current) : null;
    }
    const admission = createAdminAdmission({ readAdmin, readLock });
    const withAdminBoundary = fn => admission.withAdminBoundary(async () => {
        assert.equal(held, false);
        held = true;
        try { return await fn(); } finally { held = false; }
    });
    const accounts = createAdminAccounts({
        Admin,
        sessions: {
            readAdmin,
            revokeAdmin(id, options) { assert.equal(held, true); revoked.push({ id, options }); },
        },
        admission: { ...admission, withAdminBoundary },
        bcrypt: {
            async compare(candidate, hash) { assert.equal(held, true); return candidate === 'actor-pass' && hash === 'private-hash'; },
            async hash(value, rounds) { assert.equal(held, true); assert.equal(rounds, 12); return 'hashed-' + value; },
        },
        totp: { decryptSecret: value => value, async verifyToken({ token }) {
            assert.equal(held, true); return token === '123456';
        } },
        logger: { info: entry => audits.push(entry), warn: entry => audits.push(entry) },
        ...deps,
    });
    mockCollection(t, 'find', (filter, options) => {
        reads.push({ filter, options });
        return { toArray: async () => [...state.values()].map(clone) };
    });
    return { accounts, admission, state, reads, writes, revoked, audits, clone, held: () => held };
}

test('authenticated list uses current ID, and both Mongo and JSON projections exclude private fields', async t => {
    const { accounts, reads } = fixture(t, { rows: [row(ACTOR, 'real-actor'), row(TARGET, 'friend', {
        authVersion: 8, twoFactor: { enabled: true, secretEncrypted: 'private-ciphertext' },
    })] });
    const app = await wire(t, accounts);
    const result = await app.send();
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.deepEqual(result.body, { admins: [
        { _id: ACTOR, username: 'real-actor', self: true, twoFactorEnabled: false },
        { _id: TARGET, username: 'friend', self: false, twoFactorEnabled: true },
    ] });
    assert.deepEqual(reads[0].options.projection, { _id: 1, username: 1, 'twoFactor.enabled': 1 });
    app.setSession(session(ACTOR, 1));
    assert.equal((await app.send()).status, 401);
    app.setSession(null);
    assert.equal((await app.send('GET', '', undefined, { 'x-api-key': 'fixture-key' })).status, 401);
    app.setSession(session());
    assert.equal((await app.send('GET', '', undefined, { authorization: 'Bearer fixture-key' })).status, 401);
    assert.equal(reads.length, 1);
});

const confirmation = { currentPassword: 'actor-pass', newPassword: 'other-pass', confirmPassword: 'other-pass' };
const mutationHeaders = { 'x-csrf-token': csrf };

function installWrites(t, f, errors = {}) {
    const { state, reads, writes, clone } = f;
    mockCollection(t, 'countDocuments', async (_filter, options) => {
        reads.push({ count: true, options });
        assert.equal(f.held(), true);
        if (errors.count) throw errors.count;
        return errors.countValue ?? state.size;
    });
    mockCollection(t, 'findOne', async (filter, options) => {
        reads.push({ filter, options });
        assert.equal(f.held(), true);
        if (errors.read && errors.read({ filter, writes })) throw new Error('private-failed-read');
        if (filter._id) return clone(state.get(String(filter._id))) ?? null;
        return clone([...state.values()].find(item => item.username === filter.username)) ?? null;
    });
    mockCollection(t, 'insertMany', async (docs, options) => {
        writes.push({ docs, options });
        assert.equal(f.held(), true);
        assert.equal(docs.length, 1);
        const doc = docs[0];
        if (errors.duplicate) throw Object.assign(new Error('unprojected login to hide'), { code: 11000, keyPattern: { username: 1 } });
        if (!errors.noCreate) state.set(String(doc._id), clone(doc));
        if (errors.create) throw errors.create;
        return { acknowledged: true, insertedCount: 1, insertedIds: { 0: errors.malformedInsertAck ? 'unsupported-id-shape' : doc._id } };
    });
    function writeTarget(filter) {
        const item = state.get(String(filter._id));
        if (!item || filter.username !== item.username || filter.passwordHash !== item.passwordHash) return null;
        const version = filter.authVersion;
        return (version?.$exists === false ? !Object.hasOwn(item, 'authVersion') : version === item.authVersion) ? item : null;
    }
    mockCollection(t, 'updateOne', async (filter, change, options) => {
        writes.push({ filter, change, options });
        assert.equal(f.held(), true);
        if (errors.beforeUpdate) errors.beforeUpdate(state);
        const item = writeTarget(filter);
        if (!item) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
        Object.assign(item, change.$set);
        if (errors.update) throw errors.update;
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    mockCollection(t, 'deleteOne', async (filter, options) => {
        writes.push({ filter, options });
        assert.equal(f.held(), true);
        const item = writeTarget(filter);
        if (!item) return { acknowledged: true, deletedCount: 0 };
        state.delete(String(item._id));
        if (errors.delete) throw errors.delete;
        return { acknowledged: true, deletedCount: 1 };
    });
}

test('create is explicit, normalizes login and never exposes submitted fields or duplicate values', async t => {
    const f = fixture(t);
    const errors = {};
    installWrites(t, f, errors);
    const app = await wire(t, f.accounts);
    const created = await app.send('POST', '', {
        ...confirmation, username: '  NEW Admin ', authVersion: 900, passwordHash: 'attempt-overwrite',
        twoFactor: { enabled: true, secretEncrypted: 'attempt-overwrite' },
    }, mutationHeaders);
    assert.equal(created.status, 201);
    const inserted = f.state.get(created.body._id);
    assert.deepEqual(created.body, { ok: true, _id: String(inserted._id) });
    assert.equal(inserted.username, 'new admin');
    assert.equal(inserted.passwordHash, 'hashed-other-pass');
    assert.equal(inserted.authVersion, 0);
    assert.equal(inserted.twoFactor.enabled, false);
    assert.equal(f.writes[0].options.writeConcern.w, 'majority');
    assert.deepEqual((await app.send('POST', '', { ...confirmation, username: 'new ADMIN' }, mutationHeaders)).body, { code: 'duplicate' });
    assert.equal(f.writes.length, 1);
    errors.duplicate = true;
    const raced = await app.send('POST', '', { ...confirmation, username: 'unique-forced-duplicate' }, mutationHeaders);
    assert.equal(raced.status, 409);
    assert.deepEqual(raced.body, { code: 'duplicate' });
    assert.equal(f.writes.length, 2);
    assert.deepEqual(f.revoked, []);
    const audit = f.audits.join('\n');
    assert.ok(audit.includes(ACTOR) && audit.includes(created.body._id));
    assert.doesNotMatch(audit, /new admin|private-hash|other-pass|private-fixture-sid|unique-forced-duplicate|attempt-overwrite/);
});

test('reset by actor ID requires fresh password and TOTP and changes only foreign hash and version', async t => {
    const foreignTotp = { enabled: true, secretEncrypted: 'target-ciphertext', enabledAt: new Date(0) };
    const f = fixture(t, { rows: [row(ACTOR, 'operator', { twoFactor: { enabled: true, secretEncrypted: 'actor-ciphertext' } }),
        row(TARGET, 'friend', { twoFactor: foreignTotp })] });
    installWrites(t, f);
    const app = await wire(t, f.accounts);
    const reset = body => app.send('POST', `/${TARGET}/password`, body, mutationHeaders);
    assert.equal((await reset({ ...confirmation, currentPassword: 'wrong-pass' })).status, 401);
    assert.equal((await reset(confirmation)).status, 401);
    assert.equal((await reset({ ...confirmation, totpToken: '000000' })).status, 401);
    assert.equal(f.writes.length, 0);
    const done = await reset({ ...confirmation, totpToken: '123456', twoFactor: { enabled: false } });
    assert.equal(done.status, 200);
    assert.deepEqual(done.body, { ok: true, _id: TARGET });
    assert.deepEqual(f.writes[0].change, { $set: { passwordHash: 'hashed-other-pass', authVersion: 1 } });
    assert.deepEqual(f.writes[0].filter.authVersion, { $exists: false });
    assert.deepEqual(f.state.get(TARGET).twoFactor, foreignTotp);
    assert.equal(f.state.get(TARGET).authVersion, 1);
    assert.deepEqual(f.revoked, [{ id: TARGET, options: { newVersion: 1 } }]);
    assert.doesNotMatch(f.audits.join('\n'), /operator|friend|\b(?:123456|000000)\b|wrong-pass|other-pass|ciphertext/);
});

test('stale, missing, cross-origin, API-key and CSRF requests cannot mutate; the mutation budget spans SIDs', async t => {
    const f = fixture(t);
    installWrites(t, f);
    const app = await wire(t, f.accounts);
    const create = (headers = mutationHeaders) => app.send('POST', '', { ...confirmation, username: 'new-admin' }, headers);
    assert.equal((await create({})).status, 403);
    assert.equal((await create({ 'x-csrf-token': 'wrong' })).status, 403);
    assert.equal((await create({ ...mutationHeaders, origin: 'http://foreign.test' })).status, 403);
    assert.equal((await create({ ...mutationHeaders, 'sec-fetch-site': 'same-site' })).status, 403);
    assert.equal((await create({ ...mutationHeaders, 'x-api-key': 'fixture-key' })).status, 401);
    assert.equal((await create({ ...mutationHeaders, authorization: 'Bearer fixture-key' })).status, 401);
    app.setSession(null);
    assert.equal((await create()).status, 401);
    app.setSession(session(ACTOR, 7));
    assert.equal((await create()).status, 401);
    assert.equal(f.writes.length, 0);
    app.setSession(session());
    for (let i = 0; i < 7; ++i) {
        const response = await app.send('POST', `/${TARGET}/password`, { ...confirmation, currentPassword: 'wrong' }, mutationHeaders);
        assert.equal(response.status, 401);
        assert.deepEqual(response.body, { code: 'invalidPassword' });
    }
    app.setSid('replacement-fixture-sid');
    const denied = await create();
    assert.equal(denied.status, 429);
    assert.equal(denied.body.code, 'rateLimited');
    assert.ok(denied.headers['retry-after']);
    assert.equal((await app.send()).status, 200);
    assert.equal(f.writes.length, 0);
});

test('a malformed or stale actor returned by the fresh reader cannot authorize a write', async t => {
    const f = fixture(t, { sessions: {
        async readAdmin() { return row(ACTOR, 'real-actor', { authVersion: 1 }); },
        revokeAdmin() { assert.fail('not an authorized mutation'); },
    } });
    installWrites(t, f);
    const app = await wire(t, f.accounts);
    assert.equal((await app.send('POST', '', { ...confirmation, username: 'new-admin' }, mutationHeaders)).status, 401);
    assert.equal(f.writes.length, 0);
});

test('concurrent reciprocal deletes admit one writer; a recreated username cannot revive the loser', async t => {
    const f = fixture(t);
    installWrites(t, f);
    const a = await wire(t, f.accounts);
    const b = await wire(t, f.accounts, { initialSession: session(TARGET) });
    const results = await Promise.all([
        a.send('DELETE', `/${TARGET}`, confirmation, mutationHeaders),
        b.send('DELETE', `/${ACTOR}`, confirmation, mutationHeaders),
    ]);
    assert.deepEqual(results.map(result => result.status).sort(), [200, 401]);
    const firstWon = results[0].status === 200;
    const [winner, loser, removed] = firstWon ? [a, b, TARGET] : [b, a, ACTOR];
    assert.deepEqual(results[firstWon ? 0 : 1].body, { ok: true, _id: removed });
    assert.equal(f.writes.length, 1);
    assert.equal(f.state.size, 1);
    assert.deepEqual(f.revoked, [{ id: removed, options: undefined }]);
    const replacement = await winner.send('POST', '', { ...confirmation, username: removed === TARGET ? 'friend' : 'real-actor' }, mutationHeaders);
    assert.equal(replacement.status, 201);
    assert.notEqual(replacement.body._id, removed);
    assert.equal((await loser.send()).status, 401);
});

test('self operations, missing targets, last-admin guard and unavailable inventory never write', async t => {
    let lockError;
    const f = fixture(t, { readLock: async () => { if (lockError) throw lockError; return null; } });
    const errors = {};
    installWrites(t, f, errors);
    const app = await wire(t, f.accounts);
    const remove = id => app.send('DELETE', `/${id}`, confirmation, mutationHeaders);
    assert.deepEqual((await remove(ACTOR)).body, { code: 'ownAccount' });
    assert.deepEqual((await app.send('POST', `/${ACTOR}/password`, confirmation, mutationHeaders)).body, { code: 'ownAccount' });
    assert.deepEqual((await remove('000000000000000000000003')).body, { code: 'targetMissing' });
    assert.deepEqual((await remove('not-an-id')).body, { code: 'invalidTarget' });
    errors.countValue = 1;
    assert.deepEqual((await remove(TARGET)).body, { code: 'lastAdmin' });
    delete errors.countValue;
    errors.count = new Error('private-count-detail');
    assert.deepEqual((await remove(TARGET)).body, { code: 'unavailable' });
    delete errors.count;
    errors.read = () => true;
    assert.deepEqual((await remove(TARGET)).body, { code: 'unavailable' });
    delete errors.read;
    lockError = new Error('private-lock-detail');
    assert.deepEqual((await remove(TARGET)).body, { code: 'unavailable' });
    assert.equal(f.writes.length, 0);
    assert.deepEqual(f.revoked, []);
    assert.doesNotMatch(f.audits.join('\n'), /private-(count|lock|failed-read)/);
});

test('active target operation blocks both mutations; name-pinned L2TP recovery blocks delete only', async t => {
    const lockToken = '00000000-0000-4000-8000-000000000001';
    const relay = '000000000000000000000003';
    const f = fixture(t, { readLock: async () => ({
        _id: 'apply', token: lockToken, allowStaleUnlock: false,
        installRecovery: { version: 2, phase: 'ready', actor: 'friend', nodeId: relay,
            ownerDigest: createHash('sha256').update(lockToken).digest('hex'), backupId: 'a'.repeat(32),
            seal: 'b'.repeat(64), stateHash: 'c'.repeat(64), copiesHash: 'd'.repeat(64),
            packagePreparation: null, prior: null },
    }) });
    installWrites(t, f);
    const app = await wire(t, f.accounts);
    const remove = () => app.send('DELETE', `/${TARGET}`, confirmation, mutationHeaders);
    const reset = () => app.send('POST', `/${TARGET}/password`, confirmation, mutationHeaders);
    const op = await f.admission.startPanelOperation({ sessionID: 'private-target-sid',
        session: { ...session(TARGET), adminUsername: 'friend' } }, 'update');
    for (const doWrite of [reset, remove]) {
        const result = await doWrite();
        assert.equal(result.status, 409);
        assert.deepEqual(result.body, { code: 'busy', blocker: { operation: 'update', href: '/panel/settings?tab=maintenance#updateCard' } });
    }
    op.finish();
    const pinned = await remove();
    assert.equal(pinned.status, 409);
    assert.deepEqual(pinned.body, { code: 'busy', blocker: { operation: 'l2tp-install-recovery', href: `/panel/l2tp#relay-${relay}` } });
    assert.equal(f.writes.length, 0);
    assert.deepEqual(f.revoked, []);
    assert.equal((await reset()).status, 200);
    assert.equal(f.writes.length, 1);
});

test('unknown creation reads the preallocated ID once, never a same-name substitute', async t => {
    const f = fixture(t);
    const errors = { create: new Error('private-insert-detail') };
    installWrites(t, f, errors);
    const app = await wire(t, f.accounts);
    const first = await app.send('POST', '', { ...confirmation, username: 'first' }, mutationHeaders);
    assert.equal(first.status, 201);
    assert.equal(String(f.reads.at(-1).filter._id), first.body._id);
    assert.equal(f.reads.at(-1).options.readConcern.level, 'majority');
    assert.equal(f.reads.at(-1).options.readPreference.mode, 'primary');
    errors.noCreate = true;
    const second = await app.send('POST', '', { ...confirmation, username: 'second' }, mutationHeaders);
    assert.equal(second.status, 503);
    assert.deepEqual(second.body, { code: 'outcomeUnknown' });
    assert.equal(f.writes.length, 2);
    assert.equal(String(f.reads.at(-1).filter._id), String(f.writes[1].docs[0]._id));
    assert.notEqual(String(f.reads.at(-1).filter._id), first.body._id);
    assert.doesNotMatch(f.audits.join('\n'), /private-insert-detail|first|second/);
});

test('a reset CAS miss preserves the competing version; lost delete ACK checks exact absence once', async t => {
    const f = fixture(t);
    const errors = { beforeUpdate: state => { state.get(TARGET).authVersion = 8; } };
    installWrites(t, f, errors);
    const app = await wire(t, f.accounts);
    const missed = await app.send('POST', `/${TARGET}/password`, confirmation, mutationHeaders);
    assert.equal(missed.status, 409);
    assert.deepEqual(missed.body, { code: 'targetChanged' });
    assert.equal(f.state.get(TARGET).authVersion, 8);
    assert.equal(f.state.get(TARGET).passwordHash, 'private-hash');
    assert.deepEqual(f.revoked, []);
    errors.delete = new Error('private-delete-detail');
    const deleted = await app.send('DELETE', `/${TARGET}`, confirmation, mutationHeaders);
    assert.equal(deleted.status, 200);
    assert.deepEqual(deleted.body, { ok: true, _id: TARGET });
    assert.equal(String(f.reads.at(-1).filter._id), TARGET);
    assert.equal(f.state.has(TARGET), false);
    assert.equal(f.writes.length, 2);
    assert.deepEqual(f.revoked, [{ id: TARGET, options: undefined }]);
});

test('an unrecognized insert acknowledgement still checks the exact preallocated ID', async t => {
    const f = fixture(t);
    installWrites(t, f, { malformedInsertAck: true });
    const app = await wire(t, f.accounts);
    const response = await app.send('POST', '', { ...confirmation, username: 'new-admin' }, mutationHeaders);
    assert.equal(response.status, 201);
    assert.equal(String(f.reads.at(-1).filter._id), response.body._id);
    assert.equal(f.writes.length, 1);
});

test('unreadable reset acknowledgement returns unknown without replaying the password change', async t => {
    const f = fixture(t);
    installWrites(t, f, { update: new Error('private-reset-detail'), read: ({ writes }) => writes.length > 0 });
    const app = await wire(t, f.accounts);
    const response = await app.send('POST', `/${TARGET}/password`, confirmation, mutationHeaders);
    assert.equal(response.status, 503);
    assert.deepEqual(response.body, { code: 'outcomeUnknown' });
    assert.equal(f.writes.length, 1);
    assert.equal(String(f.reads.at(-1).filter._id), TARGET);
    assert.equal(f.state.get(TARGET).authVersion, 1);
    assert.deepEqual(f.revoked, [{ id: TARGET, options: undefined }]);
    assert.doesNotMatch(f.audits.join('\n'), /private-reset-detail|private-failed-read/);
});

test('ordinary panel mounts administrator accounts behind login and completed onboarding', async t => {
    // Keep the real panel composition, but don't load deployment config or
    // open production logger transports from this disconnected fixture.
    function cacheModule(path, exports) {
        const original = require.cache[path];
        require.cache[path] = { id: path, filename: path, loaded: true, exports };
        t.after(() => { if (original) require.cache[path] = original; else delete require.cache[path]; });
    }
    cacheModule(require.resolve('../../../../config'), {
        PANEL_DOMAIN: 'fixture.invalid', BASE_URL: 'https://fixture.invalid',
        ENCRYPTION_KEY: 'synthetic-fixture-key-not-a-deployment-key', PANEL_IP_WHITELIST: '',
    });
    const noop = () => {};
    cacheModule(require.resolve('../../../utils/logger'), { info: noop, warn: noop, debug: noop, error: noop });
    const Settings = require('../../../models/settingsModel');
    const helpers = require('../helpers');
    const panelRouter = require('..');
    const sshPool = require('../../../services/sshPoolService');
    t.after(() => { helpers.invalidateOnboardingCache(); sshPool.closeAll(); });
    helpers.invalidateOnboardingCache();
    let completed = false;
    let actorReads = 0;
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed } }));
    const current = row(ACTOR, 'current-actor', { authVersion: 2 });
    mockCollection(t, 'findOne', async ({ _id }) => {
        assert.equal(String(_id), ACTOR);
        actorReads++;
        return current;
    });
    mockCollection(t, 'find', () => ({ toArray: async () => [current] }));
    const valid = { ...session(ACTOR, 2), adminUsername: current.username };
    const app = await wire(t, undefined, { initialSession: null, panelRouter });
    assert.equal((await app.send()).headers.location, '/panel/login');
    app.setSession(valid);
    assert.equal((await app.send()).headers.location, '/panel/wizard');
    assert.equal(actorReads, 0);
    completed = true;
    helpers.invalidateOnboardingCache();
    const listed = await app.send();
    assert.equal(listed.status, 200);
    assert.deepEqual(listed.body, { admins: [{ _id: ACTOR, username: current.username, self: true, twoFactorEnabled: false }] });
    assert.equal(actorReads, 1);
    app.setSession({ ...valid, authVersion: 1 });
    assert.equal((await app.send()).status, 401);
});

test('running rollback vetoes reset and delete, but allows account creation', async t => {
    const { claimPanelRollback } = require('../../../services/panelSessionRollback');
    const f = fixture(t);
    installWrites(t, f);
    const mark = await f.admission.withAdminBoundary(claimPanelRollback);
    t.after(mark.release);
    const app = await wire(t, f.accounts);
    const requests = [['POST', `/${TARGET}/password`], ['DELETE', `/${TARGET}`]];
    for (const [method, suffix] of requests) {
        const response = await app.send(method, suffix, confirmation, mutationHeaders);
        assert.equal(response.status, 409);
        assert.deepEqual(response.body, { code: 'rollbackRunning' });
    }
    assert.equal(f.writes.length, 0);
    assert.deepEqual(f.revoked, []);
    const created = await app.send('POST', '', { ...confirmation, username: 'new-admin' }, mutationHeaders);
    assert.equal(created.status, 201);
    assert.equal(f.writes.length, 1);
});

test('reset and delete prune the request store after acknowledged writes without changing their outcomes', async t => {
    const f = fixture(t);
    installWrites(t, f);
    const seen = [];
    const warnings = [];
    const logger = require('../../../utils/logger');
    t.mock.method(logger, 'warn', warning => warnings.push(warning));
    const store = {
        ids(cb) {
            assert.equal(f.held(), true);
            seen.push(f.state.get(TARGET)?.authVersion ?? null);
            cb(new Error('synthetic store diagnostic to suppress'));
        },
    };
    const app = await wire(t, f.accounts, { sessionStore: store });
    const reset = await app.send('POST', `/${TARGET}/password`, confirmation, mutationHeaders);
    const deleted = await app.send('DELETE', `/${TARGET}`, confirmation, mutationHeaders);
    for (const response of [reset, deleted]) {
        assert.equal(response.status, 200);
        assert.deepEqual(response.body, { ok: true, _id: TARGET });
    }
    assert.deepEqual(seen, [1, null]);
    assert.equal(warnings.length, 2);
    assert.ok(warnings.every(message => message === '[Panel auth] Revoked session cleanup could not be confirmed'));
});
