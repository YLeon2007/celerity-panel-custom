'use strict';

const Admin = require('../models/adminModel');
const logger = require('../utils/logger');
const { isDeepStrictEqual } = require('node:util');

const idPattern = /^[a-f0-9]{24}(?![\s\S])/;
const validVersion = value => Number.isSafeInteger(value) && value >= 0;
const hasVersion = admin => !!admin && Object.hasOwn(admin, 'authVersion');
const versionOf = admin => hasVersion(admin) ? admin.authVersion : 0;
const normalizeId = id => typeof id === 'string' ? id : typeof id?.toHexString === 'function' ? id.toHexString() : undefined;

function binding(session) {
    if (session?.authenticated !== true || typeof session.adminId !== 'string' || !idPattern.test(session.adminId)
        || typeof session.adminUsername !== 'string' || !session.adminUsername || !validVersion(session.authVersion)) return null;
    return { id: session.adminId, username: session.adminUsername, version: session.authVersion };
}

function matchesAdmin(pin, admin) {
    return !!(pin && admin && normalizeId(admin._id) === pin.id && admin.username === pin.username && versionOf(admin) === pin.version);
}

function readById(id) {
    return Admin.findById(id).read('primary').readConcern('majority').setOptions({ timeoutMS: 4000 }).lean().exec();
}

// No cached grants; lean preserves the actual stored version/type, including absent legacy 0.
async function readAdmin(session) {
    const pin = binding(session);
    if (!pin) return null;
    const admin = await readById(pin.id);
    return matchesAdmin(pin, admin) ? admin : null;
}

function legacyUsername(session) {
    return session?.authenticated === true && typeof session.adminUsername === 'string' && session.adminUsername
        && !Object.hasOwn(session, 'adminId') && !hasVersion(session) ? session.adminUsername : null;
}

async function readLegacyAdmin(username) {
    const admin = await Admin.findOne({ username, authVersion: { $exists: false } })
        .collation({ locale: 'simple' }).read('primary').readConcern('majority').setOptions({ timeoutMS: 4000 }).lean().exec();
    const id = normalizeId(admin?._id);
    return admin?.username === username && !hasVersion(admin) && typeof id === 'string' && idPattern.test(id) ? admin : null;
}

// Read-only compatibility classifier for the store sweep. Mongo errors
// propagate so the caller cannot mistake them for revoked credentials.
async function readCompatibleAdmin(session) {
    if (sessionExpired(session)) return null;
    const username = legacyUsername(session);
    return username ? readLegacyAdmin(username) : readAdmin(session);
}

async function assertPanelAdminAuthorityAvailable() {
    await Admin.findOne({}).select('_id').read('primary').readConcern('majority')
        .setOptions({ timeoutMS: 4000 }).lean().exec();
}

const leases = new Map();

function openLease(pin, sid) {
    if (!pin || typeof sid !== 'string' || !sid) return null;
    const controller = new AbortController();
    const group = leases.get(pin.id) || new Set();
    const lease = {
        pin, sid, signal: controller.signal, admitted: false,
        close() {
            group.delete(lease);
            if (group.size === 0 && leases.get(pin.id) === group) leases.delete(pin.id);
            controller.abort();
        },
    };
    leases.set(pin.id, group);
    group.add(lease);
    return lease;
}

// Register before the read. A revocation arriving while a stale DB snapshot is
// in flight must invalidate the provisional lease before it can admit anything.
async function openAdminLease(session, sid, transportSignal) {
    if (transportSignal?.aborted || typeof sid !== 'string' || !sid || sessionExpired(session)) return null;
    const username = legacyUsername(session);
    const legacy = username ? await readLegacyAdmin(username) : null;
    if (transportSignal?.aborted) return null;
    const pin = legacy ? { id: normalizeId(legacy._id), username, version: 0 } : binding(session);
    const lease = openLease(pin, sid);
    if (!lease) return null;
    const disconnect = () => lease.close();
    if (transportSignal?.aborted) disconnect();
    else transportSignal?.addEventListener('abort', disconnect, { once: true });
    try {
        const admin = lease.signal.aborted ? null : await readById(pin.id);
        if (!lease.signal.aborted && !sessionExpired(session) && matchesAdmin(pin, admin) && (!legacy || !hasVersion(admin))) {
            // A legacy lease remains provisional until same-SID persistence.
            lease.admitted = !legacy;
            return lease;
        }
        lease.close();
        return null;
    } catch (error) {
        lease.close();
        throw error;
    } finally {
        transportSignal?.removeEventListener('abort', disconnect);
    }
}

function revokeAdmin(adminId, { keepSid, newVersion } = {}) {
    for (const lease of leases.get(normalizeId(adminId)) || []) {
        if (lease.sid === keepSid && lease.admitted && validVersion(newVersion)) lease.pin.version = newVersion;
        else lease.close();
    }
}

function revokeSid(adminId, sid) {
    for (const lease of leases.get(normalizeId(adminId)) || []) {
        if (lease.sid === sid) lease.close();
    }
}

async function validatePanelSession(req, res, next) {
    if (req.session?.authenticated) {
        let validated = false;
        try {
            const lease = await acquireResponseLease(req, res);
            validated = !!lease && !lease.signal.aborted && lease.pin.version === req.session.authVersion;
            lease?.close();
        } catch {
            logger.warn('[Panel auth] Admin session check unavailable');
        }
        if (!validated) {
            // Don't save/destroy this stale snapshot: another request might
            // already have saved the current version under this same SID.
            delete req.session;
            // These public entry points need a session for their own new proof.
            if (req.method === 'POST' && ['/panel/login', '/panel/setup', '/api/login'].includes(req.path.toLowerCase().replace(/\/$/, ''))) {
                req.sessionStore.generate(req);
            }
        }
    }
    return next();
}

function isUpdateSessionProbe(req) {
    return req.method === 'HEAD' && req.path.toLowerCase().replace(/\/$/, '') === '/panel/settings/update-status'
        && req.get('X-Panel-Update-Session') === '1';
}

function createUpdateSessionProbe(store, secret, redisReady) {
    const parseSignedCookie = require('cookie-parser')(secret);
    let ready = true;
    store.on('disconnect', () => { ready = false; });
    store.on('connect', () => { ready = true; });
    return (req, res) => {
        // Express-session would generate a new SID on a load miss. The probe
        // reads the same signed cookie without generation or TTL refresh.
        const finish = status => res.set('Cache-Control', 'private, no-store').status(status).end();
        if (!ready || !redisReady()) return finish(503);
        parseSignedCookie(req, res, async error => {
            if (error) return finish(503);
            const sid = req.signedCookies?.['connect.sid'];
            if (typeof sid !== 'string' || !sid) return finish(401);
            try {
                const session = await getStoredSession(store, sid);
                const lease = await acquireResponseLease({ session, sessionID: sid, sessionStore: store }, res);
                lease?.close();
                return finish(lease ? 204 : 401);
            } catch {
                return finish(503);
            }
        });
    };
}

function proofFor(admin) {
    const id = normalizeId(admin?._id);
    const version = versionOf(admin);
    if (typeof id !== 'string' || !idPattern.test(id) || typeof admin?.username !== 'string' || !admin.username || !validVersion(version)) return null;
    const factor = admin.twoFactor;
    const enabled = factor?.enabled;
    const secret = factor?.secretEncrypted ?? null;
    const enabledAt = factor?.enabledAt == null ? null : new Date(factor.enabledAt).getTime();
    if ((enabled !== undefined && typeof enabled !== 'boolean') || (secret !== null && typeof secret !== 'string')
        || (enabledAt !== null && !Number.isFinite(enabledAt))) return null;
    return {
        adminId: id, authVersion: version, username: admin.username,
        factorEnabled: enabled === true, secretEncrypted: secret, factorEnabledAt: enabledAt,
    };
}

function proofBinding(proof) {
    return binding({ authenticated: true, adminId: proof?.adminId, authVersion: proof?.authVersion, adminUsername: proof?.username });
}

function matchesProof(admin, proof) {
    if (!matchesAdmin(proofBinding(proof), admin)) return false;
    const actual = proofFor(admin);
    return !!actual && actual.factorEnabled === proof.factorEnabled && actual.secretEncrypted === proof.secretEncrypted && actual.factorEnabledAt === proof.factorEnabledAt;
}

async function readLoginProof(proof, { passwordHash } = {}) {
    if (!proofBinding(proof)) return null;
    const admin = await readById(proof.adminId);
    return matchesProof(admin, proof) && (passwordHash === undefined || passwordHash === admin.passwordHash) ? admin : null;
}

function regenerate(req) {
    const sid = req.sessionID;
    const id = req.session?.adminId;
    const regenerateSession = () => new Promise((resolve, reject) => req.session.regenerate(error => {
        revokeSid(id, sid);
        if (error) {
            delete req.session;
            reject(new Error('Panel session regeneration unavailable'));
        } else resolve();
    }));
    return withGuardedStore(req.sessionStore, regenerateSession);
}

function save(req) {
    return new Promise((resolve, reject) => req.session.save(error => error ? reject(error) : resolve()));
}

function getStoredSession(store, sid) {
    return new Promise((resolve, reject) => {
        const returned = store.get(sid, (error, value) => error ? reject(error) : resolve(value));
        if (returned?.then) Promise.resolve(returned).catch(reject);
    }).catch(() => { throw new Error('Panel session store read unavailable'); });
}

const rollback = () => require('./panelSessionRollback');
const serializeWrite = (store, work) => rollback().serializePanelSessionWrite(store, work);
const rawStoreWrites = new WeakMap();
const newAuthority = new WeakSet();
const pendingKeys = ['panelTotpPending', 'apiLogin2faPending'];

function sessionExpired(session) {
    const expires = session?.cookie?.expires;
    return expires != null && !(new Date(expires).getTime() > Date.now());
}

function writeStoredSession(write, sid, session) {
    return new Promise((resolve, reject) => {
        const returned = write(sid, session, error => error ? reject(error) : resolve());
        if (returned?.then) Promise.resolve(returned).catch(reject);
    }).catch(() => { throw new Error('Panel session store write unavailable'); });
}

function sameAdmin(pin, session) {
    const current = binding(session);
    return current?.id === pin.id && current.username === pin.username;
}

async function verifyPanelWrite(store, sid, session, fresh) {
    const pending = pendingKeys.filter(key => Object.hasOwn(session, key)
        && !(key === 'panelTotpPending' && ['setup', 'settings'].includes(session[key]?.type)));
    if (session.authenticated !== undefined || Object.hasOwn(session, 'adminId') || hasVersion(session) || Object.hasOwn(session, 'adminUsername')) {
        const pin = binding(session);
        if (!pin || pending.length) return false;
        const current = await getStoredSession(store, sid);
        if (current ? sessionExpired(current) || !sameAdmin(pin, current) : !fresh) return false;
        return !!await readAdmin(session);
    }
    if (!pending.length) return true;
    if (pending.length !== 1) return false;
    const [key] = pending;
    const proof = session[key];
    const age = Date.now() - proof?.createdAt;
    if ((key === 'panelTotpPending' && proof?.type !== 'login') || typeof proof?.createdAt !== 'number'
        || !(age >= 0 && age < 10 * 60 * 1000) || proof.factorEnabled !== true || !proof.secretEncrypted) return false;
    const current = await getStoredSession(store, sid);
    if (current ? sessionExpired(current) || !isDeepStrictEqual(current[key], proof) : !fresh) return false;
    return !!await readLoginProof(proof);
}

function guardPanelSessionWrites(store) {
    if (rawStoreWrites.has(store)) return;
    const write = store.set.bind(store);
    rawStoreWrites.set(store, write);
    store.set = (sid, session, callback = () => {}) => {
        // Validate the exact payload to be persisted, not a session object
        // which another continuation may modify across awaits.
        let snapshot;
        try { snapshot = JSON.parse(JSON.stringify(session)); }
        catch { return callback(new Error('Invalid panel session snapshot')); }
        return serializeWrite(store, async () => {
            try {
                if (!await verifyPanelWrite(store, sid, snapshot, newAuthority.has(session))) throw new Error('Panel session write refused');
                await writeStoredSession(write, sid, snapshot);
            } finally { newAuthority.delete(session); }
        }).then(() => callback(), error => callback(error));
    };
}

function withGuardedStore(store, work) {
    return rawStoreWrites.has(store) ? serializeWrite(store, work) : work();
}

function destroyPanelSession(req, callback) {
    const session = req.session;
    revokeSid(session.adminId, req.sessionID);
    const destroy = () => new Promise((resolve, reject) => session.destroy(error => error ? reject(error) : resolve()));
    return withGuardedStore(req.sessionStore, destroy).then(() => callback(), () => callback(new Error('Panel session destroy unavailable')));
}

async function acquireRequestLease(req, transportSignal) {
    const { session, sessionStore: store, sessionID: sid } = req;
    const lease = await openAdminLease(session, sid, transportSignal);
    if (!lease || lease.admitted) return lease;
    const { pin } = lease;
    const live = () => !transportSignal?.aborted && !lease.signal.aborted && req.session === session && req.sessionID === sid;
    try {
        if (!store || !live()) return null;
        const adopted = await serializeWrite(store, async () => {
            if (!live()) return false;
            const current = await getStoredSession(store, sid);
            if (!current || sessionExpired(current)) return false;
            const stillLegacy = legacyUsername(current) === pin.username;
            if (!stillLegacy && (!sameAdmin(pin, current) || current.authVersion !== pin.version)) return false;
            if (current.panelTotpPending?.type === 'login' || current.apiLogin2faPending) return false;
            // Check again at the write edge: neither a synthesized 0 nor a
            // late read of an explicitly versioned row proves legacy identity.
            const admin = await readById(pin.id);
            if (!live() || sessionExpired(current) || !matchesAdmin(pin, admin) || hasVersion(admin)) return false;
            if (stillLegacy) {
                const write = rawStoreWrites.get(store) || store.set.bind(store);
                await writeStoredSession(write, sid, { ...current, adminId: pin.id, authVersion: pin.version });
                const persisted = await getStoredSession(store, sid);
                if (sessionExpired(current) || sessionExpired(persisted)) return false;
                if (!sameAdmin(pin, persisted) || persisted.authVersion !== pin.version) throw new Error('Panel session save unconfirmed');
            }
            return live();
        });
        if (!adopted || !live()) return null;
        Object.assign(session, { adminId: pin.id, authVersion: pin.version });
        lease.admitted = true;
        return lease;
    } finally {
        if (!lease.admitted) lease.close();
    }
}

async function activate(req, admin) {
    const proof = proofFor(admin);
    if (!proof) throw new Error('Invalid administrator identity');
    const lang = req.session?.language;
    await Admin.recordSuccessfulLoginById(proof.adminId);
    await regenerate(req);
    if (lang) req.session.language = lang;
    Object.assign(req.session, { authenticated: true, adminId: proof.adminId, adminUsername: proof.username, authVersion: proof.authVersion });
    newAuthority.add(req.session);
    try { await save(req); }
    catch (error) { delete req.session; throw error; }
}

// Lazy import: the operation coordinator itself reads admin session identity.
const boundary = fn => require('./panelAdminAdmission').withAdminBoundary(fn);

function completeLogin(req, proof, options) {
    return boundary(async () => {
        if (proof?.createdAt !== undefined) {
            const age = Date.now() - proof.createdAt;
            if (!Number.isFinite(age) || age < 0 || age >= 10 * 60 * 1000) return false;
        }
        const admin = await readLoginProof(proof, options);
        if (!admin) return false;
        await activate(req, admin);
        return true;
    });
}

function beginTotpLogin(req, key, pending, passwordHash) {
    return boundary(async () => {
        if (!pending.factorEnabled || !pending.secretEncrypted || !await readLoginProof(pending, { passwordHash })) return false;
        // Only the fresh password step may create a pending SID. A loaded
        // snapshot must never recreate a proof after consumption or a sweep.
        const lang = req.session.language;
        await regenerate(req);
        if (lang) req.session.language = lang;
        req.session[key] = pending;
        newAuthority.add(req.session);
        try { await save(req); }
        catch (error) { delete req.session; throw error; }
        return true;
    });
}

let bootstrapUnknown = false;
function bootstrap(req, username, passwordHash, options) {
    return boundary(async () => {
        if (await Admin.hasAdmin()) return false;
        if (bootstrapUnknown) throw new Error('Previous administrator setup outcome is unknown');
        const id = new Admin.base.Types.ObjectId();
        let admin;
        try {
            admin = await Admin.createAdminWithHash(username, passwordHash, { ...options, _id: id });
        } catch (error) {
            // Never repeat an uncertain create or try a competing name.
            bootstrapUnknown = true;
            const found = await readById(id);
            if (!found || found.username !== username || found.passwordHash !== passwordHash
                || (found.twoFactor?.enabled === true) !== (options?.twoFactor?.enabled === true)
                || (found.twoFactor?.secretEncrypted ?? null) !== (options?.twoFactor?.secretEncrypted ?? null)) throw error;
            admin = found;
        }
        await activate(req, admin);
        return true;
    });
}

function ownProofMatches(session, proof) {
    const pin = binding(session);
    return !!(pin && pin.id === proof?.adminId && pin.username === proof.username && pin.version === proof.authVersion);
}

function credentialFilter(admin) {
    const exact = value => value === undefined ? { $exists: false }
        : value === null ? { $eq: null, $exists: true } : value;
    return {
        _id: admin._id, username: admin.username, passwordHash: admin.passwordHash,
        authVersion: exact(admin.authVersion),
        'twoFactor.enabled': exact(admin.twoFactor?.enabled),
        'twoFactor.secretEncrypted': exact(admin.twoFactor?.secretEncrypted),
        'twoFactor.enabledAt': exact(admin.twoFactor?.enabledAt),
    };
}

async function readOwnProof(req, proof) {
    if (!ownProofMatches(req.session, proof) || typeof proof.passwordHash !== 'string') return null;
    return readLoginProof(proof, { passwordHash: proof.passwordHash });
}

function changeOwnPassword(req, proof, passwordHash, { confirmedTotp = false } = {}) {
    return boundary(async () => {
        const admin = await readOwnProof(req, proof);
        if (!admin || proof.factorEnabled !== confirmedTotp || !validVersion(proof.authVersion + 1)) return false;
        await rollback().assertNoPanelRollback();
        const id = proof.adminId, sid = req.sessionID, newVersion = proof.authVersion + 1;
        let applied;
        try {
            const result = await Admin.updateOne(credentialFilter(admin), { $set: { passwordHash, authVersion: newVersion } },
                { writeConcern: { w: 'majority' }, timeoutMS: 4000, runValidators: true });
            applied = result.acknowledged && result.modifiedCount === 1;
            if (result.acknowledged && result.matchedCount === 0) return false;
        } catch { /* A write error is not proof the write didn't land. */ }
        if (!applied) {
            try {
                const found = await readById(id);
                applied = found?.passwordHash === passwordHash && matchesProof(found, { ...proof, authVersion: newVersion });
            } finally {
                if (!applied) revokeAdmin(id);
            }
            if (!applied) throw new Error('Password change outcome could not be confirmed');
        }
        revokeAdmin(id, { keepSid: sid, newVersion });
        try {
            req.session.authVersion = newVersion;
            delete req.session.panelTotpPending;
            delete req.session.apiLogin2faPending;
            await save(req);
            const persisted = await getStoredSession(req.sessionStore, sid);
            if (req.sessionID !== sid || !ownProofMatches(persisted, { ...proof, authVersion: newVersion })) throw new Error('Session save could not be confirmed');
        } catch (error) {
            revokeSid(id, sid);
            delete req.session; // No implicit retry/late response save.
            throw error;
        } finally {
            await rollback().pruneRevokedSessions(req.sessionStore);
        }
        return true;
    });
}

function changeOwnFactor(req, proof, twoFactor) {
    return boundary(async () => {
        const admin = await readOwnProof(req, proof);
        if (!admin) return false;
        const result = await Admin.updateOne(credentialFilter(admin), { $set: { twoFactor } },
            { writeConcern: { w: 'majority' }, timeoutMS: 4000, runValidators: true });
        return result.acknowledged && result.matchedCount === 1;
    });
}

// Bind stream cleanup to the authenticated lease and to the transport close.
// Revocation never invokes an operation's cancellation or lock release.
function closeWithLease(res, lease, dispose) {
    let live = true;
    const cleanup = () => {
        if (!live) return;
        live = false;
        res.off('close', release);
        lease.signal.removeEventListener('abort', revoked);
        dispose();
    };
    const release = () => { cleanup(); lease.close(); };
    const revoked = () => {
        cleanup();
        if (res.writableNeedDrain) res.destroy();
        else res.end();
    };
    res.once('close', release);
    lease.signal.addEventListener('abort', revoked, { once: true });
    return release;
}

async function acquireResponseLease(req, res) {
    if (res.destroyed) return null;
    const transport = new AbortController();
    const closed = () => transport.abort();
    res.once('close', closed);
    try {
        const lease = await acquireRequestLease(req, transport.signal);
        if (!lease || res.destroyed || lease.signal.aborted) { lease?.close(); return null; }
        return lease;
    } finally { res.off('close', closed); }
}

module.exports = { binding, readAdmin, readCompatibleAdmin, assertPanelAdminAuthorityAvailable,
    validatePanelSession, isUpdateSessionProbe, createUpdateSessionProbe,
    guardPanelSessionWrites, destroyPanelSession, revokeAdmin, revokeSid, acquireRequestLease, acquireResponseLease, closeWithLease,
    proofFor, proofBinding, ownProofMatches, readOwnProof, completeLogin, beginTotpLogin, bootstrap,
    changeOwnPassword, changeOwnFactor, getStoredSession };
