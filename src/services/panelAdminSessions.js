'use strict';

const Admin = require('../models/adminModel');
const logger = require('../utils/logger');
const { isDeepStrictEqual } = require('node:util');
const { buildSessionCookieOptions } = require('../utils/sessionCookie');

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

// The recovery directory crosses session boundaries. Recheck the live SID
// and administrator without adopting, extending or saving the snapshot.
function openPanelRecoverySession(req, checkAdmin=async()=>!!await readAdmin(req.session)) {
    const {session,sessionID:sid,sessionStore:store}=req;
    const pin=binding(session);
    const sameSession=()=>!!pin&&!!store&&!req.apiKey&&typeof sid==='string'&&!!sid&&!closedSids.has(sid)&&
        req.session===session&&req.sessionID===sid&&!sessionExpired(session)&&isDeepStrictEqual(binding(session),pin);
    if(!sameSession())return null;
    // Register before the first read, and do not let a version update of a
    // retained SID authorize the old request at the synchronous stdin edge.
    const lease=openLease({...pin},sid);
    if(!lease)return null;
    const current=()=>!lease.signal.aborted&&lease.pin.version===pin.version&&sameSession();
    const live=stored=>current()&&isDeepStrictEqual(binding(stored),pin)&&!sessionExpired(stored);
    return {current,close:()=>lease.close(),async verify(){
        if(!current()||!live(await getStoredSession(store,sid))||await checkAdmin(req)!==true)return false;
        return live(await getStoredSession(store,sid));
    }};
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
const closedSids = new Set();
const sessionCookieLifetimeMs = buildSessionCookieOptions({}).maxAge;

function closeSid(sid) {
    if (typeof sid !== 'string' || !sid) return;
    // Middleware may already have loaded the SID for another request even
    // when that request has not registered a provisional lease yet.
    if (!closedSids.has(sid)) {
        closedSids.add(sid);
        setTimeout(() => closedSids.delete(sid), sessionCookieLifetimeMs).unref();
    }
    for (const group of leases.values()) {
        for (const lease of group) if (lease.sid === sid) lease.close();
    }
}

function openLease(pin, sid) {
    if (!pin || closedSids.has(sid)) return null;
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
    const live = () => !transportSignal?.aborted && !closedSids.has(sid) && !sessionExpired(session);
    if (typeof sid !== 'string' || !sid || !live()) return null;
    const username = legacyUsername(session);
    const legacy = username ? await readLegacyAdmin(username) : null;
    if (!live()) return null;
    const pin = legacy ? { id: normalizeId(legacy._id), username, version: 0 } : binding(session);
    const lease = openLease(pin, sid);
    if (!lease) return null;
    const disconnect = () => lease.close();
    if (transportSignal?.aborted) disconnect();
    else transportSignal?.addEventListener('abort', disconnect, { once: true });
    try {
        const admin = lease.signal.aborted ? null : await readById(pin.id);
        if (live() && !lease.signal.aborted && matchesAdmin(pin, admin) && (!legacy || !hasVersion(admin))) {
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

function regenerate(req, challenge) {
    const sid = req.sessionID;
    const id = req.session?.adminId;
    const regenerateSession = () => new Promise((resolve, reject) => req.session.regenerate(error => {
        revokeSid(id, sid);
        if (error) {
            delete req.session;
            reject(new Error('Panel session regeneration unavailable'));
        } else if (closedSids.has(sid)) {
            delete req.session;
            resolve(false);
        } else resolve(true);
    }));
    return withGuardedStore(req.sessionStore, async () => {
        if (closedSids.has(sid)) return false;
        if (challenge) {
            const { surface, proof } = challenge;
            const current = await getStoredSession(req.sessionStore, sid);
            if (closedSids.has(sid) || !isDeepStrictEqual(getLoginChallenge(current, surface), proof)) return false;
        }
        return regenerateSession();
    });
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
const loadedSids = new WeakMap();
const newAuthority = new WeakSet();
// Neither field is interpreted by the predecessor's login endpoints.
const challengeKeys = Object.freeze({ panel: 'panelLoginChallenge', api: 'apiLoginChallenge' });
const pendingKeys = Object.values(challengeKeys);
const hasOldLoginFields = row => rollback().hasOldLoginFields(row);
const isRecord = row => !!row && typeof row === 'object' && !Array.isArray(row);
const hasAdminFields = row => ['authenticated', 'adminId', 'authVersion', 'adminUsername'].some(key => Object.hasOwn(row, key));
const presentChallenges = row => pendingKeys.filter(key => Object.hasOwn(row, key));

function validLoginChallenge(proof, key) {
    if (!isRecord(proof) || typeof proof.createdAt !== 'number') return false;
    const age = Date.now() - proof.createdAt;
    return (key !== challengeKeys.panel || proof.type === 'login') && age >= 0 && age < 10 * 60 * 1000
        && proof.factorEnabled === true && typeof proof.secretEncrypted === 'string' && !!proof.secretEncrypted && !!proofBinding(proof);
}

function getLoginChallenge(session, surface) {
    const key = challengeKeys[surface];
    if (!isRecord(session) || !pendingKeys.includes(key) || sessionExpired(session)
        || hasAdminFields(session) || Object.hasOwn(session, 'panelTotpPending') || hasOldLoginFields(session)
        || presentChallenges(session).length !== 1 || !Object.hasOwn(session, key) || !validLoginChallenge(session[key], key)) return null;
    return session[key];
}

function clearLoginChallenge(req, surface) {
    if (req.session && Object.hasOwn(challengeKeys, surface)) delete req.session[challengeKeys[surface]];
}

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

async function verifyPanelWrite(store, sid, session, { fresh, touch }) {
    const current = await getStoredSession(store, sid);
    const live = () => !closedSids.has(sid) && !sessionExpired(session) && !sessionExpired(current);
    if (!live() || (current != null && (!isRecord(current) || hasOldLoginFields(current)))) return false;
    if (touch && !current) return false;
    const pending = presentChallenges(session);
    if (hasAdminFields(session)) {
        const pin = binding(session);
        if (!pin || pending.length) return false;
        if (current ? !sameAdmin(pin, current) || presentChallenges(current).length || (touch && current.authVersion !== pin.version) : !fresh) return false;
        return !!await readAdmin(session) && live();
    }
    if (current && hasAdminFields(current)) return false;
    if (!pending.length) return !touch || !presentChallenges(current).length;
    if (pending.length !== 1 || Object.hasOwn(session, 'panelTotpPending')) return false;
    const [key] = pending;
    const proof = session[key];
    if (!validLoginChallenge(proof, key)) return false;
    if (current ? presentChallenges(current).length !== 1 || Object.hasOwn(current, 'panelTotpPending')
        || !isDeepStrictEqual(current[key], proof) : !fresh) return false;
    return !!await readLoginProof(proof) && live() && validLoginChallenge(proof, key);
}

function guardPanelSessionWrites(store) {
    if (rawStoreWrites.has(store)) return;
    const write = store.set.bind(store);
    rawStoreWrites.set(store, write);
    if (typeof store.createSession === 'function') {
        const inflate = store.createSession.bind(store);
        store.createSession = (req, value) => {
            const session = inflate(req, value);
            loadedSids.set(req, req.sessionID);
            return session;
        };
    }
    const guard = (raw, touch = false) => (sid, session, callback = () => {}) => {
        // Validate the exact payload to be persisted, not a session object
        // which another continuation may modify across awaits.
        const refused = () => new Error('Panel session write refused');
        let snapshot, valid = false;
        try {
            if (isRecord(session) && !hasOldLoginFields(session)) {
                snapshot = JSON.parse(JSON.stringify(session));
                valid = isRecord(snapshot) && !hasOldLoginFields(snapshot)
                    && presentChallenges(session).every(key => Object.hasOwn(snapshot, key));
            }
        }
        catch { return callback(new Error('Invalid panel session snapshot')); }
        if (!valid) return callback(touch ? undefined : refused());
        return serializeWrite(store, async () => {
            try {
                if (closedSids.has(sid) || !await verifyPanelWrite(store, sid, snapshot, { fresh: !touch && newAuthority.has(session), touch })
                    || closedSids.has(sid)) {
                    if (touch) return; // Do not refresh TTL on a refused snapshot.
                    throw refused();
                }
                await writeStoredSession(raw, sid, snapshot);
            } finally { if (!touch) newAuthority.delete(session); }
        }).then(() => callback(), error => callback(error));
    };
    store.set = guard(write);
    if (typeof store.touch === 'function') store.touch = guard(store.touch.bind(store), true);
}

function withGuardedStore(store, work) {
    return rawStoreWrites.has(store) ? serializeWrite(store, work) : work();
}

function destroyPanelSession(req, callback) {
    const { session, sessionID: sid, sessionStore: store } = req;
    const loaded = typeof sid === 'string' && loadedSids.get(req) === sid;
    if (!loaded && !session) return callback();
    // Don't accumulate tombstones for newly generated, unsaved anonymous SIDs.
    if (loaded || session?.authenticated) closeSid(sid);
    const destroy = () => new Promise((resolve, reject) => {
        const done = error => error ? reject(error) : resolve();
        if (session) session.destroy(done);
        else store.destroy(sid, done); // The authority middleware dropped the local snapshot.
    });
    return withGuardedStore(req.sessionStore, destroy).then(() => callback(), () => callback(new Error('Panel session destroy unavailable')));
}

async function acquireRequestLease(req, transportSignal) {
    const { session, sessionStore: store, sessionID: sid } = req;
    const lease = await openAdminLease(session, sid, transportSignal);
    if (lease && (closedSids.has(sid) || lease.signal.aborted || transportSignal?.aborted)) {
        lease.close();
        return null;
    }
    if (!lease || lease.admitted) return lease;
    const { pin } = lease;
    const live = () => !transportSignal?.aborted && !lease.signal.aborted && !closedSids.has(sid) && req.session === session && req.sessionID === sid;
    try {
        if (!store || !live()) return null;
        const adopted = await serializeWrite(store, async () => {
            if (!live()) return false;
            const current = await getStoredSession(store, sid);
            if (!current || sessionExpired(current)) return false;
            const stillLegacy = legacyUsername(current) === pin.username;
            if (!stillLegacy && (!sameAdmin(pin, current) || current.authVersion !== pin.version)) return false;
            if (hasOldLoginFields(current) || presentChallenges(current).length) return false;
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

async function activate(req, admin, challenge) {
    const proof = proofFor(admin);
    if (!proof) throw new Error('Invalid administrator identity');
    const lang = req.session?.language;
    if (!await regenerate(req, challenge)) return false;
    await Admin.recordSuccessfulLoginById(proof.adminId);
    if (lang) req.session.language = lang;
    Object.assign(req.session, { authenticated: true, adminId: proof.adminId, adminUsername: proof.username, authVersion: proof.authVersion });
    newAuthority.add(req.session);
    try { await save(req); }
    catch (error) { delete req.session; throw error; }
    return true;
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
        return activate(req, admin, options?.surface ? { surface: options.surface, proof } : undefined);
    });
}

function beginTotpLogin(req, surface, pending, passwordHash) {
    return boundary(async () => {
        const key = challengeKeys[surface];
        if (!pendingKeys.includes(key) || !validLoginChallenge(pending, key) || !await readLoginProof(pending, { passwordHash })) return false;
        // Only the fresh password step may create a pending SID. A loaded
        // snapshot must never recreate a proof after consumption or a sweep.
        const lang = req.session.language;
        if (!await regenerate(req)) return false;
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
        if (!await activate(req, admin)) throw new Error('Administrator session is no longer available');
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
            for (const key of pendingKeys) delete req.session[key];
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

module.exports = { binding, readAdmin, openPanelRecoverySession, readCompatibleAdmin, assertPanelAdminAuthorityAvailable,
    validatePanelSession, isUpdateSessionProbe, createUpdateSessionProbe,
    guardPanelSessionWrites, destroyPanelSession, revokeAdmin, revokeSid, acquireRequestLease, acquireResponseLease, closeWithLease,
    proofFor, proofBinding, ownProofMatches, readOwnProof, completeLogin, beginTotpLogin, getLoginChallenge, clearLoginChallenge, bootstrap,
    changeOwnPassword, changeOwnFactor, getStoredSession };
