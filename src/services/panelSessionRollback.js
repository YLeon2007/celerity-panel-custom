'use strict';

const { performance } = require('node:perf_hooks');

const MAX_ATTEMPTS = 3;
const SWEEP_TIMEOUT_MS = 15_000;
const SESSION_PREFIX = 'sess:';
const malformedJson = new WeakSet();

// Same codec as the old RedisStore. Distinguish only a failure inside JSON.parse
// from an arbitrary store/transport error, and do not expose the invalid bytes.
const panelSessionSerializer = Object.freeze({
    stringify: JSON.stringify,
    parse(raw) {
        try { return JSON.parse(raw); }
        catch (error) {
            if (typeof raw !== 'string' || !(error instanceof SyntaxError)) throw error;
            const safe = new SyntaxError('Invalid panel session JSON');
            malformedJson.add(safe);
            throw safe;
        }
    },
});

const writeTails = new WeakMap();

// Shared by a sweep and the guarded set/touch write edge. No call back into
// this gate from store.get/store.destroy (including RedisStore.set expiry).
function serializePanelSessionWrite(store, callback) {
    const work = (writeTails.get(store) ?? Promise.resolve()).then(callback);
    const tail = work.then(() => {}, () => {});
    writeTails.set(store, tail);
    void tail.then(() => { if (writeTails.get(store) === tail) writeTails.delete(store); });
    return work;
}

const unconfirmed = () => Object.assign(new Error('Panel session cleanup could not be confirmed'), {
    code: 'PANEL_ROLLBACK_SESSION_CLEANUP_FAILED',
});

function callStore(store, method, ...args) {
    return new Promise((resolve, reject) => {
        const returned = store[method](...args, (error, value) => error ? reject(error) : resolve(value));
        // RedisStore methods return promises too, but only their callbacks
        // acknowledge completion; a rejected method must not go unhandled.
        if (returned?.then) Promise.resolve(returned).catch(reject);
    });
}

function makeBudget() {
    const controller = new AbortController();
    const { signal } = controller;
    const end = performance.now() + SWEEP_TIMEOUT_MS;
    const cancel = () => controller.abort(unconfirmed());
    const timer = setTimeout(cancel, SWEEP_TIMEOUT_MS);
    function check() {
        if (performance.now() >= end) cancel();
        signal.throwIfAborted();
    }
    // Race read-only work and the public sweep result; cancellation never
    // grants permission for a late read/collection to issue a DEL.
    async function observe(callback) {
        check();
        let abort;
        const stopped = new Promise((_, reject) => {
            abort = () => reject(signal.reason);
            signal.addEventListener('abort', abort, { once: true });
        });
        try {
            const result = await Promise.race([stopped, Promise.resolve().then(() => {
                check();
                return callback();
            })]);
            check();
            return result;
        } finally { signal.removeEventListener('abort', abort); }
    }
    return { signal, check, observe, close: () => clearTimeout(timer) };
}

async function getSession(store, sid, budget) {
    try { return await budget.observe(() => callStore(store, 'get', sid)); }
    catch (error) {
        if (malformedJson.has(error)) return undefined;
        throw error;
    }
}

function hasOldLoginFields(row) {
    if (!row || typeof row !== 'object') return false;
    if (Object.hasOwn(row, 'apiLogin2faPending')) return true;
    if (!Object.hasOwn(row, 'panelTotpPending')) return false;
    const pending = row.panelTotpPending;
    return !pending || typeof pending !== 'object' || Array.isArray(pending)
        || !['setup', 'settings'].includes(pending.type);
}

async function selected(row, rollback, budget) {
    if (!row || typeof row !== 'object') return false;
    if (!row.authenticated) return rollback && ['panelTotpPending', 'apiLogin2faPending'].some(key => Object.hasOwn(row, key));
    // OLD can see this continuation even on an otherwise current SID.
    if (rollback && hasOldLoginFields(row)) return true;
    // OLD accepts a truthy authenticated flag without checking identity.
    // Without the panel's username, we cannot selectively remove that row.
    if (typeof row.adminUsername !== 'string' || row.adminUsername.length === 0) {
        if (rollback) throw unconfirmed();
        return false;
    }
    const admin = await budget.observe(() => require('./panelAdminSessions').readCompatibleAdmin(row));
    return !admin;
}

async function collect(store, rollback, budget) {
    const ids = await budget.observe(() => callStore(store, 'ids'));
    if (!Array.isArray(ids)) throw unconfirmed();
    const removals = new Set();
    for (const sid of ids) {
        budget.check();
        if (typeof sid !== 'string') throw unconfirmed();
        if (await selected(await getSession(store, sid, budget), rollback, budget)) removals.add(sid);
    }
    return removals;
}

async function sweep(store, rollback, budget) {
    // The production adapter uses the stock RedisStore JSON codec; an
    // unknown codec could mask a session the old JSON reader would accept.
    const codec = store.serializer;
    if (codec !== undefined && codec !== panelSessionSerializer && codec !== JSON) throw unconfirmed();
    // Finish collection before making changes; a partial or unreadable scan
    // is not sufficient evidence. Verification is a separate read-only pass.
    const removals = await collect(store, rollback, budget);
    const checkAuthority = () => require('./panelAdminSessions').assertPanelAdminAuthorityAvailable();
    if (rollback) await budget.observe(checkAuthority);
    for (const sid of removals) {
        budget.check();
        // If the public deadline expires with an issued DEL still pending,
        // keep the borrowed store's write gate until its callback completes.
        // Otherwise a late DEL could remove a newly saved SID.
        await callStore(store, 'destroy', sid);
    }
    budget.check();
    if (rollback) {
        if ((await collect(store, true, budget)).size !== 0) throw unconfirmed();
        await budget.observe(checkAuthority);
    }
}

async function sweepWithOwnedRedis(rollback, budget) {
    budget.check();
    const Redis = require('ioredis');
    const RedisStore = require('connect-redis').default;
    const client = new Redis(process.env.REDIS_URL || 'redis://localhost:6379', {
        lazyConnect: true, enableOfflineQueue: false, retryStrategy: () => null, maxRetriesPerRequest: 0,
    });
    // The client may emit even when connect()/a command rejects. Never echo
    // the driver error or the deployment's Redis URL through this path.
    client.on('error', () => {});
    let closed = false;
    const close = () => {
        if (closed) return;
        closed = true;
        client.disconnect();
    };
    budget.signal.addEventListener('abort', close, { once: true });
    try {
        await budget.observe(() => client.connect());
        await sweep(new RedisStore({ client, prefix: SESSION_PREFIX, serializer: panelSessionSerializer }), rollback, budget);
    } finally {
        budget.signal.removeEventListener('abort', close);
        close();
    }
}

async function purgePanelSessions(store, { rollback = false } = {}) {
    const budget = makeBudget();
    async function run() {
        for (let attempt = 0; attempt < (rollback ? MAX_ATTEMPTS : 1); attempt++) {
            budget.check();
            try {
                if (store === undefined) await sweepWithOwnedRedis(rollback, budget);
                else await sweep(store, rollback, budget);
                budget.check();
                return;
            } catch { budget.check(); }
        }
        throw unconfirmed();
    }
    try {
        await budget.observe(() => store === undefined ? run() : serializePanelSessionWrite(store, run));
    } catch { throw unconfirmed(); }
    finally { budget.close(); }
}

async function pruneRevokedSessions(store) {
    try { await purgePanelSessions(store); }
    catch {
        try { require('../utils/logger').warn('[Panel auth] Revoked session cleanup could not be confirmed'); }
        catch { /* Advisory failures must not change the credential result. */ }
    }
}

class PanelRollbackRunningError extends Error {
    constructor() {
        super('Panel rollback is running or its outcome is unconfirmed');
        this.statusCode = 409;
        this.code = 'PANEL_ROLLBACK_RUNNING';
    }
}

let rollbackClaim;

// Both the read-and-refresh and the allocation are called within the existing
// admin boundary. The updater only installs an exact, operation-owned observer.
async function assertNoPanelRollback() {
    const current = rollbackClaim;
    if (current?.checkRunning) {
        try { if (await current.checkRunning() === false) current.release(); }
        catch { /* An unavailable observation is not proof of non-running. */ }
    }
    if (rollbackClaim) throw new PanelRollbackRunningError();
}

function claimPanelRollback() {
    if (rollbackClaim) throw new PanelRollbackRunningError();
    const claim = { release() { if (rollbackClaim === claim) rollbackClaim = undefined; } };
    rollbackClaim = claim;
    return Object.freeze({
        release: claim.release,
        follow(checkRunning) {
            if (rollbackClaim === claim && !claim.checkRunning && typeof checkRunning === 'function') {
                claim.checkRunning = checkRunning;
            }
        },
    });
}

module.exports = {
    purgePanelSessions, pruneRevokedSessions, serializePanelSessionWrite, panelSessionSerializer, hasOldLoginFields,
    assertNoPanelRollback, claimPanelRollback, PanelRollbackRunningError,
};
