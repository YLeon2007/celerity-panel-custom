'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { createHash } = require('node:crypto');

const l2tp = '/panel/l2tp';
const network = '/panel/network';
const settings = '/panel/settings';
const maintenance = `${settings}?tab=maintenance`;
const wizard = '/panel/wizard';
const nodeIdSyntax = /^[a-f0-9]{24}(?![\s\S])/;
const generationSyntax = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/;
const backupIdSyntax = /^[a-f0-9]{32}(?![\s\S])/;
const digestSyntax = /^[a-f0-9]{64}(?![\s\S])/;
const valid = (pattern, value) => typeof value === 'string' && pattern.test(value);
const relayHref = id => valid(nodeIdSyntax, id) ? `${l2tp}#relay-${id}` : l2tp;
const operations = new Map(Object.entries({
    'rebuild-apply': network, 'rebuild-delete': network, 'rebuild-resolve': network, 'rebuild-ordinary-recovery': network,
    'rebuild-delete-recovery': network,
    'rebuild-unreachable-confirm': network, 'rebuild-cutover-release': network, 'rebuild-snapshot': network,
    'rebuild-reserve-draft': network, 'rebuild-chain-draft': network, 'rebuild-portal-publication': network, 'rebuild-link-draft': network,
    'l2tp-admission': relayHref, 'l2tp-install': relayHref, 'l2tp-remove': relayHref, 'l2tp-retire': relayHref,
    'l2tp-recover': relayHref, 'l2tp-install-recovery': relayHref, 'l2tp-main-reattest': relayHref, 'l2tp-accounts': l2tp,
    'node-binary-update': '/panel/broadcast-terminal', 'update': `${maintenance}#updateCard`, 'update-check': `${maintenance}#updateCard`,
    'node-setup': nodeHref, 'node-delete': nodeHref,
    'wizard-setup': task => valid(generationSyntax, task) ? `${wizard}/progress/${task}` : wizard,
    'migration-import': `${settings}?tab=migration`, backup: `${settings}?tab=backup`, restore: `${settings}?tab=backup`,
    'reset-traffic': maintenance, 'reset-stats': maintenance, 'flush-cache': maintenance,
    'bulk-delete-users': '/panel/users', 'purge-access-logs': '/panel/access-logs',
}));

function nodeHref(id) {
    return valid(nodeIdSyntax, id) ? `/panel/nodes/${id}` : '/panel/nodes';
}

const admissionFailures = new WeakMap();
function sessionFailure(status) {
    const code = status === 401 ? 'PANEL_SESSION_REQUIRED' : 'PANEL_SESSION_UNAVAILABLE';
    const error = Object.assign(new Error(code), { code, statusCode: status });
    admissionFailures.set(error, status);
    return error;
}
const adminAdmissionStatus = error => admissionFailures.get(error);

// Use the native collection without creating a new model or buffering a read
// on a lost connection. This is also the singleton read by Install Recover.
function readInstallLock() {
    const connection = require('mongoose').connection;
    if (connection.readyState !== 1 || !connection.db) throw new Error('Rebuild lock inventory unavailable');
    return connection.db.collection('c3_rebuild_locks').findOne({ _id: 'apply' }, {
        readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000,
        projection: { _id: 1, token: 1, allowStaleUnlock: 1, cutover: 1, installRecoveryClaim: 1,
            'installRecovery.version': 1, 'installRecovery.phase': 1, 'installRecovery.actor': 1,
            'installRecovery.nodeId': 1, 'installRecovery.ownerDigest': 1, 'installRecovery.backupId': 1,
            'installRecovery.seal': 1, 'installRecovery.stateHash': 1, 'installRecovery.copiesHash': 1,
            'installRecovery.packagePreparation': 1, 'installRecovery.prior': 1 },
    });
}

function installRecoveryRelay(row, username) {
    if (row === null) return;
    if (row?._id !== 'apply') throw new Error('Rebuild lock inventory unavailable');
    const receipt = row.installRecovery;
    // Match the stock readInstallRecovery admission (other than its local
    // active set, covered by the operation's own admission). An active claim
    // left on disk after an uncertain settlement isn't a retryable claim.
    if (row.allowStaleUnlock !== false || !valid(generationSyntax, row.token) || Object.hasOwn(row, 'cutover')
        || !receipt || Object.getPrototypeOf(receipt) !== Object.prototype
        || ![1, 2].includes(receipt.version) || receipt.phase !== 'ready' || receipt.actor !== username
        || !valid(nodeIdSyntax, receipt.nodeId) || !valid(backupIdSyntax, receipt.backupId)
        || receipt.ownerDigest !== createHash('sha256').update(row.token).digest('hex')) return;
    // Refuse to treat a malformed receipt as a permanent account veto. This
    // only recognizes the stock shape; Recover still verifies all live proof.
    if (![receipt.seal, receipt.stateHash, receipt.copiesHash].every(value => valid(digestSyntax, value))
        || (receipt.packagePreparation !== null && !valid(digestSyntax, receipt.packagePreparation))
        || (receipt.prior !== null && (!(receipt.prior instanceof require('mongoose').mongo.BSON.Binary)
            || receipt.prior.length() > 64 * 1024))) return;
    if (Object.hasOwn(row, 'installRecoveryClaim')) {
        const claim = row.installRecoveryClaim;
        if (!claim || Object.getPrototypeOf(claim) !== Object.prototype || Object.keys(claim).length !== 2
            || claim.phase !== 'retryable' || !valid(generationSyntax, claim.id)) return;
    }
    return receipt.nodeId;
}

function createAdminAdmission({ readAdmin = session => require('./panelAdminSessions').readAdmin(session), readLock = readInstallLock } = {}) {
    const boundary = new AsyncLocalStorage();
    const active = new Set();
    let queue = Promise.resolve();

    async function withAdminBoundary(fn) {
        if (boundary.getStore()?.active) throw new Error('Admin boundary is non-reentrant');
        const previous = queue;
        let release;
        queue = new Promise(resolve => { release = resolve; });
        await previous;
        const scope = { active: true };
        try { return await boundary.run(scope, fn); }
        finally { scope.active = false; release(); }
    }

    async function readRevocationBlocker(target, { deleting }) {
        if (!boundary.getStore()?.active) throw new Error('Admin boundary required');
        if (!target?._id || typeof target.username !== 'string' || !target.username) throw new Error('Admin target unavailable');
        const id = String(target._id);
        for (const row of active) {
            if (row.adminId !== id) continue;
            if (row.isRunning) {
                const running = await row.isRunning();
                if (!active.has(row)) continue;
                if (running === false) { active.delete(row); continue; }
                if (running !== true) throw new Error('Operation activity unavailable');
            }
            return { operation: row.operation, href: row.href };
        }
        if (deleting) {
            const relay = installRecoveryRelay(await readLock(), target.username);
            if (relay) return { operation: 'l2tp-install-recovery', href: relayHref(relay) };
        }
        return null;
    }

    // The optional claim is only the bounded admission step, never the worker.
    // Once this returns, keep the marker until the owner finishes, even if the
    // original request/response or exact journal is no longer usable.
    // An exact asynchronous handoff can substitute a read of its own live
    // marker. A terminal result retires it; a failed read is not a terminal result.
    function startPanelOperation(req, operation, { nodeId, taskId } = {}, claim) {
        const route = operations.get(operation);
        if (!route) throw new Error('Unknown panel operation');
        const href = typeof route === 'function' ? route(nodeId ?? taskId) : route;
        const { session, sessionID } = req;
        const actor = session?.adminUsername;
        const version = session?.authVersion;
        const adminId = session?.adminId;
        return withAdminBoundary(async () => {
            if (req.apiKey || session?.authenticated !== true || typeof sessionID !== 'string' || !sessionID
                || typeof actor !== 'string' || !actor || typeof adminId !== 'string' || !adminId
                || !Number.isSafeInteger(version) || version < 0) throw sessionFailure(401);
            let current;
            try { current = await readAdmin({ authenticated: true, adminId, adminUsername: actor, authVersion: version }); }
            catch { throw sessionFailure(503); }
            if (!current?._id || String(current._id) !== adminId || current.username !== actor) throw sessionFailure(401);
            const row = { adminId, actor, sessionId: sessionID, operation, href };
            const finish = () => { active.delete(row); };
            active.add(row);
            try {
                const observeRunning = isRunning => { if (active.has(row)) row.isRunning = isRunning; };
                return { finish, claimed: await claim?.(finish, observeRunning) };
            } catch (error) { finish(); throw error; }
        });
    }

    async function runPanelOperation(req, operation, details, work) {
        const { finish } = await startPanelOperation(req, operation, details);
        try { return await work(); }
        finally { finish(); }
    }

    return { withAdminBoundary, readRevocationBlocker, startPanelOperation, runPanelOperation };
}

module.exports = { ...createAdminAdmission(), createAdminAdmission, adminAdmissionStatus };
