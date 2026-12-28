'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');
const { checkIpWhitelist, requireAuth, render } = require('./helpers');
const { requirePanelCsrf } = require('./csrf');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { installCheckIds } = require('../../services/rebuildRelayInstallDiagnostics');
const { mainReattestCheckId } = require('../../services/rebuildRelayMainReattestDiagnostics');
const { isInspectionReason } = require('../../services/rebuildRelayInspection');
const { runtimeForeignChange, networkObservationRequired, networkNotReadyDetails } = require('../../services/rebuildRelayRuntimeRefusal');
const { mountAdmission, admissionPath, validAdmissionJson, reject: rejectAdmission,
    validNodeId, validActor, grantEffectStatus, identityChanged } = require('./rebuildRelayAdmission');
const { retirePath, validRetireJson, rejectRetire, mountRetire } = require('./rebuildRelayRetire');
const { observe, readObservation, header, rebuildL2tpScriptVersion } = require('./rebuildL2tpObservation');
const { observedRoute, dispositionFor } = require('./rebuildRelayInstallProgress');
const { exitPath, accountExitHandler, invalidAccountRequest } = require('./rebuildRelayAccounts');
const { ACCOUNT_EXIT_ASSIGNED } = require('../../services/rebuildAccountExitGuard');
const { MARK_UNCONFIRMED } = require('../../services/mainDrift');
const { accountExitAssignedResponse } = require('./rebuildAccountExitRefusal');
const { binding, acquireResponseLease, getStoredSession, readAdmin } = require('../../services/panelAdminSessions');

const pagePath = /^\/l2tp$/;
const accountPath = /^\/rebuild\/relays\/l2tp\/accounts\/reveal$/;
const reconcilePath = /^\/rebuild\/relays\/l2tp\/accounts\/reconcile$/;
// No Express parameter capture: validate the raw segment, without URL decoding.
const pskPath = /^\/rebuild\/relays\/[^/]+\/l2tp\/psk\/reveal$/;
const installRecoveryPath = /^\/rebuild\/relays\/[^/]+\/l2tp\/install\/recover$/;
const mainReattestPath = /^\/rebuild\/relays\/[^/]+\/l2tp\/reattest-main$/;
const sessionCensusPath = /^\/rebuild\/relays\/[^/]+\/l2tp\/session-census$/;
const effectPath = /^\/rebuild\/relays\/(?:[^/]+\/l2tp\/(?:install|remove(?:\/cancel)?)|l2tp\/accounts\/(?:create|disable|delete))\/?$/i;
const loginPattern = /^[A-Za-z0-9._@-]{1,64}(?![\s\S])/;
const idPattern = /^[a-f0-9]{24}(?![\s\S])/;
const jsonString = String.raw`"(?:[^"\\]|\\.)*"`;
const accountJson = new RegExp(String.raw`^\s*\{\s*${jsonString}\s*:\s*${jsonString}\s*\}\s*$`);
const emptyJson = /^\s*\{\s*\}\s*$/;
const csrfField = String.raw`"_csrf"\s*:\s*"[A-Za-z0-9_-]{43}"`;
const exitNode = String.raw`"nodeId"\s*:\s*${jsonString}`;
const exitGeo = String.raw`"relayGeo"\s*:\s*(?:true|false)`;
const exitObject = String.raw`\{\s*(?:${exitNode}\s*,\s*${exitGeo}|${exitGeo}\s*,\s*${exitNode})\s*\}`;
const exitField = String.raw`"(relayId|login|exit|_csrf)"\s*:\s*(?:${jsonString}|null|${exitObject})`;
const exitJson = new RegExp(String.raw`^\s*\{\s*${exitField}(?:\s*,\s*${exitField}){2,3}\s*\}$`);
function validExitJson(text) {
    if (!exitJson.test(text)) return false;
    const keys = [...text.matchAll(new RegExp(exitField, 'g'))].map(match => match[1]);
    return new Set(keys).size === keys.length && ['relayId', 'login', 'exit'].every(key => keys.includes(key));
}
const confirmField = String.raw`"confirm"\s*:\s*true`;
const mainReattestJson = new RegExp(String.raw`^\s*\{\s*(?:${confirmField}(?:\s*,\s*${csrfField})?|${csrfField}\s*,\s*${confirmField})\s*\}\s*$`);
const csrfToken = /^[A-Za-z0-9_-]{43}(?![\s\S])/;
const reconcileInvalid = 'REBUILD_L2TP_RECONCILE_INVALID_REQUEST';
const reconcileUnavailable = res => revealError(res, 503, 'REBUILD_L2TP_RECONCILE_UNAVAILABLE');
const reconcileBlocked = 'REBUILD_L2TP_ACCOUNTS_MANUAL_BLOCK';
const reconcileUnknown = 'REBUILD_L2TP_ACCOUNTS_OUTCOME_UNKNOWN';
const invalidRecovery = res => revealError(res, 400, 'REBUILD_INVALID_REQUEST');
const unconfirmedRecovery = (res, status = 503) => res.status(status).json({
    error: { code: 'REBUILD_L2TP_INSTALL_RECOVERY_UNCONFIRMED', retryAllowed: false },
});

function noStore(_req, res, next) {
    res.set('Cache-Control', 'no-store');
    next();
}

function revealError(res, status, code) {
    return res.status(status).json({ error: { code } });
}

function unavailable(res) {
    return revealError(res, 503, 'REBUILD_L2TP_REVEAL_UNAVAILABLE');
}

function invalidRequest(res) {
    return revealError(res, 400, 'REBUILD_L2TP_REVEAL_INVALID_REQUEST');
}

// Mount at app level before CORS and the general parsers. The panel router
// cannot mark or sanitize requests that those earlier middlewares terminate.
const parseScopedJson = express.json({
    limit: '1kb',
    inflate: false,
    verify(req, _res, bytes) {
        // Verify the wire shape before JSON.parse can discard duplicate keys.
        const path = req.path.slice('/panel'.length);
        const valid = admissionPath.test(path) ? validAdmissionJson(path, bytes)
            : retirePath.test(path) ? validRetireJson(path, bytes)
                : exitPath.test(path) ? validExitJson(bytes.toString('utf8'))
                : (accountPath.test(path) ? accountJson : mainReattestPath.test(path) ? mainReattestJson : emptyJson).test(bytes.toString('utf8'));
        if (!valid) throw new Error('Invalid rebuild L2TP request');
    },
});

function rebuildL2tpIngress(req, res, next) {
    if (!/^\/panel\//i.test(req.path)) return next();
    const path = req.path.slice('/panel'.length);
    if (req.method === 'GET' && pagePath.test(path)) return noStore(req, res, next);
    if (effectPath.test(path)) return noStore(req, res, next);
    const reconcile = reconcilePath.test(path);
    const admission = admissionPath.test(path);
    const retire = retirePath.test(path);
    const installRecovery = installRecoveryPath.test(path);
    const mainReattest = mainReattestPath.test(path);
    const sessionCensus = sessionCensusPath.test(path);
    const exit = exitPath.test(path);
    if (!admission && !retire && !reconcile && !installRecovery && !mainReattest && !sessionCensus && !exit && !accountPath.test(path) && !pskPath.test(path)) return next();
    res.set('Cache-Control', 'no-store');
    if (req.method !== 'POST') return sessionCensus
        ? revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED') : next();
    const reject = () => admission ? rejectAdmission(res)
        : retire ? rejectRetire(res) : installRecovery || mainReattest || sessionCensus ? invalidRecovery(res)
            : exit ? revealError(res, 400, invalidAccountRequest)
                : reconcile ? revealError(res, 400, reconcileInvalid) : invalidRequest(res);
    if (req.url.includes('?') || !req.is('application/json') || req.get('content-length') === '0') return reject();
    if ((admission || retire || installRecovery || mainReattest || sessionCensus || exit) && !req.get('content-length') && !req.get('transfer-encoding')) return reject();
    return parseScopedJson(req, res, err => err ? reject() : next());
}

function renderPage(res, model) {
    const t = res.locals.t;
    const title = t?.('rebuildL2tp.title');
    const installChecks = Object.fromEntries(installCheckIds.map(check => [check, t?.(`rebuildL2tp.installChecks.${check}`)]));
    return render(res, 'rebuild-l2tp', { title: title && title !== 'rebuildL2tp.title' ? title : 'L2TP', page: 'l2tp',
        ...model, installChecks, rebuildL2tpScriptVersion: rebuildL2tpScriptVersion() });
}

function sendLoadError(res) {
    res.status(503);
    try {
        return renderPage(res, { loadError: true, relays: [], accounts: [], canManageAccounts: false });
    } catch {
        return res.type('text/plain').send(res.locals.t?.('dashboard.loadError') || 'Loading error');
    }
}

// The shared legacy onboarding middleware allows requests through on a failed
// Settings read. Neither this page nor secret access can use that fallback.
function requireCompletedOnboarding(onUnavailable) {
    return async (_req, res, next) => {
        let settings;
        try {
            const Settings = require('../../models/settingsModel');
            settings = await Settings.findById('settings').select('deployment.completed').lean();
        } catch {
            return onUnavailable(res);
        }
        if (settings?.deployment?.completed !== true) return res.redirect('/panel/wizard');
        next();
    };
}

const hasSessionId = req => req.session?.authenticated === true && typeof req.sessionID === 'string' && !!req.sessionID;

function requireSessionId(req, res, next) {
    if (!hasSessionId(req)) {
        return revealError(res, 403, 'REBUILD_L2TP_SESSION_REQUIRED');
    }
    next();
}

function checkCsrf(req, res, next) {
    // This API only accepts the header. Reject non-ASCII before the shared
    // comparison, which expects string length and byte length to agree.
    const token = req.get('x-csrf-token');
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}(?![\s\S])/.test(token)) {
        return res.status(403).json({ error: 'CSRF validation failed', code: 'CSRF_TOKEN_INVALID' });
    }
    return requirePanelCsrf(req, res, next);
}

function revealInput(isAccount) {
    return (req, res, next) => {
        const body = req.body;
        const identifier = isAccount ? body?.login : req.path.split('/')[3];
        const keys = body && Object.getPrototypeOf(body) === Object.prototype ? Object.keys(body) : null;
        if (req.url.includes('?') || !req.is('application/json') || req.get('content-length') === '0' || !keys
            || (isAccount ? keys.length !== 1 || keys[0] !== 'login' || typeof identifier !== 'string' || !loginPattern.test(identifier)
                : keys.length !== 0 || !idPattern.test(identifier))) {
            return invalidRequest(res);
        }
        res.locals.rebuildL2tpIdentifier = identifier;
        next();
    };
}

function mountNoStore(router) {
    router.all([accountPath, pskPath, reconcilePath, admissionPath, effectPath, retirePath, installRecoveryPath, mainReattestPath, exitPath, sessionCensusPath], noStore);
    router.get(pagePath, (req, res, next) => req.method === 'GET' ? noStore(req, res, next) : next());
}

function mountOverview(router, getOverview, exposePanelCsrfToken) {
    router.get(pagePath, (req, _res, next) => req.method === 'GET' ? next() : next('route'),
        requireAuth, exposePanelCsrfToken, requireCompletedOnboarding(sendLoadError), async (req, res) => {
            try {
                const removalNotice = req.query.view === 'remove-unconfirmed' ? 'uncertain'
                    : req.query.view === 'remove-cleanup' ? 'removeCleanupFailed'
                        : req.query.view === 'remove-foreign-change' ? 'runtimeForeignChange'
                            : req.query.view === 'remove-network-not-ready' ? 'runtimeNetworkNotReady' : null;
                if (removalNotice) return renderPage(res, { removalNotice, relays: [], accounts: [], canManageAccounts: false });
                const changedRelayId = validNodeId(req.query.identityChanged) ? req.query.identityChanged : null;
                // Read the request-bound witness before loading the overview. A
                // completion during the GET cannot vouch for an earlier snapshot.
                const outcome = req.url === '/l2tp' && readObservation(req);
                const model = await getOverview().overview({ includeAccountExitChoices: hasSessionId(req)
                    && req.query.view !== 'only' && changedRelayId === null });
                if (outcome) res.set(header, `${req.headers[header]}:${outcome}`);
                return renderPage(res, { ...model, changedRelayId,
                    canCheckRelaySessions: hasSessionId(req) && !!binding(req.session),
                    canRequestInstallRecovery: hasSessionId(req) && validActor(req.session.adminUsername) && req.query.view !== 'only',
                    reconcileViewOnly: req.query.view === 'only' || changedRelayId !== null });
            } catch {
                return sendLoadError(res);
            }
        });
}

const pendingCensuses = new Set();
// Mount after the session loader, BEFORE validatePanelSession. The normal
// validator may adopt and save a legacy session, which this read must not do.
function rebuildL2tpSessionCensus(req, res, next) {
    if (!isRebuildEnabled() || !req.path.startsWith('/panel/') || !sessionCensusPath.test(req.path.slice('/panel'.length))) return next();
    const { session, sessionID, sessionStore } = req;
    delete req.session; // Neither save nor extend the session, even on refusal.
    res.set('Cache-Control', 'no-store');
    res.removeHeader('Access-Control-Allow-Origin');
    res.removeHeader('Access-Control-Allow-Credentials');
    checkIpWhitelist(req, res, () => { void serveCensus(req, res, session, sessionID, sessionStore); });
}

async function serveCensus(req, res, session, sessionID, sessionStore) {
    if (req.method !== 'POST') return revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED');
    const pin = binding(session);
    const denied = () => revealError(res, 403, 'REBUILD_L2TP_SESSION_REQUIRED');
    if (!pin || typeof sessionID !== 'string' || !sessionID || typeof sessionStore?.get !== 'function') return denied();
    const csrf = session.panelCsrfToken;
    if (typeof csrf !== 'string' || !csrfToken.test(csrf)) return denied();
    const nodeId = req.path.split('/')[4];
    const body = req.body;
    if (!validNodeId(nodeId) || req.url.includes('?') || !req.is('application/json') || !body
        || Object.getPrototypeOf(body) !== Object.prototype || Object.keys(body).length) return invalidRecovery(res);
    let approved = false;
    checkCsrf({ get: name => req.get(name), method: req.method, protocol: req.protocol, headers: req.headers, session },
        res, () => { approved = true; });
    if (!approved) return;
    const reply = activeSessions => res.type('application/json').end(JSON.stringify({ nodeId, activeSessions }));
    if (pendingCensuses.has(sessionID)) return reply(null);
    pendingCensuses.add(sessionID);
    const closed = new AbortController();
    const onClose = () => closed.abort();
    res.once('close', onClose);
    let lease;
    try {
        // The bound session above cannot enter legacy adoption in the lease.
        lease = await acquireResponseLease({ session, sessionID, sessionStore }, res);
        if (!lease) return denied();
        const signal = AbortSignal.any([closed.signal, lease.signal, AbortSignal.timeout(25_000)]);
        const checkSession = async () => {
            if (signal.aborted) return false;
            let onAbort;
            const canceled = new Promise(resolve => { onAbort = () => resolve([]); });
            signal.addEventListener('abort', onAbort, { once: true });
            try {
                // A stalled Redis read cannot retain the transport or publish
                // a result after the observation window or request closes.
                const [stored, admin] = await Promise.race([canceled,
                    Promise.all([getStoredSession(sessionStore, sessionID), readAdmin(session)])]);
                const current = binding(stored);
                const fresh = value => value?.cookie?.expires == null || new Date(value.cookie.expires).getTime() > Date.now();
                return !signal.aborted && !!admin && fresh(session) && fresh(stored) && stored?.panelCsrfToken === csrf
                    && current?.id === pin.id && current.username === pin.username && current.version === pin.version;
            } finally { signal.removeEventListener('abort', onAbort); }
        };
        if (!await checkSession()) return denied();
        const Settings = require('../../models/settingsModel');
        // Settings.get() may seed a missing row; do not call it on this path.
        const onboarded = async () => (await Settings.findById('settings').select('deployment.completed')
            .read('primary').readConcern('majority').setOptions({ timeoutMS: 5000 }).lean())?.deployment?.completed === true;
        if (!await onboarded()) return denied();
        const { observeRelaySessions } = require('./rebuildL2tpSessionCensus');
        const count = await observeRelaySessions(nodeId, checkSession, signal);
        const publish = count !== null && await onboarded() && await checkSession();
        if (!res.destroyed) return reply(publish && !signal.aborted ? count : null);
    } catch {
        if (!res.destroyed) return reply(null);
    } finally {
        pendingCensuses.delete(sessionID);
        res.off('close', onClose);
        lease?.close();
    }
}

function mountReveals(router, getOverview) {
    const revealLimiter = rateLimit({
        windowMs: 60 * 1000,
        max: 10,
        keyGenerator: req => req.sessionID,
        standardHeaders: true,
        legacyHeaders: false,
        handler: (_req, res) => revealError(res, 429, 'REBUILD_L2TP_REVEAL_RATE_LIMITED'),
    });
    const onboarded = requireCompletedOnboarding(unavailable);
    for (const [path, method, isAccount] of [[accountPath, 'revealPassword', true], [pskPath, 'revealPsk', false]]) {
        router.post(path, requireAuth, requireSessionId, checkCsrf, revealInput(isAccount), revealLimiter, onboarded,
            async (_req, res) => {
                let secret;
                try {
                    secret = await getOverview()[method](res.locals.rebuildL2tpIdentifier);
                } catch {
                    return unavailable(res);
                }
                if (secret === null) return revealError(res, 404, 'REBUILD_L2TP_SECRET_NOT_FOUND');
                if (typeof secret !== 'string' || !secret) return unavailable(res);
                // Avoid generating an ETag from a secret response.
                return res.type('application/json').end(JSON.stringify({ secret }));
            });
        router.all(path, (_req, res) => revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));
        router.all(path, (_err, _req, res, _next) => unavailable(res));
    }
}

function mountReconcile(router, getOverview, reconcile, limiter) {
    router.post(reconcilePath, requireAuth, requireSessionId, checkCsrf, (req, res, next) => {
        const body = req.body;
        if (req.url.includes('?') || !req.is('application/json') || req.get('content-length') === '0'
            || !body || Object.getPrototypeOf(body) !== Object.prototype || Object.keys(body).length !== 0) {
            return revealError(res, 400, reconcileInvalid);
        }
        if (!isRebuildEnabled()) {
            return revealError(res, 409, 'REBUILD_L2TP_RECONCILE_DISABLED');
        }
        next();
    }, requireCompletedOnboarding(reconcileUnavailable), limiter, observedRoute('l2tp-accounts', async (req, res) => {
        const acknowledge = observe(req);
        const receipt = (status, count) => res.json({ executionMode: 'rebuild', status,
            ...(count !== undefined && { sessionsTerminated: count, sessionsTerminatedScope: 'request' }) });
        const manualBlock = () => res.status(409).json({ error: { code: reconcileBlocked, retryAllowed: false } });
        try {
            const { hasPendingAccounts, overview } = getOverview();
            // This is a scoped recovery request, not a request to mutate a
            // specific account or host. The writer rechecks under its lock.
            if (!await hasPendingAccounts()) return receipt('settled');
            // Let the current merged overview attest to multi-relay recovery.
            // The service independently rechecks authority under the writer lock.
            const authority = await overview();
            if (authority.grantProblem === identityChanged) {
                return await hasPendingAccounts() ? manualBlock() : receipt('settled');
            }
            if (authority.grantProblem) {
                const status = grantEffectStatus(authority.grantProblem);
                return status ? revealError(res, status, authority.grantProblem) : reconcileUnavailable(res);
            }
            if (authority.canReconcileAccounts !== true) {
                return await hasPendingAccounts() ? revealError(res, 409, 'REBUILD_L2TP_RECONCILE_DISABLED') : receipt('settled');
            }
            let result, failed = false, reason, failureCode, identityBlocked = false, foreignChange = false,
                networkNotReady = false, outcomeUnknown = false;
            try { result = await reconcile(); } catch (error) {
                failed = true;
                const diagnostic = error?.retryAllowed === false && error.inspectionReason;
                if (isInspectionReason(diagnostic)) reason = diagnostic;
                failureCode = error?.code;
                identityBlocked = error?.identityBlocked === true;
                foreignChange = failureCode === 'REBUILD_L2TP_ACCOUNTS_BLOCKED' && error.runtimeForeignChange === true
                    && error.retryAllowed === false && error.outcome === undefined;
                networkNotReady = failureCode === 'REBUILD_L2TP_ACCOUNTS_BLOCKED' && error.check === networkObservationRequired
                    && error.retryAllowed === false && error.outcome === undefined;
                outcomeUnknown = failureCode === reconcileUnknown && error.outcome === 'unknown' && error.retryAllowed === false;
            }
            // A host refusal is diagnostic only while the pending fence still
            // exists. Busy, lost replies and unclassified outcomes stay pending.
            if (await hasPendingAccounts()) {
                if (failureCode === ACCOUNT_EXIT_ASSIGNED) return accountExitAssignedResponse(req, res, { retryAllowed: false });
                if (outcomeUnknown) return res.status(409).json({ error: { code: reconcileUnknown, outcome: 'unknown', retryAllowed: false } });
                if (identityBlocked || failureCode === reconcileBlocked || failureCode === identityChanged) return manualBlock();
                if (foreignChange) return res.status(409).json({ error: { code: runtimeForeignChange, retryAllowed: false } });
                if (networkNotReady) return res.status(409).json({ error: networkNotReadyDetails });
                const grantStatus = grantEffectStatus(failureCode);
                if (grantStatus) return revealError(res, grantStatus, failureCode);
                if (reason) return res.json({ executionMode: 'rebuild', status: 'inspection-unproved', reason, retryAllowed: false });
                return receipt('pending');
            }
            if (failed) return reconcileUnavailable(res);
            // Publish only acknowledged closures from this settled revocation, never its account or relay metadata.
            const count = result?.sessionsTerminated;
            const proved = result?.executionMode === 'rebuild' && result.recovered === true
                && (result.status === 'disabled' || result.status === 'deleted') && Number.isSafeInteger(count) && count >= 0;
            if (result?.executionMode === 'rebuild' && result.recovered === true
                && ['created', 'disabled', 'deleted', 'canceled'].includes(result.status)) acknowledge('settled');
            return receipt('settled', proved ? count : undefined);
        } catch {
            return reconcileUnavailable(res);
        }
    }, dispositionFor(['settled'])));
    router.all(reconcilePath, (_req, res) => revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));
}

function mountInstallRecovery(router, limiter) {
    router.post(installRecoveryPath, requireAuth, requireSessionId, (req, res, next) => {
        if (!validActor(req.session.adminUsername)) return revealError(res, 403, 'REBUILD_L2TP_SESSION_REQUIRED');
        next();
    }, checkCsrf, (req, res, next) => {
        const body = req.body;
        if (!validNodeId(req.path.split('/')[3]) || req.url.includes('?') || !req.is('application/json')
            || !body || Object.getPrototypeOf(body) !== Object.prototype || Object.keys(body).length !== 0) {
            return invalidRecovery(res);
        }
        next();
    }, limiter, requireCompletedOnboarding(unconfirmedRecovery), observedRoute('l2tp-recover', async (req, res) => {
        const nodeId = req.path.split('/')[3];
        const acknowledge = observe(req);
        try {
            const service = require('../../services/rebuildService').createRebuildService();
            const result = await service.recoverRelayInstall(nodeId, { actor: req.session.adminUsername });
            if (result?.status !== 'can_install_again' || (result.nodeId !== undefined && result.nodeId !== nodeId)
                || result.error !== undefined || result.retryAllowed === false || result.outcome === 'unknown') {
                return unconfirmedRecovery(res);
            }
            acknowledge('can_install_again');
            return res.json({ executionMode: 'rebuild', status: 'can_install_again', nodeId });
        } catch (error) {
            if (error?.code === ACCOUNT_EXIT_ASSIGNED && error.outcome === undefined) {
                return accountExitAssignedResponse(req, res, { retryAllowed: false });
            }
            if (error?.code === MARK_UNCONFIRMED && require('../../services/rebuildRelayInstallRecovery').isRecoveryMainMarkRefusal(error)) {
                return res.status(409).json({ error: { code: MARK_UNCONFIRMED, retryAllowed: false } });
            }
            if (error?.retryAllowed === false && error.outcome === undefined && !error.remoteOutcomeUncertain) {
                if (error.code === 'REBUILD_L2TP_INSTALL_RECOVERY_NO_STATE') {
                    return res.status(409).json({ error: { code: error.code, retryAllowed: false } });
                }
                if (error.code === 'REBUILD_L2TP_INSTALL_RECOVERY_RECHECK') {
                    return res.status(503).json({ error: { code: error.code, retryAllowed: false }, nodeId });
                }
            }
            const status = error?.code === 'REBUILD_L2TP_INSTALL_DISABLED' ? 409 : grantEffectStatus(error?.code);
            return unconfirmedRecovery(res, status);
        }
    }, dispositionFor(['can_install_again'], (req, body) => body.nodeId === req.path.split('/')[3])));
    router.all(installRecoveryPath, (_req, res) => revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));
}

const mainUnknown = 'REBUILD_L2TP_MAIN_REATTEST_OUTCOME_UNKNOWN';
const { runPanelOperation, adminAdmissionStatus } = require('../../services/panelAdminAdmission');
const mainUnavailable = 'REBUILD_L2TP_MAIN_REATTEST_UNAVAILABLE';
const mainRefusal = 'REBUILD_L2TP_MAIN_REATTEST_REFUSED';
const mainDirectChecks = new Map([
    ['target-direct-reattest', ['REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED',
        'Реле отказало в подтверждении MAIN без записи метаданных. Точная причина не подтверждена. Проверьте состояние реле и завершение cutover; не запускайте Apply автоматически.']],
    ['target-direct-bridge-active', ['REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED',
        'Реле не обновило TCP-пин: служба BRIDGE активна, а квитанция хранит общий отпечаток MAIN и BRIDGE. Записи не было. Не запускайте Apply автоматически.']],
    ['neighbor-direct-check', ['REBUILD_L2TP_DIRECT_MAIN_REATTEST_CHECK_REFUSED',
        'Внутренняя проверка DIRECT на реле в этой топологии завершилась отказом. Подтверждение MAIN не запускалось, записи не было. Проверьте состояние реле; не запускайте Apply автоматически.']],
]);
const mainBlocked = new Map([
    ['REBUILD_BUSY', 'Завершите заблокировавшую операцию по её штатной процедуре. Совпадение байтов MAIN не разрешает снять блокировку.'],
    ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'Не подтверждено, что черновик соответствует опубликованной топологии или что исходящие связи однозначно указывают на опубликованный MAIN реле. Сверьте Preview и публикацию; не запускайте Apply автоматически.'],
]);
function mainError(res, status, code, message, checkId) {
    return res.status(status).json({ error: { code, retryAllowed: false, ...(checkId && { checkId }) }, message });
}

function mountMainReattest(router, limiter) {
    const unavailable = res => mainError(res, 503, mainUnavailable, 'Не удалось проверить предусловия. Не повторяйте запрос автоматически.');
    const unconfirmed = res => mainError(res, 503, mainUnknown,
        'Результат не подтверждён. Не повторяйте запрос, не запускайте Apply и не снимайте блокировку. Сохраните журнал операции и проверьте состояние вручную.');
    router.post(mainReattestPath, requireAuth, requireSessionId, (req, res, next) => {
        const id = req.path.split('/')[3], body = req.body;
        if (!validNodeId(id) || req.url.includes('?') || !req.is('application/json')
            || !body || Object.getPrototypeOf(body) !== Object.prototype || body.confirm !== true
            || Object.keys(body).some(key => key !== 'confirm' && key !== '_csrf')
            || (Object.hasOwn(body, '_csrf') && (typeof body._csrf !== 'string' || !csrfToken.test(body._csrf)))) {
            return invalidRecovery(res);
        }
        const token = req.get('x-csrf-token') || body._csrf;
        if (typeof token !== 'string' || !csrfToken.test(token)) {
            return res.status(403).json({ error: 'CSRF validation failed', code: 'CSRF_TOKEN_INVALID' });
        }
        return requirePanelCsrf(req, res, next);
    }, limiter, requireCompletedOnboarding(unavailable), async (req, res) => {
        try {
            const nodeId = req.path.split('/')[3];
            const result = await runPanelOperation(req, 'l2tp-main-reattest', { nodeId }, () =>
                require('../../services/rebuildService').createRebuildService().reattestRelayMain(nodeId));
            if (result?.status !== 'reattested') return unconfirmed(res);
        } catch (error) {
            const code = error?.code;
            const admissionStatus = adminAdmissionStatus(error);
            if (admissionStatus) return revealError(res, admissionStatus, code);
            if (code === mainUnknown || code === 'REBUILD_LOCK_RELEASE_UNCONFIRMED') return unconfirmed(res);
            const checkId = mainReattestCheckId(error), diagnostic = mainDirectChecks.get(checkId);
            if (diagnostic) return mainError(res, 409, ...diagnostic, checkId);
            if (mainBlocked.has(code)) return mainError(res, 409, code, mainBlocked.get(code));
            if (!['REBUILD_DISABLED', 'REBUILD_LOCK_LOST', 'REBUILD_L2TP_ACCOUNTS_BLOCKED', 'REBUILD_L2TP_INSTALL_DISABLED',
                'REBUILD_L2TP_BINDING_MISMATCH', 'REBUILD_L2TP_IDENTITY_CHANGED', 'REBUILD_L2TP_REMOVE_NOT_OWNED',
                'REBUILD_L2TP_MAIN_REATTEST_NOT_OWNED', 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED', 'REBUILD_L2TP_SSH_PIN_INVALID',
                'REBUILD_L2TP_SSH_ENDPOINT_INVALID', 'REBUILD_L2TP_SSH_CONNECT_FAILED', 'REBUILD_L2TP_DIRECT_OUTCOME_UNKNOWN',
                'REBUILD_L2TP_MAIN_REATTEST_INPUT_INVALID'].includes(code) && !grantEffectStatus(code)) return unavailable(res);
            return mainError(res, 409, mainRefusal,
                'Подтверждение MAIN не выполнено. Проверьте владельца L2TP, привязку реле и отсутствие незавершённых операций. Apply не запущен.');
        }
        return res.json({ executionMode: 'rebuild', status: 'reattested',
            message: 'Метаданные MAIN подтверждены. Apply не запускался; проверьте состояние реле отдельно.' });
    });
    router.all(mainReattestPath, (_req, res) => revealError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));
}

function createRoutes(service, admission) {
    // No service construction or query at startup or on a refused request.
    const getOverview = () => service ??= require('../../services/rebuildL2tpOverview').createRebuildL2tpOverview();
    const getAdmission = () => admission ??= require('../../services/rebuildRelayAdmission').createRebuildRelayAdmission();
    const reconcile = () => require('../../services/rebuildService').createRebuildService().reconcileRelayAccounts();
    return {
        mountNoStore,
        mountOverview: (router, exposePanelCsrfToken) => mountOverview(router, getOverview, exposePanelCsrfToken),
        mountAccountExits(router, limiter) {
            const onboarded = requireCompletedOnboarding(res => revealError(res, 503, 'REBUILD_L2TP_ACCOUNTS_PERSISTENCE_UNAVAILABLE'));
            router.post(exitPath, requireAuth, requireSessionId, requirePanelCsrf, onboarded, limiter,
                observedRoute('l2tp-accounts', accountExitHandler(), dispositionFor(['saved'], (req, body) =>
                    body.login === req.body.login && body.relayId === req.body.relayId)));
            router.get(exitPath, requireAuth, requireSessionId, onboarded, async (req, res) => {
                if (req.url.includes('?')) return revealError(res, 400, invalidAccountRequest);
                if (!isRebuildEnabled()) return revealError(res, 409, 'REBUILD_L2TP_ACCOUNTS_DISABLED');
                try {
                    const { accounts, accountsPending, canManageAccounts } = await getOverview().overview();
                    return res.json({ accounts: accounts.map(({ login, enabled, consistent, addresses }) => ({ login, enabled, consistent,
                        addresses: addresses.map(({ id, ip, exit, exitInvalid }) => ({ id, ip, ...(exitInvalid ? { exitInvalid: true } : { exit }) })),
                    })), accountsPending, canManageAccounts });
                } catch { return revealError(res, 503, 'REBUILD_L2TP_ACCOUNTS_PERSISTENCE_UNAVAILABLE'); }
            });
        },
        mountReconcile: (router, limiter) => mountReconcile(router, getOverview, reconcile, limiter),
        mountReveals: router => mountReveals(router, getOverview),
        mountInstallRecovery,
        mountMainReattest,
        mountAdmission: (router, limiter) => mountAdmission(router, getAdmission,
            { requireSessionId, checkCsrf, requireCompletedOnboarding }, limiter),
        installRelay: require('./rebuildRelayInstall').handler(undefined, getAdmission),
        mountRetire: (router, limiter) => mountRetire(router,
            { requireSessionId, checkCsrf, requireCompletedOnboarding }, limiter),
    };
}

module.exports = { createRoutes, rebuildL2tpIngress, rebuildL2tpSessionCensus };
