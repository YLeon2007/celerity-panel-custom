'use strict';

const { randomBytes } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { requireAuth } = require('./helpers');
const { observedRoute } = require('./rebuildRelayInstallProgress');
const { validNodeId, validActor } = require('./rebuildRelayAdmission');
const { exitRefusalForError } = require('../../services/rebuildExit');
const { neighborRefusalForError } = require('../../services/rebuildNeighborRefusal');
const { ACCOUNT_EXIT_ASSIGNED } = require('../../services/rebuildAccountExitGuard');
const { accountExitAssignedResponse } = require('./rebuildAccountExitRefusal');
const inFlight = require('../../services/rebuildInFlight');

const retirePath = /^\/rebuild\/relays\/[^/]+\/retire\/(?:preview|confirm)$/;
const invalid = 'REBUILD_RETIRE_INVALID_REQUEST';
const unavailable = 'REBUILD_RETIRE_PREVIEW_UNAVAILABLE';
const unconfirmed = 'REBUILD_RETIRE_OUTCOME_UNCONFIRMED';
const neighborUnavailable = 'REBUILD_NEIGHBOR_UNAVAILABLE';
const changed = 'PREVIEW_CHANGED';
const protectedChange = 'REBUILD_RETIRE_PROTECTED_CHANGE';
const respondError = (res, status, code, details) => res.status(status).json({ error: { code, ...details } });
const rejectRetire = res => respondError(res, 400, invalid);
const getService = () => require('../../services/rebuildService').createRebuildService();
const isConfirm = path => path.endsWith('/confirm');
const ticketField = String.raw`"ticket"\s*:\s*"[a-f0-9]{64}"`;
const decisionField = String.raw`"decision"\s*:\s*(?:"(?:[^"\\]|\\.)*"|true|false|null|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)`;
const confirmJson = new RegExp(String.raw`^\s*\{\s*(?:${ticketField}(?:\s*,\s*${decisionField})?|${decisionField}\s*,\s*${ticketField})\s*\}\s*$`);
const emptyJson = /^\s*\{\s*\}\s*$/;
const validRetireJson = (path, bytes) => (isConfirm(path) ? confirmJson : emptyJson).test(bytes.toString('utf8'));

// Like standalone L2TP Remove, retain the actual service estimate in this
// process, never in Redis/the session cookie or in the JSON projection.
const tickets = new Map();
const ttl = 120_000;
const max = 256;
const validCount = n => Number.isSafeInteger(n) && n >= 0;
const normalizeSince = value => {
    if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)(?![\s\S])/.test(value)) return null;
    const time = Date.parse(value);
    return Number.isFinite(time) ? new Date(time).toISOString() : null;
};

async function freshPreview(req, nodeId) {
    const estimate = await getService().previewRetireRelay(nodeId);
    if (estimate?.nodeId !== nodeId || !['online', 'abandon'].includes(estimate.mode)
        || typeof estimate.allowed !== 'boolean') throw new Error(unavailable);
    const { mode, activeClients, accountCount, unavailableSince, allowed } = estimate;
    if ((activeClients !== null && !validCount(activeClients)) || (accountCount !== null && !validCount(accountCount))
        || (allowed && mode === 'online' && activeClients === null)
        || (mode === 'abandon' && activeClients !== null)) throw new Error(unavailable);
    const preview = { nodeId, mode, activeClients, accountCount, allowed,
        unavailableSince: mode === 'abandon' ? normalizeSince(unavailableSince) : null };
    if (!allowed) {
        const code = safeRefusal(estimate);
        return code ? { ...preview, code } : preview;
    }
    const decision = mode === 'abandon' ? 'abandon' : activeClients > 0 ? 'force' : 'delete';
    const now = performance.now();
    for (const [ticket, entry] of tickets) if (entry.expires <= now) tickets.delete(ticket);
    while (tickets.size >= max) tickets.delete(tickets.keys().next().value);
    const ticket = randomBytes(32).toString('hex');
    tickets.set(ticket, { sessionId: req.sessionID, actor: req.session.adminUsername, nodeId,
        expires: now + ttl, estimate, decision, activeClients });
    return { ...preview, ticket, ...(decision !== 'force' && estimate.previewGraph && { previewGraph: estimate.previewGraph }) };
}

function safeRefusal(error) {
    if (error?.outcome === 'unknown') return null;
    if (error?.code === neighborUnavailable) return neighborUnavailable;
    if (error?.code === protectedChange || error?.code === 'REBUILD_CLIENT_CHANGE') return protectedChange;
    return null;
}

const isRefreshableChange = error => error?.code === changed && error.outcome !== 'unknown' && error.retryAllowed !== false;

async function sendPreview(req, res, nodeId, replacing = false, complete) {
    try {
        const preview = await freshPreview(req, nodeId).catch(error => {
            // The replacement itself is the last read, including after stale confirm.
            if (replacing || !isRefreshableChange(error)) throw error;
            replacing = true;
            return freshPreview(req, nodeId);
        });
        const body = replacing ? { error: { code: changed }, preview } : { preview };
        const reply = res.status(replacing ? 409 : 200).type('application/json').end(JSON.stringify(body));
        complete?.(replacing ? 'refused' : 'succeeded');
        return reply;
    } catch (error) {
        if (error?.code === ACCOUNT_EXIT_ASSIGNED && error.outcome === undefined) return accountExitAssignedResponse(req, res, error);
        if (isRefreshableChange(error)) return respondError(res, 409, changed);
        const refusal = exitRefusalForError(error) ?? neighborRefusalForError(error);
        if (refusal) return res.status(409).json({ error: refusal });
        const code = safeRefusal(error);
        if (code) return respondError(res, 409, code);
        // For example, the target has become a bridge or changed its endpoint:
        // keep the original definite conflict, never mint an unusable ticket.
        if (replacing && error?.outcome == null && error?.retryAllowed !== false &&
            ['REBUILD_NODE_RETIRE_STATE_CONFLICT', 'REBUILD_L2TP_IDENTITY_CHANGED', unavailable].includes(error?.code)) {
            return respondError(res, 409, changed);
        }
        return respondError(res, 503, unavailable);
    }
}

async function confirm(req, res, nodeId, complete) {
    const { ticket, decision } = req.body;
    const entry = tickets.get(ticket);
    if (!entry || entry.sessionId !== req.sessionID || entry.actor !== req.session.adminUsername
        || entry.nodeId !== nodeId || entry.expires <= performance.now()) {
        complete('refused');
        return respondError(res, 409, 'REBUILD_RETIRE_CONFIRMATION_REQUIRED');
    }
    // Consume synchronously before any await, even on a mismatched decision.
    tickets.delete(ticket);
    if (decision !== entry.decision) {
        complete('refused');
        return respondError(res, 409, 'REBUILD_RETIRE_DECISION_REQUIRED',
            entry.decision === 'force' ? { activeClients: entry.activeClients } : undefined);
    }
    try {
        const result = await getService().confirmRetireRelay(nodeId, entry.estimate, entry.decision);
        if (result?.nodeId === nodeId && result.status === 'deleted') {
            const reply = res.json({ nodeId, status: 'deleted' });
            complete('succeeded');
            return reply;
        }
    } catch (error) {
        if (error?.code === ACCOUNT_EXIT_ASSIGNED && error.outcome === undefined) return accountExitAssignedResponse(req, res, error);
        // Abandon confirmation must not probe the target, even on refusal.
        // A replacement online preview never retries confirm.
        if (isRefreshableChange(error)) {
            complete('refused');
            return entry.decision === 'abandon' ? respondError(res, 409, changed) : sendPreview(req, res, nodeId, true);
        }
        const refusal = exitRefusalForError(error) ?? neighborRefusalForError(error);
        if (refusal) return res.status(409).json({ error: refusal });
        const code = safeRefusal(error);
        if (code) return respondError(res, 409, code);
    }
    return respondError(res, 503, unconfirmed);
}

function mountRetire(router, { requireSessionId, checkCsrf, requireCompletedOnboarding }, limiter) {
    router.post(retirePath, requireAuth, requireSessionId, (req, res, next) => {
        if (!validActor(req.session.adminUsername)) return respondError(res, 403, 'REBUILD_RETIRE_SESSION_REQUIRED');
        next();
    }, checkCsrf, (req, res, next) => {
        const nodeId = req.path.split('/')[3];
        const body = req.body;
        if (!validNodeId(nodeId) || req.url.includes('?') || !req.is('application/json')
            || !body || Object.getPrototypeOf(body) !== Object.prototype) return rejectRetire(res);
        const valid = isConfirm(req.path)
            ? typeof body.ticket === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(body.ticket)
                && Object.keys(body).every(key => key === 'ticket' || key === 'decision')
            : Object.keys(body).length === 0;
        if (!valid) return rejectRetire(res);
        next();
    }, limiter, requireCompletedOnboarding(res => respondError(res, 503, unavailable)),
    observedRoute('l2tp-retire', async (req, res, _next, complete, journal) => {
        const nodeId = req.path.split('/')[3];
        if (!isConfirm(req.path)) return sendPreview(req, res, nodeId, false, complete);
        const flight = inFlight.begin('l2tp-retire', { requireWriterStart: true });
        flight?.scopeNodes([nodeId]);
        let disposition;
        try {
            try {
                if (journal) flight?.identify(req, req.get('X-Rebuild-Operation-Id'), 'journal',
                    require('../../services/panelOperationObserver').panelJournalBinding(req), journal);
            } catch { /* Status is optional. */ }
            return await inFlight.observing(flight, () => confirm(req, res, nodeId, status => { disposition = status; complete(status); }));
        } finally {
            flight?.finish(!disposition && res.statusCode === 503);
        }
    }));
    router.all(retirePath, (_req, res) => respondError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));
    router.all(retirePath, (_err, _req, res, _next) => respondError(res, 503, unconfirmed));
}

module.exports = { retirePath, validRetireJson, rejectRetire, mountRetire };
