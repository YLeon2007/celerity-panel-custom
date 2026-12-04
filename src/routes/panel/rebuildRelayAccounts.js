'use strict';

const { createRebuildService } = require('../../services/rebuildService');
const { identityChanged, grantEffectStatus, validNodeId } = require('./rebuildRelayAdmission');
const { observe } = require('./rebuildL2tpObservation');
const { isIPv4 } = require('node:net');
const { isDeepStrictEqual } = require('node:util');
const { normalizeAccountExit, accountExitReason, GEO_CHAIN_UNSUPPORTED, PLAIN_CHAIN_UNVERIFIED } = require('../../modules/relay-l2tp/domain/rebuildAccountExit');
const { detectLanguage, t } = require('../../middleware/i18n');
const { ACCOUNT_EXIT_ASSIGNED } = require('../../services/rebuildAccountExitGuard');
const { accountExitAssignedResponse } = require('./rebuildAccountExitRefusal');

const methods = Object.freeze({ create: 'createRelayAccount', disable: 'disableRelayAccount', delete: 'deleteRelayAccount' });
const statuses = Object.freeze({ create: 'created', disable: 'disabled', delete: 'deleted' });
const blocked = new Set(['REBUILD_L2TP_ACCOUNTS_BLOCKED', 'REBUILD_L2TP_ACCOUNTS_INTENT_UNKNOWN',
    'REBUILD_L2TP_ACCOUNTS_PRE_EFFECT_BLOCKED', 'REBUILD_L2TP_ACCOUNTS_OUTCOME_UNKNOWN',
    'REBUILD_L2TP_ACCOUNTS_FINISH_UNKNOWN', 'REBUILD_L2TP_ACCOUNTS_MANUAL_BLOCK',
    'REBUILD_L2TP_ACCOUNTS_CLEANUP_FAILED']);
const unavailable = new Set(['REBUILD_L2TP_ACCOUNTS_UNAVAILABLE', 'REBUILD_L2TP_ACCOUNTS_PERSISTENCE_UNAVAILABLE']);
const rejected = new Set(['REBUILD_L2TP_ACCOUNTS_DISABLED', 'REBUILD_L2TP_ACCOUNTS_NO_INSTALLED',
    'REBUILD_L2TP_ACCOUNTS_NOT_OWNED', 'REBUILD_L2TP_ACCOUNTS_BINDING_MISMATCH', 'REBUILD_L2TP_ACCOUNTS_ACCOUNT_CONFLICT',
    'REBUILD_L2TP_ACCOUNTS_POOL_EXHAUSTED', 'REBUILD_L2TP_ACCOUNTS_PREFLIGHT_REFUSED', 'REBUILD_L2TP_ACCOUNTS_CHANGED',
    'REBUILD_L2TP_ACCOUNTS_OPERATOR_LIST_REQUIRED', 'REBUILD_BUSY', 'REBUILD_LOCK_LOST']);
const invalid = 'REBUILD_L2TP_ACCOUNTS_INVALID_REQUEST';
const exitPath = /^\/rebuild\/relays\/l2tp\/accounts\/exit\/?$/i;
const exitRejected = new Set(['UNREACHABLE', 'CHAIN_DISABLED', 'GRAPH_INVALID', 'AMBIGUOUS', 'UNSUPPORTED']
    .map(suffix => `REBUILD_L2TP_ACCOUNTS_EXIT_${suffix}`));
const loginPattern = /^[A-Za-z0-9._@-]{1,64}(?![\s\S])/;

function accountExitHandler(service = () => require('../../services/rebuildService').createRebuildService()) {
    return async (req, res) => {
        const body = req.body;
        const bad = code => res.status(400).json({ error: { code } });
        if (req.url.includes('?') || !req.is('application/json') || !body || typeof body !== 'object' || Array.isArray(body)
            || Object.keys(body).some(key => !['relayId', 'login', 'exit', '_csrf'].includes(key)) || !Object.hasOwn(body, 'exit')
            || !validNodeId(body.relayId) || typeof body.login !== 'string' || !loginPattern.test(body.login)) return bad(invalid);
        let exit;
        try { exit = normalizeAccountExit(body.exit); } catch (error) { return bad(error.code); }
        const { relayId, login } = body;
        const fallback = () => res.status(409).json({ error: { code: 'REBUILD_L2TP_ACCOUNTS_FAILED', retryAllowed: false } });
        try {
            const result = await service().setRelayAccountExit({ relayId, login, exit });
            if (result?.executionMode !== 'rebuild' || result.status !== 'saved' || result.relayId !== relayId || result.login !== login
                || !isIPv4(result.ip) || typeof result.changed !== 'boolean' || !isDeepStrictEqual(result.exit, exit)) return fallback();
            return res.json({ executionMode: 'rebuild', status: 'saved', relayId, login, ip: result.ip, exit, changed: result.changed });
        } catch (error) {
            const { code } = error ?? {};
            const key = [GEO_CHAIN_UNSUPPORTED, PLAIN_CHAIN_UNVERIFIED].includes(code) && accountExitReason(code);
            if (key) return res.status(409).json({ error: { code, message: t(`network.rebuildPreview.${key}`, res.locals.lang || detectLanguage(req)) } });
            if (code === 'REBUILD_L2TP_ACCOUNTS_EXIT_WRITE_UNCONFIRMED') {
                return res.status(409).json({ error: { code, retryAllowed: false, outcome: 'unknown' } });
            }
            if (blocked.has(code)) return res.status(409).json({ error: { code, retryAllowed: false } });
            if (rejected.has(code) || exitRejected.has(code)) return res.status(409).json({ error: { code } });
            const status = grantEffectStatus(code) || (unavailable.has(code) ? 503 : 0);
            if (status) return res.status(status).json({ error: { code } });
            return fallback();
        }
    };
}

function accountHandler(action, service = createRebuildService) {
    if (!Object.hasOwn(methods, action)) throw new TypeError('Unknown relay account action');
    return async (req, res) => {
        const body = req.body;
        const allowed = action === 'create' ? ['_csrf', 'login', 'password'] : ['_csrf', 'login'];
        if (Object.keys(req.query ?? {}).length || !body || typeof body !== 'object' || Array.isArray(body)
            || Object.keys(body).some(key => !allowed.includes(key)) || typeof body.login !== 'string'
            || (action === 'create' && typeof body.password !== 'string')) return res.status(400).json({ error: { code: invalid } });
        const acknowledge = observe(req);
        try {
            const { login } = body;
            const result = await service()[methods[action]]({ login, ...(action === 'create' && { password: body.password }) });
            const { status, relayCount, sessionsTerminated } = result ?? {};
            const recovered = result?.recovered === true, canceled = status === 'canceled', revocation = action !== 'create';
            if (result?.executionMode !== 'rebuild' || result.login !== login
                || (canceled ? !recovered || (revocation && sessionsTerminated !== 0) : status !== statuses[action])
                || !Number.isSafeInteger(relayCount) || relayCount < 1
                || (revocation && (!Number.isSafeInteger(sessionsTerminated) || sessionsTerminated < 0))) {
                return res.status(409).json({ error: { code: 'REBUILD_L2TP_ACCOUNTS_FAILED', retryAllowed: false } });
            }
            // Only the public receipt crosses this boundary, even if the
            // service starts returning private inventory or transport metadata.
            acknowledge(status);
            return res.status(action === 'create' && !canceled ? 201 : 200).json({ executionMode: 'rebuild', status, login, relayCount,
                ...(recovered && { recovered }),
                ...(revocation && { sessionsTerminated, ...(recovered && { sessionsTerminatedScope: 'request' }) }) });
        } catch (error) {
            const { code } = error ?? {};
            const grantStatus = grantEffectStatus(code);
            if (code === ACCOUNT_EXIT_ASSIGNED) return accountExitAssignedResponse(req, res, error);
            if (grantStatus) {
                if (code === identityChanged && error.retryAllowed !== false && error.outcome !== 'unknown') {
                    return res.status(grantStatus).json({ error: { code, outcome: 'refused',
                        ...(validNodeId(error.nodeId) && { nodeId: error.nodeId }) } });
                }
                return res.status(grantStatus).json({ error: { code, retryAllowed: false,
                    ...((code === identityChanged || error.outcome === 'unknown') && { outcome: 'unknown' }) } });
            }
            if (code === invalid) return res.status(400).json({ error: { code } });
            if (blocked.has(code)) {
                const count = error.confirmedSessionsTerminated;
                return res.status(409).json({ error: { code, retryAllowed: false,
                    ...(action !== 'create' && Number.isSafeInteger(count) && count >= 0 && { confirmedSessionsTerminated: count,
                        ...(error.sessionsTerminatedScope === 'request' && { sessionsTerminatedScope: 'request' }) }) } });
            }
            if (unavailable.has(code)) return res.status(503).json({ error: { code } });
            if (rejected.has(code)) return res.status(409).json({ error: { code } });
            return res.status(409).json({ error: { code: 'REBUILD_L2TP_ACCOUNTS_FAILED', retryAllowed: false } });
        }
    };
}

module.exports = { accountHandler, accountExitHandler, exitPath, invalidAccountRequest: invalid };
