'use strict';

const { isChainOperationId, readChainSubscriptionCheck } = require('../services/rebuildChainSubscriptionReadback');
const cookieParser = require('cookie-parser');
const { originMatchesHost } = require('./panel/csrf');

const checkPath = '/rebuild/chain-drafts/:batchId/checks/:operationId';
const isChainCheckPath = path => /^\/rebuild\/chain-drafts\/[a-f0-9-]{36}\/checks\/[a-f0-9-]{36}(?![\s\S])/.test(path);
const authority = new WeakMap();
const isNodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);

// Use the same signed SID and live authority as the panel, but do not enter
// express-session (which touches Redis) or API-key auth (which records usage).
function chainCheckSession({ store, secret, sessions, redisReady }) {
    const parse = cookieParser(secret);
    return (req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.removeHeader('Access-Control-Allow-Origin');
        if (req.method !== 'GET' || Object.keys(req.query).length) return res.sendStatus(404);
        if (req.get('Authorization') || req.get('X-API-Key') || !originMatchesHost(req) ||
            ![undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site'))) return res.sendStatus(403);
        if (!redisReady()) return res.sendStatus(503);
        return parse(req, res, async error => {
            if (error) return res.sendStatus(503);
            const sid = req.signedCookies?.['connect.sid'];
            if (typeof sid !== 'string' || !sid) return res.sendStatus(401);
            try {
                const session = await sessions.getStoredSession(store, sid);
                // Never let a legacy session into the authority adoption path.
                if (!sessions.binding(session)) return res.sendStatus(401);
                const lease = await sessions.acquireResponseLease({ session, sessionID: sid }, res);
                if (!lease?.admitted || lease.signal.aborted) {
                    lease?.close();
                    return res.sendStatus(401);
                }
                req.session = session;
                req.sessionID = sid;
                authority.set(req, lease);
                const dispose = () => {
                    res.off('finish', dispose);
                    res.off('close', dispose);
                    authority.delete(req);
                    lease.close();
                };
                res.once('finish', dispose);
                res.once('close', dispose);
                return next();
            } catch {
                return res.sendStatus(503);
            }
        });
    };
}

function chainApplyWitness(linkId, nodes, startedAt, confirmedAt, session) {
    const nodeIds = Array.isArray(nodes) && nodes.length <= 33 && nodes.map(node => node?.nodeId);
    const { adminId, authVersion } = session ?? {};
    if (!isNodeId(linkId) || !nodeIds || nodeIds.length < 2 || !nodeIds.every(isNodeId) || new Set(nodeIds).size !== nodeIds.length ||
        !Number.isSafeInteger(startedAt) || !Number.isSafeInteger(confirmedAt) || startedAt >= confirmedAt ||
        !isNodeId(adminId) || !Number.isSafeInteger(authVersion) || authVersion < 0 || !nodes.some(node => Array.isArray(node.profiles) &&
            node.profiles.some(profile => ['create', 'replace'].includes(profile?.change)))) return;
    return { linkId, nodeIds, startedAt, confirmedAt, adminId, authVersion };
}

function mountRebuildChainSubscriptionCheck(router, { Link, lockNoStore, read, chainSession, draftOrigin,
    applyStatuses, journalBinding, now = Date.now, readCheck = readChainSubscriptionCheck,
    liveAuthority = req => {
        const lease = authority.get(req);
        return lease?.admitted === true && lease.signal.aborted === false &&
            lease.pin?.version === req.session?.authVersion &&
            (req.session?.cookie?.expires == null || new Date(req.session.cookie.expires).getTime() > now());
    } }) {
    router.get(checkPath, lockNoStore, read, chainSession, draftOrigin, async (req, res) => {
        const { batchId, operationId } = req.params;
        if (req.method !== 'GET' || !isChainOperationId(batchId) || !isChainOperationId(operationId) ||
            Object.keys(req.query).length) return res.sendStatus(404);
        const row = applyStatuses.get(operationId);
        const own = () => liveAuthority(req) && row?.status === 'succeeded' && row.expires > now() && row.sessionId === req.sessionID &&
            row.actor === req.session.adminUsername && Boolean(row.chainCheck) && row.chainCheck.adminId === req.session.adminId &&
            row.chainCheck.authVersion === req.session.authVersion && applyStatuses.get(operationId) === row;
        if (!own()) return res.sendStatus(404);
        try {
            const owner = journalBinding(req);
            if (!owner) return res.sendStatus(403);
            const reply = await readCheck({ Link, owner, batchId, operationId, apply: row.chainCheck });
            if (!own()) return res.sendStatus(404);
            const settled = reply?.batchId === batchId && reply.operationId === operationId && reply.applied === 'settled';
            return res.json({ batchId, operationId, applied: settled ? 'settled' : 'unverified',
                traffic: { main: 'unverified', geo: settled && reply.traffic?.geo === 'not-applicable' ? 'not-applicable' : 'unverified' },
                subscription: 'unverified' });
        } catch {
            // No error or backend data is sent to the operator or logger.
            return res.sendStatus(503);
        }
    });
}

module.exports = { isChainCheckPath, chainCheckSession, chainApplyWitness, mountRebuildChainSubscriptionCheck };
