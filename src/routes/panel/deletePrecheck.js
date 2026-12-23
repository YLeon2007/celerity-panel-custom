'use strict';

const { originMatchesHost } = require('./csrf');
const { inspectDeletePrecheck, validId } = require('../../services/deletePrecheck');

// Match raw segments so malformed escapes cannot throw in Express's parameter
// decoder before this private route sets no-store and rejects the input.
const path = /^\/panel\/delete-precheck\/[^/]*\/[^/]*$/;
const error = (res, status, code) => res.status(status).json({ error: { code } });
function noStore(req, res, next) {
    if (req.path.startsWith('/panel/delete-precheck/')) res.set('Cache-Control', 'no-store');
    next();
}

function mount(app, {
    getDb = () => require('mongoose').connection.db,
    env = process.env,
    // Same whitelist as the panel, not a second interpretation of forwarded
    // addresses. The deployment must enforce the shared ingress boundary.
    ipWhitelist = (req, res, next) => require('./helpers').checkIpWhitelist(req, res, next),
} = {}) {
    app.all(path, (req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.removeHeader('Access-Control-Allow-Origin');
        res.removeHeader('Access-Control-Allow-Credentials');
        if (req.method !== 'GET') return error(res.set('Allow', 'GET'), 405, 'method-not-allowed');
        if (req.session?.authenticated !== true || typeof req.sessionID !== 'string' || !req.sessionID || typeof req.session.adminUsername !== 'string' ||
            !req.session.adminUsername.trim() || req.apiKey || req.get('X-API-Key') !== undefined ||
            req.get('Authorization') !== undefined || ![undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site')) ||
            !originMatchesHost(req)) return error(res, 403, 'panel-session-required');
        return next();
    }, ipWhitelist, async (req, res) => {
        const [, , , kind, id] = req.path.split('/');
        if (!['node', 'link'].includes(kind) || !validId(id) || req.originalUrl.includes('?')) {
            return error(res, 400, 'invalid-target');
        }
        try {
            // Do not give private inventory a cache validator or let a stale
            // 304 be mistaken for a fresh observation of row absence.
            return await inspectDeletePrecheck({ db: getDb(), env, kind, id: id.toLowerCase(),
                owner: { sessionId: req.sessionID, actor: req.session.adminUsername },
                reply: result => res.type('application/json').end(JSON.stringify(result)) });
        } catch {
            // If the exact target read itself failed, neither presence value
            // is defensible. There is no inventory DTO for this failure.
            return error(res, 503, 'precheck-unavailable');
        }
    });
}

module.exports = { mount, noStore };
