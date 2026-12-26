'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');
const { createAdminAccounts, AdminAccountError, validId } = require('../../services/panelAdminAccounts');
const { originMatchesHost, requirePanelCsrf } = require('./csrf');

function sendError(res, status, code, blocker) {
    return res.status(status).json({ code, ...(blocker && { blocker }) });
}

function createAdminAccountsRouter({ accounts } = {}) {
    const router = express.Router();
    const mutationLimiter = rateLimit({
        windowMs: 10 * 60 * 1000,
        max: 8,
        standardHeaders: true,
        legacyHeaders: false,
        keyGenerator: req => req.session.adminId,
        handler: (_req, res) => sendError(res, 429, 'rateLimited'),
    });
    router.use((req, res, next) => {
        res.set('Cache-Control', 'no-store');
        if (req.session?.authenticated !== true || typeof req.sessionID !== 'string' || !req.sessionID
            || !validId(req.session.adminId) || req.apiKey
            || req.get('X-API-Key') !== undefined || req.get('Authorization') !== undefined) {
            return sendError(res, 401, 'sessionRequired');
        }
        if (!originMatchesHost(req) || ![undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site'))) {
            return sendError(res, 403, 'originInvalid');
        }
        next();
    });

    const handle = (status, callback) => async (req, res) => {
        try {
            accounts ??= createAdminAccounts();
            return res.status(status).json(await callback(accounts, req));
        } catch (error) {
            if (error instanceof AdminAccountError) return sendError(res, error.status, error.code, error.blocker);
            // Driver/validation errors can contain query values, documents and credentials.
            return sendError(res, 503, 'unavailable');
        }
    };

    router.get('/', handle(200, async (service, req) => ({ admins: await service.list(req.session) })));
    const checkCsrf = (req, res, next) => {
        const token = req.get('X-CSRF-Token') || req.body?._csrf;
        // The shared comparator expects the issued ASCII token format.
        const validToken = value => typeof value === 'string' && /^[A-Za-z0-9_-]+(?![\s\S])/.test(value);
        if (!validToken(token) || !validToken(req.session.panelCsrfToken)) return sendError(res, 403, 'CSRF_TOKEN_INVALID');
        return requirePanelCsrf(req, res, next);
    };
    router.post('/', checkCsrf, mutationLimiter,
        handle(201, (service, req) => service.create(req.session, req.body)));
    router.post('/:id/password', checkCsrf, mutationLimiter,
        handle(200, (service, req) => service.resetPassword(req.session, req.params.id, req.body, req.sessionStore)));
    router.delete('/:id', checkCsrf, mutationLimiter,
        handle(200, (service, req) => service.remove(req.session, req.params.id, req.body, req.sessionStore)));
    return router;
}

module.exports = createAdminAccountsRouter();
module.exports.createAdminAccountsRouter = createAdminAccountsRouter;
