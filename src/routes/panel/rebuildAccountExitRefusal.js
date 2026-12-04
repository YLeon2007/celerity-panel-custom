'use strict';

const { detectLanguage, t } = require('../../middleware/i18n');
const { ACCOUNT_EXIT_ASSIGNED, ACCOUNT_EXIT_ASSIGNED_KEY } = require('../../services/rebuildAccountExitGuard');

function accountExitAssignedResponse(req, res, { retryAllowed } = {}) {
    return res.status(409).json({ error: { code: ACCOUNT_EXIT_ASSIGNED,
        message: t(ACCOUNT_EXIT_ASSIGNED_KEY, res.locals.lang || detectLanguage(req)),
        ...(retryAllowed === false && { retryAllowed: false }) } });
}

module.exports = { accountExitAssignedResponse };
