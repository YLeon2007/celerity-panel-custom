'use strict';

const router = require('express').Router();
const { checkIpWhitelist } = require('./helpers');
const { panelOperationSession } = require('../../services/panelOperationObserver');

function noStore(_req, res, next) {
    res.set('Cache-Control', 'no-store');
    next();
}

router.get('/maintenance/operations/:id', noStore, checkIpWhitelist, (req, res) => {
    const { readMaintenance } = require('../../services/maintenanceProgress');
    const row = readMaintenance(req, req.params.id, req.query.kind);
    return row ? res.json(row) : res.status(404).end();
});

router.get('/settings/update-status', (req, res, next) => {
    if (!Object.keys(req.query).length) return next('route'); // Preserve the stock status endpoint.
    return next();
}, noStore, checkIpWhitelist, async (req, res) => {
    const unavailable = () => res.status(404).json({ error: 'Operation not found' });
    if (Object.keys(req.query).length !== 1 || typeof req.query.operationId !== 'string') return unavailable();
    try {
        // Mounted after the early fresh-session gate and before API-key auth.
        // An exact read can resume after a new login, but remains session-only.
        if (!panelOperationSession(req) || req.get('X-API-Key') !== undefined || req.get('Authorization') !== undefined) {
            return unavailable();
        }
        const operation = await require('../../services/updateService').readExactUpdate(req.query.operationId);
        return operation ? res.json(operation) : unavailable();
    } catch (_) {
        return unavailable();
    }
});

module.exports = router;