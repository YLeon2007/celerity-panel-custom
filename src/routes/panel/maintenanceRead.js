'use strict';

const router = require('express').Router();
const { checkIpWhitelist } = require('./helpers');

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
        const { maintenanceBinding } = require('../../services/maintenanceProgress');
        const binding = maintenanceBinding(req);
        if (!binding) return unavailable();
        const operation = await require('../../services/updateService').readExactUpdate(req.query.operationId, binding);
        return operation ? res.json(operation) : unavailable();
    } catch (_) {
        return unavailable();
    }
});

module.exports = router;