'use strict';
const { requirePanelCsrf } = require('./csrf');
const { setupReadSession } = require('../../services/panelOperationObserver');
const { sessionBinding } = require('../../services/rebuildOperationProgress');
const { createDefaultUpdates, validOperationId } = require('../../services/nodeBinaryUpdates');
const { startPanelOperation, adminAdmissionStatus } = require('../../services/panelAdminAdmission');

function mountNodeBinaryUpdates(router, options = {}) {
    let service = options.service;
    const getService = () => service ??= createDefaultUpdates();
    const path = '/broadcast-updates';
    const auth = (req, res, next) => {
        res.set('Cache-Control','no-store');
        if (!setupReadSession(req)) return res.status(401).json({ code:'PANEL_SESSION_REQUIRED' });
        res.locals.binaryUpdateOwner = sessionBinding(req.sessionID, req.session.adminUsername,
            options.sessionSecret ?? require('../../../config').SESSION_SECRET, 'node-binary-updates-v1');
        next();
    };
    const lookup = async (req, res) => {
        const { operationId } = req.params;
        if (operationId !== undefined && !validOperationId(operationId)) return res.status(404).json({ operation:null });
        try {
            const owner = res.locals.binaryUpdateOwner;
            const operation = operationId ? await getService().get(owner, operationId) : await getService().current(owner);
            return res.status(operationId && !operation ? 404 : 200).json({ operation });
        } catch { return res.status(503).json({ code:'UPDATE_UNAVAILABLE' }); }
    };
    router.get(`${path}/current`, auth, lookup);
    router.get(`${path}/:operationId`, auth, lookup);
    router.post(path, auth, requirePanelCsrf, async (req, res) => {
        if (!req.is('application/json')) return res.status(400).json({ code:'INVALID_REQUEST' });
        try {
            const operation = await getService().start(res.locals.binaryUpdateOwner, req.body,
                claim => (options.admitPanel ?? startPanelOperation)(req, 'node-binary-update', {}, claim));
            return res.status(202).json({ operation });
        } catch (error) {
            const code = error?.code;
            const status = adminAdmissionStatus(error);
            if (status) return res.status(status).json({ code });
            if (code === 'INVALID_REQUEST' || code === 'INVALID_NODES') return res.status(400).json({ code });
            if (code === 'UPDATE_BUSY') return res.status(409).json({ code });
            return res.status(503).json({ code:'UPDATE_UNAVAILABLE' });
        }
    });
}
module.exports = { mountNodeBinaryUpdates };
