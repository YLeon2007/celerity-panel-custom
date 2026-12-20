'use strict';

const { originMatchesHost } = require('../routes/panel/csrf');
const { kinds, sessionBinding } = require('./rebuildOperationProgress');
const { createRebuildOperationStore } = require('./rebuildOperationStore');

const store = createRebuildOperationStore();
const operationId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
const panelOperationSession = req => !req.apiKey && req.session?.authenticated === true &&
    typeof req.sessionID === 'string' && !!req.sessionID &&
    typeof req.session.adminUsername === 'string' && !!req.session.adminUsername && originMatchesHost(req) &&
    [undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site'));

// Call only behind the route's stock authorization/CSRF guards. Observation
// cannot grant dispatch, change its return value, or substitute for a receipt.
function observePanelOperation(req, kind, { firstStep, operations = store, binding } = {}) {
    try {
        if (!kinds.includes(kind) || req.get?.('X-Rebuild-Operation-Journal') !== '1') return;
        const id = req.get('X-Rebuild-Operation-Id');
        if (!operationId(id) || !panelOperationSession(req)) return;
        const owner = binding ? binding(req) : sessionBinding(req.sessionID, req.session.adminUsername, require('../../config').SESSION_SECRET);
        if (owner) return firstStep ? operations.track(id, owner, kind, { firstStep }) : operations.track(id, owner, kind);
    } catch { /* Journal availability is advisory. */ }
}

module.exports = { operationId, panelOperationSession, observePanelOperation };
