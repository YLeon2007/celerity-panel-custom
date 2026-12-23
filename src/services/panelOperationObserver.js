'use strict';

const { originMatchesHost } = require('../routes/panel/csrf');
const { kinds, sessionBinding, isSetupNodeId } = require('./rebuildOperationProgress');
const { createRebuildOperationStore } = require('./rebuildOperationStore');

const store = createRebuildOperationStore();
const operationId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
const panelSession = req => !req.apiKey && req.session?.authenticated === true &&
    typeof req.sessionID === 'string' && !!req.sessionID &&
    typeof req.session.adminUsername === 'string' && !!req.session.adminUsername;
const panelOperationSession = req => panelSession(req) && originMatchesHost(req) &&
    [undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site'));
const setupReadSession = req => panelOperationSession(req) &&
    req.get('Authorization') === undefined && req.get('X-API-Key') === undefined;
const defaultBinding = req => sessionBinding(req.sessionID, req.session.adminUsername, require('../../config').SESSION_SECRET);

function readSetupCardJournal(req) {
    const { id, operationId: lookup } = req.params;
    if (!setupReadSession(req) || !isSetupNodeId(id) || !operationId(lookup)) return null;
    return store.get(lookup, defaultBinding(req), { setupNodeId: id });
}

// Public only as a tab-storage discriminator; never an authorization input.
function nodeSetupTabScope(req, secret) {
    if (panelSession(req)) return sessionBinding(req.sessionID, req.session.adminUsername, secret, 'node-setup-tab-v1');
}

// Call only behind the route's stock authorization/CSRF guards. Observation
// cannot grant dispatch, change its return value, or substitute for a receipt.
function observePanelOperation(req, kind, { firstStep, operations = store, binding } = {}) {
    try {
        if (!kinds.includes(kind) || req.get?.('X-Rebuild-Operation-Journal') !== '1') return;
        const id = req.get('X-Rebuild-Operation-Id');
        if (!operationId(id) || !panelOperationSession(req)) return;
        const owner = binding ? binding(req) : defaultBinding(req);
        const nodeId = kind === 'node-setup' && isSetupNodeId(req.params?.id) ? req.params.id : undefined;
        if (owner) return firstStep || nodeId ? operations.track(id, owner, kind, { firstStep, ...(nodeId && { nodeId }) }) : operations.track(id, owner, kind);
    } catch { /* Journal availability is advisory. */ }
}

module.exports = { operationId, panelOperationSession, setupReadSession, readSetupCardJournal, nodeSetupTabScope, observePanelOperation,
    panelJournalBinding: req => panelOperationSession(req) ? defaultBinding(req) : undefined };
