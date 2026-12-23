'use strict';

const { publicProgress, withL2tpProgress, l2tpProgress } = require('../../services/rebuildInstallProgress');
const path = '/rebuild/relays/:id/l2tp/install/progress';

async function readProgress(id) {
    const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
    return State.findOne({ node: id, status: { $in: ['installing', 'installed'] }, desiredState: 'installed' })
        .select('status installProgress -_id').read('primary').readConcern('majority')
        .setOptions({ timeoutMS: 1500, maxTimeMS: 1200 }).lean();
}

function handler(read = readProgress) {
    return async (req, res) => {
        if (req.method !== 'GET') return res.set('Allow', 'GET').status(405).end();
        if (req.session?.authenticated !== true || !req.sessionID) return res.status(403).end();
        const id = req.params.id;
        if (typeof id !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(id) || req.url.includes('?')) return res.status(400).end();
        try {
            return res.json({ nodeId: id, installProgress: publicProgress(await read(id)) });
        } catch { return res.status(503).end(); }
    };
}
// Route-local journal, after the stock authentication/CSRF/onboarding gates.
// Observe the handler's existing DTO, never its request body, raw error or SSH
// output. No new status, validation, or retry authority is introduced here.
function observedRoute(kind, action, classify) {
    return async (req, res, next) => {
        if (req.headers?.['x-rebuild-operation-journal'] !== '1') return action(req, res, next, () => {});
        let observer;
        try {
            observer = require('../../services/panelOperationObserver').observePanelOperation(req, kind, { firstStep: 'snapshot' });
        } catch { /* Advisory startup failures do not change dispatch. */ }
        if (!observer) return action(req, res, next, () => {});
        return withL2tpProgress(kind, observer, async () => {
            const journal = l2tpProgress(kind);
            let disposition, body;
            const acknowledge = result => { disposition = result; };
            const json = res.json;
            if (classify) res.json = function (value) {
                const reply = json.call(this, value);
                body = value;
                return reply;
            };
            try {
                if (kind === 'l2tp-cancel') journal.plan(['snapshot', 'finish']);
                const result = await action(req, res, next, acknowledge, observer);
                try { disposition ??= classify?.(req, res, body); } catch { /* Unknown. */ }
                if (disposition === 'succeeded') journal.advance('finish');
                return result;
            } catch (error) {
                disposition = undefined;
                throw error;
            } finally {
                if (classify) res.json = json;
                try { void Promise.resolve(observer.finish(disposition ?? 'unknown')).catch(() => {}); }
                catch { /* Preserve the original handler result/throw. */ }
            }
        });
    };
}

function dispositionFor(statuses, matches = () => true) {
    return (req, res, body) => {
        if (res.statusCode >= 200 && res.statusCode < 300 && body?.executionMode === 'rebuild'
            && statuses.includes(body.status) && matches(req, body) && !body.error && body.retryAllowed !== false) return 'succeeded';
        const error = body?.error;
        if (res.statusCode === 409 && error?.outcome === 'rolled_back') return 'rolled-back';
        if (error?.outcome === 'unknown' || body?.outcome === 'unknown') return;
        if (error?.outcome === 'refused' && error.retryAllowed !== false) return 'refused';
        if (error?.code === 'REBUILD_INVALID_REQUEST' || error?.code === 'REBUILD_L2TP_ACCOUNTS_INVALID_REQUEST'
            || error?.code === 'REBUILD_L2TP_REMOVE_CONFIRMATION_REQUIRED') return 'refused';
    };
}

module.exports = { path, handler, observedRoute, dispositionFor };
