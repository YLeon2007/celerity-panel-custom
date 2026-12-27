'use strict';

const { randomUUID } = require('node:crypto');
const tasks = require('./onboardingSetupTask');
const { requirePanelCsrf } = require('./csrf');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { describeSetupIdentityError, identityError } = require('../../services/nodeSetupIdentityErrors');
const { parseSetupApproval, readSetupIdentity } = require('../../services/nodeSetupIdentity');
const { setupOperationEvents } = require('./setupOperationEvents');
const { CONFLICT_CODE, UserIdConflict, conflictMessage } = require('../../services/hyUserCreation');
const logger = require('../../utils/logger');
const config = require('../../../config');

const path = '/wizard/progress/:taskId';
const member = `${path}/nodes/:nodeId`;
const error = (res, status, code) => res.status(status).json({ code });
const notFound = res => error(res, 404, 'SETUP_IDENTITY_NOT_FOUND');
const waitForFinish = task => task.phase === 'publishing' || (task.phase === 'ready' && task.nodes.every(node => node.state === 'succeeded'));
const noStore = (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('Referrer-Policy', 'no-referrer');
    next();
};

function requireJsonCsrf(req, res, next) {
    const token = req.get('X-CSRF-Token');
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}(?![\s\S])/.test(token)) {
        return error(res, 403, 'CSRF_TOKEN_INVALID');
    }
    return requirePanelCsrf(req, res, next);
}

const scoped = (nodeRequired, handler) => async (req, res) => {
    if (!isRebuildEnabled()) return notFound(res);
    try {
        const task = await tasks.lookup(req, nodeRequired);
        if (!task) return notFound(res);
        return await handler(req, res, task);
    } catch (cause) {
        if (res.headersSent) {
            if (!(cause instanceof UserIdConflict)) logger.error('[Wizard Setup] Accepted operation could not confirm its outcome');
            return;
        }
        if (cause instanceof UserIdConflict) {
            return res.status(409).json({ code: CONFLICT_CODE, error: conflictMessage(res.locals.t) });
        }
        const details = describeSetupIdentityError(cause);
        if (details) {
            const { status, ...body } = details;
            return res.status(status).json(body);
        }
        if (cause?.code === 'WIZARD_SETUP_BUSY') return error(res, 409, cause.code);
        logger.error('[Wizard Setup] Task unavailable');
        return error(res, 503, 'WIZARD_SETUP_UNAVAILABLE');
    }
};

async function setup(req, res, task) {
    const { nodeId } = req.params;
    const selected = task.nodes.find(node => node.state !== 'succeeded');
    if (task.phase !== 'ready' || selected?.id !== nodeId || !['awaiting', 'failed'].includes(selected.state)) {
        return error(res, 409, 'WIZARD_SETUP_BUSY');
    }
    const header = req.get('If-Match');
    const isJson = req.is('application/json');
    if (!isJson) throw identityError('INVALID');
    const { tag } = parseSetupApproval(req.body, header, isJson);
    if (!tag) throw identityError('STALE');
    const rowWith = (source, values) => source.nodes.map(node => node.id === nodeId ? { ...node, code: undefined, links: undefined, ...values } : node);
    const rev = randomUUID();
    const progress = tasks.monitor({ ...task, rev }, 'snapshot', selected);
    const accept = () => { if (!res.headersSent) res.status(202).json({ taskId: task.id }); };
    try {
        const admitted = await tasks.replace(task, { ...task, nodes: rowWith(task, { state: 'running' }) }, {}, rev);
        const { runNodeSetup } = require('./nodes');
        let receipt;
        const result = await runNodeSetup({ nodeId, body: req.body, ifMatch: header, isJson, translate: res.locals.t, progress,
            confirmServiceStart: true, wizardTaskId: admitted.id,
            checkCard(node, options) {
                if (!options.writeConcern || node.active !== false || node.type !== selected.type
                    || node.updatedAt?.getTime() !== selected.stagedAt) throw identityError('STALE');
            },
            onAdmitted(node) {
                if ((node.cascadeRole ?? 'standalone') !== 'standalone' || node.useCustomConfig) throw identityError('REVIEW');
                accept();
            },
            async onSuccess(_node, _result, completion) {
                if (completion?.xray_verification === 'unavailable') return;
                receipt = await require('./onboardingStarterAccess').readInstalledCard(nodeId);
            },
        });
        const success = result.outcome === 'succeeded' && receipt && result.body.xray_verification !== 'unavailable';
        const state = success ? 'succeeded' : result.outcome === 'refused' ? 'failed' : 'unknown';
        const code = tasks.safeCode(result.body.code) ?? (state === 'unknown'
            ? result.body.xray_verification === 'unavailable' ? 'WIZARD_SETUP_XRAY_UNVERIFIED'
                : result.body.xray_status === 'offline' ? 'WIZARD_SETUP_XRAY_OFFLINE' : 'WIZARD_SETUP_OUTCOME_UNKNOWN'
            : state === 'failed' ? 'WIZARD_SETUP_REFUSED' : undefined);
        const links = tasks.linksFor(result.body.links ?? result.body.detail?.links);
        progress.finish(success ? 'succeeded' : result.outcome === 'refused' ? 'refused' : 'unknown');
        const settled = await tasks.replace(admitted, { ...admitted, journal: progress.snapshot(), nodes: rowWith(admitted, { state, code, links,
            setupLog: progress.nodeLog(), ...(success && { receipt }) }) });
        if (!res.headersSent && code === 'SETUP_IDENTITY_APPROVAL_REQUIRED') return res.status(result.status).json({ code, error: result.body.error });
        accept();
        if (success && waitForFinish(settled)) await finish(settled);
    } finally {
        progress.close();
    }
}

async function finish(task, onAdmitted) {
    return require('./onboardingStarterAccess').finish(task, onAdmitted);
}

function mount(router) {
    router.use('/wizard/progress', noStore);
    router.get(path, scoped(false, (req, res, task) => res.render('wizard', {
        step: 'progress', taskId: task.id, error: null, panelDomain: config.PANEL_DOMAIN || '', defaults: null, canPrepareCards: true,
    })));
    router.get(`${path}/status`, scoped(false, (_req, res, task) => res.json(tasks.view(task))));
    router.get(`${member}/identity`, scoped(true, async (req, res, task) => {
        // Status re-entry never performs an identity read, and only exact task
        // members can reach the card reader.
        const node = task.nodes.find(node => node.id === req.params.nodeId);
        if (task.phase !== 'ready' || !['awaiting', 'failed'].includes(node.state)) return error(res, 409, 'WIZARD_SETUP_BUSY');
        return res.json(await readSetupIdentity(req.params.nodeId));
    }));
    router.post(`${member}/setup`, requireJsonCsrf, scoped(true, setup));
    router.post(`${path}/finish`, requireJsonCsrf, scoped(false, async (_req, res, task) => {
        // Explicit recovery is limited to verified nodes' starter access or
        // DB-only publication; neither this path nor any GET invokes Setup.
        if (!waitForFinish(task) || tasks.active.has(task.id)) return error(res, 409, 'WIZARD_SETUP_BUSY');
        await finish(task, () => res.status(202).json({ taskId: task.id }));
    }));
}

function mountEvents(router) {
    router.get(`${path}/events`, setupOperationEvents(async req => {
        if (!isRebuildEnabled()) return null;
        const task = await tasks.lookup(req);
        return task ? tasks.view(task).progress : null;
    }, { subscribe: tasks.observe }));
}

module.exports = { mount, mountEvents };