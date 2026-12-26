const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const express = require('express');
const rateLimit = require('express-rate-limit');
const router = express.Router();

const HyNode = require('../../models/hyNodeModel');
const Settings = require('../../models/settingsModel');
const cryptoService = require('../../services/cryptoService');
const sshKeyService = require('../../services/sshKeyService');
const { withNodeWriterFence, describeRoleError } = require('../../services/rebuildRelayRoleGuard');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { transactOnce } = require('../../services/rebuildRelayInstallTransaction');
const config = require('../../../config');
const logger = require('../../utils/logger');
const { invalidateOnboardingCache } = require('./helpers');
const { requirePanelCsrf } = require('./csrf');
const { invalidateNodesCache } = require('../../utils/helpers');
const { operationId } = require('../../services/panelOperationObserver');
const tasks = require('./onboardingSetupTask');

// Rate limiter for wizard POST actions (SSH credentials + node creation)
const wizardLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
        res.redirect('/panel/wizard?error=' + encodeURIComponent(res.locals.t?.('wizard.tooManyRequests') || 'Too many requests. Try again later.'));
    },
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const saveOutcomeUnconfirmed = () => new Error('WIZARD_CARD_SAVE_UNCONFIRMED');
const matchesEndpoint = (node, { host, port, username, type }) => node?.ip === host && node.type === type
    && (node.ssh?.port ?? 22) === port && (node.ssh?.username ?? 'root') === username;
const hasSshCredentials = node => !!(node?.ssh?.password || node?.ssh?.privateKey);

// Stage under the same singleton writer as ordinary card mutations. Existing
// cards are only read, and no installer or SSH capability is used here.
async function saveCards(nodes, owner) {
    const outcome = await withNodeWriterFence(async (options, verify) => {
        if (!options.writeConcern) throw saveOutcomeUnconfirmed();
        const { completed, setupTask } = await tasks.readDeployment();
        if (completed === true) return {};
        if (setupTask && (!owner || owner !== setupTask.owner)) throw tasks.busy();
        if (setupTask && setupTask.phase !== 'staging') return { task: setupTask };
        const staged = owner ? tasks.stagingPin(nodes) : null;
        if (setupTask && setupTask.staged !== staged) throw tasks.busy();
        const saved = [], candidates = [];
        for (const data of nodes) {
            const existing = await primary(HyNode.findOne({ ip: data.ip, type: data.type }));
            const endpoint = { host: data.ip, type: data.type, port: data.ssh.port, username: data.ssh.username };
            if (existing && !matchesEndpoint(existing, endpoint)) {
                throw Object.assign(new Error('Existing card endpoint mismatch'), { code: 'WIZARD_CARD_ENDPOINT_MISMATCH' });
            }
            if (existing && !hasSshCredentials(existing)) {
                throw Object.assign(new Error('Existing card has no saved SSH credentials'), { code: 'WIZARD_CARD_SSH_MISSING' });
            }
            if (owner && existing && existing.active !== false) {
                throw Object.assign(new Error('Existing card is active'), { code: 'WIZARD_CARD_ACTIVE' });
            }
            candidates.push({ data, existing, endpoint });
        }
        // Install admission is impossible until every staged card is confirmed.
        await verify();
        const task = owner ? setupTask ?? await tasks.replace(null, tasks.newTask(owner, staged)) : null;
        for (const { data, existing, endpoint } of candidates) {
            await verify();
            const card = existing ?? await new HyNode({ ...data, active: false }).save(options);
            const id = String(card._id);
            if (!/^[a-f0-9]{24}(?![\s\S])/.test(id)) throw saveOutcomeUnconfirmed();
            const current = await primary(HyNode.findById(id));
            if (String(current?._id) !== id || !matchesEndpoint(current, endpoint) || !hasSshCredentials(current)
                || ((!existing || owner) && current.active !== false)) throw saveOutcomeUnconfirmed();
            if (task && !Number.isFinite(current.updatedAt?.getTime?.())) throw saveOutcomeUnconfirmed();
            saved.push({ id, type: data.type, name: tasks.displayName(current.name, data.name), state: 'awaiting',
                ...(task && { stagedAt: current.updatedAt.getTime() }) });
        }
        await verify();
        if (task) return { task: await tasks.replace(task, { ...task, phase: 'ready', nodes: saved }) };
        const at = new Date();
        const ack = await Settings.updateOne({ ...tasks.unfinished, [tasks.key]: { $exists: false } }, { $set: {
            'deployment.completed': true, 'deployment.profile': 'self-host', 'deployment.completedAt': at,
        } }, options);
        const { deployment } = await primary(Settings.findById('settings')) ?? {};
        if (ack?.acknowledged !== true || ack.matchedCount !== 1 || deployment?.completed !== true
            || deployment.profile !== 'self-host' || deployment.completedAt?.getTime() !== at.getTime()) throw saveOutcomeUnconfirmed();
        await verify();
        return { ids: saved.map(node => node.id) };
    }, owner ? { allowStaleUnlock: false } : undefined);
    invalidateOnboardingCache();
    return outcome;
}

// Classic has no shared writer fence here. Use only a database transaction:
// the Settings CAS serializes onboarding, and Mongo's unique (ip,type) index
// arbitrates with other card writers. Never adopt or edit a matching card.
async function saveClassicCards(nodes) {
    const ids = await transactOnce(HyNode, Settings, async session => {
        const ack = await Settings.updateOne({ _id: 'settings', $expr: { $eq: ['$deployment.completed', false] },
            [tasks.key]: { $exists: false } }, { $set: {
            'deployment.completed': true, 'deployment.profile': 'self-host', 'deployment.completedAt': new Date(),
        } }, { session, timeoutMS: 5000 });
        if (ack?.acknowledged !== true || ack.matchedCount !== 1 || ack.modifiedCount !== 1) throw saveOutcomeUnconfirmed();

        const saved = [];
        for (const data of nodes) {
            const card = await new HyNode({ ...data, active: false }).save({ session });
            saved.push(String(card._id));
        }

        // Check the existing index while the inserts hold transaction write
        // locks. A schema declaration or an index still building is not proof.
        // This check neither creates nor repairs database schema.
        const indexes = await HyNode.db.db.runCursorCommand({ listIndexes: HyNode.collection.name, includeBuildUUIDs: true },
            { readPreference: 'primary', timeoutMS: 5000 }).toArray();
        if (!indexes.some(index => index.unique === true && !Object.hasOwn(index, 'buildUUID') && !index.collation
            && isDeepStrictEqual(Object.entries(index.key ?? {}), [['ip', 1], ['type', 1]])
            && isDeepStrictEqual(index.partialFilterExpression, { ip: { $type: 'string' } }))) throw saveOutcomeUnconfirmed();
        return saved;
    });
    invalidateOnboardingCache();
    return { ids };
}

async function completeOnboarding(req, profile) {
    const abandoned = await withNodeWriterFence(async (options, verify) => {
        const { completed, setupTask } = await tasks.readDeployment();
        if (completed) return;
        const extra = { 'deployment.completed': true, 'deployment.profile': profile, 'deployment.completedAt': new Date() };
        await verify();
        if (setupTask) {
            if (profile || !options.writeConcern || tasks.ownerFor(req) !== setupTask.owner
                || !['staging', 'ready'].includes(setupTask.phase)
                || setupTask.nodes.some(node => !['awaiting', 'failed'].includes(node.state))) throw tasks.busy();
            await tasks.replace(setupTask, { ...setupTask, phase: 'abandoned' }, extra);
            return true;
        } else {
            const ack = await Settings.updateOne({ ...tasks.unfinished, [tasks.key]: { $exists: false } }, { $set: extra }, tasks.writing);
            if (ack?.acknowledged !== true || ack.matchedCount !== 1) throw tasks.busy();
        }
    });
    invalidateOnboardingCache();
    logger.info(`[Wizard] Onboarding completed with profile: ${profile}`);
    return abandoned;
}

const transferable = ({ completed, setupTask: task }) => completed !== true
    && typeof task?.owner === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(task.owner)
    && operationId(task.id) && operationId(task.rev) && !['succeeded', 'abandoned'].includes(task.phase);

async function resumeTask(req, res, { offerHandoff = false } = {}) {
    const owner = tasks.ownerFor(req);
    if (!owner) return false;
    const deployment = await tasks.readDeployment(), task = deployment.setupTask;
    if (offerHandoff && transferable(deployment) && task.owner !== owner) {
        res.set('Referrer-Policy', 'no-referrer');
        res.render('wizard', { step: 'handoff', handoff: { id: task.id, rev: task.rev },
            panelDomain: config.PANEL_DOMAIN || '', defaults: null, error: null, canPrepareCards: true });
        return true;
    }
    if (task?.owner !== owner || ['staging', 'abandoned'].includes(task.phase)) return false;
    res.redirect(303, tasks.path(task.id));
    return true;
}

async function formError(req, res, err) {
    if (isRebuildEnabled() && await resumeTask(req, res)) return;
    const t = res.locals.t;
    const conflict = describeRoleError(err, t);
    const message = conflict?.message || (err.code === 'WIZARD_SETUP_BUSY'
        ? t?.('wizard.setupBusy') || 'Onboarding Setup is already pending.'
        : t?.('wizard.selfHostUnconfirmed') || 'The wizard could not confirm the result.');
    return res.redirect(303, '/panel/wizard?error=' + encodeURIComponent(message));
}

/**
 * Check if onboarding is already completed.
 * If so, redirect to dashboard — prevents re-running the wizard.
 * Returns true if redirected (caller should return early).
 */
async function redirectIfCompleted(req, res) {
    const settings = await Settings.get();
    if (settings.deployment?.completed) {
        // Also recover a stale Classic cache after a lost Save response.
        if (!isRebuildEnabled()) invalidateOnboardingCache();
        res.redirect('/panel');
        return true;
    }
    return false;
}

// ─── Step 1: Choose scenario ──────────────────────────────────────────────────

// GET /panel/wizard
router.get('/wizard', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (isRebuildEnabled() && await resumeTask(req, res, { offerHandoff: true })) return;
    if (await redirectIfCompleted(req, res)) return;

    res.render('wizard', {
        step: 'scenario',
        canPrepareCards: isRebuildEnabled(),
        error: req.query.error || null,
        panelDomain: config.PANEL_DOMAIN || '',
        defaults: null,
    });
});

router.post('/wizard/handoff', wizardLimiter, requirePanelCsrf, async (req, res) => {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    if (!isRebuildEnabled()) return res.sendStatus(404);
    const owner = tasks.ownerFor(req);
    if (!owner) return res.sendStatus(403);
    const { taskId, rev } = req.body ?? {};
    if (!operationId(taskId) || !operationId(rev)) return res.status(400).json({ code: 'WIZARD_SETUP_INVALID_TASK' });
    try {
        const deployment = await tasks.readDeployment(), task = deployment.setupTask;
        if (!transferable(deployment) || task.id !== taskId) return res.sendStatus(404);
        if (task.rev !== rev || tasks.active.has(task.id) || task.owner === owner) throw tasks.busy();
        const taken = await tasks.replace(task, { ...task, owner });
        return res.redirect(303, taken.phase === 'staging' ? '/panel/wizard/self-host' : tasks.path(taken.id));
    } catch (error) {
        if (error?.code === 'WIZARD_SETUP_BUSY') return res.status(409).json({ code: error.code });
        logger.error('[Wizard Setup] Task handoff not confirmed');
        return res.status(503).json({ code: 'WIZARD_SETUP_UNAVAILABLE' });
    }
});

// POST /panel/wizard/scenario
router.post('/wizard/scenario', wizardLimiter, requirePanelCsrf, async (req, res) => {
    if (await redirectIfCompleted(req, res)) return;

    const scenario = req.body.scenario;

    if (scenario !== 'self-host' && scenario !== 'remote') {
        return res.redirect('/panel/wizard?error=' + encodeURIComponent(res.locals.t?.('wizard.selectDeploymentOption') || 'Please select a deployment option'));
    }

    try {
        if (scenario === 'remote') {
            await completeOnboarding(req, 'remote');
            return res.redirect(303, '/panel/nodes/add');
        }

        // Choosing a scenario does not save any node or deployment state.
        return res.redirect(303, '/panel/wizard/self-host');
    } catch (err) {
        return formError(req, res, err);
    }
});

// ─── Step 2: Self-host configuration ─────────────────────────────────────────

// GET /panel/wizard/self-host
router.get('/wizard/self-host', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (isRebuildEnabled() && await resumeTask(req, res)) return;
    if (await redirectIfCompleted(req, res)) return;

    res.render('wizard', {
        step: 'self-host',
        canPrepareCards: isRebuildEnabled(),
        error: req.query.error || null,
        panelDomain: config.PANEL_DOMAIN || '',
        defaults: {
            hyPort:      443,
            hyDomain:    config.PANEL_DOMAIN || '',
            xrayPort:    8443,
        },
    });
});

// POST /panel/wizard/self-host
router.post('/wizard/self-host', wizardLimiter, requirePanelCsrf, async (req, res) => {
    const rebuild = isRebuildEnabled();
    if (rebuild && await redirectIfCompleted(req, res)) return;
    const t = (key, fallback) => {
        const fullKey = `wizard.${key}`, translated = res.locals.t?.(fullKey);
        return translated && translated !== fullKey ? translated : fallback;
    };
    const refuse = message => res.redirect(rebuild ? 302 : 303, '/panel/wizard/self-host?error=' + encodeURIComponent(message));
    try {
        const requested = req.body?.selfHostAction;
        if (!rebuild && requested !== 'save-cards') {
            return refuse(t('classicSaveOnlyHint', 'Classic can only save inactive cards. Configure the server manually.'));
        }
        if (!rebuild) {
            const settings = await primary(Settings.findById('settings').select('deployment.completed')).lean();
            if (settings?.deployment?.completed === true) {
                invalidateOnboardingCache();
                return res.redirect(303, '/panel');
            }
        }
        const action = rebuild && requested === undefined ? 'setup' : requested;
        if (!['setup', 'save-cards'].includes(action)) {
            return refuse(t('selfHostActionUnavailable', 'This wizard action is unavailable. Reload the form.'));
        }
        const owner = action === 'setup' ? tasks.ownerFor(req) : null;
        if (action === 'setup' && !owner) return res.status(403).json({ code: 'SETUP_IDENTITY_SESSION_REQUIRED' });
        const installHysteria = req.body.installHysteria === 'on';
        const installXray     = req.body.installXray     === 'on';

        if (!installHysteria && !installXray) {
            return res.redirect('/panel/wizard/self-host?error=' + encodeURIComponent(res.locals.t?.('wizard.noProtocolSelected') || 'Please select at least one protocol.'));
        }

        // SSH credentials
        const sshIp       = (req.body['ssh.ip']       || '').trim();
        const sshPort     = parseInt(req.body['ssh.port'])     || 22;
        const sshUsername = (req.body['ssh.username']  || 'root').trim();
        const sshPassword    = (req.body['ssh.password']    || '').trim();
        const sshPrivateKeyRaw = (req.body['ssh.privateKey'] || '').trim();

        if (!sshIp) {
            return res.redirect('/panel/wizard/self-host?error=' + encodeURIComponent(res.locals.t?.('wizard.serverAddressRequired') || 'Server IP or hostname is required'));
        }

        if (!sshPassword && !sshPrivateKeyRaw) {
            return res.redirect('/panel/wizard/self-host?error=' + encodeURIComponent(res.locals.t?.('wizard.sshAuthRequired') || 'SSH password or private key is required'));
        }

        let encryptedPrivateKey = '';
        if (sshPrivateKeyRaw) {
            if (!sshKeyService.isValidPrivateKey(sshPrivateKeyRaw)) {
                return res.redirect('/panel/wizard/self-host?error=' + encodeURIComponent(res.locals.t?.('wizard.invalidSshPrivateKey') || 'Invalid SSH private key format'));
            }
            encryptedPrivateKey = cryptoService.encrypt(sshPrivateKeyRaw);
        }

        const encryptedPassword = sshPassword ? cryptoService.encrypt(sshPassword) : '';

        const resolvedSsh = {
            port:       sshPort,
            username:   sshUsername,
            password:   encryptedPassword,
            privateKey: encryptedPrivateKey,
        };

        // Build list of nodes to create
        const nodesToCreate = [];

        if (installHysteria) {
            const hyPort      = parseInt(req.body['hy.port'])      || 443;
            const hyDomain    = (req.body['hy.domain']    || config.PANEL_DOMAIN || '').trim();

            nodesToCreate.push({
                type:              'hysteria',
                name:              'Local Hysteria',
                ip:                sshIp,
                domain:            hyDomain,
                port:              hyPort,
                portRange:         '',
                statsPort:         9999,
                statsSecret:       cryptoService.generateNodeSecret(),
                ssh:               resolvedSsh,
                cascadeRole:       'standalone',
            });
        }

        if (installXray) {
            const xrayPort = parseInt(req.body['xray.port']) || 8443;
            const xrayTransport   = (req.body['xray.transport']   || 'tcp').trim();
            const xrayFingerprint = (req.body['xray.fingerprint'] || 'random').trim();
            const xrayFlow        = (req.body['xray.flow']        || '').trim();
            const xrayRealityDest = (req.body['xray.realityDest'] || 'www.google.com:443').trim();
            const xrayRealitySni  = (req.body['xray.realitySni']  || 'www.google.com')
                .split(',').map(s => s.trim()).filter(Boolean);
            const xrayShortIdsRaw = (req.body['xray.realityShortIds'] || '').trim();
            const xrayShortIds    = xrayShortIdsRaw
                ? xrayShortIdsRaw.split(',').map(s => s.trim())
                : [''];

            nodesToCreate.push({
                type:        'xray',
                name:        'Local Xray',
                ip:          sshIp,
                port:        xrayPort,
                ssh:         resolvedSsh,
                cascadeRole: 'standalone',
                xray: {
                    transport:        xrayTransport,
                    security:         'reality',
                    fingerprint:      xrayFingerprint,
                    flow:             xrayTransport === 'tcp' ? (xrayFlow || 'xtls-rprx-vision') : '',
                    realityDest:      xrayRealityDest,
                    realitySni:       xrayRealitySni,
                    realityShortIds:  xrayShortIds,
                    apiPort:          61000,
                    agentPort:        62080,
                    agentToken:       rebuild ? randomBytes(32).toString('hex') : '',
                    agentTls:         true,
                },
            });
        }

        const { ids, task } = await (rebuild ? saveCards(nodesToCreate, owner) : saveClassicCards(nodesToCreate));
        await invalidateNodesCache();
        if (task) return res.redirect(303, tasks.path(task.id));
        return res.redirect(303, ids?.length === 1 ? `/panel/nodes/${ids[0]}` : '/panel/nodes');
    } catch (err) {
        if (!rebuild && err.code === 11000) {
            return refuse(t('classicCardConflict', 'A card conflicts with this selection. Continue manually to manage existing cards.'));
        }
        const conflict = describeRoleError(err, res.locals.t);
        if (conflict) return refuse(conflict.message);
        if (err.code === 'WIZARD_CARD_ENDPOINT_MISMATCH') {
            return refuse(t('existingCardEndpointMismatch', 'A card already exists at this address. Enter its saved SSH port and username.'));
        }
        if (err.code === 'WIZARD_CARD_SSH_MISSING') {
            return refuse(t('existingCardSshMissing', 'An existing card has no saved SSH credentials. Continue manually to edit that card.'));
        }
        if (err.code === 'WIZARD_CARD_ACTIVE') {
            return refuse(t('existingCardActive', 'An active card already uses this address. Manage it on its node card or save cards without installing.'));
        }
        if (err.code === 'WIZARD_SETUP_BUSY') return formError(req, res, err);
        logger.error('[Wizard] Self-host request failed');
        return refuse(t('selfHostUnconfirmed', 'The wizard could not confirm the result. No automatic retry was started.'));
    }
});

require('./onboardingSetupRoutes').mount(router);

// POST /panel/wizard/skip — skip the wizard entirely (no nodes created)
router.post('/wizard/skip', wizardLimiter, requirePanelCsrf, async (req, res) => {
    if (await redirectIfCompleted(req, res)) return;
    try {
        const savedWithoutInstall = await completeOnboarding(req, '');
        return res.redirect(303, savedWithoutInstall ? '/panel/nodes' : '/panel');
    } catch (err) {
        return formError(req, res, err);
    }
});

module.exports = router;