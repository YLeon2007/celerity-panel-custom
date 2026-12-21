/**
 * Onboarding is save-only. Remote setup and first SSH trust are explicit
 * actions on a saved node card, after onboarding has completed.
 */

const { randomBytes } = require('node:crypto');
const express = require('express');
const rateLimit = require('express-rate-limit');
const router = express.Router();

const HyNode = require('../../models/hyNodeModel');
const Settings = require('../../models/settingsModel');
const cryptoService = require('../../services/cryptoService');
const sshKeyService = require('../../services/sshKeyService');
const { withNodeWriterFence, describeRoleError } = require('../../services/rebuildRelayRoleGuard');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const config = require('../../../config');
const logger = require('../../utils/logger');
const { invalidateOnboardingCache } = require('./helpers');
const { requirePanelCsrf } = require('./csrf');
const { invalidateNodesCache } = require('../../utils/helpers');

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

// New cards are not eligible for scheduled writers or subscriptions before
// the operator runs ordinary card Auto Setup and enables them.
async function saveCardsAndFinish(nodes) {
    const ids = await withNodeWriterFence(async (options, verify) => {
        if (!options.writeConcern) throw saveOutcomeUnconfirmed();
        if ((await primary(Settings.findById('settings')))?.deployment?.completed === true) return null;
        const saved = [];
        for (const data of nodes) {
            const existing = await primary(HyNode.findOne({ ip: data.ip, type: data.type }));
            const endpoint = { host: data.ip, type: data.type, port: data.ssh.port, username: data.ssh.username };
            if (existing && !matchesEndpoint(existing, endpoint)) {
                throw Object.assign(new Error('Existing card endpoint mismatch'), { code: 'WIZARD_CARD_ENDPOINT_MISMATCH' });
            }
            if (existing && !hasSshCredentials(existing)) {
                throw Object.assign(new Error('Existing card has no saved SSH credentials'), { code: 'WIZARD_CARD_SSH_MISSING' });
            }
            await verify();
            const card = existing ?? await new HyNode({ ...data, active: false }).save(options);
            const id = String(card._id);
            if (!/^[a-f0-9]{24}(?![\s\S])/.test(id)) throw saveOutcomeUnconfirmed();
            const current = await primary(HyNode.findById(id));
            if (String(current?._id) !== id || !matchesEndpoint(current, endpoint) || !hasSshCredentials(current)
                || (!existing && current.active !== false)) throw saveOutcomeUnconfirmed();
            saved.push(id);
        }
        await verify();
        const at = new Date();
        const ack = await Settings.updateOne({ _id: 'settings', 'deployment.completed': { $ne: true } }, { $set: {
            'deployment.completed': true, 'deployment.profile': 'self-host', 'deployment.completedAt': at,
        } }, options);
        const { deployment } = await primary(Settings.findById('settings')) ?? {};
        if (ack?.acknowledged !== true || ack.matchedCount !== 1 || deployment?.completed !== true
            || deployment.profile !== 'self-host' || deployment.completedAt?.getTime() !== at.getTime()) throw saveOutcomeUnconfirmed();
        await verify();
        return saved;
    });
    invalidateOnboardingCache();
    return ids;
}

/**
 * Mark the onboarding wizard as completed and persist to DB.
 * Invalidates the in-memory cache in helpers.js so the middleware reflects it.
 */
async function completeOnboarding(profile) {
    await Settings.update({
        'deployment.completed': true,
        'deployment.profile': profile,
        'deployment.completedAt': new Date(),
    });
    invalidateOnboardingCache();
    logger.info(`[Wizard] Onboarding completed with profile: ${profile}`);
}

/**
 * Check if onboarding is already completed.
 * If so, redirect to dashboard — prevents re-running the wizard.
 * Returns true if redirected (caller should return early).
 */
async function redirectIfCompleted(req, res) {
    const settings = await Settings.get();
    if (settings.deployment?.completed) {
        res.redirect('/panel');
        return true;
    }
    return false;
}

// ─── Step 1: Choose scenario ──────────────────────────────────────────────────

// GET /panel/wizard
router.get('/wizard', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (await redirectIfCompleted(req, res)) return;

    res.render('wizard', {
        step: 'scenario',
        canPrepareCards: isRebuildEnabled(),
        error: req.query.error || null,
        panelDomain: config.PANEL_DOMAIN || '',
        defaults: null,
    });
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
            await completeOnboarding('remote');
            return res.redirect(303, '/panel/nodes/add');
        }

        // Choosing a scenario does not save any node or deployment state.
        return res.redirect(303, isRebuildEnabled() ? '/panel/wizard/self-host' : '/panel/wizard');
    } catch (err) {
        logger.error(`[Wizard] Scenario POST error: ${err.message}`);
        return res.redirect('/panel/wizard?error=' + encodeURIComponent(err.message));
    }
});

// ─── Step 2: Self-host configuration ─────────────────────────────────────────

// GET /panel/wizard/self-host
router.get('/wizard/self-host', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (await redirectIfCompleted(req, res)) return;

    if (!isRebuildEnabled()) return res.redirect(303, '/panel/wizard');
    res.render('wizard', {
        step: 'self-host',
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
    if (await redirectIfCompleted(req, res)) return;
    if (!isRebuildEnabled()) return res.redirect(303, '/panel/wizard');
    const t = (key, fallback) => res.locals.t?.(`wizard.${key}`) || fallback;
    const refuse = message => res.redirect('/panel/wizard/self-host?error=' + encodeURIComponent(message));
    try {
        if (req.body?.selfHostAction !== 'save-cards') {
            return refuse(t('selfHostActionUnavailable', 'This wizard action is unavailable. Reload the form.'));
        }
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
                    agentToken:       randomBytes(32).toString('hex'),
                    agentTls:         true,
                },
            });
        }

        const ids = await saveCardsAndFinish(nodesToCreate);
        await invalidateNodesCache();
        return res.redirect(303, ids?.length === 1 ? `/panel/nodes/${ids[0]}` : '/panel/nodes');
    } catch (err) {
        const conflict = describeRoleError(err, res.locals.t);
        if (conflict) return refuse(conflict.message);
        if (err.code === 'WIZARD_CARD_ENDPOINT_MISMATCH') {
            return refuse(t('existingCardEndpointMismatch', 'A card already exists at this address. Enter its saved SSH port and username.'));
        }
        if (err.code === 'WIZARD_CARD_SSH_MISSING') {
            return refuse(t('existingCardSshMissing', 'An existing card has no saved SSH credentials. Continue manually to edit that card.'));
        }
        logger.error('[Wizard] Self-host request failed');
        return refuse(t('selfHostUnconfirmed', 'The wizard could not confirm the result. No automatic retry was started.'));
    }
});

// Old bookmarks cannot start or resume an installer in the wizard.
router.get('/wizard/progress/:taskId', (_req, res) => res.redirect(303, '/panel/wizard'));

// POST /panel/wizard/skip — skip the wizard entirely (no nodes created)
router.post('/wizard/skip', wizardLimiter, requirePanelCsrf, async (req, res) => {
    if (await redirectIfCompleted(req, res)) return;
    try {
        await completeOnboarding('');
        return res.redirect(303, '/panel');
    } catch (err) {
        logger.error(`[Wizard] Skip error: ${err.message}`);
        return res.redirect('/panel/wizard?error=' + encodeURIComponent(err.message));
    }
});

module.exports = router;