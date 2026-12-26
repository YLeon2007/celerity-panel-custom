const express = require('express');
const { isDeepStrictEqual } = require('node:util');
const router = express.Router();

const HyNode = require('../../models/hyNodeModel');
const { MODE_PATH, effectiveMode, supportsGuard, destState, isGloballyEnabled,
    RealityGuardInputError, RealityGuardConflictError, guardModeCAS, guardRoleOnUpdate,
    readPolicy, assertGuardModeAllowed, saveGuardMode } = require('../../models/realityGuardPolicy');
const { getRealityGuardObservation, forgetRealityGuardObservation, profileProjection } = require('../../services/realityGuardService');
const { isMainDriftEnabled, listMainDrift, readMainForDrift } = require('../../services/mainDrift');
const { projectMainDriftRefusal } = require('../../services/rebuildOperationErrors');
const HyUser = require('../../models/hyUserModel');
const ServerGroup = require('../../models/serverGroupModel');
const Settings = require('../../models/settingsModel');
const cryptoService = require('../../services/cryptoService');
const syncService = require('../../services/syncService');
const configGenerator = require('../../services/configGenerator');
const nodeSetup = require('../../services/nodeSetup');
const { nodeSetupTabScope, observePanelOperation } = require('../../services/panelOperationObserver');
const { isSameVpsAsPanel } = nodeSetup;
const { isXrayBridge, setupXrayForRole } = require('../../services/xrayNodeAutoSetup');
const NodeSSH = require('../../services/nodeSSH');
const sshKeyService = require('../../services/sshKeyService');
const cache = require('../../services/cacheService');
const cascadeService = require('../../services/cascadeService');
const statsService = require('../../services/statsService');
const uaStatsService = require('../../services/uaStatsService');
const { getActiveGroups, invalidateNodesCache } = require('../../utils/helpers');
const { buildNodeUiMeta } = require('../../utils/nodeUi');
const config = require('../../../config');
const logger = require('../../utils/logger');
const vless = require('../../utils/vlessEncryption');
const {draftField: subscriberFingerprintDraft, stageSubscriberFingerprints, subscriberFingerprintFormView} =
    require('../../services/rebuildSubscriberFingerprint');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { assertRebuildVlessEditAllowed } = require('../../services/rebuildClientConfigOwnership');
const { projectLinkHealth, observationSelect } = require('../../services/rebuildReverseLinkHealth');
const { EXTRA_INBOUND_EXIT_INVALID } = require('../../services/rebuildExtraInboundExits');
const { FORM_FIELD, PIN_FIELD, invalid: invalidExtraExit, projectExtraInboundExitOptions, readRelayExitOptions, carryExtraInboundExits,
    applyPanelExtraInboundExits, updatePanelRelayExitPins, withoutExtraInboundExits } = require('../../services/rebuildExtraInboundExitStore');
const { relayRoleBlock, withNodeWrite, assertNodeEditAllowed, describeRoleError } = require('../../services/rebuildRelayRoleGuard');
const { publicationField, revokesExtraPublication } = require('../../services/rebuildExtraInboundPublication');
const { formatRelayCounts } = require('../../services/rebuildRelayCounts');
const { runtimeForeignChange, isNetworkNotReady, networkObservationRequired } = require('../../services/rebuildRelayRuntimeRefusal');
const { canPreviewRemoval, issueRemovalTicket, identityReviewUrl, admitPreview } = require('./rebuildRelayRemove');
const { rebuildL2tpScriptVersion } = require('./rebuildL2tpObservation');
const { ACCOUNT_EXIT_ASSIGNED, ACCOUNT_EXIT_ASSIGNED_KEY } = require('../../services/rebuildAccountExitGuard');
const { identityChanged } = require('./rebuildRelayAdmission');
const portalIdentity = require('../../services/rebuildPortalIdentity');
const setupIdentity = require('../../services/nodeSetupIdentity');
const { describeSetupIdentityError, identityError: setupIdentityError } = require('../../services/nodeSetupIdentityErrors');
const nodeIpv6 = require('../../services/rebuildNodeIpv6');
const { eligibleSource: pathControllerCandidate } = require('../../services/rebuildPathStatus');

const {
    render,
    parseXrayFormFields,
    subscriberFingerprintFormPatch,
    readExtraInboundExitForm,
    clientEncryptionProfile,
    hasEncryptionState,
    settleVlessEncryption,
    vlessEditCAS,
    vlessEditConflict,
    validateXrayFormFields,
    ensureExtraInboundRealityKeys,
    resolveManualKeyPlaceholder,
    sanitizeXrayForRender,
    parseBool,
    parseHysteriaFormFields,
    getHysteriaAclInlineState,
    validateHysteriaFormFields,
    buildSshKeyFilename,
    connectNodeSSH,
    generateSshKeyLimiter,
    sniScanLimiter,
} = require('./helpers');

const sniScanner = require('../../services/sniScanner');
const { acquireResponseLease, closeWithLease } = require('../../services/panelAdminSessions');
const { runPanelOperation, adminAdmissionStatus } = require('../../services/panelAdminAdmission');
const { requirePanelCsrf } = require('./csrf');
const { mountCoreSnapshotRecheck, takeCoreSnapshotRecheckResult } = require('./rebuildCoreSnapshotRecheck');
require('./nodeBinaryUpdates').mountNodeBinaryUpdates(router);
mountCoreSnapshotRecheck(router);

function requireSensitiveNodeFormCsrf(req, res, next) {
    if (Object.hasOwn(req.body || {}, FORM_FIELD)
        || Object.keys(req.body || {}).some(key => key.startsWith('xray.realityGuard.'))) {
        return requirePanelCsrf(req, res, next);
    }
    next();
}

const guardAvailable = state => state === 'public' || state === 'mixed';

const guardFormMode = body => readPolicy(Object.hasOwn(body, MODE_PATH) ? { mode: body[MODE_PATH] } : undefined).mode;

// The page's populated documents are the rendering contract. Only the
// observation fingerprint needs pre-cast fields, and only for opted-in cards.
async function readGuardProfiles(enabled, nodes) {
    if (enabled !== true) return [];
    const ids = nodes.filter(n => n.active === true && supportsGuard(n) && n.xray?.realityGuard?.mode === 'notify')
        .map(n => n._id);
    if (!ids.length) return [];
    try {
        return await HyNode.find({ _id: { $in: ids }, 'xray.realityGuard.mode': 'notify' })
            .select({ ...profileProjection }).lean();
    } catch {
        // An unavailable observation is not a reason to hide the node list.
        return [];
    }
}

function realityGuardView(enabled, rows = []) {
    const raw = new Map(rows.map(row => [String(row._id), row]));
    const supports = node => !node.$isDefault?.('cascadeRole') && supportsGuard(node);
    return { supportsGuard: supports, destState, guardAvailable, effectiveMode, enabled,
        observation: node => enabled ? getRealityGuardObservation(raw.get(String(node._id))) : undefined,
        showingStatus: node => enabled && node.active === true && supports(node)
            && effectiveMode(node.xray?.realityGuard?.mode) === 'notify' && guardAvailable(destState(node.xray)),
        status: observation => observation?.status ?? 'not_checked',
        statusText(guard, t) {
            switch (this.status(guard)) {
                case 'not_checked': return t('nodes.realityGuardNotChecked');
                case 'ok': return t('nodes.realityGuardStatusOk');
                case 'dead': return t('nodes.realityGuardStatusDead');
                case 'failing': return t('nodes.realityGuardStatusFailing').replace('{n}', guard.failCount || 0).replace('{max}', 3);
                default: return t('nodes.realityGuardStatusUnknown');
            }
        },
    };
}

function withoutGuard(xray) {
    if (!xray) return xray;
    const { realityGuard, ...runtime } = xray;
    return runtime;
}

/**
 * Parse virtual-node form fields and apply them to nodeData.
 * Returns an error string on validation failure, otherwise null.
 */
function applyVirtualFormFields(nodeData, body) {
    const selectMode = body['virtual.selectMode'] === 'group' ? 'group' : 'manual';
    const strategy = ['random', 'roundRobin', 'leastPing', 'leastLoad'].includes(body['virtual.strategy'])
        ? body['virtual.strategy']
        : 'leastLoad';

    let sources = [];
    if (selectMode === 'manual') {
        const raw = body['virtual.sources'] || body['virtual.sources[]'];
        if (Array.isArray(raw)) sources = raw.filter(Boolean);
        else if (raw) sources = [raw];
    }

    const sourceGroup = selectMode === 'group' ? (body['virtual.sourceGroup'] || null) : null;

    if (selectMode === 'manual' && sources.length === 0) {
        return 'Virtual node: select at least one source node';
    }
    if (selectMode === 'group' && !sourceGroup) {
        return 'Virtual node: select a source group';
    }

    nodeData.virtual = {
        selectMode,
        sources,
        sourceGroup,
        strategy,
        fallbackToFirst: body['virtual.fallbackToFirst'] === 'on',
        observatory: {
            destination: (body['virtual.observatory.destination'] || '').trim() || 'http://www.gstatic.com/generate_204',
            connectivity: (body['virtual.observatory.connectivity'] || '').trim(),
            interval: (body['virtual.observatory.interval'] || '').trim() || '1m',
            timeout: (body['virtual.observatory.timeout'] || '').trim() || '5s',
            sampling: parseInt(body['virtual.observatory.sampling'], 10) || 3,
        },
    };
    return null;
}

// ==================== DASHBOARD ====================

// GET /panel - Dashboard
router.get('/', async (req, res) => {
    try {
        let counts = await cache.getDashboardCounts();
        
        if (!counts) {
            // Virtual nodes are excluded from dashboard counts: they have no
            // remote service to be "online" and would otherwise inflate
            // nodesTotal while never contributing to nodesOnline.
            const realNodeFilter = { type: { $ne: 'virtual' } };
            const [trafficAgg, usersTotal, usersEnabled, nodesTotal, nodesOnline] = await Promise.all([
                HyUser.aggregate([
                    { $group: { 
                        _id: null, 
                        tx: { $sum: '$traffic.tx' }, 
                        rx: { $sum: '$traffic.rx' } 
                    }}
                ]),
                HyUser.countDocuments(),
                HyUser.countDocuments({ enabled: true }),
                HyNode.countDocuments(realNodeFilter),
                HyNode.countDocuments({ ...realNodeFilter, status: 'online' }),
            ]);
            
            const trafficStats = trafficAgg[0] || { tx: 0, rx: 0 };
            
            counts = {
                usersTotal,
                usersEnabled,
                nodesTotal,
                nodesOnline,
                trafficStats,
            };
            
            await cache.setDashboardCounts(counts);
        }
        
        const { usersTotal, usersEnabled, nodesTotal, nodesOnline, trafficStats } = counts;

        // Virtual nodes are not shown in the dashboard's nodes table either —
        // they are an abstraction over real sibling nodes and would only add
        // noise (no IP, always offline, no traffic of their own).
        const nodes = await HyNode.find({ active: true, type: { $ne: 'virtual' } })
            .select('name ip status onlineUsers maxOnlineUsers groups traffic type flag rankingCoefficient comment')
            .populate('groups', 'name color')
            .sort({ rankingCoefficient: 1, name: 1 });
        
        const totalOnline = nodes.reduce((sum, n) => sum + (n.onlineUsers || 0), 0);
        
        const totalTrafficBytes = (trafficStats.tx || 0) + (trafficStats.rx || 0);
        
        render(res, 'dashboard', {
            title: 'Dashboard',
            page: 'dashboard',
            stats: {
                users: { total: usersTotal, enabled: usersEnabled },
                nodes: { total: nodesTotal, online: nodesOnline },
                onlineUsers: totalOnline,
                lastSync: syncService.lastSyncTime,
                traffic: {
                    tx: trafficStats.tx || 0,
                    rx: trafficStats.rx || 0,
                    total: totalTrafficBytes,
                },
            },
            nodes,
        });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// ==================== NODES ====================

function mapVariant(value) {
    return value === 'classic' || value === 'modern' ? value : null;
}

// GET /panel/nodes - Node list
router.get('/nodes', async (req, res) => {
    try {
        const CascadeLink = require('../../models/cascadeLinkModel');
        const [nodes, groups, linksCount, settings, guardEnabled] = await Promise.all([
            HyNode.find().populate('groups', 'name color').sort({ rankingCoefficient: 1, name: 1 }),
            getActiveGroups(),
            CascadeLink.countDocuments({ active: true }),
            Settings.get(),
            isGloballyEnabled(),
        ]);

        const showMainDrift = isMainDriftEnabled();
        if (showMainDrift) res.set('Cache-Control', 'no-store');
        const [rawNodes, driftRows] = await Promise.all([
            readGuardProfiles(guardEnabled, nodes),
            showMainDrift ? listMainDrift(nodes.filter(node => node.type === 'xray').map(node => node._id)) : [],
        ]);
        const mainDriftByNode = new Map(driftRows.map(row => [row.nodeId, row]));
        // Build a map of IP → protocol count so the template can show dual-protocol badges
        const ipProtocolCount = {};
        nodes.forEach(n => { ipProtocolCount[n.ip] = (ipProtocolCount[n.ip] || 0) + 1; });

        const variant = mapVariant(req.query.map);
        const nodesMapQuery = variant ? `map=${variant}` : req.query.view === 'network' ? 'view=network' : '';
        const useModernMap = res.locals.c3Rebuild === true && variant !== 'classic';
        render(res, 'nodes', {
            title: res.locals.locales.nodes.title,
            page: 'nodes',
            nodes,
            groups,
            linksCount,
            ipProtocolCount,
            loadBalancingEnabled: !!(settings?.loadBalancing?.enabled),
            panelDomain: config.PANEL_DOMAIN || '',
            buildNodeUiMeta,
            realityGuardView: realityGuardView(guardEnabled, rawNodes),
            mainDriftByNode,
            useModernMap,
            classicNodesCss: !useModernMap,
            nodesMapQuery,
        });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// GET /panel/nodes/add - Node creation form
// Supports ?cloneFrom=<nodeId> to pre-fill IP, SSH, groups, flag and country from an existing node
// and automatically switch to the opposite protocol type.
router.get('/nodes/add', async (req, res) => {
    try {
        const [groups, settings, guardEnabled, candidateNodes] = await Promise.all([
            getActiveGroups(),
            Settings.get(),
            isGloballyEnabled(),
            // Source candidates for virtual nodes — exclude virtual to prevent cycles.
            HyNode.find({ type: { $ne: 'virtual' } })
                .select('_id name flag type active')
                .sort({ name: 1 })
                .lean(),
        ]);

        let prefillNode = null;
        if (req.query.cloneFrom) {
            const source = await HyNode.findById(req.query.cloneFrom)
                .select('ip flag country groups type')
                .populate('groups', '_id name color')
                .lean();
            // Virtual nodes can't seed a sibling protocol — they have no IP/transport.
            if (source && source.type !== 'virtual') {
                // Flip the protocol: if source is hysteria → suggest xray, and vice-versa
                prefillNode = {
                    ip: source.ip,
                    flag: source.flag || '',
                    country: source.country || '',
                    groups: source.groups || [],
                    type: source.type === 'xray' ? 'hysteria' : 'xray',
                    cascadeRole: 'standalone',
                };
            }
        }

        // Pre-fill a fresh Reality keypair so a newly opened Xray form already has
        // valid keys. Generated locally (no SSH/xray dependency); only persisted if
        // the operator actually submits an Xray node with Reality. Passed separately
        // (not via `node`) to keep the form's create-vs-edit detection intact.
        const defaultRealityKeys = cryptoService.generateX25519KeysLocal();

        render(res, 'node-form', {
            title: res.locals.t('nodes.newNode'),
            page: 'nodes',
            node: prefillNode,
            defaultRealityKeys,
            realityGuardView: realityGuardView(guardEnabled),
            groups,
            candidateNodes,
            cascadeLinks: [],
            error: req.query.error || null,
            panelDomain: config.PANEL_DOMAIN || '',
            panelAcmeEmail: config.ACME_EMAIL || '',
            lastInitScript: settings?.lastInitScript || '',
        });
    } catch (error) {
        logger.error('[Panel] GET /nodes/add error:', error.message);
        res.status(500).send('Error: ' + error.message);
    }
});

// PATCH /panel/nodes/reorder - Bulk-update rankingCoefficient from drag-and-drop
router.patch('/nodes/reorder', async (req, res) => {
    try {
        const order = req.body.order;

        if (!Array.isArray(order) || order.length === 0 || order.length > 500) {
            return res.status(400).json({ success: false, error: 'Invalid order array' });
        }

        const mongoose = require('mongoose');
        const bulk = [];

        for (const item of order) {
            if (!mongoose.Types.ObjectId.isValid(item.id)) continue;
            const pos = parseInt(item.position, 10);
            if (!Number.isFinite(pos) || pos < 0) continue;
            bulk.push({
                updateOne: {
                    filter: { _id: new mongoose.Types.ObjectId(item.id) },
                    update: { $set: { rankingCoefficient: pos } },
                },
            });
        }

        if (bulk.length === 0) {
            return res.status(400).json({ success: false, error: 'No valid entries' });
        }

        const result = await HyNode.bulkWrite(bulk, { ordered: false });
        logger.info(`[Panel] Reorder: ${bulk.length} ops, matched=${result.matchedCount}, modified=${result.modifiedCount}`);

        if (result.matchedCount === 0) {
            return res.status(400).json({ success: false, error: `No nodes matched (${bulk.length} ops sent)` });
        }

        await invalidateNodesCache();

        res.json({ success: true, matched: result.matchedCount, modified: result.modifiedCount });
    } catch (error) {
        logger.error(`[Panel] Reorder nodes error: ${error.message}`);
        res.status(500).json({ success: false, error: error.message });
    }
});

// POST /panel/nodes - Create node
router.post('/nodes', requireSensitiveNodeFormCsrf, async (req, res) => {
    try {
        if (Object.hasOwn(req.body, FORM_FIELD)) {
            return res.redirect(`/panel/nodes/add?error=${encodeURIComponent('Save the portal before selecting an extra inbound exit.')}`);
        }
        const { name } = req.body;
        const nodeType = ['xray', 'virtual'].includes(req.body.type) ? req.body.type : 'hysteria';
        const ip = req.body.ip || '';

        if (!name) {
            return res.redirect(`/panel/nodes/add?error=${encodeURIComponent('Name is required')}`);
        }
        if (nodeType !== 'virtual' && !ip) {
            return res.redirect(`/panel/nodes/add?error=${encodeURIComponent('IP address is required')}`);
        }

        // Ensure no duplicate node for the same IP + protocol type (skipped for virtual: no IP).
        if (nodeType !== 'virtual') {
            const existing = await HyNode.findOne({ ip, type: nodeType });
            if (existing) {
                return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(`A ${nodeType} node with this IP already exists`)}`);
            }
        }

        const sshPassword = req.body['ssh.password'] || '';
        const encryptedPassword = sshPassword ? cryptoService.encrypt(sshPassword) : '';

        const sshPrivateKeyRaw = req.body['ssh.privateKey'] || '';
        let encryptedPrivateKey = '';
        if (sshPrivateKeyRaw.trim()) {
            if (!sshKeyService.isValidPrivateKey(sshPrivateKeyRaw)) {
                return res.redirect(`/panel/nodes/add?error=${encodeURIComponent('Invalid private key format')}`);
            }
            encryptedPrivateKey = cryptoService.encrypt(sshPrivateKeyRaw.trim());
        }

        // Inherit SSH credentials from sibling node (same IP, different protocol) if caller left them blank
        const callerProvidedSsh = !!(encryptedPassword || encryptedPrivateKey);
        let siblingSsh = null;
        if (!callerProvidedSsh) {
            const sibling = await HyNode.findOne({ ip, type: { $ne: nodeType } }).select('ssh').lean();
            siblingSsh = sibling?.ssh || null;
        }

        let groups = [];
        if (req.body.groups) {
            groups = Array.isArray(req.body.groups) ? req.body.groups : [req.body.groups];
        }

        const statsSecret = req.body.statsSecret || cryptoService.generateNodeSecret();

        // Resolve SSH: use provided values, or fall back to sibling node values
        const resolvedSsh = {
            port: parseInt(req.body['ssh.port']) || siblingSsh?.port || 22,
            username: req.body['ssh.username'] || siblingSsh?.username || 'root',
            password: encryptedPassword || siblingSsh?.password || '',
            privateKey: encryptedPrivateKey || siblingSsh?.privateKey || '',
        };

        const nodeData = {
            name,
            ip: nodeType === 'virtual' ? null : ip,
            type: nodeType,
            domain: req.body.domain || '',
            sni: req.body.sni || '',
            flag: req.body.flag || '',
            port: parseInt(req.body.port) || 443,
            portRange: req.body.portRange || '20000-50000',
            statsPort: parseInt(req.body.statsPort) || 9999,
            statsSecret,
            groups,
            maxOnlineUsers: parseInt(req.body.maxOnlineUsers) || 0,
            rankingCoefficient: parseFloat(req.body.rankingCoefficient) || 1,
            active: req.body.active === 'on',
            useCustomConfig: req.body.useCustomConfig === 'on',
            customConfig: req.body.customConfig || '',
            cascadeRole: req.body.cascadeRole || 'standalone',
            country: req.body.country || '',
            comment: typeof req.body.comment === 'string'
                ? req.body.comment.trim().slice(0, 500)
                : '',
            initScript: req.body.initScript || '',
            obfs: {
                type: req.body['obfs.type'] || '',
                password: req.body['obfs.password'] || '',
            },
            ssh: resolvedSsh,
        };

        const guardMode = guardFormMode(req.body);
        if (nodeType === 'xray') {
            nodeData.xray = parseXrayFormFields(req.body);
            const draft = stageSubscriberFingerprints({profile: nodeData, next: nodeData.xray,
                patch: subscriberFingerprintFormPatch(req.body, nodeData.xray)});
            if (draft) nodeData[subscriberFingerprintDraft] = draft;
            assertGuardModeAllowed(guardMode, { ...nodeData, xray: { security: 'reality', realityDest: 'www.google.com:443', ...nodeData.xray } });
            if (guardMode !== undefined) nodeData.xray.realityGuard = { mode: guardMode };
            const xrayError = validateXrayFormFields(nodeData.xray, nodeData)
                || await settleVlessEncryption(nodeData.xray, null, nodeData, undefined,
                    vless.takeRegenerateIds(nodeData.xray), res.locals.t);
            if (xrayError) {
                return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(xrayError)}`);
            }
            ensureExtraInboundRealityKeys(nodeData.xray);
            if (nodeData.cascadeRole !== 'bridge' && !nodeData.xray.agentToken) {
                nodeData.xray.agentToken = nodeSetup.generateAgentToken();
            }
        } else if (nodeType === 'virtual') {
            const virtualError = applyVirtualFormFields(nodeData, req.body);
            if (virtualError) {
                return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(virtualError)}`);
            }
        } else {
            const hyFields = parseHysteriaFormFields(req.body);
            const hyValidationError = validateHysteriaFormFields(hyFields);
            if (hyValidationError) {
                return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(hyValidationError)}`);
            }
            delete hyFields.acmeDnsConfigValid;
            Object.assign(nodeData, hyFields);
        }

        const newNode = await HyNode.create(nodeData);
        logger.info(`[Panel] Created ${nodeType} node ${name} (${ip})`);
        // Invalidate active-nodes, subscription, and dashboard caches so changes are reflected immediately
        await invalidateNodesCache();
        res.redirect(`/panel/nodes/${newNode._id}`);
    } catch (error) {
        if (error instanceof RealityGuardInputError) {
            return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(res.locals.t(error.localeKey))}`);
        }
        if (error?.code === 'SUBSCRIBER_FINGERPRINT_INVALID') {
            return res.redirect(`/panel/nodes/add?error=${encodeURIComponent(res.locals.t('nodes.xrayFingerprintInvalid'))}`);
        }
        logger.error(`[Panel] Create node error: ${error.message}`);
        res.redirect(`/panel/nodes/add?error=${encodeURIComponent(error.message)}`);
    }
});

// POST /panel/nodes/scan-sni - Stream TLS 1.3+H2 scan results as SSE
router.post('/nodes/scan-sni', sniScanLimiter, async (req, res) => {
    const ip      = String(req.body.ip      || '').trim();
    const port    = Math.min(65535, Math.max(1,   parseInt(req.body.port,    10) || 443));
    const threads = Math.min(200,   Math.max(1,   parseInt(req.body.threads, 10) || 50));
    const timeout = Math.min(30,    Math.max(2,   parseInt(req.body.timeout, 10) || 5));

    if (!sniScanner.isValidIpv4(ip)) {
        return res.status(400).json({ error: 'Invalid IPv4 address' });
    }

    let lease;
    try { lease = await acquireResponseLease(req, res); }
    catch { return res.status(503).end(); }
    if (!lease || lease.signal.aborted || res.destroyed) { lease?.close(); return res.status(401).end(); }
    delete req.session;
    const controller = new AbortController();
    const release = closeWithLease(res, lease, () => controller.abort());

    res.setHeader('Content-Type',      'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control',     'no-cache');
    res.setHeader('Connection',        'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.flushHeaders();

    const send = (type, data = {}) => {
        if (!lease.signal.aborted && !res.writableEnded && !res.destroyed) {
            res.write(`data: ${JSON.stringify({ type, ...data })}\n\n`);
            // Force flush through compression middleware if present
            if (typeof res.flush === 'function') res.flush();
        }
    };

    try {
        await sniScanner.scanRange({
            ip,
            port,
            threads,
            timeout,
            signal:      controller.signal,
            onResult:    r             => send('result',   r),
            onProgress:  (done, total) => send('progress', { done, total }),
            onVerifying: ()            => send('verifying'),
        });
        send('done');
    } catch (err) {
        logger.error(`[SNI Scan] ${err.message}`);
        send('error', { message: err.message });
    } finally {
        release();
        if (!res.writableEnded && !res.destroyed) res.end();
    }
});

// POST /panel/nodes/preview-config - Generate config preview from current form values
router.post('/nodes/preview-config', async (req, res) => {
    try {
        const nodeType = req.body.type === 'xray' ? 'xray' : 'hysteria';
        if (nodeType !== 'hysteria') {
            return res.status(400).json({ success: false, error: 'Preview config supports only Hysteria nodes' });
        }

        const hyFields = parseHysteriaFormFields(req.body);
        const hyValidationError = validateHysteriaFormFields(hyFields);
        if (hyValidationError) {
            return res.status(400).json({ success: false, error: hyValidationError });
        }
        delete hyFields.acmeDnsConfigValid;

        const nodeData = {
            type: 'hysteria',
            port: parseInt(req.body.port, 10) || 443,
            domain: (req.body.domain || '').trim(),
            sni: (req.body.sni || '').trim(),
            useTlsFiles: parseBool(req.body, 'useTlsFiles', false),
            obfs: {
                type: req.body['obfs.type'] || '',
                password: req.body['obfs.password'] || '',
            },
            statsPort: parseInt(req.body.statsPort, 10) || 9999,
            statsSecret: req.body.statsSecret || '',
            outbounds: [],
            aclRules: hyFields.aclRules || [],
            ...hyFields,
        };

        const settings = await Settings.get();
        const authInsecure = settings?.nodeAuth?.insecure ?? true;
        const authUrl = `${config.BASE_URL}/api/auth`;
        const useTlsFiles = nodeData.useTlsFiles || !nodeData.domain;

        const generatedConfig = configGenerator.generateNodeConfig(nodeData, authUrl, { authInsecure, useTlsFiles });
        return res.json({ success: true, config: generatedConfig });
    } catch (error) {
        logger.error('[Panel] Preview config generation error:', error.message);
        return res.status(500).json({ success: false, error: error.message });
    }
});

// POST /panel/nodes/generate-reality-keys - Generate a fresh x25519 Reality keypair.
// Stateless: returns keys for the form to fill in; persistence happens on node save.
// Registered before the parametric /nodes/:id routes so the static path isn't
// captured as an :id. Works without a saved node or an installed xray binary.
router.post('/nodes/generate-reality-keys', (req, res) => {
    try {
        const keys = cryptoService.generateX25519KeysLocal();
        res.json({ success: true, privateKey: keys.privateKey, publicKey: keys.publicKey });
    } catch (error) {
        logger.error(`[Panel] Generate reality keys error: ${error.message}`);
        res.status(500).json({ success: false, error: error.message });
    }
});

// GET /panel/nodes/:id - Edit node form
router.get('/nodes/:id', async (req, res) => {
    try {
        const CascadeLink = require('../../models/cascadeLinkModel');
        // Pull manualKey explicitly (schema marks it select:false) so we can
        // populate the manualKeySet flag in the rendered form. The actual
        // PEM is then stripped via sanitizeXrayForRender before reaching EJS.
        const rebuild = isRebuildEnabled();
        const linkQuery = CascadeLink.find({
            $or: [{ portalNode: req.params.id }, { bridgeNode: req.params.id }],
        });
        linkQuery.select(rebuild ? observationSelect : '+rebuildKcpApplied');
        if (rebuild) linkQuery.lean();
        const [node, groups, cascadeLinks, settings, guardEnabled, candidateNodes] = await Promise.all([
            HyNode.findById(req.params.id)
                .select(`+xray.manualKey +${subscriberFingerprintDraft} +${publicationField}`)
                .populate('groups', 'name color'),
            getActiveGroups(),
            linkQuery.populate('portalNode', 'name ip flag')
              .populate('bridgeNode', rebuild ? 'name ip flag type role cascadeRole active useCustomConfig' : 'name ip flag')
              .sort({ createdAt: -1 }),
            Settings.get(),
            isGloballyEnabled(),
            // Source candidates for virtual nodes — exclude virtual nodes (anti-cycle)
            // and the current node itself.
            HyNode.find({ type: { $ne: 'virtual' }, _id: { $ne: req.params.id } })
                .select('_id name flag type active')
                .sort({ name: 1 })
                .lean(),
        ]);

        if (!node) {
            return res.redirect('/panel/nodes');
        }
        const guardRows = await readGuardProfiles(guardEnabled, [node]);

        let nodeConfigPreview = '';
        if (node.type === 'hysteria') {
            const customConfig = String(node.customConfig || '').trim();
            if (node.useCustomConfig && customConfig) {
                nodeConfigPreview = customConfig;
            } else {
                const authInsecure = settings?.nodeAuth?.insecure ?? true;
                const authUrl = `${config.BASE_URL}/api/auth`;
                const useTlsFiles = !!(node.useTlsFiles || !node.domain);
                nodeConfigPreview = configGenerator.generateNodeConfig(node, authUrl, { authInsecure, useTlsFiles });
            }
        }

        // Project node to a plain object whose xray sub-block has the secret
        // PEM replaced by ***SET*** (or empty). Sibling fields are unchanged.
        const renderNode = (typeof node.toObject === 'function') ? node.toObject() : { ...node };
        renderNode.subscriberFingerprint = subscriberFingerprintFormView(renderNode);
        delete renderNode[subscriberFingerprintDraft];
        delete renderNode[publicationField];
        renderNode.xray = sanitizeXrayForRender(node.xray);
        renderNode.xrayEncryptionRebuild = rebuild;
        renderNode.xrayEncryptionAvailable = clientEncryptionProfile(renderNode) && !vless.versionError(
            { vlessEncryption: true }, node.xrayVersion, node.name);
        if (node.$isDefault?.('cascadeRole')) delete renderNode.cascadeRole;
        const preview = canPreviewRemoval(req);
        const setupTabScope = node.type !== 'virtual' ? nodeSetupTabScope(req, config.SESSION_SECRET) : undefined;
        if (preview || rebuild || setupTabScope) res.set('Cache-Control', 'no-store');
        let reviewIdentity = false, unconfirmedRemoval = false, runtimeBlock = null;
        let accountExitAssigned = false;
        const roleBlock = isRebuildEnabled() && node.cascadeRole === 'relay'
            ? await relayRoleBlock(node._id, preview ? async id => {
                if (!await admitPreview(req, res)) return;
                try { return await require('../../services/rebuildService').createRebuildService().previewRemoveRelay(id); }
                catch (error) {
                    accountExitAssigned = error?.code === ACCOUNT_EXIT_ASSIGNED;
                    unconfirmedRemoval = error?.outcome === 'unknown'
                        || (error?.code === identityChanged && error.retryAllowed === false);
                    reviewIdentity = error?.code === identityChanged && !unconfirmedRemoval;
                    if (!unconfirmedRemoval) {
                        if (error?.code === runtimeForeignChange) runtimeBlock = 'runtimeForeignChange';
                        else if (isNetworkNotReady(error)) runtimeBlock = 'runtimeNetworkNotReady';
                    }
                    throw error;
                }
            } : null)
            : null;
        if (res.headersSent || res.destroyed) return;
        if (unconfirmedRemoval) return res.redirect(303, '/panel/l2tp?view=remove-unconfirmed');
        if (reviewIdentity) return res.redirect(303, identityReviewUrl(req.params.id));
        const removal = preview && roleBlock?.counts ? {
            summary: res.locals.t('nodes.rebuildRemoveConfirmSummary').replace('{counts}', formatRelayCounts(roleBlock.counts, res.locals.t)),
            ticket: runtimeBlock ? null : issueRemovalTicket(req, roleBlock.estimate),
            scriptVersion: rebuildL2tpScriptVersion(),
            runtimeBlock,
            hint: runtimeBlock === 'runtimeNetworkNotReady' ? `rebuildL2tp.installChecks.${networkObservationRequired}` : null,
            blocked: accountExitAssigned ? ACCOUNT_EXIT_ASSIGNED_KEY : runtimeBlock ? `rebuildL2tp.messages.${runtimeBlock}`
                : roleBlock.counts.activeSessions > 0 ? 'nodes.rebuildRemoveBusy'
                : roleBlock.counts.activeIpsec > 0 ? 'nodes.rebuildRemoveIpsecBusy'
                    : (roleBlock.counts.activeSessions === null || roleBlock.counts.activeIpsec === null
                        || roleBlock.counts.accountCount === null) ? 'nodes.rebuildRemoveCountUnavailable' : 'nodes.rebuildRemoveNotOwned',
        } : null;

        const exitPortal = node.$isDefault?.('active') ? { ...renderNode, active: undefined } : renderNode;
        const portalIdentityEnabled = rebuild && portalIdentity.eligible(exitPortal);
        const exitOptions = rebuild && renderNode.type === 'xray' && renderNode.cascadeRole === 'portal' && !renderNode.useCustomConfig
            ? [...projectExtraInboundExitOptions(exitPortal, cascadeLinks || []),
                ...await readRelayExitOptions(exitPortal, cascadeLinks || [])] : undefined;
        let coreSnapshotCard, coreSnapshotRecheckResult;
        if (rebuild && node.type === 'xray' && HyNode.db?.db) {
            const { readCoreSnapshotCard, CORE_SNAPSHOT_UNKNOWN } = require('../../services/rebuildCoreSnapshotStatus');
            const nodeId = String(node._id);
            coreSnapshotCard = await readCoreSnapshotCard({ nodeId, Node: HyNode }).catch(() => ({ reason: CORE_SNAPSHOT_UNKNOWN }));
            coreSnapshotRecheckResult = takeCoreSnapshotRecheckResult(req, nodeId);
            if (coreSnapshotCard.reason || coreSnapshotRecheckResult) res.set('Cache-Control', 'no-store');
        }
        render(res, 'node-form', {
            title: `${res.locals.t('nodes.editNode')}: ${node.name}`,
            page: 'nodes',
            node: renderNode,
            coreSnapshotReason: coreSnapshotCard?.reason,
            coreSnapshotCanRecheck: coreSnapshotCard?.canRecheck,
            coreSnapshotRecheckResult,
            setupTabScope,
            portalIdentityEnabled,
            portalIdentityRotationOnly: rebuild && !portalIdentityEnabled && portalIdentity.setupCandidate(exitPortal),
            pathControllerEnabled: rebuild && pathControllerCandidate(exitPortal),
            realityGuardView: realityGuardView(guardEnabled, guardRows),
            l2tpRoleBlock: roleBlock ? describeRoleError(roleBlock, res.locals.t).message : '',
            rebuildRemoval: removal,
            nodeConfigPreview,
            groups,
            candidateNodes,
            cascadeLinks: (cascadeLinks || []).map(link => projectLinkHealth(link, rebuild)),
            extraInboundExitOptions: exitOptions,
            error: req.query.error || null,
            panelDomain: config.PANEL_DOMAIN || '',
            panelAcmeEmail: config.ACME_EMAIL || '',
            lastInitScript: settings?.lastInitScript || '',
        });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// Raw path matching keeps this approval bound to a single canonical card URL.
const portalIdentityPath = /^\/nodes\/([a-f0-9]{24})\/portal-identity$/;
const portalIdentityProbePath = /^\/nodes\/([a-f0-9]{24})\/portal-identity\/probe$/;
const portalIdentityBindings = new Set(['node-card-alias', 'relay-grant', 'relay-environment', 'topology-owner',
    'topology-enrollment', 'relay-state', 'relay-account', 'cascade-link']);
const publicFingerprint = value => typeof value === 'string' && /^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048](?![\s\S])/.test(value);
const portalIdentityStatuses = new Map([
    ['PORTAL_IDENTITY_BUSY', 409],
    ['PORTAL_IDENTITY_IN_USE', 409],
    ['PORTAL_IDENTITY_KEY_CHANGED', 409],
    ['PORTAL_IDENTITY_INVALID', 400],
    ['PORTAL_IDENTITY_DISABLED', 404],
    ['PORTAL_IDENTITY_INELIGIBLE', 404],
    ['PORTAL_IDENTITY_ENDPOINT_CHANGED', 412],
    ['PORTAL_IDENTITY_ALREADY_SET', 409],
    ['PORTAL_IDENTITY_KEY_MISMATCH', 409],
    ['PORTAL_IDENTITY_MACHINE_MISMATCH', 409],
    ['REBUILD_BUSY', 409],
    ['REBUILD_LOCK_LOST', 409],
    ['REBUILD_L2TP_ACCOUNTS_BLOCKED', 409],
]);
const portalIdentityError = (res, status, code, detail) => res.status(status).json({ error: { code, ...(detail && { detail }) } });
function portalIdentitySession(req, res, next) {
    res.set('Cache-Control', 'no-store');
    if (req.session?.authenticated !== true || typeof req.sessionID !== 'string' || !req.sessionID
        || typeof req.session.adminUsername !== 'string' || !req.session.adminUsername.trim()) {
        return portalIdentityError(res, 403, 'PORTAL_IDENTITY_SESSION_REQUIRED');
    }
    if (req.url.includes('?')) return portalIdentityError(res, 400, 'PORTAL_IDENTITY_INVALID');
    next();
}
const portalIdentityHandler = run => async (req, res) => {
    try { return res.json(await run(req, req.params[0])); }
    catch (error) {
        const code = error?.code;
        if (!portalIdentityStatuses.has(code)) return portalIdentityError(res, 503, 'PORTAL_IDENTITY_UNAVAILABLE');
        let detail;
        if (code === 'PORTAL_IDENTITY_KEY_CHANGED') {
            const { pinnedFingerprint, observedFingerprint } = error.detail ?? {};
            if (publicFingerprint(pinnedFingerprint) && publicFingerprint(observedFingerprint)) detail = { pinnedFingerprint, observedFingerprint };
        } else if (code === 'PORTAL_IDENTITY_IN_USE' && Array.isArray(error.detail?.bindings)) {
            detail = { bindings: [...portalIdentityBindings].filter(type => error.detail.bindings.includes(type)).sort() };
        }
        return portalIdentityError(res, portalIdentityStatuses.get(code), code, detail);
    }
};
function portalIdentityCsrf(req, res, next) {
    const token = req.get('X-CSRF-Token');
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}(?![\s\S])/.test(token)) {
        return res.status(403).json({ error: 'CSRF validation failed', code: 'CSRF_TOKEN_INVALID' });
    }
    return requirePanelCsrf(req, res, next);
}
function identityJson(req) {
    if (!req.is('application/json') || !req.body || Object.getPrototypeOf(req.body) !== Object.prototype) {
        throw Object.assign(new Error('PORTAL_IDENTITY_INVALID'), { code: 'PORTAL_IDENTITY_INVALID' });
    }
    return req.body;
}
router.all(portalIdentityPath, portalIdentitySession);
router.all(portalIdentityProbePath, portalIdentitySession);
router.get(portalIdentityPath, portalIdentityHandler((_req, id) => portalIdentity.readPortalIdentity(id)));
router.post(portalIdentityPath, portalIdentityCsrf, portalIdentityHandler((req, id) =>
    portalIdentity.enrollPortalIdentity(id, req.get('If-Match'), identityJson(req))));
router.post(portalIdentityProbePath, portalIdentityCsrf, portalIdentityHandler((req, id) => {
    if (Object.keys(identityJson(req)).length) throw Object.assign(new Error('PORTAL_IDENTITY_INVALID'), { code: 'PORTAL_IDENTITY_INVALID' });
    return portalIdentity.probePortalIdentity(id);
}));
router.all(portalIdentityPath, (_req, res) => portalIdentityError(res.set('Allow', 'GET, HEAD, POST'), 405, 'METHOD_NOT_ALLOWED'));
router.all(portalIdentityProbePath, (_req, res) => portalIdentityError(res.set('Allow', 'POST'), 405, 'METHOD_NOT_ALLOWED'));

function nodeIpv6Handler(action) {
    return async (req, res) => {
        res.set('Cache-Control', 'no-store');
        try {
            res.json({ success: true, ...await action(req.params.id, req.body) });
        } catch (error) {
            const refusal = nodeIpv6.describeNodeIpv6Error(error, res.locals.t) ?? describeRoleError(error, res.locals.t);
            if (refusal) return res.status(refusal.status).json({ code: refusal.code, error: refusal.message });
            res.status(500).json({ error: 'IPv6 request failed' });
        }
    };
}
router.post('/nodes/:id/detect-ipv6', requirePanelCsrf, nodeIpv6Handler(nodeIpv6.detectNodeIpv6));
router.post('/nodes/:id/ipv6', requirePanelCsrf, nodeIpv6Handler(async (id, body) => {
    const node = await nodeIpv6.saveNodeIpv6(id, body, { requireExpected: true });
    return { ipv6: node.ipv6 ?? '' };
}));

router.post('/nodes/:id/reality-guard', requirePanelCsrf, async (req, res) => {
    const path = `/panel/nodes/${req.params.id}`;
    try {
        const node = await saveGuardMode(req.params.id, guardFormMode(req.body));
        return node ? res.redirect(path) : res.redirect('/panel/nodes');
    } catch (error) {
        if (error instanceof RealityGuardConflictError) return res.status(409).send(error.message);
        const key = error instanceof RealityGuardInputError ? error.localeKey : 'nodes.realityGuardInvalidPolicy';
        return res.redirect(`${path}?error=${encodeURIComponent(res.locals.t(key))}`);
    }
});

// POST /panel/nodes/:id - Update node
router.post('/nodes/:id', requireSensitiveNodeFormCsrf, async (req, res) => {
    const nodeId = req.params.id;
    try {
        const guardMode = guardFormMode(req.body);
        const exitChoices = readExtraInboundExitForm(req.body);
        if (exitChoices && !isRebuildEnabled()) throw invalidExtraExit();
        // Both private Xray fields must survive the full subdocument merge below.
        const result = await withNodeWrite(nodeId, async (options, current, verify) => {
            const read = () => HyNode.findById(nodeId).select(`${vless.EDIT_XRAY_SELECT} +${subscriberFingerprintDraft} +${publicationField}`);
            // Check raw policy/portal eligibility, not hydrated defaults. Use
            // the captured row to construct the same hydrated form save.
            const readPins = exitChoices !== undefined || current?.get(PIN_FIELD) != null;
            const captureRaw = guardMode !== undefined || readPins || req.body.type === 'xray';
            const rawRead = captureRaw && read().lean();
            if (readPins) rawRead.select(`+${PIN_FIELD}`);
            if (rawRead && (readPins || current)) rawRead.read('primary').readConcern('majority').maxTimeMS(5000);
            const raw = captureRaw ? await rawRead : null;
            const existingNode = captureRaw ? raw && HyNode.hydrate(raw) : current ?? await read();
            if (!existingNode) {
                return { redirect: '/panel/nodes' };
            }

            const { name, cascadeRole } = req.body;
            const nodeType = ['xray', 'virtual'].includes(req.body.type) ? req.body.type : 'hysteria';
            if (exitChoices && nodeType !== 'xray') throw invalidExtraExit();
            const ip = req.body.ip || '';
            if (nodeType !== 'xray' && vless.hasEnabledInbound(existingNode.xray)) {
                const message = vless.message(res.locals.t, 'DisableBeforeTypeChange');
                return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent(message)}` };
            }

            if (!name) {
                return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent('Name is required')}` };
            }
            if (nodeType !== 'virtual' && !ip) {
                return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent('IP address is required')}` };
            }

            let groups = [];
            if (req.body.groups) {
                groups = Array.isArray(req.body.groups) ? req.body.groups : [req.body.groups];
            }

            const updates = {
                name,
                ip: nodeType === 'virtual' ? null : ip,
                type: nodeType,
                domain: req.body.domain || '',
                sni: req.body.sni || '',
                port: parseInt(req.body.port) || 443,
                portRange: req.body.portRange || '20000-50000',
                statsPort: parseInt(req.body.statsPort) || 9999,
                groups,
                maxOnlineUsers: parseInt(req.body.maxOnlineUsers) || 0,
                rankingCoefficient: parseFloat(req.body.rankingCoefficient) || 1,
                active: req.body.active === 'on',
                useCustomConfig: req.body.useCustomConfig === 'on',
                customConfig: req.body.customConfig || '',
                obfs: {
                    type: req.body['obfs.type'] || '',
                    password: req.body['obfs.password'] || '',
                },
                flag: req.body.flag || '',
                country: req.body.country || '',
                comment: typeof req.body.comment === 'string'
                    ? req.body.comment.trim().slice(0, 500)
                    : '',
                initScript: req.body.initScript || '',
            };
            // Older cards may have no stored role; an empty or omitted picker
            // value is not a request to persist the hydrated default.
            if (cascadeRole !== undefined && cascadeRole !== '') updates.cascadeRole = cascadeRole;

            if (req.body.statsSecret) {
                updates.statsSecret = req.body.statsSecret;
            }

            if (nodeType === 'xray') {
                const existingXray = (existingNode.xray && typeof existingNode.xray.toObject === 'function')
                    ? existingNode.xray.toObject()
                    : (existingNode.xray || {});
                // resolveManualKeyPlaceholder runs BEFORE the merge so the
                // existing key is restored when the operator did not change it.
                const parsedXray = resolveManualKeyPlaceholder(parseXrayFormFields(req.body), existingXray);
                updates.xray = {
                    ...existingXray,
                    ...parsedXray,
                };
                if (guardMode !== undefined) {
                    const role = guardRoleOnUpdate(raw.cascadeRole, updates.cascadeRole);
                    assertGuardModeAllowed(guardMode, { ...updates, cascadeRole: role, role: raw.role });
                }
                if (guardMode !== undefined && guardMode !== effectiveMode(raw.xray?.realityGuard?.mode)) {
                    updates.xray.realityGuard = { mode: guardMode };
                }
                const portForValidate = parseInt(req.body.port, 10) || existingNode.port;
                const domainForValidate = String(req.body.domain || '').trim();
                const profile = { ...updates, cascadeRole: updates.cascadeRole ?? existingNode.cascadeRole,
                    role: existingNode.get('role'), name: existingNode.name, _id: existingNode._id };
                // An empty form control does not materialize a missing legacy pool.
                if (!Object.hasOwn(raw.xray ?? {}, 'fingerprintPool') && !updates.xray.fingerprintPool?.length) delete updates.xray.fingerprintPool;
                for (const extra of updates.xray.extraInbounds) {
                    const old = raw.xray?.extraInbounds?.find(row => row.id === extra.id);
                    if (old && !Object.hasOwn(old, 'fingerprintPool') && !extra.fingerprintPool?.length) delete extra.fingerprintPool;
                }
                const draft = stageSubscriberFingerprints({previous: raw, profile, next: updates.xray,
                    patch: subscriberFingerprintFormPatch(req.body, parsedXray),
                    version: ip === existingNode.ip && existingNode.type === 'xray' ? existingNode.xrayVersion : undefined});
                if (!isDeepStrictEqual(draft, raw[subscriberFingerprintDraft])) updates[subscriberFingerprintDraft] = draft ?? undefined;
                let addedPins = [];
                if (exitChoices) {
                    addedPins = await applyPanelExtraInboundExits(current, raw, profile, parsedXray.extraInbounds, exitChoices);
                } else {
                    carryExtraInboundExits(existingXray, parsedXray);
                }
                if (readPins) {
                    const pins = updatePanelRelayExitPins(raw[PIN_FIELD], parsedXray.extraInbounds, addedPins);
                    if (pins) updates[PIN_FIELD] = pins.length ? pins : undefined;
                }
                const xrayError = validateXrayFormFields(updates.xray, { port: portForValidate, domain: domainForValidate })
                    || await settleVlessEncryption(updates.xray, existingXray, profile,
                        ip === existingNode.ip && existingNode.type === 'xray' ? existingNode.xrayVersion : undefined,
                        vless.takeRegenerateIds(updates.xray), res.locals.t);
                if (xrayError) {
                    return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent(xrayError)}` };
                }
                await assertRebuildVlessEditAllowed(current, existingXray, updates.xray, profile);
                ensureExtraInboundRealityKeys(updates.xray);
                if ((req.body.cascadeRole || 'standalone') !== 'bridge' && !updates.xray.agentToken) {
                    updates.xray.agentToken = nodeSetup.generateAgentToken();
                }
            } else if (nodeType === 'virtual') {
                const virtualError = applyVirtualFormFields(updates, req.body);
                if (virtualError) {
                    return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent(virtualError)}` };
                }
            } else {
                const hyFields = parseHysteriaFormFields(req.body);
                const hyValidationError = validateHysteriaFormFields(hyFields);
                if (hyValidationError) {
                    return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent(hyValidationError)}` };
                }
                delete hyFields.acmeDnsConfigValid;
                Object.assign(updates, hyFields);
            }

            if (existingNode.xrayVersion && (updates.ip !== existingNode.ip || updates.type !== existingNode.type)) {
                updates.xrayVersion = '';
            }
            const sshUpdates = {};
            if (req.body['ssh.port'] !== undefined) {
                sshUpdates['ssh.port'] = parseInt(req.body['ssh.port'], 10) || 22;
            }
            if (req.body['ssh.username'] !== undefined) {
                sshUpdates['ssh.username'] = req.body['ssh.username'] || 'root';
            }
            if (req.body['ssh.password']) {
                sshUpdates['ssh.password'] = cryptoService.encrypt(req.body['ssh.password']);
            }
            if (req.body['ssh.clearPrivateKey'] === '1') {
                sshUpdates['ssh.privateKey'] = '';
            } else if (req.body['ssh.privateKey'] && req.body['ssh.privateKey'].trim()) {
                const rawKey = req.body['ssh.privateKey'].trim();
                if (!sshKeyService.isValidPrivateKey(rawKey)) {
                    return { redirect: `/panel/nodes/${nodeId}?error=${encodeURIComponent('Invalid private key format')}` };
                }
                sshUpdates['ssh.privateKey'] = cryptoService.encrypt(rawKey);
            }
            Object.assign(updates, sshUpdates);

            await assertNodeEditAllowed(current, updates, sshUpdates);
            await verify();
            // Use doc.save() — $set on subdoc with select:false field hits Mongoose 8 path collision.
            const before = existingNode.toObject({ depopulate: true });
            // Diff guard leaves separately so a policy-only edit does not
            // replace the Xray block or stale check/rotation state.
            const saveFields = { ...updates };
            if (saveFields.xray && before.xray) {
                const { realityGuard: nextGuard, ...xray } = saveFields.xray;
                delete saveFields.xray;
                for (const [key, value] of Object.entries(xray)) {
                    if (!isDeepStrictEqual(before.xray[key], value)) saveFields[`xray.${key}`] = value;
                }
                for (const [key, value] of Object.entries(nextGuard || {})) {
                    if (!isDeepStrictEqual(before.xray.realityGuard?.[key], value)) {
                        saveFields[`xray.realityGuard.${key}`] = value;
                    }
                }
            }
            existingNode.set(saveFields);
            // Mongoose hydrates schema defaults on older cards. An omitted role is not a role write.
            if (!Object.hasOwn(updates, 'cascadeRole')) existingNode.$ignore('cascadeRole');
            // Ordinary edits patch Xray leaves. If there was no Xray block,
            // creation of the whole block must also fence an absent policy.
            const bindGuard = guardMode !== undefined || Object.hasOwn(saveFields, 'xray');
            const bindEncryption = hasEncryptionState(before.xray) || hasEncryptionState(updates.xray);
            if (bindEncryption) existingNode.$where = { ...existingNode.$where, ...vlessEditCAS(before) };
            if (bindGuard) existingNode.$where = { ...existingNode.$where, ...guardModeCAS(raw ?? {}) };
            if (revokesExtraPublication(current, updates)) {
                existingNode.set(publicationField, undefined);
                existingNode.markModified(publicationField);
            }
            try {
                await existingNode.save(options);
            } catch (error) {
                if (['DocumentNotFoundError', 'VersionError'].includes(error.name)) {
                    if (bindEncryption) return { staleEncryption: true };
                    if (bindGuard) return { stale: true };
                }
                throw error;
            }
            if (Object.hasOwn(saveFields, MODE_PATH) || before.active !== existingNode.active) forgetRealityGuardObservation(nodeId);
            const after = existingNode.toObject({ depopulate: true });
            if (before.ip && before.ip === after.ip && Object.keys(sshUpdates).length) {
                await verify();
                await HyNode.updateMany({ ip: before.ip, _id: { $ne: existingNode._id } }, { $set: sshUpdates }, options);
            }
            return { before, after, updates };
        }, { select: vless.EDIT_XRAY_SELECT });
        if (result?.stale) return res.status(409).send(new RealityGuardConflictError().message);
        if (result?.staleEncryption) return res.status(409).send(vlessEditConflict(res.locals.t));
        if (!result || result.redirect) return res.redirect(result?.redirect ?? '/panel/nodes');
        const { before, after, updates } = result;

        // Only stock config changes can queue a push. Rebuild routing choices
        // and guard policy/state are managed by their own workflows.
        const changedUpdates = Object.fromEntries(Object.entries(updates).filter(([key]) => {
            const root = key.split('.')[0];
            if (root === PIN_FIELD || root === subscriberFingerprintDraft) return false;
            if (root === 'xray') return !isDeepStrictEqual(withoutExtraInboundExits(withoutGuard(before.xray)),
                withoutExtraInboundExits(withoutGuard(after.xray)));
            return !isDeepStrictEqual(before[root], after[root]);
        }));
        // Ordinary SSH pool entries are keyed by node ID, not endpoint. Retire
        // that old connection after a successful transport edit, before dispatch.
        if (!isDeepStrictEqual(before.ip, after.ip) || !isDeepStrictEqual(before.ssh, after.ssh)) {
            await require('../../services/sshPoolService').close(nodeId);
        }
        // Type/role/activation transitions retain the full-form push semantics;
        // unlike cosmetic edits they can change which runtime is managed.
        const lifecycleChanged = before.type !== after.type || before.cascadeRole !== after.cascadeRole
            || before.active !== after.active;
        const { [PIN_FIELD]: _private, [subscriberFingerprintDraft]: _draft, ...runtimeUpdates } = updates;
        const push = lifecycleChanged ? runtimeUpdates : changedUpdates;
        syncService.scheduleNodeAssignmentChange(before, after, push);
        if (lifecycleChanged || Object.keys(changedUpdates).length) {
            syncService.schedulePush(nodeId, push);
        }

        // Invalidate active-nodes, subscription, and dashboard caches so ranking/config changes apply immediately
        const savedOnlyDraft = Object.hasOwn(updates, subscriberFingerprintDraft) && !lifecycleChanged && !Object.keys(changedUpdates).length;
        if (!savedOnlyDraft) await invalidateNodesCache();
        res.redirect('/panel/nodes');
    } catch (error) {
        if (error?.code === 'SUBSCRIBER_FINGERPRINT_INVALID') {
            return res.redirect(`/panel/nodes/${nodeId}?error=${encodeURIComponent(res.locals.t('nodes.xrayFingerprintInvalid'))}`);
        }
        if (error?.code === EXTRA_INBOUND_EXIT_INVALID) {
            return res.redirect(`/panel/nodes/${nodeId}?error=${encodeURIComponent(res.locals.t('nodes.xrayExtraInboundExitInvalid'))}`);
        }
        if (error instanceof RealityGuardInputError) {
            return res.redirect(`/panel/nodes/${nodeId}?error=${encodeURIComponent(res.locals.t(error.localeKey))}`);
        }
        const conflict = describeRoleError(error, res.locals.t);
        if (conflict) return res.redirect(`/panel/nodes/${nodeId}?error=${encodeURIComponent(conflict.message)}`);
        // Casting and persistence errors can contain the submitted values.
        logger.error('[Panel] Update node failed');
        res.redirect(`/panel/nodes/${nodeId}?error=Failed%20to%20update%20node`);
    }
});

function requireSetupSession(req, res, next) {
    res.set('Cache-Control', 'no-store');
    if (req.session?.authenticated !== true || typeof req.sessionID !== 'string' || !req.sessionID
        || typeof req.session.adminUsername !== 'string' || !req.session.adminUsername.trim()) {
        const { status, ...body } = describeSetupIdentityError(setupIdentityError('SESSION_REQUIRED'));
        return res.status(status).json(body);
    }
    next();
}

// Read only. The operator confirms this exact card, not a separately probed key.
router.get('/nodes/:id/setup-identity', requireSetupSession, async (req, res) => {
    try { return res.json(await setupIdentity.readSetupIdentity(req.params.id)); }
    catch (error) {
        const { status, ...body } = describeSetupIdentityError(error) ?? describeSetupIdentityError(setupIdentityError('UNAVAILABLE'));
        return res.status(status).json(body);
    }
});

const executePanelNodeSetup = require('./executeNodeSetup');
function describeSetupRefusal(error, translate) {
    const refusal = projectMainDriftRefusal(error?.code, translate);
    return refusal ? { status: 409, ...refusal } : describeRoleError(error, translate);
}
const runNodeSetup = input => executePanelNodeSetup({ HyNode, setupIdentity, describeSetupIdentityError, withNodeWrite,
    describeRoleError: describeSetupRefusal, setupXrayForRole, isXrayBridge, nodeSetup, isSameVpsAsPanel, syncService, invalidateNodesCache, logger }, input);

function journalSetupReceipt({ status, body, outcome, typedRefusal }) {
    if (typedRefusal) {
        const { logs: _logs, ...refusal } = body;
        return { status, body: refusal, outcome };
    }
    // Do not project installer or agent strings, even at HTTP 200. In
    // particular, an unavailable verification is not a success receipt.
    const unverified = body.xray_verification === 'unavailable';
    const success = body.success === true && !unverified;
    const result = { success, ...(body.identity && { identity: body.identity }),
        ...(['online', 'offline', 'unknown'].includes(body.xray_status) && { xray_status: body.xray_status }),
        ...(['available', 'unavailable'].includes(body.xray_verification) && { xray_verification: body.xray_verification }) };
    if (success) result.message = 'Нода успешно настроена';
    else result.error = status === 404 ? 'Node not found.' : outcome === 'refused' ? 'Auto Setup was refused.'
        : 'The Auto Setup outcome could not be confirmed.';
    return { status, body: result, outcome: unverified ? 'unknown' : outcome };
}

// POST /panel/nodes/:id/setup - Auto-setup node via SSH
router.post('/nodes/:id/setup', requireSetupSession, portalIdentityCsrf, async (req, res) => {
    const nodeId = req.params.id;
    try {
        return await runPanelOperation(req, 'node-setup', { nodeId }, async () => {
            const progress = observePanelOperation(req, 'node-setup', { firstStep: 'snapshot' });
            const journalRequested = req.get('X-Rebuild-Operation-Journal') === '1';
            let receipt;
            try {
                const result = await runNodeSetup({ nodeId, body: req.body, ifMatch: req.get('If-Match'),
                    isJson: req.is('application/json'), translate: res.locals.t, progress, confirmServiceStart: journalRequested });
                receipt = journalRequested ? journalSetupReceipt(result) : result;
            } finally {
                progress?.finish(receipt?.outcome ?? 'unknown');
            }
            return res.status(receipt.status).json(receipt.body);
        });
    } catch (error) {
        const status = adminAdmissionStatus(error);
        if (!status) throw error;
        return res.status(status).json({ success: false, error: error.code });
    }
});
Object.defineProperty(router, 'runNodeSetup', { value: runNodeSetup });

// POST /panel/nodes/:id/generate-ssh-key - Generate and install ed25519 SSH key
router.post('/nodes/:id/generate-ssh-key', generateSshKeyLimiter, async (req, res) => {
    try {
        const reply = (status, body) => ({ status, body });
        const result = await withNodeWrite(req.params.id, async (options, current, verify) => {
            const node = current ?? await HyNode.findById(req.params.id);

            if (!node) {
                return reply(404, { success: false, error: 'Node not found' });
            }

            if (!node.ssh?.password && !node.ssh?.privateKey) {
                return reply(400, { success: false, error: 'SSH credentials not configured. Add a password or existing key first.' });
            }

            logger.info(`[Panel] Generating SSH key for node ${node.name}`);

            const conn = await connectNodeSSH(node);

            const { privateKey, publicKey } = sshKeyService.generateEd25519KeyPair();
            await sshKeyService.installPublicKey(conn, publicKey);
            conn.end();

            const encryptedKey = cryptoService.encrypt(privateKey);
            await verify();
            await HyNode.findByIdAndUpdate(req.params.id, {
                $set: { 'ssh.privateKey': encryptedKey },
            }, options);

            logger.info(`[Panel] SSH key installed on ${node.name}`);
            return reply(200, { success: true, message: 'SSH key generated and installed successfully' });
        }, { requireRemoval: true });
        return result ? res.status(result.status).json(result.body) : res.status(404).json({ success: false, error: 'Node not found', logs: [] });
    } catch (error) {
        const conflict = describeRoleError(error, res.locals.t);
        if (conflict) {
            const { status, message, ...details } = conflict;
            return res.status(status).json({ success: false, error: message, logs: [], ...details });
        }
        logger.error(`[Panel] SSH key generation error: ${error.message}`);
        res.status(500).json({ success: false, error: error.message });
    }
});

// GET /panel/nodes/:id/download-ssh-key - Download stored SSH private key
router.get('/nodes/:id/download-ssh-key', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id).select('name ip ssh.privateKey');

        if (!node) {
            return res.status(404).type('text/plain; charset=utf-8').send('Node not found');
        }

        if (!node.ssh?.privateKey) {
            return res.status(404).type('text/plain; charset=utf-8').send('SSH private key not configured');
        }

        const privateKey = cryptoService.decryptPrivateKey(node.ssh.privateKey);
        const filename = buildSshKeyFilename(node);

        logger.info(`[Panel] SSH private key downloaded for node ${node.name}`);

        res.set({
            'Content-Type': 'application/x-pem-file; charset=utf-8',
            'Content-Disposition': `attachment; filename="${filename}"`,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
        });
        return res.send(privateKey);
    } catch (error) {
        logger.error(`[Panel] SSH key download error: ${error.message}`);
        return res.status(500).type('text/plain; charset=utf-8').send('Failed to download SSH private key');
    }
});

// GET /panel/nodes/:id/stats - Node system stats via SSH
router.get('/nodes/:id/stats', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ success: false, error: 'Нода не найдена' });
        }
        
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).json({ success: false, error: 'SSH данные не настроены' });
        }
        
        const ssh = new NodeSSH(node);
        await ssh.connect();
        const stats = await ssh.getSystemStats();
        
        res.json(stats);
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// GET /panel/nodes/:id/speed - Node network speed
router.get('/nodes/:id/speed', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ success: false, error: 'Нода не найдена' });
        }
        
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).json({ success: false, error: 'SSH данные не настроены' });
        }
        
        const ssh = new NodeSSH(node);
        await ssh.connect();
        const speed = await ssh.getNetworkSpeed();
        
        res.json(speed);
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// GET /panel/nodes/:id/get-config - Read current config from node
router.get('/nodes/:id/get-config', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ success: false, error: 'Нода не найдена' });
        }
        
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).json({ success: false, error: 'SSH данные не настроены' });
        }
        
        const xray = node.type === 'xray';
        if (xray) res.set('Cache-Control', 'no-store');
        const failure = 'Не удалось прочитать конфиг';
        const commandFailed = new Error(failure);
        const read = async () => {
            const conn = await nodeSetup.connectSSH(node);
            const configPath = xray ? '/usr/local/etc/xray/config.json' : (node.paths?.config || '/etc/hysteria/config.yaml');
            let result;
            try { result = await nodeSetup.execSSH(conn, `cat ${configPath}`); }
            finally { conn.end(); }
            // Nonzero exit is a diagnostic read failure even if stdout looks like a config.
            if (xray && !result.success) throw commandFailed;
            return result;
        };
        try {
            const result = xray ? await readMainForDrift(node._id, read, reply => reply.output) : await read();
            if (!result.success) return res.json({ success: false, error: result.error || failure });
            if (!xray) return res.json({ success: true, config: result.output });
            try {
                const config = require('../../services/vlessServerConfig').redactXrayConfig(result.output);
                return res.json({ success: true, config });
            } catch {
                // Malformed upstream data is not a displayable config. Parser errors can contain key material.
                return res.status(502).json({ success: false, error: failure });
            }
        } catch (error) {
            if (error === commandFailed) return res.json({ success: false, error: failure });
            return res.status(500).json({ success: false, error: xray ? failure : error.message });
        }
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// GET /panel/nodes/:id/logs - Node logs
router.get('/nodes/:id/logs', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);

        if (!node) {
            return res.status(404).json({ success: false, error: 'Нода не найдена' });
        }

        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).json({ success: false, error: 'SSH данные не настроены' });
        }

        logger.debug(`[Panel] Getting logs for node ${node.name} (type: ${node.type})`);
        const result = node.type === 'xray'
            ? await nodeSetup.getXrayNodeLogs(node, 100)
            : await nodeSetup.getNodeLogs(node, 100);
        res.json(result);
    } catch (error) {
        logger.error(`[Panel] Get logs error for node ${req.params.id}: ${error.message}`);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ==================== OUTBOUNDS ====================

// GET /panel/nodes/:id/outbounds - Node outbound management
router.get('/nodes/:id/outbounds', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.redirect('/panel/nodes');
        }

        const aclInlineState = getHysteriaAclInlineState(node);
        
        render(res, 'node-outbounds', {
            title: `Outbounds: ${node.name}`,
            page: 'nodes',
            node,
            aclInlineState,
            message: req.query.message || null,
            error: req.query.error || null,
        });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// POST /panel/nodes/:id/outbounds - Save outbounds and ACL rules
router.post('/nodes/:id/outbounds', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.redirect('/panel/nodes');
        }

        const aclInlineState = getHysteriaAclInlineState(node);
        
        const outbounds = [];
        const rawBody = req.body;
        
        if (rawBody.outbound_name) {
            const names = Array.isArray(rawBody.outbound_name) ? rawBody.outbound_name : [rawBody.outbound_name];
            const types = Array.isArray(rawBody.outbound_type) ? rawBody.outbound_type : [rawBody.outbound_type];
            const addrs = Array.isArray(rawBody.outbound_addr) ? rawBody.outbound_addr : [rawBody.outbound_addr || ''];
            const usernames = Array.isArray(rawBody.outbound_username) ? rawBody.outbound_username : [rawBody.outbound_username || ''];
            const passwords = Array.isArray(rawBody.outbound_password) ? rawBody.outbound_password : [rawBody.outbound_password || ''];
            
            for (let i = 0; i < names.length; i++) {
                const name = (names[i] || '').trim();
                const type = (types[i] || '').trim();
                
                if (!name || !type) continue;
                if (!['direct', 'block', 'socks5', 'http'].includes(type)) continue;
                
                outbounds.push({
                    name,
                    type,
                    addr: (addrs[i] || '').trim(),
                    username: (usernames[i] || '').trim(),
                    password: (passwords[i] || '').trim(),
                });
            }
        }
        
        let aclRules = Array.isArray(node.aclRules) ? node.aclRules : [];
        if (aclInlineState.editable) {
            const aclRaw = (rawBody.aclRules || '').trim();
            aclRules = aclRaw
                ? aclRaw.split('\n').map(r => r.trim()).filter(Boolean)
                : [];
        }
        
        await HyNode.findByIdAndUpdate(req.params.id, {
            $set: { outbounds, aclRules },
        });
        await invalidateNodesCache();

        // Auto-push config so ACL/outbound edits take effect without Auto Setup.
        syncService.schedulePush(req.params.id, { outbounds, aclRules });

        logger.info(`[Panel] Outbounds updated for node: ${node.name} (${outbounds.length} outbounds, ${aclRules.length} ACL rules)`);
        
        res.redirect(`/panel/nodes/${req.params.id}/outbounds?message=` + encodeURIComponent('Outbounds сохранены'));
    } catch (error) {
        logger.error('[Panel] Outbounds save error:', error.message);
        res.redirect(`/panel/nodes/${req.params.id}/outbounds?error=` + encodeURIComponent(`${res.locals.t?.('common.error') || 'Error'}: ${error.message}`));
    }
});

// GET /panel/broadcast-terminal - Broadcast terminal page
router.get('/broadcast-terminal', async (req, res) => {
    try {
        const nodes = await HyNode.find({
            $or: [
                { 'ssh.password': { $exists: true, $ne: '' } },
                { 'ssh.privateKey': { $exists: true, $ne: '' } },
            ],
        })
            .select('_id name ip type status flag ssh.port ssh.username groups')
            .populate('groups', 'name')
            .lean();
        // Deduplicate by IP (one physical server may have two protocol nodes)
        const seenIps = new Set();
        const sshNodes = [];
        for (const n of nodes) {
            if (seenIps.has(n.ip)) continue;
            seenIps.add(n.ip);
            sshNodes.push({
                _id: n._id,
                name: n.name,
                ip: n.ip,
                type: n.type,
                status: n.status,
                flag: n.flag,
                sshPort: n.ssh?.port || 22,
                sshUsername: n.ssh?.username || 'root',
                groups: n.groups,
            });
        }
        res.render('broadcast-terminal', { nodes: sshNodes });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// GET /panel/nodes/:id/terminal - SSH terminal
router.get('/nodes/:id/terminal', async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.redirect('/panel/nodes');
        }
        
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).send('SSH данные не настроены для этой ноды');
        }
        
        res.render('terminal', { node });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// GET /panel/network - Redirect to nodes page (network map is a tab there)
router.get('/network', (req, res) => {
    const variant = mapVariant(req.query.map);
    res.redirect(`/panel/nodes?${variant ? `map=${variant}` : 'view=network'}`);
});

// ==================== STATS ====================

// GET /panel/stats - Stats page
router.get('/stats', async (req, res) => {
    try {
        const summary = await statsService.getSummary();
        
        render(res, 'stats', {
            title: res.locals.locales.stats.title,
            page: 'stats',
            summary,
        });
    } catch (error) {
        res.status(500).send('Error: ' + error.message);
    }
});

// GET /panel/stats/api/summary - Summary stats
router.get('/stats/api/summary', async (req, res) => {
    try {
        const summary = await statsService.getSummary();
        res.json(summary);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/online - Online chart data
router.get('/stats/api/online', async (req, res) => {
    try {
        const period = req.query.period || '24h';
        const data = await statsService.getOnlineChart(period);
        res.json(data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/traffic - Traffic chart data
router.get('/stats/api/traffic', async (req, res) => {
    try {
        const period = req.query.period || '24h';
        const data = await statsService.getTrafficChart(period);
        res.json(data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/nodes - Nodes chart data
router.get('/stats/api/nodes', async (req, res) => {
    try {
        const period = req.query.period || '24h';
        const data = await statsService.getNodesChart(period);
        res.json(data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/host - Host/process load chart data
router.get('/stats/api/host', async (req, res) => {
    try {
        const period = req.query.period || '24h';
        const data = await statsService.getHostChart(period);
        res.json(data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// POST /panel/stats/cleanup - Manual old data cleanup
router.post('/stats/cleanup', async (req, res) => {
    try {
        const result = await statsService.cleanup();
        res.json({ success: true, ...result });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/clients - VPN client distribution
router.get('/stats/api/clients', async (req, res) => {
    try {
        const days = Math.min(Math.max(parseInt(req.query.days) || 7, 1), 90);
        const data = await uaStatsService.getAggregated(days);
        res.json(data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// GET /panel/stats/api/ssh-pool - SSH pool stats
router.get('/stats/api/ssh-pool', async (req, res) => {
    try {
        const sshPool = require('../../services/sshPoolService');
        res.json(sshPool.getStats());
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// POST /nodes/:id/restart - Restart node service (via Agent for Xray, SSH for Hysteria)
router.post('/nodes/:id/restart', async (req, res) => {
    try {
        const reply = (status, body) => ({ status, body });
        const result = await withNodeWrite(req.params.id, async (options, current, verify, nodeLock) => {
            const node = current ?? await HyNode.findById(req.params.id);
            if (!node) {
                return reply(404, { error: 'Node not found' });
            }

            if (node.type === 'virtual') {
                return reply(400, { error: 'Virtual nodes have no remote service to restart' });
            }

            // Xray nodes with agent: restart + sync through the agent API
            if (node.type === 'xray' && node.xray?.agentToken) {
                try {
                    if (!await syncService.updateNodeConfig(node, { nodeLock })) {
                        return reply(502, { success: false, error: 'Xray restart and sync could not be verified' });
                    }
                    return reply(200, { success: true, output: 'Xray sync completed and runtime API verified' });
                } catch (agentErr) {
                    if (describeRoleError(agentErr, res.locals.t)) throw agentErr;
                    return reply(500, { error: `Agent restart failed: ${agentErr.message}` });
                }
            }

            // Hysteria nodes (and Xray without agent): SSH restart
            if (!node.ssh?.password && !node.ssh?.privateKey) {
                return reply(400, { error: 'SSH credentials not configured' });
            }

            const conn = await nodeSetup.connectSSH(node);
            const serviceName = node.type === 'xray' ? 'xray' : 'hysteria-server';
            const result = await nodeSetup.execSSH(conn, `systemctl restart ${serviceName} && sleep 2 && systemctl is-active ${serviceName}`);
            conn.end();

            if (node.type === 'xray') {
                const health = await syncService.refreshXraySetupHealth(node, { writeOptions: options, verify });
                return reply(200, { success: result.success && result.output.trim() === 'active',
                    output: result.output, xray_status: health.xrayStatus });
            }
            const isActive = result.output.trim().includes('active');

            await verify();
            await HyNode.findByIdAndUpdate(req.params.id, {
                $set: { status: isActive ? 'online' : 'error', lastSync: new Date() }
            }, options);
            await invalidateNodesCache();

            return reply(200, { success: isActive, output: result.output });
        });
        return result ? res.status(result.status).json(result.body) : res.status(404).json({ success: false, error: 'Node not found', logs: [] });
    } catch (error) {
        const conflict = describeRoleError(error, res.locals.t);
        if (conflict) {
            const { status, message, ...details } = conflict;
            return res.status(status).json({ success: false, error: message, logs: [], ...details });
        }
        res.status(500).json({ error: error.message });
    }
});

module.exports = router;
