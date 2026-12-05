/**
 * Access-logs provisioning / reconciliation.
 *
 * Reconciles the desired global access-logs setting against the actual per-node
 * state. For each eligible node it:
 *   - ensures (or revokes) an ingest credential,
 *   - flips the node's per-node accessLogs.enabled flag,
 *   - pushes fresh Xray + cc-agent configs so the log file is (de)activated and
 *     the agent starts/stops shipping.
 *
 * All node work is best-effort and isolated: one node failing to reconcile never
 * blocks the others and never marks the node offline. This is intentionally
 * decoupled from the request path — callers invoke reconcileAll() via
 * setImmediate so an Xray restart never blocks an HTTP response.
 */

const crypto = require('crypto');
const logger = require('../../utils/logger');
const appConfig = require('../../../config');
const credentialService = require('./credentialService');

const MIN_AGENT_VERSION = '1.4.0';

// Minimal semver-ish compare good enough for "x.y.z" agent versions. Missing or
// unparseable versions are treated as too old.
function agentVersionAtLeast(version, min) {
    if (!version || typeof version !== 'string') return false;
    const a = version.replace(/^v/, '').split('.').map(n => parseInt(n, 10) || 0);
    const b = min.split('.').map(n => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
        const x = a[i] || 0;
        const y = b[i] || 0;
        if (x > y) return true;
        if (x < y) return false;
    }
    return true;
}

// Resolve the ingest URL to hand to agents. Explicit setting wins; otherwise it
// is derived from the panel base URL.
function resolveIngestUrl(settings) {
    const explicit = (settings?.accessLogs?.ingestUrl || '').trim();
    if (explicit) return explicit;
    const base = (appConfig.BASE_URL || '').replace(/\/+$/, '');
    return base ? `${base}/api/access-logs/ingest` : '';
}

// Eligibility: Xray nodes that either terminate client traffic directly
// (standalone/portal) or release reverse-cascade traffic (bridge).
function isEligibleNode(node) {
    return node
        && node.type === 'xray'
        && ['standalone', 'portal', 'bridge'].includes(node.cascadeRole);
}

// Should THIS node be shipping, given the global setting + scope?
function nodeShouldShip(node, settings) {
    const al = settings?.accessLogs;
    if (!al || !al.enabled) return false;
    if (!isEligibleNode(node)) return false;
    if (al.nodeScope === 'selected') {
        const ids = (al.nodeIds || []).map(String);
        return ids.includes(String(node._id));
    }
    return true;
}

/**
 * Build the access_logs block for a node's cc-agent config. Returns a disabled
 * block when the node should not ship (so a previously-enabled agent gets turned
 * off cleanly). Used by nodeSetup.reloadCcAgent.
 */
async function buildNodeAccessLogsConfig(node) {
    const Settings = require('../../models/settingsModel');
    const settings = await Settings.get();

    if (!nodeShouldShip(node, settings)) {
        return { enabled: false };
    }

    const ingestUrl = resolveIngestUrl(settings);
    if (!ingestUrl) {
        return { enabled: false };
    }

    const { token } = await credentialService.ensureIngestToken(node);
    const insecureTls = !!(settings?.nodeAuth?.insecure);

    return {
        enabled: true,
        path: accessLogPathForNode(node),
        ingestUrl,
        ingestToken: token,
        insecureTls,
        spoolMaxBytes: 200 * 1024 * 1024,
        batchMaxEvents: 500,
        flushIntervalSeconds: 5,
        fileMaxBytes: 64 * 1024 * 1024,
    };
}

// Fingerprint of the effective access-log config for a node. When it matches
// the stored appliedFingerprint, the node already runs this exact config and
// the expensive push + Xray restart can be skipped. Covers EVERY input that
// lands in the agent's access_logs block: ingest URL, token (via hash), the
// TLS-verification mode, and the log path — so changing any of them forces a
// re-push, while unrelated settings saves stay no-ops.
function accessLogPathForNode(node) {
    return node?.cascadeRole === 'bridge'
        ? '/var/log/xray-bridge/access.log'
        : require('../configGenerator').XRAY_ACCESS_LOG_PATH;
}

function desiredFingerprint(shouldShip, settings, tokenHash, node) {
    if (!shouldShip) return 'disabled';
    const ingestUrl = resolveIngestUrl(settings);
    const insecureTls = !!(settings?.nodeAuth?.insecure);
    const logPath = accessLogPathForNode(node);
    return crypto.createHash('sha256')
        .update('v2|enabled|')
        .update(String(ingestUrl))
        .update('|')
        .update(String(tokenHash || ''))
        .update('|')
        .update(insecureTls ? 'itls1' : 'itls0')
        .update('|')
        .update(String(logPath))
        .digest('hex')
        .slice(0, 32);
}

/**
 * Reconcile a single node to its desired state. Pushes config via syncService so
 * both the Xray `log` section and the cc-agent `access_logs` block are updated.
 * Skips the push entirely when the node already runs the desired config, so
 * unrelated settings saves never restart Xray on the fleet.
 */
async function reconcileNode(node, settings) {
    const writerEnv = Object.freeze({ ...process.env });
    const { APPLIED_LINK_STATUSES, usesTestTopologyConfig, topologyManagesNodeConfig } = require('../topologyConfigOwnership');
    const allowedStatuses = usesTestTopologyConfig(node, writerEnv) ? APPLIED_LINK_STATUSES : undefined;
    const HyNode = require('../../models/hyNodeModel');
    const shouldShip = nodeShouldShip(node, settings);

    // Guard: agent must be new enough to run the shipping module.
    if (shouldShip && !agentVersionAtLeast(node.agentVersion, MIN_AGENT_VERSION)) {
        await HyNode.updateOne({ _id: node._id }, {
            $set: {
                'xray.accessLogs.enabled': false,
                'xray.accessLogs.status': 'agent-outdated',
                'xray.accessLogs.lastError': `cc-agent ${MIN_AGENT_VERSION}+ required`,
                'xray.accessLogs.lastReconcileAt': new Date(),
            },
        });
        logger.warn(`[AccessLogs] Node ${node.name}: agent too old for access logs`);
        return { node: node.name, status: 'agent-outdated' };
    }

    try {
        let tokenHash = '';
        if (shouldShip) {
            await credentialService.ensureIngestToken(node);
            const withHash = await HyNode.findById(node._id).select('xray.accessLogs.ingestTokenHash');
            tokenHash = withHash?.xray?.accessLogs?.ingestTokenHash || '';
        }

        const fingerprint = desiredFingerprint(shouldShip, settings, tokenHash, node);
        const applied = node.xray?.accessLogs?.appliedFingerprint || '';
        const currentStatus = node.xray?.accessLogs?.status || 'disabled';

        // No-op fast paths (skip the config push + Xray restart):
        //  - the node already runs this exact config and is healthy, OR
        //  - target is "disabled" and the node was never provisioned for access
        //    logs at all (disabled is the default state — nothing to undo).
        const neverProvisioned = !applied && !(node.xray?.accessLogs?.enabled);
        const alreadyApplied = fingerprint === applied
            && currentStatus !== 'error' && currentStatus !== 'pending';
        if (alreadyApplied || (!shouldShip && neverProvisioned)) {
            await HyNode.updateOne({ _id: node._id }, {
                $set: {
                    'xray.accessLogs.lastReconcileAt': new Date(),
                    'xray.accessLogs.appliedFingerprint': fingerprint,
                },
            });
            return { node: node.name, status: currentStatus, skipped: true };
        }

        if (!shouldShip) {
            await credentialService.revokeIngestToken(node._id);
        }

        // Persist the desired per-node flag BEFORE pushing config so the config
        // generator + agent-config builder read the new state.
        await HyNode.updateOne({ _id: node._id }, {
            $set: {
                'xray.accessLogs.enabled': shouldShip,
                'xray.accessLogs.status': shouldShip ? 'pending' : 'disabled',
                'xray.accessLogs.lastError': '',
                'xray.accessLogs.lastReconcileAt': new Date(),
            },
        });

        // Push the correct runtime config. Reverse bridge nodes run cascade
        // traffic in the separate xray-bridge service, so never rewrite their
        // main client-facing Xray config here.
        const pushBridgeConfig = async (fresh, nodeLock) => {
            // Logging is not authority to replace a managed profile. Leave the
            // applied fingerprint untouched so the setting remains unapplied.
            if (await topologyManagesNodeConfig(fresh, writerEnv)) {
                throw new Error('CLASSIC_CONFIG_WRITE_OWNER_VETO');
            }
            const CascadeLink = require('../../models/cascadeLinkModel');
            const NodeSSH = require('../nodeSSH');
            const nodeSetup = require('../nodeSetup');
            const configGenerator = require('../configGenerator');
            const { withClassicNodeConfigWrite, assertClassicNodeConfigWriteHeld } = require('../classicNodeConfigWrite');
            const { resolveL2tpExecutionAuthorization } = require('../../modules/relay-l2tp/domain/l2tpExecutionAuthorization');
            const fenced = resolveL2tpExecutionAuthorization(writerEnv).enableInstallAdmission;
            // Use only the existing paired TEST selection policy. Missing legacy
            // PROD status/receipts are not evidence that a working peer is absent.
            const readLinks = () => CascadeLink.find({
                bridgeNode: fresh._id,
                active: true,
                mode: { $ne: 'forward' },
                ...(allowedStatuses ? { status: { $in: allowedStatuses } } : {}),
            }).populate('portalNode');
            if (!(await readLinks()).length) throw new Error('No active reverse links for bridge access logging');
            const completed = await withClassicNodeConfigWrite({ nodeId: fresh._id, kind: 'access-logs-bridge', env: writerEnv }, async () => {
                const links = await readLinks();
                if (links.length === 0) throw new Error('No active reverse links for bridge access logging');
                const ssh = new NodeSSH(fresh);
                let completionFailed = false;
                // Check nested agent-config effects too. A swallowed transport
                // failure must not become the helper's exact-success receipt.
                if (fenced) {
                    for (const method of ['exec', 'uploadContent']) {
                        const dispatch = ssh[method].bind(ssh);
                        ssh[method] = async (...args) => {
                            try {
                                await assertClassicNodeConfigWriteHeld(fresh._id);
                                const result = await dispatch(...args);
                                if (method === 'exec' ? result?.code !== 0 : result !== undefined) {
                                    throw new Error('CLASSIC_CONFIG_WRITE_OUTCOME_UNCERTAIN');
                                }
                                return result;
                            } catch (error) { completionFailed = true; throw error; }
                        };
                    }
                }
                try {
                    await assertClassicNodeConfigWriteHeld(fresh._id);
                    await ssh.connect();
                    const { BRIDGE, readClassicProfile, selectClassicBridge } = require('../classicAppliedConfig');
                    const current = await readClassicProfile(ssh, BRIDGE);
                    const downstreamLinks = await CascadeLink.find({ portalNode: fresh._id, active: true }).populate('bridgeNode');
                    const selection = selectClassicBridge({ current, links, downstreamLinks });
                    const config = selection.compose();
                    if (shouldShip) (config.log ||= {}).access = accessLogPathForNode(fresh);
                    else if (config.log) delete config.log.access;
                    const bridgeConfig = JSON.stringify(config, null, 2);
                    await ssh.exec('mkdir -p /var/log/xray-bridge && chown nobody:nogroup /var/log/xray-bridge');
                    await ssh.uploadContent(bridgeConfig, '/usr/local/etc/xray-bridge/config.json');
                    await ssh.exec('chown root:root /usr/local/etc/xray-bridge/config.json && chmod 644 /usr/local/etc/xray-bridge/config.json && systemctl restart xray-bridge');
                    await nodeSetup.reloadCcAgent(fresh, ssh, nodeLock);
                } finally {
                    ssh.disconnect();
                }
                return !completionFailed;
            });
            if (completed !== true) throw new Error('CLASSIC_CONFIG_WRITE_OUTCOME_UNCERTAIN');
        };
        const loadNode = () => HyNode.findById(node._id).select('+ssh.password +ssh.privateKey');
        const fresh = await loadNode();
        if (fresh.cascadeRole === 'bridge') {
            const { withClassicAgentWriter } = require('../rebuildLocks');
            await withClassicAgentWriter(fresh._id, async nodeLock => {
                const current = nodeLock ? await loadNode().read('primary').readConcern('majority').maxTimeMS(5000) : fresh;
                if (current?.type !== 'xray' || current.cascadeRole !== 'bridge') throw new Error('CLASSIC_CONFIG_WRITE_OWNER_VETO');
                return pushBridgeConfig(current, nodeLock);
            });
        } else {
            const syncService = require('../syncService');
            if (await syncService.updateXrayNodeConfig(fresh) !== true) throw new Error('CLASSIC_CONFIG_WRITE_OUTCOME_UNCERTAIN');
        }

        await HyNode.updateOne({ _id: node._id }, {
            $set: {
                'xray.accessLogs.status': shouldShip ? 'active' : 'disabled',
                'xray.accessLogs.appliedFingerprint': fingerprint,
            },
        });

        return { node: node.name, status: shouldShip ? 'active' : 'disabled' };
    } catch (err) {
        await HyNode.updateOne({ _id: node._id }, {
            $set: {
                'xray.accessLogs.status': 'error',
                'xray.accessLogs.lastError': String(err.message || err).slice(0, 500),
                'xray.accessLogs.lastReconcileAt': new Date(),
            },
        });
        logger.error(`[AccessLogs] Node ${node.name}: reconcile failed: ${err.message}`);
        return { node: node.name, status: 'error', error: err.message };
    }
}

// Single-flight guard: two quick settings saves must not run two overlapping
// reconciles (double Xray restarts). A save that lands mid-run schedules one
// follow-up pass so the latest desired state always wins.
let reconcileRunning = false;
let reconcileQueued = false;

/**
 * Reconcile every eligible node against the current global setting, then update
 * the global state (active/disabled/error) accordingly.
 */
async function reconcileAll() {
    if (reconcileRunning) {
        reconcileQueued = true;
        return { state: 'queued', results: [] };
    }
    reconcileRunning = true;
    try {
        const Settings = require('../../models/settingsModel');
        const HyNode = require('../../models/hyNodeModel');
        const settings = await Settings.get();
        const wantEnabled = !!settings?.accessLogs?.enabled;

        const nodes = await HyNode.find({
            type: 'xray',
            cascadeRole: { $in: ['standalone', 'portal', 'bridge'] },
        });

        const results = [];
        for (const node of nodes) {
            results.push(await reconcileNode(node, settings));
        }

        const anyError = results.some(r => r.status === 'error');
        let globalState;
        if (anyError) {
            globalState = 'error';
        } else if (!wantEnabled) {
            globalState = 'disabled';
        } else {
            globalState = 'active';
        }
        await Settings.update({ 'accessLogs.state': globalState });

        const skipped = results.filter(r => r.skipped).length;
        logger.info(`[AccessLogs] Reconcile complete: state=${globalState}, nodes=${results.length} (${skipped} unchanged)`);
        return { state: globalState, results };
    } finally {
        reconcileRunning = false;
        if (reconcileQueued) {
            reconcileQueued = false;
            setImmediate(() => { reconcileAll().catch(e => logger.error(`[AccessLogs] queued reconcile failed: ${e.message}`)); });
        }
    }
}

module.exports = {
    MIN_AGENT_VERSION,
    agentVersionAtLeast,
    resolveIngestUrl,
    accessLogPathForNode,
    isEligibleNode,
    nodeShouldShip,
    buildNodeAccessLogsConfig,
    reconcileNode,
    reconcileAll,
};
