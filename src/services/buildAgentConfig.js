'use strict';

/**
 * Compute the XTLS flow value for a given inbound config block.
 * Flow only applies to tcp + reality/tls; for other transports it must be
 * empty, otherwise Xray rejects user additions.
 *
 * @param {Object} inbound - Object with `transport`, `security`, `flow` fields
 * @returns {string} The flow string or '' when flow is not applicable
 */
function computeInboundFlow(inbound) {
    if (!inbound) return '';
    const transport = inbound.transport || 'tcp';
    const security = inbound.security || 'reality';
    if ((security === 'reality' || security === 'tls') && transport === 'tcp') {
        return inbound.flow || 'xtls-rprx-vision';
    }
    return '';
}

/**
 * Build the JSON config object written to /etc/cc-agent/config.json on the
 * remote node. Includes both the legacy `inbound_tag` (for old agents) and
 * the new `inbounds[]` array describing per-tag flow for all VLESS inbounds
 * (main + extras). Old agents read inbound_tag; new agents read inbounds[].
 */
function buildAgentConfig(node, token, agentPort, apiPort, useTls, accessLogs) {
    const xray = node.xray || {};
    const mainTag = xray.inboundTag || 'vless-in';

    const inbounds = [
        { tag: mainTag, flow: computeInboundFlow(xray) },
        ...(Array.isArray(xray.extraInbounds) ? xray.extraInbounds : [])
            .filter(i => i && i.inboundTag)
            .map(i => ({ tag: i.inboundTag, flow: computeInboundFlow(i) })),
    ];

    const cfg = {
        listen: `0.0.0.0:${agentPort}`,
        token: token,
        xray_api: `127.0.0.1:${apiPort}`,
        // Legacy single-tag field kept for backward compatibility with cc-agent
        // versions that do not understand `inbounds`.
        inbound_tag: mainTag,
        inbounds,
        data_dir: '/var/lib/cc-agent',
        tls: {
            enabled: useTls,
            cert: '/etc/cc-agent/cert.pem',
            key: '/etc/cc-agent/key.pem',
        },
    };

    // Opt-in access-log module. Only written when a caller supplies the block;
    // otherwise it stays absent so older agents and the disabled state are
    // untouched (the agent treats an absent block as disabled).
    if (accessLogs && typeof accessLogs === 'object') {
        cfg.access_logs = {
            enabled: !!accessLogs.enabled,
            path: accessLogs.path || '/var/log/xray/access.log',
            ingest_url: accessLogs.ingestUrl || '',
            ingest_token: accessLogs.ingestToken || '',
            insecure_tls: !!accessLogs.insecureTls,
            spool_max_bytes: accessLogs.spoolMaxBytes || (200 * 1024 * 1024),
            batch_max_events: accessLogs.batchMaxEvents || 500,
            flush_interval_seconds: accessLogs.flushIntervalSeconds || 5,
            file_max_bytes: accessLogs.fileMaxBytes || (64 * 1024 * 1024),
        };
    }

    return cfg;
}

module.exports = { buildAgentConfig };
