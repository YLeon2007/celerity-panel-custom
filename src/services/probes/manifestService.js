'use strict';

const subscription = require('../../routes/subscription');
const appConfig = require('../../../config');
const { getSettings } = require('../../utils/helpers');

const INBOUND_MAIN = 'main';
const INBOUND_HYSTERIA = 'hysteria';
const INBOUND_GROUP = 'group';

function resolveBaseUrl(settings) {
    const explicit = (settings?.probes?.ingestUrl || '').trim();
    if (explicit) return explicit.replace(/\/+$/, '');
    const base = (appConfig.BASE_URL || '').replace(/\/+$/, '');
    return base || (appConfig.PANEL_DOMAIN ? `https://${appConfig.PANEL_DOMAIN}` : '');
}

function describeNodeInbounds(node, { user, allowEncrypted = false } = {}) {
    if (node.type === 'hysteria') {
        const configs = subscription.getNodeConfigs(node);
        return configs.map((cfg, idx) => ({
            inboundId: configs.length > 1 ? `${INBOUND_HYSTERIA}:${idx}` : INBOUND_HYSTERIA,
            inboundTag: '', label: cfg.name, protocol: 'hysteria2', host: cfg.host,
            port: cfg.port || 0, portRange: cfg.portRange || '',
            expectedTag: `${node.flag || ''} ${node.name} ${cfg.name}`.trim(),
        }));
    }
    if (node.type !== 'xray') return [];
    return subscription.getXrayPublishedInbounds(node)
        .filter(inbound => (allowEncrypted || !inbound.vlessEncryption) && (!user || subscription.uuidForInbound(user, inbound)))
        .map(inbound => {
            const endpoint = subscription.xrayEndpoint(node, inbound);
            return {
                inboundId: inbound.inboundId || INBOUND_MAIN,
                inboundTag: inbound.inboundTag || node.xray?.inboundTag || 'vless-in',
                label: inbound.exit?.label || inbound.nameSuffix,
                protocol: 'vless', host: endpoint.domain || endpoint.ip, port: inbound.port,
                portRange: '', transport: inbound.transport || 'tcp', security: inbound.security || 'reality',
                expectedTag: subscription.xrayInboundName(node, inbound),
            };
        });
}

async function buildManifest(probe, subscriptionToken) {
    const [{ user, nodes }, settings] = await Promise.all([
        subscription.readProbeSubscriptionRoster(subscriptionToken), getSettings(),
    ]);
    const baseUrl = resolveBaseUrl(settings);
    const probeSettings = settings?.probes || {};
    const allowEncrypted = settings?.subscription?.singboxVlessEncryption === true;
    const entries = [];
    const leafIds = new Set();
    for (const node of nodes) {
        if (node.type === 'virtual') continue;
        const inbounds = describeNodeInbounds(node, { user, allowEncrypted });
        if (!inbounds.length) continue;
        const nodeId = String(node._id);
        entries.push({ nodeId, name: node.name, type: node.type, isGroup: false, inbounds });
        leafIds.add(nodeId);
    }
    for (const node of nodes) {
        if (node.type !== 'virtual') continue;
        const leafNodeIds = (node._resolvedSources || []).map(leaf => String(leaf._id)).filter(id => leafIds.has(id));
        if (!leafNodeIds.length) continue;
        entries.push({ nodeId: String(node._id), name: node.name, type: 'virtual', isGroup: true, leafNodeIds,
            inbounds: [{ inboundId: INBOUND_GROUP, inboundTag: '', label: '', protocol: 'urltest',
                expectedTag: `${node.flag || ''} ${node.name}`.trim() }] });
    }
    return {
        probeId: String(probe._id),
        name: probe.name,
        subscriptionUrl: baseUrl ? `${baseUrl}/api/files/${encodeURIComponent(subscriptionToken)}?format=singbox` : '',
        ingestUrl: baseUrl ? `${baseUrl}/api/probe/ingest` : '',
        intervals: {
            transportSec: probeSettings.transportIntervalSec || 300,
            targetsSec: probeSettings.targetsIntervalSec || 3600,
            reportSec: probeSettings.reportIntervalSec || 900,
        },
        speedTest: {
            enabled: !!probeSettings.speedTest?.enabled,
            intervalSec: probeSettings.speedTest?.intervalSec || 3 * 3600,
            maxBytes: probeSettings.speedTest?.maxBytes || 0,
            maxSeconds: probeSettings.speedTest?.maxSeconds || 5,
            dailyBudgetBytes: probeSettings.speedTest?.dailyBudgetBytes || 0,
        },
        targets: (probeSettings.targets || []).filter(target => target.enabled !== false && target.url)
            .map(target => ({ id: target.id, url: target.url, label: target.label || '' })),
        nodes: entries,
    };
}

module.exports = { buildManifest, describeNodeInbounds, resolveBaseUrl, INBOUND_MAIN, INBOUND_HYSTERIA, INBOUND_GROUP };
