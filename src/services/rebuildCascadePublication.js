'use strict';

const { isIP } = require('node:net');
const { isValidRouteId, sanitizePortalSettingsInput, sanitizeSubscriptionLabel } = require('../utils/cascadePublish');
const { rebuildId, requireRebuild, isRelayReserveOwnedLink } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');

const INVALID = 'REBUILD_PUBLICATION_INVALID';
const UNSUPPORTED = 'REBUILD_PUBLICATION_UNSUPPORTED';
const STALE = 'REBUILD_PUBLICATION_STALE';
const SETTINGS = ['publishMode', 'balancerStrategy', 'fallback', 'probeUrl', 'probeInterval'];
const stockRole = (node, role) => (node?.role ?? node?.cascadeRole) === role
    && node.active !== false && node.type === 'xray' && !node.useCustomConfig;

function ref(value) {
    const id = value?.toHexString ? value : value?._id ?? value?.id ?? value;
    return id?.toHexString?.() ?? id;
}

function publicHttpsProbe(value) {
    if (!/^https:\/\/[^/?#@]+(?=[/?]|$)/u.test(value)
        || /[\s\\#\u0000-\u001f\u007f-\u009f]|%(?![a-f0-9]{2})/iu.test(value)) return false;
    let url;
    try { url = new URL(value); } catch { return false; }
    const host = url.hostname.replace(/\.$/, '');
    // Probes address public DNS names. Reject IP literals and local names
    // without doing DNS or accepting credentials in a public snapshot.
    return !isIP(host) && /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/i.test(host)
        && !/\.(?:local|localhost|localdomain|internal|home|lan|onion|test|invalid|example|arpa)$/i.test(host);
}

function publicationSettings(raw) {
    requireRebuild(raw && typeof raw === 'object' && !Array.isArray(raw), INVALID);
    const input = Object.fromEntries(SETTINGS.map(key => [key, raw[key]]));
    const { fields, error } = sanitizePortalSettingsInput(input);
    requireRebuild(!error && SETTINGS.every(key => typeof input[key] === 'string' && fields[key] === input[key])
        && publicHttpsProbe(fields.probeUrl) && !/^0+(?:ms|s|m|h)$/.test(fields.probeInterval), INVALID);
    return input;
}

/** Project an explicit draft and the selected desired inventory, with no I/O or writes. */
function planCascadePublication(node, nodes, links) {
    if (!node?.cascadePortal) return null;
    requireRebuild(stockRole(node, 'portal'), UNSUPPORTED);
    const settings = publicationSettings(node.cascadePortal);
    const portalId = rebuildId(ref(node));
    const bridges = new Map(nodes.filter(row => stockRole(row, 'bridge')).map(row => [ref(row), row]));
    const routes = new Set(), linkIds = new Set();
    const exits = [];
    for (const link of links) {
        if (link.active === false || link.rebuildDelete === true || link.lifecycle?.state === 'deleting' || isRelayReserveOwnedLink(link)
            || (link.mode !== undefined && link.mode !== 'reverse') || ref(link.source ?? link.portalNode) !== portalId) continue;
        const target = ref(link.target ?? link.bridgeNode);
        const bridge = bridges.get(target);
        if (!bridge) continue;
        const bridgeId = rebuildId(target);
        const linkId = rebuildId(ref(link));
        const { routeId, publishInSubscription = true, includeInBalancer = true, subscriptionLabel } = link;
        requireRebuild(isValidRouteId(routeId) && !routes.has(routeId) && !linkIds.has(linkId), STALE);
        requireRebuild(typeof publishInSubscription === 'boolean' && typeof includeInBalancer === 'boolean'
            && (subscriptionLabel == null || typeof subscriptionLabel === 'string'), INVALID);
        routes.add(routeId);
        linkIds.add(linkId);
        const label = sanitizeSubscriptionLabel(subscriptionLabel)
            || (typeof bridge.name === 'string' && sanitizeSubscriptionLabel(bridge.name)) || bridgeId;
        exits.push({ linkId, bridgeId, routeId, label, publishInSubscription, includeInBalancer });
    }
    exits.sort((a, b) => a.routeId - b.routeId);
    return { schema: 1, settings, exits };
}

module.exports = { planCascadePublication };
