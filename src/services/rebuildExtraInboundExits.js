'use strict';

const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');

const EXTRA_INBOUND_EXIT_INVALID = 'REBUILD_EXTRA_INBOUND_EXIT_INVALID';
const invalid = () => Object.assign(new Error(EXTRA_INBOUND_EXIT_INVALID), { code: EXTRA_INBOUND_EXIT_INVALID });

// The same strict canonical Mongo ID representation as the stored portal
// selector: lowercase hex or a genuine BSON ObjectId, never coercion.
function normalizeExtraInboundExitLinkId(value) {
    if (value == null) return null;
    try { return normalizeRebuildExitNodeId(value); }
    catch { throw invalid(); }
}

const refId = value => normalizeExtraInboundExitLinkId(value?.toHexString ? value : value?._id ?? value?.id ?? value);
const eligible = (node, role) => (node?.role ?? node?.cascadeRole) === role
    && node.active === true && node.type === 'xray' && !node.useCustomConfig;

// Raw inventory predicate for listing/validating choices. It checks topology
// eligibility, not the wire settings (which the ordinary composer validates).
function isExtraInboundExitLink(portal, link, bridge) {
    if (!eligible(portal, 'portal') || !eligible(bridge, 'bridge') || link?.active !== true
        // A never-applied draft is eligible for panel-only removal without a
        // MAIN observation. Install its physical link before it can be used
        // as an ingress exit, even when the draft is already active.
        || link.rebuildApplied === null || (link.rebuildDelete != null && link.rebuildDelete !== false) || link.lifecycle != null
        || link.rebuildExit != null
        || (link.mode !== undefined && link.mode !== 'reverse' && link.mode !== 'forward')) return false;
    try {
        const source = refId(portal), target = refId(bridge);
        return refId(link) !== null && source !== null && target !== null && source !== target
            && refId(link.source ?? link.portalNode) === source
            && refId(link.target ?? link.bridgeNode) === target;
    } catch {
        return false;
    }
}

// Resolve by exact physical link identity, not by bridge, priority, health or
// short tag. A missing/ineligible explicit link cannot use the shared default.
function resolveExtraInboundExit(graph, portalId, value) {
    const linkId = normalizeExtraInboundExitLinkId(value);
    if (linkId === null) return null;
    const edge = graph.byLinkId.get(linkId);
    if (!edge || edge.source !== normalizeExtraInboundExitLinkId(portalId)
        || !isExtraInboundExitLink(graph.byNodeId.get(edge.source)?.node, edge.link, graph.byNodeId.get(edge.target)?.node)) {
        throw invalid();
    }
    return edge;
}

module.exports = { EXTRA_INBOUND_EXIT_INVALID, normalizeExtraInboundExitLinkId, isExtraInboundExitLink, resolveExtraInboundExit };
