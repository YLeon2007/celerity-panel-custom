'use strict';

const { Document, Types } = require('mongoose');
const { types: { isProxy } } = require('node:util');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { hasSettledSingleHopPathGroup } = require('./rebuildPathGroup');
const { isIPv4 } = require('node:net');
const { normalizeIpv6Input } = require('../utils/netAddress');

const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
const markerFields = ['nodeId', 'inboundLinkId', 'outboundLinkId'];

function need(condition) {
    if (!condition) throw Object.assign(new Error(UNPROVED), { code: UNPROVED });
}

function exactId(value) {
    let id;
    try {
        if (!isProxy(value)) id = normalizeRebuildExitNodeId(value);
    } catch { /* Invalid IDs share the topology refusal code. */ }
    need(id);
    return id;
}

function ownValue(row, key) {
    const descriptor = Object.getOwnPropertyDescriptor(row, key);
    need(!descriptor || Object.hasOwn(descriptor, 'value'));
    return descriptor?.value;
}

function reserveMarker(value) {
    need(value && typeof value === 'object' && !isProxy(value));
    const raw = value instanceof Types.Subdocument ? ownValue(value, '_doc') : value;
    need(raw && typeof raw === 'object' && !isProxy(raw));
    const proto = Object.getPrototypeOf(raw);
    need((proto === Object.prototype || proto === null) && Reflect.ownKeys(raw).length === markerFields.length);
    return Object.fromEntries(markerFields.map(key => [key, exactId(ownValue(raw, key))]));
}

function stockNode(graph, id, role) {
    const entry = graph.byNodeId.get(id);
    need(entry?.role === role && entry.node.active === true && entry.node.type === 'xray'
        && (entry.node.useCustomConfig == null || entry.node.useCustomConfig === false));
    need(exactId(entry.node._id ?? entry.node.id) === id);
    return entry;
}

function hasPinnedPrimaryPath(portal, anchor, primaryExit) {
    const pins = portal.node.rebuildExtraInboundRelayExitPins;
    if (!Array.isArray(pins) || pins.length !== 2 || !pins.includes(anchor.id) || !pins.includes(primaryExit.id)) return false;
    const policies = [...(portal.extraInboundRelayExits?.values() ?? [])];
    return policies.filter(({ path, geoLinks, nodeId }) => path.length === 2 && path[0].id === anchor.id &&
        path[1].id === primaryExit.id && nodeId === primaryExit.target && geoLinks.length === 0).length === 1;
}

function requireReserveAddress(family, ...cards) {
    const missing = cards.some(card => family === 6 ? !normalizeIpv6Input(card?.ipv6).value : !isIPv4(card?.ip ?? ''));
    if (missing) {
        const code = 'REBUILD_RELAY_RESERVE_FAMILY_ADDRESS_REQUIRED';
        throw Object.assign(new Error(code), { code });
    }
}

function stockEdge({ id, source, target, mode, protocol, link, domains, geoip, portalExit }, primaryExit = false) {
    need(exactId(link._id ?? link.id) === id && exactId(link.source ?? link.portalNode) === source
        && exactId(link.target ?? link.bridgeNode) === target);
    need(mode === 'reverse' && protocol === 'vless' && (link.tunnelProtocol ?? 'vless') === 'vless'
        && (link.tunnelTransport ?? 'tcp') === 'tcp' && link.active === true
        && (link.rebuildDelete == null || link.rebuildDelete === false) && link.lifecycle == null);
    const geoEnabled = link.geoRouting?.enabled;
    need(domains == null && geoip == null && (geoEnabled == null || geoEnabled === false)
        && portalExit == null && link.rebuildExit == null && link.rebuildAppliedExit == null
        && link.routeId == null && [4, 6].includes(link.ipVersion ?? 4));
    need((link.dualStack == null || link.dualStack === false) && link.pathGroup == null && link.rebuildAppliedPathGroup == null
        || primaryExit && hasSettledSingleHopPathGroup(link));
}

/** Prove a pair of two-hop branches in a compiled, acyclic physical graph. */
function planRelayReserveTopology(graph) {
    need(graph?.byLinkId instanceof Map && graph.byNodeId instanceof Map);
    const anchors = new Map();
    const ownerByEdge = new Map();
    const countByOwner = new Map();
    for (const edge of graph.byLinkId.values()) {
        // Hydration keeps raw, untyped markers in _doc. Preserve all nested keys for exact validation.
        const raw = edge.link instanceof Document ? edge.link._doc : edge.link;
        const reserve = ownValue(raw, 'rebuildRelayReserve');
        const owner = ownValue(raw, 'rebuildRelayReserveFor');
        need(reserve === undefined || owner === undefined);
        if (reserve != null) anchors.set(edge.id, reserveMarker(reserve));
        if (owner !== undefined) {
            const anchorId = exactId(owner);
            ownerByEdge.set(edge.id, anchorId);
            countByOwner.set(anchorId, (countByOwner.get(anchorId) ?? 0) + 1);
        }
    }
    for (const [anchorId, count] of countByOwner) need(anchors.has(anchorId) && count === 2);

    const plans = new Map();
    const branchEdges = new Set();
    for (const [anchorId, { nodeId: reserveRelayId, inboundLinkId, outboundLinkId }] of anchors) {
        const anchor = graph.byLinkId.get(anchorId);
        const { source: portalId, target: primaryRelayId } = anchor;
        need(inboundLinkId !== outboundLinkId && ownerByEdge.get(inboundLinkId) === anchorId
            && ownerByEdge.get(outboundLinkId) === anchorId);
        const reserveIngress = graph.byLinkId.get(inboundLinkId);
        const reserveExit = graph.byLinkId.get(outboundLinkId);
        const primaryRelay = stockNode(graph, primaryRelayId, 'relay');
        const reserveRelay = stockNode(graph, reserveRelayId, 'relay');
        stockNode(graph, portalId, 'portal');
        need(primaryRelay.outgoing.length === 1);
        const [primaryExit] = primaryRelay.outgoing;
        const gatewayId = primaryExit.target;
        stockNode(graph, gatewayId, 'bridge');
        need(new Set([portalId, primaryRelayId, reserveRelayId, gatewayId]).size === 4);
        need(reserveIngress.source === portalId && reserveIngress.target === reserveRelayId
            && reserveExit.source === reserveRelayId && reserveExit.target === gatewayId);
        need(reserveRelay.incoming.length === 1 && reserveRelay.incoming[0] === reserveIngress
            && reserveRelay.outgoing.length === 1 && reserveRelay.outgoing[0] === reserveExit);
        need(!ownerByEdge.has(primaryExit.id) && !anchors.has(primaryExit.id));
        for (const edge of [anchor, primaryExit, reserveIngress, reserveExit]) {
            stockEdge(edge, edge === primaryExit);
            branchEdges.add(edge.id);
        }
        if ((reserveIngress.link.ipVersion ?? 4) !== (anchor.link.ipVersion ?? 4) ||
            (reserveExit.link.ipVersion ?? 4) !== (primaryExit.link.ipVersion ?? 4)) {
            const code = 'REBUILD_PATH_GROUP_INVALID';
            throw Object.assign(new Error(code), { code });
        }
        plans.set(anchorId, { anchor, primaryExit, reserveIngress, reserveExit, portalId, primaryRelayId, reserveRelayId, gatewayId });
    }

    if (plans.size) {
        for (const entry of graph.byNodeId.values()) {
            for (const policy of entry.extraInboundRelayExits?.values() ?? []) {
                if (!policy.path.some(edge => branchEdges.has(edge.id))) continue;
                const [first, second] = policy.path;
                const plan = plans.get(first.id);
                // The composer shares the anchor's balancer for this exact
                // policy. Other overlaps can have different routing semantics.
                need(plan && entry.id === plan.portalId && policy.nodeId === plan.gatewayId &&
                    policy.path.length === 2 && second.id === plan.primaryExit.id && policy.geoLinks.length === 0);
            }
        }
    }
    return plans;
}

module.exports = { planRelayReserveTopology, reserveMarker, requireReserveAddress, hasPinnedPrimaryPath };
