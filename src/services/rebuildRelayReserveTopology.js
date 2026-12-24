'use strict';

const { Document, Types } = require('mongoose');
const { isDeepStrictEqual: equal, types: { isProxy } } = require('node:util');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { hasSettledSingleHopPathGroup } = require('./rebuildPathGroup');
const { isIPv4 } = require('node:net');
const { normalizeIpv6Input } = require('../utils/netAddress');

const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
const legacyMarkerFields = ['nodeId', 'inboundLinkId', 'outboundLinkId'];
const forkMarkerFields = [...legacyMarkerFields, 'geoOutboundLinkId'];
const geoFields = ['enabled', 'domains', 'geoip'];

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
    const markerFields = Object.hasOwn(raw, 'geoOutboundLinkId') ? forkMarkerFields : legacyMarkerFields;
    need((proto === Object.prototype || proto === null) && Reflect.ownKeys(raw).length === markerFields.length);
    const marker = Object.fromEntries(markerFields.map(key => [key, exactId(ownValue(raw, key))]));
    if (marker.geoOutboundLinkId) need(new Set([marker.inboundLinkId, marker.outboundLinkId, marker.geoOutboundLinkId]).size === 3);
    return marker;
}

const rawRow = row => row instanceof Document ? row._doc : row;

function isSimpleForkGeo(geo) {
    if (!geo || typeof geo !== 'object' || isProxy(geo) || Object.getPrototypeOf(geo) !== Object.prototype ||
        !Reflect.ownKeys(geo).every(key => geoFields.includes(key)) || ownValue(geo, 'enabled') !== true) return false;
    let count = 0;
    for (const key of ['domains', 'geoip']) {
        if (!Object.hasOwn(geo, key)) continue;
        const values = ownValue(geo, key);
        if (!Array.isArray(values) || values.length > 128 || Reflect.ownKeys(values).length !== values.length + 1) return false;
        for (let i = 0; i < values.length; i++) {
            const value = ownValue(values, i);
            if (typeof value !== 'string' || !value.trim() || value.length > 512 || /[\p{Cc}]/u.test(value)) return false;
        }
        count += values.length;
    }
    return count > 0;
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

function stockEdge({ id, source, target, mode, protocol, link, domains, geoip, portalExit }, primaryExit = false, geo = false) {
    need(exactId(link._id ?? link.id) === id && exactId(link.source ?? link.portalNode) === source
        && exactId(link.target ?? link.bridgeNode) === target);
    need(mode === 'reverse' && protocol === 'vless' && (link.tunnelProtocol ?? 'vless') === 'vless'
        && (link.tunnelTransport ?? 'tcp') === 'tcp' && link.active === true
        && (link.rebuildDelete == null || link.rebuildDelete === false) && link.lifecycle == null);
    const geoEnabled = link.geoRouting?.enabled;
    need(geo ? Array.isArray(domains) && Array.isArray(geoip) && isSimpleForkGeo(rawRow(link).geoRouting)
        : domains == null && geoip == null && (geoEnabled == null || geoEnabled === false));
    need(portalExit == null && link.rebuildExit == null && link.rebuildAppliedExit == null
        && link.routeId == null && [4, 6].includes(link.ipVersion ?? 4));
    need((link.dualStack == null || link.dualStack === false) && link.pathGroup == null && link.rebuildAppliedPathGroup == null
        || primaryExit && hasSettledSingleHopPathGroup(link));
}

function proveForkRows(graph, { anchor, primaryExit, primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit, own }) {
    const edges = [anchor, primaryExit, primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit, ...(own?.edges ?? [])];
    const portal = graph.byNodeId.get(anchor.source);
    const primary = graph.byNodeId.get(anchor.target);
    const reserve = graph.byNodeId.get(reserveIngress.target);
    const gate = graph.byNodeId.get(primaryExit.target);
    const geoGate = graph.byNodeId.get(primaryGeoExit.target);
    const roles = [portal, primary, reserve, gate, geoGate];
    need(roles.every(({ node, role }) => {
        const extras = node.xray?.extraInbounds ?? [], pins = node.rebuildExtraInboundRelayExitPins ?? [];
        return node.cascadeRole === role && Array.isArray(extras) && Array.isArray(pins) && pins.length === 0 &&
            !extras.some(extra => extra?.exitLinkId != null || extra?.relayExitNodeId != null);
    }));
    need(portal.outgoing.length === 2 && primary.incoming.length === 1 && primary.incoming[0] === anchor &&
        gate.incoming.length === 2 && geoGate.incoming.length === 2 &&
        reserve.outgoing.includes(reserveGeoExit));
    need(equal(rawRow(primaryGeoExit.link).geoRouting, rawRow(reserveGeoExit.link).geoRouting));
    need((reserveIngress.priority ?? 100) > (anchor.priority ?? 100));
    const sockets = new Set();
    const tags = new Set();
    for (const edge of edges) {
        const { link, source, id, priority } = edge;
        const card = graph.byNodeId.get(source).node;
        const port = link.tunnelPort === undefined ? 10086 : link.tunnelPort;
        const socket = `${source}:${port}`, tag = id.slice(-8);
        // Hydration can supply a missing selector array or cast one of its
        // contents. Only the dedicated raw/lean inventory can prove equality.
        need(!(link instanceof Document) && link.source === undefined && link.target === undefined &&
            link.rebuildRelayPrimaryProbe == null && link.ipVersion !== null && link.tunnelTransport !== null && link.tunnelProtocol !== null &&
            Number.isSafeInteger(priority) && Number.isInteger(port) && port > 0 && port <= 65535 && !sockets.has(socket) && !tags.has(tag));
        need(![card.port ?? 443, card.xray?.apiPort ?? 61000, card.xray?.agentPort ?? 62080,
            ...(card.xray?.extraInbounds ?? []).map(extra => extra.port)].includes(port));
        sockets.add(socket);
        tags.add(tag);
    }
}

// The raw attached graph must split into two disjoint components when the
// exact three owned wires are removed. Other paths cannot reconnect the fork
// to R2, even if the extra edges would not win the default route.
function busyForkComponent(graph, { anchor, primaryExit, primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit }) {
    const reserve = graph.byNodeId.get(reserveIngress.target);
    const owned = new Set([reserveIngress, reserveExit, reserveGeoExit]);
    if (reserve.incoming.every(edge => owned.has(edge)) && reserve.outgoing.every(edge => owned.has(edge))) return;
    const forkNodes = new Set([anchor.source, anchor.target, primaryExit.target, primaryGeoExit.target]);
    const nodes = new Set([reserve.id]), edges = new Set();
    for (const nodeId of nodes) {
        const entry = graph.byNodeId.get(nodeId);
        need(!forkNodes.has(nodeId) && ['portal', 'relay', 'bridge'].includes(entry?.role));
        stockNode(graph, nodeId, entry.role);
        for (const edge of [...entry.incoming, ...entry.outgoing]) if (!owned.has(edge)) {
            nodes.add(edge.source);
            nodes.add(edge.target);
            edges.add(edge);
        }
    }
    need(reserve.outgoing.some(edge => !owned.has(edge) && edge.domains == null && edge.geoip == null));
    for (const edge of edges) {
        stockEdge(edge, false, edge.domains != null);
        const raw = rawRow(edge.link);
        need(raw.rebuildRelayReserve == null && raw.rebuildAppliedRelayReserve == null && raw.rebuildRelayReserveFor === undefined);
    }
    return { nodeIds: [...nodes].sort(), edges: [...edges].sort((a, b) => a.id.localeCompare(b.id)) };
}

/** Prove a pair of two-hop branches in a compiled, acyclic physical graph. */
function planRelayReserveTopology(graph, { allowSimpleFork = false } = {}) {
    need(graph?.byLinkId instanceof Map && graph.byNodeId instanceof Map);
    const anchors = new Map();
    const ownerByEdge = new Map();
    const countByOwner = new Map();
    for (const edge of graph.byLinkId.values()) {
        // Hydration keeps raw, untyped markers in _doc. Preserve all nested keys for exact validation.
        const raw = rawRow(edge.link);
        const reserve = ownValue(raw, 'rebuildRelayReserve');
        const owner = ownValue(raw, 'rebuildRelayReserveFor');
        need(reserve === undefined || owner === undefined);
        if (reserve != null) {
            const marker = reserveMarker(reserve);
            // The legacy composer only consumes proven one-gateway branches.
            need(!marker.geoOutboundLinkId || allowSimpleFork === true);
            anchors.set(edge.id, marker);
        }
        if (owner !== undefined) {
            const anchorId = exactId(owner);
            ownerByEdge.set(edge.id, anchorId);
            countByOwner.set(anchorId, (countByOwner.get(anchorId) ?? 0) + 1);
        }
    }
    for (const [anchorId, count] of countByOwner) {
        const marker = anchors.get(anchorId);
        need(marker && count === (marker.geoOutboundLinkId ? 3 : 2));
    }

    const plans = new Map();
    const branchEdges = new Set();
    for (const [anchorId, marker] of anchors) {
        const { nodeId: reserveRelayId, inboundLinkId, outboundLinkId, geoOutboundLinkId } = marker;
        const anchor = graph.byLinkId.get(anchorId);
        const { source: portalId, target: primaryRelayId } = anchor;
        const ownedIds = [inboundLinkId, outboundLinkId, ...(geoOutboundLinkId ? [geoOutboundLinkId] : [])];
        need(new Set(ownedIds).size === ownedIds.length && ownedIds.every(linkId => ownerByEdge.get(linkId) === anchorId));
        const reserveIngress = graph.byLinkId.get(inboundLinkId);
        const reserveExit = graph.byLinkId.get(outboundLinkId);
        const reserveGeoExit = geoOutboundLinkId ? graph.byLinkId.get(geoOutboundLinkId) : undefined;
        const primaryRelay = stockNode(graph, primaryRelayId, 'relay');
        const reserveRelay = stockNode(graph, reserveRelayId, 'relay');
        stockNode(graph, portalId, 'portal');
        need(primaryRelay.outgoing.length === (reserveGeoExit ? 2 : 1));
        const primaryGeoExit = reserveGeoExit && primaryRelay.outgoing.find(edge => edge.domains != null);
        const primaryExit = primaryRelay.outgoing.find(edge => edge !== primaryGeoExit);
        const gatewayId = primaryExit.target;
        stockNode(graph, gatewayId, 'bridge');
        need(new Set([portalId, primaryRelayId, reserveRelayId, gatewayId]).size === 4);
        need(reserveIngress.source === portalId && reserveIngress.target === reserveRelayId
            && reserveExit.source === reserveRelayId && reserveExit.target === gatewayId);
        need(reserveRelay.incoming.includes(reserveIngress) && reserveRelay.outgoing.includes(reserveExit) &&
            (reserveGeoExit || reserveRelay.incoming.length === 1 && reserveRelay.outgoing.length === 1));
        need(!ownerByEdge.has(primaryExit.id) && !anchors.has(primaryExit.id));
        for (const edge of [anchor, primaryExit, reserveIngress, reserveExit]) {
            stockEdge(edge, !reserveGeoExit && edge === primaryExit);
            branchEdges.add(edge.id);
        }
        let fork;
        if (reserveGeoExit) {
            need(primaryGeoExit && !ownerByEdge.has(primaryGeoExit.id) && !anchors.has(primaryGeoExit.id));
            const geoGatewayId = primaryGeoExit.target;
            stockNode(graph, geoGatewayId, 'bridge');
            need(![portalId, primaryRelayId, reserveRelayId, gatewayId].includes(geoGatewayId) &&
                reserveGeoExit.source === reserveRelayId && reserveGeoExit.target === geoGatewayId);
            const applied = ownValue(rawRow(anchor.link), 'rebuildAppliedRelayReserve');
            need(applied == null || equal(reserveMarker(applied), marker));
            for (const edge of [primaryExit, primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit]) {
                need(ownValue(rawRow(edge.link), 'rebuildAppliedRelayReserve') == null);
            }
            for (const edge of [primaryGeoExit, reserveGeoExit]) {
                stockEdge(edge, false, true);
                branchEdges.add(edge.id);
            }
            const branch = { anchor, primaryExit, primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit };
            const own = busyForkComponent(graph, branch);
            if (own && [...Object.values(branch), ...own.edges].some(edge => (edge.link.ipVersion ?? 4) !== 4)) {
                const code = 'REBUILD_RELAY_RESERVE_BUSY_IPV4_ONLY';
                throw Object.assign(new Error(code), { code });
            }
            proveForkRows(graph, { ...branch, own });
            fork = { primaryGeoExit, reserveGeoExit, geoGatewayId, ...(own && { own }) };
        }
        if ([[anchor, reserveIngress], [primaryExit, reserveExit], ...(fork ? [[primaryGeoExit, reserveGeoExit]] : [])]
            .some(([primary, reserve]) => (primary.link.ipVersion ?? 4) !== (reserve.link.ipVersion ?? 4))) {
            const code = 'REBUILD_PATH_GROUP_INVALID';
            throw Object.assign(new Error(code), { code });
        }
        plans.set(anchorId, { anchor, primaryExit, reserveIngress, reserveExit, portalId, primaryRelayId, reserveRelayId, gatewayId, ...fork });
    }

    if (plans.size) {
        for (const entry of graph.byNodeId.values()) {
            for (const policy of entry.extraInboundRelayExits?.values() ?? []) {
                if (!policy.path.some(edge => branchEdges.has(edge.id))) continue;
                const [first, second] = policy.path;
                const plan = plans.get(first.id);
                // The composer shares the anchor's balancer for this exact
                // policy. Other overlaps can have different routing semantics.
                need(plan && !plan.primaryGeoExit && entry.id === plan.portalId && policy.nodeId === plan.gatewayId &&
                    policy.path.length === 2 && second.id === plan.primaryExit.id && policy.geoLinks.length === 0);
            }
        }
    }
    return plans;
}

module.exports = { planRelayReserveTopology, reserveMarker, requireReserveAddress, hasPinnedPrimaryPath, isSimpleForkGeo };
