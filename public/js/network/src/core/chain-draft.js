import { isObjectId, isBatchId, SessionChanged, RebuildRequestError } from './api.js';
import { DEFAULT_PORT, DEFAULT_PRIORITY, TRANSPORTS, KCP_HEADERS, KCP_NUMBERS, allowsReality, allowsVmess, inRange, tlsNameOK } from './edit-fields.js';

const fail = (key, issues) => { throw Object.assign(new Error('Invalid chain draft'), { key, issues }); };
const selectors = text => (text ?? '').trim().split(/[,\s]+/).filter(Boolean);
const inputRefusal = new Map([
    ['REBUILD_INVALID_REQUEST', [400, 'badTopology']],
    ['REBUILD_INVALID_GEO', [400, 'geoRequired']],
    ['REBUILD_LISTENER_COLLISION', [409, 'portConflict']],
    ['REBUILD_CHAIN_DRAFT_EDGE_EXISTS', [409, 'edgeExists']],
    ['REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT', [409, 'defaultConflict']],
    ['REBUILD_CHAIN_DRAFT_RESERVE_UNSUPPORTED', [409, 'reserveRejected']],
    ['REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS', [409, 'reserveSingleGateway']],
    ['REBUILD_CHAIN_DRAFT_RESERVE_UNAVAILABLE', [409, 'reserveRejected']],
]);

export function chainPairs(portalId, relayIds, gatewayIds) {
    const trunk = [portalId, ...relayIds];
    return [...relayIds.map((id, i) => [trunk[i], id]), ...gatewayIds.map(id => [trunk.at(-1), id])];
}

const reserveHop = row => row?.mode === 'reverse' && row.tunnelProtocol === 'vless' && row.tunnelTransport === 'tcp'
    && !row.dualStack && [4, 6].includes(row.ipVersion ?? 4);
const emptyGeo = row => !selectors(row.domains).length && !selectors(row.geoip).length;

export function canReserve(relayIds, gatewayIds, rows) {
    if (relayIds.length !== 1 || ![1, 2].includes(gatewayIds.length) || rows.length !== gatewayIds.length + 1) return false;
    // One ingress and one default exit have no selectors. A simple fork adds
    // exactly one Geo exit. Connection options still belong to individual hops.
    const [ingress, fallback, geo] = rows;
    if (!reserveHop(ingress) || !reserveHop(fallback) || !emptyGeo(ingress) || !emptyGeo(fallback)) return false;
    if (gatewayIds.length === 1) return true;
    if (!reserveHop(geo)) return false;
    const domains = selectors(geo.domains), ips = selectors(geo.geoip);
    return Boolean(domains.length || ips.length) && new Set(domains).size === domains.length && new Set(ips).size === ips.length;
}

export const chainListener = (source, target, mode) => mode === 'forward' ? target : source;
export const chainSocket = (listener, transport, port) => `${listener}:${transport === 'kcp' ? 'udp' : 'tcp'}:${port}`;

export function knownChainSockets(index) {
    // Only inventory visible on the map. The save route also checks private
    // applied receipts and reserved ports; suggestions do not prove availability.
    const sockets = new Set();
    if (!index) return sockets;
    for (const node of index.nodes.values()) {
        if (node.type === 'xray') sockets.add(chainSocket(node.id, 'tcp', node.port ?? 443));
    }
    for (const link of index.links.values()) {
        if (link.isInternetEdge || link.isCdnEdge) continue;
        sockets.add(chainSocket(chainListener(link.source, link.target, link.mode), link.tunnelTransport, link.tunnelPort ?? DEFAULT_PORT));
    }
    return sockets;
}

// Card hints include saved reservations not present on the map. They influence
// proposals only; buildChainDraft deliberately keeps its stock collision rules.
export function suggestChainPorts(index, hops) {
    const occupied = knownChainSockets(index), fixed = new Map();
    for (const listener of new Set(hops.map(hop => hop.listener))) {
        const hints = index.nodes.get(listener)?.chainPortHints;
        for (const [protocol, transport] of [['tcp', 'tcp'], ['udp', 'kcp']]) {
            if (!Array.isArray(hints?.[protocol])) continue;
            for (const port of hints[protocol]) {
                if (inRange(port, 1, 65535)) occupied.add(chainSocket(listener, transport, port));
            }
        }
    }
    for (const { listener, transport, pinned, port } of hops) {
        if (!pinned || !inRange(port, 1, 65535)) continue;
        const socket = chainSocket(listener, transport, port);
        fixed.set(socket, (fixed.get(socket) ?? 0) + 1);
    }
    const used = new Set([...occupied, ...fixed.keys()]);
    return hops.map(({ listener, transport, pinned, port }) => {
        const socket = port => chainSocket(listener, transport, port);
        if (pinned) return { port, conflict: occupied.has(socket(port)) || fixed.get(socket(port)) > 1 };
        for (let next = DEFAULT_PORT; next <= 65535; next++) {
            if (used.has(socket(next))) continue;
            used.add(socket(next));
            return { port: next, conflict: false };
        }
        return { port: null, conflict: false };
    });
}

function stockFields(fields) {
    const { mode, tunnelProtocol, tunnelTransport, tunnelSecurity, ipVersion, priority, dualStack, returnDelaySec } = fields;
    if (!['reverse', 'forward'].includes(mode) || !TRANSPORTS.some(([value]) => value === tunnelTransport)
        || !['none', 'tls', 'reality'].includes(tunnelSecurity) || tunnelSecurity === 'reality' && !allowsReality(tunnelTransport)
        || (tunnelProtocol !== 'vless' && !(tunnelProtocol === 'vmess' && allowsVmess(mode, tunnelSecurity)))
        || (priority !== undefined && !Number.isSafeInteger(priority))
        || (ipVersion !== undefined && ![4, 6].includes(ipVersion))) fail('badSettings');
    if ((dualStack || ipVersion === 6) && tunnelTransport === 'kcp') fail('kcpOnlyV4');
    const result = { mode, tunnelProtocol, tunnelTransport, tunnelSecurity };
    if (dualStack) {
        if (!inRange(returnDelaySec, 3, 300)) fail('badSettings');
        Object.assign(result, { dualStack: true, returnDelaySec });
    } else if (ipVersion === 6) result.ipVersion = 6;
    if (priority !== undefined && priority !== DEFAULT_PRIORITY) result.priority = priority;
    if (tunnelSecurity === 'tls') {
        const name = fields.tlsServerName?.trim();
        if (!tlsNameOK(name)) fail('badTlsName');
        result.tlsServerName = name;
    }
    if (tunnelSecurity === 'reality') {
        const realitySni = selectors(fields.realitySni);
        const realityPrivateKey = fields.realityPrivateKey?.trim();
        const realityPublicKey = fields.realityPublicKey?.trim();
        if (Boolean(realityPrivateKey) !== Boolean(realityPublicKey)) fail('realityKeyPair');
        if (realityPrivateKey) Object.assign(result, { realityPrivateKey, realityPublicKey });
        if (realitySni.length) result.realitySni = realitySni;
        for (const key of ['realityDest', 'realityFingerprint']) {
            const value = fields[key]?.trim();
            if (value) result[key] = value;
        }
    }
    if (tunnelTransport === 'kcp') {
        if (!KCP_HEADERS.includes(fields.kcpHeader)) fail('badKcp');
        result.kcpHeader = fields.kcpHeader;
        for (const [key, [min, max]] of Object.entries(KCP_NUMBERS)) {
            if (!inRange(fields[key], min, max)) fail('badKcp');
            result[key] = fields[key];
        }
    }
    return result;
}

export function buildChainDraft({ batchId, portalId, relayIds, gatewayIds, reserveRelayId, rows, index }) {
    const ids = [portalId, ...relayIds, ...gatewayIds];
    if (!isBatchId(batchId) || !gatewayIds.length || !ids.every(isObjectId)
        || new Set(ids.map(id => id.toLowerCase())).size !== ids.length || rows.length !== ids.length - 1) fail('badTopology');
    if (rows.length > 32) fail('tooManyLinks');
    if (reserveRelayId && (!canReserve(relayIds, gatewayIds, rows) || !isObjectId(reserveRelayId)
        || ids.some(id => id.toLowerCase() === reserveRelayId.toLowerCase()))) {
        fail(gatewayIds.length > 1 ? 'forkReserveUnsupported' : 'reserveUnsupported');
    }
    const occupied = knownChainSockets(index), listeners = new Map(), issues = [];
    const links = chainPairs(portalId, relayIds, gatewayIds).map(([portalNodeId, bridgeNodeId], i) => {
        const row = rows[i] ?? {};
        const issue = key => issues.push({ index: i, key });
        let stock;
        try { stock = stockFields(row); }
        catch (error) {
            if (!error.key) throw error;
            issue(error.key);
            return null;
        }
        const { tunnelPort } = row;
        const listener = chainListener(portalNodeId, bridgeNodeId, stock.mode);
        if (!inRange(tunnelPort, 1, 65535)) issue('badSettings');
        else {
            const socket = chainSocket(listener, stock.tunnelTransport, tunnelPort);
            if (occupied.has(socket)) issue('portConflict');
            if (!listeners.has(socket)) listeners.set(socket, []);
            listeners.get(socket).push(i);
        }
        if (index) {
            const needsV6 = stock.dualStack ? [portalNodeId, bridgeNodeId] : stock.ipVersion === 6 ? [listener] : [];
            if (needsV6.some(id => index.nodes.get(id)?.hasIpv6 !== true)) issue('ipv6Required');
        }
        const link = { ...stock, portalNodeId, bridgeNodeId, tunnelPort };
        const domains = selectors(row.domains), geoip = selectors(row.geoip);
        if (i > relayIds.length) {
            if (!domains.length && !geoip.length) issue('geoRequired');
            link.geoRouting = { enabled: true, domains, geoip };
        } else if (domains.length || geoip.length) issue('clearDefaultGeo');
        return link;
    });
    for (const matching of listeners.values()) {
        if (matching.length > 1) for (const i of matching) issues.push({ index: i, key: 'samePort' });
    }
    if (issues.length) fail(issues[0].key, issues);
    return { batchId, portalId, relayIds, gatewayIds, links, ...(reserveRelayId && { reserveRelayId }) };
}

export function newBatchId(crypto = window.crypto) {
    if (!crypto?.getRandomValues) return null;
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    const hex = [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function chainReceipt(data, body) {
    return data?.batchId === body.batchId && data.desiredSaved === true && !Object.hasOwn(data, 'error')
        && isObjectId(data.linkId) && Array.isArray(data.linkIds) && data.linkIds.length === body.links.length
        && data.linkIds.every(isObjectId) && new Set(data.linkIds.map(id => id.toLowerCase())).size === data.linkIds.length
        && data.linkIds[0] === data.linkId && (data.reserveRelayId ?? null) === (body.reserveRelayId ?? null);
}

// One attempt per submitted wizard. A lost or malformed write reply can only
// cause a read of this UUID, never another POST or cleanup of unknown rows.
export async function runChainDraft(client, body, preview, onRefused) {
    let receipt, direct = false;
    try { client.assertSession(); } catch (_) { return { status: 'notSaved' }; }
    try {
        receipt = await client.saveChainDraft(body, data => chainReceipt(data, body));
        client.assertSession();
        direct = chainReceipt(receipt, body);
    } catch (err) {
        if (err instanceof SessionChanged || err.csrfRejected) {
            // A session change after dispatch is ambiguous, even if this tab
            // can no longer read the result using the original client.
            return { status: err.csrfRejected ? 'notSaved' : 'saveUnknown' };
        }
        if (err instanceof RebuildRequestError) {
            const refusal = inputRefusal.get(err.body?.error?.code);
            if (refusal?.[0] === err.status && !Object.hasOwn(err.body, 'desiredSaved')) {
                return { status: 'inputRefused', reason: refusal[1] };
            }
            onRefused?.(err);
        }
    }
    if (!direct) {
        try {
            receipt = await client.getChainDraft(body.batchId);
            client.assertSession();
        } catch (_) { return { status: 'saveUnknown' }; }
        if (!chainReceipt(receipt, body)) return { status: 'saveUnknown' };
    }
    let result;
    // Readback can confirm the save, but cannot authorize a compensating
    // write after a lost POST reply. Do not promise cleanup in that Preview.
    try { result = await preview(receipt.linkId, direct); }
    catch (_) { return { status: 'applyUnknown', receipt }; }
    if (result === 'applied' || result === 'applyUnknown') return { status: result, receipt };
    if (result !== 'cancelled' || !direct) return { status: 'retained', receipt };
    try {
        client.assertSession();
        const reply = await client.deleteChainDraft(body.batchId);
        client.assertSession();
        if (reply?.batchId === body.batchId && reply.deleted === true && !Object.hasOwn(reply, 'error')) return { status: 'cancelled' };
    } catch (_) { /* Never repeat a cancellation or assume it happened. */ }
    return { status: 'cancelUnknown', receipt };
}
