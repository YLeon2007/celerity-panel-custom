'use strict';

const { exitResolver } = require('./rebuildTopologyCompiler');

const id = /^[a-f0-9]{24}(?![\s\S])/;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\s\S])/i;
const fail = suffix => Object.assign(new Error(`REBUILD_L2TP_ACCOUNTS_EXIT_${suffix}`), {
    code: `REBUILD_L2TP_ACCOUNTS_EXIT_${suffix}`,
});

function normalizeAccountExit(exit) {
    if (exit === null) return null;
    if (!exit || typeof exit !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(exit))
        || Reflect.ownKeys(exit).length !== 2) throw fail('INVALID');
    const nodeId = Object.getOwnPropertyDescriptor(exit, 'nodeId')?.value;
    const relayGeo = Object.getOwnPropertyDescriptor(exit, 'relayGeo')?.value;
    if (typeof nodeId !== 'string' || !id.test(nodeId) || typeof relayGeo !== 'boolean') throw fail('INVALID');
    return { nodeId, relayGeo };
}

const eligible = (entry, role) => entry?.role === role && entry.node?.active === true
    && entry.node.type === 'xray' && !entry.node.useCustomConfig;

// Same directed path and terminal-policy contract as the portal pin. Physical
// dial direction is irrelevant; geo-only legs cannot be intermediate hops.
function resolveAccountExit(compiled, relayId, exit, { chainApply = false } = {}) {
    const selector = normalizeAccountExit(exit);
    if (selector === null) return null;
    const { byNodeId, byLinkId, nodeIds } = compiled ?? {};
    if (!(byNodeId instanceof Map) || !(byLinkId instanceof Map) || !Array.isArray(nodeIds)) throw fail('GRAPH_INVALID');
    if (!eligible(byNodeId.get(relayId), 'relay') || !eligible(byNodeId.get(selector.nodeId), 'bridge')) throw fail('UNREACHABLE');
    let path;
    try { path = exitResolver(byNodeId, nodeIds)(relayId, selector.nodeId); }
    catch (error) { throw fail(error?.code === 'REBUILD_PORTAL_EXIT_AMBIGUOUS' ? 'AMBIGUOUS' : 'GRAPH_INVALID'); }
    if (!path || path.some(edge => !eligible(byNodeId.get(edge.source), 'relay'))) throw fail('UNREACHABLE');
    if (path.length > 1 && chainApply !== true) throw fail('CHAIN_DISABLED');
    const defaultLink = path.at(-1);
    const geoLinks = selector.relayGeo ? byNodeId.get(defaultLink.source).geoLinks : [];
    for (const edge of geoLinks) {
        const target = byNodeId.get(edge.target);
        if (!eligible(target, 'relay') && !eligible(target, 'bridge')) throw fail('UNREACHABLE');
        if (target.role === 'relay' && target.hasExit) throw fail(chainApply === true ? 'UNSUPPORTED' : 'CHAIN_DISABLED');
    }
    // Match the scoped-transit builder's stock-suffix rule. A differing
    // suffix needs a separate TCP channel derived from the physical UUID.
    let next = defaultLink, geo = geoLinks;
    for (let i = path.length - 2; i >= 0; i--) {
        const base = path[i], downstream = byNodeId.get(base.target);
        const stock = next !== null && downstream.defaultLink === next && downstream.geoLinks.length === geo.length
            && downstream.geoLinks.every((edge, index) => edge === geo[index]);
        if (!stock && ((base.link.tunnelTransport ?? 'tcp') !== 'tcp'
            || typeof base.link.tunnelUuid !== 'string' || !uuid.test(base.link.tunnelUuid))) throw fail('UNSUPPORTED');
        next = stock ? base : null;
        geo = [];
    }
    for (const { link } of [...path, ...geoLinks]) {
        if (!Number.isInteger(link.tunnelPort) || link.tunnelPort < 1 || link.tunnelPort > 65535
            || typeof link.tunnelUuid !== 'string' || !/^\S+$/.test(link.tunnelUuid)) throw fail('GRAPH_INVALID');
    }
    return { path, defaultLink, geoLinks };
}

module.exports = { normalizeAccountExit, resolveAccountExit };
