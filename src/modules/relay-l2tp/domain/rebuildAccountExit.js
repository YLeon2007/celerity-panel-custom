'use strict';

const { exitResolver } = require('./rebuildTopologyCompiler');

const id = /^[a-f0-9]{24}(?![\s\S])/;
const GEO_CHAIN_UNSUPPORTED = 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED';
const PLAIN_CHAIN_UNVERIFIED = 'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED';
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

function assertAccountExitPath(path, relayGeo, chainApply) {
    if (path.length === 1) return;
    // routeOnly sniffing does not carry SNI to a downstream reverse ingress.
    const code = relayGeo ? GEO_CHAIN_UNSUPPORTED : PLAIN_CHAIN_UNVERIFIED;
    if (!relayGeo && chainApply !== true) throw fail('CHAIN_DISABLED');
    // No qualified plain path on the prepared chain. Do not generate an
    // account-only transit channel to bypass the existing downstream policy.
    throw Object.assign(new Error(code), { code });
}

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
    assertAccountExitPath(path, selector.relayGeo, chainApply);
    const defaultLink = path.at(-1);
    const geoLinks = selector.relayGeo ? byNodeId.get(defaultLink.source).geoLinks : [];
    for (const edge of geoLinks) {
        const target = byNodeId.get(edge.target);
        if (!eligible(target, 'relay') && !eligible(target, 'bridge')) throw fail('UNREACHABLE');
        if (target.role === 'relay' && target.hasExit) throw fail(chainApply === true ? 'UNSUPPORTED' : 'CHAIN_DISABLED');
    }

    for (const { link } of [...path, ...geoLinks]) {
        if (!Number.isInteger(link.tunnelPort) || link.tunnelPort < 1 || link.tunnelPort > 65535
            || typeof link.tunnelUuid !== 'string' || !/^\S+$/.test(link.tunnelUuid)) throw fail('GRAPH_INVALID');
    }
    return { path, defaultLink, geoLinks };
}

const reasons = new Map([
    [GEO_CHAIN_UNSUPPORTED, 'accountExitGeoChainUnsupported'],
    [PLAIN_CHAIN_UNVERIFIED, 'accountExitPlainChainUnverified'],
    ['REBUILD_L2TP_ACCOUNTS_EXIT_CHAIN_DISABLED', 'accountExitUnavailable'],
    ['REBUILD_L2TP_ACCOUNTS_EXIT_UNSUPPORTED', 'accountExitUnavailable'],
]);
const accountExitReason = code => reasons.get(code);

// Enumerate bridge choices with the same resolver used by the writer.
// Only names, IDs, the variant, and an allowlisted reason cross this boundary.
function accountExitChoices(graph, relayId, options) {
    const choices = [];
    for (const entry of graph.byNodeId.values()) {
        if (!eligible(entry, 'bridge')) continue;
        const name = typeof entry.node.name === 'string' && entry.node.name.trim() ? entry.node.name : entry.id;
        for (const relayGeo of [false, true]) {
            const exit = { nodeId: entry.id, relayGeo };
            try { resolveAccountExit(graph, relayId, exit, options); choices.push({ ...exit, name, reason: null }); }
            catch (error) {
                const reason = accountExitReason(error?.code);
                if (reason) choices.push({ ...exit, name, reason });
            }
        }
    }
    return choices.sort((a, b) => a.name.localeCompare(b.name) || a.nodeId.localeCompare(b.nodeId));
}

module.exports = { normalizeAccountExit, resolveAccountExit, assertAccountExitPath, accountExitChoices, accountExitReason,
    GEO_CHAIN_UNSUPPORTED, PLAIN_CHAIN_UNVERIFIED };
