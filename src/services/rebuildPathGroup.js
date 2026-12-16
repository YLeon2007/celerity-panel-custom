'use strict';

const { isIPv4 } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { normalizeIpv6Input } = require('../utils/netAddress');

const RETURN_DELAY = Object.freeze({ min: 3, max: 300, default: 10 });
const validReturnDelay = value => Number.isInteger(value) && value >= RETURN_DELAY.min && value <= RETURN_DELAY.max;
const idPattern = /^[a-f0-9]{24}$/;
const pathFields = Object.freeze(['dualStack', 'returnDelaySec', 'pathGroup']);
const groupError = 'REBUILD_PATH_GROUP_INVALID';
const fail = code => Object.assign(new Error(code), { code });

function pathGroupFor(link) {
    if (link?.dualStack !== true) return undefined;
    const groupId = String(link._id), sourceNodeId = String(link.portalNode), gatewayNodeId = String(link.bridgeNode);
    if (![groupId, sourceNodeId, gatewayNodeId].every(value => idPattern.test(value)) || sourceNodeId === gatewayNodeId) {
        throw fail(groupError);
    }
    return {
        version: 1, groupId, sourceNodeId, gatewayNodeId,
        paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, priority, hops: [{ linkId: groupId, family }] })),
    };
}

// 1.6.60 admits two paths of the same edge. The nested schema can represent
// ordered hops without changing the format when alternate routes are added.
function matchesPathGroup(link, actual) {
    let expected;
    try { expected = pathGroupFor(link); } catch (_) { return false; }
    if (!expected || !actual || !['version', 'groupId', 'sourceNodeId', 'gatewayNodeId'].every(key => actual[key] === expected[key])
        || !Array.isArray(actual.paths) || actual.paths.length !== expected.paths.length) return false;
    return expected.paths.every((path, index) => {
        const other = actual.paths[index];
        return other?.pathId === path.pathId && other.priority === path.priority && other.hops?.length === 1
            && other.hops[0]?.linkId === path.hops[0].linkId && other.hops[0]?.family === path.hops[0].family;
    });
}

function setDraftPathGroup(link, body) {
    const changesMode = Object.hasOwn(body, 'dualStack');
    const changesDelay = Object.hasOwn(body, 'returnDelaySec');
    if (Object.hasOwn(body, 'pathGroup') || (changesMode && typeof body.dualStack !== 'boolean')
        || (changesDelay && !validReturnDelay(body.returnDelaySec))) throw fail('REBUILD_INVALID_REQUEST');
    const enabled = changesMode ? body.dualStack : link.dualStack === true;
    if (!enabled) {
        if (changesDelay && body.dualStack !== false) throw fail('REBUILD_INVALID_REQUEST');
        if (changesMode) for (const key of pathFields) if (link[key] !== undefined) link.set(key, undefined);
        return;
    }
    if (!changesMode && !changesDelay) return;
    link.dualStack = true;
    link.returnDelaySec = changesDelay ? body.returnDelaySec : link.returnDelaySec ?? RETURN_DELAY.default;
    if (!matchesPathGroup(link, link.pathGroup)) link.pathGroup = pathGroupFor(link);
}

function hasSettledSingleHopPathGroup(link) {
    if (!validReturnDelay(link?.returnDelaySec) || !matchesPathGroup(link, link.pathGroup)) return false;
    const wanted = pathGroupFor(link);
    const desired = link.pathGroup?.toObject?.() ?? link.pathGroup;
    const applied = link.rebuildAppliedPathGroup?.toObject?.() ?? link.rebuildAppliedPathGroup;
    return equal(desired, wanted) && equal(applied, { ...wanted, returnDelaySec: link.returnDelaySec });
}

function assertDualStackDraft(link, ...endpoints) {
    if (!validReturnDelay(link.returnDelaySec) || !matchesPathGroup(link, link.pathGroup)) throw fail(groupError);
    if (link.tunnelTransport === 'kcp') throw fail('REBUILD_IPV6_TRANSPORT_UNSUPPORTED');
    if (endpoints.some(node => !isIPv4(node?.ip))) throw fail(groupError);
    if (endpoints.some(node => !normalizeIpv6Input(node?.ipv6).value)) throw fail('REBUILD_IPV6_ADDRESS_REQUIRED');
}

module.exports = { RETURN_DELAY, validReturnDelay, pathFields, pathGroupFor, matchesPathGroup, hasSettledSingleHopPathGroup,
    setDraftPathGroup, assertDualStackDraft };
