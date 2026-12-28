'use strict';

const { isDeepStrictEqual } = require('node:util');
const { performance } = require('node:perf_hooks');
const { ObjectId } = require('mongoose').mongo;
const { appliedLink } = require('./rebuildAppliedLink');
const { hasSettledSingleHopPathGroup } = require('./rebuildPathGroup');

const idPattern = /^[0-9a-f]{24}(?![\s\S])/;
const operationPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/;
const ownerPattern = /^[0-9a-f]{64}(?![\s\S])/;
const epochPattern = /^[0-9a-f]{32}(?![\s\S])/;
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const isChainOperationId = value => matches(operationPattern, value);
const objectId = value => value instanceof ObjectId;
const maxLinks = 32;

function settled(ordered, apply) {
    const nodes = new Set([String(ordered[0].portalNode)]);
    const mainPins = new Map();
    let nextSource = ordered[0].portalNode, defaultSource, hasGeo = false;
    for (const row of ordered) {
        const expected = appliedLink(row);
        const source = String(row.portalNode), target = String(row.bridgeNode);
        if (!objectId(row.portalNode) || !objectId(row.bridgeNode) || nodes.has(target) || row.active !== true ||
            (row.rebuildDelete != null && row.rebuildDelete !== false) || row.lifecycle != null || row.rebuildDesiredEdited != null ||
            !['deployed', 'online', 'offline'].includes(row.status) || !(row.updatedAt instanceof Date) ||
            !(+row.updatedAt > apply.startedAt && +row.updatedAt < apply.confirmedAt) ||
            !['reverse', 'forward'].includes(expected.mode) || !['vless', 'vmess'].includes(expected.protocol) ||
            !Number.isInteger(expected.port) || expected.port < 1 || expected.port > 65535 ||
            typeof expected.uuid !== 'string' || !expected.uuid || !isDeepStrictEqual(row.rebuildApplied, expected) ||
            !matches(epochPattern, row.rebuildApplyEpoch) || !matches(ownerPattern, row.rebuildAppliedMainSha256)) return null;
        if (mainPins.has(source) && mainPins.get(source) !== row.rebuildAppliedMainSha256) return null;
        if (row.dualStack === true ? !hasSettledSingleHopPathGroup(row) : row.rebuildAppliedPathGroup !== undefined) return null;
        if (row.tunnelTransport === 'kcp') {
            const { kcpApplyFingerprint } = require('./rebuildReverseLinkHealth');
            if (row.rebuildKcpApplied !== kcpApplyFingerprint(row, row.rebuildApplyEpoch)) return null;
        } else if (row.rebuildKcpApplied !== undefined) return null;
        mainPins.set(source, row.rebuildAppliedMainSha256);
        nodes.add(target);
        if (row.geoRouting?.enabled === true) {
            if (source !== defaultSource || !['domains', 'geoip'].some(key => Array.isArray(row.geoRouting[key]) && row.geoRouting[key].length)) return null;
            hasGeo = true;
        } else {
            if (hasGeo || source !== String(nextSource) || ![undefined, false].includes(row.geoRouting?.enabled)) return null;
            defaultSource = source;
            nextSource = row.bridgeNode;
        }
    }
    if (nodes.size !== apply.nodeIds.length || !apply.nodeIds.every(nodeId => nodes.has(nodeId))) return null;
    return { hasGeo };
}

// This is a panel-only advisory, not a new subscription reader. The Apply
// witness is supplied by the existing authenticated writer route, never by
// the caller. 'settled' means the exact saved members were observed settled;
// their epochs are not IDs of the original HTTP operation. A strict
// in-window update rejects an older no-op, a later settlement and ambiguous
// boundary timestamps; this is panel settlement, not live runtime attestation.
async function readChainSubscriptionCheck({ Link, owner, batchId, operationId, apply }) {
    const result = { batchId, operationId, applied: 'unverified',
        traffic: { main: 'unverified', geo: 'unverified' }, subscription: 'unverified' };
    if (!isChainOperationId(batchId) || !isChainOperationId(operationId) || !matches(ownerPattern, owner) ||
        !matches(idPattern, apply?.linkId) || !Array.isArray(apply.nodeIds) || apply.nodeIds.length < 2 ||
        apply.nodeIds.length > maxLinks + 1 || !apply.nodeIds.every(id => matches(idPattern, id)) ||
        new Set(apply.nodeIds).size !== apply.nodeIds.length || !Number.isSafeInteger(apply.startedAt) ||
        !Number.isSafeInteger(apply.confirmedAt) || apply.startedAt >= apply.confirmedAt) return result;
    const deadline = performance.now() + 5000;
    const readOptions = () => {
        const remaining = Math.floor(deadline - performance.now());
        if (remaining < 1) throw Error('Chain check deadline');
        return { readPreference: 'primary', readConcern: { level: 'majority' }, maxTimeMS: remaining, timeoutMS: remaining };
    };
    try {
        const batches = Link.db.db.collection('c3_rebuild_chain_drafts');
        const row = await batches.findOne({ _id: batchId, owner, state: 'saved' }, {
            ...readOptions(), collation: { locale: 'simple' },
            projection: { _id: 1, owner: 1, version: 1, state: 1, admittedApply: 1, 'members._id': 1 },
        });
        if (row?._id !== batchId || row.owner !== owner || row.state !== 'saved' || row.version !== 1 || row.admittedApply !== true ||
            !Array.isArray(row.members) || row.members.length !== apply.nodeIds.length - 1 ||
            !row.members.every(m => objectId(m?._id))) return result;
        const ids = row.members.map(m => m._id), keys = ids.map(String);
        if (keys[0] !== apply.linkId || new Set(keys).size !== keys.length) return result;
        const rows = await Link.collection.find({ _id: { $in: ids } }, {
            ...readOptions(), limit: ids.length + 1,
            projection: Object.fromEntries(('_id portalNode bridgeNode active status updatedAt mode tunnelPort tunnelUuid tunnelProtocol '
                + 'geoRouting.enabled geoRouting.domains geoRouting.geoip rebuildApplied rebuildApplyEpoch '
                + 'rebuildAppliedMainSha256 rebuildDesiredEdited rebuildDelete lifecycle dualStack pathGroup returnDelaySec '
                + 'rebuildAppliedPathGroup tunnelTransport tunnelSecurity tunnelEncryption rebuildTlsServerName kcpHeader kcpMtu '
                + 'kcpTti kcpUplinkCapacity kcpDownlinkCapacity rebuildKcpApplied').split(' ').map(key => [key, 1])),
        }).toArray();
        if (performance.now() >= deadline || rows.length !== ids.length || !rows.every(r => objectId(r?._id))) return result;
        const byId = new Map(rows.map(r => [String(r._id), r]));
        if (!keys.every(key => byId.has(key))) return result;
        const chain = settled(keys.map(key => byId.get(key)), apply);
        if (!chain) return result;
        result.applied = 'settled';
        if (!chain.hasGeo) result.traffic.geo = 'not-applicable';
        // Exact stock-output evidence and a consented existing subscriber are
        // not available in this path. Don't call the token/telemetry/cache or
        // runtime probe paths, and don't substitute desired/receipt data.
        return result;
    } catch {
        return result;
    }
}

module.exports = { isChainOperationId, readChainSubscriptionCheck };
