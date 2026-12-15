'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { composeRebuildProfiles, ingressTag, egressTag, REBUILD_POLICY_RULE_PREFIX } =
    require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { keyEnvelopeField, linkSnapshot, linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { createAppliedLinkScopeSnapshot, UNPROVED } = require('./rebuildShortLinkScope');
const { planRelayReserveTopology } = require('./rebuildRelayReserveTopology');

const VERSION = 'rebuild-relay-reserve-scope-v1';
const desiredField = 'rebuildRelayReserve';
const appliedField = 'rebuildAppliedRelayReserve';
const ownerField = 'rebuildRelayReserveFor';
const profileNames = ['main', 'bridge'];
const confirmedStatuses = new Set(['deployed', 'online', 'offline']);
const need = condition => { if (!condition) throw new Error(UNPROVED); };
const refusal = () => Object.assign(new Error(UNPROVED), { code: UNPROVED });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fingerprint = row => digest(linkSnapshotBytes(row));
const json = value => JSON.stringify(value);
const sha = config => digest(json(config));
const slot = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const id = value => {
    const normalized = normalizeRebuildExitNodeId(value);
    need(normalized);
    return normalized;
};
const rowId = row => id(row._id);

function inventory(rows) {
    need(Array.isArray(rows) && rows.length > 0 && rows.length <= 128);
    const indexed = new Map(rows.map(row => [rowId(row), row]));
    need(indexed.size === rows.length);
    return indexed;
}

function stockGraphs({ nodes, links, linkId }) {
    const cards = inventory(nodes), edges = inventory(links);
    const anchor = edges.get(linkId);
    need(anchor?.rebuildDesiredEdited === true && anchor.status === 'pending' && anchor[ownerField] === undefined);
    const adding = anchor[appliedField] == null && anchor[desiredField] != null;
    const removing = anchor[appliedField] != null && anchor[desiredField] == null;
    need(adding || removing);

    // Work from one complete raw inventory. A selected clear is represented
    // by physically omitting the owned pair on the desired side only.
    const withBranch = links.map(row => row === anchor
        ? { ...row, [desiredField]: row[adding ? desiredField : appliedField] }
        : row);
    for (const row of withBranch) {
        need(row.active === true && (row.rebuildDelete == null || row.rebuildDelete === false) && row.lifecycle == null &&
            row.source === undefined && row.target === undefined && cards.has(id(row.portalNode)) && cards.has(id(row.bridgeNode)));
        if (rowId(row) !== linkId) need(row[desiredField] === undefined && row[appliedField] == null &&
            (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
    }
    const attached = compileRebuildGraph({ nodes, links: withBranch, refuseAmbiguousDefault: true });
    const topology = planRelayReserveTopology(attached).get(linkId);
    need(topology);
    const { portalId, reserveRelayId, reserveIngress, reserveExit, primaryRelayId, primaryExit } = topology;
    const ownedLinkIds = [reserveIngress.id, reserveExit.id];
    for (const [key, row] of edges) {
        if (adding && ownedLinkIds.includes(key)) {
            need(row.status === 'pending' && row.rebuildApplied === null && row.rebuildApplyEpoch == null &&
                row.rebuildAppliedMainSha256 == null && row.rebuildKcpApplied == null);
        } else if (row !== anchor) need(confirmedStatuses.has(row.status));
    }
    const withoutBranch = links.filter(row => !ownedLinkIds.includes(rowId(row))).map(row => {
        if (row !== anchor) return row;
        const projected = { ...row };
        delete projected[desiredField];
        return projected;
    });
    const detached = compileRebuildGraph({ nodes, links: withoutBranch, refuseAmbiguousDefault: true });
    const reserve = detached.byNodeId.get(reserveRelayId);
    need(!reserve.incoming.length && !reserve.outgoing.length);
    for (const graph of [attached, detached]) {
        need(graph.byNodeId.get(portalId).defaultLink?.id === linkId &&
            graph.byNodeId.get(primaryRelayId).defaultLink?.id === primaryExit.id);
    }
    return { topology, ownedLinkIds, adding, withBranch, withoutBranch };
}

function opening(input) {
    const shape = stockGraphs(input);
    const snapshotNodes = shape.adding ? input.nodes.filter(row => rowId(row) !== shape.topology.reserveRelayId) : input.nodes;
    const beforeLinks = shape.adding ? shape.withoutBranch : shape.withBranch;
    const snapshotLinks = beforeLinks.map(row => rowId(row) === input.linkId
        ? { ...row, status: 'deployed', rebuildDesiredEdited: false } : row);
    return { ...shape, snapshotNodes, snapshotLinks };
}

// Use these inputs for the stock snapshot store read under the full fence.
// In particular, neither a new row with a smaller ID nor the idle card may
// select the pre-add snapshot. Any live idle read then targets only reserveId.
function relayReserveOpening(input) {
    try {
        const { snapshotNodes, snapshotLinks, topology: { reserveRelayId }, adding } = opening(input);
        return { snapshotNodes, snapshotLinks, reserveId: reserveRelayId, needsIdlePins: adding };
    } catch { throw refusal(); }
}

function preparedProfiles({ nodes, links, composition }, { withBranch, withoutBranch }) {
    const prepared = inventory(composition.links);
    need(prepared.size === links.length && equal(composition.nodes, nodes));
    if (composition.affectedNodeIds !== undefined) {
        need(equal([...composition.affectedNodeIds].sort(), nodes.map(rowId).sort()));
    }
    for (const raw of links) {
        const { [keyEnvelopeField]: envelope, rebuildApplied, rebuildAppliedExit, classicLifecycleGrant, ...working } = linkSnapshot(raw);
        const row = prepared.get(rowId(raw));
        need(row && equal(working, linkSnapshot(row)) && (row.rebuildApplied === null) === (rebuildApplied === null));
    }
    const project = rows => rows.map(raw => {
        const row = prepared.get(rowId(raw));
        const copy = { ...row };
        if (raw[desiredField] === undefined) delete copy[desiredField];
        else copy[desiredField] = raw[desiredField];
        for (const field of ['_rebuildVless', 'rebuildApplied']) {
            if (Object.hasOwn(row, field)) Object.defineProperty(copy, field, { value: row[field] });
        }
        return copy;
    });
    return { attached: { ...composition, links: project(withBranch) }, detached: { ...composition, links: project(withoutBranch) } };
}

function profileIndex(rows, nodes) {
    const indexed = new Map(rows.map(row => [slot(row), row.config]));
    need(rows.length === nodes.length * profileNames.length && indexed.size === rows.length &&
        nodes.every(node => profileNames.every(profile => indexed.has(`${rowId(node)}:${profile}`))));
    return indexed;
}

function exactComposition(indexed, supplied, nodes) {
    if (supplied === undefined) return;
    const other = profileIndex(supplied, nodes);
    for (const [key, config] of indexed) need(json(config) === json(other.get(key)));
}

function removeOne(rows, key, value) {
    const result = rows.filter(row => row[key] !== value);
    need(result.length === rows.length - 1);
    return result;
}

// Strip only artifacts of the two reverse edges from the attached image and
// require the full ordered JSON to equal the detached image. The stock
// composer supplies the artifact content and proves port/tag collisions.
function proveWireDelta(attached, detached, { portalId, reserveRelayId, gatewayId, reserveIngress, reserveExit }) {
    const portal = `${portalId}:main`, relay = `${reserveRelayId}:main`, gateway = `${gatewayId}:bridge`;
    const conn = edge => `rebuild-rp-conn-${edge.id.slice(-8)}`;
    const dial = edge => `rebuild-rp-dial-${edge.id.slice(-8)}`;
    for (const [key, image] of attached) {
        const projected = structuredClone(image);
        if (key === portal) projected.inbounds = removeOne(projected.inbounds, 'tag', conn(reserveIngress));
        if (key === relay) {
            projected.inbounds = removeOne(projected.inbounds, 'tag', conn(reserveExit));
            projected.outbounds = removeOne(projected.outbounds, 'tag', dial(reserveIngress));
            const tag = `${REBUILD_POLICY_RULE_PREFIX}default`;
            const idle = detached.get(key);
            const idleDefault = idle.routing.rules.find(rule => rule.ruleTag === tag);
            // Stock renders a dormant subscriber inbound even on an idle
            // relay. Its default may transition from block only while the
            // inbound cannot serve clients or fall through to another owner.
            need(idle.inbounds.filter(row => row.tag !== 'API_INBOUND').length === 1);
            const subscriber = idle.inbounds.find(row => row.tag !== 'API_INBOUND');
            need(subscriber.protocol === 'vless' && equal(subscriber.settings?.clients, []) &&
                (subscriber.settings.fallbacks === undefined || equal(subscriber.settings.fallbacks, [])));
            need(equal(idleDefault, { type: 'field', ruleTag: tag, inboundTag: [subscriber.tag], outboundTag: 'block' }));
            need(equal(projected.routing.rules.find(rule => rule.ruleTag === tag), {
                ...idleDefault, inboundTag: [subscriber.tag, ingressTag(reserveIngress)], outboundTag: egressTag(reserveExit),
            }));
            projected.routing.rules = projected.routing.rules.map(rule => rule.ruleTag === tag ? idleDefault : rule);
        }
        if (key === gateway) {
            projected.outbounds = removeOne(projected.outbounds, 'tag', dial(reserveExit));
            const tag = ingressTag(reserveExit);
            need(projected.routing.rules.length === 2);
            for (const rule of projected.routing.rules) {
                need(rule.inboundTag.filter(value => value === tag).length === 1);
                rule.inboundTag = rule.inboundTag.filter(value => value !== tag);
            }
        }
        need(json(projected) === json(detached.get(key)));
    }
    return [gateway, relay, portal];
}

function independentIdlePins(input, adding, reserveId) {
    if (!adding) {
        need(input === undefined);
        return [];
    }
    need(Array.isArray(input) && input.length === 2);
    return profileNames.map(profile => {
        const pin = input.find(row => row.nodeId === reserveId && row.profile === profile);
        need(pin && typeof pin.sha256 === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(pin.sha256) &&
            Array.isArray(pin.generation) && pin.generation.length === 3 &&
            [...pin.generation].every(part => typeof part === 'string' && /^\d{1,24}(?![\s\S])/.test(part)));
        return Object.freeze({ nodeId: reserveId, profile, sha256: pin.sha256, generation: Object.freeze([...pin.generation]) });
    });
}

// Pure proof. The caller owns the complete DB/lock inventory and supplies
// both idle pins from independent, identity-bound observations. This plans
// stock physical artifacts with the primary default pinned in both graphs.
function planRelayReserveScope(input) {
    try {
        const { nodes, links, linkId, snapshot } = input;
        const shape = opening(input);
        const { snapshotNodes, snapshotLinks, adding, topology, ownedLinkIds } = shape;
        const { reserveRelayId } = topology;
        const { attached, detached } = preparedProfiles(input, shape);
        const identities = nodes.map(node => {
            const { machineId, sshHostKeySha256 } = mainCardIdentity(node);
            need(machineId && sshHostKeySha256 && typeof node.ip === 'string' && node.ip.trim() === node.ip && node.ip);
            return [rowId(node), machineId, node.ip.toLowerCase().replace(/\.$/, '')];
        });
        need(new Set(identities.map(row => row[1])).size === nodes.length && new Set(identities.map(row => row[2])).size === nodes.length);
        need(!attached.followRelayStates?.some(state => id(state.node) === reserveRelayId));
        const attachedProfiles = composeRebuildProfiles(attached), detachedProfiles = composeRebuildProfiles(detached);
        const old = adding ? detachedProfiles : attachedProfiles;
        const oldIndex = profileIndex(old, nodes), newIndex = profileIndex(adding ? attachedProfiles : detachedProfiles, nodes);
        exactComposition(oldIndex, input.before, nodes);
        exactComposition(newIndex, input.after, nodes);
        const addOrder = proveWireDelta(profileIndex(attachedProfiles, nodes), profileIndex(detachedProfiles, nodes), topology);

        // Recompute the existing v2 snapshot using its complete observed pins
        // and fresh, byte-matching candidates. This retains the checked DIRECT
        // Install newline exception and verifies stock business evidence too.
        const inSnapshot = row => !adding || row.nodeId !== reserveRelayId;
        const previous = adding ? detached : attached;
        const predecessor = createAppliedLinkScopeSnapshot({ nodes: snapshotNodes, links: snapshotLinks, observed: snapshot.profiles,
            composition: { ...previous, nodes: snapshotNodes, affectedNodeIds: snapshotNodes.map(rowId) }, candidates: old.filter(inSnapshot) });
        need(equal(predecessor, snapshot));
        const idlePins = independentIdlePins(input.idlePins, adding, reserveRelayId);
        const profiles = [...snapshot.profiles, ...idlePins].sort((a, b) => slot(a).localeCompare(slot(b))).map(pin => {
            const key = slot(pin), a = oldIndex.get(key), b = newIndex.get(key);
            const afterSha256 = json(a) === json(b) ? pin.sha256 : sha(b);
            need(digest(json(a) + (pin.installBaseMainSha256 === undefined ? '' : '\n')) === pin.sha256);
            need((afterSha256 !== pin.sha256) === addOrder.includes(key));
            if (pin.installBaseMainSha256 !== undefined) need(afterSha256 === pin.sha256);
            return Object.freeze({ nodeId: pin.nodeId, profile: pin.profile, beforeSha256: pin.sha256, afterSha256 });
        });
        const changedProfiles = profiles.filter(row => row.beforeSha256 !== row.afterSha256);
        const changed = new Map(changedProfiles.map(row => [slot(row), row]));
        const startup = (adding ? addOrder : addOrder.slice().reverse()).map(key => changed.get(key));
        const rollback = startup.slice().reverse().map(({ nodeId, profile, beforeSha256, afterSha256 }) =>
            Object.freeze({ nodeId, profile, beforeSha256: afterSha256, afterSha256: beforeSha256 }));
        const direction = adding ? 'add' : 'remove';
        const business = links.map(row => [rowId(row), fingerprint(row), row.rebuildDesiredEdited === true]).sort();
        const cards = nodes.map(row => [rowId(row), fingerprint(row)]).sort();
        const binding = fingerprint({ version: VERSION, direction, linkId, snapshot, idlePins, business, cards, profiles, startup });
        const plan = { direction, linkId, snapshotId: snapshot._id, binding, ownedLinkIds: Object.freeze(ownedLinkIds),
            nodeIds: Object.freeze(changedProfiles.map(row => row.nodeId).sort()), idlePins: Object.freeze(idlePins),
            profiles: Object.freeze(profiles), changedProfiles: Object.freeze(changedProfiles),
            startup: Object.freeze(startup), rollback: Object.freeze(rollback) };
        // Keep credential-bearing expected bytes out of the serializable plan.
        // Activation must independently read and match its live preimage.
        Object.defineProperty(plan, 'changedProfileBytes', { value(nodeId, profile) {
            const key = slot({ nodeId, profile });
            if (!changed.has(key)) throw refusal();
            return { before: Buffer.from(json(oldIndex.get(key))), after: Buffer.from(json(newIndex.get(key))) };
        } });
        return Object.freeze(plan);
    } catch { throw refusal(); }
}

module.exports = { relayReserveOpening, planRelayReserveScope };
