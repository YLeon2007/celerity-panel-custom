'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { composeRebuildProfiles, ingressTag, egressTag, REBUILD_POLICY_RULE_PREFIX } =
    require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { keyEnvelopeField, linkSnapshot, linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { withoutNodeTelemetry } = require('./rebuildMainPublicationEvidence');
const { createAppliedLinkScopeSnapshot, snapshotProfileEvidence, UNPROVED } = require('./rebuildShortLinkScope');
const { hasPinnedPrimaryPath } = require('./rebuildRelayReserveTopology');
const { controllerConfigs, familyTag } = require('./rebuildPathProfiles');
const { groupReceipt } = require('./rebuildPathCutover');
const { composeSimpleForkReserveProfiles } = require('./rebuildSimpleForkReserveProfiles');
const { projectSimpleForkDirectPair } = require('./rebuildRelayDirect');
const { field: accountMapField } = require('./rebuildAccountApply');

const VERSION = 'rebuild-relay-reserve-scope-v1';
const desiredField = 'rebuildRelayReserve';
const appliedField = 'rebuildAppliedRelayReserve';
const ownerField = 'rebuildRelayReserveFor';
const probeField = 'rebuildRelayPrimaryProbe';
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
const pinHash = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);

// This is only a storage-shape gate. The bound transport must still prove
// the original settled DIRECT owner, profile bytes and live network.
function isSimpleForkDirectState(row) {
    return row?.status === 'installed' && row.desiredState === 'installed' && row.routingMode === 'follow-relay' &&
        row.routingVersion === 1 && row.routeGroup == null && (row.activePathKey == null || row.activePathKey === '') &&
        (row.operationId == null || row.operationId === '') && !Object.hasOwn(row, accountMapField) &&
        Number.isSafeInteger(row.secretRevision) && row.secretRevision > 0 &&
        row.installedAt instanceof Date && Number.isFinite(row.installedAt.getTime()) &&
        [row.backupId, row.rebuildMachineId].every(value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value)) &&
        typeof row.rebuildInstallToken === 'string' &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(row.rebuildInstallToken);
}

function inventory(rows) {
    need(Array.isArray(rows) && rows.length > 0 && rows.length <= 128);
    const indexed = new Map(rows.map(row => [rowId(row), row]));
    need(indexed.size === rows.length);
    return indexed;
}

function stockSibling(graph, topology) {
    const { anchor, primaryExit, reserveIngress, reserveExit, portalId, primaryRelayId, reserveRelayId, gatewayId } = topology;
    const selected = new Set([anchor, primaryExit, reserveIngress, reserveExit]);
    const other = [...graph.byLinkId.values()].filter(edge => !selected.has(edge));
    const attached = reserveRelayId !== undefined;
    if (!other.length) {
        need(graph.byNodeId.size === (attached ? 4 : 3));
        return;
    }
    // One ordinary two-hop sibling rooted at P with distinct downstream hosts.
    need(primaryExit.link.dualStack === true && other.length === 2 && graph.byNodeId.size === (attached ? 6 : 5));
    const ingress = other.find(edge => edge.source === portalId);
    const exit = other.find(edge => edge !== ingress);
    need(ingress && exit?.source === ingress.target &&
        new Set([portalId, primaryRelayId, ...(attached ? [reserveRelayId] : []), gatewayId, ingress.target, exit.target]).size
            === (attached ? 6 : 5));
    for (const [nodeId, role] of [[ingress.target, 'relay'], [exit.target, 'bridge']]) {
        const entry = graph.byNodeId.get(nodeId);
        need(entry?.role === role && entry.node.active === true && entry.node.type === 'xray' &&
            (entry.node.useCustomConfig == null || entry.node.useCustomConfig === false));
    }
    for (const { mode, protocol, link, portalExit } of other) {
        need(mode === 'reverse' && protocol === 'vless' && (link.tunnelTransport ?? 'tcp') === 'tcp' &&
            (link.dualStack == null || link.dualStack === false) && link.pathGroup == null && link.rebuildAppliedPathGroup == null &&
            link.routeId == null && portalExit == null && link.rebuildExit == null && link.rebuildAppliedExit == null &&
            link[probeField] == null);
    }
    need(exit.domains == null && exit.geoip == null && graph.byNodeId.get(ingress.target).defaultLink === exit);
    const portal = graph.byNodeId.get(portalId);
    need(portal.defaultLink === anchor || portal.defaultLink === ingress && hasPinnedPrimaryPath(portal, anchor, primaryExit));
    return ingress;
}

// Read-only classification before a reserve draft exists. This is not Save
// admission; branch and existing snapshot proof remain mandatory.
function proveDetachedReserveStock({ nodes, links, linkId, primaryExitId, geoExitId }) {
    need(links.every(row => row[desiredField] == null && row[appliedField] == null && row[ownerField] === undefined &&
        ['none', 'tls', 'reality'].includes(row.tunnelSecurity ?? 'none')) &&
        new Set(links.map(row => rowId(row).slice(-8))).size === links.length);
    const graph = compileRebuildGraph({ nodes, links, refuseAmbiguousDefault: true });
    const anchor = graph.byLinkId.get(linkId), primaryExit = graph.byLinkId.get(primaryExitId);
    need(anchor && primaryExit && graph.byLinkId.size === links.length && graph.byNodeId.size === nodes.length);
    const { source: portalId, target: primaryRelayId } = anchor;
    const { target: gatewayId } = primaryExit;
    const portal = graph.byNodeId.get(portalId), relay = graph.byNodeId.get(primaryRelayId);
    need(relay.defaultLink === primaryExit);
    if (geoExitId !== undefined) {
        need(nodes.length === 4 && links.length === 3 && portal.defaultLink === anchor && graph.byLinkId.has(geoExitId) &&
            nodes.every(node => !(node.rebuildExtraInboundRelayExitPins ?? []).length &&
                !(node.xray?.extraInbounds ?? []).some(extra => extra?.exitLinkId != null || extra?.relayExitNodeId != null)));
    } else {
        const sibling = stockSibling(graph, { anchor, primaryExit, portalId, primaryRelayId, gatewayId });
        need(portal.defaultLink === anchor || sibling && portal.defaultLink === sibling && hasPinnedPrimaryPath(portal, anchor, primaryExit));
    }
}

function stockGraphs({ nodes, links, linkId }) {
    const cards = inventory(nodes), edges = inventory(links);
    const anchor = edges.get(linkId);
    need(anchor && (confirmedStatuses.has(anchor.status) && anchor.rebuildDesiredEdited !== true ||
        anchor.status === 'pending' && anchor.rebuildDesiredEdited === true) && anchor[ownerField] === undefined);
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
        if (rowId(row) !== linkId) need(row[desiredField] == null && row[appliedField] == null &&
            (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
    }
    const attached = compileRebuildGraph({ nodes, links: withBranch, refuseAmbiguousDefault: true, allowSimpleFork: true });
    const topology = attached.relayReserves.get(linkId);
    need(topology);
    const { portalId, reserveRelayId, reserveIngress, reserveExit, primaryRelayId, primaryExit } = topology;
    need((reserveIngress.link.priority ?? 100) > (anchor.priority ?? 100));
    const simple = !!topology.reserveGeoExit;
    const ownedLinkIds = [reserveIngress.id, reserveExit.id, ...(simple ? [topology.reserveGeoExit.id] : [])];
    need(attached.relayReserves.size === 1 && attached.byNodeId.size === cards.size && attached.byLinkId.size === edges.size);
    const own = topology.own;
    if (simple) need(cards.size === 4 + (own?.nodeIds.length ?? 1) && edges.size === 6 + (own?.edges.length ?? 0) &&
        links.every(row => row[probeField] == null));
    const sibling = simple ? undefined : stockSibling(attached, topology);
    const primaryDual = primaryExit.link.dualStack === true;
    if (primaryDual) {
        const receipt = groupReceipt(primaryExit.link);
        need(equal(primaryExit.link.rebuildAppliedPathGroup, receipt));
    }
    // The stock receiver keys wire tags by the trailing eight hex digits.
    need(new Set([...edges.keys()].map(key => key.slice(-8))).size === edges.size);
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
        if (removing && !simple) projected[probeField] = edges.get(primaryExit.id)._id;
        return projected;
    });
    const detached = compileRebuildGraph({ nodes, links: withoutBranch, refuseAmbiguousDefault: true });
    const reserve = detached.byNodeId.get(reserveRelayId);
    if (own) {
        const ownIds = new Set(own.nodeIds);
        const ordinary = new Set(own.edges.map(edge => edge.id));
        need(reserve.defaultLink && ordinary.has(reserve.defaultLink.id) && withoutBranch.every(row => {
            const a = ownIds.has(id(row.portalNode)), b = ownIds.has(id(row.bridgeNode));
            return a === b && a === ordinary.has(rowId(row));
        }));
    } else need(!reserve.incoming.length && !reserve.outgoing.length);
    for (const graph of [attached, detached]) {
        const portal = graph.byNodeId.get(portalId);
        const primaryIngress = graph.byLinkId.get(linkId);
        need((portal.defaultLink === primaryIngress || sibling && portal.defaultLink?.id === sibling.id &&
            hasPinnedPrimaryPath(portal, primaryIngress, graph.byLinkId.get(primaryExit.id))) &&
            graph.byNodeId.get(primaryRelayId).defaultLink?.id === primaryExit.id);
    }
    return { topology, ownedLinkIds, adding, withBranch, withoutBranch, primaryDual, sibling, simple };
}

function opening(input) {
    const shape = stockGraphs(input);
    const { own, reserveRelayId } = shape.topology;
    const ownNodes = own && new Set(own.nodeIds);
    const inPortal = row => !ownNodes?.has(rowId(row)) && rowId(row) !== reserveRelayId;
    const snapshotNodes = shape.adding ? input.nodes.filter(inPortal) : input.nodes;
    const beforeLinks = shape.adding ? shape.withoutBranch : shape.withBranch;
    const snapshotLinks = beforeLinks.filter(row => !shape.adding || !ownNodes?.has(id(row.portalNode))).map(row => rowId(row) === input.linkId
        ? { ...row, status: 'deployed', rebuildDesiredEdited: false } : row);
    return { ...shape, snapshotNodes, snapshotLinks, ...(own && { busy: {
        nodes: input.nodes.filter(row => ownNodes.has(rowId(row))),
        links: shape.withoutBranch.filter(row => ownNodes.has(id(row.portalNode))),
        portalNodes: input.nodes.filter(inPortal),
    } }) };
}

// Use these inputs for the stock snapshot store read under the full fence.
// In particular, neither a new row with a smaller ID nor the idle card may
// select the pre-add snapshot. Any live idle read then targets only reserveId.
function relayReserveOpening(input) {
    try {
        const { snapshotNodes, snapshotLinks, topology: { reserveRelayId, portalId, gatewayId, primaryRelayId, geoGatewayId }, adding, simple, busy } = opening(input);
        const roles = new Map([[gatewayId, 'gateway'], ...(simple ? [[geoGatewayId, 'gateway']] : []), [reserveRelayId, 'reserve'], [portalId, 'portal']]);
        if (busy) for (const row of input.nodes) if (!roles.has(rowId(row))) roles.set(rowId(row), 'preserved');
        return { snapshotNodes, snapshotLinks, reserveId: reserveRelayId, needsIdlePins: adding,
            ...(simple && { simple: true, primaryRelayId, gatewayId, geoGatewayId }),
            ...(busy && { busy }), roles };
    } catch (cause) {
        if (cause?.code === 'REBUILD_RELAY_RESERVE_BUSY_IPV4_ONLY') throw cause;
        throw refusal();
    }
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
        if (raw[probeField] != null) copy[probeField] = raw[probeField];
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

// Subtract the selected reserve group, then compare the full ordered image.
function proveWireDelta(attached, detached, { anchor, primaryExit, portalId, reserveRelayId, gatewayId, reserveIngress, reserveExit }) {
    const portal = `${portalId}:main`, relay = `${reserveRelayId}:main`, gateway = `${gatewayId}:bridge`;
    const conn = edge => `rebuild-rp-conn-${edge.id.slice(-8)}`;
    const dial = edge => `rebuild-rp-dial-${edge.id.slice(-8)}`;
    for (const [key, image] of attached) {
        const projected = structuredClone(image);
        const old = structuredClone(detached.get(key));
        if (key === portal) {
            const balancer = `rebuild-path-group-${anchor.id}`;
            const subjects = [egressTag(anchor), egressTag(reserveIngress)];
            projected.inbounds = removeOne(projected.inbounds, 'tag', conn(reserveIngress));
            for (const pathId of ['primary', 'reserve']) {
                const tag = `rebuild-path-probe-${anchor.id}-${pathId}`;
                projected.inbounds = removeOne(projected.inbounds, 'tag', tag);
                projected.routing.rules = removeOne(projected.routing.rules, 'ruleTag', tag);
                if (pathId === 'primary' && old.inbounds.some(row => row.tag === tag)) {
                    old.inbounds = removeOne(old.inbounds, 'tag', tag);
                    old.routing.rules = removeOne(old.routing.rules, 'ruleTag', tag);
                }
            }
            projected.routing.balancers = removeOne(projected.routing.balancers, 'tag', balancer);
            if (!Object.hasOwn(old.routing, 'balancers') && !projected.routing.balancers.length) delete projected.routing.balancers;
            let routes = 0;
            projected.routing.rules = projected.routing.rules.map(rule => {
                if (rule.balancerTag !== balancer) return rule;
                need(!Object.hasOwn(rule, 'outboundTag'));
                const { balancerTag, ...rest } = rule;
                routes++;
                return { ...rest, outboundTag: subjects[0] };
            });
            need(routes > 0);
            if (primaryExit.link.dualStack !== true) {
                need(equal(projected.observatory.subjectSelector.slice(-2), subjects));
                projected.observatory.subjectSelector = projected.observatory.subjectSelector.slice(0, -2);
                if (!old.observatory) {
                    need(!projected.observatory.subjectSelector.length);
                    delete projected.observatory;
                }
            }
            if (!old.api.services.includes('RoutingService')) {
                const services = projected.api.services.filter(service => service !== 'RoutingService');
                need(projected.api.services.length - services.length <= 1);
                projected.api.services = services;
            }
        }
        if (key === relay) {
            projected.inbounds = removeOne(projected.inbounds, 'tag', conn(reserveExit));
            projected.outbounds = removeOne(projected.outbounds, 'tag', dial(reserveIngress));
            projected.routing.rules = removeOne(projected.routing.rules, 'ruleTag', `rebuild-path-reserve-transit-${reserveIngress.id}`);
            const tag = `${REBUILD_POLICY_RULE_PREFIX}default`;
            const subscriber = old.inbounds.find(row => row.tag !== 'API_INBOUND');
            const idleDefault = old.routing.rules.find(rule => rule.ruleTag === tag);
            need(old.inbounds.filter(row => row.tag !== 'API_INBOUND').length === 1 && subscriber.protocol === 'vless' &&
                equal(subscriber.settings?.clients, []) && (subscriber.settings.fallbacks === undefined || equal(subscriber.settings.fallbacks, [])));
            need(equal(idleDefault, { type: 'field', ruleTag: tag, inboundTag: [subscriber.tag], outboundTag: 'block' }));
            need(equal(projected.routing.rules.find(rule => rule.ruleTag === tag), idleDefault));
        }
        if (key === gateway) {
            projected.outbounds = removeOne(projected.outbounds, 'tag', dial(reserveExit));
            const primaryTag = `rebuild-path-detached-sentinel-${anchor.id}`;
            if (old.routing.rules.some(rule => rule.ruleTag === primaryTag)) {
                old.routing.rules = removeOne(old.routing.rules, 'ruleTag', primaryTag);
                if (!old.routing.rules.some(rule => rule.outboundTag === 'rebuild-path-probe-response')) {
                    old.outbounds = removeOne(old.outbounds, 'tag', 'rebuild-path-probe-response');
                }
            }
            if (!old.outbounds.some(row => row.tag === 'rebuild-path-probe-response'))
                projected.outbounds = removeOne(projected.outbounds, 'tag', 'rebuild-path-probe-response');
            for (const edge of primaryExit.link.dualStack === true ? [reserveExit] : [primaryExit, reserveExit]) {
                projected.routing.rules = removeOne(projected.routing.rules, 'ruleTag', `rebuild-path-sentinel-${ingressTag(edge)}`);
            }
            if (projected.routing.rules.some(rule => rule.ruleTag === 'rebuild-path-reserve-sentinel-block'))
                projected.routing.rules = removeOne(projected.routing.rules, 'ruleTag', 'rebuild-path-reserve-sentinel-block');
            const tag = ingressTag(reserveExit);
            let changed = 0;
            for (const rule of projected.routing.rules) {
                if (rule.ruleTag || !rule.inboundTag?.includes(tag)) continue;
                need(rule.inboundTag.filter(value => value === tag).length === 1);
                rule.inboundTag = rule.inboundTag.filter(value => value !== tag);
                changed++;
            }
            need(changed === 2);
        }
        need(json(projected) === json(old));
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

const snapshotFields = ['_id', 'version', 'nodes', 'links', 'profiles', 'versions', 'bridgeClientIds', 'followRelayStates'];

function reserveSnapshotPins(snapshot, links, portalId, owned) {
    if (snapshot.relayReserveSourcePins === undefined) return new Map();
    const entries = snapshot.relayReserveSourcePins;
    need(Array.isArray(entries) && entries.length <= links.length && entries.every(entry =>
        Array.isArray(entry) && entry.length === 2 && typeof entry[1] === 'string' && /^[a-f0-9]{64}$/.test(entry[1])));
    const result = new Map(entries);
    need(result.size === entries.length && entries.every(([key, hash]) => {
        const row = links.find(item => rowId(item) === key);
        return !owned.includes(key) && row && id(row.portalNode) === portalId && row.rebuildAppliedMainSha256 === hash;
    }));
    return result;
}

function componentComposition(composition, nodes, controlPlaneAddresses) {
    const ids = new Set(nodes.map(rowId));
    const { affectedNodeIds, ...stock } = composition;
    return { ...stock, nodes, controlPlaneAddresses, links: stock.links.filter(row => ids.has(id(row.portalNode)) && ids.has(id(row.bridgeNode))),
        dialerVersions: new Map([...(stock.dialerVersions ?? [])].filter(([id]) => ids.has(id))),
        bridgesWithClientInbound: new Set([...(stock.bridgesWithClientInbound ?? [])].filter(id => ids.has(id))),
        followRelayStates: (stock.followRelayStates ?? []).filter(row => ids.has(id(row.node))) };
}

const recordCore = snapshot => Object.fromEntries(snapshotFields.map(key => [key, snapshot[key]]));
const profilePair = (profiles, id) => Object.fromEntries(profiles.filter(row => row.nodeId === id)
    .map(({ profile, config }) => [profile, Buffer.from(json(config))]));
const exactRecord = (snapshot, composition, links, candidates, retainedSourcePins) =>
    equal(recordCore(snapshot), createAppliedLinkScopeSnapshot({ nodes: composition.nodes, links, observed: snapshot.profiles,
        composition, candidates, retainedSourcePins }));

const firstApplyRefusals = new WeakMap();
function firstApplyRefusal(req, details) {
    const error = refusal();
    firstApplyRefusals.set(error, { req, details });
    return error;
}
function firstApplyRefusalFor(error, req) {
    const match = firstApplyRefusals.get(error);
    return match?.req === req ? match?.details : undefined;
}

function proveBusyPredecessors({ snapshot, additionalPredecessor, portalStock, ownStock, portalLinks, ownLinks,
    portalProfiles, ownProfiles, linkId }) {
    need(snapshot && additionalPredecessor && [snapshot, additionalPredecessor].every(row => {
        const evidence = snapshotProfileEvidence(row);
        return Object.keys(evidence).length === snapshotFields.length && snapshotFields.every(key => Object.hasOwn(evidence, key));
    }));
    const portalMatch = links => exactRecord(snapshot, portalStock, links, portalProfiles);
    need(portalMatch(portalLinks) || portalMatch(portalLinks.map(row => rowId(row) === linkId ? { ...row, [desiredField]: null } : row)));
    need(exactRecord(additionalPredecessor, ownStock, ownLinks, ownProfiles));
}

// The pre-Save observation only recognizes the already installed stock pair;
// it never prepares synthetic reserve keys, writes a snapshot, or runs Apply.
function provePreparedBusyReserve({ opening, composition, snapshot, additionalPredecessor, pins, direct, rosters, linkId }) {
    const { busy, snapshotLinks } = opening;
    need(busy && direct && opening.needsIdlePins && isSimpleForkDirectState(direct.state));
    const ownStock = componentComposition(composition, busy.nodes, rosters.own);
    const ownProfiles = composeRebuildProfiles(ownStock);
    const pair = profilePair(ownProfiles, opening.reserveId);
    need(profileNames.every(profile => pair[profile]?.equals(direct.bytes[profile])));
    const portalStock = componentComposition(composition, busy.portalNodes, rosters.portal);
    const portalProfiles = composeRebuildProfiles(portalStock);
    proveBusyPredecessors({ snapshot, additionalPredecessor, portalStock, ownStock, portalLinks: snapshotLinks, ownLinks: busy.links,
        portalProfiles, ownProfiles, linkId });
    const stored = [...snapshot.profiles, ...additionalPredecessor.profiles];
    need(stored.length === pins.length && pins.every(pin => stored.some(row => slot(row) === slot(pin) && row.sha256 === pin.sha256)));
}

// Advisory only. Reproduce both stock records, including the Install-only
// recomposition and applied source rows, against the independently read pins.
// An unproved record cannot take the advisory path or replace native authority.
function busyReserveInstallOnlyLink({ opening, composition, snapshot, additionalPredecessor, pins, rosters, linkId }) {
    const { busy, reserveId, snapshotLinks } = opening;
    if (!opening.needsIdlePins || !busy || !Array.isArray(additionalPredecessor?.profiles) ||
        !additionalPredecessor.profiles.some(pin => pin?.nodeId === reserveId && pin.profile === 'main' &&
            pinHash(pin.installBaseMainSha256))) return;
    try {
        const stored = [...snapshot.profiles, ...additionalPredecessor.profiles];
        if (stored.length !== pins.length || !pins.every(pin => stored.some(row => slot(row) === slot(pin) &&
            row.sha256 === pin.sha256))) return;
        const ownStock = componentComposition(composition, busy.nodes, rosters.own);
        const portalStock = componentComposition(composition, busy.portalNodes, rosters.portal);
        // Persisted Add includes the desired marker but not its branch in
        // portalStock. Compose the stock predecessor, not that partial branch.
        portalStock.links = portalStock.links.map(row => {
            if (rowId(row) !== linkId || !Object.hasOwn(row, desiredField)) return row;
            const fields = Object.getOwnPropertyDescriptors(row);
            delete fields[desiredField];
            return Object.create(Object.getPrototypeOf(row), fields);
        });
        proveBusyPredecessors({ snapshot, additionalPredecessor, portalStock, ownStock, portalLinks: snapshotLinks,
            ownLinks: busy.links, portalProfiles: composeRebuildProfiles(portalStock),
            ownProfiles: composeRebuildProfiles(ownStock), linkId });
        const ownLinkId = compileRebuildGraph(ownStock).byNodeId.get(reserveId)?.defaultLink?.id;
        if (busy.links.some(row => rowId(row) === ownLinkId && id(row.portalNode) === reserveId)) return ownLinkId;
    } catch { /* Stay on the original proof/refusal path. */ }
}

function planSimpleForkScope(input, shape) {
    const { nodes, links, linkId, snapshot } = input;
    const { snapshotNodes, snapshotLinks, adding, topology, ownedLinkIds, busy } = shape;
    const { portalId, primaryRelayId, reserveRelayId, gatewayId, geoGatewayId, primaryExit,
        primaryGeoExit, reserveIngress, reserveExit, reserveGeoExit } = topology;
    const frozenTargets = adding ? input.probeTargets : snapshot.simpleForkProbeTargets;
    if (!frozenTargets) throw Object.assign(new Error('REBUILD_SIMPLE_FORK_PROBE_UNPROVED'), { code: 'REBUILD_SIMPLE_FORK_PROBE_UNPROVED' });
    if (adding) need(!Object.hasOwn(snapshot, 'simpleForkProbeTargets'));
    need(!Object.hasOwn(snapshot, 'relayReserveSourcePins'));
    const { attached, detached } = preparedProfiles(input, shape);
    const { affectedNodeIds, ...stock } = detached;
    const strip = row => {
        const fields = Object.getOwnPropertyDescriptors(row);
        for (const field of [desiredField, appliedField, ownerField, probeField]) delete fields[field];
        return Object.create(Object.getPrototypeOf(row), fields);
    };
    const reserveLinks = attached.links.filter(row => ownedLinkIds.includes(rowId(row))).map(strip);
    const idlePins = independentIdlePins(input.idlePins, adding && !busy, reserveRelayId);
    const additionalPredecessor = input.additionalPredecessor;
    need(Boolean(additionalPredecessor) === Boolean(adding && busy));
    const independent = [...snapshot.profiles, ...(additionalPredecessor?.profiles ?? []), ...idlePins]
        .sort((a, b) => slot(a).localeCompare(slot(b)));
    const predecessorSnapshot = Object.fromEntries(snapshotFields.map(key => [key, snapshot[key]]));
    const direct = input.direct;
    if (busy) need(direct);
    const inverse = snapshot.simpleForkDirect;
    if (direct) need(isSimpleForkDirectState(direct.state) && id(direct.state.node) === reserveRelayId &&
        profileNames.every(profile => Buffer.isBuffer(direct.bytes?.[profile])));
    need(adding ? !Object.hasOwn(snapshot, 'simpleForkDirect') : Boolean(direct) === Object.hasOwn(snapshot, 'simpleForkDirect'));
    const statePin = direct && fingerprint([direct.state.node, direct.state.rebuildMachineId, direct.state.rebuildInstallToken,
        direct.state.installedAt, direct.state.backupId, direct.state.secretRevision, direct.state.clientCidr,
        direct.state.tproxyPort, direct.state.fwmark, direct.state.routeTable]);
    const reserveScope = { kind: 'simple-fork-reserve', role: 'reserve', reserveIngressLinkId: reserveIngress.id,
        reserveExitLinkId: reserveExit.id, geoOutboundLinkId: reserveGeoExit.id };
    const proveBusy = () => {
        const ownStock = componentComposition(stock, busy.nodes, input.rosters.own);
        const ownDetached = composeRebuildProfiles(ownStock);
        const detachedPair = profilePair(ownDetached, reserveRelayId);
        const portalStock = componentComposition(stock, busy.portalNodes, input.rosters.portal);
        const fork = componentComposition(stock, nodes.filter(row => id(row._id) === reserveRelayId ||
            busy.portalNodes.includes(row)), input.rosters.portal);
        // The existing five-role renderer projects only its proven wire rows.
        // The entire raw, marked graph stays in the planner and settlement.
        const composition = { ...fork, links: portalStock.links.map(strip), followRelayStates: portalStock.followRelayStates };
        const projection = composeSimpleForkReserveProfiles({ stock: composition, reserveLinks, probeTargets: frozenTargets,
            busyReserve: { stock: ownStock, detached: detachedPair, direction: adding ? 'add' : 'remove', pins: direct.pins,
                observed: direct.pins.map(pin => ({ ...pin, bytes: direct.bytes[pin.profile] })) } });
        for (const key of ['previousProfiles', 'profiles']) projection[key].push(...ownDetached.filter(row => row.nodeId !== reserveRelayId));
        const before = adding ? projection.previousProfiles : projection.profiles;
        const after = adding ? projection.profiles : projection.previousProfiles;
        const oldIndex = profileIndex(before, nodes), newIndex = profileIndex(after, nodes);
        const detachedPins = profileNames.map(profile => ({ profile, sha256: digest(detachedPair[profile]) }));
        const ownMain = detachedPins.find(row => row.profile === 'main').sha256;
        const retained = (rows, shared) => new Map(rows.filter(row => id(row.portalNode) === reserveRelayId &&
            !ownedLinkIds.includes(rowId(row)) && row.rebuildAppliedMainSha256 !== shared).map(row => {
            need(row.rebuildAppliedMainSha256 === ownMain);
            return [rowId(row), ownMain];
        }));
        const sharedStock = attached;
        if (adding) {
            proveBusyPredecessors({ snapshot, additionalPredecessor, portalStock, ownStock, portalLinks: snapshotLinks,
                ownLinks: busy.links, portalProfiles: before.filter(row => busy.portalNodes.some(node => rowId(node) === row.nodeId)),
                ownProfiles: ownDetached, linkId });
        } else {
            const evidence = snapshotProfileEvidence(snapshot);
            need(Object.keys(evidence).length === snapshotFields.length + 2 && snapshotFields.every(key => Object.hasOwn(evidence, key)));
            need(equal(inverse, { nodeId: reserveRelayId, statePin, detached: detachedPins, attached: direct.pins }));
            need(exactRecord(snapshot, sharedStock, snapshotLinks, before,
                retained(snapshotLinks, sha(oldIndex.get(`${reserveRelayId}:main`)))));
        }
        need(independent.length === oldIndex.size && new Set(independent.map(slot)).size === oldIndex.size &&
            independent.every(pin => sha(oldIndex.get(slot(pin))) === pin.sha256 && pin.installBaseMainSha256 === undefined));
        return { composition, projection, oldIndex, newIndex, detachedPins, busyStocks: { sharedStock, ownStock, portalStock, retained } };
    };
    const prove = controlPlaneAddresses => {
        const followRelayStates = stock.followRelayStates ?? [];
        need(followRelayStates.filter(state => id(state.node) === reserveRelayId).length === Number(Boolean(direct)));
        const composition = { ...stock, links: stock.links.map(strip), controlPlaneAddresses,
            followRelayStates: followRelayStates.filter(state => id(state.node) !== reserveRelayId) };
        const projection = composeSimpleForkReserveProfiles({ stock: composition, reserveLinks, probeTargets: frozenTargets });
        let detachedPins;
        if (direct) {
            // Both sides of the bare overlay come from the ordinary compiler.
            // Rebuild the exact managed detached pair separately; never feed
            // a managed R2 into the expanded stock renderer (it routes PPP).
            const state = { ...direct.state, activePathKey: null };
            const pick = rows => Object.fromEntries(rows.filter(row => row.nodeId === reserveRelayId)
                .map(({ profile, config }) => [profile, config]));
            const installed = pick(composeRebuildProfiles({ ...composition, followRelayStates: [...composition.followRelayStates, state] }));
            let pair;
            try {
                pair = projectSimpleForkDirectPair({ nodeId: reserveRelayId, state, scope: reserveScope, controlPlaneAddresses,
                    bareBefore: pick(projection.previousProfiles), bareAfter: pick(projection.profiles), stockBefore: installed });
            } catch { return null; }
            const images = adding ? pair.before : pair.after;
            if (!images.every(({ profile, config }) => direct.bytes[profile].equals(Buffer.from(json(config))))) return null;
            detachedPins = pair.before.map(({ profile, config }) => ({ profile, sha256: sha(config) }));
            if (!adding && (!inverse || inverse.nodeId !== reserveRelayId || inverse.statePin !== statePin ||
                !equal(inverse.detached, detachedPins) || !equal(inverse.attached, direct.pins))) return null;
            const overlay = (stockProfiles, pairProfiles) => stockProfiles.map(row => row.nodeId !== reserveRelayId ? row :
                { ...row, config: pairProfiles.find(image => image.profile === row.profile).config });
            projection.previousProfiles = overlay(projection.previousProfiles, pair.before);
            projection.profiles = overlay(projection.profiles, pair.after);
        }
        const before = adding ? projection.previousProfiles : projection.profiles;
        const after = adding ? projection.profiles : projection.previousProfiles;
        const oldIndex = profileIndex(before, nodes), newIndex = profileIndex(after, nodes);
        const readback = observedLinks => createAppliedLinkScopeSnapshot({ nodes: snapshotNodes,
            links: observedLinks, observed: snapshot.profiles, composition: { ...composition, nodes: snapshotNodes,
                followRelayStates: adding ? composition.followRelayStates : followRelayStates },
            candidates: before.filter(row => !adding || row.nodeId !== reserveRelayId) });
        const originals = adding ? [snapshotLinks, snapshotLinks.map(row => rowId(row) === linkId ?
            { ...row, [desiredField]: null } : row)] : [snapshotLinks];
        if (!originals.some(rows => {
            try { return equal(readback(rows), predecessorSnapshot); } catch { return false; }
        }) || independent.length !== oldIndex.size || independent.some(pin =>
            digest(json(oldIndex.get(slot(pin))) + (pin.installBaseMainSha256 === undefined ? '' : '\n')) !== pin.sha256)) return null;
        return { composition, projection, oldIndex, newIndex, followRelayStates, detachedPins };
    };
    const admitted = busy ? proveBusy() :
        prove(detached.controlPlaneAddresses) ?? (input.controlPlaneWithoutReserve && prove(input.controlPlaneWithoutReserve));
    need(admitted);
    const { composition, projection, oldIndex, newIndex, followRelayStates, detachedPins, busyStocks } = admitted;
    // R2 must listen before either gateway adds its dialer. Mutate the
    // portal last on Add and first on Remove. R1 never gets a writer.
    const order = [`${reserveRelayId}:main`, `${gatewayId}:bridge`, `${geoGatewayId}:bridge`, `${portalId}:main`];
    const profiles = independent.map(pin => {
        const key = slot(pin), a = oldIndex.get(key), b = newIndex.get(key);
        const changed = json(a) !== json(b);
        need(changed === order.includes(key) && (!changed || pin.installBaseMainSha256 === undefined));
        return Object.freeze({ nodeId: pin.nodeId, profile: pin.profile, beforeSha256: pin.sha256,
            afterSha256: changed ? sha(b) : pin.sha256 });
    });
    const changed = new Map(profiles.filter(row => row.beforeSha256 !== row.afterSha256).map(row => [slot(row), row]));
    const direction = adding ? 'add' : 'remove';
    const startup = (adding ? order : [...order].reverse()).map(key => changed.get(key));
    need(startup.every(Boolean) && startup.every(row => row.nodeId !== primaryRelayId));
    const expectedController = projection.controllerConfigs.get(portalId);
    const controller = { nodeId: portalId, prior: adding ? null : expectedController, desired: adding ? expectedController : null };
    const strategy = index => index.get(`${reserveRelayId}:main`).routing.domainStrategy;
    const reserveDnsStrategy = busy && strategy(oldIndex) !== strategy(newIndex) ? Object.freeze({
        nodeId: reserveRelayId, from: strategy(oldIndex), to: strategy(newIndex),
    }) : undefined;
    const binding = fingerprint({ version: 'simple-fork-scope-v1', direction, linkId, snapshot, idlePins, profiles, controller,
        ...(busy && { additionalPredecessor, reserveDnsStrategy }),
        ...(direct && { direct: { statePin, detachedPins } }),
        cards: nodes.map(row => [rowId(row), fingerprint(withoutNodeTelemetry(row))]).sort(),
        links: links.map(row => [rowId(row), fingerprint(row), row.status, row.rebuildDesiredEdited]).sort() });
    const plan = { simple: true, ...(direct && { directNodeId: reserveRelayId }), direction, linkId, primaryExitLinkId: primaryExit.id, snapshotId: snapshot._id, binding,
        ...(reserveDnsStrategy && { reserveDnsStrategy }),
        ownedLinkIds: Object.freeze(ownedLinkIds), nodeIds: Object.freeze(startup.map(row => row.nodeId).sort()),
        profiles: Object.freeze(profiles), changedProfiles: Object.freeze([...changed.values()]), startup: Object.freeze(startup),
        rollback: Object.freeze([...startup].reverse().map(({ beforeSha256, afterSha256, ...row }) =>
            Object.freeze({ ...row, beforeSha256: afterSha256, afterSha256: beforeSha256 }))) };
    const probeInbounds = projection.probes.map(({ pathId, gatewayId, probePort, address }) => Object.freeze({
        tag: `rebuild-simple-fork-probe-${linkId}-${pathId}-${gatewayId}`, port: probePort, listen: '127.0.0.1',
        protocol: 'dokodemo-door', settings: Object.freeze({ address, port: 443, network: 'tcp' }),
    }));
    function recordDirect(next, observed) {
        if (direct) {
            const attached = observed.filter(row => row.nodeId === reserveRelayId);
            need(attached.length === 2 && profileNames.every(profile => attached.some(pin => pin.profile === profile && pinHash(pin.sha256) &&
                Array.isArray(pin.generation) && pin.generation.length === 3)));
            next.simpleForkDirect = { nodeId: reserveRelayId, statePin, detached: detachedPins,
                attached: profileNames.map(profile => attached.find(pin => pin.profile === profile)) };
        }
        return { ...next, simpleForkProbeTargets: structuredClone(frozenTargets) };
    }
    if (busy) Object.defineProperty(plan, 'snapshotTransition', { value: Object.freeze({ nodes, additionalPredecessor,
        successors(settledLinks, observed) {
            const { sharedStock, ownStock, portalStock, retained } = busyStocks;
            const make = (stock, profiles, retainedSourcePins) => {
                const ids = new Set(stock.nodes.map(rowId));
                return createAppliedLinkScopeSnapshot({ nodes: stock.nodes, links: settledLinks.filter(row => ids.has(id(row.portalNode))),
                    observed: observed.filter(row => ids.has(row.nodeId)), composition: stock,
                    candidates: profiles.filter(row => ids.has(row.nodeId)), retainedSourcePins });
            };
            return adding ? [recordDirect(make(sharedStock, projection.profiles,
                retained(settledLinks, sha(newIndex.get(`${reserveRelayId}:main`)))), observed)] :
                [make(portalStock, projection.previousProfiles), make(ownStock, projection.previousProfiles)];
        },
    }) });
    Object.defineProperties(plan, { controller: { value: controller }, probeInbounds: { value: Object.freeze(probeInbounds) },
        addGraphLinks: { value: adding ? attached.links : undefined },
        changedProfileBytes: { value(nodeId, profile) {
            const key = slot({ nodeId, profile });
            need(changed.has(key));
            return { before: Buffer.from(json(oldIndex.get(key))), after: Buffer.from(json(newIndex.get(key))) };
        } }, replacementScope: { value(role, dir, nodeId) {
            return { kind: 'simple-fork-reserve', role, direction: dir, anchorLinkId: linkId, primaryExitLinkId: primaryExit.id,
                primaryGeoExitLinkId: primaryGeoExit.id, reserveIngressLinkId: reserveIngress.id, reserveExitLinkId: reserveExit.id,
                geoOutboundLinkId: reserveGeoExit.id, defaultGatewayId: gatewayId, geoGatewayId,
                ...(role === 'gateway' && { gatewayId: nodeId }), ...(role === 'portal' && { hotPortal: true }) };
        } }, successorSnapshot: { value(settledLinks, observed) {
            const nextNodes = adding ? nodes : nodes.filter(row => rowId(row) !== reserveRelayId);
            const nextPins = observed.filter(row => adding || row.nodeId !== reserveRelayId);
            const nextProfiles = (adding ? projection.profiles : projection.previousProfiles)
                .filter(row => adding || row.nodeId !== reserveRelayId);
            const next = createAppliedLinkScopeSnapshot({ nodes: nextNodes, links: settledLinks, observed: nextPins,
                composition: { ...composition, nodes: nextNodes, followRelayStates: adding ? followRelayStates : composition.followRelayStates },
                candidates: nextProfiles });
            return adding ? recordDirect(next, observed) : next;
        } } });
    return Object.freeze(plan);
}

// Pure proof. The caller owns the complete DB/lock inventory and supplies
// both idle pins from independent, identity-bound observations. This plans
// stock physical artifacts with the subscriber route pinned in both graphs.
function planRelayReserveScope(input) {
    try {
        const { nodes, links, linkId, snapshot, refreshedPortalVersion } = input;
        const shape = opening(input);
        const refresh = refreshedPortalVersion !== undefined;
        if (refresh) need(!shape.simple && !shape.adding);
        if (shape.simple) return planSimpleForkScope(input, shape);
        need(!input.direct && !Object.hasOwn(snapshot, 'simpleForkDirect'));
        const { snapshotNodes, snapshotLinks, adding, topology, ownedLinkIds, primaryDual, sibling } = shape;
        const { reserveRelayId, portalId, gatewayId, primaryExit, reserveIngress, reserveExit } = topology;
        let { attached, detached } = preparedProfiles(input, shape);
        const identities = nodes.map(node => {
            const { machineId, sshHostKeySha256 } = mainCardIdentity(node);
            need(machineId && sshHostKeySha256 && typeof node.ip === 'string' && node.ip.trim() === node.ip && node.ip);
            return [rowId(node), machineId, node.ip.toLowerCase().replace(/\.$/, '')];
        });
        need(new Set(identities.map(row => row[1])).size === nodes.length && new Set(identities.map(row => row[2])).size === nodes.length);
        need(!attached.followRelayStates?.some(state => id(state.node) === reserveRelayId));
        let old = composeRebuildProfiles(adding ? detached : attached);
        const states = attached.followRelayStates ?? [];
        if (sibling && states.length === 1 && id(states[0].node) === sibling.target && input.controlPlaneWithoutReserve) {
            // A newly attached card expands the component, but the sole installed
            // sibling never participates in this write. Reproduce its exact MAIN
            // with either the current roster or the roster before adding the card.
            const pin = snapshot.profiles.find(row => row.nodeId === sibling.target && row.profile === 'main');
            need(pin);
            const matchesMain = profiles => {
                const { config } = profiles.find(row => slot(row) === slot(pin));
                const suffix = pin.installBaseMainSha256 === undefined ? '' : '\n';
                return digest(json(config) + suffix) === pin.sha256;
            };
            if (!matchesMain(old)) {
                const controlPlaneAddresses = input.controlPlaneWithoutReserve;
                attached = { ...attached, controlPlaneAddresses };
                detached = { ...detached, controlPlaneAddresses };
                old = composeRebuildProfiles(adding ? detached : attached);
            }
        }
        const attachedProfiles = adding ? composeRebuildProfiles(attached) : old;
        const detachedProfiles = adding ? old : composeRebuildProfiles(detached);
        const oldIndex = profileIndex(old, nodes), newIndex = profileIndex(adding ? attachedProfiles : detachedProfiles, nodes);
        exactComposition(oldIndex, input.before, nodes);
        exactComposition(newIndex, input.after, nodes);
        const addOrder = proveWireDelta(profileIndex(attachedProfiles, nodes), profileIndex(detachedProfiles, nodes), topology);

        // Recompute the existing v2 snapshot using its complete observed pins
        // and fresh, byte-matching candidates. This retains the checked DIRECT
        // Install newline exception and verifies stock business evidence too.
        const inSnapshot = row => !adding || row.nodeId !== reserveRelayId;
        const previous = adding ? detached : attached;
        const retainedSourcePins = reserveSnapshotPins(snapshot, snapshotLinks, portalId, [linkId, ...ownedLinkIds]);
        const predecessor = links => createAppliedLinkScopeSnapshot({ nodes: snapshotNodes, links, observed: snapshot.profiles,
            composition: { ...previous, nodes: snapshotNodes, affectedNodeIds: snapshotNodes.map(rowId) },
            candidates: old.filter(inSnapshot), retainedSourcePins });
        const expected = Object.fromEntries(snapshotFields.map(key => [key, snapshot[key]]));
        need(equal(predecessor(snapshotLinks), expected) || adding && equal(predecessor(snapshotLinks.map(row =>
            rowId(row) === linkId ? { ...row, [desiredField]: null } : row)), expected));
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
        const portalInbounds = newIndex.get(`${portalId}:main`).inbounds;
        const primaryListener = portalInbounds.find(row => row.tag === `rebuild-rp-conn-${linkId.slice(-8)}`);
        const primaryProbe = portalInbounds.find(row => row.tag === `rebuild-path-probe-${linkId}-primary`);
        const portalApi = portalInbounds.find(row => row.tag === 'API_INBOUND' && row.listen === '127.0.0.1');
        const reverseTag = primaryListener?.settings?.clients?.[0]?.reverse?.tag;
        const primaryDialer = newIndex.get(`${gatewayId}:bridge`).outbounds
            .find(row => row.tag === `rebuild-rp-dial-${primaryExit.id.slice(-8)}`);
        const alternateDialer = primaryDual && newIndex.get(`${gatewayId}:bridge`).outbounds
            .find(row => row.tag === familyTag(primaryDialer?.tag, 6));
        if (primaryDual) need(primaryDialer && alternateDialer?.settings?.port === primaryDialer.settings.port);
        let siblingCarrier = null;
        if (sibling) {
            const siblingTag = `rebuild-rp-conn-${sibling.id.slice(-8)}`;
            const inbound = portalInbounds.find(row => row.tag === siblingTag);
            const tag = inbound?.settings?.clients?.[0]?.reverse?.tag;
            need(tag === `rebuild-rp-egress-${sibling.id.slice(-8)}` && [inbound.port, portalApi?.port].every(
                port => Number.isInteger(port) && port > 0 && port <= 65535));
            need(equal(inbound, oldIndex.get(`${portalId}:main`).inbounds.find(row => row.tag === siblingTag)));
            siblingCarrier = { nodeId: portalId, profile: 'main', direction: 'registration', port: inbound.port,
                apiPort: portalApi.port, reverseTag: tag };
        }
        const primaryCarriers = adding ? [] : [
            { nodeId: portalId, profile: 'main', direction: 'listener', port: primaryListener?.port,
                apiPort: portalApi?.port, reverseTag, healthPort: primaryProbe?.port },
            { nodeId: gatewayId, profile: 'bridge', direction: 'dialer', port: primaryDialer?.settings?.port,
                peer: primaryDialer?.settings?.address, ...(primaryDual && { alternatePeer: alternateDialer.settings.address }) },
        ];
        if (!adding) need(primaryCarriers.every(row => Number.isInteger(row.port) && row.port > 0 && row.port <= 65535) &&
            Number.isInteger(portalApi?.port) && portalApi.port > 0 && portalApi.port <= 65535 &&
            Number.isInteger(primaryProbe?.port) && primaryProbe.port >= 20000 && primaryProbe.port < 26000 &&
            reverseTag === `rebuild-rp-egress-${linkId.slice(-8)}` &&
            typeof primaryCarriers[1].peer === 'string' && primaryCarriers[1].peer.length > 0);
        const openingPrimaryRegistration = adding && siblingCarrier ? {
            nodeId: portalId, profile: 'main', direction: 'registration', port: primaryListener?.port,
            apiPort: portalApi?.port, reverseTag,
        } : null;
        if (openingPrimaryRegistration) need(Number.isInteger(primaryListener?.port) && primaryListener.port > 0 &&
            primaryListener.port <= 65535 && reverseTag === `rebuild-rp-egress-${linkId.slice(-8)}`);
        const business = links.map(row => [rowId(row), fingerprint(row), row.status, row.rebuildDesiredEdited]).sort();
        // Use the same card projection as the under-lock recheck so routine
        // agent and traffic samples cannot invalidate a confirmed Preview.
        const cards = nodes.map(row => [rowId(row), fingerprint(withoutNodeTelemetry(row))]).sort();
        const binding = fingerprint({ version: VERSION, direction, linkId, snapshot, idlePins, business, cards, profiles, startup, primaryCarriers,
            ...(refresh && { refreshedPortalVersion }),
            ...(siblingCarrier && { siblingCarrier }), ...(openingPrimaryRegistration && { openingPrimaryRegistration }) });
        const plan = { direction, linkId, primaryExitLinkId: primaryExit.id, snapshotId: snapshot._id, binding,
            ownedLinkIds: Object.freeze(ownedLinkIds),
            nodeIds: Object.freeze(changedProfiles.map(row => row.nodeId).sort()), idlePins: Object.freeze(idlePins),
            profiles: Object.freeze(profiles), changedProfiles: Object.freeze(changedProfiles),
            startup: Object.freeze(startup), rollback: Object.freeze(rollback) };
        // Keep credential-bearing expected bytes out of the serializable plan.
        // Activation must independently read and match its live preimage.
        let desired = adding ? attached : detached;
        const desiredProfiles = adding ? attachedProfiles : detachedProfiles;
        const detachedControllers = controllerConfigs(detachedProfiles, detached.links);
        const attachedControllers = controllerConfigs(attachedProfiles, attached.links);
        const attachedController = attachedControllers.get(portalId);
        const detachedController = detachedControllers.get(portalId) ?? null;
        // Restarting the portal MAIN and controller loses live overrides and
        // return timers. The scoped writer can attest only the selected group.
        need(detachedController === null && attachedController?.groups.length === 1 &&
            attachedController.groups[0].groupId === linkId);
        for (const nodeId of new Set([...detachedControllers.keys(), ...attachedControllers.keys()])) {
            if (nodeId !== portalId) need(equal(detachedControllers.get(nodeId), attachedControllers.get(nodeId)));
        }
        if (refresh) {
            // Keep the historical composition and snapshot as the preimage proof.
            // A fresh portal version must pass REALITY in both graphs and cannot
            // change any ordered profile image, the write set or controller inputs.
            need(attached.dialerVersions?.has(portalId) && attached.dialerVersions.get(portalId) !== refreshedPortalVersion);
            const dialerVersions = new Map(attached.dialerVersions).set(portalId, refreshedPortalVersion);
            exactComposition(oldIndex, composeRebuildProfiles({ ...attached, dialerVersions }), nodes);
            desired = { ...detached, dialerVersions };
            exactComposition(newIndex, composeRebuildProfiles(desired), nodes);
        }
        Object.defineProperties(plan, { addGraphLinks: { value: adding ? desired.links : undefined },
            changedProfileBytes: { value(nodeId, profile) {
            const key = slot({ nodeId, profile });
            if (!changed.has(key)) throw refusal();
            return { before: Buffer.from(json(oldIndex.get(key))), after: Buffer.from(json(newIndex.get(key))) };
        } }, primaryCarriers: { value: primaryCarriers }, siblingCarrier: { value: siblingCarrier },
        openingPrimaryRegistration: { value: openingPrimaryRegistration },
        controller: { value: { nodeId: portalId, prior: adding ? detachedController : attachedController,
            desired: adding ? attachedController : detachedController } },
        replacementScope: { value(role, dir) {
            return { kind: 'relay-reserve', role, direction: dir, anchorLinkId: linkId, primaryExitLinkId: primaryExit.id,
                reserveIngressLinkId: reserveIngress.id, reserveExitLinkId: reserveExit.id, ...(primaryDual && { primaryDual: true }),
                ...(siblingCarrier && role === 'portal' && { hotPortal: true }) };
        } }, successorSnapshot: { value(settledLinks, observed) {
            const projectedNodes = adding ? nodes : nodes.filter(row => rowId(row) !== reserveRelayId);
            const pins = observed.filter(row => adding || row.nodeId !== reserveRelayId);
            const mainSha = pins.find(row => row.nodeId === portalId && row.profile === 'main').sha256;
            const retained = settledLinks.filter(row => rowId(row) !== linkId && !ownedLinkIds.includes(rowId(row)) &&
                id(row.portalNode) === portalId && row.rebuildAppliedMainSha256 !== mainSha)
                .map(row => [rowId(row), row.rebuildAppliedMainSha256]).sort();
            const composed = createAppliedLinkScopeSnapshot({ nodes: projectedNodes, links: settledLinks, observed: pins,
                composition: { ...desired, nodes: projectedNodes, affectedNodeIds: projectedNodes.map(rowId) },
                candidates: desiredProfiles.filter(row => adding || row.nodeId !== reserveRelayId), retainedSourcePins: new Map(retained) });
            const result = { ...snapshot, ...composed };
            if (retained.length) result.relayReserveSourcePins = retained;
            else delete result.relayReserveSourcePins;
            return result;
        } } });
        return Object.freeze(plan);
    } catch (cause) {
        if (['REBUILD_SIMPLE_FORK_PROBE_UNPROVED', 'REBUILD_RELAY_RESERVE_BUSY_IPV4_ONLY'].includes(cause?.code) ||
            input.refreshedPortalVersion !== undefined && cause?.code === 'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED') throw cause;
        throw refusal();
    }
}

module.exports = { relayReserveOpening, proveDetachedReserveStock, planRelayReserveScope, reserveSnapshotPins, isSimpleForkDirectState,
    provePreparedBusyReserve, busyReserveInstallOnlyLink, firstApplyRefusal, firstApplyRefusalFor };
