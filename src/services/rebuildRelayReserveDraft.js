'use strict';

const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { Types } = require('mongoose');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { planRelayReserveTopology, requireReserveAddress, reserveMarker, isSimpleForkGeo } = require('./rebuildRelayReserveTopology');
const { hasSettledSingleHopPathGroup } = require('./rebuildPathGroup');
const { componentFor } = require('./rebuildCoordinator');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { appliedLink } = require('./rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, linkScopeCompositionHints,
    reserveSnapshotRefusalFor, reserveSnapshotMissing, snapshotAccountState, snapshotRefusal, snapshotProfileEvidence } = require('./rebuildShortLinkScope');
const { proveDetachedReserveStock, reserveSnapshotPins, isSimpleForkDirectState } = require('./rebuildRelayReserveScope');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { sanitizeSubscriptionLabel } = require('../utils/cascadePublish');

const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
const fail = code => Object.assign(new Error(code), { code });
const need = (condition, code = UNPROVED) => { if (!condition) throw fail(code); };
const desiredField = 'rebuildRelayReserve';
const appliedField = 'rebuildAppliedRelayReserve';
const ownerField = 'rebuildRelayReserveFor';
const confirmedStatuses = new Set(['deployed', 'online', 'offline']);
const nodeFields = '_id name type role cascadeRole active useCustomConfig ip ipv6 port machineId sshHostKeySha256 '
    + 'ssh.port ssh.username ssh.machineId ssh.hostKeySha256 xray.apiPort xray.agentPort xray.extraInbounds +rebuildExtraInboundRelayExitPins';
const linkFields = '_id portalNode bridgeNode source target active rebuildDelete lifecycle mode tunnelProtocol tunnelTransport '
    + 'status autoDeploy priority geoRouting rebuildExit ipVersion dualStack returnDelaySec pathGroup routeId tunnelPort tunnelUuid rebuildRelayReserve rebuildRelayReserveFor rebuildRelayPrimaryProbe '
    + 'tunnelSecurity realityDest realitySni realityShortIds realityFingerprint +rebuildDesiredEdited '
    + '+rebuildAppliedRelayReserve +rebuildApplied +rebuildAppliedExit +rebuildAppliedPathGroup '
    + '+rebuildApplyEpoch +rebuildAppliedMainSha256 +rebuildKcpApplied';
const id = value => {
    try { return normalizeRebuildExitNodeId(value); } catch { return undefined; }
};
const same = (a, b) => id(a) === id(b);
const sha256 = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const byId = (a, b) => id(a._id).localeCompare(id(b._id));
const live = row => row.active === true && (row.rebuildDelete == null || row.rebuildDelete === false) && row.lifecycle == null;
const managed = (row, role) => row?.type === 'xray' && row.cascadeRole === role && (row.role ?? row.cascadeRole) === role
    && row.active === true && (row.useCustomConfig == null || row.useCustomConfig === false);
const incident = (row, nodeId) => [row.portalNode, row.bridgeNode, row.source, row.target, row.rebuildApplied?.listener]
    .some(endpoint => id(endpoint) === nodeId);
const forkInventory = (links, ids) => links.filter(row => ids.some(nodeId => incident(row, nodeId)) &&
    (row.active !== false || row.rebuildApplied != null || row.rebuildDelete === true || row.lifecycle != null));
const stockEdge = (row, primaryExit = false, geo = false) => live(row) && (row.mode === undefined || row.mode === 'reverse')
    && (row.tunnelProtocol ?? 'vless') === 'vless' && (row.tunnelTransport ?? 'tcp') === 'tcp'
    && (geo ? isSimpleForkGeo(row.geoRouting) : row.geoRouting?.enabled == null || row.geoRouting.enabled === false)
    && row.source === undefined && row.target === undefined
    && row.rebuildExit == null && row.rebuildAppliedExit == null && row.routeId == null && [4, 6].includes(row.ipVersion ?? 4)
    && ((row.dualStack == null || row.dualStack === false) && row.pathGroup == null && row.rebuildAppliedPathGroup == null
        || primaryExit && hasSettledSingleHopPathGroup(row));

function marker(value) {
    if (value == null) return null;
    const normalized = reserveMarker(value);
    const ids = [normalized.inboundLinkId, normalized.outboundLinkId,
        ...(normalized.geoOutboundLinkId ? [normalized.geoOutboundLinkId] : [])];
    need(new Set(ids).size === ids.length);
    return normalized;
}

function read(query, session) {
    return (session ? query.session(session) : query.read('primary').readConcern('majority')).maxTimeMS(5000).lean();
}

async function inventory({ Link, Node, State }, { session, privateLinks = false, links: observedLinks } = {}) {
    // Full link evidence is internal to the transactional snapshot proof and
    // exact readback. The GET and both responses use explicit projections.
    const links = observedLinks ?? await read(privateLinks ? Link.find({}, null, { schemaLevelProjections: false }) : Link.find({}).select(linkFields), session);
    const nodes = await read(Node.find({ type: 'xray' }).select(nodeFields), session);
    const states = await read(State.find({}).select('node status desiredState routeGroup operationId installedAt backupId '
        + 'activePathKey routingMode routingVersion tproxyPort secretRevision '
        + '+rebuildInstallToken +rebuildMachineId +rebuildAppliedAccountMap'), session);
    return { links, nodes, states, cards: new Map(nodes.map(row => [id(row._id), row])) };
}

function primary({ links, cards }, anchor, allowSimpleFork) {
    if (!stockEdge(anchor) || anchor[ownerField] !== undefined) return null;
    const portalId = id(anchor.portalNode), relayId = id(anchor.bridgeNode);
    if (!managed(cards.get(portalId), 'portal') || !managed(cards.get(relayId), 'relay')) return null;
    const exits = links.filter(row => live(row) && same(row.portalNode, relayId));
    const fork = allowSimpleFork === true && exits.length === 2;
    if (exits.length !== 1 && !fork) return null;
    const geoExit = fork ? exits.find(row => row.geoRouting?.enabled === true) : undefined;
    if (fork && !geoExit) return null;
    const exit = exits.find(row => row !== geoExit);
    const gateway = cards.get(id(exit.bridgeNode));
    if (!stockEdge(exit, !fork) || exit[ownerField] !== undefined || exit[desiredField] != null || exit[appliedField] != null
        || !managed(gateway, 'bridge')) return null;
    const linkId = id(anchor._id), gatewayId = id(gateway._id);
    const chain = { anchor, exit, gateway, portalId, relayId, gatewayId, linkId };
    if (!fork) return chain;
    const geoGatewayId = id(geoExit.bridgeNode), geoGateway = cards.get(geoGatewayId);
    if (!stockEdge(geoExit, false, true) || geoExit[ownerField] !== undefined || geoExit[desiredField] != null ||
        geoExit[appliedField] != null || !managed(geoGateway, 'bridge') || geoGatewayId === gatewayId ||
        [anchor, exit, geoExit].some(row => row.rebuildRelayPrimaryProbe != null)) return null;
    if (anchor[desiredField] == null && anchor[appliedField] == null) {
        const detached = forkInventory(links, [portalId, relayId, gatewayId, geoGatewayId]);
        if (detached.length !== 3 || !detached.every(row => [anchor, exit, geoExit].includes(row))) return null;
    }
    return { ...chain, geoExit, geoGateway, geoGatewayId };
}

function readOwned(store, chain) {
    const { links } = store;
    const { anchor, linkId, portalId, relayId, gatewayId, geoExit, geoGatewayId } = chain;
    const desired = marker(anchor[desiredField]);
    const applied = marker(anchor[appliedField]);
    need(!desired || !applied || equal(desired, applied));
    const owned = links.filter(row => id(row[ownerField]) === linkId);
    const current = desired ?? applied;
    if (!current) {
        need(owned.length === 0);
        return { desired, applied, owned };
    }
    const { nodeId, inboundLinkId, outboundLinkId, geoOutboundLinkId } = current;
    need(Boolean(geoExit) === Boolean(geoOutboundLinkId) && ![portalId, relayId, gatewayId, geoGatewayId].includes(nodeId));
    const inbound = owned.find(row => id(row._id) === inboundLinkId);
    const outbound = owned.find(row => id(row._id) === outboundLinkId);
    const geoOutbound = geoExit && owned.find(row => id(row._id) === geoOutboundLinkId);
    need(owned.length === (geoExit ? 3 : 2) && inbound && outbound
        && same(inbound.portalNode, portalId) && same(inbound.bridgeNode, nodeId)
        && same(outbound.portalNode, nodeId) && same(outbound.bridgeNode, gatewayId)
        && (!geoExit || geoOutbound && same(geoOutbound.portalNode, nodeId) && same(geoOutbound.bridgeNode, geoGatewayId))
        && owned.every(row => stockEdge(row, false, row === geoOutbound) && row[desiredField] === undefined && row[appliedField] === undefined));
    if (geoExit) proveDesiredBranch(store, chain, current);
    if (applied) {
        need(owned.every(row => row.rebuildApplied && equal(row.rebuildApplied, appliedLink(row))));
    } else {
        need(owned.every(row => row.rebuildApplied === null && row.rebuildApplyEpoch === undefined
            && row.rebuildAppliedMainSha256 === undefined && row.rebuildKcpApplied === undefined
            && row.rebuildAppliedExit === undefined && row.rebuildAppliedPathGroup === undefined));
        if (geoExit) need(owned.every(row => row.status === 'pending' && row.autoDeploy === false));
    }
    return { desired, applied, owned };
}

function emptyList(value) {
    return value == null || Array.isArray(value) && value.length === 0;
}

function absentState(row) {
    return row.status === 'not_installed' && row.desiredState === 'absent'
        && !row.routeGroup && !row.operationId && !row.installedAt && !row.backupId && !row.activePathKey
        && row.rebuildInstallToken === undefined && row.rebuildMachineId === undefined && row.rebuildAppliedAccountMap === undefined;
}

const reserveUse = (row, nodeId) => incident(row, nodeId) || id(row[desiredField]?.nodeId) === nodeId
    || id(row[appliedField]?.nodeId) === nodeId;
const busyComponent = (store, nodeId, remaining = store.links) => {
    if (!remaining.some(row => live(row) && incident(row, nodeId))) return;
    const ids = componentFor(remaining, [nodeId]);
    return { ids, links: forkInventory(remaining, ids), nodes: store.nodes.filter(row => ids.includes(id(row._id))) };
};

function requireBusyDirectIpv4(rows, nodeId, owned, branchFamilies, states) {
    if (branchFamilies.includes(6) && rows.some(row => live(row) && incident(row, nodeId) &&
        !owned.has(id(row._id))) && states.some(row => same(row.node, nodeId) && isSimpleForkDirectState(row))) {
        throw fail('REBUILD_RELAY_RESERVE_BUSY_IPV4_ONLY');
    }
}

function requireDraftFamily(store, chain, selection, nodeId) {
    requireBusyDirectIpv4(store.links, nodeId, new Set(selection.owned.map(row => id(row._id))),
        [chain.anchor, chain.exit, chain.geoExit].map(row => row?.ipVersion ?? 4), store.states);
}

function available(store, card, owned, chain) {
    const nodeId = id(card._id);
    if (!managed(card, 'relay') || typeof card.ip !== 'string' || !card.ip || card.ip.trim() !== card.ip
        || !emptyList(card.xray?.extraInbounds) || !emptyList(card.rebuildExtraInboundRelayExitPins)) return false;
    let identity;
    try { identity = mainCardIdentity(card); } catch { return false; }
    if (!identity.machineId || !identity.sshHostKeySha256) return false;
    if (store.nodes.some(other => other !== card && ((typeof other.ip === 'string' && other.ip.toLowerCase() === card.ip.toLowerCase())
        || (other.machineId ?? other.ssh?.machineId) === identity.machineId))) return false;
    const states = store.states.filter(row => same(row.node, nodeId));
    const direct = states.length === 1 && isSimpleForkDirectState(states[0]) && states[0].rebuildMachineId === identity.machineId;
    if (states.length > 1 || !states.every(row => absentState(row) || chain?.geoExit && direct)) return false;
    const remaining = store.links.filter(row => !owned.includes(row));
    if (!remaining.some(row => reserveUse(row, nodeId))) return true;
    if (!chain?.geoExit || !direct) return false;
    const busy = busyComponent(store, nodeId, remaining);
    if (!busy || remaining.some(row => reserveUse(row, nodeId) && !busy.links.includes(row))) return false;
    const { ids, links: own } = busy;
    return !ids.some(id => [chain.portalId, chain.relayId, chain.gatewayId, chain.geoGatewayId].includes(id)) &&
        own.length > 0 && own.some(row => same(row.portalNode, nodeId) && row.geoRouting?.enabled !== true) &&
        own.every(row => stockEdge(row, false, row.geoRouting?.enabled === true) && confirmedStatuses.has(row.status) &&
            row.rebuildDesiredEdited !== true && row[desiredField] == null && row[appliedField] == null && row[ownerField] === undefined);
}

// Candidate only: no reserve markers or links are written by the chain draft.
// The stock reserve editor must still prove an applied scope before Save.
async function requireAvailableReserveRelay(models, { nodeId, portalId, gatewayId, ingressFamily, exitFamily, geoGatewayId, geoFamily }, session) {
    const store = await inventory(models, { session });
    const card = store.cards.get(nodeId);
    need(card && available(store, card, []), 'REBUILD_CHAIN_DRAFT_RESERVE_UNAVAILABLE');
    requireReserveAddress(ingressFamily, store.cards.get(portalId), card);
    requireReserveAddress(exitFamily, card, store.cards.get(gatewayId));
    if (geoGatewayId) requireReserveAddress(geoFamily, card, store.cards.get(geoGatewayId));
}

function choices(store, chain, { desired, applied, owned }) {
    if (applied && !desired) return [];
    return store.nodes.filter(card => ![chain.portalId, chain.relayId, chain.gatewayId, chain.geoGatewayId].includes(id(card._id))
        && (desired ? id(card._id) === desired.nodeId && available(store, card, owned.concat(chain.anchor), chain)
            : available(store, card, [], chain)))
        .sort(byId).map(card => ({ nodeId: id(card._id), name: sanitizeSubscriptionLabel(card.name) }));
}

function response(store, chain, state = readOwned(store, chain)) {
    return { linkId: chain.linkId, gatewayId: chain.gatewayId, gatewayName: sanitizeSubscriptionLabel(chain.gateway.name),
        ...(chain.geoExit && { geoGatewayId: chain.geoGatewayId, geoGatewayName: sanitizeSubscriptionLabel(chain.geoGateway.name) }),
        reserveNodeId: state.desired?.nodeId ?? null, appliedReserveNodeId: state.applied?.nodeId ?? null,
        options: choices(store, chain, state) };
}

async function readRelayReserveDraft(models, relayId) {
    const store = await inventory(models);
    const chains = [];
    for (const row of store.links.filter(row => same(row.bridgeNode, relayId)).sort(byId)) {
        const chain = primary(store, row, models.allowSimpleFork);
        if (!chain) continue;
        chains.push(response(store, chain));
    }
    return { chains };
}

// Strip only this feature's explicit empty markers when validating an earlier
// stock snapshot. This also allows a never-applied add/withdraw/add sequence.
function withoutEmptyReserve(row) {
    const next = { ...row };
    for (const key of [desiredField, appliedField]) if (next[key] === null) delete next[key];
    return next;
}

function stockSnapshotInput(store, chain) {
    const ids = new Set(componentFor(store.links, [chain.portalId]));
    const links = store.links.filter(row => live(row) && (ids.has(id(row.portalNode)) || ids.has(id(row.bridgeNode))));
    const nodes = store.nodes.filter(node => ids.has(id(node._id)));
    const followRelayStates = store.states.filter(row => ids.has(id(row.node)) && !absentState(row));
    const proveReserveStock = () => {
        need(forkInventory(store.links, [...ids]).every(row => links.includes(row)) &&
            followRelayStates.every(row => row.routeGroup == null && !row.activePathKey));
        proveDetachedReserveStock({ nodes, links: links.map(withoutEmptyReserve), linkId: chain.linkId,
            primaryExitId: id(chain.exit._id), geoExitId: id(chain.geoExit?._id) });
        if (followRelayStates.some(row => Object.hasOwn(row, 'rebuildAppliedAccountMap'))) throw snapshotRefusal(snapshotAccountState);
        return followRelayStates;
    };
    return { nodes, links, followRelayStates, proveReserveStock };
}

async function proveStockSnapshot(Link, store, chain, session) {
    if (chain.geoExit) need([chain.anchor, chain.exit, chain.geoExit].every(row =>
        confirmedStatuses.has(row.status) && equal(row.rebuildApplied, appliedLink(row))));
    const { nodes, links, followRelayStates, proveReserveStock } = stockSnapshotInput(store, chain);
    const snapshot = await createLinkScopeSnapshotStore({ Link }).read({ nodes, links, session, proveReserveStock });
    need(snapshot);
    const { dialerVersions, bridgesWithClientInbound } = linkScopeCompositionHints(snapshot);
    need(followRelayStates.every(row => row.rebuildAppliedAccountMap === undefined && row.routeGroup == null && !row.activePathKey));
    const composition = { dialerVersions, bridgesWithClientInbound, followRelayStates };
    // A stock follow-relay receipt can carry both the observed installed MAIN
    // pin and the earlier source-link pin. The latter still binds the raw rows.
    const observed = snapshot.profiles.map(row => {
        need(sha256(row.sha256));
        if (row.installBaseMainSha256 !== undefined) {
            need(sha256(row.installBaseMainSha256) && row.installBaseMainSha256 !== row.sha256 && row.profile === 'main'
                && followRelayStates.some(state => same(state.node, row.nodeId)));
        }
        return { nodeId: row.nodeId, profile: row.profile, sha256: row.installBaseMainSha256 ?? row.sha256 };
    });
    const { relayReserveSourcePins, ...base } = snapshotProfileEvidence(snapshot);
    const retainedSourcePins = reserveSnapshotPins(snapshot, links, chain.portalId, [chain.linkId]);
    const current = rows => createAppliedLinkScopeSnapshot({ nodes, links: rows, observed, composition, retainedSourcePins });
    const expected = { ...base, profiles: observed };
    need(equal(expected, current(links)) || equal(expected, current(links.map(withoutEmptyReserve))));
}

function allocatePort(store, listenerId, peerId) {
    const busy = new Set();
    for (const nodeId of [listenerId, peerId]) {
        const card = store.cards.get(nodeId);
        for (const port of [card.port ?? 443, card.xray?.apiPort ?? 61000, card.xray?.agentPort ?? 62080,
            ...(card.xray?.extraInbounds ?? []).map(row => row.port)]) busy.add(port);
    }
    for (const row of store.links) if (incident(row, listenerId) || incident(row, peerId)) {
        busy.add(row.tunnelPort);
        busy.add(row.rebuildApplied?.port);
    }
    for (let port = 10086; port <= 65535; port++) if (!busy.has(port)) return port;
    throw fail(UNPROVED);
}

function buildBranch(Link, store, chain, nodeId) {
    const reserve = store.cards.get(nodeId);
    const exitFamily = chain.exit.ipVersion ?? 4;
    requireReserveAddress(chain.anchor.ipVersion ?? 4, store.cards.get(chain.portalId), reserve);
    requireReserveAddress(exitFamily, reserve, chain.gateway);
    const geoFamily = chain.geoExit?.ipVersion ?? 4;
    if (chain.geoExit) requireReserveAddress(geoFamily, reserve, chain.geoGateway);
    const priority = store.links.filter(row => same(row.portalNode, chain.portalId))
        .reduce((max, row) => Math.max(max, row.priority ?? 100), 100) + 10;
    need(Number.isSafeInteger(priority));
    const now = new Date();
    const branch = [];
    const build = (source, target, name, linkPriority, ipVersion, geoRouting) => {
        const occupied = chain.geoExit ? { ...store, links: [...store.links, ...branch] } : store;
        const row = new Link({
            name, portalNode: source, bridgeNode: target, mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless',
            tunnelSecurity: 'none', tunnelEncryption: 'vless-enc', tunnelUuid: randomUUID(),
            tunnelPort: allocatePort(occupied, source, target), priority: linkPriority, active: true, ipVersion,
            rebuildApplied: null, [ownerField]: chain.anchor._id, createdAt: now, updatedAt: now, __v: 0,
            ...(geoRouting && { geoRouting }),
        });
        // Mongoose normally supplies empty selector arrays. Preserve their
        // absence when copying an older Geo row, as well as raw values/order.
        if (geoRouting) for (const key of ['domains', 'geoip']) {
            if (!Object.hasOwn(geoRouting, key)) row.set(`geoRouting.${key}`, undefined);
        }
        branch.push(row);
    };
    build(chain.portalId, nodeId, 'Relay reserve ingress', priority, chain.anchor.ipVersion);
    build(nodeId, chain.gatewayId, 'Relay reserve exit', 100, exitFamily);
    if (chain.geoExit) build(nodeId, chain.geoGatewayId, 'Relay reserve Geo exit', 100, geoFamily, chain.geoExit.geoRouting);
    return branch;
}

function proveDesiredBranch(store, chain, desired) {
    // The stock topology planner validates ownership, paths and extra-inbound
    // dependencies. Null desired markers are absent from that graph input.
    const links = store.links.map(row => row === chain.anchor ? { ...row, [desiredField]: desired } : withoutEmptyReserve(row));
    const ids = componentFor(links, [chain.portalId]);
    const allowSimpleFork = Boolean(chain.geoExit);
    if (allowSimpleFork) {
        // Exact census also refuses applied or deleting links omitted by the
        // live graph. Additional rows must belong to the disjoint DIRECT side.
        const relevant = forkInventory(links, ids);
        need(relevant.every(live));
    }
    const graph = compileRebuildGraph({ nodes: store.nodes, links, affectedNodeIds: ids, refuseAmbiguousDefault: true, allowSimpleFork });
    const plan = planRelayReserveTopology(graph, { allowSimpleFork }).get(chain.linkId);
    need(plan && id(plan.primaryExit.link._id) === id(chain.exit._id));
    if (allowSimpleFork) {
        need(plan.primaryGeoExit?.id === id(chain.geoExit._id) && ids.length === 4 + (plan.own?.nodeIds.length ?? 1) &&
            forkInventory(links, ids).length === 6 + (plan.own?.edges.length ?? 0));
    }
}

function proposedBranch(Link, store, chain, nodeId) {
    const members = buildBranch(Link, store, chain, nodeId);
    const [inbound, outbound, geoOutbound] = members;
    const desired = { nodeId: new Types.ObjectId(nodeId), inboundLinkId: inbound._id, outboundLinkId: outbound._id,
        ...(geoOutbound && { geoOutboundLinkId: geoOutbound._id }) };
    const rows = members.map(doc => doc.toObject({ transform: false }));
    const extended = [...store.links, ...rows];
    proveDesiredBranch({ ...store, links: extended }, chain, desired);
    return { members, desired, rows, links: extended.map(row => row === chain.anchor ? { ...row, [desiredField]: desired } : row) };
}

// Build the same desired rows as Save, without inserting any of them.
async function proposeRelayReserveDraft(models, linkId, nodeId, links) {
    const store = await inventory(models, { privateLinks: true, links });
    const anchor = store.links.find(row => id(row._id) === linkId);
    need(anchor, 'REBUILD_LINK_NOT_FOUND');
    const chain = primary(store, anchor, true);
    need(chain);
    const state = readOwned(store, chain);
    need(!state.desired && !state.applied);
    requireDraftFamily(store, chain, state, nodeId);
    if (!choices(store, chain, state).some(option => option.nodeId === nodeId)) {
        const card = store.cards.get(nodeId);
        if (managed(card, 'relay') && ![chain.relayId, chain.portalId, chain.gatewayId, chain.geoGatewayId].includes(nodeId) &&
            (store.links.some(row => reserveUse(row, nodeId)) || store.states.some(row => same(row.node, nodeId) && !absentState(row)))) {
            throw fail('REBUILD_RELAY_RESERVE_R2_NOT_IDLE');
        }
        throw fail(UNPROVED);
    }
    return proposedBranch(models.Link, store, chain, nodeId).links;
}

function saveShape(body) {
    need(body && Object.getPrototypeOf(body) === Object.prototype && Reflect.ownKeys(body).length === 1
        && Object.hasOwn(body, 'nodeId'), 'REBUILD_INVALID_REQUEST');
    if (body.nodeId === null) return null;
    need(typeof body.nodeId === 'string' && /^[a-f\d]{24}(?![\s\S])/i.test(body.nodeId), 'REBUILD_INVALID_REQUEST');
    return body.nodeId.toLowerCase();
}

function readback(store, linkId, allowSimpleFork) {
    const row = store.links.find(row => id(row._id) === linkId);
    need(row, 'REBUILD_LINK_NOT_FOUND');
    const chain = primary(store, row, allowSimpleFork);
    need(chain);
    const state = readOwned(store, chain);
    return { result: response(store, chain, state), rows: [row, chain.exit, ...(chain.geoExit ? [chain.geoExit] : []),
        ...state.owned.sort(byId)].map(linkSnapshotBytes) };
}

async function saveRelayReserveDraft({ service, Link, Node, State, allowSimpleFork }, linkId, body, progress) {
    const nodeId = saveShape(body);
    need(Link.db && Link.db === Node.db && Link.db === State.db && typeof Link.db.transaction === 'function');
    const models = { Link, Node, State };
    return service.locks.run(async verify => {
        const checked = async () => need(await verify() !== false, 'REBUILD_LOCK_LOST');
        if (nodeId !== null && typeof service.captureMissingReserveStock === 'function') {
            const opening = await inventory(models, { privateLinks: true });
            const anchor = opening.links.find(row => id(row._id) === linkId);
            need(anchor, 'REBUILD_LINK_NOT_FOUND');
            const chain = primary(opening, anchor, allowSimpleFork);
            need(chain);
            const state = readOwned(opening, chain);
            requireDraftFamily(opening, chain, state, nodeId);
            need(choices(opening, chain, state).some(option => option.nodeId === nodeId));
            if (!state.desired) {
                try { await proveStockSnapshot(Link, opening, chain); }
                catch (error) {
                    if (reserveSnapshotRefusalFor(error)?.code !== reserveSnapshotMissing || busyComponent(opening, nodeId)) throw error;
                    const stock = stockSnapshotInput(opening, chain);
                    const scope = new Set([...stock.nodes.map(row => id(row._id)), nodeId]);
                    const evidence = store => forkInventory(store.links, [...scope]).sort(byId)
                        .map(row => [linkSnapshotBytes(row), row.status, row.rebuildDesiredEdited]);
                    const admitted = evidence(opening);
                    const reserve = opening.cards.get(nodeId);
                    const reservePin = mainCardIdentity(reserve);
                    const stateEvidence = store => store.states.filter(row => scope.has(id(row.node))).sort((a,b)=>id(a.node).localeCompare(id(b.node)));
                    const beforeStates = stateEvidence(opening);
                    return service.captureMissingReserveStock({ ...stock, reserveId: nodeId, verify, progress, async check(session) {
                        const fresh = await inventory(models, { session, privateLinks: true });
                        const card = fresh.cards.get(nodeId);
                        need(equal(evidence(fresh), admitted) && equal(stateEvidence(fresh), beforeStates) && card &&
                            available(fresh, card, [], chain) && equal(mainCardIdentity(card), reservePin) &&
                            card.ip === reserve.ip && card.ipv6 === reserve.ipv6 && equal(card.ssh, reserve.ssh), 'REBUILD_LINK_CHANGED');
                    } }, persistDraft);
                }
            }
        }
        return persistDraft();

        async function persistDraft() {
            progress?.advance?.('draft-save');
            progress?.plan?.(['draft-save','finish']);
            const expected = await Link.db.transaction(async session => {
                await checked();
                const store = await inventory(models, { session, privateLinks: true });
                const anchor = store.links.find(row => id(row._id) === linkId);
                need(anchor, 'REBUILD_LINK_NOT_FOUND');
                const chain = primary(store, anchor, allowSimpleFork);
                need(chain);
                const state = readOwned(store, chain);
                if (nodeId !== null) {
                    requireDraftFamily(store, chain, state, nodeId);
                    need(choices(store, chain, state).some(option => option.nodeId === nodeId));
                    if (state.desired) return readback(store, linkId, allowSimpleFork);
                    await proveStockSnapshot(Link, store, chain, session);
                    const own = busyComponent(store, nodeId);
                    // Save does not manufacture either predecessor. Prepare
                    // and Add prove the complete live profiles under the fence.
                    if (own) need(await createLinkScopeSnapshotStore({ Link }).read({ ...own, session }));
                } else if (!state.desired) {
                    return readback(store, linkId, allowSimpleFork);
                }

                let desired = null;
                const options = { session, runValidators: true, timestamps: false };
                const staged = [];
                if (nodeId !== null) {
                    const { members, desired: marker, rows: branch } = proposedBranch(Link, store, chain, nodeId);
                    desired = marker;
                    await checked();
                    const inserted = await Link.insertMany(members, { session, ordered: true, rawResult: true });
                    need(inserted.acknowledged === true && inserted.insertedCount === members.length
                        && members.every((member, i) => same(inserted.insertedIds[i], member._id)));
                    staged.push(...branch);
                } else if (!state.applied) {
                    await checked();
                    const removed = await Link.deleteMany({ _id: { $in: state.owned.map(row => row._id) }, [ownerField]: anchor._id,
                        rebuildApplied: { $eq: null, $exists: true } }, { session });
                    need(removed.acknowledged === true && removed.deletedCount === state.owned.length);
                }
                await checked();
                const saved = await Link.updateOne({ _id: anchor._id }, { $set: { [desiredField]: desired } }, options);
                need(saved.acknowledged === true && saved.matchedCount === 1 && saved.modifiedCount === 1);
                const intended = { ...store, links: store.links.filter(row => nodeId !== null || state.applied || !state.owned.includes(row))
                    .map(row => row === anchor ? { ...row, [desiredField]: desired } : row).concat(staged) };
                const expected = readback(intended, linkId, allowSimpleFork);
                const observed = await inventory(models, { session, privateLinks: true });
                need(equal(readback(observed, linkId, allowSimpleFork), expected), 'REBUILD_LINK_CHANGED');
                await checked();
                return expected;
            }, { readPreference: 'primary', readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
            const observed = readback(await inventory(models, { privateLinks: true }), linkId, allowSimpleFork);
            await checked();
            need(equal(expected, observed), 'REBUILD_LINK_CHANGED');
            return observed.result;
        }
    });
}

module.exports = { readRelayReserveDraft, saveRelayReserveDraft, proposeRelayReserveDraft, requireAvailableReserveRelay, requireBusyDirectIpv4, isStockReserveEdge: stockEdge };
