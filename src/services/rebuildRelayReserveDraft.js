'use strict';

const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { Types } = require('mongoose');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { planRelayReserveTopology, requireReserveAddress } = require('./rebuildRelayReserveTopology');
const { hasSettledSingleHopPathGroup } = require('./rebuildPathGroup');
const { componentFor } = require('./rebuildCoordinator');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { appliedLink } = require('./rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, linkScopeCompositionHints } = require('./rebuildShortLinkScope');
const { reserveSnapshotPins } = require('./rebuildRelayReserveScope');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { sanitizeSubscriptionLabel } = require('../utils/cascadePublish');

const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
const fail = code => Object.assign(new Error(code), { code });
const need = (condition, code = UNPROVED) => { if (!condition) throw fail(code); };
const desiredField = 'rebuildRelayReserve';
const appliedField = 'rebuildAppliedRelayReserve';
const ownerField = 'rebuildRelayReserveFor';
const markerKeys = ['nodeId', 'inboundLinkId', 'outboundLinkId'];
const nodeFields = '_id name type role cascadeRole active useCustomConfig ip ipv6 port machineId sshHostKeySha256 '
    + 'ssh.port ssh.username ssh.machineId ssh.hostKeySha256 xray.apiPort xray.agentPort xray.extraInbounds +rebuildExtraInboundRelayExitPins';
const linkFields = '_id portalNode bridgeNode source target active rebuildDelete lifecycle mode tunnelProtocol tunnelTransport '
    + 'priority geoRouting rebuildExit ipVersion dualStack returnDelaySec pathGroup routeId tunnelPort tunnelUuid rebuildRelayReserve rebuildRelayReserveFor rebuildRelayPrimaryProbe '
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
const stockEdge = (row, primaryExit = false) => live(row) && (row.mode === undefined || row.mode === 'reverse')
    && (row.tunnelProtocol ?? 'vless') === 'vless' && (row.tunnelTransport ?? 'tcp') === 'tcp'
    && (row.geoRouting?.enabled == null || row.geoRouting.enabled === false) && row.source === undefined && row.target === undefined
    && row.rebuildExit == null && row.rebuildAppliedExit == null && row.routeId == null && [4, 6].includes(row.ipVersion ?? 4)
    && ((row.dualStack == null || row.dualStack === false) && row.pathGroup == null && row.rebuildAppliedPathGroup == null
        || primaryExit && hasSettledSingleHopPathGroup(row));

function marker(value) {
    if (value == null) return null;
    need(Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === markerKeys.length
        && markerKeys.every(key => Object.hasOwn(value, key) && id(value[key])));
    const normalized = Object.fromEntries(markerKeys.map(key => [key, id(value[key])]));
    need(normalized.inboundLinkId !== normalized.outboundLinkId);
    return normalized;
}

function read(query, session) {
    return (session ? query.session(session) : query.read('primary').readConcern('majority')).maxTimeMS(5000).lean();
}

async function inventory({ Link, Node, State }, { session, privateLinks = false } = {}) {
    // Full link evidence is internal to the transactional snapshot proof and
    // exact readback. The GET and both responses use explicit projections.
    const links = await read(privateLinks ? Link.find({}, null, { schemaLevelProjections: false }) : Link.find({}).select(linkFields), session);
    const nodes = await read(Node.find({ type: 'xray' }).select(nodeFields), session);
    const states = await read(State.find({}).select('node status desiredState routeGroup operationId installedAt backupId '
        + 'activePathKey routingMode routingVersion tproxyPort secretRevision '
        + '+rebuildInstallToken +rebuildMachineId +rebuildAppliedAccountMap'), session);
    return { links, nodes, states, cards: new Map(nodes.map(row => [id(row._id), row])) };
}

function primary({ links, cards }, anchor) {
    if (!stockEdge(anchor) || anchor[ownerField] !== undefined) return null;
    const portalId = id(anchor.portalNode), relayId = id(anchor.bridgeNode);
    if (!managed(cards.get(portalId), 'portal') || !managed(cards.get(relayId), 'relay')) return null;
    const exits = links.filter(row => live(row) && same(row.portalNode, relayId));
    if (exits.length !== 1) return null;
    const [exit] = exits;
    const gateway = cards.get(id(exit.bridgeNode));
    if (!stockEdge(exit, true) || exit[ownerField] !== undefined || exit[desiredField] != null || exit[appliedField] != null
        || !managed(gateway, 'bridge')) return null;
    return { anchor, exit, gateway, portalId, relayId, gatewayId: id(gateway._id), linkId: id(anchor._id) };
}

function readOwned({ links }, { anchor, linkId, portalId, relayId, gatewayId }) {
    const desired = marker(anchor[desiredField]);
    const applied = marker(anchor[appliedField]);
    need(!desired || !applied || equal(desired, applied));
    const owned = links.filter(row => id(row[ownerField]) === linkId);
    const current = desired ?? applied;
    if (!current) {
        need(owned.length === 0);
        return { desired, applied, owned };
    }
    const { nodeId, inboundLinkId, outboundLinkId } = current;
    need(![portalId, relayId, gatewayId].includes(nodeId));
    const inbound = owned.find(row => id(row._id) === inboundLinkId);
    const outbound = owned.find(row => id(row._id) === outboundLinkId);
    need(owned.length === 2 && inbound && outbound
        && same(inbound.portalNode, portalId) && same(inbound.bridgeNode, nodeId)
        && same(outbound.portalNode, nodeId) && same(outbound.bridgeNode, gatewayId)
        && owned.every(row => stockEdge(row) && row[desiredField] === undefined && row[appliedField] === undefined));
    if (applied) {
        need(owned.every(row => row.rebuildApplied && equal(row.rebuildApplied, appliedLink(row))));
    } else {
        need(owned.every(row => row.rebuildApplied === null && row.rebuildApplyEpoch === undefined
            && row.rebuildAppliedMainSha256 === undefined && row.rebuildKcpApplied === undefined
            && row.rebuildAppliedExit === undefined && row.rebuildAppliedPathGroup === undefined));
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

function available(store, card, owned) {
    const nodeId = id(card._id);
    if (!managed(card, 'relay') || typeof card.ip !== 'string' || !card.ip || card.ip.trim() !== card.ip
        || !emptyList(card.xray?.extraInbounds) || !emptyList(card.rebuildExtraInboundRelayExitPins)) return false;
    let identity;
    try { identity = mainCardIdentity(card); } catch { return false; }
    if (!identity.machineId || !identity.sshHostKeySha256) return false;
    if (store.nodes.some(other => other !== card && ((typeof other.ip === 'string' && other.ip.toLowerCase() === card.ip.toLowerCase())
        || (other.machineId ?? other.ssh?.machineId) === identity.machineId))) return false;
    if (store.links.some(row => !owned.includes(row) && (incident(row, nodeId)
        || id(row[desiredField]?.nodeId) === nodeId || id(row[appliedField]?.nodeId) === nodeId))) return false;
    const states = store.states.filter(row => same(row.node, nodeId));
    return states.length <= 1 && states.every(absentState);
}

// Candidate only: no reserve markers or links are written by the chain draft.
// The stock reserve editor must still prove an applied scope before Save.
async function requireAvailableReserveRelay(models, { nodeId, portalId, gatewayId, ingressFamily, exitFamily }, session) {
    const store = await inventory(models, { session });
    const card = store.cards.get(nodeId);
    need(card && available(store, card, []), 'REBUILD_CHAIN_DRAFT_RESERVE_UNAVAILABLE');
    requireReserveAddress(ingressFamily, store.cards.get(portalId), card);
    requireReserveAddress(exitFamily, card, store.cards.get(gatewayId));
}

function choices(store, chain, { desired, applied, owned }) {
    if (applied && !desired) return [];
    return store.nodes.filter(card => ![chain.portalId, chain.relayId, chain.gatewayId].includes(id(card._id))
        && (desired ? id(card._id) === desired.nodeId && available(store, card, owned.concat(chain.anchor)) : available(store, card, [])))
        .sort(byId).map(card => ({ nodeId: id(card._id), name: sanitizeSubscriptionLabel(card.name) }));
}

function response(store, chain, state = readOwned(store, chain)) {
    return { linkId: chain.linkId, gatewayId: chain.gatewayId, gatewayName: sanitizeSubscriptionLabel(chain.gateway.name),
        reserveNodeId: state.desired?.nodeId ?? null, appliedReserveNodeId: state.applied?.nodeId ?? null,
        options: choices(store, chain, state) };
}

async function readRelayReserveDraft(models, relayId) {
    const store = await inventory(models);
    return { chains: store.links.filter(row => same(row.bridgeNode, relayId)).sort(byId)
        .map(row => primary(store, row)).filter(Boolean).map(chain => response(store, chain)) };
}

// Strip only this feature's explicit empty markers when validating an earlier
// stock snapshot. This also allows a never-applied add/withdraw/add sequence.
function withoutEmptyReserve(row) {
    const next = { ...row };
    for (const key of [desiredField, appliedField]) if (next[key] === null) delete next[key];
    return next;
}

async function proveStockSnapshot(Link, store, chain, session) {
    const ids = new Set(componentFor(store.links, [chain.portalId]));
    const links = store.links.filter(row => live(row) && (ids.has(id(row.portalNode)) || ids.has(id(row.bridgeNode))));
    const nodes = store.nodes.filter(node => ids.has(id(node._id)));
    const snapshot = await createLinkScopeSnapshotStore({ Link }).read({ nodes, links, session });
    need(snapshot);
    const { dialerVersions, bridgesWithClientInbound } = linkScopeCompositionHints(snapshot);
    const followRelayStates = store.states.filter(row => ids.has(id(row.node)) && !absentState(row));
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
    const { relayReserveSourcePins, ...base } = snapshot;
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

function buildPair(Link, store, chain, nodeId) {
    const reserve = store.cards.get(nodeId);
    const exitFamily = chain.exit.ipVersion ?? 4;
    requireReserveAddress(chain.anchor.ipVersion ?? 4, store.cards.get(chain.portalId), reserve);
    requireReserveAddress(exitFamily, reserve, chain.gateway);
    const priority = store.links.filter(row => same(row.portalNode, chain.portalId))
        .reduce((max, row) => Math.max(max, row.priority ?? 100), 100) + 10;
    need(Number.isSafeInteger(priority));
    const now = new Date();
    const build = (source, target, name, linkPriority, ipVersion) => new Link({
        name, portalNode: source, bridgeNode: target, mode: 'reverse', tunnelTransport: 'tcp', tunnelProtocol: 'vless',
        tunnelSecurity: 'none', tunnelEncryption: 'vless-enc', tunnelUuid: randomUUID(),
        tunnelPort: allocatePort(store, source, target), priority: linkPriority, active: true, ipVersion,
        rebuildApplied: null, [ownerField]: chain.anchor._id, createdAt: now, updatedAt: now, __v: 0,
    });
    return [build(chain.portalId, nodeId, 'Relay reserve ingress', priority, chain.anchor.ipVersion),
        build(nodeId, chain.gatewayId, 'Relay reserve exit', 100, exitFamily)];
}

function proveDesiredPair(store, chain, desired) {
    // The stock topology planner validates ownership, paths and extra-inbound
    // dependencies. Null desired markers are absent from that graph input.
    const links = store.links.map(row => row === chain.anchor ? { ...row, [desiredField]: desired } : withoutEmptyReserve(row));
    const ids = componentFor(links, [chain.portalId]);
    const graph = compileRebuildGraph({ nodes: store.nodes, links, affectedNodeIds: ids, refuseAmbiguousDefault: true });
    const plan = planRelayReserveTopology(graph).get(chain.linkId);
    need(plan && id(plan.primaryExit.link._id) === id(chain.exit._id));
}

function saveShape(body) {
    need(body && Object.getPrototypeOf(body) === Object.prototype && Reflect.ownKeys(body).length === 1
        && Object.hasOwn(body, 'nodeId'), 'REBUILD_INVALID_REQUEST');
    if (body.nodeId === null) return null;
    need(typeof body.nodeId === 'string' && /^[a-f\d]{24}(?![\s\S])/i.test(body.nodeId), 'REBUILD_INVALID_REQUEST');
    return body.nodeId.toLowerCase();
}

function readback(store, linkId) {
    const row = store.links.find(row => id(row._id) === linkId);
    need(row, 'REBUILD_LINK_NOT_FOUND');
    const chain = primary(store, row);
    need(chain);
    const state = readOwned(store, chain);
    return { result: response(store, chain, state), rows: [row, chain.exit, ...state.owned.sort(byId)].map(linkSnapshotBytes) };
}

async function saveRelayReserveDraft({ service, Link, Node, State }, linkId, body) {
    const nodeId = saveShape(body);
    need(Link.db && Link.db === Node.db && Link.db === State.db && typeof Link.db.transaction === 'function');
    const models = { Link, Node, State };
    return service.locks.run(async verify => {
        const checked = async () => need(await verify() !== false, 'REBUILD_LOCK_LOST');
        const expected = await Link.db.transaction(async session => {
            await checked();
            const store = await inventory(models, { session, privateLinks: true });
            const anchor = store.links.find(row => id(row._id) === linkId);
            need(anchor, 'REBUILD_LINK_NOT_FOUND');
            const chain = primary(store, anchor);
            need(chain);
            const state = readOwned(store, chain);
            if (nodeId !== null) {
                need(choices(store, chain, state).some(option => option.nodeId === nodeId));
                if (state.desired) return readback(store, linkId);
                await proveStockSnapshot(Link, store, chain, session);
            } else if (!state.desired) {
                return readback(store, linkId);
            }

            let desired = null;
            const options = { session, runValidators: true, timestamps: false };
            const staged = [];
            if (nodeId !== null) {
                const [inbound, outbound] = buildPair(Link, store, chain, nodeId);
                desired = { nodeId: new Types.ObjectId(nodeId), inboundLinkId: inbound._id, outboundLinkId: outbound._id };
                const pair = [inbound, outbound].map(doc => doc.toObject({ transform: false }));
                proveDesiredPair({ ...store, links: [...store.links, ...pair] }, chain, desired);
                await checked();
                const inserted = await Link.insertMany([inbound, outbound], { session, ordered: true, rawResult: true });
                need(inserted.acknowledged === true && inserted.insertedCount === 2
                    && same(inserted.insertedIds[0], inbound._id) && same(inserted.insertedIds[1], outbound._id));
                staged.push(...pair);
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
            const expected = readback(intended, linkId);
            const observed = await inventory(models, { session, privateLinks: true });
            need(equal(readback(observed, linkId), expected), 'REBUILD_LINK_CHANGED');
            await checked();
            return expected;
        }, { readPreference: 'primary', readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
        const observed = readback(await inventory(models, { privateLinks: true }), linkId);
        await checked();
        need(equal(expected, observed), 'REBUILD_LINK_CHANGED');
        return observed.result;
    });
}

module.exports = { readRelayReserveDraft, saveRelayReserveDraft, requireAvailableReserveRelay, isStockReserveEdge: stockEdge };
