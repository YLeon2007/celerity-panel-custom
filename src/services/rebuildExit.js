'use strict';

const { Types: { ObjectId } } = require('mongoose');
const { compileRebuildGraph, PORTAL_EXIT_AMBIGUOUS } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExit, PORTAL_EXIT_INVALID } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const PORTAL_EXIT_UNSUPPORTED = 'REBUILD_PORTAL_EXIT_UNSUPPORTED';
const fail = code => Object.assign(new Error(code), { code });
const hex = /^[a-f0-9]{24}(?![\s\S])/i;
const id = value => typeof value === 'string' && hex.test(value) ? value.toLowerCase()
    : value instanceof ObjectId ? value.toHexString() : undefined;
const plain = value => value !== null && typeof value === 'object'
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const plainName = value => typeof value === 'string'
    ? value.replace(/[\p{Cc}\p{Cf}<>]/gu, '').trim().slice(0, 120) : '';
const role = node => node?.role ?? node?.cascadeRole;

function inputExit(body) {
    if (!plain(body) || Object.keys(body).some(key => key.startsWith('$') || key.includes('.')
        || key.includes('[') || ['__proto__', 'constructor', 'prototype', 'rebuildAppliedExit', 'appliedRebuildExit'].includes(key))) {
        throw fail('REBUILD_INVALID_REQUEST');
    }
    if (!Object.hasOwn(body, 'rebuildExit')) return undefined;
    const selector = body.rebuildExit;
    if (selector === null) return null;
    if (!plain(selector) || !Object.hasOwn(selector, 'nodeId')
        || (selector.nodeId !== null && (typeof selector.nodeId !== 'string' || !id(selector.nodeId)))) {
        throw fail(PORTAL_EXIT_INVALID);
    }
    return asExit(normalizeRebuildExit({ ...selector, nodeId: selector.nodeId === null ? null : id(selector.nodeId) }));
}

const asExit = value => value?.nodeId === null ? null : value;

// Strictly project stored data; undefined means absent or unrecognized.
function storedExit(value) {
    try { return asExit(normalizeRebuildExit(value)); }
    catch { return undefined; }
}

function sameExit(a, b) {
    return a?.nodeId === b?.nodeId && a?.relayGeo === b?.relayGeo;
}

function validReceipt(receipt) {
    return plain(receipt) && Object.keys(receipt).length === 5 && !!id(receipt.listener)
        && ['reverse', 'forward'].includes(receipt.mode)
        && (receipt.protocol === 'vless' || (receipt.mode === 'forward' && receipt.protocol === 'vmess'))
        && Number.isInteger(receipt.port) && receipt.port >= 1 && receipt.port <= 65535
        && typeof receipt.uuid === 'string' && /^\S+$/.test(receipt.uuid);
}

function exitDto(row, rebuild) {
    if (!rebuild) return {};
    const desired = storedExit(row.rebuildExit);
    const applied = validReceipt(row.rebuildApplied) ? storedExit(row.rebuildAppliedExit) : undefined;
    return { ...(desired !== undefined ? { rebuildExit: desired } : row.rebuildExit === undefined ? { rebuildExit: null } : {}),
        ...(applied !== undefined ? { appliedRebuildExit: applied } : {}) };
}

async function validateExit({ Link, Node, selector, from, to, ingress, componentFor }) {
    if (!selector) return;
    const invalid = () => fail(PORTAL_EXIT_INVALID);
    const fromId = id(from._id), relayId = id(to._id), ingressId = id(ingress._id);
    const targetId = selector.nodeId;
    if (role(from) !== 'portal' || role(to) !== 'relay' || from.useCustomConfig || to.useCustomConfig
        || ingress.active !== true || targetId === fromId || targetId === relayId) throw invalid();
    const inventory = await Link.find({ active: true })
        .select('portalNode bridgeNode active rebuildDelete lifecycle mode tunnelProtocol priority geoRouting').lean();
    // Validate the proposed ingress in its desired graph, not in a two-node
    // sample that cannot see shadowed ingress routes or a second relay hop.
    // Other pending picks don't affect reachability and aren't being edited here.
    const link = { ...ingress, rebuildExit: selector };
    const links = [...inventory.filter(row => id(row._id) !== ingressId && !row.rebuildDelete
        && row.lifecycle?.state !== 'deleting'), link];
    const scope = new Set(componentFor(links, [fromId, relayId]));
    const peers = [...scope].filter(nodeId => nodeId !== fromId && nodeId !== relayId);
    const nodes = [from, to, ...await Node.find({ _id: { $in: peers } })
        .select('role cascadeRole type active useCustomConfig').lean()];
    const target = nodes.find(node => id(node._id) === targetId);
    if (role(target) !== 'bridge' || target.type !== 'xray'
        || target.active !== true || target.useCustomConfig) throw invalid();
    try {
        compileRebuildGraph({ nodes, links: links.filter(row => scope.has(id(row.portalNode)) && scope.has(id(row.bridgeNode))) });
    } catch (error) {
        throw [PORTAL_EXIT_UNSUPPORTED, PORTAL_EXIT_AMBIGUOUS].includes(error?.code) ? fail(error.code) : invalid();
    }
}

const inUseRefusals = new WeakMap();
const exitRefusalForError = error => inUseRefusals.get(error);
const exitBlockers = new WeakMap();
const exitBlockerForError = error => exitBlockers.get(error);
const extraInboundExitRefusals = new WeakSet();
const isExtraInboundExitRefusal = error => extraInboundExitRefusals.has(error);
const primary = query => query.read('primary').readConcern('majority');
const scopedRead = (query, session) => session ? query.session(session).maxTimeMS(5000) : primary(query);
const liveEdge = row => row.active === true && row.rebuildDelete !== true && row.lifecycle?.state !== 'deleting';

const pinRows = (Link, filter) => primary(Link.find(filter)
    .select('_id portalNode bridgeNode active lifecycle rebuildDelete rebuildExit rebuildApplied rebuildAppliedExit')).lean();

function pinsMatch(row, matches) {
    const desired = id(row.rebuildExit?.nodeId), applied = id(row.rebuildAppliedExit?.nodeId);
    // Even a malformed non-null tunnel receipt does not prove an old pin is
    // gone. Only public known-applied projection requires a valid receipt.
    return (liveEdge(row) && desired !== undefined && matches(desired))
        || (row.rebuildApplied != null && applied !== undefined && matches(applied));
}

function selectedExtraInbounds(node, linkIds) {
    const extras = node.xray?.extraInbounds;
    return Array.isArray(extras) ? extras.filter(extra => linkIds.has(id(extra?.exitLinkId))) : [];
}
const extraInboundSelectsLink = (node, linkIds) => selectedExtraInbounds(node, linkIds).length > 0;

function refuseSelectedExtraInboundExit(card, linkIds) {
    const selected = selectedExtraInbounds(card, linkIds);
    if (selected.length) refusePortals([[id(card._id), card.name]], selected.map(extra => extra.inboundTag));
}

async function assertExtraInboundExitsUnused(Node, links, { relayOnly = false, session } = {}) {
    const outgoing = new Map();
    for (const link of links) {
        const source = id(link.portalNode), linkId = id(link._id);
        if (!source || !linkId) continue;
        if (!outgoing.has(source)) outgoing.set(source, new Set());
        outgoing.get(source).add(linkId);
    }
    if (!outgoing.size) return;
    const { PIN_FIELD } = require('./rebuildExtraInboundExitStore');
    const removing = new Set(links.map(link => id(link._id)).filter(Boolean));
    const pinned = { [PIN_FIELD]: { $in: [...removing] } };
    const filter = relayOnly ? pinned : { $or: [{ _id: { $in: [...outgoing.keys()] } }, pinned] };
    const cards = await scopedRead(Node.find(filter)
        .select(`_id name xray.extraInbounds.exitLinkId xray.extraInbounds.inboundTag ${PIN_FIELD}`), session).lean();
    // An exact reference still matters on a disabled or stale card. Another
    // source's selector or another edge to the same bridge is not a reference.
    const portals = [], inboundTags = [];
    for (const card of cards) {
        const linkIds = outgoing.get(id(card._id));
        const selected = !relayOnly && linkIds ? selectedExtraInbounds(card, linkIds) : [];
        if (!selected.length && !card[PIN_FIELD]?.some(value => removing.has(value))) continue;
        portals.push([id(card._id), card.name]);
        inboundTags.push(...selected.map(extra => extra.inboundTag));
    }
    refusePortals(portals, inboundTags);
}

async function assertObservedExtraInboundExitsUnused(Node, links, main) {
    if (!links.length || !Array.isArray(main?.routing?.rules)) return;
    const { EXTRA_INBOUND_RULE_PREFIX, egressTag } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
    const rules = main.routing.rules.filter(rule => typeof rule?.ruleTag === 'string'
        && rule.ruleTag.startsWith(EXTRA_INBOUND_RULE_PREFIX));
    const targets = new Set(rules.map(rule => rule.outboundTag));
    // MAIN has the edge's short tag and may still use the previous mode.
    // Matching either spelling is a veto only, never evidence of ownership.
    const egresses = link => ['forward', 'reverse'].map(mode => egressTag({ id: id(link._id), mode }));
    const selected = links.filter(link => egresses(link).some(tag => targets.has(tag)));
    const used = new Set(selected.flatMap(egresses));
    await refusePinnedPortals(Node, selected, rules.filter(rule => used.has(rule.outboundTag))
        .flatMap(rule => Array.isArray(rule.inboundTag) ? rule.inboundTag : []));
}

// Caller holds the global Rebuild lock. A retired portal link does not imply
// its source portal node is retired; applied references stay live until readback.
async function assertExitsUnused({ Link, Node, removedIds, retiredNodeId, session }) {
    const { assertRelayReserveFree, fields: reserveFields } = require('./rebuildRelayReserveAdmission');
    const removing = new Set(removedIds.map(id).filter(Boolean));
    if (!removing.size) return;
    const rows = await scopedRead(Link.find({ $or: [{ active: true }, { rebuildApplied: { $ne: null } }] })
        .select(`_id portalNode bridgeNode active lifecycle rebuildDelete geoRouting rebuildExit rebuildApplied rebuildAppliedExit ${reserveFields}`), session).lean();
    const selected = rows.filter(row => removing.has(id(row._id)));
    if (selected.length) await assertPortalPathExitsUnused(Node, rows, removing, retiredNodeId, session);
    const found = new Set(selected.map(row => id(row._id)));
    const missing = [...removing].filter(linkId => !found.has(linkId));
    // The old path census omits inactive, unapplied rows. An exact desired
    // reference must not be bypassed by an inactive draft or tombstone.
    if (missing.length) selected.push(...await scopedRead(Link.find({ _id: { $in: missing } })
        .select(`_id portalNode bridgeNode ${reserveFields}`), session).lean());
    // A chain cancellation must also rule out dormant reserve markers not in
    // the active or applied path census above, using the same snapshot.
    await assertRelayReserveFree(Link, { linkIds: [...removing], nodeIds: retiredNodeId ? [retiredNodeId] : [],
        ...(session ? { session } : { rows: rows.concat(selected) }) });
    await assertExtraInboundExitsUnused(Node, selected, { session });
    return selected;
}

async function assertPortalPathExitsUnused(Node, rows, removing, retiredNodeId, session) {
    const retired = id(retiredNodeId);
    const outgoing = new Map();
    for (const row of rows) {
        const from = id(row.portalNode);
        if (!outgoing.has(from)) outgoing.set(from, []);
        outgoing.get(from).push(row);
    }
    // Applied rows are independent of the next desired selector. Legacy
    // active rows without an explicit "unapplied" receipt may still serve.
    // A draft-only row is not proof of an alternative applied path.
    const available = (row, applied, after) => {
        if (after && (removing.has(id(row._id)) || !liveEdge(row))) return false;
        if (applied && row.rebuildApplied != null) return true;
        return row.active === true && (!applied || row.rebuildApplied !== null)
            && (liveEdge(row) || removing.has(id(row._id)));
    };
    const used = (start, target, applied, after) => {
        const seen = new Set([start]);
        for (const from of seen) {
            for (const row of outgoing.get(from) ?? []) {
                if (!available(row, applied, after)) continue;
                const next = id(row.bridgeNode);
                if (next === target) return true;
                if (next && row.geoRouting?.enabled !== true) seen.add(next);
            }
        }
        return false;
    };
    await refusePinnedPortals(Node, rows.filter(row => {
        if (retired && id(row.portalNode) === retired) return false;
        const start = id(row.bridgeNode);
        const desired = liveEdge(row) && id(row.rebuildExit?.nodeId);
        const applied = row.rebuildApplied != null && id(row.rebuildAppliedExit?.nodeId);
        return [[desired, false], [applied, true]].some(([target, observed]) => target
            && used(start, target, observed, false) && !used(start, target, observed, true));
    }), undefined, session);
}

// An edit to the portal itself can invalidate its ingress regardless of how
// many redundant edges the relay has to the selected exit node.
async function assertPortalSourceExitsUnused({ Link, Node, nodeId }) {
    const rows = await pinRows(Link, { portalNode: nodeId });
    await refusePinnedPortals(Node, rows.filter(row => pinsMatch(row, () => true)));
}

async function refusePinnedPortals(Node, rows, inboundTags, session) {
    if (!rows.length) return;
    const portals = [...new Set(rows.map(row => id(row.portalNode)).filter(Boolean))];
    const query = Node.find({ _id: { $in: portals } }).select('_id name');
    const cards = await (session ? scopedRead(query, session) : query).lean();
    const names = new Map(cards.map(node => [id(node._id), node.name]));
    refusePortals(rows.map(row => {
        const nodeId = id(row.portalNode);
        return [nodeId, names.get(nodeId), id(row._id) ?? 'Unknown portal'];
    }), inboundTags);
}

function refusePortals(portals, inboundTags) {
    if (!portals.length) return;
    const error = fail('REBUILD_EXIT_IN_USE');
    if (inboundTags !== undefined) extraInboundExitRefusals.add(error);
    const extraInboundTags = [...new Set((inboundTags ?? []).filter(tag => typeof tag === 'string'
        && /^[a-zA-Z0-9_.-]{1,64}(?![\s\S])/.test(tag)))].sort().slice(0, 100);
    const blockers = portals.flatMap(([nodeId, name]) => nodeId ? [{ nodeId, nodeName: plainName(name) }] : []);
    blockers.sort((a, b) => a.nodeId.localeCompare(b.nodeId));
    if (blockers.length) exitBlockers.set(error, Object.freeze(blockers[0]));
    inUseRefusals.set(error, { code: error.code,
        portalNames: [...new Set(portals.map(([portal, name, fallback]) => plainName(name) || portal || fallback))].sort().slice(0, 100),
        ...(extraInboundTags.length ? { extraInboundTags } : {}) });
    throw error;
}

module.exports = { inputExit, storedExit, sameExit, exitDto, validateExit, assertExitsUnused, exitRefusalForError,
    assertPortalSourceExitsUnused, assertExtraInboundExitsUnused, assertObservedExtraInboundExitsUnused,
    assertPortalPathExitsUnused, extraInboundSelectsLink, isExtraInboundExitRefusal, plainName, id, validReceipt,
    exitBlockerForError, refuseSelectedExtraInboundExit, PORTAL_EXIT_INVALID };
