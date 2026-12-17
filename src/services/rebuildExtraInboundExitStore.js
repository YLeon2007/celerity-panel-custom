'use strict';

const { isRebuildEnabled } = require('./rebuildMode');
const { plainName } = require('./rebuildExit');
const { EXTRA_INBOUND_EXIT_INVALID, normalizeExtraInboundExitLinkId: normalizeId, isExtraInboundExitLink } = require('./rebuildExtraInboundExits');

const FORM_FIELD = 'xray_extra_exitLinkId';
const PIN_FIELD = 'rebuildExtraInboundRelayExitPins';
const IN_USE = 'REBUILD_EXTRA_INBOUND_EXIT_IN_USE';
const invalid = () => Object.assign(new Error(EXTRA_INBOUND_EXIT_INVALID), { code: EXTRA_INBOUND_EXIT_INVALID });
const inUse = () => Object.assign(new Error(IN_USE), { code: IN_USE });
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const scopedRead = (query, session) => session ? query.session(session).maxTimeMS(5000) : primary(query);
const isPortalCard = node => node?.type === 'xray' && node.cascadeRole === 'portal'
    && (node.role == null || node.role === 'portal') && !node.useCustomConfig;
const extrasOf = xray => Array.isArray(xray?.extraInbounds) ? xray.extraInbounds : [];
const fields = ['exitLinkId', 'relayExitNodeId'];
const hasSelection = extra => fields.some(key => extra?.[key] != null);
const hasStoredExtraInboundExit = xray => extrasOf(xray).some(extra => fields.some(key => extra?.[key] !== undefined));

function parseChoice(value) {
    if (value === '') return { field: null };
    const keep = value.startsWith('keep:');
    if (keep) value = value.slice(5);
    const relay = value.startsWith('relay:');
    const id = normalizeId(relay ? value.slice(6) : value);
    if (!id) throw invalid();
    return { field: relay ? 'relayExitNodeId' : 'exitLinkId', id, keep };
}

function projectExtraInboundExitOptions(portal, links) {
    if (!isPortalCard(portal)) return [];
    return links.filter(link => isExtraInboundExitLink(portal, link, link.bridgeNode)).map(link => {
        const id = normalizeId(link._id);
        const name = (plainName(link.name) || plainName(link.bridgeNode.name)).slice(0, 105);
        return { id, label: `${name ? `${name} · ` : ''}#${id.slice(-8)}` };
    });
}

const pair = row => [normalizeId(row.source ?? row.portalNode), normalizeId(row.target ?? row.bridgeNode)];
const active = row => row.active === true && row.rebuildDelete !== true && row.lifecycle?.state !== 'deleting';
const linkFields = '_id portalNode bridgeNode source target active lifecycle rebuildDelete mode tunnelProtocol tunnelTransport priority geoRouting rebuildExit rebuildApplied rebuildRelayReserveFor';
const nodeFields = '_id name type role cascadeRole active useCustomConfig';
const inventoryLimit = 4096;
// Read only graph selectors and safe endpoint labels. No credentials, SSH or
// config probes. Limit compilation to this portal's connected component.
async function readRelayInventory(Link, session) {
    const rows = await scopedRead(Link.find({ active: true }), session).select(linkFields).limit(inventoryLimit + 1).lean();
    if (rows.length > inventoryLimit) throw invalid();
    return rows;
}

async function relayGraph(portal, inventory, Node, session) {
    const { compileRebuildGraph, isRelayReserveOwnedLink } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const portalId = normalizeId(portal._id);
    const byEnd = new Map();
    for (const row of inventory) {
        if (!active(row) || isRelayReserveOwnedLink(row)) continue;
        for (const endpoint of pair(row)) {
            if (!byEnd.has(endpoint)) byEnd.set(endpoint, []);
            byEnd.get(endpoint).push(row);
        }
    }
    const scope = new Set([portalId]), links = new Set();
    for (const endpoint of scope) {
        for (const row of byEnd.get(endpoint) ?? []) {
            if (links.has(row)) continue;
            links.add(row);
            for (const peer of pair(row)) scope.add(peer);
        }
    }
    const peers = [...scope].filter(id => id !== portalId);
    const nodes = peers.length ? await scopedRead(Node.find({ _id: { $in: peers } }), session).select(nodeFields).lean() : [];
    // Do not make an unrelated or stale extra selector a prerequisite to
    // selecting or clearing a different listener. Resolve the proposed leaf.
    return compileRebuildGraph({ nodes: [...nodes, { ...portal, xray: undefined }], links: [...links] });
}

function resolveRelay(graph, portalId, nodeId) {
    const { resolveExtraInboundRelayExit } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    return resolveExtraInboundRelayExit(graph, portalId, nodeId);
}

function relayPath(graph, portalId, nodeId) {
    const { path, geoLinks = [] } = resolveRelay(graph, portalId, nodeId);
    if (!Array.isArray(path) || path.length < 2) throw invalid();
    const edgeId = edge => {
        const id = normalizeId(edge.id);
        if (!id) throw invalid();
        return id;
    };
    return { path: path.map(edgeId), geo: geoLinks.map(edgeId) };
}

const pathPins = ({ path, geo }) => [...path, ...geo];

// Keep the plain link IDs for every existing guard. A marker is added only
// alongside a newly pinned ID. Even an older scoped writer replaces the
// entire array on verified settlement, consuming the markers atomically.
const draftMarker = id => `draft:${id}`;
const canonicalLinkId = /^[a-f0-9]{24}(?![\s\S])/u;
function draftPinEntries(pins) {
    const entries = new Set(pins);
    const draft = new Set();
    for (const id of entries) {
        if (typeof id !== 'string' || !canonicalLinkId.test(id) || !entries.has(draftMarker(id))) continue;
        draft.add(id);
        draft.add(draftMarker(id));
    }
    return draft;
}

function hasPossiblyAppliedRelayExitPins(pins) {
    if (!Array.isArray(pins)) return pins != null;
    const draft = draftPinEntries(pins);
    return pins.some(entry => !draft.has(entry));
}

// Used only with a fresh stock composition and its exact observed preimages.
// Paired drafts are not applied proof, and an unpaired marker is not a link.
function matchesConfirmedRelayExitPins(graph, portalId, pins) {
    const node = graph.byNodeId.get(portalId)?.node;
    if (!isPortalCard(node)) return pins == null || Array.isArray(pins) && pins.length === 0;
    const expected = confirmedRelayExitPins(graph, portalId);
    if (pins == null) return expected.length === 0;
    if (!Array.isArray(pins) || new Set(pins).size !== pins.length) return false;
    const draft = draftPinEntries(pins);
    const confirmed = pins.filter(pin => !draft.has(pin));
    return confirmed.length === expected.length && expected.every(pin => confirmed.includes(pin));
}

// This is only the stock route and pin plan. Admission must still prove the
// full observed profiles, link receipts and writer authority.
function planSharedRelayMembership(graph, portalId, tag) {
    const portal = graph.byNodeId.get(portalId), node = portal?.node;
    if (!isPortalCard(node)) return;
    const extras = extrasOf(node.xray);
    const index = extras.findIndex(row => row?.inboundTag === tag);
    if (index < 0 || extras.findLastIndex(row => row?.inboundTag === tag) !== index) return;
    const choice = portal.extraInboundRelayExits?.get(index);
    // The stock composer evaluates shared Geo before the extra override.
    // Admit a single gateway only when neither policy has a Geo branch.
    if (!choice || portal.geoLinks.length || choice.geoLinks.length) return;
    const { buildTransitChannels } = require('../modules/relay-l2tp/services/rebuildTransitChannels');
    const { EXTRA_INBOUND_RULE_PREFIX, egressTag } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
    const carrier = buildTransitChannels(graph).extraInbounds.get(portalId)?.get(index)?.edge;
    if (!carrier || carrier !== graph.byLinkId.get(choice.path[0].id)) return;
    const retained = new Set([...portal.extraInboundRelayExits].flatMap(([i, row]) => i === index ? [] :
        [...row.path, ...row.geoLinks].map(edge => edge.id)));
    const pins = confirmedRelayExitPins(graph, portalId);
    const expected = new Set([...pins, ...pins.filter(id => !retained.has(id)).map(draftMarker)]);
    const stored = node[PIN_FIELD];
    if (!Array.isArray(stored) || stored.length !== expected.size || new Set(stored).size !== expected.size ||
        !stored.every(id => expected.has(id))) return;
    return { tag, path: choice.path.map(edge => edge.id), pins, rule: {
        type: 'field', ruleTag: `${EXTRA_INBOUND_RULE_PREFIX}${index}-default`, inboundTag: [tag], outboundTag: egressTag(carrier),
    } };
}

function updatePanelRelayExitPins(pins, extras, added) {
    if (pins != null && !Array.isArray(pins)) {
        if (added.length) throw invalid();
        return;
    }
    const current = pins ?? [];
    if (!extras.some(extra => extra.relayExitNodeId != null)) {
        // Clear or Drop of the last relay selection releases only draft pins.
        const draft = draftPinEntries(current);
        if (draft.size) return current.filter(entry => !draft.has(entry));
        return;
    }
    const next = new Set(current);
    const count = next.size;
    for (const id of added) {
        // An old unmarked pin may already be applied, even if this Save
        // picks the same path. Preserve that uncertainty on later clears.
        if (next.has(id)) continue;
        const marker = draftMarker(id);
        if (next.has(marker)) throw invalid(); // An orphan marker cannot certify a draft.
        next.add(id);
        next.add(marker);
    }
    if (next.size > count) return [...next].sort();
}

async function readRelayExitOptions(portal, links) {
    if (!isPortalCard(portal) || portal.active !== true) return [];
    // Older cards and standalone portals need no additional inventory read.
    if (!links.some(row => active(row) && row.bridgeNode?.type === 'xray'
        && (row.bridgeNode.role ?? row.bridgeNode.cascadeRole) === 'relay'
        && String(row.portalNode?._id ?? row.portalNode) === String(portal._id))) return [];
    try {
        const Link = require('../models/cascadeLinkModel');
        const Node = require('../models/hyNodeModel');
        const graph = await relayGraph(portal, await readRelayInventory(Link), Node);
        return [...graph.byNodeId].flatMap(([id, { role, node }]) => {
            if (role !== 'bridge') return [];
            try { relayPath(graph, normalizeId(portal._id), id); }
            catch { return []; }
            const name = plainName(node.name).slice(0, 105);
            return [{ id: `relay:${id}`, label: `${name ? `${name} · ` : ''}#${id.slice(-8)}`, viaRelay: true }];
        });
    } catch { return []; }
}

// Omission, including a legacy form or foreign replacement, follows stable
// listener IDs. An absent property must not be materialized on untouched rows.
function carryExtraInboundExits(previous, next, { foreign = false } = {}) {
    const stored = extrasOf(previous).filter(extra => fields.some(key => extra?.[key] !== undefined));
    if (!stored.length) return;
    const candidates = extrasOf(next);
    for (const extra of stored) {
        const matches = candidates.filter(candidate => candidate?.id === extra.id);
        if (!matches.length) {
            if (foreign && hasSelection(extra)) throw inUse();
            continue;
        }
        if (matches.length !== 1 || stored.some(sibling => sibling !== extra && sibling.id === extra.id)) throw invalid();
        for (const key of fields) if (extra[key] !== undefined) matches[0][key] = extra[key];
    }
}

async function validateDirect(profile, ids, Link, Node) {
    const links = await primary(Link.find({ _id: { $in: ids } })).select(linkFields).lean();
    const peers = links.map(link => normalizeId(link.target ?? link.bridgeNode)).filter(Boolean);
    const bridges = await primary(Node.find({ _id: { $in: peers } }).select(nodeFields)).lean();
    const targets = new Map(bridges.map(node => [normalizeId(node._id), node]));
    const eligible = new Set(links.filter(link => isExtraInboundExitLink(profile, link,
        targets.get(normalizeId(link.target ?? link.bridgeNode)))).map(link => normalizeId(link._id)));
    if (ids.some(id => !eligible.has(id))) throw invalid();
}

async function applyPanelExtraInboundExits(current, source, profile, extras, choices) {
    if (!isRebuildEnabled() || !isPortalCard(source) || !isPortalCard(profile)
        || extras.length !== choices.size || extras.some(extra => !choices.has(extra.id))) throw invalid();
    const verify = require('./rebuildRelayRoleGuard').nodeWriteVerifier(current);
    if (!verify) throw invalid();
    const prior = new Map(extrasOf(source.xray).map(row => [row.id, row]));
    const selected = field => [...new Set([...choices.values()].filter(choice => choice.field === field && !choice.keep)
        .map(choice => choice.id))];
    const direct = selected('exitLinkId'), relay = selected('relayExitNodeId');
    const pins = new Set();
    if (direct.length || relay.length) {
        // A hydrated default or a checkbox is not evidence of an active row.
        if (source.active !== true || profile.active !== true) throw invalid();
        const Link = require('../models/cascadeLinkModel');
        const Node = require('../models/hyNodeModel');
        await verify();
        if (direct.length) await validateDirect(profile, direct, Link, Node);
        if (relay.length) {
            const rows = await readRelayInventory(Link);
            try {
                const graph = await relayGraph(profile, rows, Node);
                for (const nodeId of relay) {
                    for (const linkId of pathPins(relayPath(graph, normalizeId(profile._id), nodeId))) pins.add(linkId);
                }
            } catch { throw invalid(); }
        }
    }
    for (const extra of extras) {
        const { id, field, keep } = choices.get(extra.id);
        const saved = prior.get(extra.id);
        if (keep) {
            if (saved?.[field] !== id || fields.some(key => key !== field && saved?.[key] != null)) throw invalid();
            for (const key of fields) if (saved[key] !== undefined) extra[key] = saved[key];
        } else if (field) {
            extra[field] = id;
            // Preserve explicit legacy null when it was already stored; never
            // materialize it on rows that never used the direct selector.
            if (field === 'relayExitNodeId' && saved?.exitLinkId === null) extra.exitLinkId = null;
        } else if (saved && fields.some(key => saved[key] !== undefined)) {
            if (saved.exitLinkId !== undefined) extra.exitLinkId = null;
            if (saved.relayExitNodeId !== undefined) extra.relayExitNodeId = null;
        }
    }
    return [...pins];
}

// Foreign writers must not set either leaf or the private guard; inspect the
// original body before schema parsing, including dotted and bracketed aliases.
function rejectForeignExtraInboundExit(body) {
    const xray = body?.xray;
    const claims = key => key.split(/[.\[\]]/).some(part => fields.includes(part) || part === PIN_FIELD || part === FORM_FIELD);
    if (Object.keys(body ?? {}).some(claims) || Object.keys(xray ?? {}).some(claims)
        || extrasOf(xray).some(row => Object.keys(row ?? {}).some(claims))) throw invalid();
}

async function assertExtraInboundEndpointsUnused(node, incidentLinkIds) {
    if (extrasOf(node.xray).some(hasSelection) || node[PIN_FIELD]?.length) throw inUse();
    if (!incidentLinkIds?.length) return;
    const Node = require('../models/hyNodeModel');
    const ids = incidentLinkIds.map(normalizeId);
    if (await primary(Node.exists({ $or: [{ 'xray.extraInbounds.exitLinkId': { $in: ids } },
        { [PIN_FIELD]: { $in: ids } }] }))) throw inUse();
}

// A competing candidate edge must not silently replace a chosen path even
// if no pinned row was edited. The writer owns the roster until save.
async function assertRelayExitDraftAllowed({ Link, Node, link, editing, repartitions }) {
    if (editing) await require('./rebuildExit').assertExtraInboundExitsUnused(Node, [link], { relayOnly: true });
    if (repartitions) await assertRelayExitDraftsAllowed({ Link, Node, links: [link] });
}

async function assertRelayExitDraftsAllowed({ Link, Node, links, session }) {
    const portals = await scopedRead(Node.find({ 'xray.extraInbounds.relayExitNodeId': { $ne: null } }), session)
        .select(`${nodeFields} xray.extraInbounds.relayExitNodeId`).limit(inventoryLimit + 1).lean();
    if (portals.length > inventoryLimit) throw inUse();
    if (!portals.some(card => extrasOf(card.xray).some(row => row.relayExitNodeId != null))) return;
    const before = await readRelayInventory(Link, session);
    const modifiedIds = new Set(links.map(link => normalizeId(link._id)));
    // Validate both the saved draft and its future activation: a brand-new
    // null receipt excludes it from the resolver until a successful Apply.
    const mutated = before.filter(row => !modifiedIds.has(normalizeId(row._id)));
    const after = [...mutated, ...links];
    const activated = links.some(link => link.rebuildApplied === null)
        ? [...mutated, ...links.map(link => link.rebuildApplied === null ? { ...link, rebuildApplied: undefined } : link)] : after;
    for (const card of portals) {
        const selected = extrasOf(card.xray).filter(row => row.relayExitNodeId != null);
        if (!selected.length) continue;
        try {
            const to = await relayGraph(card, after, Node, session);
            if (![...modifiedIds].some(id => to.byLinkId.has(id))) continue;
            const from = await relayGraph(card, before, Node, session);
            const future = activated === after ? to : await relayGraph(card, activated, Node, session);
            const portal = normalizeId(card._id);
            for (const row of selected) {
                const target = normalizeId(row.relayExitNodeId);
                const pinned = JSON.stringify(relayPath(from, portal, target));
                if ([to, future].some(graph => JSON.stringify(relayPath(graph, portal, target)) !== pinned)) throw invalid();
            }
        } catch { throw inUse(); }
    }
}

// Called from the verified settlement only for MAINs actually published and
// read back. The caller supplies the confirmed graph and retains its writer;
// merely recomputing the desired graph is not authority to release a pin.
function confirmedRelayExitPins(graph, portalId) {
    const node = graph.byNodeId.get(portalId)?.node;
    if (!isPortalCard(node)) throw invalid();
    const ids = extrasOf(node.xray).flatMap(row => row?.relayExitNodeId == null ? [] :
        pathPins(relayPath(graph, portalId, normalizeId(row.relayExitNodeId))));
    return [...new Set(ids)].sort();
}

function withoutExtraInboundExits(xray) {
    if (!Array.isArray(xray?.extraInbounds)) return xray;
    return { ...xray, extraInbounds: xray.extraInbounds.map(({ exitLinkId, relayExitNodeId, ...extra }) => extra) };
}

module.exports = { FORM_FIELD, PIN_FIELD, IN_USE, invalid, parseChoice, projectExtraInboundExitOptions, readRelayExitOptions,
    carryExtraInboundExits, hasStoredExtraInboundExit, applyPanelExtraInboundExits, rejectForeignExtraInboundExit,
    assertExtraInboundEndpointsUnused, assertRelayExitDraftAllowed, assertRelayExitDraftsAllowed, confirmedRelayExitPins, withoutExtraInboundExits,
    hasPossiblyAppliedRelayExitPins, matchesConfirmedRelayExitPins, planSharedRelayMembership, updatePanelRelayExitPins };
