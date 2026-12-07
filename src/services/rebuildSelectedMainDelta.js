'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExit, normalizeRebuildExitNodeId: id } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { buildTransitChannels } = require('../modules/relay-l2tp/services/rebuildTransitChannels');
const { composeRebuildProfiles, egressTag, EXTRA_INBOUND_RULE_PREFIX, REBUILD_POLICY_RULE_PREFIX }
    = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('./rebuildAppliedLink');
const { matchesMembership, summarize } = require('./rebuildClientChanges');
const { appliedExtraRows, managedInboundSha256, publicationField } = require('./rebuildExtraInboundPublication');
const { linkSnapshotBytes, keyEnvelopeField } = require('./rebuildLinkSnapshot');
const { isKcpTransport } = require('../utils/cascadeTransport');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const need = ok => { if (!ok) throw new Error('REBUILD_SELECTED_MAIN_UNPROVED'); };
const hex = (str, n) => typeof str === 'string' && str.length === n && /^[a-f0-9]+$/.test(str);
const uuid = str => typeof str === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(str);
const key = (id, profile) => `${id}:${profile}`;
const mainKey = id => key(id, 'main');
const extras = card => card.xray?.extraInbounds ?? [];
const activeXray = card => card.active === true && card.type === 'xray'
    && (card.useCustomConfig === undefined || card.useCustomConfig === false);

function collect(rows, nodes) {
    need(Array.isArray(rows) && rows.length === nodes.size * 2);
    const result = new Map();
    let size = 0;
    for (const { nodeId, profile, bytes } of rows) {
        const slot = key(nodeId, profile);
        need(nodes.has(nodeId) && ['main', 'bridge'].includes(profile) && !result.has(slot) &&
            Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 8 * 1024 * 1024 &&
            (size += bytes.length) <= 64 * 1024 * 1024);
        result.set(slot, bytes);
    }
    return result;
}

function parseObserved(bytes, stock) {
    const text = bytes.toString('utf8');
    const parsed = JSON.parse(text);
    // Permit whitespace and object order, but not duplicate members, lossy
    // numbers, invalid UTF-8, or extra fields the Go loader might recognize.
    need(Buffer.from(text).equals(bytes) && JSON.stringify(parsed) ===
        text.replace(/"(?:[^"\\]|\\[\s\S])*"|[ \t\r\n]+/g, token => token[0] === '"' ? token : '') &&
        equal(parsed, JSON.parse(stock)));
    return parsed;
}

function preparedImage(row) {
    const { [keyEnvelopeField]: envelope, rebuildApplied, rebuildAppliedExit, classicLifecycleGrant, ...working } = row;
    return linkSnapshotBytes(working);
}

function bindLinks(rows, prepared, nodes, nodeId, pins) {
    need(Array.isArray(rows) && Array.isArray(prepared) && rows.length === prepared.length && rows.length > 0 && rows.length <= 128);
    const raw = new Map(), peers = new Map([...nodes.keys()].map(id => [id, []]));
    for (const row of rows) {
        const linkId = id(row._id), source = id(row.portalNode), target = id(row.bridgeNode);
        need(linkId && nodes.has(source) && nodes.has(target) && source !== target && !raw.has(linkId) &&
            row.source === undefined && row.target === undefined && row.active === true &&
            ['deployed', 'online', 'offline'].includes(row.status) &&
            (row.rebuildDelete == null || row.rebuildDelete === false) && row.lifecycle == null &&
            !isKcpTransport(row.tunnelTransport) &&
            (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false) &&
            hex(row.rebuildApplyEpoch, 32) && row.rebuildAppliedMainSha256 === pins.get(mainKey(source)) &&
            equal(normalizeRebuildExit(row.rebuildExit) ?? null, normalizeRebuildExit(row.rebuildAppliedExit) ?? null));
        const expected = appliedLink(row), receipt = row.rebuildApplied;
        need(receipt && Object.hasOwn(receipt, 'listener') &&
            equal({ ...receipt, listener: id(receipt.listener) }, { ...expected, listener: id(expected.listener) }) &&
            ['reverse', 'forward'].includes(expected.mode) && ['vless', 'vmess'].includes(expected.protocol) &&
            Number.isInteger(expected.port) && expected.port > 0 && expected.port <= 65535 && uuid(expected.uuid));
        raw.set(linkId, row);
        peers.get(source).push(target);
        peers.get(target).push(source);
    }
    const seen = new Set();
    for (const row of prepared) {
        const linkId = id(row._id), prior = raw.get(linkId);
        need(prior && !seen.has(linkId) && preparedImage(prior).equals(preparedImage(row)) && row.rebuildApplied !== null);
        seen.add(linkId);
    }
    const connected = new Set([nodeId]);
    for (const current of connected) for (const peer of peers.get(current)) connected.add(peer);
    need(connected.size === nodes.size);
    return raw;
}

function provePublication(card, previous, before) {
    const rows = appliedExtraRows(card);
    need(rows.length === previous.length && (rows.length ? equal(card[publicationField], { v: 1, ip: card.ip, extras: rows })
        : !Object.hasOwn(card, publicationField)));
    for (const { inboundTag, port } of previous) {
        const receipt = rows.find(row => row.tag === inboundTag);
        const inlet = before.inbounds.find(row => row.tag === inboundTag);
        need(inlet?.protocol === 'vless' && receipt?.client.port === port && inlet.port === port &&
            receipt.client.security === inlet.streamSettings?.security && receipt.inboundSha256 === managedInboundSha256(inlet));
    }
}

function proveDelta({ operation, tag, previous, desired, before, after, bridge, raw, graph, card }) {
    const old = previous.find(row => row.inboundTag === tag), next = desired.find(row => row.inboundTag === tag);
    if (operation === 'add' || operation === 'drop') {
        const adding = operation === 'add';
        const inherits = row => row && row.exitLinkId == null && row.relayExitNodeId == null;
        need((adding ? !old && inherits(next) : !next && inherits(old)) &&
            equal(previous.filter(row => row !== old), desired.filter(row => row !== next)));
        const { membership } = summarize(before.inbounds, after.inbounds);
        // Full composer equality above binds rule identity and position (ACLs
        // as well as the default/geo rules), not merely the shape of a rule
        // with a subscriber tag. Subtraction still forbids all other deltas.
        need(membership?.tag === tag && membership.kind === (adding ? 'added' : 'removed') &&
            matchesMembership(before, after, bridge, membership, card.xray?.inboundTag || 'vless-in'));
        return null;
    }
    const splitting = operation === 'split';
    const selected = splitting ? next : old;
    const inherited = splitting ? old : next;
    need(selected && inherited && inherited.exitLinkId == null && inherited.relayExitNodeId == null && selected.relayExitNodeId == null);
    const linkId = id(selected.exitLinkId), edge = graph.byLinkId.get(linkId), row = raw.get(linkId);
    const { exitLinkId, ...rest } = selected;
    const { exitLinkId: unused, ...prior } = inherited;
    need(equal(rest, prior) && equal(previous.map(item => item === old ? rest : item),
        desired.map(item => item === next ? rest : item)) && row && edge?.source === id(card._id) &&
        graph.byNodeId.get(edge.target)?.role === 'bridge' && row.rebuildExit == null && row.rebuildAppliedExit == null);
    // The exact two-end artifacts already matched the stock composer for the
    // same settled edge. Remove *only* its one positioned override; never
    // interpret a different rule/outbound or physical edit as Split/Clear.
    const larger = splitting ? after : before, smaller = splitting ? before : after;
    const ruleTag = `${EXTRA_INBOUND_RULE_PREFIX}${desired.indexOf(next)}-default`;
    const rules = [...larger.routing.rules], index = rules.findIndex(rule => rule.ruleTag === ruleTag);
    need(index >= 0 && rules.at(-1)?.ruleTag === `${REBUILD_POLICY_RULE_PREFIX}default` &&
        rules.at(-1).outboundTag !== egressTag(edge) &&
        equal(rules[index], { type: 'field', ruleTag, inboundTag: [tag], outboundTag: egressTag(edge) }));
    rules.splice(index, 1);
    need(equal({ ...larger, routing: { ...larger.routing, rules } }, smaller));
    return linkId;
}

// Evidence only. Caller supplies the frozen complete component, raw private
// link rows plus the matching prepared composer rows, and an independently
// known previous extra descriptor list. Never infer prior Drop settings from
// the new card or repair a stale publication. The two byte rosters are exact
// observations and intended images, not a public request or file-generation
// proof. A future host join must requalify these under the original exclusion.
// No route/activate scope, transport, or writer capability is returned.
function inspectSelectedMainDelta(input) {
    try {
        const fields = ['nodeId', 'operation', 'tag', 'previousExtras', 'composition', 'links', 'observed', 'candidates'];
        need(Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field)));
        const { nodeId, operation, tag, previousExtras, composition, links, observed, candidates } = input;
        need(hex(nodeId, 24) && ['add', 'drop', 'split', 'clear'].includes(operation) &&
            typeof tag === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?![\s\S])/.test(tag) &&
            Array.isArray(composition?.nodes) && composition.nodes.length >= 2 && composition.nodes.length <= 128 &&
            composition.accountExitsByRelay === undefined && composition.resolveAccountExit === undefined);
        const nodes = new Map(composition.nodes.map(card => [id(card._id), card]));
        const card = nodes.get(nodeId);
        need(!nodes.has(null) && nodes.size === composition.nodes.length && card?.cascadeRole === 'portal' &&
            [...nodes.values()].every(node => activeXray(node) && (node.role === undefined || node.role === node.cascadeRole)) &&
            (composition.affectedNodeIds === undefined || (composition.affectedNodeIds.length === nodes.size &&
                equal(new Set(composition.affectedNodeIds.map(id)), new Set(nodes.keys())))));
        const before = collect(observed, nodes), after = collect(candidates, nodes);
        const estate = new Map([...before].map(([slot, bytes]) => [slot, sha(bytes)]));
        const raw = bindLinks(links, composition.links, nodes, nodeId, estate);
        const desired = extras(card);
        for (const rows of [previousExtras, desired]) {
            need(Array.isArray(rows) && rows.every(row => typeof row?.inboundTag === 'string') &&
                new Set(rows.map(row => row.inboundTag)).size === rows.length);
        }
        // These two stock generator paths use the ambient encryption root.
        // This pure, narrow seam cannot prove those images. Prepared VLESS
        // tunnel material is distinct and already an explicit composer input.
        for (const node of nodes.values()) {
            need(node.xray?.vlessEncryption !== true && Array.isArray(extras(node)) &&
                extras(node).every(inlet => inlet?.vlessEncryption !== true));
        }
        need(previousExtras.every(inlet => inlet.vlessEncryption !== true));
        need(tag !== (card.xray?.inboundTag || 'vless-in'));
        const graph = compileRebuildGraph(composition);
        need(buildTransitChannels(graph).artifacts.length > 0);
        const oldComposition = { ...composition, nodes: composition.nodes.map(node => node === card
            ? { ...card, xray: { ...card.xray, extraInbounds: previousExtras } } : node) };
        const stockBefore = composeRebuildProfiles(oldComposition);
        const stockAfter = composeRebuildProfiles(composition);
        const proposed = new Map(stockAfter.map(row => [key(row.nodeId, row.profile), JSON.stringify(row.config)]));
        const target = mainKey(nodeId), parsed = new Map();
        for (const row of stockBefore) {
            const slot = key(row.nodeId, row.profile), old = JSON.stringify(row.config), next = proposed.get(slot);
            parsed.set(slot, parseObserved(before.get(slot), old));
            need(slot === target ? !before.get(slot).equals(after.get(slot)) && after.get(slot).equals(Buffer.from(next))
                : old === next && before.get(slot).equals(after.get(slot)));
        }
        need(parsed.size === before.size && proposed.size === after.size);
        provePublication(card, previousExtras, parsed.get(target));
        const linkId = proveDelta({ operation, tag, previous: previousExtras, desired, before: parsed.get(target),
            after: JSON.parse(proposed.get(target)), bridge: parsed.get(key(nodeId, 'bridge')), raw, graph, card });
        const beforeMainSha256 = estate.get(target), afterMainSha256 = sha(after.get(target));
        const linkPins = [...raw.keys()].sort().map(linkId => [linkId, sha(linkSnapshotBytes(raw.get(linkId)))]);
        const requestPins = sha(linkSnapshotBytes({ previous: previousExtras, desired, publication: card[publicationField] }));
        const estateSha256 = sha(JSON.stringify(['rebuild-selected-main-delta-v1', nodeId, operation, tag, linkId,
            [...estate].sort(([a], [b]) => a.localeCompare(b)), afterMainSha256, linkPins, requestPins]));
        return Object.freeze({ nodeId, operation, tag, beforeMainSha256, afterMainSha256, estateSha256 });
    } catch {
        // Do not propagate raw profile/credential-bearing parser or composer errors.
        return undefined;
    }
}

module.exports = { inspectSelectedMainDelta };
