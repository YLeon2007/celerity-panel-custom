'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph, resolveExtraInboundRelayExit } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { EXTRA_INBOUND_RULE_PREFIX, REBUILD_POLICY_RULE_PREFIX, ingressTag, egressTag } =
    require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { assertExitsUnused, assertPortalPathExitsUnused, refuseSelectedExtraInboundExit,
    exitBlockerForError, id, plainName, validReceipt } = require('./rebuildExit');
const { PIN_FIELD, hasPossiblyAppliedRelayExitPins } = require('./rebuildExtraInboundExitStore');
const { publicationField, exactExtraRows, matchesExtraReceipt, subscriberTag } = require('./rebuildExtraInboundPublication');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');

const IN_USE = 'REBUILD_EXIT_IN_USE';
const CHANGED = 'REBUILD_LINK_CHANGED';
const refusals = new WeakMap();
function removalError(code, nodeId, nodeName) {
    const error = Object.assign(new Error(code), { code });
    refusals.set(error, Object.freeze({ code, nodeId: id(nodeId), nodeName: plainName(nodeName) }));
    return error;
}
const removalRefusalForError = error => refusals.get(error);
const refuse = (card, code = IN_USE) => { throw removalError(code, card?._id, card?.name); };

const role = card => card?.role ?? card?.cascadeRole;
const ends = row => [id(row.portalNode), id(row.bridgeNode)];
const extrasOf = card => Array.isArray(card.xray?.extraInbounds) ? card.xray.extraInbounds : [];
const marker = linkId => `draft:${linkId}`;
const canonicalId = value => typeof value === 'string' && value === id(value);
const compare = (a, b) => id(a._id).localeCompare(id(b._id));
const linkFields = '_id portalNode bridgeNode source target active lifecycle rebuildDelete mode tunnelProtocol tunnelTransport priority '
    + 'geoRouting rebuildExit rebuildApplied rebuildAppliedExit tunnelPort tunnelUuid';
const cardFields = '_id name ip type active role cascadeRole useCustomConfig';
const extraFields = ['id', 'inboundTag', 'label', 'port', 'security', 'exitLinkId', 'relayExitNodeId'];
const extraPath = 'xray.extraInbounds';
const cardPaths = [...cardFields.split(' '), PIN_FIELD, publicationField];
const has = (obj, key) => Object.hasOwn(obj ?? {}, key);
const pick = (row, keys) => Object.fromEntries(keys.filter(key => has(row, key)).map(key => [key, row[key]]));
const record = value => value != null && typeof value === 'object' && !Array.isArray(value);
const cardImage = card => ({ ...pick(card, cardPaths), ...has(card.xray, 'inboundTag') && { primary: card.xray.inboundTag },
    ...has(card.xray, 'extraInbounds') && { extras: Array.isArray(card.xray.extraInbounds)
        ? card.xray.extraInbounds.map(extra => record(extra) ? pick(extra, extraFields) : extra) : card.xray.extraInbounds } });
const imageEqual = (a, b) => linkSnapshotBytes({ image: a }).equals(linkSnapshotBytes({ image: b }));
const hasPin = (card, linkId) => Array.isArray(card[PIN_FIELD])
    ? card[PIN_FIELD].some(pin => pin === marker(linkId) || id(pin) === linkId)
    : id(card[PIN_FIELD]) === linkId || card[PIN_FIELD] === marker(linkId);
const stockPortal = card => role(card) === 'portal' && card.cascadeRole === 'portal' && card.type === 'xray'
    && card.active === true && (card.useCustomConfig === false || card.useCustomConfig === undefined);
const live = row => row.active !== false && row.rebuildDelete !== true && row.lifecycle == null;
const exactEnds = row => {
    const [from, to] = ends(row);
    return from && to && from !== to && (row.source == null || id(row.source) === from)
        && (row.target == null || id(row.target) === to);
};

const read = (query, session) => (session ? query.session(session) : query.read('primary').readConcern('majority'))
    .maxTimeMS(5000).lean();
function component(rows, selected) {
    const nodes = new Set(ends(selected));
    const adjacency = new Map();
    for (const row of rows) {
        if (row.active === false && !row.rebuildDelete) continue;
        for (const endpoint of ends(row)) {
            if (!adjacency.has(endpoint)) adjacency.set(endpoint, []);
            adjacency.get(endpoint).push(row);
        }
    }
    for (const node of nodes) for (const row of adjacency.get(node) ?? []) for (const peer of ends(row)) nodes.add(peer);
    return nodes;
}

function confirmedPins(card) {
    const pins = card[PIN_FIELD];
    if (!Array.isArray(pins) || new Set(pins).size !== pins.length || pins.some(pin => !canonicalId(pin)
        && (typeof pin !== 'string' || !pin.startsWith('draft:') || !canonicalId(pin.slice(6)) || !pins.includes(pin.slice(6))))) {
        refuse(card);
    }
    return new Set(pins.filter(pin => canonicalId(pin) && !pins.includes(marker(pin))));
}

function activeReceipt(row) {
    const receipt = row.rebuildApplied;
    if (!exactEnds(row) || !validReceipt(receipt) || row.lifecycle != null
        || id(receipt.listener) !== ends(row)[receipt.mode === 'reverse' ? 0 : 1]) return;
    const [source, target] = ends(row);
    return { id: id(row._id), mode: receipt.mode, source, target, row, receipt };
}

function usesEgress(main, edge, cards) {
    const { id: linkId, mode, receipt, target } = edge;
    if (mode === 'reverse') {
        const listeners = Array.isArray(main.inbounds) && main.inbounds.filter(row => row?.tag === `rebuild-rp-conn-${linkId.slice(-8)}`);
        const listener = listeners?.[0], clients = listener?.settings?.clients;
        return listeners?.length === 1 && listener.protocol === receipt.protocol && listener.port === receipt.port
            && clients?.length === 1 && clients[0]?.id === receipt.uuid && clients[0]?.reverse?.tag === egressTag(edge);
    }
    const dialers = Array.isArray(main.outbounds) && main.outbounds.filter(row => row?.tag === egressTag(edge));
    const dialer = dialers?.[0], peers = dialer?.settings?.vnext, peer = peers?.[0];
    return dialers?.length === 1 && dialer.protocol === receipt.protocol && peers?.length === 1
        && peer.address === cards.get(target)?.ip && peer.port === receipt.port
        && peer.users?.length === 1 && peer.users[0]?.id === receipt.uuid;
}

const rulePrefix = rule => typeof rule?.ruleTag === 'string' && rule.ruleTag.startsWith(EXTRA_INBOUND_RULE_PREFIX);
const covers = (rule, tag) => Array.isArray(rule?.inboundTag) && rule.inboundTag.includes(tag);
const plainRule = (rule, tag) => rule?.type === 'field' && covers(rule, tag) && typeof rule.outboundTag === 'string'
    && equal(Object.keys(rule).sort(), ['inboundTag', 'outboundTag', 'ruleTag', 'type']);
const rulesOf = main => Array.isArray(main?.routing?.rules) ? main.routing.rules : [];
const sharedRuleTag = `${REBUILD_POLICY_RULE_PREFIX}default`;
const extraRules = (main, tag) => rulesOf(main).filter(rule => covers(rule, tag)
    && (rule.outboundTag !== 'block' || rulePrefix(rule)
        || typeof rule.ruleTag === 'string' && rule.ruleTag.startsWith(REBUILD_POLICY_RULE_PREFIX)));
const sharedRule = (rule, tag) => rule?.ruleTag === sharedRuleTag && plainRule(rule, tag);

// Follow the observed stock shared policy, checking the physical wire receipt
// at each source. The current desired priority is not an applied path receipt.
function observedPath({ card, route, observed, cards, receipts }) {
    const path = [], seen = new Set();
    let nodeId = id(card._id), outbound = route.outboundTag;
    while (!seen.has(nodeId)) {
        seen.add(nodeId);
        const matches = receipts.get(nodeId)?.get(outbound);
        const edge = matches?.[0], main = observed.get(nodeId);
        if (matches?.length !== 1 || !main || edge.row.rebuildExit != null || edge.row.rebuildAppliedExit != null
            || !usesEgress(main, edge, cards)) return;
        path.push(edge.id);
        nodeId = edge.target;
        if (role(cards.get(nodeId)) === 'bridge') return path;
        if (role(cards.get(nodeId)) !== 'relay') return;
        const inbound = ingressTag(edge);
        const rules = rulesOf(observed.get(nodeId)).filter(rule => covers(rule, inbound));
        if (rules.length !== 1 || !sharedRule(rules[0], inbound)) return;
        outbound = rules[0].outboundTag;
    }
}

function extraSlot(card, main, tag) {
    if (!subscriberTag(tag)) return;
    const matches = main.inbounds.filter(row => row?.tag === tag);
    const inbound = matches[0], primary = card.xray?.inboundTag || 'vless-in';
    const start = main.inbounds[0]?.tag === 'API_INBOUND' ? 1 : 0;
    const index = main.inbounds.indexOf(inbound) - start - 1;
    if (matches.length === 1 && index >= 0 && main.inbounds[start]?.tag === primary && inbound.protocol === 'vless') {
        return { inbound, index };
    }
}

function exactObservedExtra(card, route, main) {
    const tag = route?.inboundTag?.[0];
    if (route?.inboundTag?.length !== 1 || !plainRule(route, tag)) return;
    const slot = extraSlot(card, main, tag), managed = extraRules(main, tag);
    if (slot && route.ruleTag === `${EXTRA_INBOUND_RULE_PREFIX}${slot.index}-default`
        && managed.length === 2 && managed[0] === route && sharedRule(managed[1], tag)) return slot.inbound;
}

function buildProjection({ Node, Link, row, linkId, inventory, originals, nodes, check, readCards }) {
    const cards = new Map(nodes.map(card => [id(card._id), card]));
    if (cards.size !== nodes.length || cards.has(undefined)) refuse(undefined, CHANGED);
    const known = new Set(originals.map(card => id(card._id)));
    if ([...cards.keys()].some(nodeId => !known.has(nodeId))) refuse(undefined, CHANGED);
    for (const original of originals) {
        const nodeId = id(original._id), card = cards.get(nodeId);
        if (hasPin(original, linkId) && !card) refuse(original);
        if (!card || !imageEqual(cardImage(original), cardImage(card))) refuse(original, CHANGED);
    }
    if (!row) return emptyProjection(nodes, check);
    const beforeRows = inventory.filter(candidate => ends(candidate).every(endpoint => cards.has(endpoint)) &&
        (live(candidate) || id(candidate._id) === linkId && candidate.active !== false && candidate.lifecycle == null))
        .map(candidate => id(candidate._id) === linkId ? { ...candidate, rebuildDelete: false } : candidate);
    const impacted = new Map();
    let before;
    function graph(card) {
        try {
            return before ??= compileRebuildGraph({ nodes: nodes.map(node => ({ ...node, xray: undefined })), links: beforeRows });
        } catch (error) {
            if (error?.code?.startsWith('REBUILD_')) refuse(card);
            throw error;
        }
    }
    for (const card of nodes) {
        const nodeId = id(card._id), extras = extrasOf(card);
        const pinned = hasPin(card, linkId);
        const selected = extras.filter(extra => extra?.relayExitNodeId != null);
        if (!pinned && !selected.length) continue;
        const choices = [];
        for (const extra of selected) {
            try {
                const choice = resolveExtraInboundRelayExit(graph(card), nodeId, extra.relayExitNodeId);
                choices.push({ extra, ids: [...choice.path, ...choice.geoLinks].map(edge => edge.id), choice });
            } catch (error) {
                if (pinned || error?.code !== 'REBUILD_EXTRA_INBOUND_RELAY_EXIT_UNREACHABLE') refuse(card);
                // A valid stale selection for a different, disconnected exit is
                // left for the existing desired compiler to handle.
            }
        }
        const affected = choices.filter(choice => choice.ids.includes(linkId));
        if (!pinned && !affected.length) continue;
        if (!stockPortal(card) || row.active !== true || row.lifecycle != null || row.rebuildDelete != null && typeof row.rebuildDelete !== 'boolean'
            || (card.xray?.extraInbounds != null && !Array.isArray(card.xray.extraInbounds))
            || choices.length !== selected.length || affected.some(({ extra, choice }) => extra.exitLinkId != null
                || choice.geoLinks.length || graph(card).byNodeId.get(nodeId).geoLinks.length
                || choice.path.some(edge => graph(card).byNodeId.get(edge.source).geoLinks.length
                    || !exactEnds(graph(card).byLinkId.get(edge.id).link)
                    || graph(card).byLinkId.get(edge.id).link.rebuildExit != null))) refuse(card);
        const pins = confirmedPins(card);
        const publication = exactExtraRows(card);
        if (!publication || !hasPin(card, linkId) || choices.some(choice => choice.ids.some(pin => !card[PIN_FIELD].includes(pin)))) refuse(card);
        const byTag = new Map(extras.map(extra => [extra?.inboundTag, extra]));
        if (byTag.size !== extras.length || new Set(extras.map(extra => extra?.id)).size !== extras.length
            || extras.some(extra => !subscriberTag(extra?.inboundTag) || extra.inboundTag === (card.xray.inboundTag || 'vless-in')
                || typeof extra.id !== 'string' || !extra.id.trim() || (extra.exitLinkId != null && extra.relayExitNodeId != null))) refuse(card);
        impacted.set(nodeId, { card, byTag, affected, choices, pins, publication });
    }

    const receipts = new Map(), physical = new Map(), ancestors = new Set([ends(row)[0]]);
    const parents = new Map();
    for (const candidate of inventory) {
        const [from, to] = ends(candidate), edgeId = id(candidate._id);
        if (!edgeId || !cards.has(from) || !cards.has(to)) continue;
        if (!physical.has(from)) physical.set(from, new Map());
        const tags = physical.get(from);
        for (const mode of ['forward', 'reverse']) {
            const tag = egressTag({ id: edgeId, mode });
            if (!tags.has(tag)) tags.set(tag, []);
            tags.get(tag).push(candidate);
        }
        if (!parents.has(to)) parents.set(to, new Set());
        parents.get(to).add(from);
        const edge = activeReceipt(candidate);
        if (!edge) continue;
        if (!receipts.has(edge.source)) receipts.set(edge.source, new Map());
        const source = receipts.get(edge.source), tag = egressTag(edge);
        if (!source.has(tag)) source.set(tag, []);
        source.get(tag).push(edge);
    }
    for (const nodeId of ancestors) for (const parent of parents.get(nodeId) ?? []) ancestors.add(parent);
    const removals = new Set(['forward', 'reverse'].map(mode => egressTag({ id: linkId, mode })));
    const removedTags = new Set([...removals, ...['forward', 'reverse'].map(mode => ingressTag({ id: linkId, mode })),
        `rebuild-rp-conn-${linkId.slice(-8)}`, `rebuild-rp-dial-${linkId.slice(-8)}`]);
    const observed = new Map(), fallbacks = [], updates = new Map(), dropped = new Map();
    const projected = nodes.map(card => {
        const state = impacted.get(id(card._id));
        if (!state?.affected.length) return { ...card };
        const clear = new Set(state.affected.map(choice => choice.extra));
        return { ...card, xray: { ...card.xray, extraInbounds: extrasOf(card).map(extra =>
            clear.has(extra) ? { ...extra, relayExitNodeId: null } : extra) } };
    });
    // Observe in any order. No applied pin can be released until every MAIN
    // in the writer's old component has been inspected.
    const candidatesForRule = (nodeId, rule) => physical.get(nodeId)?.get(rule.outboundTag) ?? [];
    const isDirect = (nodeId, rule) => {
        const candidates = candidatesForRule(nodeId, rule);
        return candidates.length === 1 && role(cards.get(ends(candidates[0])[1])) === 'bridge';
    };
    function potentiallyUsesRemoval(nodeId, rule) {
        if (removals.has(rule.outboundTag)) return true;
        const candidates = candidatesForRule(nodeId, rule);
        return candidates.length ? candidates.some(candidate => ancestors.has(ends(candidate)[1])) : ancestors.has(nodeId);
    }

    let after, settledCards;
    function exactPostDeleteDefault(card, tag, route) {
        // An uncertain write can leave the link row intact after publishing.
        // Only an observed successor can substitute for the old override.
        after ??= compileRebuildGraph({ nodes: projected.map(node => ({ ...node, xray: undefined })),
            links: beforeRows.filter(candidate => id(candidate._id) !== linkId), refuseAmbiguousDefault: true });
        let nodeId = id(card._id), inbound = tag;
        for (;;) {
            const entry = after.byNodeId.get(nodeId), config = observed.get(nodeId);
            const edge = entry.defaultLink;
            if (entry.geoLinks.length || route.outboundTag !== (edge ? egressTag(edge) : 'block')) return false;
            if (!edge) return config.outbounds?.filter(row => row?.tag === 'block').length === 1
                && config.outbounds.some(row => row?.tag === 'block' && row.protocol === 'blackhole');
            const matches = receipts.get(nodeId)?.get(route.outboundTag);
            if (matches?.length !== 1 || matches[0].id !== edge.id || !usesEgress(config, matches[0], cards)) return false;
            if (after.byNodeId.get(edge.target).role === 'bridge') return true;
            nodeId = edge.target;
            inbound = ingressTag(edge);
            const rules = rulesOf(observed.get(nodeId)).filter(rule => covers(rule, inbound));
            if (rules.length !== 1 || !sharedRule(rules[0], inbound)) return false;
            route = rules[0];
        }
    }

    function reconcile() {
        updates.clear();
        dropped.clear();
        fallbacks.length = 0;
        const next = new Map(), reports = [], eligibleDrops = new Map();
        const removedArtifactsAbsent = [...observed.values()].every(main => Array.isArray(main?.inbounds)
            && Array.isArray(main?.outbounds) && Array.isArray(main?.routing?.rules)
            && [...main.inbounds, ...main.outbounds].every(row => !removedTags.has(row?.tag))
            && rulesOf(main).every(rule => !removedTags.has(rule?.outboundTag)
                && !(Array.isArray(rule?.inboundTag) && rule.inboundTag.some(tag => removedTags.has(tag)))));
        for (const [nodeId, main] of observed) {
            const state = impacted.get(nodeId), card = cards.get(nodeId);
            const overrides = rulesOf(main).filter(rulePrefix);
            if (!state) {
                if (overrides.some(rule => {
                    if (removals.has(rule.outboundTag)) return true;
                    if (!potentiallyUsesRemoval(nodeId, rule) || isDirect(nodeId, rule)) return false;
                    const path = observedPath({ card, route: rule, observed, cards, receipts });
                    return !path || path.includes(linkId);
                })) refuse(card);
                continue;
            }
            if (!Array.isArray(main?.inbounds) || !Array.isArray(main?.routing?.rules)) refuse(card);
            const { affected, byTag, choices, pins, publication } = state;
            const releasing = new Set(), retained = new Set();
            const paths = new Map(), report = new Map();
            const affectedTags = new Set(affected.map(choice => choice.extra.inboundTag));
            for (const override of overrides) {
                const tag = override.inboundTag?.[0], draft = byTag.get(tag);
                // Direct overrides on other links retain their independent
                // meaning and do not participate in relay pin reconciliation.
                if (isDirect(nodeId, override) && !removals.has(override.outboundTag)
                    && !affectedTags.has(tag)) continue;
                const path = observedPath({ card, route: override, observed, cards, receipts });
                const inbound = exactObservedExtra(card, override, main);
                if (!path || path.length < 2 || paths.has(tag) || !inbound) refuse(card);
                if (!path.includes(linkId)) {
                    if (affectedTags.has(tag) || removals.has(override.outboundTag)) refuse(card);
                    path.forEach(pin => retained.add(pin));
                    paths.set(tag, path);
                    continue;
                }
                const receipt = publication.find(extra => extra.tag === tag);
                if (draft?.exitLinkId != null || path.some(pin => !pins.has(pin)) || (receipt
                    ? !matchesExtraReceipt(receipt, inbound)
                    : !draft || inbound.port !== draft.port || inbound.streamSettings?.security !== draft.security)) refuse(card);
                paths.set(tag, path);
                path.forEach(pin => releasing.add(pin));
                if (!draft) {
                    if (!eligibleDrops.has(nodeId)) eligibleDrops.set(nodeId, new Set());
                    eligibleDrops.get(nodeId).add(tag);
                }
                if (!draft || affectedTags.has(tag) || draft.relayExitNodeId == null) {
                    report.set(tag, plainName(draft?.label ?? receipt?.client.label));
                }
            }
            const observedRelease = releasing.has(linkId);
            for (const { extra, ids } of choices) {
                if (!affectedTags.has(extra.inboundTag)) {
                    ids.forEach(pin => retained.add(pin));
                    continue;
                }
                let retried = false;
                if (!paths.has(extra.inboundTag)) {
                    const tag = extra.inboundTag;
                    const inbound = extraSlot(card, main, tag)?.inbound;
                    const receipt = publication.find(row => row.tag === tag);
                    const managed = extraRules(main, tag);
                    if (inbound ? managed.length !== 1 || !sharedRule(managed[0], tag)
                        || receipt && !matchesExtraReceipt(receipt, inbound)
                        : receipt || managed.length || main.inbounds.some(row => row?.tag === tag)) refuse(card);
                    if (pins.has(linkId) && !observedRelease) {
                        if (!receipt || !inbound || !removedArtifactsAbsent
                            || !exactPostDeleteDefault(card, tag, managed[0])) refuse(card);
                        retried = true;
                    }
                }
                // A saved draft does not own existing confirmed pins on a
                // common prefix. Only an observed release (or a proved retry)
                // can release those pins.
                ids.filter(pin => retried || !pins.has(pin)).forEach(pin => releasing.add(pin));
                report.set(extra.inboundTag, plainName(extra.label));
            }
            if (!releasing.has(linkId) || retained.has(linkId)) refuse(card);
            const prior = card[PIN_FIELD];
            const desiredPins = prior.filter(pin => {
                const link = pin.startsWith('draft:') ? pin.slice(6) : pin;
                return retained.has(link) || !releasing.has(link);
            });
            const $set = { [PIN_FIELD]: desiredPins };
            for (const { extra } of affected) $set[`${extraPath}.${extrasOf(card).indexOf(extra)}.relayExitNodeId`] = null;
            next.set(nodeId, { card, $set });
            for (const [tag, label] of report) reports.push({ nodeId, nodeName: plainName(card.name), tag, label });
        }
        for (const [nodeId, update] of next) updates.set(nodeId, update);
        for (const [nodeId, tags] of eligibleDrops) dropped.set(nodeId, tags);
        fallbacks.push(...reports.sort((a, b) => a.nodeId.localeCompare(b.nodeId) || a.tag.localeCompare(b.tag)));
    }

    return {
        nodes: projected, fallbacks, beforeLinks: beforeRows,
        binding: { removed: linkId, cards: nodes.map(cardImage).sort(compare),
            affected: [...impacted].sort(([a], [b]) => a.localeCompare(b)).map(([nodeId, entry]) =>
                [nodeId, entry.affected.map(({ extra, ids }) => [extra.id, extra.inboundTag, ids])]) },
        async verifyObserved(nodeId, main) {
            if (!cards.has(nodeId)) refuse(undefined, CHANGED);
            if (observed.has(nodeId) && !equal(observed.get(nodeId), main)) refuse(cards.get(nodeId), CHANGED);
            observed.set(nodeId, structuredClone(main));
            if (observed.size === cards.size) reconcile();
            else if (!impacted.has(nodeId) && rulesOf(main).some(rule => rulePrefix(rule) && removals.has(rule.outboundTag))) {
                refuse(cards.get(nodeId));
            }
        },
        permitsDropped: (nodeId, tag) => dropped.get(nodeId)?.has(tag) === true,
        // A listener can be withdrawn with either hop only after reconciling
        // the entire installed path, including its publication and every pin.
        droppedRule(nodeId, tag, before) {
            if (!dropped.get(nodeId)?.has(tag) || !equal(observed.get(nodeId), before)) return;
            const rule = rulesOf(before).find(row => rulePrefix(row) && covers(row, tag));
            if (rule && exactObservedExtra(cards.get(nodeId), rule, before)) return rule;
        },
        releasesAllAppliedPins() {
            // Only the reconciled postimage can retire the old shared-path guard.
            return observed.size === cards.size && updates.size > 0 && projected.every(card => {
                const pending = updates.get(id(card._id));
                return !hasPossiblyAppliedRelayExitPins((pending ? pending.$set : card)[PIN_FIELD])
                    && !extrasOf(card).some(extra => extra?.relayExitNodeId != null);
            });
        },
        async recheck(session) {
            if (observed.size !== cards.size) refuse(impacted.values().next().value?.card);
            reconcile();
            await check(session);
        },
        async settle(session, membership) {
            if (observed.size !== cards.size) refuse(impacted.values().next().value?.card);
            reconcile();
            if (updates.size && (!session?.inTransaction?.() || !Node.db || Link.db !== Node.db)) refuse(undefined, CHANGED);
            await check(session);
            for (const { card, $set } of updates.values()) {
                const preimage = value => value === undefined ? { $exists: false } : { $eq: value, $exists: true };
                const filter = { _id: card._id, active: true, type: 'xray', cascadeRole: 'portal',
                    ip: preimage(card.ip), role: preimage(card.role), useCustomConfig: preimage(card.useCustomConfig),
                    [PIN_FIELD]: preimage(card[PIN_FIELD]), [publicationField]: preimage(card[publicationField]) };
                for (const key of Object.keys($set).filter(key => key.startsWith(`${extraPath}.`))) {
                    const index = Number(key.split('.')[2]), extra = extrasOf(card)[index];
                    filter[key] = preimage(extra.relayExitNodeId);
                    filter[`${extraPath}.${index}.id`] = extra.id;
                    filter[`${extraPath}.${index}.inboundTag`] = extra.inboundTag;
                    filter[`${extraPath}.${index}.exitLinkId`] = preimage(extra.exitLinkId);
                }
                const result = await Node.updateOne(filter, { $set }, { session, timestamps: false });
                if (result.acknowledged !== true || result.matchedCount !== 1) refuse(card, CHANGED);
            }
            settledCards = projected.map(card => {
                const nodeId = id(card._id), update = updates.get(nodeId);
                const image = cardImage(update ? { ...card, [PIN_FIELD]: update.$set[PIN_FIELD] } : card);
                // Drop changes the publication even for an inlet without an override.
                if (membership?.nodeId === nodeId) {
                    if (membership.expectedPublication === undefined) delete image[publicationField];
                    else image[publicationField] = membership.expectedPublication;
                }
                return image;
            }).sort(compare);
        },
        async verifySettled() {
            if (!settledCards) refuse(undefined, CHANGED);
            const fresh = (await readCards()).sort(compare);
            const images = fresh.map(cardImage);
            if (!imageEqual(images, settledCards)) {
                const index = images.findIndex((image, i) => !imageEqual(image, settledCards[i]));
                refuse(fresh[index] ?? settledCards[index] ?? cards.get(ends(row)[0]), CHANGED);
            }
        },
    };
}

const emptyProjection = (nodes, check) => ({ nodes: nodes.map(card => ({ ...card })), fallbacks: [], binding: null,
    async verifyObserved() {}, permitsDropped: () => false, recheck: check, async settle() {}, async verifySettled() {} });

async function planRemoval({ Node, Link, removedIds }) {
    if (removedIds.length !== 1) {
        const rows = await assertExitsUnused({ Link, Node, removedIds });
        return { rows: rows ?? [], project: nodes => emptyProjection(nodes, async () => {}) };
    }
    const linkId = id(removedIds[0]);
    if (!linkId) refuse(undefined, CHANGED);
    const { assertRelayReserveFree, fields: reserveFields } = require('./rebuildRelayReserveAdmission');
    const readInventory = session => read(Link.find({ $or: [{ _id: linkId }, { active: true }, { rebuildDelete: true },
        { rebuildApplied: { $ne: null } }] }).select(`${linkFields} ${reserveFields}`), session);
    const inventory = await readInventory();
    await assertRelayReserveFree(Link, { linkIds: [linkId], rows: inventory });
    const rows = inventory.filter(row => id(row._id) === linkId), [row] = rows;
    if (rows.length > 1 || row && !exactEnds(row)) refuse(undefined, CHANGED);
    const scope = row ? component(inventory, row) : new Set();
    const readCards = session => read(Node.find({ $or: [{ _id: { $in: [...scope] } },
        { [PIN_FIELD]: { $in: [linkId, marker(linkId)] } }] })
        .select(`${cardFields} xray.inboundTag ${extraFields.map(field => `${extraPath}.${field}`).join(' ')} +${PIN_FIELD} +${publicationField}`), session);
    const originals = (await readCards()).sort(compare);
    const source = row && ends(row)[0], sourceCard = originals.find(card => id(card._id) === source);
    const removing = new Set([linkId]);
    try {
        if (sourceCard) refuseSelectedExtraInboundExit(sourceCard, removing);
        for (const card of originals) if (hasPin(card, linkId) && (!scope.has(id(card._id)) || !stockPortal(card))) refuse(card);
        if (row) await assertPortalPathExitsUnused(Node, inventory, removing);
    } catch (error) {
        const blocker = exitBlockerForError(error);
        if (blocker) refusals.set(error, Object.freeze({ code: error.code, ...blocker }));
        throw error;
    }
    const cardPin = originals.map(cardImage);
    const relevant = all => all.filter(candidate => id(candidate._id) === linkId || ends(candidate).some(endpoint => scope.has(endpoint)))
        .sort(compare);
    const linkImage = candidate => pick(candidate, linkFields.split(' '));
    const linkPin = relevant(inventory).map(linkImage);
    const check = async session => {
        if (!imageEqual(relevant(await readInventory(session)).map(linkImage), linkPin)) {
            refuse(sourceCard, CHANGED);
        }
        const current = (await readCards(session)).sort(compare).map(cardImage);
        if (!imageEqual(cardPin, current)) {
            const index = current.findIndex((image, i) => !imageEqual(image, cardPin[i]));
            const card = current[index] ?? cardPin[index] ?? sourceCard;
            refuse(card, CHANGED);
        }
    };
    return { rows, project(nodes, links) {
        if (!Array.isArray(nodes) || !Array.isArray(links) || links.some(candidate => id(candidate._id) === linkId)) refuse(sourceCard, CHANGED);
        if (row && new Set(nodes.map(card => id(card._id))).size !== scope.size) {
            const outside = originals.find(card => hasPin(card, linkId) && !nodes.some(node => id(node._id) === id(card._id)));
            refuse(outside ?? sourceCard, outside ? IN_USE : CHANGED);
        }
        return buildProjection({ Node, Link, row, linkId, inventory, originals, nodes, check, readCards });
    } };
}

module.exports = { planRemoval, removalRefusalForError, removalError };