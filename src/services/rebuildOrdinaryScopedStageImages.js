'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExit, normalizeRebuildExitNodeId: id } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { buildTransitChannels } = require('../modules/relay-l2tp/services/rebuildTransitChannels');
const { collectOccupiedAccountPorts } = require('../modules/relay-l2tp/services/rebuildAccountExitComposition');
const { composeRebuildProfiles, ingressTag, egressTag, EXTRA_INBOUND_RULE_PREFIX, REBUILD_POLICY_RULE_PREFIX }
    = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { xrayListenerProtocols } = require('../utils/cascadeTransport');
const { appliedLink } = require('./rebuildAppliedLink');
const { kcpApplyFingerprint } = require('./rebuildReverseLinkHealth');
const { keyEnvelopeField, linkSnapshot, linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { prepareExtraPublication, subscriberTag, publicationField } = require('./rebuildExtraInboundPublication');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const need = ok => { if (!ok) throw new Error('REBUILD_ORDINARY_SCOPED_IMAGES_UNPROVED'); };
const hex = (str, n) => typeof str === 'string' && str.length === n && /^[a-f0-9]+$/.test(str);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const plain = value => !!value && Object.getPrototypeOf(value) === Object.prototype;
const slot = (nodeId, profile = 'main') => `${nodeId}:${profile}`;
const profiles = ['main', 'bridge'];
const sections = [['inbounds', 'tag'], ['outbounds', 'tag'], ['rules', 'ruleTag']];
const roles = ['portal', 'relay', 'bridge'];
const extras = node => node.xray?.extraInbounds ?? [];
const active = row => row.active === true && (row.rebuildDelete == null || row.rebuildDelete === false) && row.lifecycle == null;
const scopeFields = ['inbounds', 'outbounds', 'rules'];
const stageProofs = new WeakMap();

function index(rows, count, key) {
    need(Array.isArray(rows) && rows.length === count);
    const items = new Map();
    for (const row of rows) {
        const k = key(row);
        need(!items.has(k));
        items.set(k, row);
    }
    return items;
}

function strictProfile(raw) {
    const text = raw.toString('utf8'), parsed = JSON.parse(text);
    need(plain(parsed) && Buffer.from(text).equals(raw) && JSON.stringify(parsed) ===
        text.replace(/"(?:[^"\\]|\\[\s\S])*"|[ \t\r\n]+/g, part => part[0] === '"' ? part : ''));
    return parsed;
}

function files(rows, nodes, kind) {
    let size = 0;
    return index(rows, nodes.size * 2, ({ nodeId, profile, bytes, sha256, generation }) => {
        need(nodes.has(nodeId) && profiles.includes(profile));
        if (kind !== 'before') {
            need(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= (8 << 20) && (size += bytes.length) <= (64 << 20));
        } else need(bytes === undefined);
        if (kind !== 'target') need(hex(sha256, 64) && tag(generation));
        else need(sha256 === undefined && generation === undefined);
        return slot(nodeId, profile);
    });
}

function bindPhysical(compiled, raw, before) {
    const { byLinkId, byNodeId } = compiled;
    const links = index(raw, byLinkId.size, row => {
        const linkId = id(row._id);
        need(hex(linkId, 24));
        return linkId;
    });
    const peers = new Map([...byNodeId.keys()].map(k => [k, []]));
    for (const [key, edge] of byLinkId) {
        const row = links.get(key);
        need(row && active(row) && row.source === undefined && row.target === undefined &&
            edge.link.source === undefined && edge.link.target === undefined && edge.link.rebuildApplied !== null &&
            edge.source === id(row.portalNode) && edge.target === id(row.bridgeNode) &&
            ['deployed', 'online', 'offline'].includes(row.status) &&
            (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false) &&
            hex(row.rebuildApplyEpoch, 32) && row.rebuildAppliedMainSha256 === before.get(slot(edge.source)).sha256 &&
            equal(normalizeRebuildExit(row.rebuildExit) ?? null, normalizeRebuildExit(row.rebuildAppliedExit) ?? null));
        const applied = appliedLink(row), receipt = row.rebuildApplied;
        need(plain(receipt) && Object.keys(receipt).length === 5 && id(receipt.listener) === id(applied.listener) &&
            equal({ ...receipt, listener: id(receipt.listener) }, { ...applied, listener: id(applied.listener) }) &&
            typeof applied.uuid === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(applied.uuid));
        if (row.tunnelTransport === 'kcp') need(row.rebuildKcpApplied === kcpApplyFingerprint(row, row.rebuildApplyEpoch));
        // Full working rows, not just the five-field applied receipt. The
        // composer uses prepared private key settings; the old profile must
        // subsequently match that same preparation at both physical ends.
        const { [keyEnvelopeField]: envelope, rebuildApplied, rebuildAppliedExit, classicLifecycleGrant, ...working } = row;
        need(linkSnapshotBytes(working).equals(linkSnapshotBytes(edge.link)));
        peers.get(edge.source).push(edge.target);
        peers.get(edge.target).push(edge.source);
    }
    const joined = new Set([compiled.nodeIds[0]]);
    for (const k of joined) for (const peer of peers.get(k)) joined.add(peer);
    need(joined.size === byNodeId.size);
}

function selectedChange(previous, desired, inboundTag) {
    need(Array.isArray(previous) && Array.isArray(desired) && previous.length === desired.length && subscriberTag(inboundTag));
    for (const rows of [previous, desired]) {
        need(rows.every(row => plain(row) && subscriberTag(row.inboundTag) && typeof row.id === 'string' && row.id.length > 0) &&
            new Set(rows.map(row => row.id)).size === rows.length && new Set(rows.map(row => row.inboundTag)).size === rows.length);
    }
    const i = previous.findIndex(row => row.inboundTag === inboundTag);
    need(i >= 0 && desired[i].inboundTag === inboundTag);
    need(equal(previous.filter((_, j) => j !== i), desired.filter((_, j) => j !== i)));
    // Names do not affect Xray. The exact old and new subscription
    // projections are proved separately below and included in the CAS.
    const { relayExitNodeId: a, exitLinkId: aDirect, label: oldLabel, uniqueName: oldUnique, flag: oldFlag, ...old } = previous[i];
    const { relayExitNodeId: b, exitLinkId: bDirect, label: newLabel, uniqueName: newUnique, flag: newFlag, ...next } = desired[i];
    need(equal(old, next) && (a != null || b != null) && aDirect == null && bDirect == null &&
        (a == null ? null : id(a)) !== (b == null ? null : id(b)));
    return i;
}

function outboundFor(config, graph, channels, portalId, i, inboundTag, ruleTag) {
    const choice = channels.extraInbounds.get(portalId)?.get(i);
    const { defaultLink } = graph.byNodeId.get(portalId);
    const edge = choice?.edge ?? defaultLink;
    const outboundTag = edge ? egressTag(edge) : 'block';
    const rules = config.routing.rules;
    // The stock shared Geo/protection chain always stays before the override;
    // do not infer the effective default from the last arbitrary tag match.
    const shared = rules.find(row => row.ruleTag === `${REBUILD_POLICY_RULE_PREFIX}default`);
    const selected = rules.find(row => row.ruleTag === ruleTag);
    need(shared?.inboundTag.includes(inboundTag) && shared.outboundTag === (defaultLink ? egressTag(defaultLink) : 'block'));
    need(choice ? equal(selected, { type: 'field', ruleTag, inboundTag: [inboundTag], outboundTag }) &&
        rules.indexOf(selected) < rules.indexOf(shared) : selected === undefined);
    return { receiverId: edge?.target ?? null, outboundTag };
}

function scopedCarriers(old, next, nodes) {
    const claims = () => new Map([...nodes.keys()].map(k => [k, Object.fromEntries(scopeFields.map(f => [f, new Set()]))]));
    const added = claims(), removed = claims();
    const a = index(old.artifacts, old.artifacts.length, wire => wire.id);
    const b = index(next.artifacts, next.artifacts.length, wire => wire.id);
    function difference(all, other, channels, result) {
        for (const [key, edge] of all) {
            if (other.has(key)) {
                const peer = other.get(key);
                // Both compiler outputs bind the same physical transport and
                // full generated auth/listen tuple for retained synthetic IDs.
                need(edge.physicalId === peer.physicalId && equal(edge.link, peer.link));
                continue;
            }
            need(channels.extraWires.has(key) && nodes.get(edge.target)?.role === 'relay' &&
                ['portal', 'relay'].includes(nodes.get(edge.source)?.role));
            const reverse = edge.mode === 'reverse', suffix = key.slice(-8);
            result.get(reverse ? edge.source : edge.target).inbounds.add(reverse ? `rebuild-rp-conn-${suffix}` : ingressTag(edge));
            result.get(reverse ? edge.target : edge.source).outbounds.add(reverse ? `rebuild-rp-dial-${suffix}` : egressTag(edge));
            const privateRules = channels.policies.get(edge.target)?.filter(row => row.edge === edge);
            need(privateRules?.length === 1);
            const rules = result.get(edge.target).rules;
            const prefix = `${REBUILD_POLICY_RULE_PREFIX}transit-${suffix}-`;
            for (const [i, geo] of privateRules[0].policy.geoLinks.entries()) {
                if (geo.domains.length) rules.add(`${prefix}geo-${i}-domain`);
                if (geo.geoip.length) rules.add(`${prefix}geo-${i}-ip`);
            }
            rules.add(`${prefix}default`);
        }
    }
    difference(a, b, old, removed);
    difference(b, a, next, added);
    return { added, removed };
}

function checkDelta(a, b, add, drop, property, edit) {
    const indexed = rows => index(rows.filter(row => row[property] !== undefined),
        rows.filter(row => row[property] !== undefined).length, row => {
            need(tag(row[property]));
            return row[property];
        });
    const old = indexed(a), next = indexed(b);
    for (const name of add) need(!old.has(name) && next.has(name));
    for (const name of drop) need(old.has(name) && !next.has(name));

    // Compare in order, including untagged rules. Matching shape or a familiar
    // prefix is not authority to move Geo, PPP, ACLs or a shared/primary rule.
    const untouched = (rows, omit) => rows.filter(row => !omit.has(row[property]) && (edit === undefined || row[property] !== edit));
    need(equal(untouched(a, drop), untouched(b, add)));
    return edit === undefined ? undefined : !equal(old.get(edit), next.get(edit));
}

function mergeOrdered(a, b, removed, added, key) {
    // The delta checker already proved the retained subsequence identical.
    // Weave both sides between the same anchors, not at the end of the file.
    // Old/new private rules have disjoint effective ingress (verified below).
    const result = [];
    let i = 0, j = 0;
    while (i < a.length || j < b.length) {
        while (i < a.length && removed.has(a[i][key])) result.push(a[i++]);
        while (j < b.length && added.has(b[j][key])) result.push(b[j++]);
        if (i < a.length || j < b.length) {
            need(i < a.length && j < b.length);
            result.push(b[j++]);
            i++;
        }
    }
    return result;
}

function checkReferences(main, bridge) {
    const binds = new Set();
    for (const config of [main, bridge]) {
        const ins = new Set(), outs = new Set();
        function unique(set, name) { need(tag(name) && !set.has(name)); set.add(name); }
        for (const inlet of config.inbounds) {
            unique(ins, inlet.tag);
            const protocols = xrayListenerProtocols(inlet);
            need(protocols.length && Number.isInteger(inlet.port) && inlet.port > 0 && inlet.port <= 65535);
            for (const protocol of protocols) unique(binds, `${protocol}:${inlet.port}`);
            for (const client of inlet.settings?.clients ?? []) if (client.reverse) unique(outs, client.reverse.tag);
        }
        for (const outlet of config.outbounds) {
            unique(outs, outlet.tag);
            if (outlet.settings?.reverse) unique(ins, outlet.settings.reverse.tag);
        }
        if (config.api) unique(outs, config.api.tag);
        for (const rule of config.routing.rules) need(outs.has(rule.outboundTag) &&
            (!rule.inboundTag || rule.inboundTag.every(name => ins.has(name))));
    }
}

const encode = config => Buffer.from(JSON.stringify(config));
function imagesForNode(id, old, desired, bridge, add, drop, occupied, selection) {
    const split = ({ inbounds, outbounds, routing: { rules, ...router }, ...fixed }) => ({ fixed, router, inbounds, outbounds, rules });
    const x = split(old), y = split(desired);
    need(equal(x.fixed, y.fixed) && equal(x.router, y.router) && equal(x.outbounds[0], y.outbounds[0]));
    need(!y.inbounds.some(row => add.inbounds.has(row.tag) && occupied.has(row.port)));
    const sniff = checkDelta(x.inbounds, y.inbounds, add.inbounds, drop.inbounds, 'tag', selection?.inboundTag);
    checkDelta(x.outbounds, y.outbounds, add.outbounds, drop.outbounds, 'tag');
    const switchRule = checkDelta(x.rules, y.rules, add.rules, drop.rules, 'ruleTag', selection?.ruleTag);
    if (selection) {
        const a = x.inbounds.find(row => row.tag === selection.inboundTag), b = y.inbounds.find(row => row.tag === selection.inboundTag);
        need(a?.protocol === 'vless' && b?.protocol === 'vless' && switchRule);
        if (sniff) need(typeof a.sniffing?.routeOnly === 'boolean' && typeof b.sniffing?.routeOnly === 'boolean' &&
            equal({ ...a, sniffing: { ...a.sniffing, routeOnly: b.sniffing.routeOnly } }, b));
        need(!add.rules.size && !drop.rules.size);
    }
    // Router policies for a new/retired receiver ingress cannot match other
    // traffic, including old channels that coexist through the switch.
    for (const [source, change] of [[x, drop], [y, add]]) {
        const effectiveIngress = new Set([...change.inbounds, ...source.outbounds
            .filter(row => change.outbounds.has(row.tag) && row.settings?.reverse).map(row => row.settings.reverse.tag)]);
        need(source.rules.filter(row => change.rules.has(row.ruleTag)).every(row =>
            row.inboundTag?.length === 1 && effectiveIngress.has(row.inboundTag[0])));
    }
    const assemble = ({ inbounds, outbounds, rules }) => ({ ...x.fixed, inbounds, outbounds, routing: { ...x.router, rules } });
    const joined = Object.fromEntries(sections.filter(([section]) => !selection || section !== 'rules').map(([section, prop]) => {
        // Leave a selected subscriber's position (and every other retained
        // row's position) unmodified when merging old/new channel artifacts.
        const rows = mergeOrdered(x[section], y[section], drop[section], add[section], prop);
        return [section, rows];
    }));
    const prepare = selection ? assemble({ ...x,
        inbounds: joined.inbounds.map(row => row.tag === selection.inboundTag ? x.inbounds.find(i => i.tag === row.tag) : row),
    }) : assemble(joined);
    const cutover = selection ? assemble({ ...joined, rules: y.rules }) : prepare;
    for (const image of [prepare, cutover, desired]) checkReferences(image, bridge);
    const ownership = Object.fromEntries(scopeFields.map(field => [field, [...new Set([...drop[field], ...add[field]])].sort()]));
    if (sniff) ownership.inbounds.push(selection.inboundTag);
    if (switchRule) ownership.rules.push(selection.ruleTag);
    return { prepare, cutover, ownership: { id, ...ownership }, routeOnlyChanged: !!sniff };
}

// Request-local image evidence only. Caller owns classification, saved
// predecessor provenance, host generations/locks, and publication CAS.
function deriveOrdinaryScopedStageImages(input) {
    try {
        const { portalId, inboundTag, admissionSha256, previousExtras, links, composition } = input;
        need(process.env.C3_REBUILD_CHAIN_APPLY === undefined && hex(portalId, 24) && hex(admissionSha256, 64) &&
            Array.isArray(input.nodes) && input.nodes.length >= 3 && input.nodes.length <= 128 &&
            Array.isArray(composition?.nodes) && Array.isArray(composition.links) && Array.isArray(links) &&
            links.length > 0 && links.length <= 128 && composition.links.length === links.length &&
            composition.accountExitsByRelay === undefined && composition.resolveAccountExit === undefined &&
            (composition.chainApply === undefined || composition.chainApply === false));
        const nodes = index(input.nodes, composition.nodes.length, ({ id, role, direct }) => {
            need(hex(id, 24) && roles.includes(role) && (direct === undefined || role === 'relay' && hex(direct, 64)));
            return id;
        });
        const graph = compileRebuildGraph(composition);
        need(graph.byNodeId.size === nodes.size && nodes.get(portalId)?.role === 'portal');
        const installed = composition.followRelayStates ?? [];
        const direct = index(installed, installed.length, row => id(row.node));
        need([...direct.keys()].every(k => nodes.get(k)?.direct !== undefined));
        for (const [k, { role, node }] of graph.byNodeId) {
            need(role === nodes.get(k)?.role && node.active === true && node.type === 'xray' && !node.useCustomConfig &&
                (nodes.get(k).direct !== undefined) === direct.has(k) && node.xray?.vlessEncryption !== true &&
                extras(node).every(extra => extra.vlessEncryption !== true));
        }
        const card = graph.byNodeId.get(portalId).node, desired = extras(card);
        const i = selectedChange(previousExtras, desired, inboundTag);
        const ruleTag = `${EXTRA_INBOUND_RULE_PREFIX}${i}-default`;
        const prior = { ...composition, nodes: composition.nodes.map(node => node === card
            ? { ...node, xray: { ...node.xray, extraInbounds: previousExtras } } : node) };
        const oldGraph = compileRebuildGraph(prior);
        const beforePins = files(input.before, nodes, 'before'), current = files(input.current, nodes, 'current');
        const target = files(input.target, nodes, 'target'), occupied = collectOccupiedAccountPorts(composition.occupiedPortsByNode ?? {});
        need([...occupied.keys()].every(k => nodes.has(k)));
        bindPhysical(graph, links, beforePins);
        const render = source => new Map(composeRebuildProfiles(source).map(({ nodeId, profile, config }) =>
            [slot(nodeId, profile), JSON.parse(JSON.stringify(config))]));
        const oldStock = render(prior), newStock = render(composition);
        for (const key of beforePins.keys()) {
            const now = current.get(key), pin = beforePins.get(key);
            need(now.sha256 === pin.sha256 && now.generation === pin.generation && sha(now.bytes) === pin.sha256 &&
                equal(strictProfile(now.bytes), oldStock.get(key)) && equal(strictProfile(target.get(key).bytes), newStock.get(key)));
            if (pin.profile === 'bridge') need(equal(oldStock.get(key), newStock.get(key)));
        }
        const p = slot(portalId), { [publicationField]: publication, ...priorCard } = card;
        priorCard.xray = { ...card.xray, extraInbounds: previousExtras };
        const priorPublication = prepareExtraPublication(priorCard, oldStock.get(p), {
            nodeId: portalId, added: previousExtras.map(row => row.inboundTag), removed: [], edited: [],
        });
        need(publication && equal(publication, priorPublication?.update?.$set[publicationField]));
        const successor = prepareExtraPublication(card, newStock.get(p), {
            nodeId: portalId, added: [], removed: [], edited: [inboundTag],
        });
        need(successor?.update?.$set[publicationField]);
        const oldChannels = buildTransitChannels(oldGraph), newChannels = buildTransitChannels(graph);
        const oldRoute = outboundFor(oldStock.get(p), oldGraph, oldChannels, portalId, i, inboundTag, ruleTag);
        const newRoute = outboundFor(newStock.get(p), graph, newChannels, portalId, i, inboundTag, ruleTag);
        const { added, removed } = scopedCarriers(oldChannels, newChannels, nodes);
        const before = [], prepared = [], switched = [], after = [], ownership = [], preparing = new Set(), retiring = new Set();
        let routeOnlyChanged = false;
        const orderedPins = [];
        function push(set, nodeId, profile, bytes) {
            need(bytes.length > 0 && bytes.length <= (8 << 20));
            set.push({ nodeId, profile, bytes: Buffer.from(bytes) });
        }
        for (const nodeId of graph.nodeIds) {
            const main = slot(nodeId), bridge = slot(nodeId, 'bridge');
            const original = oldStock.get(main), final = newStock.get(main), file = current.get(main), candidate = target.get(main).bytes;
            const stage = imagesForNode(nodeId, original, final, oldStock.get(bridge), added.get(nodeId), removed.get(nodeId),
                new Set(occupied.get(nodeId)),
                nodeId === portalId ? { inboundTag, ruleTag } : undefined);
            if (!equal(original, stage.prepare)) preparing.add(nodeId);
            if (!equal(stage.cutover, final)) retiring.add(nodeId);
            if (nodeId === portalId) routeOnlyChanged = stage.routeOnlyChanged;
            if (scopeFields.some(field => stage.ownership[field].length)) ownership.push(stage.ownership);
            const want = equal(original, final) ? file.bytes : candidate;
            const prep = equal(original, stage.prepare) ? file.bytes : equal(final, stage.prepare) ? want : encode(stage.prepare);
            const cut = equal(stage.prepare, stage.cutover) ? prep : equal(final, stage.cutover) ? want : encode(stage.cutover);
            for (const [set, mainBytes] of [[before, file.bytes], [prepared, prep], [switched, cut], [after, want]]) {
                push(set, nodeId, 'main', mainBytes);
                push(set, nodeId, 'bridge', current.get(bridge).bytes);
            }
            for (const profile of profiles) {
                const { sha256, generation } = beforePins.get(slot(nodeId, profile));
                orderedPins.push({ nodeId, profile, sha256, generation });
            }
        }
        for (const images of [before, prepared, switched, after]) need(images.reduce((n, row) => n + row.bytes.length, 0) <= (64 << 20));
        const prepareOrder = graph.nodeIds.slice().reverse().filter(k => preparing.has(k));
        const retireOrder = graph.nodeIds.filter(k => retiring.has(k));
        const roster = graph.nodeIds.map(k => {
            const { id, role, direct } = nodes.get(k);
            return { id, role, ...(direct !== undefined && { direct }) };
        });
        const estates = [before, prepared, switched, after];
        const phaseDigests = Object.freeze(estates.map(rows => Object.freeze(rows.map(row => sha(row.bytes)))));
        // Project each row before nesting it. The canonical encoder excludes
        // live link telemetry only at the top level of a link snapshot.
        const workingLinks = [...links].sort((a, b) => id(a._id).localeCompare(id(b._id))).map(linkSnapshot);
        const evidenceSha256 = sha(linkSnapshotBytes({ links: workingLinks,
            previousExtras, desired, publication, publicationAfter: successor.update.$set[publicationField] }));
        const bound = sha(JSON.stringify(['ordinary-extra-relay-stage-images-v1', admissionSha256, portalId, inboundTag, ruleTag, oldRoute,
            newRoute, roster, orderedPins, phaseDigests, evidenceSha256, prepareOrder, retireOrder, ownership]));
        for (const rows of [...estates, roster, orderedPins]) {
            rows.forEach(Object.freeze);
            Object.freeze(rows);
        }
        for (const claim of ownership) {
            for (const field of scopeFields) Object.freeze(claim[field]);
            Object.freeze(claim);
        }
        const plannerInput = Object.freeze({ portalId, inboundTag, ruleTag, receiverId: newRoute.receiverId, admissionSha256: bound,
            nodes: roster, before, prepared, switched, after, prepareOrder: Object.freeze(prepareOrder),
            retireOrder: Object.freeze(retireOrder), ownership: Object.freeze(ownership) });
        // Buffers remain mutable. The planner copies each operand and checks
        // its SHA against this private snapshot before it can build a step.
        stageProofs.set(plannerInput, Object.freeze({ openingPins: orderedPins, phaseDigests }));
        return { plannerInput,
        cas: { before: orderedPins,
            after: after.map(({ nodeId, profile }, index) => ({ nodeId, profile, sha256: phaseDigests[3][index] })),
            publicationBeforeSha256: sha(linkSnapshotBytes({ publication })),
            publicationAfterSha256: sha(linkSnapshotBytes({ publication: successor.update.$set[publicationField] })),
        }, cutover: { before: oldRoute, after: newRoute, routeOnlyChanged } };
    } catch {
        // Never return parser/stock composer values (profiles carry credentials).
        return undefined;
    }
}

const getOrdinaryScopedStageProof = input => stageProofs.get(input);

module.exports = { deriveOrdinaryScopedStageImages, getOrdinaryScopedStageProof };
