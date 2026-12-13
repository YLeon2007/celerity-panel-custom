'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { createHash, createPrivateKey, createPublicKey } = require('node:crypto');
const { parseXrayAclPorts } = require('./configGenerator');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { exactExtraRows, managedInboundSha256, matchesExtraReceipt, prepareExtraPublication, subscriberTag, publicationField }
    = require('./rebuildExtraInboundPublication');
const { hasObservedScopedTransit } = require('./rebuildPreviewExitImpact');
const { REBUILD_POLICY_RULE_PREFIX: policy } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const x25519Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');

function publicFromPrivate(value) {
    try {
        const raw = Buffer.from(value, 'base64url');
        if (raw.length !== 32 || raw.toString('base64url') !== value) return undefined;
        return createPublicKey(createPrivateKey({ key: Buffer.concat([x25519Prefix, raw]),
            format: 'der', type: 'pkcs8' })).export({ format: 'jwk' }).x;
    } catch { return undefined; }
}

const get = (row, path) => path.reduce((value, key) => value?.[key], row);
const safeTag = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?![\s\S])/.test(value) ? value : null;
const port = value => Number.isInteger(value) && value > 0 && value <= 65535 ? value : null;
const host = value => typeof value === 'string' && value.length <= 253 && /^[A-Za-z0-9.-]+(?![\s\S])/.test(value) ? value : null;
function dest(value) {
    const match = typeof value === 'string' && /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})(?![\s\S])/.exec(value);
    return match && match[1].length <= 253 && port(Number(match[2])) ? value : null;
}
const sni = value => Array.isArray(value) && value.length <= 32 && value.every(host) ? value : host(value);
const enumOf = (...values) => value => values.includes(value) ? value : null;
const changed = () => 'changed';
const reality = key => ['streamSettings', 'realitySettings', key];
const tls = key => ['streamSettings', 'tlsSettings', key];
const fields = [
    ['tag', ['tag'], safeTag],
    ['port', ['port'], port, true],
    ['protocol', ['protocol'], enumOf('vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'dokodemo-door')],
    ['transport', ['streamSettings', 'network'], enumOf('tcp', 'raw', 'ws', 'grpc', 'httpupgrade', 'xhttp', 'splithttp', 'kcp', 'quic')],
    ['security', ['streamSettings', 'security'], enumOf('none', 'reality', 'tls')],
    ['dest', reality('dest'), dest, true],
    ['sni', reality('serverNames'), sni, true],
    ['sni', tls('serverName'), sni, true],
    ['privateKey', reality('privateKey'), changed, true],
    ['publicKey', reality('publicKey'), changed],
    // Short IDs are published to subscribers but are still authentication
    // material. Do not include their values in an operator report.
    ['shortIds', reality('shortIds'), changed, true],
];
const flow = row => Array.isArray(row?.settings?.clients)
    ? [...new Set(row.settings.clients.map(c => c.flow || ''))].sort() : undefined;
const publicFlow = value => value?.map(enumOf('', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443')) ?? null;
const security = enumOf('none', 'reality', 'tls');
const lifecycleScopedRefusal = 'portal-scoped-lifecycle-unavailable';

// cc-agent persists named clients from a map. On the ordinary membership
// lane only, a permutation of the exact retained rows is not account drift.
// Do not sort, amend or substitute either raw profile used for CAS or Apply.
function retainedInboundsInOrder(rows, reference, managedTags) {
    if (!managedTags || rows.length !== reference.length) return rows;
    return rows.map((row, i) => {
        const other = reference[i];
        if (row.tag !== other.tag || !managedTags.has(row.tag) || row.protocol !== 'vless' || other.protocol !== 'vless') return row;
        const a = row.settings?.clients, b = other.settings?.clients;
        if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length || equal(a, b)) return row;
        const byEmail = new Map(), ids = new Set();
        for (const client of a) {
            if (!client || typeof client.email !== 'string' || !client.email || typeof client.id !== 'string' ||
                !client.id || byEmail.has(client.email) || ids.has(client.id)) return row;
            byEmail.set(client.email, client);
            ids.add(client.id);
        }
        for (const client of b) {
            if (!byEmail.has(client?.email) || !equal(client, byEmail.get(client.email))) return row;
            byEmail.delete(client.email);
        }
        return { ...row, settings: { ...row.settings, clients: b } };
    });
}

function singleMembership(before, after, dropped, added, managedTags) {
    if (dropped.length + added.length !== 1) return;
    const kind = added.length ? 'added' : 'removed';
    const tag = (added.length ? added : dropped)[0];
    const larger = added.length ? after : before, smaller = added.length ? before : after;
    const rows = larger.filter(row => row.tag === tag), inbound = rows[0];
    if (rows.length !== 1 || !subscriberTag(tag) || inbound.protocol !== 'vless' || !port(inbound.port) ||
        !security(inbound.streamSettings?.security) ||
        !equal(retainedInboundsInOrder(larger.filter(row => row.tag !== tag), smaller, managedTags), smaller)) return;
    return { kind, tag, inbound };
}

function withoutAddedRelayRule(rules, relayMembership) {
    if (!relayMembership) return rules;
    const index = rules?.findIndex(rule => equal(rule, relayMembership.rule)) ?? -1;
    if (index < 1 || index >= rules.length - 1 || rules.at(-1).ruleTag !== `${policy}default` ||
        rules.findLastIndex(rule => equal(rule, relayMembership.rule)) !== index) return;
    return rules.filter((_, i) => i !== index);
}

function matchesMembership(before, after, bridge, { kind, tag, inbound }, primaryTag, managedTags, relayMembership) {
    const larger = kind === 'added' ? after : before, smaller = kind === 'added' ? before : after;
    const others = larger.inbounds.filter(i => i.tag !== tag);
    if (larger.inbounds.length !== others.length + 1 || !equal(larger.inbounds.find(i => i.tag === tag), inbound) ||
        [...others, ...(bridge?.inbounds ?? [])].some(i => i.tag === tag || i.port === inbound.port)) return false;
    const amended = structuredClone(larger);
    amended.inbounds = retainedInboundsInOrder(others, smaller.inbounds, managedTags);
    if (relayMembership) {
        if (kind !== 'added' || relayMembership.tag !== tag) return false;
        const rules = withoutAddedRelayRule(amended.routing?.rules, relayMembership);
        if (!rules) return false;
        amended.routing.rules = rules;
    }
    // The stock composer inserts the tag into existing shared policies and
    // subscriber ACLs. No rule, selector, exit, or evaluation order may ride
    // along: subtract only one occurrence from existing inboundTag lists.
    for (const rule of amended.routing?.rules ?? []) {
        if (!Array.isArray(rule.inboundTag) || !rule.inboundTag.includes(tag)) continue;
        const remaining = rule.inboundTag.filter(value => value !== tag);
        if (rule.type !== 'field' || !remaining.includes(primaryTag) || remaining.includes('API_INBOUND') ||
            remaining.length !== rule.inboundTag.length - 1) return false;
        rule.inboundTag = remaining;
    }
    return equal(amended, smaller);
}

function proveManagedMembership(card, { kind, tag, inbound }, relayMembership) {
    if (!card || !subscriberTag(tag) || !subscriberTag(card.primaryTag) || !Array.isArray(card.desired) || tag === card.primaryTag) return false;
    const desired = card.desired.filter(row => row?.inboundTag === tag);
    const snapshot = card.applied;
    const prior = Array.isArray(snapshot?.extras) ? snapshot.extras.filter(row => row?.tag === tag) : [];
    if (kind === 'added') return desired.length === 1 && desired[0].port === inbound.port &&
        (desired[0].security ?? 'reality') === inbound.streamSettings.security && desired[0].exitLinkId == null &&
        (desired[0].relayExitNodeId == null ? !relayMembership : relayMembership?.tag === tag) && !prior.length;
    if (desired.length || snapshot?.v !== 1 || snapshot.ip !== card.ip) return false;
    const digest = managedInboundSha256(inbound);
    return prior.length === 1 && prior[0].client?.port === inbound.port &&
        prior[0].client?.security === inbound.streamSettings.security && !!digest && prior[0].inboundSha256 === digest;
}

// mainProfile puts the API rule first, then one deny per retained card ACL in
// exact order. Match that filtered reject grammar, not an arbitrary rule with
// the primary tag in its selector.
function subscriberDenies(card, tags) {
    return (card.aclRules ?? []).filter(rule => typeof rule === 'string' && /^reject\(.+\)$/.test(rule)).map(rule => {
        const target = rule.slice(7, -1);
        return { type: 'field', outboundTag: 'block', inboundTag: tags, ...(target === 'all' ? { ruleTag: 'acl-catch-all' }
            : target === 'protocol:bittorrent' ? { protocol: ['bittorrent'] }
            : target.startsWith('port:') ? { port: parseXrayAclPorts(target.slice(5)) }
            : target.startsWith('geoip:') ? { ip: [target] }
            : { domain: [target.startsWith('geosite:') ? target : `full:${target}`] }) };
    });
}

function matchesSubscriberRouting(card, before, after, tag, oldTags, nextTags, relayMembership) {
    const old = before.routing?.rules, next = withoutAddedRelayRule(after.routing?.rules, relayMembership);
    if (!Array.isArray(old) || !Array.isArray(next) || old.length !== next.length) return false;
    if (!equal(next[0], { type: 'field', inboundTag: ['API_INBOUND'], outboundTag: 'API' })) return false;
    const expectedDenies = subscriberDenies(card, nextTags);
    if (!equal(next.slice(1, expectedDenies.length + 1), expectedDenies)) return false;
    const suffixes = new Set();
    const shared = /^(default|geo-\d+-(domain|ip))(?![\s\S])/;
    const egress = tag => after.outbounds?.some(outbound => outbound.tag === tag) ||
        after.inbounds.some(inbound => /^rebuild-rp-conn-[a-f0-9]{8}$/.test(inbound.tag) &&
            tag === inbound.tag.replace('-conn-', '-egress-') && inbound.settings?.clients?.some(client => client.reverse?.tag === tag));
    for (const [index, rule] of next.entries()) {
        const acl = index > 0 && index <= expectedDenies.length;
        const match = typeof rule.ruleTag === 'string' && rule.ruleTag.startsWith(policy) && shared.exec(rule.ruleTag.slice(policy.length));
        const selector = match?.[2];
        if (!acl && !match) {
            if (!equal(old[index], rule) || old[index].inboundTag?.includes(tag)) return false;
            continue;
        }
        if (match) {
            if (index <= expectedDenies.length || suffixes.has(match[1]) || (selector ? index === next.length - 1 : index !== next.length - 1) ||
                rule.type !== 'field' || Object.keys(rule).length !== (selector ? 5 : 4) ||
                (selector && (!Array.isArray(rule[selector]) || !rule[selector].length)) ||
                !egress(rule.outboundTag) || !equal(rule.inboundTag, nextTags)) return false;
            suffixes.add(match[1]);
        }
        if (!equal(old[index], { ...rule, inboundTag: oldTags })) return false;
    }
    return suffixes.has('default');
}

function collectProfiles(rows, nodes) {
    if (!Array.isArray(rows) || rows.length !== 2 * nodes.size) return;
    const result = new Map();
    for (const { nodeId, profile, config, publishedKeyMismatch, publishedKeyMismatchTags } of rows) {
        const slot = `${nodeId}:${profile}`;
        if (!nodes.has(nodeId) || !['main', 'bridge'].includes(profile) || result.has(slot) || !Array.isArray(config?.inbounds) ||
            publishedKeyMismatch || publishedKeyMismatchTags?.length || config.inbounds.some(row => typeof row?.tag !== 'string') ||
            new Set(config.inbounds.map(row => row.tag)).size !== config.inbounds.length) return;
        result.set(slot, config);
    }
    return result;
}

// Pure, private admission for the ordinary journaled MAIN lane only. A
// result is not a writer capability or a ticket. The caller owns complete
// raw link/card observations, composer provenance, raw bytes/generations,
// existing consent and journal admission, and same-owner rechecks.
function admitLifecycle({ request, nodes, links, preimages, candidates, card, transit, extraRelayScoped,
    membershipChanged, ordinaryMain, ordinaryMembership, mayPreserveScopedMembership, relayMembership } = {}) {
    try {
        if (request?.remove !== true && membershipChanged !== true) return;
        if (!Array.isArray(links) || !Array.isArray(nodes) || !Array.isArray(preimages)) return;
        const observedMain = new Map(preimages.filter(row => row.profile === 'main').map(row => [row.nodeId, row.config]));
        const liveScoped = hasObservedScopedTransit(observedMain, links);
        const transitScoped = liveScoped || (membershipChanged === true && (transit?.after?.length > 0 || transit?.blocked));
        const scoped = transitScoped || extraRelayScoped === true;
        // The complete comparison below permits one subscriber tag and,
        // for a proved shared carrier, its exact stock egress override.
        if (scoped && (ordinaryMembership !== true || mayPreserveScopedMembership !== true || request?.remove || (!liveScoped && !extraRelayScoped))) {
            // For a selector-only scope, keep the coordinator's scoped
            // refusal classification (including MEMBERSHIP).
            return transitScoped ? { refusal: lifecycleScopedRefusal } : undefined;
        }
        const nodeId = request?.nodeId;
        if (request?.remove || request?.nodeSelection !== true || request.linkId !== undefined || ordinaryMain !== true ||
            typeof nodeId !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId) || String(card?._id) !== nodeId ||
            card.cascadeRole !== 'portal' || card.active !== true || card.type !== 'xray' ||
            (card.useCustomConfig !== undefined && card.useCustomConfig !== false)) return;
        const estate = new Set(nodes);
        if (estate.size < 2 || estate.size !== nodes.length || !estate.has(nodeId) || !links.some(row => row.active === true &&
            !row.rebuildDelete && String(row.portalNode) === nodeId && estate.has(String(row.bridgeNode)) && String(row.bridgeNode) !== nodeId)) return;
        const old = collectProfiles(preimages, estate), next = collectProfiles(candidates, estate);
        const target = `${nodeId}:main`;
        if (!old || !next || [...old].some(([slot, config]) => slot !== target && !equal(config, next.get(slot)))) return;
        const before = old.get(target), after = next.get(target), bridge = old.get(`${nodeId}:bridge`);
        const primary = card.xray?.inboundTag || 'vless-in', desired = card.xray?.extraInbounds ?? [];
        const prior = exactExtraRows(card);
        if (!prior || !Array.isArray(desired) || desired.some(row => !subscriberTag(row?.inboundTag))) return;
        const managedTags = ordinaryMembership === true ? new Set([primary, ...prior.map(row => row.tag)]) : undefined;
        const a = new Set(before.inbounds.map(row => row.tag)), b = new Set(after.inbounds.map(row => row.tag));
        const membership = singleMembership(before.inbounds, after.inbounds, [...a].filter(tag => !b.has(tag)),
            [...b].filter(tag => !a.has(tag)), managedTags);
        if (!membership) return;
        const { kind, tag } = membership;
        if (!proveManagedMembership({ primaryTag: primary, ip: card.ip, desired, applied: card[publicationField] }, membership, relayMembership)) return;
        const subscribers = config => config.inbounds.filter(row => subscriberTag(row.tag));
        const oldTags = [primary, ...prior.map(row => row.tag)], nextTags = [primary, ...desired.map(row => row.inboundTag)];
        if (!equal(subscribers(before).map(row => row.tag), oldTags) || !equal(subscribers(after).map(row => row.tag), nextTags) ||
            ![before, after].every(config => config.inbounds.some(row => row.tag === primary && row.protocol === 'vless')) ||
            nextTags.length !== new Set(nextTags).size || prior.some(row => !matchesExtraReceipt(row,
                before.inbounds.find(inbound => inbound.tag === row.tag))) ||
            !matchesMembership(before, after, bridge, membership, primary, managedTags, relayMembership) ||
            !matchesSubscriberRouting(card, before, after, tag, oldTags, nextTags, relayMembership)) return;
        const change = { nodeId, added: kind === 'added' ? [tag] : [], removed: kind === 'removed' ? [tag] : [], edited: [] };
        const publication = prepareExtraPublication(card, after, change)?.update;
        if (!publication) return;
        const binding = createHash('sha256').update(linkSnapshotBytes({ lifecycle: 'ordinary-main-v1', change, desired,
            prior: card[publicationField] ?? null, publication, ...(relayMembership && { relayMembership }) })).digest('hex');
        return { change, binding, ...(relayMembership && { relayMembership }), ...(scoped && { preservesScoped: true }) };
    } catch { return undefined; }
}

function summarize(before, after, mismatchTags = []) {
    const a = new Map(), b = new Map();
    for (const [rows, map] of [[before, a], [after, b]]) for (const row of rows) {
        if (!map.has(row.tag)) map.set(row.tag, []);
        map.get(row.tag).push(row);
    }
    const mismatches = new Set(mismatchTags);
    const dropped = [...a.keys()].filter(tag => !b.has(tag)), added = [...b.keys()].filter(tag => !a.has(tag));
    const membership = !mismatches.size && singleMembership(before, after, dropped, added);
    // Pair one unambiguous rename for display only. Never approve a rename:
    // cc-agent persists clients using the configured tag and flow.
    const rename = dropped.length === 1 && added.length === 1;
    const tags = [...new Set([...a.keys(), ...b.keys(), ...mismatches])].filter(tag => !rename || tag !== added[0]);
    const inbounds = [], patch = [], replacements = new Map();
    let admissible = true;
    for (const tag of tags) {
        const oldRows = a.get(tag) ?? [], nextTag = rename && tag === dropped[0] ? added[0] : tag;
        const newRows = b.get(nextTag) ?? [], mismatch = mismatches.has(nextTag);
        if (equal(oldRows, newRows) && !mismatch) continue;
        const old = oldRows[0], next = newRows[0], changes = [];
        if (membership?.tag === tag) {
            // Lifecycle rows carry identity and direction only; the complete
            // inbound stays private for the membership proof.
            inbounds.push({ tag, port: membership.inbound.port, changes: [{ field: membership.kind }] });
            continue;
        }
        const rest = old && structuredClone(old), edits = [], paths = [];
        let safe = !mismatch && oldRows.length === 1 && newRows.length === 1 &&
            old.protocol === 'vless' && next.protocol === 'vless' && safeTag(nextTag) !== null;
        const emit = (field, before, after, project) => changes.push({ field, before: project(before), after: project(after) });
        for (const [field, path, project, writable] of fields) {
            const x = get(old, path), y = get(next, path);
            if (equal(x, y)) continue;
            emit(field, x, y, project);
            // Keep tag, flow, account identity, listener address, certificate
            // and transport semantics fixed. The stock agent uses these same
            // tag/flow pairs to reconcile users after Xray restarts.
            const parent = get(rest, path.slice(0, -1));
            if (!writable || y === undefined || !parent || (field !== 'port' && path[1] === 'realitySettings' &&
                (old?.streamSettings?.security !== 'reality' || next?.streamSettings?.security !== 'reality')) ||
                (project(y) === null) || (field === 'privateKey' && !publicFromPrivate(y))) { safe = false; continue; }
            parent[path.at(-1)] = y;
            edits.push([field, x, y]);
            paths.push([path, y]);
        }
        const x = flow(old), y = flow(next);
        if (!equal(x, y)) emit('flow', x, y, publicFlow);
        const previousPublic = publicFromPrivate(get(old, reality('privateKey')));
        const candidatePublic = publicFromPrivate(get(next, reality('privateKey')));
        if ((mismatch || previousPublic !== candidatePublic) && !changes.some(c => c.field === 'publicKey')) {
            emit('publicKey', undefined, undefined, changed);
        }
        if (!safe || !equal(rest, next) || !edits.length) admissible = false;
        else replacements.set(tag, paths);
        // An out-of-contract, secret-bearing or account-roster-only change is
        // still reported for this inbound, with no private values or paths.
        inbounds.push({ tag: safeTag(next?.tag ?? old?.tag ?? tag), port: port(next?.port ?? old?.port), changes });
        patch.push([tag ?? null, edits]);
    }
    return { inbounds, patch, admissible: admissible && !membership, membership, membershipChanged: dropped.length + added.length > 0, matchesProfile(old, next) {
        const amended = structuredClone(old);
        for (const inbound of amended?.inbounds ?? []) {
            const edits = replacements.get(inbound.tag);
            if (!edits) continue;
            for (const [path, value] of edits) get(inbound, path.slice(0, -1))[path.at(-1)] = value;
        }
        return equal(amended, next);
    } };
}

module.exports = { summarize, publicFromPrivate, matchesMembership, proveManagedMembership, managedInboundSha256,
    admitLifecycle, lifecycleScopedRefusal };
