'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { createHash } = require('node:crypto');
const { appliedLink } = require('./rebuildAppliedLink');
const { MAX_MAIN_PROOF_BYTES } = require('./rebuildSshLimits');
const { composeRebuildProfiles, ingressTag, egressTag } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');

const ID = /^[a-f0-9]{24}(?![\s\S])/;
const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const EPOCH = /^[a-f0-9]{32}(?![\s\S])/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/i;
const NAMES = ['main', 'bridge'];
const port = n => Number.isSafeInteger(n) && n > 0 && n <= 65535;
const id = value => value?.toHexString?.() ?? value?._id?.toHexString?.() ?? value?._id ?? value;
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const plain = value => value != null && Object.getPrototypeOf(value) === Object.prototype;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const need = (ok, reason) => {
    if (!ok) {
        const code = `REBUILD_UNREACHABLE_${reason}`;
        throw Object.assign(new Error(code), { code });
    }
};
const validBytes = value => typeof value === 'string' && value.length <= MAX_MAIN_PROOF_BYTES
    && Buffer.byteLength(value) <= MAX_MAIN_PROOF_BYTES && value.isWellFormed();
const plans = new WeakSet();

function observationMatches(nodeId, profiles, authority) {
    return plain(profiles) && plain(authority) && id(authority.nodeId) === nodeId && NAMES.every(name =>
        validBytes(profiles[name]) && matches(SHA, authority[`${name}Sha256`]) && sha(profiles[name]) === authority[`${name}Sha256`]);
}

const exactKeys = (object, names) => Object.keys(object).every(key =>
    !names.some(name => name.toLowerCase() === key.toLowerCase()) || names.includes(key));

function parseProfile(bytes) {
    let config;
    let stable;
    try {
        config = JSON.parse(bytes);
        // A round trip must not hide duplicate keys, precision loss, or other
        // lossy/non-stock token spellings. Whitespace alone is harmless.
        stable = JSON.stringify(config) === bytes.replace(/"(?:[^"\\]|\\[\s\S])*"|[ \t\r\n]+/g,
            token => token[0] === '"' ? token : '');
    } catch { /* fail without returning parser errors or sensitive input */ }
    const rows = value => Array.isArray(value) && value.every(plain);
    need(stable && plain(config) && plain(config.routing) &&
        [config.inbounds, config.outbounds, config.routing.rules].every(rows), 'PROFILE_UNPROVED');
    // The Go loader can recognize case variants. Never prove ownership using
    // only one spelling when it could boot a different handler/rule section.
    need(exactKeys(config, ['inbounds', 'outbounds', 'routing', 'reverse', 'observatory', 'burstObservatory']) &&
        !Object.keys(config).some(key => /^(?:inbound|outbound)(?:detour)?$/i.test(key)) &&
        exactKeys(config.routing, ['rules', 'balancers', 'domainStrategy']) &&
        [...config.inbounds, ...config.outbounds].every(row => exactKeys(row, ['tag', 'port', 'settings'])) &&
        config.routing.rules.every(rule => exactKeys(rule, ['inboundTag', 'outboundTag', 'ruleTag', 'balancerTag'])) &&
        (config.routing.balancers === undefined || rows(config.routing.balancers) &&
            config.routing.balancers.every(row => exactKeys(row, ['selector']))) &&
        [config.observatory, config.burstObservatory].every(row => row === undefined ||
            plain(row) && exactKeys(row, ['subjectSelector'])), 'PROFILE_UNPROVED');
    return config;
}

function chooseLink(linkId, nodeId, graph, dependencies) {
    need(matches(ID, linkId) && matches(ID, nodeId) && Array.isArray(graph?.nodes) && Array.isArray(graph.links), 'SCOPE_UNPROVED');
    need(Array.isArray(dependencies) && dependencies.length === 0, 'DEPENDENCY');
    const rows = graph.links.filter(row => id(row) === linkId);
    need(rows.length === 1, 'SCOPE_UNPROVED');
    const [link] = rows;
    const source = id(link.portalNode), target = id(link.bridgeNode);
    need(matches(ID, source) && matches(ID, target) && source !== target && [source, target].includes(nodeId) &&
        (link.source === undefined || id(link.source) === source) && (link.target === undefined || id(link.target) === target), 'SCOPE_UNPROVED');
    const only = key => graph.nodes.filter(node => id(node) === key);
    const from = only(source), to = only(target);
    const role = node => node.role ?? node.cascadeRole;
    need(from.length === 1 && to.length === 1 && role(from[0]) === 'relay' && role(to[0]) === 'bridge' &&
        [...from, ...to].every(node => node.type === 'xray' && node.active === true && !node.useCustomConfig &&
            typeof node.ip === 'string' && node.ip.length > 0) && from[0].ip !== to[0].ip, 'UNSUPPORTED_ROLES');
    need(link.rebuildExit == null && link.rebuildAppliedExit == null, 'DEPENDENCY');

    const desired = appliedLink(link);
    const actual = link.rebuildApplied;
    need(link.active === true && !link.rebuildDelete && !link.lifecycle &&
        (link.rebuildDesiredEdited === undefined || link.rebuildDesiredEdited === false) &&
        matches(EPOCH, link.rebuildApplyEpoch) && matches(SHA, link.rebuildAppliedMainSha256) &&
        ['reverse', 'forward'].includes(desired.mode) && ['vless', 'vmess'].includes(desired.protocol) &&
        matches(UUID, desired.uuid) && port(desired.port) && plain(actual) && Reflect.ownKeys(actual).length === 5 &&
        Object.keys(desired).every(key => Object.hasOwn(actual, key) &&
            (key === 'listener' ? id(actual[key]) === id(desired[key]) : actual[key] === desired[key])), 'APPLIED_UNPROVED');
    const identity = value => typeof value === 'string' && value.toLowerCase() === desired.uuid.toLowerCase();
    for (const row of graph.links) {
        if (row === link) continue;
        const refs = [row?.portalNode, row?.bridgeNode, row?.source, row?.target, row?.rebuildApplied?.listener].map(id);
        // The desired compiler skips inactive and deleting rows. They can
        // still own an applied path or need a shared-policy edit on a third host.
        need(!refs.includes(source) && !refs.includes(target), 'SHARED_TOPOLOGY');
        need(!identity(row?.tunnelUuid) && !identity(row?.rebuildApplied?.uuid), 'SHARED_CREDENTIAL');
    }
    return { link, nodes: [...from, ...to], source, mode: desired.mode, uuid: desired.uuid };
}

function project({ link, nodes, source }, nodeId, profile, panelTls, preparedLink) {
    // Project only the fields needed to reconstruct policy scope and link
    // wire data. Subscriber credentials/transport, user rows, service versions
    // and availability on the omitted host are not projection inputs.
    const cards = nodes.map(node => {
        const extra = node.xray?.extraInbounds;
        const xray = { apiPort: node.xray?.apiPort, inboundTag: node.xray?.inboundTag,
            extraInbounds: Array.isArray(extra) ? extra.map(row => ({ inboundTag: row?.inboundTag, port: row?.port })) : [] };
        return { _id: id(node), active: true, ip: node.ip, cascadeRole: node.role ?? node.cascadeRole, type: node.type,
            ...(id(node) === source ? { port: node.port, xray, aclRules: node.aclRules } : {}) };
    });
    // The stock composer only uses versions to restrict the allowed REALITY
    // fingerprint class; it renders the same bytes for all admitted versions.
    // Reconstruct under its most restrictive relay->bridge class. This is NOT
    // a probe, not version evidence, and not approval of an old core-only fp.
    const dialerVersions = new Map(cards.map(({ _id }) => [_id, '26.11.0']));
    // prepareLinks deliberately strips the applied tuple. Keep the complete
    // inventory row as authority; consume only the matching prepared key.
    const wire = { ...link };
    delete wire._rebuildVless;
    if (preparedLink !== undefined) {
        need(id(preparedLink) === id(link), 'PROJECTION_UNPROVED');
        const key = Object.getOwnPropertyDescriptor(preparedLink, '_rebuildVless');
        if (key && !key.enumerable && Object.hasOwn(key, 'value')) Object.defineProperty(wire, '_rebuildVless', key);
    }
    let result;
    try {
        result = composeRebuildProfiles({ nodes: cards, links: [wire], dialerVersions, panelTls })
            .find(row => row.nodeId === nodeId && row.profile === profile)?.config;
    } catch { /* do not forward composer errors or link details */ }
    need(result, 'PROJECTION_UNPROVED');
    return result;
}

const scoped = tag => typeof tag === 'string' && (/^(?:rebuild-policy-(?:portal|transit)-|rebuild-account-exit-|relay-l2tp-)/.test(tag)
    || ['rebuild-relay-ingress', 'rebuild-l2tp-handoff', 'rebuild-l2tp-block'].includes(tag));
const scopeOf = rule => rule.inboundTag;

function checkSurvivors(configs, tokens, selectors, uuid, listenerPort) {
    for (const config of Object.values(configs)) {
        // Also account for Xray fields whose matching is by outbound prefix
        // rather than equality. Never use them to select anything to remove.
        const selectorSets = [config.observatory?.subjectSelector, config.burstObservatory?.subjectSelector,
            ...(config.routing.balancers ?? []).map(row => row.selector)];
        for (const list of selectorSets) if (list !== undefined) {
            need(Array.isArray(list) && list.every(value => typeof value === 'string'), 'PROFILE_UNPROVED');
            need(!list.some(prefix => selectors.some(tag => tag.startsWith(prefix))), 'REFERENCE_REMAINS');
        }
        if (listenerPort !== undefined) for (const inbound of config.inbounds) {
            const settings = inbound.settings;
            if (!plain(settings)) continue;
            need(exactKeys(settings, ['fallbacks']), 'PROFILE_UNPROVED');
            if (settings.fallbacks === undefined) continue;
            need(Array.isArray(settings.fallbacks) && settings.fallbacks.every(row => plain(row) && exactKeys(row, ['dest'])), 'PROFILE_UNPROVED');
            for (const { dest } of settings.fallbacks) {
                // Xray accepts both a local numeric port and a TCP endpoint.
                const target = typeof dest === 'string' ? /(?:^|:)(\d+)$/.exec(dest.trim())?.[1] : dest;
                need(Number(target) !== listenerPort, 'REFERENCE_REMAINS');
            }
        }
        const values = [config];
        while (values.length) {
            const value = values.pop();
            if (typeof value === 'string') {
                need(!tokens.has(value) && value.toLowerCase() !== uuid, 'REFERENCE_REMAINS');
            } else if (value && typeof value === 'object') {
                for (const [key, item] of Object.entries(value)) {
                    need(!tokens.has(key) && key.toLowerCase() !== uuid, 'REFERENCE_REMAINS');
                    values.push(item);
                }
            }
        }
    }
}

function image(bytes, sha256 = sha(bytes)) {
    return Object.freeze({ bytes, sha256 });
}

/**
 * Pure, private planner for an already-applied isolated relay -> bridge link.
 * graph = {nodes, links}: private lean cards and COMPLETE link inventory,
 * including inactive/deleting and applied-listener refs. For encrypted VLESS,
 * preparedLink is the read-only prepareLinks result for that same raw row.
 * Only its non-enumerable key material is used; never seed it from Xray.
 * dependencies is the caller's independently checked blocker list (desired and
 * applied account/portal selections, route groups, pending operations, live
 * DIRECT/PPP ownership, other owners). An absent projection is NOT clear.
 * profiles = {main, bridge}: exact UTF-8 text, both installed. observedAuthority
 * = {nodeId, mainSha256, bridgeSha256} from the authenticated, bound observer.
 * The caller owns distinct physical endpoint proof, classification, freshness,
 * locks, host-generation CAS, staging, and independent runtime verification.
 * panelTls is the stock private composer input, if needed for the exact wire.
 * Only `changes` may be exposed. `baseline`/`candidate` contain private exact
 * {main,bridge} images; JSON.parse(image.bytes) is the changed staging config.
 */
function buildUnreachableProfilePlan({ linkId, nodeId, graph, dependencies, profiles, observedAuthority, preparedLink, panelTls = {} } = {}) {
    linkId = id(linkId);
    nodeId = id(nodeId);
    const scope = chooseLink(linkId, nodeId, graph, dependencies);
    const { mode, source, uuid, link } = scope;
    const role = nodeId === source ? 'relay' : 'bridge';
    const profile = role === 'relay' ? 'main' : 'bridge';
    need(observationMatches(nodeId, profiles, observedAuthority) &&
        (role !== 'relay' || link.rebuildAppliedMainSha256 === observedAuthority.mainSha256), 'OBSERVATION_MISMATCH');
    // The persisted link stores only the source MAIN digest, never a target
    // BRIDGE digest. On the bridge, join the tuple to the exact projection
    // below and bind BOTH freshly observed local bytes; don't pretend the
    // source digest attests another node's file.
    const configs = Object.fromEntries(NAMES.map(name => [name, parseProfile(profiles[name])]));
    need(Object.values(configs).every(config => [...config.inbounds, ...config.outbounds].every(row => !scoped(row.tag))
        && config.routing.rules.every(row => !scoped(row.ruleTag))), 'DEPENDENCY');
    const config = configs[profile];
    const projected = project(scope, nodeId, profile, panelTls, preparedLink);
    const ingress = ingressTag({ id: linkId, mode });
    const egress = egressTag({ id: linkId, mode });
    const reverse = mode === 'reverse';
    const connector = reverse ? `rebuild-rp-conn-${linkId.slice(-8)}` : ingress;
    const dialer = reverse ? `rebuild-rp-dial-${linkId.slice(-8)}` : egress;
    const listener = (role === 'relay') === reverse;
    const tag = listener ? connector : dialer;
    const kind = listener ? 'inbounds' : 'outbounds';
    const artifact = projected[kind].find(row => row.tag === tag);
    const hits = config[kind].filter(row => row.tag === tag);
    need(artifact && hits.length === 1 && equal(hits[0], artifact), 'ARTIFACT_UNPROVED');
    if (listener) {
        // On this host the wildcard listener owns the port. Restrict to the
        // stock fixed-port layout rather than guessing ranges or socket reuse.
        need(Object.values(configs).every(config => config.inbounds.every(row =>
            row === hits[0] || port(row.port) && row.port !== artifact.port)), 'LISTENER_SHARED');
    }
    need(equal(config.outbounds[0], projected.outbounds[0]) && config.outbounds[0].protocol === 'blackhole', 'RULE_UNPROVED');
    const rules = projected.routing.rules.filter(rule => role === 'relay' ? rule.outboundTag === egress : scopeOf(rule)?.includes(ingress));
    need(rules.length > 0, 'RULE_UNPROVED');
    const actualRules = config.routing.rules;
    const drop = actualRules.filter(rule => rules.some(expected => equal(rule, expected)));
    need(equal(drop, rules), 'RULE_UNPROVED');
    if (role === 'relay') {
        // Once the route to egress is gone, every affected ingress must still
        // fail closed. Preserve the compiler's denies and (geo-only) block
        // default. An extra overlapping rule could become reachable on removal.
        const tags = new Set(rules.flatMap(scopeOf));
        const overlaps = rule => !Array.isArray(scopeOf(rule)) || !scopeOf(rule).length || scopeOf(rule).some(value => tags.has(value));
        need([...tags].every(tag => config.inbounds.filter(row => row.tag === tag).length === 1) &&
            equal(actualRules.filter(overlaps), projected.routing.rules.filter(overlaps)), 'RULE_UNPROVED');
    } else {
        // BRIDGE deny and freedom rules have no ruleTag. Their exact single
        // ingress scope and order (including no stray extra matches) prove them.
        need(equal(actualRules.filter(rule => Array.isArray(scopeOf(rule)) && scopeOf(rule).includes(ingress)), rules), 'RULE_UNPROVED');
        const freedom = config.outbounds.filter(row => row.tag === 'freedom');
        need(freedom.length === 1 && equal(freedom[0], projected.outbounds.find(row => row.tag === 'freedom')), 'RULE_UNPROVED');
    }
    config[kind] = config[kind].filter(row => row !== hits[0]);
    config.routing.rules = actualRules.filter(rule => !drop.includes(rule));
    const tokens = new Set([connector, dialer, ingress, egress, ...rules.flatMap(rule => rule.ruleTag ? [rule.ruleTag] : [])]);
    checkSurvivors(configs, tokens, [dialer, egress], uuid.toLowerCase(), listener ? artifact.port : undefined);

    const changes = Object.freeze([
        Object.freeze({ role, profile, type: listener ? 'inbound' : 'outbound', tag }),
        ...rules.map(rule => Object.freeze({ role, profile, type: 'routing-rule', outboundTag: rule.outboundTag,
            // Only emit generated names, not operator-chosen subscriber tags.
            ...(rule.ruleTag ? { tag: rule.ruleTag } : { inboundTags: Object.freeze([ingress]) }) })),
    ]);
    const baseline = Object.freeze(Object.fromEntries(NAMES.map(name => [name,
        image(profiles[name], observedAuthority[`${name}Sha256`])])));
    const candidate = Object.freeze({ ...baseline, [profile]: image(JSON.stringify(config)) });
    const plan = Object.freeze(Object.defineProperties({ changes }, {
        nodeId: { value: nodeId }, baseline: { value: baseline }, candidate: { value: candidate },
    }));
    plans.add(plan);
    return plan;
}

/** Byte-exact readback predicate on the original plan and independently bound
 * profiles. Not a writer ACK, filesystem generation check, or live Xray proof. */
function verifyUnreachableProfilePlan(plan, observation) {
    return plans.has(plan) && observationMatches(plan.nodeId, observation?.profiles, observation?.observedAuthority) &&
        NAMES.every(name => observation.profiles[name] === plan.candidate[name].bytes);
}

module.exports = { buildUnreachableProfilePlan, verifyUnreachableProfilePlan };
