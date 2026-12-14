'use strict';

const { createHash, createHmac } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { requireRebuild } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');

const INVALID = 'REBUILD_PATH_GROUP_INVALID';
const UNAVAILABLE = 'REBUILD_PATH_PROBE_UNAVAILABLE';
const ID = /^[a-f0-9]{24}(?![\s\S])/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/i;
const BALANCER_PREFIX = 'rebuild-path-group-';
const BALANCER = /^rebuild-path-group-([a-f0-9]{24})(?:-([a-f0-9]{24}))?(?![\s\S])/;
const MAX_CONTROLLER_GROUPS = 32;
const RESPONSE_TAG = 'rebuild-path-probe-response';
const PATH_PROBE_IP = '192.0.2.60';
const PATH_PROBE_PORT = 25400;
const PROBE_URL = `http://${PATH_PROBE_IP}:${PATH_PROBE_PORT}/health`;
const PRIORITIES = [6, 4];
// Separate from the generated scoped channels and account TPROXY pools,
// below the default Linux ephemeral range. Respect known host reservations.
const PORT_BASE = 20000;
const PORT_SPAN = 6000;
const LOOPBACK = '127.0.0.1';
const validPort = number => Number.isSafeInteger(number) && number >= 1 && number <= 65535;
const ref = value => String(value?.toHexString ? value : value?._id ?? value?.id ?? value);
const short = entry => entry.id.slice(-8);
const familyTag = (tag, family) => family === 6 ? `v6-${tag}` : tag;
const ingressTag = entry => `${entry.mode === 'reverse' ? 'rebuild-rp-ingress' : 'fwd-hop'}-${short(entry)}`;
const egressTag = entry => `${entry.mode === 'reverse' ? 'rebuild-rp-egress' : 'fwd'}-${short(entry)}`;
const balancerTagFor = entry => `${BALANCER_PREFIX}${entry.physicalId ? `${entry.physicalId}-` : ''}${entry.id}`;
const linkRoute = entry => entry.link.dualStack === true
    ? { balancerTag: balancerTagFor(entry) } : { outboundTag: egressTag(entry) };

function returnDelay(link) {
    const seconds = link.returnDelaySec === undefined ? 10 : link.returnDelaySec;
    requireRebuild(Number.isInteger(seconds) && seconds >= 3 && seconds <= 300, INVALID);
    return seconds;
}

function dualGroup(entry) {
    if (entry.link.dualStack !== true) return null;
    const { link, source, target, id, physicalId = id } = entry;
    requireRebuild(ID.test(physicalId) && ID.test(id) && typeof link.tunnelUuid === 'string' && UUID.test(link.tunnelUuid), INVALID);
    if (link.pathGroup !== undefined) {
        const stored = link.pathGroup?.toObject?.() ?? link.pathGroup;
        const expected = { version: 1, groupId: physicalId, sourceNodeId: source, gatewayNodeId: target,
            paths: PRIORITIES.map((family, priority) => ({ pathId: `v${family}`, priority, hops: [{ linkId: physicalId, family }] })) };
        requireRebuild(isDeepStrictEqual(stored, expected), INVALID);
    }
    return { groupId: id, balancerTag: balancerTagFor(entry), returnDelaySec: returnDelay(link),
        paths: PRIORITIES.map((family, priority) => ({ pathId: `v${family}`, family,
            tag: familyTag(egressTag(entry), family), priority })) };
}

function ipv6TunnelUuid(entry) {
    const digest = createHmac('sha256', entry.link.tunnelUuid.toLowerCase())
        .update(`rebuild-link-ipv6-v1\0${entry.id}`).digest();
    digest[6] = (digest[6] & 0x0f) | 0x40;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    const hex = digest.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function probeTag(groupId, pathId) {
    return `rebuild-path-probe-${groupId}-${pathId}`;
}

function probeSettings() {
    return { address: PATH_PROBE_IP, port: PATH_PROBE_PORT, network: 'tcp' };
}

function probeRule(inbound, outbound) {
    return { type: 'field', ruleTag: inbound, inboundTag: [inbound], outboundTag: outbound };
}

function allocateProbePort(tag, reserved) {
    const start = createHash('sha256').update(tag).digest().readUInt32BE(0) % PORT_SPAN;
    for (let offset = 0; offset < PORT_SPAN; offset++) {
        const port = PORT_BASE + (start + offset) % PORT_SPAN;
        if (reserved.has(port)) continue;
        reserved.add(port);
        return port;
    }
    requireRebuild(false, UNAVAILABLE);
}

function insertProbeRules(config, rules) {
    // MAIN's first rule remains the local API route.
    config.routing.rules.splice(config.api ? 1 : 0, 0, ...rules);
}

function addPathProbes({ main, bridge, entry, projected, occupiedPorts = [] }) {
    const incoming = entry.incoming.filter(edge => projected.get(edge.id).group);
    const groups = entry.outgoing.map(edge => projected.get(edge.id).group).filter(Boolean);
    if (incoming.length) {
        const target = entry.isExit ? bridge : main;
        target.outbounds.push({ tag: RESPONSE_TAG, protocol: 'blackhole', settings: { response: { type: 'http' } } });
        const rules = incoming.flatMap(edge => PRIORITIES.map(family => {
            const tag = familyTag(ingressTag(edge), family);
            return { ...probeRule(`rebuild-path-sentinel-${tag}`, RESPONSE_TAG), inboundTag: [tag],
                ip: [`${PATH_PROBE_IP}/32`], port: PATH_PROBE_PORT, network: 'tcp' };
        }));
        insertProbeRules(target, rules);
    }
    if (!groups.length) return;
    // Xray exposes one observatory with a single URL per router. Replacing a
    // publication observer would silently change its configured health check.
    requireRebuild(groups.length <= MAX_CONTROLLER_GROUPS && !main.observatory && !main.burstObservatory, INVALID);
    const reserved = new Set([PATH_PROBE_PORT, ...occupiedPorts, ...[...main.inbounds, ...bridge.inbounds].map(i => i.port)]);
    const existing = main.routing.balancers ??= [];
    const tags = [main.api.tag, ...main.outbounds.map(row => row.tag), ...main.inbounds.flatMap(row =>
        (row.settings?.clients ?? []).map(client => client.reverse?.tag).filter(Boolean))];
    const subjects = groups.flatMap(group => group.paths.map(path => path.tag));
    requireRebuild(new Set(subjects).size === subjects.length && subjects.every(tag => tags.includes(tag)
        && !tags.some(other => other !== tag && other.startsWith(tag)))
        && !existing.some(row => row.selector.some(prefix => subjects.some(tag => tag.startsWith(prefix)))), INVALID);
    const rules = [];
    for (const { groupId, balancerTag, paths: [primary, fallback] } of groups) {
        requireRebuild(!existing.some(row => row.tag === balancerTag), INVALID);
        existing.push({ tag: balancerTag, selector: [primary.tag], strategy: { type: 'leastPing' }, fallbackTag: fallback.tag });
        for (const { pathId, tag } of [primary, fallback]) {
            const inbound = probeTag(groupId, pathId);
            main.inbounds.push({ tag: inbound, port: allocateProbePort(inbound, reserved),
                listen: LOOPBACK, protocol: 'dokodemo-door', settings: probeSettings() });
            rules.push(probeRule(inbound, tag));
        }
    }
    insertProbeRules(main, rules);
    main.observatory = { subjectSelector: subjects, probeUrl: PROBE_URL, probeInterval: '1s', enableConcurrency: true };
}

/** Read the installed controller contract from generated MAINs and their raw links. */
function controllerConfigs(profiles, links) {
    const sources = new Map(profiles.filter(row => row.profile === 'main').map(row => [String(row.nodeId), row.config]));
    const active = new Map();
    for (const link of links) {
        if (link.dualStack !== true || link.active === false || link.rebuildDelete === true || link.lifecycle?.state === 'deleting') continue;
        const source = ref(link.source ?? link.portalNode);
        if (!sources.has(source)) continue;
        const id = ref(link);
        requireRebuild(ID.test(id) && !active.has(id), INVALID);
        active.set(id, { link, source });
    }
    const result = new Map(), seen = new Set();
    for (const nodeId of [...sources.keys()].sort()) {
        const config = sources.get(nodeId);
        const balancers = (config.routing?.balancers ?? []).filter(row => row.tag.startsWith(BALANCER_PREFIX))
            .sort((a, b) => a.tag.localeCompare(b.tag));
        if (!balancers.length) continue;
        const api = config.inbounds.find(row => row.tag === 'API_INBOUND');
        requireRebuild(balancers.length <= MAX_CONTROLLER_GROUPS && api?.listen === LOOPBACK && validPort(api.port)
            && config.api?.services?.includes('RoutingService') && config.observatory?.probeUrl === PROBE_URL, INVALID);
        const ports = new Set([api.port]);
        const groups = balancers.map(({ tag: balancerTag, selector, fallbackTag, strategy }) => {
            const [, physicalId, scopedId] = BALANCER.exec(balancerTag) ?? [];
            const row = active.get(physicalId);
            // A caller can pin a different policy over a transit edge. Its
            // already-derived wire ID owns a separate balancer and override,
            // with the same desired delay and two families as the raw link.
            const groupId = scopedId ?? physicalId;
            requireRebuild(row?.source === nodeId && !seen.has(groupId) && (!scopedId || !active.has(scopedId)), INVALID);
            seen.add(groupId);
            const baseTag = egressTag({ id: groupId, mode: row.link.mode ?? 'reverse' });
            requireRebuild(strategy?.type === 'leastPing' && isDeepStrictEqual(selector, [familyTag(baseTag, 6)])
                && fallbackTag === baseTag, INVALID);
            const paths = PRIORITIES.map((family, priority) => {
                const pathId = `v${family}`;
                const name = probeTag(groupId, pathId);
                const tag = familyTag(baseTag, family);
                const inbound = config.inbounds.find(item => item.tag === name);
                requireRebuild(inbound?.listen === LOOPBACK && inbound.protocol === 'dokodemo-door' && validPort(inbound.port)
                    && !ports.has(inbound.port)
                    && isDeepStrictEqual(inbound.settings, probeSettings()) && config.observatory.subjectSelector?.includes(tag)
                    && config.routing.rules.some(rule => isDeepStrictEqual(rule, probeRule(name, tag))), INVALID);
                ports.add(inbound.port);
                return { pathId, family, tag, priority, probePort: inbound.port };
            });
            return { groupId, balancerTag, returnDelaySec: returnDelay(row.link), paths };
        });
        groups.sort((a, b) => a.groupId.localeCompare(b.groupId));
        result.set(nodeId, { version: 1, apiPort: api.port, groups });
    }
    requireRebuild([...active.keys()].every(id => seen.has(id)), INVALID);
    return result;
}

module.exports = { controllerConfigs, dualGroup, ipv6TunnelUuid, familyTag, ingressTag, egressTag, linkRoute,
    addPathProbes, PATH_PROBE_IP };
