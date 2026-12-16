'use strict';

const { createHash, createHmac } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { requireRebuild, relayReserveLinkField } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { normalizeRebuildExitNodeId } = require('../modules/relay-l2tp/domain/rebuildPortalExit');
const { isIpv6Link } = require('../utils/cascadeTransport');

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
const linkRoute = (entry, graph) => entry.link.dualStack === true || graph?.relayReserves?.has(entry.id)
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

function relayReserveGroup({ anchor, primaryExit, reserveIngress, reserveExit }) {
    const family = isIpv6Link(anchor.link) ? 6 : 4;
    const dualPrimary = primaryExit.link.dualStack === true;
    requireRebuild([anchor, primaryExit, reserveIngress, reserveExit].every(edge => ID.test(edge.id) && edge.mode === 'reverse') &&
        isIpv6Link(reserveIngress.link) === (family === 6) &&
        (dualPrimary ? isIpv6Link(reserveExit.link) === isIpv6Link(primaryExit.link)
            : [primaryExit, reserveExit].every(edge => isIpv6Link(edge.link) === (family === 6))), INVALID);
    return { groupId: anchor.id, balancerTag: balancerTagFor(anchor), returnDelaySec: returnDelay(anchor.link),
        controllerSelects: dualPrimary,
        paths: [anchor, reserveIngress].map((edge, priority) => ({ pathId: priority === 0 ? 'primary' : 'reserve',
            family, tag: egressTag(edge), priority })) };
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

function sentinelRule(tag) {
    return { ...probeRule(`rebuild-path-sentinel-${tag}`, RESPONSE_TAG), inboundTag: [tag],
        ip: [`${PATH_PROBE_IP}/32`], port: PATH_PROBE_PORT, network: 'tcp' };
}

function detachedProbeDomain(anchor, primaryExit) {
    const wireId = primaryExit.link.tunnelUuid.toLowerCase();
    // Bind the synthetic destination to the private final reverse account.
    const hash = createHmac('sha256', wireId).update(`rebuild-detached-v1:${anchor.id}:${primaryExit.id}`);
    return `health-${hash.digest('hex').slice(0, 48)}.invalid`;
}

function detachedSentinelRule(anchor, primaryExit) {
    const ingress = ingressTag(primaryExit);
    return { ...probeRule(`rebuild-path-detached-sentinel-${anchor.id}`, RESPONSE_TAG),
        inboundTag: primaryExit.link.dualStack === true ? [ingress, familyTag(ingress, 6)] : [ingress],
        domain: [`full:${detachedProbeDomain(anchor, primaryExit)}`],
        port: PATH_PROBE_PORT, network: 'tcp' };
}

function relayReserveTransitRule({ reserveIngress, reserveExit }) {
    const tag = ingressTag(reserveIngress);
    return { ...probeRule(tag, egressTag(reserveExit)), ruleTag: `rebuild-path-reserve-transit-${reserveIngress.id}` };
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

function addPathProbes({ main, bridge, entry, projected, occupiedPorts = [], reservesAtSource = [], reservesAtGateway = [],
    primaryAtSource = [], primaryAtGateway = [] }) {
    const incoming = entry.incoming.filter(edge => projected.get(edge.id).group);
    const dualGroups = entry.outgoing.map(edge => projected.get(edge.id).group).filter(Boolean);
    const groups = dualGroups.concat(reservesAtSource);
    if (incoming.length || reservesAtGateway.length || primaryAtGateway.length) {
        const target = entry.isExit ? bridge : main;
        target.outbounds.push({ tag: RESPONSE_TAG, protocol: 'blackhole', settings: { response: { type: 'http' } } });
        const tags = new Set(incoming.flatMap(edge => PRIORITIES.map(family => familyTag(ingressTag(edge), family))));
        for (const { primaryExit, reserveExit } of reservesAtGateway) {
            tags.add(ingressTag(primaryExit));
            tags.add(ingressTag(reserveExit));
        }
        const rules = [...tags].map(sentinelRule);
        if (reservesAtGateway.length) {
            const unrelated = entry.incoming.map(ingressTag).filter(tag => !tags.has(tag));
            if (unrelated.length) rules.push({ ...sentinelRule(unrelated[0]), ruleTag: 'rebuild-path-reserve-sentinel-block',
                inboundTag: unrelated, outboundTag: 'block' });
        }
        for (const { anchor, primaryExit } of primaryAtGateway) rules.push(detachedSentinelRule(anchor, primaryExit));
        insertProbeRules(target, rules);
    }
    if (!groups.length && !primaryAtSource.length) return;
    // Xray exposes one observatory with a single URL per router. Replacing a
    // publication observer would silently change its configured health check.
    requireRebuild(groups.length <= MAX_CONTROLLER_GROUPS &&
        (!groups.length || !main.observatory && !main.burstObservatory), INVALID);
    const newListeners = new Set(entry.outgoing.filter(edge => edge.reserveOwned && edge.mode === 'reverse')
        .flatMap(edge => projected.get(edge.id).paths.map(path => path.listener)));
    const newPorts = new Set([...newListeners].map(listener => listener.port));
    const existingPorts = [...main.inbounds, ...bridge.inbounds].filter(inbound => !newListeners.has(inbound)).map(i => i.port);
    const reserved = new Set([PATH_PROBE_PORT, ...occupiedPorts, ...existingPorts]);
    // Preserve the detached listener's port when new family probes are added.
    // Keep its position in the profile stable, after the family probes.
    const detachedProbes = primaryAtSource.map(({ anchor, primaryExit }) => {
        const inbound = probeTag(anchor.id, 'primary');
        const port = allocateProbePort(inbound, reserved);
        requireRebuild(!newPorts.has(port), UNAVAILABLE);
        return { anchor, primaryExit, inbound, port };
    });
    const existing = groups.length ? (main.routing.balancers ??= []) : main.routing.balancers ?? [];
    const tags = [main.api.tag, ...main.outbounds.map(row => row.tag), ...main.inbounds.flatMap(row =>
        (row.settings?.clients ?? []).map(client => client.reverse?.tag).filter(Boolean))];
    const subjects = groups.flatMap(group => group.paths.map(path => path.tag));
    requireRebuild(new Set(subjects).size === subjects.length && subjects.every(tag => tags.includes(tag)
        && !tags.some(other => other !== tag && other.startsWith(tag)))
        && !existing.some(row => row.selector.some(prefix => subjects.some(tag => tag.startsWith(prefix)))), INVALID);
    const rules = [];
    const observed = [];
    for (const [index, { groupId, balancerTag, controllerSelects, paths: [primary, fallback] }] of groups.entries()) {
        // A reserve tunnel must never displace an installed dual-stack probe.
        if (index === dualGroups.length) for (const port of newPorts) reserved.add(port);
        requireRebuild(!existing.some(row => row.tag === balancerTag), INVALID);
        // A live router update cannot install an Xray observatory. A singleton
        // selector keeps primary as the default. The controller owns overrides.
        // Even random requires an observatory if a fallbackTag is present.
        existing.push({ tag: balancerTag, selector: [primary.tag],
            strategy: { type: controllerSelects ? 'random' : 'leastPing' },
            ...(!controllerSelects && { fallbackTag: fallback.tag }) });
        if (!controllerSelects) observed.push(primary.tag, fallback.tag);
        for (const { pathId, tag } of [primary, fallback]) {
            const inbound = probeTag(groupId, pathId);
            const port = allocateProbePort(inbound, reserved);
            requireRebuild(index >= dualGroups.length || !newPorts.has(port), UNAVAILABLE);
            main.inbounds.push({ tag: inbound, port,
                listen: LOOPBACK, protocol: 'dokodemo-door', settings: probeSettings() });
            rules.push(probeRule(inbound, tag));
        }
    }
    for (const { anchor, primaryExit, inbound, port } of detachedProbes) {
        main.inbounds.push({ tag: inbound, port, listen: LOOPBACK, protocol: 'dokodemo-door',
            settings: { ...probeSettings(), address: detachedProbeDomain(anchor, primaryExit) } });
        rules.push(probeRule(inbound, egressTag(anchor)));
    }
    insertProbeRules(main, rules);
    if (observed.length) main.observatory = { subjectSelector: observed, probeUrl: PROBE_URL, probeInterval: '1s', enableConcurrency: true };
}

function reserveControllerGroups(links, sources) {
    const active = links.filter(link => link.active !== false && link.rebuildDelete !== true && link.lifecycle?.state !== 'deleting');
    const groupByAnchor = new Map();
    const sourceOf = row => ref(row.source ?? row.portalNode);
    const entry = row => ({ id: ref(row), source: sourceOf(row), target: ref(row.target ?? row.bridgeNode),
        mode: row.mode ?? 'reverse', link: row });
    const pick = predicate => {
        const matches = active.filter(predicate);
        requireRebuild(matches.length === 1, INVALID);
        return entry(matches[0]);
    };
    for (const link of active) {
        const source = sourceOf(link);
        if (!sources.has(source)) continue;
        const marker = relayReserveLinkField(link, 'rebuildRelayReserve');
        if (marker == null) continue;
        const anchor = entry(link);
        const inboundId = normalizeRebuildExitNodeId(marker?.inboundLinkId);
        const outboundId = normalizeRebuildExitNodeId(marker?.outboundLinkId);
        const reserveIngress = pick(row => ref(row) === inboundId);
        const reserveExit = pick(row => ref(row) === outboundId);
        const primaryExit = pick(row => sourceOf(row) === anchor.target);
        requireRebuild(!groupByAnchor.has(anchor.id) && reserveIngress.source === source
            && reserveIngress.target === normalizeRebuildExitNodeId(marker?.nodeId) && reserveExit.source === reserveIngress.target
            && reserveExit.target === primaryExit.target && new Set([source, anchor.target, reserveExit.source, reserveExit.target]).size === 4
            && [reserveIngress, reserveExit].every(edge =>
                normalizeRebuildExitNodeId(relayReserveLinkField(edge.link, 'rebuildRelayReserveFor')) === anchor.id), INVALID);
        groupByAnchor.set(anchor.id, { source, group: relayReserveGroup({ anchor, primaryExit, reserveIngress, reserveExit }) });
    }
    return groupByAnchor;
}

/** Read the installed controller contract from generated profiles and their raw links. */
function controllerConfigs(profiles, links) {
    const sources = new Map(profiles.filter(row => row.profile === 'main').map(row => [String(row.nodeId), row.config]));
    const reserves = reserveControllerGroups(links, sources);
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
            && config.api?.services?.includes('RoutingService'), INVALID);
        const ports = new Set([api.port]);
        const groups = balancers.map(({ tag: balancerTag, selector, fallbackTag, strategy }) => {
            const [, physicalId, scopedId] = BALANCER.exec(balancerTag) ?? [];
            const reserve = reserves.get(physicalId);
            const row = reserve ?? active.get(physicalId);
            // A caller can pin a different policy over a transit edge. Its
            // already-derived wire ID owns a separate balancer and override,
            // with the same desired delay and two families as the raw link.
            const groupId = scopedId ?? physicalId;
            requireRebuild(row?.source === nodeId && !seen.has(groupId)
                && (!scopedId || (!reserve && !active.has(scopedId) && !reserves.has(scopedId))), INVALID);
            seen.add(groupId);
            const baseTag = reserve ? null : egressTag({ id: groupId, mode: row.link.mode ?? 'reverse' });
            const expected = reserve?.group.paths ?? PRIORITIES.map((family, priority) => ({
                pathId: `v${family}`, family, tag: familyTag(baseTag, family), priority }));
            const controllerSelects = reserve?.group.controllerSelects === true;
            requireRebuild(strategy?.type === (controllerSelects ? 'random' : 'leastPing') && isDeepStrictEqual(selector, [expected[0].tag])
                && fallbackTag === (controllerSelects ? undefined : expected[1].tag), INVALID);
            const paths = expected.map(path => {
                const { pathId, tag } = path;
                const name = probeTag(groupId, pathId);
                const inbound = config.inbounds.find(item => item.tag === name);
                requireRebuild(inbound?.listen === LOOPBACK && inbound.protocol === 'dokodemo-door' && validPort(inbound.port)
                    && !ports.has(inbound.port)
                    && isDeepStrictEqual(inbound.settings, probeSettings())
                    && (controllerSelects || config.observatory?.probeUrl === PROBE_URL && config.observatory.subjectSelector?.includes(tag))
                    && config.routing.rules.some(rule => isDeepStrictEqual(rule, probeRule(name, tag))), INVALID);
                ports.add(inbound.port);
                return { ...path, probePort: inbound.port };
            });
            return { groupId, balancerTag, returnDelaySec: reserve?.group.returnDelaySec ?? returnDelay(row.link), paths };
        });
        groups.sort((a, b) => a.groupId.localeCompare(b.groupId));
        result.set(nodeId, { version: 1, apiPort: api.port, groups });
    }
    requireRebuild([...active.keys(), ...reserves.keys()].every(id => seen.has(id)), INVALID);
    return result;
}

module.exports = { controllerConfigs, dualGroup, relayReserveGroup, relayReserveTransitRule, ipv6TunnelUuid, familyTag,
    ingressTag, egressTag, linkRoute, addPathProbes, PATH_PROBE_IP };
