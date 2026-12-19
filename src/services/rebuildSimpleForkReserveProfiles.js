'use strict';

const { BlockList, isIP } = require('node:net');
const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { compileRebuildGraph, rebuildId, relayReserveLinkField, requireRebuild } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { composeRebuildProfiles, REBUILD_POLICY_RULE_PREFIX: POLICY } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { collectOccupiedAccountPorts } = require('../modules/relay-l2tp/services/rebuildAccountExitComposition');
const { ingressTag, egressTag } = require('./rebuildPathProfiles');

const PREFIX = 'rebuild-simple-fork-';
const need = ok => requireRebuild(ok, 'REBUILD_SIMPLE_FORK_PROFILE_UNPROVED');
const probeNeed = ok => requireRebuild(ok, 'REBUILD_SIMPLE_FORK_PROBE_UNPROVED');
const isId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const family = edge => edge.link.ipVersion ?? 4;
const strategy = config => config.routing.domainStrategy;
const via = outboundTag => ({ outboundTag });
const field = (ruleTag, inbound, target) => ({ type: 'field', ruleTag, inboundTag: [inbound], ...via(target) });
const hostName = value => typeof value === 'string' && value.length <= 253 &&
    /^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z](?:[a-z\d-]{0,61}[a-z\d])?(?![\s\S])/.test(value);

function stockEdge(edge) {
    const { id, link, mode, protocol } = edge;
    need(isId(id) && mode === 'reverse' && protocol === 'vless' && (link.tunnelProtocol ?? 'vless') === 'vless'
        && (link.tunnelTransport ?? 'tcp') === 'tcp' && [4, 6].includes(family(edge)) && link.active === true
        && !link.dualStack && !link.pathGroup && !link.rebuildAppliedPathGroup && !link.rebuildExit && !link.rebuildAppliedExit
        && link.routeId == null && !edge.portalExit && !link.lifecycle && !link.rebuildDelete);
}

function withRenderPriority({ link }, priority) {
    const fields = Object.getOwnPropertyDescriptors(link);
    // Keep non-enumerable prepared wire settings. This rank exists only to
    // satisfy the ordinary renderer's default-ambiguity guard.
    fields.priority = { value: priority, enumerable: true };
    return Object.create(Object.getPrototypeOf(link), fields);
}

function scope(stock, reserveLinks) {
    need(stock?.nodes?.length === 5 && stock.links?.length === 3 && reserveLinks?.length === 3 && stock.affectedNodeIds === undefined);
    for (const link of [...stock.links, ...reserveLinks]) {
        for (const key of ['rebuildRelayReserve', 'rebuildAppliedRelayReserve', 'rebuildRelayReserveFor', 'rebuildRelayPrimaryProbe']) {
            need(relayReserveLinkField(link, key) == null);
        }
    }
    const graph = compileRebuildGraph({ ...stock, refuseAmbiguousDefault: true });
    const nodes = [...graph.byNodeId.values()];
    need(nodes.every(({ id, node }) => isId(id) && node.active === true && node.type === 'xray' && !node.useCustomConfig));
    const portals = nodes.filter(row => row.role === 'portal');
    const relays = nodes.filter(row => row.role === 'relay');
    const gateways = nodes.filter(row => row.role === 'bridge');
    need(portals.length === 1 && relays.length === 2 && gateways.length === 2);
    const [portal] = portals;
    const anchor = portal.defaultLink;
    need(anchor && portal.outgoing.length === 1 && !portal.extraInboundExits && !portal.extraInboundRelayExits);
    const primaryRelay = relays.find(row => row.id === anchor.target);
    const reserveRelay = relays.find(row => row !== primaryRelay);
    need(primaryRelay?.outgoing.length === 2 && primaryRelay.defaultLink && primaryRelay.geoLinks.length === 1
        && reserveRelay.incoming.length === 0 && reserveRelay.outgoing.length === 0
        && gateways.every(row => row.incoming.length === 1 && row.incoming[0].source === primaryRelay.id));
    need(!(stock.followRelayStates ?? []).some(state => rebuildId(state.node) === reserveRelay.id));
    // Expanded compile is for topology/path slots only; its default policy
    // is never consumed. Stock rendering below still checks its normal guards.
    const expanded = compileRebuildGraph({ nodes: stock.nodes, links: [...stock.links, ...reserveLinks] });
    need(expanded.byLinkId.size === 6);
    const [reserveIngress, ...extra] = expanded.byNodeId.get(reserveRelay.id).incoming;
    need(reserveIngress?.source === portal.id && !extra.length && !reserveIngress.domains && family(anchor) === family(reserveIngress));
    const mates = gateways.map(({ id, incoming: [primary] }) => {
        const inbound = expanded.byNodeId.get(id).incoming;
        const reserve = inbound.find(edge => edge.source === reserveRelay.id);
        need(inbound.length === 2 && reserve && family(reserve) === family(primary) &&
            equal(reserve.domains, primary.domains) && equal(reserve.geoip, primary.geoip));
        return { id, primary, reserve };
    }).sort(({ primary: a }, { primary: b }) => Number(a === primaryRelay.defaultLink) - Number(b === primaryRelay.defaultLink));
    for (const edge of expanded.byLinkId.values()) stockEdge(edge);
    const wireRows = [...stock.links, withRenderPriority(reserveIngress, anchor.priority === 0 ? 1 : 0),
        ...mates.map(({ reserve }, index) => withRenderPriority(reserve, index))];
    return { wireRows, portal, primaryRelay, reserveRelay, anchor, reserveIngress, mates };
}

function domainMatch(selector, name) {
    if (selector !== selector.toLowerCase()) return undefined;
    if (selector.startsWith('full:')) return name === selector.slice(5);
    if (selector.startsWith('domain:')) {
        const suffix = selector.slice(7);
        return name === suffix || name.endsWith(`.${suffix}`);
    }
    // Do not emulate geosite assets, Xray regular expressions or external files.
    return undefined;
}

const plainIpv6 = address => !address.includes('%') && !new URL(`http://[${address}]/`).hostname.startsWith('[::ffff:');

function ipMatch(selector, address, version) {
    const [base, mask] = selector.split('/');
    const baseVersion = isIP(base);
    if (!baseVersion) return undefined; // geoip/external asset not pinned by the profile
    if (baseVersion === 6 && !plainIpv6(base)) return undefined;
    if (version !== baseVersion) return false;
    const kind = version === 4 ? 'ipv4' : 'ipv6';
    const subnet = new BlockList();
    subnet.addSubnet(base, mask === undefined ? (version === 4 ? 32 : 128) : Number(mask), kind);
    return subnet.check(address, kind);
}

function anyMatch(selectors, evaluate) {
    const results = selectors.map(evaluate);
    return results.includes(true) ? true : results.includes(undefined) ? undefined : false;
}

function proveProbe(primary, policy, address, target) {
    const version = isIP(address);
    const routing = strategy(primary);
    probeNeed(['AsIs', 'IPOnDemand', 'IPIfNonMatch'].includes(routing));
    for (const rule of policy) {
        // Stock reverse transports carry the destination, not a sniffed name.
        // With IPIfNonMatch, this profile's unconditional default ends the
        // first pass before any DNS retry. IPOnDemand can resolve earlier.
        const match = rule.domain ? !version && anyMatch(rule.domain, x => domainMatch(x, address))
            : rule.ip ? (version ? anyMatch(rule.ip, x => ipMatch(x, address, version))
                : routing === 'IPOnDemand' ? undefined : false)
            : true;
        if (match === false) continue;
        probeNeed(rule.outboundTag === target);
        if (match === true) return;
    }
    probeNeed(false);
}

function probeEndpoints(primary, policy, mates, targets) {
    probeNeed(targets && Object.keys(targets).length === 2);
    const endpoints = mates.map(({ id, primary: edge }) => {
        probeNeed(Object.hasOwn(targets, id));
        const endpoint = targets[id];
        probeNeed(endpoint && Object.hasOwn(endpoint, 'host') && Object.keys(endpoint).every(k => k === 'host' || k === 'address'));
        const { host, address = host } = endpoint;
        const version = typeof address === 'string' ? isIP(address) : 0;
        probeNeed(hostName(host) && (address === host || version === 4 || version === 6 && plainIpv6(address)));
        proveProbe(primary, policy, address, egressTag(edge));
        return { gatewayId: id, host, address };
    });
    probeNeed(endpoints[0].host !== endpoints[1].host);
    return endpoints;
}

const cfg = (profiles, id, profile = 'main') => profiles.find(row => row.nodeId === id && row.profile === profile).config;
const allowedTags = config => [config.api?.tag, ...config.inbounds.flatMap(row => [row.tag,
    ...(row.settings?.clients ?? []).map(client => client.reverse?.tag)]), ...config.outbounds.flatMap(row =>
    [row.tag, row.settings?.reverse?.tag]), ...config.routing.rules.map(row => row.ruleTag)].filter(Boolean);

function primaryPolicy(primary, anchor, mates) {
    const tag = ingressTag(anchor);
    need(primary.routing.rules.every(rule => rule.inboundTag?.length));
    const rules = primary.routing.rules.filter(rule => rule.inboundTag.includes(tag));
    const names = new Set(mates.map(({ primary: edge }) => egressTag(edge)));
    need(rules.length >= 1 && rules.length <= 3 && rules.every((rule, index) => {
        const last = index === rules.length - 1;
        const suffix = last ? 'default' : rule.domain ? 'geo-0-domain' : 'geo-0-ip';
        const match = last ? {} : rule.domain ? { domain: rule.domain } : { ip: rule.ip };
        return rule.ruleTag === `${POLICY}${suffix}` && names.has(rule.outboundTag)
            && (last || Array.isArray(match.domain ?? match.ip) && (match.domain ?? match.ip).length > 0)
            && equal(rule, { ...field(rule.ruleTag, tag, rule.outboundTag), inboundTag: rule.inboundTag, ...match });
    }));
    need(new Set(rules.map(rule => rule.ruleTag)).size === rules.length);
    return rules;
}

/**
 * Pure projection of a five-role fork onto the ordinary stock composer.
 * stock.links and reserveLinks are prepared stock wire rows, without ownership metadata;
 * the caller admits raw link/card ownership and pins installed bytes separately.
 * probeTargets is keyed by gateway ID: { host, address? }. A literal address
 * deliberately bypasses domain classification; host remains the TLS name.
 * Each path's probePorts is ordered [Geo exit, default exit], aligned with the
 * controller group's probeHosts for TLS SNI and hostname verification.
 */
function composeSimpleForkReserveProfiles({ stock, reserveLinks, probeTargets }) {
    const { wireRows, portal, primaryRelay, reserveRelay, anchor, reserveIngress, mates } = scope(stock, reserveLinks);
    const previousProfiles = composeRebuildProfiles(stock);
    // Use only the physical wire artifacts from the expanded ordinary render;
    // its independently inferred routing policy is not the fork policy.
    const wires = composeRebuildProfiles({ ...stock, links: wireRows });
    const profiles = structuredClone(previousProfiles);
    const p = cfg(profiles, portal.id);
    const primary = cfg(previousProfiles, primaryRelay.id);
    const r2 = cfg(profiles, reserveRelay.id);
    need(!p.routing.balancers?.length && !p.observatory && !p.burstObservatory && !r2.routing.balancers?.length
        && r2.outbounds.length === 1 && r2.outbounds[0].tag === 'block'
        && r2.routing.rules.every(rule => rule.inboundTag?.length && ['block', r2.api.tag].includes(rule.outboundTag))
        && r2.inbounds.every(row => row.tag === 'API_INBOUND' || row.protocol === 'vless' && !row.settings?.clients?.length));
    const policy = primaryPolicy(primary, anchor, mates);
    const endpoints = probeEndpoints(primary, policy, mates, probeTargets);
    const occupied = collectOccupiedAccountPorts(stock.occupiedPortsByNode ?? {});
    const ports = new Map();
    for (const { nodeId, config } of profiles) {
        const set = ports.get(nodeId) ?? new Set(occupied.get(nodeId));
        for (const inbound of config.inbounds) set.add(inbound.port);
        ports.set(nodeId, set);
    }

    function appendWire(edge, targetProfile) {
        const from = cfg(profiles, edge.source), to = cfg(profiles, edge.target, targetProfile);
        const send = egressTag(edge), receive = ingressTag(edge);
        const listeners = cfg(wires, edge.source).inbounds.filter(row => row.settings?.clients?.some(client => client.reverse?.tag === send));
        const dialers = cfg(wires, edge.target, targetProfile).outbounds.filter(row => row.settings?.reverse?.tag === receive);
        need(listeners.length === 1 && dialers.length === 1);
        const [listener] = listeners, [dialer] = dialers;
        const used = ports.get(edge.source);
        need(!used.has(listener.port) && !allowedTags(from).some(tag => tag === listener.tag || tag === send)
            && !allowedTags(to).some(tag => tag === dialer.tag || tag === receive));
        used.add(listener.port);
        from.inbounds.push(listener);
        to.outbounds.push(dialer);
    }

    appendWire(reserveIngress, 'main');
    const remap = new Map();
    for (const { id, primary: prior, reserve } of mates) {
        const bridge = cfg(profiles, id, 'bridge');
        const inherited = bridge.routing.rules.filter(rule => rule.inboundTag?.includes(ingressTag(prior)));
        need(equal(inherited, [
            { type: 'field', ip: ['geoip:private'], inboundTag: [ingressTag(prior)], outboundTag: 'block' },
            { type: 'field', inboundTag: [ingressTag(prior)], outboundTag: 'freedom' },
        ]));
        appendWire(reserve, 'bridge');
        bridge.routing.rules.push(...inherited.map(rule => ({ ...rule, inboundTag: [ingressTag(reserve)] })));
        remap.set(egressTag(prior), egressTag(reserve));
    }
    r2.routing.domainStrategy = strategy(primary);
    const receive = ingressTag(reserveIngress);
    for (const [index, rule] of policy.entries()) {
        const ruleTag = `${PREFIX}classify-${index}`;
        need(!allowedTags(r2).includes(ruleTag));
        r2.routing.rules.push({ ...structuredClone(rule), ruleTag, inboundTag: [receive], outboundTag: remap.get(rule.outboundTag) });
    }

    const primaryTag = egressTag(anchor), reserveTag = egressTag(reserveIngress);
    const defaults = p.routing.rules.filter(rule => rule.ruleTag === `${POLICY}default`);
    const [inherited] = defaults;
    need(defaults.length === 1 && inherited.outboundTag === primaryTag && inherited.inboundTag?.length
        && p.routing.rules.every(rule => rule === inherited || rule.outboundTag !== primaryTag));
    const { outboundTag, ...match } = inherited;
    const groupId = anchor.id, balancerTag = `${PREFIX}${groupId}`;
    const returnDelaySec = anchor.link.returnDelaySec ?? 10;
    const pTags = new Set(allowedTags(p));
    need(!pTags.has(balancerTag) && [primaryTag, reserveTag].every(tag => pTags.has(tag)
        && ![...pTags].some(other => other !== tag && other.startsWith(tag)))
        && Number.isInteger(returnDelaySec) && returnDelaySec >= 3 && returnDelaySec <= 300);
    p.routing.balancers = [{ tag: balancerTag, selector: [primaryTag], strategy: { type: 'random' } }];
    p.routing.rules[p.routing.rules.indexOf(inherited)] = { ...match, balancerTag };

    const probes = [], rules = [];
    const reserved = ports.get(portal.id);
    reserved.add(25400); // Preserve the stock health destination reserved by the native writer.
    const paths = [primaryTag, reserveTag].map((tag, priority) => {
        const pathId = priority ? 'reserve' : 'primary';
        const probePorts = endpoints.map(endpoint => {
            const probeTag = `${PREFIX}probe-${groupId}-${pathId}-${endpoint.gatewayId}`;
            const base = 20000, span = 6000;
            const offset = createHash('sha256').update(probeTag).digest().readUInt32BE(0) % span;
            let probePort;
            for (let i = 0; i < span; ++i) {
                const port = base + (offset + i) % span;
                if (!reserved.has(port)) { probePort = port; break; }
            }
            need(probePort && !pTags.has(probeTag));
            reserved.add(probePort);
            pTags.add(probeTag);
            p.inbounds.push({ tag: probeTag, port: probePort, listen: '127.0.0.1', protocol: 'dokodemo-door',
                settings: { address: endpoint.address, port: 443, network: 'tcp' } });
            rules.push(field(probeTag, probeTag, tag));
            probes.push({ pathId, probePort, ...endpoint });
            return probePort;
        });
        return { pathId, family: family(anchor), tag, priority, probePorts };
    });
    const api = p.inbounds.find(row => row.tag === 'API_INBOUND');
    need(api?.listen === '127.0.0.1' && p.api.services.includes('RoutingService')
        && equal(p.routing.rules[0].inboundTag, [api.tag]) && p.routing.rules[0].outboundTag === p.api.tag);
    p.routing.rules.splice(1, 0, ...rules);
    const controllerConfigs = new Map([[portal.id, { version: 1, apiPort: api.port,
        groups: [{ groupId, balancerTag, returnDelaySec, paths, probeHosts: endpoints.map(({ host }) => host) }] }]]);
    const changes = profiles.filter((row, i) => JSON.stringify(row.config) !== JSON.stringify(previousProfiles[i].config))
        .map(({ nodeId, profile }) => ({ nodeId, profile })).sort((a, b) => a.nodeId.localeCompare(b.nodeId));
    return { previousProfiles, profiles, changes, controllerConfigs, probes };
}

module.exports = { composeSimpleForkReserveProfiles };
