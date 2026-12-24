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
const exactBytes = config => Buffer.from(JSON.stringify(config));
const pairNames = ['main', 'bridge'];
const stockNode = ({ id, node }) => isId(id) && node.active === true && node.type === 'xray' && !node.useCustomConfig;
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

function unownedLink(link) {
    for (const key of ['rebuildRelayReserve', 'rebuildAppliedRelayReserve', 'rebuildRelayReserveFor', 'rebuildRelayPrimaryProbe']) {
        need(relayReserveLinkField(link, key) == null);
    }
}

function scope(stock, reserveLinks) {
    need(stock?.nodes?.length === 5 && stock.links?.length === 3 && reserveLinks?.length === 3 && stock.affectedNodeIds === undefined);
    for (const link of [...stock.links, ...reserveLinks]) unownedLink(link);
    const graph = compileRebuildGraph({ ...stock, refuseAmbiguousDefault: true });
    const nodes = [...graph.byNodeId.values()];
    need(nodes.every(stockNode));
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

function proveBusyReserve(busy, fork) {
    const { stock, detached, direction, pins, observed } = busy ?? {};
    const { id, node } = fork.reserveRelay;
    need((direction === 'add' || direction === 'remove') && Object.keys(detached ?? {}).length === 2
        && pairNames.every(profile => Object.hasOwn(detached, profile) && Buffer.isBuffer(detached[profile]))
        && Array.isArray(pins) && pins.length === 2 && Array.isArray(observed) && observed.length === 2 && Array.isArray(stock?.links)
        && stock.affectedNodeIds === undefined && stock.accountExitsByRelay === undefined);
    for (const row of stock.links) unownedLink(row);
    const graph = compileRebuildGraph({ ...stock, refuseAmbiguousDefault: true });
    const relay = graph.byNodeId.get(id);
    const forkNodes = new Set([fork.portal.id, fork.primaryRelay.id, ...fork.mates.map(row => row.id)]);
    need(relay?.role === 'relay' && equal(relay.node, node) && relay.defaultLink
        && graph.byLinkId.size === stock.links.length && [...graph.byNodeId.values()].every(row => stockNode(row) && !forkNodes.has(row.id)));
    const component = new Set([id]);
    for (const nodeId of component) {
        const { incoming, outgoing } = graph.byNodeId.get(nodeId);
        for (const { source } of incoming) component.add(source);
        for (const { target } of outgoing) component.add(target);
    }
    need(component.size === graph.byNodeId.size);
    for (const edge of graph.byLinkId.values()) stockEdge(edge);
    const forkEdges = [fork.anchor, fork.reserveIngress, ...fork.mates.flatMap(row => [row.primary, row.reserve])];
    const suffixes = [...graph.byLinkId.keys(), ...forkEdges.map(edge => edge.id)].map(key => key.slice(-8));
    need(new Set(suffixes).size === suffixes.length);

    const states = (stock.followRelayStates ?? []).filter(state => rebuildId(state.node) === id);
    const [state] = states;
    // Busy unmanaged MAIN has no stock replacement lane: its family receiver
    // requires the detached relay's sole outbound to be the stock blackhole.
    need(states.length === 1 && state.routingVersion === 1 && state.routeGroup == null
        && (state.activePathKey == null || state.activePathKey === '') && (state.operationId == null || state.operationId === '')
        && !Object.hasOwn(state, 'rebuildAppliedAccountMap'));
    const profiles = composeRebuildProfiles(stock);
    const pair = Object.fromEntries(pairNames.map(profile => [profile, cfg(profiles, id, profile)]));
    need(pairNames.every(profile => exactBytes(pair[profile]).equals(detached[profile])));
    const { main, bridge } = pair;
    const { rules } = main.routing;
    const socks = 'rebuild-relay-ingress';
    const receive = ingressTag(fork.reserveIngress);
    need(!main.routing.balancers?.length && !main.routing.script && !main.observatory && !main.burstObservatory && !main.reverse
        && main.outbounds[0]?.tag === 'block' && main.outbounds[0].protocol === 'blackhole'
        && !allowedTags(main).includes(receive)
        && rules.every(rule => rule.inboundTag?.length && !rule.inboundTag.includes(receive))
        && ['IPIfNonMatch', 'IPOnDemand'].includes(strategy(main)));
    // The unchanged DIRECT receiver's transit census requires IPv4
    // wildcard listeners even for pre-existing, unrelated transit edges.
    need(main.inbounds.filter(row => row.tag.startsWith('rebuild-rp-conn-')).every(row => row.listen === '0.0.0.0'));
    const ownDefault = rules.filter(row => row.inboundTag.includes(socks)).at(-1);
    need(ownDefault?.ruleTag === `${POLICY}default` && ownDefault.outboundTag === egressTag(relay.defaultLink));

    return { pair, proveObserved(next) {
        const expected = direction === 'add' ? main : next;
        for (const [profile, image] of [['main', expected], ['bridge', bridge]]) {
            const select = rows => rows.filter(row => row?.nodeId === id && row.profile === profile);
            const expectedPins = select(pins), readbacks = select(observed);
            const [pin] = expectedPins, [readback] = readbacks;
            need(expectedPins.length === 1 && readbacks.length === 1 && Buffer.isBuffer(readback.bytes)
                && exactBytes(image).equals(readback.bytes) && pin.sha256 === createHash('sha256').update(readback.bytes).digest('hex')
                && Array.isArray(pin.generation) && pin.generation.length === 3 && equal(pin.generation, readback.generation)
                && [...pin.generation].every(value => typeof value === 'string' && /^\d{1,24}(?![\s\S])/.test(value)));
        }
    } };
}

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
 * Optional busyReserve: separate ordinary installed DIRECT stock input (own
 * reverse TCP VLESS component), its pre-composed
 * detached { main, bridge } Buffers, pins [{ nodeId, profile, sha256, generation }]
 * and observed [{ nodeId, profile, bytes, generation }] for the current side
 * (direction 'add' = detached, 'remove' = attached). The caller owns
 * snapshot/host identity and holds writer exclusion across actual observations.
 * The returned roster is still the five fork nodes; own peers are not written.
 */
function composeSimpleForkReserveProfiles({ stock, reserveLinks, probeTargets, busyReserve }) {
    const fork = scope(stock, reserveLinks);
    const { wireRows, portal, primaryRelay, reserveRelay, anchor, reserveIngress, mates } = fork;
    const busy = busyReserve === undefined ? null : proveBusyReserve(busyReserve, fork);
    if (busy) need([reserveIngress, ...mates.map(row => row.reserve)].every(edge => family(edge) === 4));
    const previousProfiles = composeRebuildProfiles(stock).map(row => busy && row.nodeId === reserveRelay.id
        ? { ...row, config: busy.pair[row.profile] } : row);
    // Use only the physical wire artifacts from the expanded ordinary render;
    // its independently inferred routing policy is not the fork policy.
    const wires = composeRebuildProfiles({ ...stock, links: wireRows });
    const profiles = structuredClone(previousProfiles);
    const p = cfg(profiles, portal.id);
    const primary = cfg(previousProfiles, primaryRelay.id);
    const r2 = cfg(profiles, reserveRelay.id);
    need(!p.routing.balancers?.length && !p.observatory && !p.burstObservatory && !r2.routing.balancers?.length
        && (busy || r2.outbounds.length === 1 && r2.outbounds[0].tag === 'block'
            && r2.routing.rules.every(rule => rule.inboundTag?.length && ['block', r2.api.tag].includes(rule.outboundTag))
            && r2.inbounds.every(row => row.tag === 'API_INBOUND' || row.protocol === 'vless' && !row.settings?.clients?.length)));
    const policy = primaryPolicy(primary, anchor, mates);
    const endpoints = probeEndpoints(primary, policy, mates, probeTargets);
    const occupied = collectOccupiedAccountPorts(stock.occupiedPortsByNode ?? {});
    const ports = new Map();
    if (busy) {
        const id = reserveRelay.id;
        const own = collectOccupiedAccountPorts(busyReserve.stock.occupiedPortsByNode ?? {});
        ports.set(id, new Set([...(occupied.get(id) ?? []), ...(own.get(id) ?? [])]));
    }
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
        if (busy) need(listener.listen === '0.0.0.0' && isIP(dialer.settings.address) === 4 && dialer.settings.address !== '0.0.0.0');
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
    r2.routing.domainStrategy = busy && strategy(r2) === 'IPOnDemand' ? 'IPOnDemand' : strategy(primary);
    const receive = ingressTag(reserveIngress);
    const classifiers = policy.map((rule, index) => {
        const ruleTag = `${PREFIX}classify-${index}`;
        need(!allowedTags(r2).includes(ruleTag));
        return { ...structuredClone(rule), ruleTag, inboundTag: [receive], outboundTag: remap.get(rule.outboundTag) };
    });
    r2.routing.rules.push(...classifiers);
    if (busy) {
        for (const endpoint of endpoints) {
            const { reserve } = mates.find(row => row.id === endpoint.gatewayId);
            proveProbe(r2, classifiers, endpoint.address, egressTag(reserve));
        }
        busy.proveObserved(r2);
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
