'use strict';

const { isIP } = require('node:net');
const generator = require('../../../services/configGenerator');
const { tunnelSettings } = require('../../../services/rebuildLinkKeys');
const { tunnelName } = require('../../../services/rebuildTunnelTls');
const { assertRealityFingerprint } = require('../../../services/rebuildRealityFingerprint');
const { reverseObservationEmail } = require('../../../services/rebuildReverseIdentity');
const { planCascadePublication } = require('../../../services/rebuildCascadePublication');
const { dualGroup, relayReserveGroup, relayReserveTransitRule, ipv6TunnelUuid, familyTag, ingressTag, egressTag,
    linkRoute, addPathProbes, PATH_PROBE_IP }
    = require('../../../services/rebuildPathProfiles');
const { CASCADE_TRANSPORTS, isKcpTransport, isKcpSecurity, xrayListenerProtocols, isIpv6Link,
    cascadeDialAddress } = require('../../../utils/cascadeTransport');
const { compileRebuildGraph, rebuildId, requireRebuild, relayReserveLinkField } = require('../domain/rebuildTopologyCompiler');
const { listenerCollisionError } = require('../domain/rebuildListenerCollision');
const { planAccountExitChannels, collectOccupiedAccountPorts, attachAccountExits } = require('./rebuildAccountExitComposition');
const { hasPinnedPrimaryPath } = require('../../../services/rebuildRelayReserveTopology');

const REBUILD_POLICY_RULE_PREFIX = 'rebuild-policy-';
const EXTRA_INBOUND_RULE_PREFIX = 'rebuild-extra-inbound-';
const PUBLICATION_RULE_PREFIX = 'rebuild-cascade-publication-';
const short = entry => entry.id.slice(-8);
const transitTags = edge => edge.link.dualStack === true ? [ingressTag(edge), familyTag(ingressTag(edge), 6)] : [ingressTag(edge)];
const validPort = port => Number.isSafeInteger(port) && port > 0 && port <= 65535;
const encrypted = key => typeof key === 'string' && key.length > 0 && key !== 'none' && !/\s/.test(key);

function projectLinks(graph, channels, options, dialerVersions) {
    const shortIds = new Set();
    const result = new Map();
    const roles = new Map([...graph.byNodeId].map(([id, entry]) => [id, entry.role]));
    for (const entry of [...graph.byLinkId.values(), ...channels.artifacts]) {
        const { link, protocol } = entry;
        const reverse = entry.mode === 'reverse';
        const server = graph.byNodeId.get(reverse ? entry.source : entry.target).node;
        const security = link.tunnelSecurity ?? 'none';
        const transport = link.tunnelTransport ?? 'tcp';
        const { tunnelEncryption = 'vless-enc' } = link;
        const port = link.tunnelPort;
        let wire = security === 'tls' ? { ...link, tlsServerName: tunnelName(link) } : link;
        const group = dualGroup(entry);
        const ipv6 = isIpv6Link(link);
        if (group) {
            for (const endpoint of [entry.source, entry.target]) {
                const node = graph.byNodeId.get(endpoint).node;
                cascadeDialAddress({ ...link, ipVersion: 6 }, node);
                requireRebuild(isIP(node.ip) === 4 && node.ip !== '0.0.0.0', 'REBUILD_INVALID_NODE_ADDRESS');
            }
        }
        const address = group ? null : cascadeDialAddress(link, server);
        requireRebuild(group || (typeof address === 'string' && /^\S+$/.test(address)), 'REBUILD_INVALID_NODE_ADDRESS');
        requireRebuild(validPort(port) && typeof link.tunnelUuid === 'string' && /^\S+$/.test(link.tunnelUuid)
            && ['none', 'tls', 'reality'].includes(security)
            && ['vless-enc', 'none'].includes(tunnelEncryption)
            && CASCADE_TRANSPORTS.includes(transport)
            && (!isKcpTransport(transport) || isKcpSecurity(security)), 'REBUILD_INVALID_TUNNEL');
        if (security === 'reality') {
            const fingerprint = assertRealityFingerprint({ mode: entry.mode, portalNode: entry.source,
                bridgeNode: entry.target, realityFingerprint: link.realityFingerprint }, dialerVersions, roles);
            wire = { ...link, realityFingerprint: fingerprint };
            requireRebuild(typeof link.realityPrivateKey === 'string' && link.realityPrivateKey.length > 0
                && typeof link.realityPublicKey === 'string' && link.realityPublicKey.length > 0, 'REBUILD_INVALID_TUNNEL');
        }
        requireRebuild(!shortIds.has(short(entry)), 'REBUILD_TUNNEL_TAG_COLLISION');
        shortIds.add(short(entry));

        let decryption = 'none';
        let encryption = 'none';
        if (protocol === 'vless' && security === 'none' && tunnelEncryption === 'vless-enc') {
            const keys = tunnelSettings(link);
            decryption = keys?.decryption;
            encryption = keys?.encryption;
            requireRebuild(encrypted(decryption) && encrypted(encryption), 'REBUILD_INVALID_TUNNEL_KEY_SETTINGS');
        }

        const paths = (group ? group.paths.map(path => path.family) : [ipv6 ? 6 : 4]).map(family => {
            const tag = value => group ? familyTag(value, family) : value;
            const id = group && family === 6 ? ipv6TunnelUuid(entry) : link.tunnelUuid;
            // Xray registers the native reverse ingress/egress dynamically.
            const client = { id, ...(reverse ? { reverse: { tag: tag(egressTag(entry)) } } : {}) };
            if (reverse && protocol === 'vless' && security === 'reality' && transport === 'tcp') {
                const email = reverseObservationEmail(entry.id, id);
                if (email) client.email = email;
            }
            const endpoint = { address: group ? cascadeDialAddress({ ...link, ipVersion: family }, server) : address, port };
            const dialUser = protocol === 'vmess' ? { id, alterId: 0, security: 'auto' } : { id, encryption };
            const dialSettings = reverse
                ? { ...endpoint, ...dialUser, reverse: { tag: tag(ingressTag(entry)) } }
                : { vnext: [{ ...endpoint, users: [dialUser] }] };
            const streamSettings = generator.buildCascadeTunnelStreamSettings(wire, { ...options, server: true });
            if (group && family === 6) (streamSettings.sockopt ??= {}).v6only = true;
            return {
                listener: {
                    tag: tag(reverse ? `rebuild-rp-conn-${short(entry)}` : ingressTag(entry)),
                    listen: group || ipv6 ? endpoint.address : '0.0.0.0', port, protocol,
                    settings: { clients: [client], ...(protocol === 'vless' ? { decryption } : {}) },
                    streamSettings,
                    ...(!reverse && { sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true,
                        ...(group && { ipsExcluded: [`${PATH_PROBE_IP}/32`] }) } }),
                },
                dialer: {
                    tag: tag(reverse ? `rebuild-rp-dial-${short(entry)}` : egressTag(entry)),
                    protocol, settings: dialSettings,
                    streamSettings: generator.buildCascadeTunnelStreamSettings(wire, { ...options, rebuildTunnel: true }),
                    ...(!reverse && link.muxEnabled ? { mux: { enabled: true, concurrency: link.muxConcurrency || 8 } } : {}),
                },
            };
        });
        result.set(entry.id, { group, paths });
    }
    return result;
}

function collectUsers(usersByNode) {
    requireRebuild(usersByNode instanceof Map || (usersByNode && typeof usersByNode === 'object'
        && !Array.isArray(usersByNode)), 'REBUILD_INVALID_USERS');
    const users = new Map();
    for (const [key, list] of usersByNode instanceof Map ? usersByNode : Object.entries(usersByNode)) {
        const nodeId = rebuildId(key);
        requireRebuild(!users.has(nodeId), 'REBUILD_INVALID_USERS');
        users.set(nodeId, list);
    }
    return users;
}

function blackholeProfile() {
    return {
        log: { loglevel: 'warning', access: 'none' }, inbounds: [],
        outbounds: [{ tag: 'block', protocol: 'blackhole' }],
        routing: { domainStrategy: 'IPIfNonMatch', rules: [] },
    };
}

function mainProfile({ node, role }, users, options, hasClientInbound) {
    requireRebuild(node.type === 'xray' && (node.port === undefined || validPort(node.port))
        && (node.xray?.apiPort === undefined || validPort(node.xray.apiPort)), 'REBUILD_INVALID_NODE_CONFIG');
    requireRebuild(Array.isArray(users) && users.every(user => typeof user?.xrayUuid === 'string' && /^\S+$/.test(user.xrayUuid)
        && typeof user.userId === 'string' && user.userId.length > 0), 'REBUILD_INVALID_USERS');
    const apiPort = node.xray?.apiPort ?? 61000;
    // Classic exit-only setup does not provision client inbounds or REALITY keys.
    // Keep MAIN available for local management without opening a subscriber port.
    if (role === 'bridge' && users.length === 0 && !hasClientInbound) {
        const config = blackholeProfile();
        config.log = generator.buildXrayLogSection(node);
        generator.applyXrayApi(config, apiPort);
        return { config, tags: [], subscriberDenies: [] };
    }
    // Only deny rules carry over. A classic direct/custom ACL can bypass the
    // rebuild graph; do not even give the profile those outbound objects.
    const aclRules = (node.aclRules ?? []).filter(rule => typeof rule === 'string' && /^reject\(.+\)$/.test(rule));
    const config = JSON.parse(generator.generateXrayConfig({ ...node, aclRules, outbounds: [] }, users, options));
    config.outbounds = config.outbounds.filter(outbound => outbound.tag === 'block');
    const tags = config.inbounds.map(inbound => inbound.tag);
    requireRebuild(tags.every(tag => typeof tag === 'string' && tag.trim() === tag && tag.length > 0), 'REBUILD_INVALID_INBOUND_TAG');
    for (const rule of config.routing.rules) rule.inboundTag = tags.slice();
    // Keep references to the subscriber ACLs only, before API/tunnel rules are added.
    const subscriberDenies = [...config.routing.rules];
    generator.applyXrayApi(config, apiPort, { statsUserOnline: generator.hasXrayMainClientRole(node, role) });
    return { config, tags, subscriberDenies };
}

function addLinkArtifacts(config, entry, projected) {
    // A reverse edge switches which endpoint dials, not the payload direction.
    // Append only: Xray falls back to the first outbound (blackhole).
    for (const edge of entry.incoming) {
        for (const { listener, dialer } of projected.get(edge.id).paths) {
            if (edge.mode === 'reverse') config.outbounds.push(dialer);
            else config.inbounds.push(listener);
        }
    }
    for (const edge of entry.outgoing) {
        for (const { listener, dialer } of projected.get(edge.id).paths) {
            if (edge.mode === 'reverse') config.inbounds.push(listener);
            else config.outbounds.push(dialer);
        }
    }
}

function addPolicy(config, tags, { geoLinks, defaultLink }, graph, prefix, { resolveDomains = true } = {}) {
    const rules = [];
    function add(suffix, action, selector) {
        const rule = { type: 'field', ruleTag: `${prefix}${suffix}`,
            inboundTag: tags.slice(), ...action, ...selector };
        config.routing.rules.push(rule);
        rules.push(rule);
    }
    for (const [index, link] of geoLinks.entries()) {
        const action = link.portalExit || graph.byNodeId.get(link.target).hasExit ? linkRoute(link, graph) : { outboundTag: 'block' };
        if (link.domains.length) add(`geo-${index}-domain`, action, { domain: link.domains });
        if (link.geoip.length) {
            add(`geo-${index}-ip`, action, { ip: link.geoip });
            if (resolveDomains) config.routing.domainStrategy = 'IPOnDemand';
        }
    }
    add('default', defaultLink ? linkRoute(defaultLink, graph) : { outboundTag: 'block' });
    return rules;
}

function addPublicationRoutes(config, primaryTag, snapshot, physical) {
    const { settings, exits } = snapshot;
    const { publishMode, balancerStrategy, fallback, probeUrl, probeInterval } = settings;
    const field = (suffix, target) => ({ type: 'field', ruleTag: `${PUBLICATION_RULE_PREFIX}${suffix}`,
        inboundTag: [primaryTag], ...target });
    const byId = new Map(physical.outgoing.map(edge => [edge.id, edge]));
    if (publishMode !== 'single') {
        for (const exit of exits) {
            if (!exit.publishInSubscription) continue;
            config.routing.rules.push(field(`exit-${exit.routeId}`, {
                vlessRoute: String(exit.routeId), ...linkRoute(byId.get(exit.linkId)),
            }));
        }
    }

    // A preferred forward/relay path still owns the ordinary entry. A
    // Geo-only or detached portal also keeps its closed shared default.
    if (!exits.some(exit => exit.linkId === physical.defaultLink?.id)) return;
    const members = exits.filter(exit => exit.includeInBalancer && !byId.get(exit.linkId).domains)
        .map(exit => byId.get(exit.linkId));
    if (members.length === 1) return field('default', linkRoute(members[0]));
    // Xray balancers cannot select another balancer. Mixing a dual group
    // into this selector would silently route through only its IPv4 tag.
    requireRebuild(members.every(edge => edge.link.dualStack !== true), 'REBUILD_PATH_GROUP_INVALID');
    const selector = members.map(egressTag);

    if (fallback === 'direct' && (selector.length === 0 || balancerStrategy !== 'random')) {
        // Append so unclassified ingress still falls back to blackhole.
        config.outbounds.push({ tag: 'direct', protocol: 'freedom', settings: {
            finalRules: [{ action: 'block', ip: ['geoip:private'] }, { action: 'allow' }],
        } });
    }
    if (selector.length === 0) return field('default', { outboundTag: fallback });

    const tag = 'cascade-balancer';
    // Native reverse registers these outbounds dynamically, under the tags
    // assigned to the reverse connector accounts. Random has no observer
    // and Xray requires one whenever fallbackTag is set for that strategy.
    config.routing.balancers = [{ tag, selector, strategy: { type: balancerStrategy },
        ...(balancerStrategy === 'random' ? {} : { fallbackTag: fallback }) }];
    if (balancerStrategy === 'leastPing') {
        config.observatory = { subjectSelector: selector, probeUrl, probeInterval, enableConcurrency: true };
    } else if (balancerStrategy === 'leastLoad') {
        config.burstObservatory = { subjectSelector: selector,
            pingConfig: { destination: probeUrl, interval: probeInterval, sampling: 3, timeout: '5s' } };
    }
    return field('default', { balancerTag: tag });
}

function assertProfileOwnership(main, bridge, node, pairedListeners) {
    const sockets = new Map();
    // Retain the port reservation across addresses, including MAIN/BRIDGE:
    // wildcard listeners may cover concrete binds in either family.
    for (const inbound of [...main.inbounds, ...bridge.inbounds]) {
        const protocols = xrayListenerProtocols(inbound);
        requireRebuild(validPort(inbound.port) && protocols.length, 'REBUILD_INVALID_LISTENER');
        for (const protocol of protocols) {
            const socket = `${protocol}:${inbound.port}`;
            const prior = sockets.get(socket);
            if (prior && pairedListeners.get(prior) !== inbound) throw listenerCollisionError(inbound.port, node.name, prior.tag);
            sockets.set(socket, inbound);
        }
    }
    for (const config of [main, bridge]) {
        const inbounds = new Set(config.inbounds.map(inbound => inbound.tag));
        const outbounds = new Set(config.outbounds.map(outbound => outbound.tag));
        const reverseIngress = config.outbounds.map(outbound => outbound.settings?.reverse?.tag).filter(Boolean);
        const reverseEgress = config.inbounds.flatMap(inbound => (inbound.settings?.clients ?? [])
            .map(client => client.reverse?.tag).filter(Boolean));
        requireRebuild(reverseIngress.every(tag => !inbounds.has(tag))
            && reverseEgress.every(tag => !outbounds.has(tag)), 'REBUILD_TUNNEL_TAG_COLLISION');
        requireRebuild(inbounds.size === config.inbounds.length, 'DUPLICATE_INBOUND_TAG');
        requireRebuild(outbounds.size === config.outbounds.length, 'DUPLICATE_OUTBOUND_TAG');
    }
}

/** Build owned MAIN/BRIDGE replacements from an explicit desired graph. No I/O. */
function composeRebuildProfiles(input) {
    return composeRebuildProfilesWithAccountExits(input).profiles;
}

/**
 * For account-aware callers, return { profiles, accountPortMapByRelay } from
 * one calculation. The latter is a Map<relayId, Array<{ ipAddress, port }>>
 * with explicit assignments only, separate from all Xray profile bytes.
 * Supply accountExitsByRelay (Map or record of { ipAddress, exit } arrays for
 * scoped relays), the domain resolveAccountExit callback, and optional
 * occupiedPortsByNode (Map or record of numeric port arrays). Occupied ports
 * represent other owners, not previous instances of the regenerated listeners.
 */
function composeRebuildProfilesWithAccountExits({ nodes, links, dialerVersions, usersByNode = {}, bridgesWithClientInbound = new Set(),
    affectedNodeIds, panelTls = {}, followRelayStates = [], controlPlaneAddresses = [], accountExitsByRelay = {},
    occupiedPortsByNode = {}, chainApply = false, resolveAccountExit }) {
    requireRebuild(panelTls && typeof panelTls === 'object' && !Array.isArray(panelTls)
        && (panelTls.serverName === undefined || typeof panelTls.serverName === 'string'), 'REBUILD_INVALID_PANEL_TLS');
    const options = { panelTls };
    const graph = compileRebuildGraph({ nodes, links, affectedNodeIds, refuseAmbiguousDefault: true });
    const reservesByPortal = new Map(), reservesByGateway = new Map(), reserveByRelay = new Map();
    const primaryByPortal = new Map(), primaryByGateway = new Map();
    const append = (map, key, value) => map.set(key, [...(map.get(key) ?? []), value]);
    for (const reserve of graph.relayReserves.values()) {
        const group = relayReserveGroup(reserve);
        // The physical validator proves that this is M's only exit and that
        // the anchor has no overriding policy. Keep that stock MAIN intact.
        requireRebuild(graph.byNodeId.get(reserve.primaryRelayId).defaultLink === reserve.primaryExit,
            'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        if (group.paths[0].family === 4) {
            requireRebuild([reserve.portalId, reserve.primaryRelayId, reserve.reserveRelayId].every(id => {
                const ip = graph.byNodeId.get(id).node.ip;
                return isIP(ip) === 4 && ip !== '0.0.0.0';
            }), 'REBUILD_INVALID_NODE_ADDRESS');
        }
        append(reservesByPortal, reserve.portalId, group);
        append(reservesByGateway, reserve.gatewayId, reserve);
        reserveByRelay.set(reserve.reserveRelayId, reserve);
    }
    for (const anchor of graph.byLinkId.values()) {
        const marker = relayReserveLinkField(anchor.link, 'rebuildRelayPrimaryProbe');
        if (marker == null || graph.relayReserves.has(anchor.id)) continue;
        const portal = graph.byNodeId.get(anchor.source), relay = graph.byNodeId.get(anchor.target);
        const primaryExit = graph.byLinkId.get(String(marker));
        const gateway = primaryExit && graph.byNodeId.get(primaryExit.target);
        // A family-only edit retains the base carrier tags and detached probe.
        if (portal.role !== 'portal' || relay.role !== 'relay' ||
            relay.defaultLink !== primaryExit || !gateway?.isExit || [anchor, primaryExit].some(edge =>
                edge.mode !== 'reverse' || edge.reserveOwned)) continue;
        if (portal.defaultLink !== anchor && !hasPinnedPrimaryPath(portal, anchor, primaryExit)) continue;
        const path = { anchor, primaryExit };
        append(primaryByPortal, portal.id, path);
        append(primaryByGateway, gateway.id, path);
    }
    const { channels, byRelay, byIngress } = planAccountExitChannels(graph, { accountExitsByRelay, chainApply, resolveAccountExit });
    const occupied = collectOccupiedAccountPorts(occupiedPortsByNode);
    const projected = projectLinks(graph, channels, options, dialerVersions);
    const pairedListeners = new Map([...projected.values()].filter(item => item.group)
        .map(({ paths: [primary, fallback] }) => [primary.listener, fallback.listener]));
    const users = collectUsers(usersByNode);
    const profiles = [];
    const accountPortMapByRelay = new Map();
    for (const [nodeId, physical] of graph.byNodeId) {
        const publication = planCascadePublication(physical.node, nodes, physical.outgoing.map(edge => edge.link));
        const entry = { ...physical, incoming: [...physical.incoming, ...(channels.incoming.get(nodeId) ?? [])],
            outgoing: [...physical.outgoing, ...(channels.outgoing.get(nodeId) ?? [])] };
        const { config: main, tags, subscriberDenies } = mainProfile(entry, users.has(nodeId) ? users.get(nodeId) : [], options, bridgesWithClientInbound.has(nodeId));
        const bridge = blackholeProfile();
        const transit = physical.incoming.filter(edge => entry.isExit || !edge.reserveOwned).flatMap(transitTags);
        let sharedPolicy = [];
        if (entry.isExit) {
            bridge.log = generator.buildXrayLogSection(entry.node);
            addLinkArtifacts(bridge, entry, projected);
            // Native VLESS reverse defaults to deny-all at the final dial on newer Xray cores.
            bridge.outbounds.push({ tag: 'freedom', protocol: 'freedom', settings: {
                domainStrategy: 'UseIPv4',
                finalRules: [{ action: 'block', ip: ['geoip:private'] }, { action: 'allow' }],
            } });
            bridge.routing.rules.push({ type: 'field', ip: ['geoip:private'], inboundTag: transit.slice(), outboundTag: 'block' },
                { type: 'field', inboundTag: transit, outboundTag: 'freedom' });
        } else {
            addLinkArtifacts(main, entry, projected);
            const reserve = reserveByRelay.get(nodeId);
            if (reserve) main.routing.rules.push(relayReserveTransitRule(reserve));
            const relayChoices = channels.extraInbounds.get(nodeId);
            const extraTag = index => {
                // The generator emits the primary subscriber inbound followed
                // by the extras in order, before adding API and link inbounds.
                const tag = tags[index + 1];
                requireRebuild(tag !== undefined && tag === entry.node.xray.extraInbounds[index].inboundTag,
                    'REBUILD_INVALID_INBOUND_TAG');
                return tag;
            };
            // Only generated client and forward-hop inbounds have sniffing.
            // Leave reverse connectors and non-transit client settings alone.
            if (entry.carryDomain || channels.carryFrom.size || relayChoices) {
                const sniff = new Set(entry.incoming.filter(edge => channels.carryFrom.has(edge.id)).flatMap(transitTags));
                const extraWireTags = new Set(entry.incoming.filter(edge => channels.extraWires.has(edge.id)).flatMap(transitTags));
                for (const [index, { carryDomain }] of relayChoices ?? []) {
                    if (carryDomain) sniff.add(extraTag(index));
                }
                for (const inbound of main.inbounds) {
                    if (inbound.sniffing?.enabled && (sniff.has(inbound.tag)
                        || (entry.carryDomain && !extraWireTags.has(inbound.tag)))) inbound.sniffing.routeOnly = false;
                }
            }
            for (const { edge, policy } of channels.policies.get(nodeId) ?? []) {
                if (byIngress.has(edge)) continue;
                const kind = edge.physicalId ? 'transit' : 'portal';
                addPolicy(main, transitTags(edge), policy, graph, `${REBUILD_POLICY_RULE_PREFIX}${kind}-${short(edge)}-`);
            }
            // Route bytes take precedence over Geo, after the subscriber ACLs.
            const publicationDefault = publication?.exits.length && tags.length
                ? addPublicationRoutes(main, tags[0], publication, physical) : undefined;
            // Keep the shared rules (including their transit tags) unchanged.
            // In an entirely closed component omit geo DNS; otherwise a dead
            // geo edge blocks its matches. PPP joins only these rule objects.
            if (tags.length || transit.length) sharedPolicy = addPolicy(main, [...tags, ...transit], {
                geoLinks: entry.hasExit ? entry.geoLinks : [], defaultLink: entry.defaultLink,
            }, graph, REBUILD_POLICY_RULE_PREFIX);
            // Only the primary entrance sees the publication default, after Geo.
            if (publicationDefault) main.routing.rules.splice(-1, 0, publicationDefault);
            // Reuse the shared Geo rules in place. Insert only the overrides
            // between Geo and the shared default, without changing any other
            // rule, the shared domain strategy, or the physical link artifacts.
            if (entry.extraInboundExits || relayChoices) {
                const choices = new Map(entry.extraInboundExits);
                for (const [index, { edge }] of relayChoices ?? []) choices.set(index, edge);
                const defaults = [...choices].sort(([a], [b]) => a - b).map(([index, edge]) => ({
                    type: 'field', ruleTag: `${EXTRA_INBOUND_RULE_PREFIX}${index}-default`,
                    inboundTag: [extraTag(index)], ...linkRoute(edge, graph),
                }));
                main.routing.rules.splice(-1, 0, ...defaults);
            }
        }
        const installed = followRelayStates.filter(state => rebuildId(state.node) === nodeId);
        if (installed.length) {
            requireRebuild(entry.role === 'relay' && installed.length === 1, 'REBUILD_L2TP_STATE_AMBIGUOUS');
            require('./l2tpFollowRelay').attachLocalFollowRelay({ nodeId, state: installed[0], main, bridge,
                controlPlaneAddresses, carryDomain: entry.carryDomain,
                policy: [...subscriberDenies, ...sharedPolicy] });
        }
        const plans = byRelay.get(nodeId);
        if (plans) {
            requireRebuild(installed.length === 1, 'REBUILD_ACCOUNT_EXIT_NOT_INSTALLED');
            accountPortMapByRelay.set(nodeId, attachAccountExits({ nodeId, plans, main, bridge, sharedPolicy, subscriberDenies,
                occupiedPorts: occupied.get(nodeId) ?? [], addPolicy: (config, tags, policy, prefix) =>
                    addPolicy(config, tags, policy, graph, prefix, { resolveDomains: false }) }));
        }
        addPathProbes({ main, bridge, entry, projected, occupiedPorts: occupied.get(nodeId),
            reservesAtSource: reservesByPortal.get(nodeId), reservesAtGateway: reservesByGateway.get(nodeId),
            primaryAtSource: primaryByPortal.get(nodeId), primaryAtGateway: primaryByGateway.get(nodeId) });
        assertProfileOwnership(main, bridge, entry.node, pairedListeners);
        // These are complete generated profiles, not fragment merges. Their
        // ownership check above knows the socket protocol, unlike the classic
        // fragment composer's address/port-only duplicate check.
        profiles.push({ nodeId, profile: 'main', config: structuredClone(main) },
            { nodeId, profile: 'bridge', config: structuredClone(bridge) });
    }
    return { profiles, accountPortMapByRelay };
}

module.exports = { composeRebuildProfiles, composeRebuildProfilesWithAccountExits, REBUILD_POLICY_RULE_PREFIX,
    EXTRA_INBOUND_RULE_PREFIX, ingressTag, egressTag, emptyRebuildBridgeProfile: blackholeProfile };
