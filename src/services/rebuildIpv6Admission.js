'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {isIpv6Link, isKcpTransport, xrayListenerProtocols} = require('../utils/cascadeTransport');
const {normalizeIpv6Input} = require('../utils/netAddress');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {ingressTag, egressTag} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {planAccountExitChannels} = require('../modules/relay-l2tp/services/rebuildAccountExitComposition');

const ADDRESS_REQUIRED = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const PROBE_UNAVAILABLE = 'REBUILD_IPV6_PROBE_UNAVAILABLE';
const probeCodes = new Set([ADDRESS_REQUIRED, PROBE_UNAVAILABLE, 'REBUILD_IPV6_TCP_UNAVAILABLE']);
const failure = code => Object.assign(new Error(code), {code});
const ownerProfile = node => node.isExit ? 'bridge' : 'main';

function planIpv6Pairs(composition, accountOptions) {
    const graph = compileRebuildGraph({...composition, refuseAmbiguousDefault: true});
    const {channels} = planAccountExitChannels(graph, accountOptions);
    return [...graph.byLinkId.values(), ...channels.artifacts].filter(edge => isIpv6Link(edge.link)).map(edge => {
        const {id: linkId, mode, protocol, physicalId, link} = edge;
        if (isKcpTransport(link.tunnelTransport)) throw failure('REBUILD_IPV6_TRANSPORT_UNSUPPORTED');
        const reverse = mode === 'reverse';
        const [listenerId, dialerId] = reverse ? [edge.source, edge.target] : [edge.target, edge.source];
        const listener = graph.byNodeId.get(listenerId), dialer = graph.byNodeId.get(dialerId);
        const {value: address} = normalizeIpv6Input(listener.node.ipv6);
        return {check: {linkId, dialerId, listenerId, port: link.tunnelPort, mode}, physicalId, address, protocol,
            listenerProfile: ownerProfile(listener), dialerProfile: ownerProfile(dialer),
            listenerTag: reverse ? `rebuild-rp-conn-${linkId.slice(-8)}` : ingressTag(edge),
            dialerTag: reverse ? `rebuild-rp-dial-${linkId.slice(-8)}` : egressTag(edge)};
    }).sort((a, b) => a.check.linkId.localeCompare(b.check.linkId));
}

function ipv6AddressRefusal(pairs) {
    const missing = pairs.filter(pair => !pair.address);
    if (missing.length) return {code: ADDRESS_REQUIRED,
        checks: missing.map(({check}) => ({...check, ok: false, code: ADDRESS_REQUIRED}))};
}

function artifacts(profiles, nodeId, section, tag) {
    return profiles.filter(row => row.nodeId === nodeId).flatMap(({profile, config}) =>
        (config?.[section] ?? []).filter(artifact => artifact.tag === tag).map(artifact => ({profile, artifact})));
}

function soleArtifact(profiles, nodeId, profile, section, tag) {
    const matches = artifacts(profiles, nodeId, section, tag);
    return matches.length === 1 && matches[0].profile === profile ? matches[0].artifact : undefined;
}

const ownsTuple = (inbound, {protocol, address, check: {port}}) => inbound?.protocol === protocol &&
    inbound.listen === address && inbound.port === port && xrayListenerProtocols(inbound).includes('tcp');
const clients = inbound => Array.isArray(inbound?.settings?.clients)
    ? inbound.settings.clients.map(client => [client?.id, client?.reverse?.tag]) : undefined;
const defaultProof = input => require('./rebuildTransport').proveIpv6Pair(input);

function inspectIpv6Admission({pairs, candidates, preimages, transports, prove = defaultProof}) {
    const observed = pairs.map(pair => {
        const {check, address, protocol, listenerProfile, dialerProfile, listenerTag, dialerTag} = pair;
        const {listenerId, dialerId, port, mode} = check;
        const listener = transports.get(listenerId), dialer = transports.get(dialerId);
        const wanted = soleArtifact(candidates, listenerId, listenerProfile, 'inbounds', listenerTag);
        const outbound = soleArtifact(candidates, dialerId, dialerProfile, 'outbounds', dialerTag);
        const settings = outbound?.settings;
        const endpoint = mode === 'reverse' ? settings : settings?.vnext?.length === 1 ? settings.vnext[0] : undefined;
        const expectedClients = clients(wanted);
        const dialId = mode === 'reverse' ? endpoint?.id : endpoint?.users?.length === 1 ? endpoint.users[0].id : undefined;
        const matchesCandidate = !!listener && !!dialer && listener !== dialer && ownsTuple(wanted, pair) &&
            outbound?.protocol === protocol && endpoint?.address === address && endpoint?.port === port &&
            expectedClients?.length === 1 && typeof dialId === 'string' && dialId === expectedClients[0][0];
        const problem = !address ? ADDRESS_REQUIRED : !matchesCandidate ? PROBE_UNAVAILABLE : undefined;
        const previous = soleArtifact(preimages, listenerId, listenerProfile, 'inbounds', listenerTag);
        const existing = !problem && ownsTuple(previous, pair) && equal(clients(previous), expectedClients) &&
            preimages.filter(row => row.nodeId === listenerId).flatMap(row => row.config?.inbounds ?? [])
                .filter(row => row.listen === address && row.port === port && xrayListenerProtocols(row).includes('tcp')).length === 1;
        // A legacy 0.0.0.0 listener can be a dual-stack socket on Linux. Only
        // consider the same owned tunnel, never an arbitrary wildcard listener.
        const previousIpv4Profile = !problem && previous?.listen === '0.0.0.0' &&
            previous.port === port && previous.protocol === protocol && equal(clients(previous), expectedClients) &&
            xrayListenerProtocols(previous).includes('tcp') &&
            preimages.filter(row => row.nodeId === listenerId).flatMap(row => row.config?.inbounds ?? [])
                .filter(row => row.port === port && xrayListenerProtocols(row).includes('tcp')).length === 1
            ? listenerProfile : undefined;
        return {pair, listener, dialer, existing, previousIpv4Profile, problem};
    });
    return {
        ownership: observed.map(({pair, existing, previousIpv4Profile}) => ({...pair, family: 6, existing, previousIpv4Profile})),
        async probe(verify) {
            const checks = [];
            for (const {pair: {check, address}, listener, dialer, existing, previousIpv4Profile, problem} of observed) {
                let code = problem;
                await verify();
                if (!code) {
                    try {
                        if (await prove({listener, dialer, address, port: check.port, verify, existing, previousIpv4Profile}) !== true) code = PROBE_UNAVAILABLE;
                    } catch (error) {
                        if (!probeCodes.has(error?.code)) throw error;
                        code = error.code;
                    }
                }
                await verify();
                if (code) return {code, checks: [...checks, {...check, ok: false, code}]};
                checks.push({...check, ok: true});
            }
            return {checks};
        },
    };
}

module.exports = {planIpv6Pairs, ipv6AddressRefusal, inspectIpv6Admission};
