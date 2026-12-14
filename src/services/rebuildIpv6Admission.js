'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {isIpv6Link, isKcpTransport, xrayListenerProtocols} = require('../utils/cascadeTransport');
const {normalizeIpv6Input} = require('../utils/netAddress');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {ingressTag, egressTag} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {planAccountExitChannels} = require('../modules/relay-l2tp/services/rebuildAccountExitComposition');
const {isDualPathAddress} = require('./rebuildIpv6Wire');

const ADDRESS_REQUIRED = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const PROBE_UNAVAILABLE = 'REBUILD_IPV6_PROBE_UNAVAILABLE';
const probeCodes = new Set([ADDRESS_REQUIRED, PROBE_UNAVAILABLE, 'REBUILD_IPV6_TCP_UNAVAILABLE']);
const PATH_PROBE_UNAVAILABLE = 'REBUILD_PATH_PROBE_UNAVAILABLE';
const tcpCode = family => `REBUILD_IPV${family}_TCP_UNAVAILABLE`;
const failure = code => Object.assign(new Error(code), {code});
const ownerProfile = node => node.isExit ? 'bridge' : 'main';

function planIpv6Pairs(composition, accountOptions) {
    const graph = compileRebuildGraph({...composition, refuseAmbiguousDefault: true});
    const {channels} = planAccountExitChannels(graph, accountOptions);
    const edges = [...graph.byLinkId.values(), ...channels.artifacts]
        .filter(edge => isIpv6Link(edge.link) || edge.link.dualStack === true);
    return edges.flatMap(edge => {
        const {id: linkId, mode, protocol, physicalId, link} = edge;
        if (isKcpTransport(link.tunnelTransport)) throw failure('REBUILD_IPV6_TRANSPORT_UNSUPPORTED');
        const reverse = mode === 'reverse';
        const [listenerId, dialerId] = reverse ? [edge.source, edge.target] : [edge.target, edge.source];
        const listener = graph.byNodeId.get(listenerId), dialer = graph.byNodeId.get(dialerId);
        const {value: address} = normalizeIpv6Input(listener.node.ipv6);
        const pair = {check: {linkId, dialerId, listenerId, port: link.tunnelPort, mode}, physicalId, address, protocol,
            listenerProfile: ownerProfile(listener), dialerProfile: ownerProfile(dialer),
            listenerTag: reverse ? `rebuild-rp-conn-${linkId.slice(-8)}` : ingressTag(edge),
            dialerTag: reverse ? `rebuild-rp-dial-${linkId.slice(-8)}` : egressTag(edge)};
        if (link.dualStack !== true) return [pair];
        return [6, 4].map(family => {
            const prefix = family === 6 ? 'v6-' : '';
            return {...pair, check: {...pair.check, family, dualStack: true},
                address: family === 6 ? address : listener.node.ip,
                sourceAddress: family === 6 ? normalizeIpv6Input(dialer.node.ipv6).value : dialer.node.ip,
                listenerTag: prefix + pair.listenerTag, dialerTag: prefix + pair.dialerTag};
        });
    }).sort((a, b) => a.check.linkId.localeCompare(b.check.linkId));
}

function ipv6AddressRefusal(pairs) {
    const checks = pairs.flatMap(pair => {
        const code = addressProblem(pair);
        return code ? [{...pair.check, ok: false, code}] : [];
    });
    if (checks.length) return {code: checks[0].code, checks};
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

function addressProblem({address, sourceAddress, check}) {
    if (!check.dualStack) return !address ? ADDRESS_REQUIRED : undefined;
    if (!isDualPathAddress(check.family, address) || !isDualPathAddress(check.family, sourceAddress)) {
        return check.family === 6 ? ADDRESS_REQUIRED : PATH_PROBE_UNAVAILABLE;
    }
}

function inspectDualBinding(pair, candidates, preimages) {
    const {check: {family, listenerId, port}, address, protocol, listenerTag, listenerProfile} = pair;
    const originalTag = family === 6 ? listenerTag.slice(3) : listenerTag;
    const overlapping = preimages.filter(row => row.nodeId === listenerId).flatMap(({profile, config}) =>
        (config?.inbounds ?? []).filter(row => row.port === port && xrayListenerProtocols(row).includes('tcp') &&
            (!row.listen || ['0.0.0.0', '::', address].includes(row.listen) ||
                (family === 6 && normalizeIpv6Input(row.listen).value === address)))
            .map(inbound => ({profile, inbound})));
    const previousBindings = [];
    for (const {profile, inbound} of overlapping) {
        const tagAllowed = inbound.tag === originalTag || inbound.tag === `v6-${originalTag}`;
        const intended = tagAllowed && soleArtifact(candidates, listenerId, listenerProfile, 'inbounds', inbound.tag);
        const previous = tagAllowed && soleArtifact(preimages, listenerId, listenerProfile, 'inbounds', inbound.tag);
        const bind = inbound.listen;
        // A single-family IPv6 preimage used the original tag and UUID.
        // The original IPv4 candidate carries that same tunnel identity.
        if (profile !== listenerProfile || previous !== inbound || inbound.protocol !== protocol ||
            clients(intended)?.length !== 1 || !equal(clients(inbound), clients(intended)) ||
            !['0.0.0.0', '::', address].includes(bind)) return undefined;
        previousBindings.push([profile, bind]);
    }
    return previousBindings;
}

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
        const addressError = addressProblem(pair);
        if (check.dualStack) {
            const previousBindings = !addressError && matchesCandidate ? inspectDualBinding(pair, candidates, preimages) : undefined;
            return {pair, listener, dialer, previousBindings,
                problem: addressError ?? (previousBindings ? undefined : PATH_PROBE_UNAVAILABLE)};
        }
        const problem = addressError ?? (!matchesCandidate ? PROBE_UNAVAILABLE : undefined);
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
        ownership: observed.map(({pair, existing, previousIpv4Profile, previousBindings}) => pair.check.dualStack
            ? {...pair, family: pair.check.family, previousBindings} : {...pair, family: 6, existing, previousIpv4Profile}),
        async probe(verify) {
            const checks = [];
            const checked = async () => {
                if (await verify() === false) throw failure('REBUILD_LOCK_LOST');
            };
            let group = [];
            for (const observation of observed) {
                const {pair: {check, address, sourceAddress}, listener, dialer, existing, previousIpv4Profile,
                    previousBindings, problem} = observation;
                const dual = check.dualStack === true;
                const guard = dual ? checked : verify;
                let code = problem;
                await guard();
                if (!code) {
                    try {
                        const input = {listener, dialer, address, port: check.port, verify: guard};
                        Object.assign(input, dual ? {family: check.family, sourceAddress, previousBindings} : {existing, previousIpv4Profile});
                        if (await prove(input) !== true) code = dual ? PATH_PROBE_UNAVAILABLE : PROBE_UNAVAILABLE;
                    } catch (error) {
                        code = error?.code;
                        const publicFailure = dual
                            ? [PATH_PROBE_UNAVAILABLE, ADDRESS_REQUIRED, tcpCode(check.family)].includes(code)
                            : probeCodes.has(code);
                        if (!publicFailure) throw error;
                    }
                }
                await guard();
                const row = {...check, ok: !code, ...(code && {code})};
                checks.push(row);
                if (!dual) {
                    if (code) return {code, checks};
                    continue;
                }
                // planIpv6Pairs puts each link's IPv6 check immediately before its IPv4 check.
                group.push(row);
                if (check.family === 6) continue;
                if (group.length !== 2 || group[0].family !== 6 || group[0].linkId !== row.linkId) {
                    return {code: PATH_PROBE_UNAVAILABLE, checks};
                }
                const hard = group.find(result => !result.ok && result.code !== tcpCode(result.family));
                if (hard) return {code: hard.code, checks};
                if (!group.some(result => result.ok)) return {code: 'REBUILD_PATHS_UNAVAILABLE', checks};
                group = [];
            }
            return group.length ? {code: PATH_PROBE_UNAVAILABLE, checks} : {checks};
        },
    };
}

module.exports = {planIpv6Pairs, ipv6AddressRefusal, inspectIpv6Admission};
