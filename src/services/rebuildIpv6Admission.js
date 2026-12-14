'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {isIpv6Link, isKcpTransport, xrayListenerProtocols} = require('../utils/cascadeTransport');
const {normalizeIpv6Input} = require('../utils/netAddress');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {ingressTag, egressTag} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {planAccountExitChannels} = require('../modules/relay-l2tp/services/rebuildAccountExitComposition');
const {ipv6TunnelUuid} = require('./rebuildPathProfiles');
const {isDualPathAddress} = require('./rebuildIpv6Wire');

const ADDRESS_REQUIRED = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const PROBE_UNAVAILABLE = 'REBUILD_IPV6_PROBE_UNAVAILABLE';
const probeCodes = new Set([ADDRESS_REQUIRED, PROBE_UNAVAILABLE, 'REBUILD_IPV6_TCP_UNAVAILABLE']);
const PATH_PROBE_UNAVAILABLE = 'REBUILD_PATH_PROBE_UNAVAILABLE';
const tcpCode = family => `REBUILD_IPV${family}_TCP_UNAVAILABLE`;
const failure = code => Object.assign(new Error(code), {code});
const ownerProfile = node => node.isExit ? 'bridge' : 'main';

function appliedDual(edge) {
    const {link, source, target, id, physicalId = id} = edge;
    const raw = link.rebuildAppliedPathGroup;
    if (raw === undefined) return false;
    const receipt = raw?.toObject?.() ?? raw;
    return Number.isInteger(receipt?.returnDelaySec) && receipt.returnDelaySec >= 3 && receipt.returnDelaySec <= 300 &&
        equal(receipt, {version: 1, groupId: physicalId, sourceNodeId: source, gatewayNodeId: target,
            paths: [6, 4].map((family, priority) => ({pathId: `v${family}`, priority, hops: [{linkId: physicalId, family}]})),
            returnDelaySec: receipt.returnDelaySec}) ? true : null;
}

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
        const previousDual = appliedDual(edge);
        if (link.dualStack !== true && previousDual === false) return [pair];
        const firstDual = previousDual === false && link.dualStack === true && link.rebuildApplied === null &&
            !link.rebuildApplyEpoch && !link.rebuildAppliedMainSha256 && !link.rebuildDelete && !link.lifecycle;
        const identity = {previousDual, legacyUuid: link.tunnelUuid,
            ...(firstDual && {firstDual: true}),
            ...((previousDual === true || firstDual) && {dualV6Uuid: ipv6TunnelUuid(edge)}),
            reverseTag: reverse ? egressTag(edge) : undefined};
        if (link.dualStack !== true) return [{...pair, pathIdentity: identity,
            sourceAddress: normalizeIpv6Input(dialer.node.ipv6).value}];
        return [6, 4].map(family => {
            const prefix = family === 6 ? 'v6-' : '';
            return {...pair, pathIdentity: identity, check: {...pair.check, family, dualStack: true},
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

function addressProblem({address, sourceAddress, check, pathIdentity}) {
    if (!pathIdentity) return !address ? ADDRESS_REQUIRED : undefined;
    const family = check.family ?? 6;
    if (!isDualPathAddress(family, address) || !isDualPathAddress(family, sourceAddress)) {
        return family === 6 ? ADDRESS_REQUIRED : PATH_PROBE_UNAVAILABLE;
    }
}

function inspectPathBinding(pair, preimages) {
    const {check: {family = 6, dualStack, listenerId, port}, address, protocol,
        listenerTag, listenerProfile, pathIdentity: {previousDual, legacyUuid, dualV6Uuid, reverseTag}} = pair;
    if (previousDual === null) return;
    const originalTag = dualStack && family === 6 ? listenerTag.slice(3) : listenerTag;
    const v6Tag = `v6-${originalTag}`;
    // An applied physical group must still have its two owned listeners in the
    // preimages. New derived channels may have no previous listener at all.
    if (previousDual && (!pair.physicalId || pair.physicalId === pair.check.linkId)) {
        const old6 = soleArtifact(preimages, listenerId, listenerProfile, 'inbounds', v6Tag);
        const old4 = soleArtifact(preimages, listenerId, listenerProfile, 'inbounds', originalTag);
        if (!old6 || !old4 || old6.port !== old4.port || !isDualPathAddress(6, old6.listen) ||
            !isDualPathAddress(4, old4.listen) || [old6, old4].some(row =>
                row.protocol !== protocol || !xrayListenerProtocols(row).includes('tcp')) ||
            !equal(clients(old6), [[dualV6Uuid, reverseTag ? `v6-${reverseTag}` : undefined]]) ||
            !equal(clients(old4), [[legacyUuid, reverseTag]])) return;
    }
    const overlapping = preimages.filter(row => row.nodeId === listenerId).flatMap(({profile, config}) =>
        (config?.inbounds ?? []).filter(row => row.port === port && xrayListenerProtocols(row).includes('tcp') &&
            (!row.listen || ['0.0.0.0', '::', address].includes(row.listen) ||
                (family === 6 && normalizeIpv6Input(row.listen).value === address)))
            .map(inbound => ({profile, inbound})));
    const previousBindings = [];
    for (const {profile, inbound} of overlapping) {
        const derived = previousDual && family === 6;
        const expectedTag = derived ? v6Tag : originalTag;
        const previous = soleArtifact(preimages, listenerId, listenerProfile, 'inbounds', expectedTag);
        const expectedClients = [[derived ? dualV6Uuid : legacyUuid, derived && reverseTag ? `v6-${reverseTag}` : reverseTag]];
        const allowedBinds = previousDual ? [address] : ['0.0.0.0', '::', address];
        if (profile !== listenerProfile || previous !== inbound || inbound.protocol !== protocol ||
            !equal(clients(inbound), expectedClients) || !allowedBinds.includes(inbound.listen)) return;
        previousBindings.push([profile, inbound.listen]);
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
        if (pair.pathIdentity) {
            // A retry can see a complete listener published before controller
            // readiness failed. Require the exact profile and both owned sockets.
            const owner = row => row.nodeId === listenerId && row.profile === listenerProfile;
            const retry = pair.pathIdentity.firstDual && matchesCandidate &&
                equal(preimages.find(owner)?.config, candidates.find(owner)?.config);
            const inspected = retry ? {...pair, pathIdentity: {...pair.pathIdentity, previousDual: true}} : pair;
            const previousBindings = !addressError && matchesCandidate ? inspectPathBinding(inspected, preimages) : undefined;
            return {pair, listener, dialer, previousBindings,
                problem: addressError ?? (previousBindings ? undefined : check.dualStack ? PATH_PROBE_UNAVAILABLE : PROBE_UNAVAILABLE)};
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
        ownership: observed.map(({pair: {pathIdentity, ...pair}, existing, previousIpv4Profile, previousBindings}) => pathIdentity
            ? {...pair, family: pair.check.family ?? 6, previousBindings, previousDual: pathIdentity.previousDual}
            : {...pair, family: 6, existing, previousIpv4Profile}),
        async probe(verify) {
            const checks = [];
            const checked = async () => {
                if (await verify() === false) throw failure('REBUILD_LOCK_LOST');
            };
            let group = [];
            for (const observation of observed) {
                const {pair: {check, address, sourceAddress, pathIdentity}, listener, dialer, existing, previousIpv4Profile,
                    previousBindings, problem} = observation;
                const dual = check.dualStack === true;
                const guard = pathIdentity ? checked : verify;
                let code = problem;
                await guard();
                if (!code) {
                    try {
                        const input = {listener, dialer, address, port: check.port, verify: guard};
                        Object.assign(input, pathIdentity ? {family: check.family ?? 6, sourceAddress, previousBindings} : {existing, previousIpv4Profile});
                        if (await prove(input) !== true) code = dual ? PATH_PROBE_UNAVAILABLE : PROBE_UNAVAILABLE;
                    } catch (error) {
                        code = error?.code;
                        if (!dual && pathIdentity && code === PATH_PROBE_UNAVAILABLE) code = PROBE_UNAVAILABLE;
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
