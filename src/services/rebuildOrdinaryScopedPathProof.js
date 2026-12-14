'use strict';

const { measure } = require('./rebuildOperationTiming');

const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const { createHash } = require('node:crypto');
const { BlockList, isIPv4 } = require('node:net');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual: equal } = require('node:util');
const { xrayListenerProtocols } = require('../utils/cascadeTransport');
const { isGlobalIpv6, canonicalIpv6 } = require('../utils/netAddress');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedActivation } = require('./rebuildOrdinaryScopedApply');

const sha = value => createHash('sha256').update(value).digest('hex');
const hash = value => sha(JSON.stringify(value));
const slot = (nodeId, profile) => `${nodeId}:${profile}`;
const hex = (value, length) => typeof value === 'string' && value.length === length && /^[a-f0-9]+$/.test(value);
const tag = value => typeof value === 'string' && /^[a-zA-Z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(value);
const decimal = value => typeof value === 'string' && /^[1-9][0-9]{0,24}(?![\s\S])/.test(value);
const exact = (value, keys) => !!value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(Object.getOwnPropertyDescriptor(value, key) ?? {}, 'value'));
const { scopedMode: ordinary } = require('./rebuildMode');
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
const need = condition => { if (!condition) throw failure(); };
const one = rows => { need(rows.length === 1); return rows[0]; };
const freeze = value => {
    if (value && typeof value === 'object') {
        Object.values(value).forEach(freeze);
        Object.freeze(value);
    }
    return value;
};
const issued = new WeakSet();
const profiles = ['main', 'bridge'];
const privateIP = '127.0.0.1';
const ruleFields = new Set(['type', 'ruleTag', 'inboundTag', 'outboundTag', 'ip', 'domain']);
const routeOrder = (a, b) => JSON.stringify(a.context).localeCompare(JSON.stringify(b.context));
const namedOrder = (a, b) => a.tag.localeCompare(b.tag);
const listenerKey = row => `${row.profile}:${row.network}:${row.port}`;
const listenerOrder = (a, b) => listenerKey(a).localeCompare(listenerKey(b));

function namedHandler(inbound) {
    const rows = inbound.settings.clients.filter(row => row.email).map(row => {
        const { email, id, level = 0 } = row;
        const flow = row.flow || inbound.settings.flow || '';
        need(typeof email === 'string' && /^[!-~]{1,254}(?![\s\S])/.test(email) && uuid(id) &&
            ['', 'xtls-rprx-vision'].includes(flow) && Number.isInteger(level) && level >= 0 && level <= 0xffffffff);
        return [email, id, flow, level];
    }).sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
    need(rows.length <= 10000 && new Set(rows.map(row => row[0].toLowerCase())).size === rows.length);
    return { tag: inbound.tag, count: rows.length, sha256: hash(rows) };
}

function openEstates(images, proof) {
    return ['before', 'prepared', 'switched', 'after'].map((phase, index) => new Map(images[phase].map((row, ordinal) => {
        const digest = sha(row.bytes);
        need(digest === proof.phaseDigests[index][ordinal]);
        return [slot(row.nodeId, row.profile), { ...row, bytes: undefined, digest, config: JSON.parse(row.bytes) }];
    })));
}

function carrier(estate, sender, outboundTag, stagedPortal) {
    const match = /^(fwd|rebuild-rp-egress)-([a-f0-9]{8})(?![\s\S])/.exec(outboundTag);
    need(match);
    const [, type, suffix] = match;
    const reverse = type === 'rebuild-rp-egress';
    const inboundTag = reverse ? `rebuild-rp-ingress-${suffix}` : `fwd-hop-${suffix}`;
    const listenerTag = reverse ? `rebuild-rp-conn-${suffix}` : inboundTag;
    const dialerTag = reverse ? `rebuild-rp-dial-${suffix}` : outboundTag;
    const ends = (section, tag) => [...estate.values()].flatMap(row => row.config[section]
        .filter(item => item.tag === tag).map(item => ({ ...row, item })));
    const listener = one(ends('inbounds', listenerTag));
    const liveDialers = ends('outbounds', dialerTag);
    // For a new forward path, prepare verifies the receiver. The portal
    // starts dialing only once its independently pinned cutover image loads.
    const dialer = liveDialers.length === 0 && !reverse && stagedPortal
        ? { ...stagedPortal, item: one(stagedPortal.config.outbounds.filter(item => item.tag === dialerTag)) }
        : one(liveDialers);
    const [source, receiver] = reverse ? [listener, dialer] : [dialer, listener];
    const endpoint = reverse ? dialer.item.settings : one(dialer.item.settings.vnext);
    const user = reverse ? endpoint : one(endpoint.users);
    const client = one(listener.item.settings.clients);
    const { port, protocol, listen, streamSettings } = listener.item;
    need(slot(source.nodeId, source.profile) === sender && source.nodeId !== receiver.nodeId &&
        ['vless', 'vmess'].includes(protocol) && protocol === dialer.item.protocol && uuid(user.id) && user.id === client.id &&
        (isGlobalIpv6(endpoint.address) ? listen === endpoint.address && listen === canonicalIpv6(listen)
            : listen === '0.0.0.0') &&
        port === endpoint.port && streamSettings.network === dialer.item.streamSettings.network &&
        (streamSettings.security ?? 'none') === (dialer.item.streamSettings.security ?? 'none') &&
        (!reverse || protocol === 'vless' && client.reverse?.tag === outboundTag && user.reverse?.tag === inboundTag));
    return {
        mode: reverse ? 'reverse' : 'forward', outboundTag, inboundTag, protocol, transport: streamSettings.network,
        source: sender, receiver: slot(receiver.nodeId, receiver.profile),
        listener: slot(listener.nodeId, listener.profile), dialer: slot(dialer.nodeId, dialer.profile),
        listenerTag, dialerTag, port, listenerAddress: endpoint.address,
    };
}

function buildPhase(estate, images, fallbackIP, geoIPs, dormant, scopedListeners) {
    const hosts = new Map(images.nodes.map(({ id: nodeId, direct }) => [nodeId, {
        nodeId, pins: Object.fromEntries(profiles.map(profile => [profile, estate.get(slot(nodeId, profile)).digest])),
        listeners: [], routes: [], named: [], orderedRules: [], configuredOutbounds: [],
        gaps: [], apiPort: null, bridgeActive: null, direct: direct ?? null,
    }]));
    const scoped = new Map();
    for (const row of estate.values()) {
        const host = hosts.get(row.nodeId);
        for (const inbound of row.config.inbounds) for (const network of xrayListenerProtocols(inbound)) {
            // This SOCKS service opens UDP relays per association on current
            // cores. The reserved profile port is not necessarily a UDP bind.
            if (network === 'udp' && inbound.protocol === 'socks') {
                host.gaps.push({ profile: row.profile, inboundTag: inbound.tag, observation: 'socks-udp-association' });
                continue;
            }
            const item = { profile: row.profile, tag: inbound.tag, port: inbound.port, network, present: true };
            if (scopedListeners.get(host.nodeId)?.some(ln => equal(ln, item))) scoped.set(`${host.nodeId}:${listenerKey(item)}`, true);
            host.listeners.push(item);
        }
        if (row.profile === 'main') {
            const api = one(row.config.inbounds.filter(inbound => inbound.tag === 'API_INBOUND'));
            const { tag: apiTag, services } = row.config.api;
            const firstRule = { type: 'field', inboundTag: ['API_INBOUND'], outboundTag: apiTag };
            need(equal(api, { tag: 'API_INBOUND', listen: '127.0.0.1', port: api.port, protocol: 'dokodemo-door', settings: { address: '127.0.0.1' } }) &&
                equal(row.config.routing.rules[0], firstRule) && services.includes('RoutingService') && services.includes('HandlerService'));
            host.apiPort = api.port;
            host.orderedRules = row.config.routing.rules.map(rule => [rule.ruleTag ?? '', rule.outboundTag]);
            host.configuredOutbounds = row.config.outbounds.map(outbound => outbound.tag).sort();
        } else {
            host.bridgeActive = row.config.inbounds.length > 0 || row.config.outbounds.some(outbound =>
                outbound.protocol === 'vless' && Boolean(outbound.settings?.reverse?.tag));
        }
    }
    for (const [nodeId, listeners] of scopedListeners) for (const ln of listeners) {
        if (!scoped.has(`${nodeId}:${listenerKey(ln)}`)) hosts.get(nodeId).listeners.push({ ...ln, present: false });
    }

    const anchors = new Map();
    function inspect(key, inboundTag) {
        const cacheKey = `${key}/${inboundTag}`;
        if (anchors.has(cacheKey)) return anchors.get(cacheKey);
        const { config, nodeId, profile } = estate.get(key);
        const host = hosts.get(nodeId), strategy = config.routing.domainStrategy;
        need(['AsIs', 'IPOnDemand', 'IPIfNonMatch'].includes(strategy) && !config.routing.balancers?.length);
        const applicable = config.routing.rules.filter(rule => !rule.inboundTag || rule.inboundTag.includes(inboundTag));
        need(applicable.every(rule => rule.type === 'field' && tag(rule.outboundTag) && Object.keys(rule).every(k => ruleFields.has(k))));
        const fallback = applicable.findIndex(rule => !rule.ip && !rule.domain);
        need(fallback !== -1);
        const route = (target, outboundTag) => {
            if (profile === 'bridge') return;
            const context = { inboundTag, network: 'tcp', targetPort: 443, ...target };
            const prior = host.routes.find(row => equal(row.context, context));
            if (prior) need(prior.outboundTag === outboundTag);
            else host.routes.push({ context, outboundTag });
        };
        const defaultTag = applicable[fallback].outboundTag;
        const branch = { defaultTag, geo: [] };
        anchors.set(cacheKey, branch);
        route({ targetIP: fallbackIP }, defaultTag);
        for (const rule of applicable.slice(0, fallback)) {
            const geo = /^rebuild-policy-(?:(?:portal|transit)-[a-f0-9]{8}-)?geo-\d+-(?:domain|ip)$/.test(rule.ruleTag ?? '');
            if (geo) branch.geo.push(rule.outboundTag);
            if (rule.ip) for (const selector of rule.ip) {
                if (!geo && selector === 'geoip:private') route({ targetIP: privateIP }, rule.outboundTag);
                if (!geo) continue;
                const witness = geoIPs[selector];
                need(isIPv4(witness) && witness !== fallbackIP && witness !== privateIP);
                if (!selector.startsWith('geoip:')) {
                    const [address, length] = selector.split('/');
                    const block = new BlockList();
                    if (length === undefined) block.addAddress(address);
                    else block.addSubnet(address, Number(length));
                    need(block.check(witness));
                }
                route({ targetIP: witness }, rule.outboundTag);
            }
            if (rule.domain) for (const domain of rule.domain) {
                if (strategy === 'AsIs' && /^full:[a-z0-9.-]+$/i.test(domain)) route({ targetDomain: domain.slice(5) }, rule.outboundTag);
                else host.gaps.push({ profile, inboundTag, observation: 'domain-route' });
            }
            if (geo && rule.outboundTag === defaultTag) host.gaps.push({ profile, inboundTag, observation: 'geo-default-same-tag' });
        }
        const inlet = config.inbounds.find(row => row.tag === inboundTag);
        if (profile === 'main' && inlet?.protocol === 'vless' && !host.named.some(row => row.tag === inboundTag)) {
            host.named.push(namedHandler(inlet));
        }
        return branch;
    }
    function trace(key, firstTag, seen = new Set(), stagedPortal) {
        if (['block', 'rebuild-l2tp-block'].includes(firstTag)) return { exit: null, hops: [] };
        const hop = carrier(estate, key, firstTag, stagedPortal);
        need(!seen.has(hop.receiver));
        seen = new Set([...seen, hop.receiver]);
        const { defaultTag, geo } = inspect(hop.receiver, hop.inboundTag);
        if (hop.receiver.endsWith(':bridge')) {
            need(defaultTag === 'freedom' && !geo.length);
            const exit = hop.receiver.split(':')[0];
            hosts.get(exit).gaps.push({ profile: 'bridge', inboundTag: hop.inboundTag, observation: 'bridge-router-no-api' });
            return { exit, hops: [hop] };
        }
        for (const variant of new Set(geo)) trace(hop.receiver, variant, seen);
        const suffix = trace(hop.receiver, defaultTag, seen);
        return { exit: suffix.exit, hops: [hop, ...suffix.hops] };
    }
    const portal = slot(images.portalId, 'main');
    const { defaultTag, geo } = inspect(portal, images.inboundTag);
    const active = trace(portal, defaultTag, new Set([portal]));
    const portalGeo = [...new Set(geo)].map(variant => trace(portal, variant, new Set([portal])).exit);
    const additional = dormant ? trace(portal, dormant.tag, new Set([portal]), dormant.stagedPortal) : undefined;

    for (const { id, role, direct } of images.nodes) {
        const key = slot(id, 'main');
        const handle = hosts.get(id), config = estate.get(key).config;
        if (role === 'portal' || role === 'relay') {
            // The primary is outside the selector and keeps the inherited route.
            const primary = config.inbounds.find(row => row.protocol === 'vless' && !objectIsTunnel(row.tag));
            if (primary) inspect(key, primary.tag);
        }
        if (direct) {
            const ppp = one(config.inbounds.filter(row => row.tag.startsWith('relay-l2tp-') && row.protocol === 'dokodemo-door'));
            need(inspect(key, ppp.tag).defaultTag === 'rebuild-l2tp-handoff');
            inspect(key, 'rebuild-relay-ingress');
            handle.gaps.push({ profile: 'main', inboundTag: ppp.tag, observation: 'ppp-kernel-and-session-traffic' });
        }
        need(handle.routes.length <= 32 && handle.named.length <= 16 && handle.listeners.length <= 192);
        need(new Set(handle.listeners.map(listenerKey)).size === handle.listeners.length);
        handle.routes.sort(routeOrder);
        handle.named.sort(namedOrder);
        handle.listeners.sort(listenerOrder);
        handle.gaps = [...new Map(handle.gaps.map(gap => [JSON.stringify(gap), gap])).values()];
    }
    return { activeExit: active.exit, activeCarrier: active.hops, preparedExit: additional?.exit ?? null,
        preparedCarrier: additional?.hops ?? [], portalGeoExit: portalGeo.length === 1 ? portalGeo[0] : null, hosts: [...hosts.values()] };
}

const objectIsTunnel = value => /^(?:fwd-hop|rebuild-rp-conn)-[a-f0-9]{8}$/.test(value);

function planOrdinaryScopedPathObservations(images, { fallbackIP, geoIPs = {} } = {}) {
    try {
        const proof = getOrdinaryScopedStageProof(images);
        need(ordinary() && proof && isIPv4(fallbackIP) && fallbackIP !== privateIP && Object.getPrototypeOf(geoIPs) === Object.prototype);
        const activation = planOrdinaryScopedActivation(images);
        need(activation);
        const [before, prepared, switched, after] = openEstates(images, proof);
        const scopedListeners = new Map(images.ownership.map(({ id, inbounds }) => [id, inbounds.flatMap(name => {
            if (name === images.inboundTag) return [];
            const [definition, ...rest] = [before, after].map(rows => rows.get(slot(id, 'main')).config.inbounds.find(ln => ln.tag === name)).filter(Boolean);
            need(definition && !rest.length);
            return xrayListenerProtocols(definition).map(network => ({ profile: 'main', tag: name, port: definition.port, network, present: true }));
        })]));
        const stagedPortal = switched.get(slot(images.portalId, 'main'));
        const rules = stagedPortal.config.routing.rules;
        const next = (rules.find(rule => rule.ruleTag === images.ruleTag) ??
            rules.find(rule => rule.ruleTag === 'rebuild-policy-default')).outboundTag;
        const plan = freeze({ admissionSha256: images.admissionSha256, planDigest: activation.planDigest,
            prepared: buildPhase(prepared, images, fallbackIP, geoIPs, { tag: next, stagedPortal }, scopedListeners),
            cutover: buildPhase(switched, images, fallbackIP, geoIPs, undefined, scopedListeners),
            final: buildPhase(after, images, fallbackIP, geoIPs, undefined, scopedListeners),
            restored: buildPhase(before, images, fallbackIP, geoIPs, undefined, scopedListeners) });
        need(equal(plan.prepared.preparedCarrier, plan.cutover.activeCarrier) && equal(plan.prepared.activeCarrier, plan.restored.activeCarrier) &&
            equal(plan.cutover.activeCarrier, plan.final.activeCarrier));
        issued.add(plan);
        return plan;
    } catch { throw failure(); }
}

function runtime(value) {
    return exact(value, ['pid', 'invocation', 'startTicks', 'executable', 'netns']) &&
        Number.isInteger(value.pid) && value.pid > 0 && value.pid < 2 ** 31 && hex(value.invocation, 32) &&
        !/^0+$/.test(value.invocation) && decimal(value.startTicks) && hex(value.executable, 64) && decimal(value.netns);
}

// Gaps only annotate what a phase cannot observe (for example which reverse
// carrier transits the BRIDGE router). They are sealed into the evidence but
// never sent to or checked by the route RPC, so they do not make a host's
// RPC assertions differ between phases.
const rpcView = ({ gaps: _gaps, ...host }) => host;
function unaffectedHosts(plan) {
    const views = ['restored', 'prepared', 'cutover', 'final'].map(phase => new Map(plan[phase].hosts.map(host => [host.nodeId, host])));
    return new Set([...views[0]].filter(([nodeId, host]) => host.routes.length === 0 && host.named.length === 0 &&
        views.every(view => view.has(nodeId) && equal(rpcView(view.get(nodeId)), rpcView(host)))).map(([nodeId]) => nodeId));
}

// The callbacks must observe the original authenticated host, with writer
// exclusion and PID/FD bookends around every RPC. Whole-estate bookends below
// also fence cross-host generation changes. No callback may dial a data target.
function createOrdinaryScopedPathObserver({ plan, deadline, verify, readHost, testMain, portalId }) {
    const refuse = (code, nodeId, cause) => markNativeFailure(failure(), code, nodeId, cause);
    if (!(ordinary() && issued.has(plan) && Number.isFinite(deadline) && deadline > performance.now() &&
        [verify, readHost, testMain].every(fn => typeof fn === 'function'))) throw refuse('PATH_INPUT', portalId);
    let previous, operation, occupied = false, poisoned = false;
    const phases = { start: ['prepared', 'restored'], prepared: ['cutover', 'restored'], cutover: ['final', 'restored'] };
    // A host whose complete expected view is identical in every phase and
    // carries no route or named-outbound assertion is not affected by this
    // operation. Its RPC would only replay the pinned static rules, so it is
    // observed by the host bookends alone (pins, runtime, listeners, flock).
    const staticHosts = unaffectedHosts(plan);
    const live = () => need(ordinary() && !poisoned && performance.now() < deadline);
    const authority = async () => { live(); need(await verify(operation) === true); live(); };
    const observe = async (phase, identity, pins, matchesPreviewAdmission) => {
        if (occupied) { poisoned = true; throw refuse('PATH_REQUEST', portalId); }
        occupied = true;
        let step = 'PATH_REQUEST', subject = portalId;
        try {
            live();
            need(!matchesPreviewAdmission || (!previous && phase === 'restored'));
            need(phases[previous?.phase ?? 'start']?.includes(phase) &&
                exact(identity, ['scope', 'operationId', 'fenceId', 'planDigest']) && uuid(identity.scope) &&
                identity.operationId === identity.scope && uuid(identity.fenceId) && identity.fenceId !== identity.scope &&
                identity.planDigest === plan.planDigest);
            operation ??= freeze({ ...identity });
            need(equal(identity, operation));
            const expected = plan[phase];
            need(exact(pins, expected.hosts.flatMap(({ nodeId }) => profiles.map(profile => slot(nodeId, profile)))));
            const binding = hash(['ordinary-scoped-path-observation/v1', plan.admissionSha256, operation, phase, hash(expected),
                expected.hosts.map(({ nodeId }) => profiles.map(profile => pins[slot(nodeId, profile)]['generation']))]);
            const requests = expected.hosts.map(checks => {
                const { nodeId } = checks;
                subject = nodeId;
                step = 'PATH_PIN';
                const pair = Object.fromEntries(profiles.map(profile => {
                    const pin = pins[slot(nodeId, profile)];
                    need(exact(pin, ['sha256', 'generation']) && pin.sha256 === checks.pins[profile] && tag(pin.generation));
                    return [profile, { ...pin }];
                }));
                return freeze({ nodeId, phase, pins: pair, checks, binding: hash([binding, nodeId, pair]) });
            });
            const read = async (request, point) => {
                subject = request.nodeId;
                step = 'PATH_AUTHORITY';
                await authority();
                const binding = hash([request.binding, point]);
                step = 'PATH_RUNTIME';
                const got = await readHost(freeze({ ...request, binding }));
                step = 'PATH_AUTHORITY';
                live();
                step = 'PATH_RUNTIME';
                need(exact(got, ['binding', 'pins', 'main', 'bridge', 'listeners']) && got.binding === binding && equal(got.pins, request.pins) &&
                    runtime(got.main) && (request.checks.bridgeActive ? runtime(got.bridge) &&
                        got.main.pid !== got.bridge.pid && got.main.netns === got.bridge.netns : got.bridge === null) &&
                    Array.isArray(got.listeners));
                step = 'PATH_LISTENERS';
                const wanted = request.checks.listeners.filter(row => row.present);
                need(got.listeners.length === wanted.length && got.listeners.every((row, index) => {
                    if (!exact(row, ['profile', 'tag', 'port', 'network', 'present', 'inode']) || !decimal(row.inode)) return false;
                    const { inode, ...ln } = row;
                    return equal(ln, wanted[index]);
                }) && new Set(got.listeners.map(ln => ln.inode)).size === wanted.length);
                return structuredClone({ ...got, binding: request.binding });
            };
            const before = [];
            for (const request of requests) before.push(await read(request, 'opening'));
            const admissionHosts = () => freeze(before.map((entry, i) => ({ ...entry, nodeId: requests[i].nodeId })));
            const reused = matchesPreviewAdmission?.(admissionHosts()) === true;
            for (const [i, request] of requests.entries()) {
                subject = request.nodeId;
                step = 'PATH_BOOKEND';
                const prior = previous?.hosts[i];
                if (prior) for (const profile of profiles) {
                    const sameImage = equal(prior.pins[profile], before[i].pins[profile]);
                    const a = prior[profile], b = before[i][profile];
                    need(sameImage ? equal(a, b) : profile === 'main' && a.invocation !== b.invocation && a.netns === b.netns && a.executable === b.executable);
                }
                if (reused || staticHosts.has(request.nodeId)) continue;
                step = 'PATH_AUTHORITY';
                await authority();
                step = 'PATH_ROUTE_PROOF';
                const reply = await testMain(freeze({ ...request, runtime: before[i].main }));
                step = 'PATH_AUTHORITY';
                live();
                step = 'PATH_ROUTE_PROOF';
                need(exact(reply, ['binding', 'routes', 'named', 'orderedRules', 'configuredOutbounds']) && reply.binding === request.binding &&
                    equal(reply.routes, request.checks.routes) && equal(reply.named, request.checks.named) &&
                    equal(reply.orderedRules, request.checks.orderedRules) && equal(reply.configuredOutbounds, request.checks.configuredOutbounds));
            }
            for (const [i, request] of requests.entries()) {
                const closing = await read(request, 'closing');
                step = 'PATH_BOOKEND';
                need(equal(closing, before[i]));
            }
            subject = portalId;
            step = 'PATH_AUTHORITY';
            await authority();
            previous = freeze({ phase, hosts: before });
            // Admission can use historical RPC evidence with fresh host bookends.
            // This result cannot stand in for any operation-held route receipt.
            if (matchesPreviewAdmission) return freeze({ hosts: admissionHosts(), reused });
            return freeze({ evidenceKind: 'serving-router-observations', phase, binding,
                activeExit: expected.activeExit, preparedExit: expected.preparedExit,
                activeCarrierSha256: hash(expected.activeCarrier), preparedCarrierSha256: hash(expected.preparedCarrier),
                hosts: before.map((entry, i) => ({ ...entry,
                    nodeId: requests[i].nodeId, checkedRoutes: requests[i].checks.routes.length, named: requests[i].checks.named,
                    routesSha256: hash(requests[i].checks.routes),
                    orderedRulesSha256: hash(requests[i].checks.orderedRules), configuredOutboundsSha256: hash(requests[i].checks.configuredOutbounds),
                    gaps: requests[i].checks.gaps })) });
        } catch (error) { poisoned = true; throw refuse(step, subject, error); }
        finally { occupied = false; }
    };
    return Object.freeze({
        observePath: (phase, identity, pins) => measure('route-proof', undefined, () => observe(phase, identity, pins)),
        observeAdmission: (identity, pins, matchesPreviewAdmission) => measure('route-proof', undefined,
            () => observe('restored', identity, pins, matchesPreviewAdmission)),
    });
}

module.exports = { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver, unaffectedHosts };
