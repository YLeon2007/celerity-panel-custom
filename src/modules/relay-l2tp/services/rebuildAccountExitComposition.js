'use strict';

const { createHash } = require('node:crypto');
const { isIP } = require('node:net');
const { rebuildId, requireRebuild } = require('../domain/rebuildTopologyCompiler');
const { assertAccountExitPath } = require('../domain/rebuildAccountExit');
const { buildTransitChannels } = require('./rebuildTransitChannels');

// Below the usual ephemeral range and separate from scoped channels (26000–31999)
// and the stock SOCKS handoff. Real reservations still take precedence.
const ACCOUNT_TPROXY_BASE = 32000;
const ACCOUNT_TPROXY_SPAN = 768;
const INPUT = 'REBUILD_INVALID_ACCOUNT_EXIT_ROWS';
const POLICY = 'REBUILD_INVALID_ACCOUNT_EXIT_POLICY';
const PORTS = 'REBUILD_INVALID_ACCOUNT_EXIT_PORT_INVENTORY';
const validPort = port => Number.isSafeInteger(port) && port > 0 && port <= 65535;
const ipv4Number = ip => ip.split('.').reduce((n, octet) => n * 256 + Number(octet), 0);

function byNode(input, code) {
    const proto = input && Object.getPrototypeOf(input);
    requireRebuild(input instanceof Map || proto === Object.prototype || (input != null && proto === null), code);
    const result = new Map();
    for (const [key, rows] of input instanceof Map ? input : Object.entries(input)) {
        const id = rebuildId(key);
        requireRebuild(!result.has(id) && Array.isArray(rows), code);
        result.set(id, rows);
    }
    return result;
}

const sameEdges = (a, b) => a.length === b.length && a.every((edge, i) => edge === b[i]);

function projectedPolicy(graph, relayId, selection) {
    const { path, defaultLink, geoLinks } = selection ?? {};
    requireRebuild(Array.isArray(path) && path.length && Array.isArray(geoLinks), POLICY);
    let at = relayId;
    for (const edge of path) {
        requireRebuild(edge?.source === at && graph.byLinkId.get(edge.id) === edge, POLICY);
        at = edge.target;
    }
    requireRebuild(graph.byNodeId.get(at)?.isExit && defaultLink === path.at(-1)
        && geoLinks.every(edge => graph.byNodeId.get(defaultLink.source).geoLinks.includes(edge)), POLICY);
    return { path, defaultLink, geoLinks };
}

function planAccountExitChannels(graph, { accountExitsByRelay, chainApply, resolveAccountExit }) {
    const rowsByRelay = byNode(accountExitsByRelay, INPUT);
    for (const relayId of rowsByRelay.keys()) requireRebuild(graph.byNodeId.get(relayId)?.role === 'relay', INPUT);
    const byRelay = new Map(), byIngress = new Map();
    // Feed virtual ingress requests to the same compiler as the portal pins.
    // They are policy entry points only, never graph edges or listeners. Append
    // them after physical requests so existing channel identities/order win.
    const byLinkId = new Map(graph.byLinkId);
    for (const relayId of [...rowsByRelay.keys()].sort()) {
        const picks = new Map(), addresses = new Set();
        for (const row of rowsByRelay.get(relayId)) {
            requireRebuild(row && isIP(row.ipAddress) === 4 && !addresses.has(row.ipAddress), INPUT);
            addresses.add(row.ipAddress);
            if (row.exit == null) continue;
            requireRebuild(typeof resolveAccountExit === 'function', 'REBUILD_ACCOUNT_EXIT_RESOLVER_REQUIRED');
            const policy = projectedPolicy(graph, relayId, resolveAccountExit(graph, relayId, row.exit, { chainApply }));
            const relayGeo = row.exit.relayGeo !== false;
            requireRebuild(policy.defaultLink.target === row.exit.nodeId, POLICY);
            assertAccountExitPath(policy.path, relayGeo, chainApply);
            requireRebuild(relayGeo || !policy.geoLinks.length, POLICY);
            const exitId = policy.defaultLink.target;
            if (!picks.has(exitId)) picks.set(exitId, { path: policy.path });
            const pick = picks.get(exitId);
            const variant = relayGeo ? 'geo' : 'noGeo';
            const existing = pick[variant];
            requireRebuild(sameEdges(pick.path, policy.path) && (!existing || sameEdges(existing.policy.geoLinks, policy.geoLinks)),
                'REBUILD_ACCOUNT_EXIT_POLICY_CONFLICT');
            if (!existing) pick[variant] = { policy, addresses: [] };
            pick[variant].addresses.push(row.ipAddress);
        }
        if (!picks.size) continue;
        const plans = [], alternates = [];
        for (const exitId of [...picks.keys()].sort()) {
            const { geo, noGeo } = picks.get(exitId);
            const primary = { ...(geo ?? noGeo), key: exitId };
            if (geo && noGeo) {
                if (sameEdges(geo.policy.geoLinks, noGeo.policy.geoLinks)) {
                    primary.addresses = geo.addresses.concat(noGeo.addresses);
                } else {
                    alternates.push({ ...noGeo, key: `${exitId}-no-geo` });
                }
            }
            plans.push(primary);
        }
        // Keep the original base allocator (keys and order) even when adding
        // a second listener: alternates probe only after the base ports.
        plans.push(...alternates);
        for (const plan of plans) {
            // ':' is outside the physical ID grammar and also scopes carryFrom
            // correctly when two relays select the same exit.
            const id = `account:${relayId}:${plan.key}`;
            const seed = { id, mode: 'forward', target: relayId, portalExit: plan.policy };
            plan.seed = seed;
            byIngress.set(seed, plan);
            byLinkId.set(id, seed);
        }
        byRelay.set(relayId, plans);
    }
    const channels = buildTransitChannels(byIngress.size ? { ...graph, byLinkId } : graph);
    for (const policies of channels.policies.values()) {
        for (const { edge, policy } of policies) {
            const plan = byIngress.get(edge);
            if (plan) plan.localPolicy = policy;
        }
    }
    return { channels, byRelay, byIngress };
}

function collectOccupiedAccountPorts(input) {
    const result = byNode(input, PORTS);
    for (const ports of result.values()) requireRebuild(ports.every(validPort), PORTS);
    return result;
}

function allocatePort(relayId, key, reserved) {
    const hash = createHash('sha256').update(`rebuild-account-tproxy-v1:${relayId}:${key}`).digest();
    const offset = hash.readUInt32BE(0) % ACCOUNT_TPROXY_SPAN;
    for (let i = 0; i < ACCOUNT_TPROXY_SPAN; i++) {
        const port = ACCOUNT_TPROXY_BASE + (offset + i) % ACCOUNT_TPROXY_SPAN;
        if (!reserved.has(port)) {
            reserved.add(port);
            return port;
        }
    }
    requireRebuild(false, 'REBUILD_ACCOUNT_EXIT_PORT_EXHAUSTED');
}

function attachAccountExits({ nodeId, plans, main, bridge, sharedPolicy, subscriberDenies,
    occupiedPorts, addPolicy }) {
    const reserved = new Set([...occupiedPorts, ...[...main.inbounds, ...bridge.inbounds].map(i => i.port)]);
    // attachLocalFollowRelay already validated and emitted these exact guards;
    // reuse their selectors, not just an approximation of private addresses.
    const guards = main.routing.rules.filter(rule => rule.outboundTag === 'rebuild-l2tp-block'
        && rule.inboundTag?.length === 1 && rule.inboundTag[0] === 'rebuild-relay-ingress');
    requireRebuild(guards.some(rule => rule.ip?.includes('geoip:private')), POLICY);

    const firstShared = main.routing.rules.indexOf(sharedPolicy[0]);
    requireRebuild(firstShared >= 0, POLICY);
    const start = main.routing.rules.length;
    const rows = [];
    for (const { key, localPolicy, addresses } of plans) {
        const tag = `relay-l2tp-x-${key}`;
        const prefix = `rebuild-account-exit-${key}-`;
        const port = allocatePort(nodeId, key, reserved);
        main.inbounds.push({ tag, listen: '0.0.0.0', port, protocol: 'dokodemo-door',
            settings: { network: 'tcp,udp', followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } },
            sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true } });
        for (const [kind, rules] of [['guard', guards], ['deny', subscriberDenies]]) {
            for (const [i, rule] of rules.entries()) {
                main.routing.rules.push({ ...rule, inboundTag: [tag], ruleTag: `${prefix}${kind}-${i}` });
            }
        }
        addPolicy(main, [tag], localPolicy, prefix);
        for (const ipAddress of addresses) rows.push({ ipAddress, port });
    }
    // Keep the old shared suffix intact. Each new block is ingress-scoped.
    const rules = main.routing.rules;
    main.routing.rules = [...rules.slice(0, firstShared), ...rules.slice(start), ...rules.slice(firstShared, start)];
    return rows.sort((a, b) => ipv4Number(a.ipAddress) - ipv4Number(b.ipAddress));
}

module.exports = { planAccountExitChannels, collectOccupiedAccountPorts, attachAccountExits };
