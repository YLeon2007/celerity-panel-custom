/* Shared read-only link-state presentation for both map implementations. */
(function (create) {
    if (typeof module !== 'undefined' && module.exports) module.exports = create();
    else window.C3LinkState = create();
})(function () {
    'use strict';
    const REVERSE_WINDOW = 90_000;
    const CLASSIC_REVERSE_WINDOW = 120_000;
    const FALLBACK = '—';
    const knownErrors = new Map([
        ['CLASSIC_DEPLOY_PORT_CONFLICT', 'portConflict'],
        ['TUNNEL_PORT_IN_USE', 'portConflict'],
        ['CLASSIC_SCOPED_TUNNEL_UNCONFIRMED', 'tunnelUnconfirmed'],
        ['CLASSIC_DEPLOY_TUNNEL_UNCONFIRMED', 'tunnelUnconfirmed'],
    ]);
    const interpolate = (text, values) => (text || FALLBACK).replace(/\{(\w+)\}/g, (_, key) => values[key] ?? '');
    const time = value => typeof value === 'number' ? value
        : typeof value === 'string' && value ? Date.parse(value) : NaN;
    const observed = (value, now) => Number.isFinite(value) && value > 0 && value <= now;
    const fresh = (until, max, now) => Number.isSafeInteger(until) && until > now && until - now <= max;
    const nodeName = node => node?.label || node?.ip;
    const isKcp = link => link.tunnelTransport === 'kcp' || !!link.tunnelVerification;
    const draft = link => link.rebuildApplied === false ? link.applicationState !== 'applied'
        : !link.hasUnappliedChanges && (link.applicationState === 'not_applied' || link.status === 'pending');
    const busy = link => ['deleting', 'applying'].includes(link.applicationState) || link.status === 'syncing';
    const applyErrorOf = link => knownErrors.get(link.applyErrorCode || link.lastError);
    const hasPathObservation = link => [4, 6].includes(link?.activeFamily) ||
        (link?.status === 'offline' && ['down', 'disconnected'].includes(link.tunnelState)
            && Number.isSafeInteger(link.observationExpiresAt));
    const pathDeadline = (link, now) => hasPathObservation(link) && fresh(link.observationExpiresAt, REVERSE_WINDOW, now)
        ? link.observationExpiresAt : null;
    function pathOnlineKey(link, now = Date.now()) {
        if (link.status !== 'online' || pathDeadline(link, now) === null) return;
        if (link.activeFamily === 4) return 'pathOnlineIpv4';
        if (link.activeFamily === 6) return 'pathOnlineIpv6';
    }
    function checkTime(link, now) {
        const times = [time(link.lastHealthCheck), time(link.lastObservationAt)].filter(at => observed(at, now));
        return times.length ? Math.max(...times) : null;
    }
    function canShowRuntime(link) {
        return !(isKcp(link) || link.isCdnEdge || link.isInternetEdge || link.missingEndpoint || busy(link)
            || draft(link) || link.hasUnappliedChanges || applyErrorOf(link));
    }
    function runtimeDeadline(link, now = Date.now(), classic = false) {
        if (!classic && hasPathObservation(link)) return canShowRuntime(link) ? pathDeadline(link, now) : null;
        // Forward uses the latest projected probe state, not an expiring observation.
        if (link.mode === 'forward' || !canShowRuntime(link) || !['online', 'offline', 'deployed'].includes(link.status)) return null;
        if (!classic) {
            if (link.status === 'online' && fresh(link.observationExpiresAt, REVERSE_WINDOW, now)) return link.observationExpiresAt;
            if (link.status === 'deployed' && fresh(link.disconnectExpiresAt, REVERSE_WINDOW, now)) return link.disconnectExpiresAt;
            return null;
        }
        const at = time(link.lastHealthCheck);
        return link.status !== 'deployed' && observed(at, now) && fresh(at + CLASSIC_REVERSE_WINDOW, CLASSIC_REVERSE_WINDOW, now)
            ? at + CLASSIC_REVERSE_WINDOW : null;
    }
    function latency(link, now = Date.now(), classic = false) {
        return link.status === 'online' && (link.mode === 'forward' ? canShowRuntime(link) : runtimeDeadline(link, now, classic) !== null)
            && Number.isFinite(link.latencyMs) && link.latencyMs >= 0 ? link.latencyMs : null;
    }
    // Display only. Never replace the canonical health or its expiry.
    function pause(link, now = Date.now()) {
        const prior = link.healthPause;
        if (!prior || isKcp(link) || link.isCdnEdge || link.isInternetEdge || link.missingEndpoint || draft(link)
            || link.hasUnappliedChanges || link.applicationState === 'deleting' || link.status === 'error' || applyErrorOf(link)
            || !['online', link.mode === 'forward' ? 'offline' : 'deployed'].includes(prior.status)
            || !observed(prior.checkedAt, now) || !fresh(prior.until, 75_000, now)) return null;
        return prior;
    }
    function sshRefusalNode(status, error) {
        if (status !== 409) return undefined;
        const id = error?.code === 'REBUILD_COMPONENT_SSH_UNAVAILABLE' ? error.nodeId
            : error?.code === 'REBUILD_XRAY_VERSION_UNKNOWN' ? error.sshFailure?.nodeId : undefined;
        return typeof id === 'string' && /^[a-f0-9]{24}$/i.test(id) ? id : undefined;
    }
    function describe(link, labels = {}, source, target, { now = Date.now(), classic = false, sshNode } = {}) {
        const show = (key, values) => interpolate(labels[key], values);
        const only = (key, values) => ({ text: show(key, values) });
        if (link.applicationState === 'deleting') return only('deleting');
        const applying = link.applicationState === 'applying' || link.status === 'syncing';
        const retained = classic ? null : pause(link, now);
        if (applying && !retained) return only('applying');
        const applyError = applyErrorOf(link);
        if (link.status === 'error' || applyError) return only('applyError', { reason: show(applyError || 'applyUnknown') });
        if (!applying && nodeName(sshNode)) return only('sshUnavailable', { name: nodeName(sshNode) });
        if (draft(link)) return only('draft');
        if (link.hasUnappliedChanges) return only('unapplied');

        const at = retained?.checkedAt ?? checkTime(link, now);
        const when = at === null ? '' : new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
        const until = retained?.until ?? runtimeDeadline(link, now, classic);
        const status = retained?.status ?? link.status;
        const withPause = text => [applying && show('applying'), text, retained && show('paused')].filter(Boolean).join(' · ');
        if (!classic && hasPathObservation(link)) {
            if (until === null) return only(when ? 'stale' : 'unknown', { when });
            return { text: show(pathOnlineKey(link, now) || 'down'), until };
        }
        const isForward = link.mode === 'forward';
        const hasState = until !== null || (isForward && canShowRuntime(link));
        if (hasState && (status === 'offline' || (!isForward && status === 'deployed'))) {
            const [dialer, listener] = isForward ? [source, target] : [target, source];
            const from = nodeName(dialer), to = nodeName(listener), ip = listener?.ip;
            const validPort = Number.isInteger(link.tunnelPort) && link.tunnelPort > 0 && link.tunnelPort <= 65535;
            const address = typeof ip === 'string' && ip && validPort ? `${ip.includes(':') ? `[${ip}]` : ip}:${link.tunnelPort}` : '';
            return { text: withPause(show(from && to ? (isForward ? 'forwardDown' : 'reverseDown') : 'down', { from, to })),
                hint: from && address ? show('outbound', { from, address }) : '', until };
        }
        if (link.status === 'deployed' && link.tunnelTransport === 'kcp' && link.tunnelVerification === 'mkcp_runtime_unsupported') {
            return only('mkcp');
        }
        if (hasState && status === 'online') {
            const ms = retained ? retained.latencyMs : latency(link, now, classic);
            return { text: withPause([show('online'), Number.isFinite(ms) && ms >= 0 ? show('ms', { ms }) : '',
                when ? show('checked', { when }) : ''].filter(Boolean).join(' · ')), until };
        }
        return only(when ? 'stale' : 'unknown', { when });
    }
    // Each anchor carries a desired branch and an independently settled branch.
    // Compare the full marker so replacing branch IDs on the same relay is visible.
    function relayReserveStates(edges) {
        const id = value => typeof value === 'string' && value.length === 24 && /^[a-f0-9]+$/i.test(value);
        const marker = value => {
            if (!value || !id(value.nodeId)) return null;
            const links = [value.inboundLinkId, value.outboundLinkId];
            if (Object.hasOwn(value, 'geoOutboundLinkId')) links.push(value.geoOutboundLinkId);
            return links.every(id) && new Set(links.map(link => link.toLowerCase())).size === links.length ? value : null;
        };
        const flags = new Map();
        const add = (nodeId, flag) => flags.set(nodeId, (flags.get(nodeId) || 0) | flag);
        for (const { data } of edges) {
            if (!data || data.isCdnEdge || data.isInternetEdge) continue;
            const desired = marker(data.rebuildRelayReserve);
            const applied = marker(data.rebuildAppliedRelayReserve);
            if (applied) add(applied.nodeId, 2);
            if (desired && !(applied && applied.nodeId === desired.nodeId && applied.inboundLinkId === desired.inboundLinkId
                && applied.outboundLinkId === desired.outboundLinkId && applied.geoOutboundLinkId === desired.geoOutboundLinkId)) add(desired.nodeId, 1);
        }
        const names = [null, 'draft', 'applied', 'draftAndApplied'];
        return new Map([...flags].map(([nodeId, flag]) => [nodeId, names[flag]]));
    }
    return Object.freeze({ describe, latency, runtimeDeadline, sshRefusalNode, pause, relayReserveStates,
        hasPathObservation, pathDeadline, pathOnlineKey });
});
