/**
 * Network map state: topology index, selection, filters and background refresh.
 *
 * Events:
 *   'data'      { structural: boolean } - topology changed (structural = nodes/links/roles changed)
 *   'select'    selection | null
 *   'filter'    filter state
 *   'loading'   boolean
 *   'error'     Error
 */

import model from './model.js';
import { fetchTopology as getTopology } from './api.js';
import linkState from '../../../network-link-state.js';

const POLL_INTERVAL_MS = 10000;

export function createStore({ isVisible, rebuild = false }) {
    const listeners = new Map();
    const state = {
        index: model.buildIndex({ nodes: [], edges: [] }),
        key: '',
        loaded: false,
        loading: false,
        selection: null,
        filter: { query: '', roles: new Set(), problemsOnly: false },
        lastFetch: 0,
    };

    let pollTimer = null;
    let observationTimer = null;
    let inflight = null;
    let queuedRefresh = null;
    let generation = 0;

    function on(evt, fn) {
        if (!listeners.has(evt)) listeners.set(evt, new Set());
        listeners.get(evt).add(fn);
        return () => listeners.get(evt).delete(fn);
    }

    function emit(evt, payload) {
        for (const fn of listeners.get(evt) || []) {
            try { fn(payload); } catch (err) { console.error('[network]', err); }
        }
    }

    // Reverse connectivity is a time-limited observation, not a permanent
    // assertion from the last GET. Invalidate locally even when a poll fails.
    function expireObservations(notify, deadlineReached = false) {
        clearTimeout(observationTimer);
        const now = Date.now();
        let next = Infinity;
        let changed = false;
        for (const link of state.index.links.values()) {
            const paused = linkState.pause(link, now);
            if (paused) next = Math.min(next, paused.until);
            const deadline = linkState.runtimeDeadline(link, now);
            if (deadline !== null) next = Math.min(next, deadline);
            const pathObservation = linkState.hasPathObservation(link);
            if (link.status !== 'online' && !pathObservation) continue;
            const status = model.attentionStatus('link', link, now);
            if (status !== link.status) {
                Object.assign(link, { status, latencyMs: null, tunnelState: 'unknown', lastHealthCheck: null, observationExpiresAt: null });
                if (pathObservation) delete link.activeFamily;
                changed = true;
            } else if (pathObservation || link.mode !== 'forward') {
                const until = model.observationExpiry(link, now);
                if (until != null) next = Math.min(next, until);
            }
        }
        const sshUntil = state.linkSshRefusal?.until;
        if (sshUntil > now) next = Math.min(next, sshUntil);
        else if (state.linkSshRefusal) { state.linkSshRefusal = null; changed = true; }
        if (Number.isFinite(next)) observationTimer = setTimeout(() => expireObservations(true, true), next - now);
        if (notify && (changed || deadlineReached)) emit('data', { structural: false });
    }

    function setLinkSshRefusal(linkId, nodeId) {
        if (!nodeId && state.linkSshRefusal?.linkId !== linkId) return;
        state.linkSshRefusal = nodeId ? { linkId, nodeId, until: Date.now() + 90_000 } : null;
        expireObservations(true, true);
    }

    function setLinkApplying(linkId) {
        state.applyingLinkId = linkId;
        emit('data', { structural: false });
    }

    async function fetchTopology({ silent } = {}) {
        if (inflight) return inflight;
        const started = generation;
        if (!silent) { state.loading = true; emit('loading', true); }
        inflight = (async () => {
            try {
                const topo = await getTopology();
                if (started !== generation) return;
                const index = model.buildIndex(topo, { rebuild });
                const key = model.structureKey(index);
                const structural = !state.loaded || key !== state.key;
                state.index = index;
                expireObservations(false);
                state.key = key;
                state.loaded = true;
                state.lastFetch = Date.now();
                if (state.selection && !selectionExists(state.selection)) {
                    state.selection = null;
                    emit('select', null);
                }
                emit('data', { structural });
            } catch (err) {
                if (started === generation) emit('error', err);
            } finally {
                inflight = null;
                if (!silent) { state.loading = false; emit('loading', false); }
            }
        })();
        return inflight;
    }

    function refreshAfterWrite() {
        // A poll started before the mutation settled is not a fresh readback.
        // Drop its result, then fetch after the write, even on a hidden map.
        generation++;
        if (!inflight) return fetchTopology({ silent: true });
        if (!queuedRefresh) {
            queuedRefresh = inflight.then(() => {
                queuedRefresh = null;
                return fetchTopology({ silent: true });
            });
        }
        return queuedRefresh;
    }

    function selectionExists(sel) {
        if (sel.kind === 'node') return !!model.nodeOf(state.index, sel.id);
        return !!model.edgeOf(state.index, sel.id);
    }

    function canPoll() {
        return !document.hidden && (!isVisible || isVisible());
    }

    function startPolling() {
        stopPolling();
        pollTimer = setInterval(() => {
            if (canPoll()) fetchTopology({ silent: true });
        }, POLL_INTERVAL_MS);
        document.addEventListener('visibilitychange', onVisibility);
    }

    function stopPolling() {
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = null;
        document.removeEventListener('visibilitychange', onVisibility);
    }

    function onVisibility() {
        if (canPoll()) resume();
    }

    /** Called when the map tab becomes visible again. */
    function resume() {
        expireObservations(true, true);
        if (canPoll() && Date.now() - state.lastFetch >= POLL_INTERVAL_MS) fetchTopology({ silent: true });
    }

    function setOnlineUsers(id, count) {
        const node = state.index.nodes.get(id);
        if (!node || node.onlineUsers === count) return;
        node.onlineUsers = count;
        emit('data', { structural: false });
    }

    function select(sel) {
        const next = sel && sel.id ? { kind: sel.kind === 'link' ? 'link' : 'node', id: String(sel.id) } : null;
        const cur = state.selection;
        if (cur && next && cur.kind === next.kind && cur.id === next.id) return;
        if (!cur && !next) return;
        state.selection = next;
        emit('select', next);
    }

    function setFilter(patch) {
        Object.assign(state.filter, patch);
        emit('filter', state.filter);
    }

    function toggleRole(role) {
        const roles = state.filter.roles;
        if (roles.has(role)) roles.delete(role); else roles.add(role);
        emit('filter', state.filter);
    }

    /** True when the node passes the role filter and the search query. */
    function nodeVisible(node) {
        const f = state.filter;
        if (f.roles.size && f.roles.has(model.roleOf(node))) return false;
        return model.matchesQuery(node, f.query);
    }

    function destroy() {
        stopPolling();
        clearTimeout(observationTimer);
        listeners.clear();
    }

    return {
        state,
        model,
        on,
        emit,
        load: () => fetchTopology(),
        refresh: () => fetchTopology({ silent: true }),
        refreshAfterWrite,
        startPolling,
        stopPolling,
        resume,
        setOnlineUsers,
        setLinkSshRefusal,
        setLinkApplying,
        select,
        setFilter,
        toggleRole,
        nodeVisible,
        destroy,
        get index() { return state.index; },
    };
}
