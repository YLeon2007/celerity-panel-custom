(() => {
    'use strict';
    const inspect = document.getElementById('rebuildApplyLockInspect');
    const release = document.getElementById('rebuildApplyLockRelease');
    const status = document.getElementById('rebuildApplyLockStatus');
    const { copy, csrfToken } = window._rebuildApplyLock ?? {};
    if (!inspect || !release || !status || !copy) return;
    const phaseLabels = copy.phase;

    const ownLabel = (map, key) => map && typeof key === 'string' && Object.hasOwn(map, key) ? map[key] : '';
    const ticketSyntax = /^[a-f0-9]{64}(?![\s\S])/;
    const operationSyntax = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/;
    const mongoKinds = new Set(['draft-save', 'draft-cancel', 'node-delete', 'remove-unreachable']);
    let action = null, busy = false;

    async function request(path, body, signal) {
        const url = new URL(`/api/cascade/rebuild/${path}`, window.location.origin);
        const response = await fetch(url.href, {
            mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal,
            ...(body && { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
                body: JSON.stringify(body) }),
        });
        if (response.redirected || response.url !== url.href || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || ''))
            throw new Error('Unexpected lock response');
        return { ok: response.ok, data: await response.json() };
    }
    async function resolveMembership(operationId) {
        const labels = copy.membership;
        const path = `operations/${operationId}`;
        const deadline = Date.now() + 90000;
        const timeout = () => globalThis.AbortSignal?.timeout?.(Math.max(1, Math.min(deadline - Date.now(), 5000)));
        const admitted = await request(`${path}/resolve`, {}, timeout());
        if (!admitted.ok) return admitted.data?.error?.code === 'REBUILD_BUSY' ? copy.busy : labels.unknown;
        if (admitted.data?.operationId !== operationId || admitted.data.status !== 'running') return labels.unknown;
        do {
            const result = await request(path, undefined, timeout()).catch(() => null);
            const detail = result?.ok && result.data;
            if (detail?.operationId === operationId && detail.kind === 'apply' && detail.recovery === 'resolve'
                && ['succeeded', 'not-dispatched', 'unknown'].includes(detail.status)) return labels[detail.status];
            await new Promise(resolve => setTimeout(resolve, 750));
        } while (Date.now() < deadline);
        return labels.unknown;
    }
    async function resolveMongo(operationId) {
        const labels = copy.mongoOnly;
        const { ok, data } = await request(`held-operations/${operationId}/resolve`, {}, globalThis.AbortSignal?.timeout?.(25000));
        if (!ok || data?.operationId !== operationId || data.retryAllowed !== false) return labels['not-proved'];
        if (['committed', 'not-committed'].includes(data.outcome) && Object.keys(data).length === 3) return labels[data.outcome];
        const reason = data.outcome === 'not-proved' && ownLabel(labels.check, data.check);
        return reason ? `${labels['not-proved']} ${reason}` : labels['not-proved'];
    }
    function clearAction() {
        action = null;
        release.hidden = release.disabled = true;
    }
    inspect.onclick = async () => {
        if (busy) return;
        busy = inspect.disabled = true;
        clearAction();
        status.textContent = copy.inspecting;
        try {
            const { ok, data } = await request('lock');
            if (!ok || typeof data?.locked !== 'boolean') throw new Error('Unconfirmed lock status');
            if (data.locked === false) status.textContent = copy.free;
            else if (data.cutover && typeof data.cutover === 'object') {
                const checkpointLabels = window._networkRebuildPreviewI18n?.mainCutover?.phase;
                const { phase, checkpoint, releaseTicket } = data.cutover;
                const confirmed = phase === 'not-dispatched' && data.stale === false &&
                    typeof releaseTicket === 'string' && ticketSyntax.test(releaseTicket);
                status.textContent = [ownLabel(phaseLabels, phase) || phaseLabels.unavailable,
                    ownLabel(checkpointLabels, checkpoint), confirmed ? copy.available : copy.retained].filter(Boolean).join(' ');
                if (confirmed) {
                    action = { path: 'release-cutover', body: { releaseTicket } };
                    release.textContent = copy.release;
                }
            } else if (copy.membership && data.stale === false && typeof data.membershipOperation?.operationId === 'string'
                && operationSyntax.test(data.membershipOperation.operationId)) {
                status.textContent = copy.membership.retained;
                action = { operationId: data.membershipOperation.operationId };
                release.textContent = copy.membership.resolve;
            } else if (data.stale === true && typeof data.token === 'string') {
                status.textContent = copy.stale;
                action = { path: 'unlock', body: { token: data.token } };
                release.textContent = copy.releaseStale;
            } else {
                const held = data.heldOperation;
                const label = ownLabel(copy.heldOperation, held?.kind);
                const identified = data.stale === false && label && typeof held.operationId === 'string' && operationSyntax.test(held.operationId);
                status.textContent = identified ? `${label} · ${held.operationId}` : copy.busy;
                if (identified && copy.mongoOnly && held.resolveAvailable === true && mongoKinds.has(held.kind)) {
                    action = { operationId: held.operationId, mongoOnly: true };
                    release.textContent = copy.mongoOnly.resolve;
                }
            }
            if (action) release.hidden = release.disabled = false;
        } catch { status.textContent = copy.inspectUnavailable; }
        finally { busy = inspect.disabled = false; }
    };
    release.onclick = async () => {
        if (busy || !action) return;
        const { path, body, operationId, mongoOnly } = action;
        const cutover = path === 'release-cutover';
        if (!operationId && !cutover && !window.confirm(copy.confirmStale)) return;
        // Consume the inspected generation before I/O. Never repeat a POST or
        // trigger an Apply. The next action needs its own fresh inspection.
        busy = inspect.disabled = true;
        clearAction();
        status.textContent = mongoOnly ? copy.mongoOnly.resolving : operationId ? copy.membership.resolving : copy.releasing;
        try {
            if (mongoOnly) {
                status.textContent = await resolveMongo(operationId);
                return;
            }
            if (operationId) {
                status.textContent = await resolveMembership(operationId);
                return;
            }
            const { ok, data } = await request(path, body);
            status.textContent = ok && data?.locked === false && (!cutover ||
                data.outcome === 'not-dispatched' && data.retryAllowed === false)
                ? (cutover ? copy.released : copy.staleReleased)
                : data?.error?.code === 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' ? copy.releaseBlocked : copy.releaseUnconfirmed;
        } catch { status.textContent = mongoOnly ? copy.mongoOnly['not-proved'] : operationId ? copy.membership.unknown : copy.releaseUnconfirmed; }
        finally { busy = inspect.disabled = false; }
    };
})();
