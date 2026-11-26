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
    let action = null, busy = false;

    async function request(path, body) {
        const url = new URL(`/api/cascade/rebuild/${path}`, window.location.origin);
        const response = await fetch(url.href, {
            mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
            ...(body && { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken },
                body: JSON.stringify(body) }),
        });
        if (response.redirected || response.url !== url.href || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || ''))
            throw new Error('Unexpected lock response');
        return { ok: response.ok, data: await response.json() };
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
            } else if (data.stale === true && typeof data.token === 'string') {
                status.textContent = copy.stale;
                action = { path: 'unlock', body: { token: data.token } };
                release.textContent = copy.releaseStale;
            } else status.textContent = copy.busy;
            if (action) release.hidden = release.disabled = false;
        } catch { status.textContent = copy.inspectUnavailable; }
        finally { busy = inspect.disabled = false; }
    };
    release.onclick = async () => {
        if (busy || !action) return;
        const { path, body } = action;
        const cutover = path === 'release-cutover';
        if (!cutover && !window.confirm(copy.confirmStale)) return;
        // Consume the inspected generation before I/O. Never repeat a POST or
        // trigger an Apply. The next action needs its own fresh inspection.
        busy = inspect.disabled = true;
        clearAction();
        status.textContent = copy.releasing;
        try {
            const { ok, data } = await request(path, body);
            status.textContent = ok && data?.locked === false && (!cutover ||
                data.outcome === 'not-dispatched' && data.retryAllowed === false)
                ? (cutover ? copy.released : copy.staleReleased)
                : data?.error?.code === 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' ? copy.releaseBlocked : copy.releaseUnconfirmed;
        } catch { status.textContent = copy.releaseUnconfirmed; }
        finally { busy = inspect.disabled = false; }
    };
})();
