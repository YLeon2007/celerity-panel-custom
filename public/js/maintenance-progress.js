(() => {
    'use strict';
    const shared = window.C3RebuildProgress;
    if (!shared?.paintMaintenance) return;
    const final = new Set(['succeeded', 'failed', 'rolled-back']);
    const allowed = new Set([...final, 'running', 'unknown']);
    const uuid = id => typeof id === 'string' && id.length === 36 && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id);
    const valid = detail => uuid(detail?.operationId) && allowed.has(detail.status) &&
        typeof detail.current?.step === 'string' && Array.isArray(detail.events) && detail.events.length <= 32;
    const storageKey = kind => `c3.maintenance.pending.${kind}`;
    let selected;
    const defaultUrl = kind => id => `/panel/maintenance/operations/${id}?kind=${encodeURIComponent(kind)}`;

    async function read(url, id, kind) {
        try {
            const address = new URL(url(id), location.origin);
            if (address.origin !== location.origin) return null;
            const response = await fetch(address.href, { method: 'GET', mode: 'same-origin', credentials: 'same-origin',
                cache: 'no-store', redirect: 'error', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(4000) });
            if (response.status !== 200 || response.url !== address.href || response.redirected ||
                !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) return null;
            const row = await response.json();
            return valid(row) && row.operationId === id && row.kind === kind ? row : null;
        } catch { return null; }
    }

    function create(id, kind, persist, url) {
        const key = storageKey(kind);
        let last, watching = false, settled = false, finish;
        const done = new Promise(resolve => { finish = resolve; });
        const visible = (status, row) => { if (selected === handle) shared.paintMaintenance(status, row); };
        function end(status) {
            if (settled || !allowed.has(status) || status === 'running') return;
            settled = true;
            if (persist && final.has(status)) {
                try { if (sessionStorage.getItem(key) === id) sessionStorage.removeItem(key); } catch { /* Keep outcome read-only. */ }
            }
            visible(status, last);
            finish(last?.status === status ? last : status);
        }
        function show(row) {
            if (settled || !valid(row) || row.operationId !== id || row.kind !== kind) return false;
            last = row;
            if (row.status === 'running') visible(row.status, row);
            else end(row.status);
            return true;
        }
        async function poll() {
            const limit = performance.now() + 45 * 60 * 1000;
            // A backend restart can interrupt both the document request and
            // the poll. Never forget the update ID at a transient 5xx/EOF.
            const grace = persist ? 120_000 : 15000;
            let availableUntil = performance.now() + grace;
            while (!settled && performance.now() < limit) {
                const row = await read(url, id, kind);
                if (settled) return;
                if (row && show(row)) availableUntil = performance.now() + grace;
                if (settled || performance.now() >= availableUntil) break;
                await new Promise(resolve => setTimeout(resolve, persist ? 2000 : 800));
            }
            if (!settled) end('unknown');
        }
        const handle = Object.freeze({ id, done, headers: shared.headers(id), show, end,
            watch() { if (!watching && !settled) { watching = true; void poll(); } return done; },
            stop() { if (!settled) { settled = true; finish(null); } },
        });
        selected = handle;
        visible('running');
        return handle;
    }

    function begin(kind, { persist = false, url = defaultUrl(kind) } = {}) {
        const id = shared.newId();
        if (!uuid(id)) return null;
        if (persist) {
            // Persistence precedes POST. Without it, exact reload/restart
            // continuity cannot be promised; the updater button stays fenced.
            try {
                const key = storageKey(kind);
                if (uuid(sessionStorage.getItem(key))) return null;
                sessionStorage.setItem(key, id);
                if (sessionStorage.getItem(key) !== id) return null;
            } catch { return null; }
        }
        return create(id, kind, persist, url);
    }

    function resume(kind, { url = defaultUrl(kind) } = {}) {
        let id;
        try { id = sessionStorage.getItem(storageKey(kind)); } catch { return null; }
        if (!uuid(id)) return null;
        const handle = create(id, kind, true, url);
        handle.watch();
        return handle;
    }

    window.C3Maintenance = Object.freeze({ begin, resume, paint(row) {
        if (!valid(row) || !['marzban-migration', 'onboarding-wizard'].includes(row.kind)) return;
        selected = undefined;
        shared.paintMaintenance(row.status, row);
    } });
})();
