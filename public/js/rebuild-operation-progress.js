(() => {
    'use strict';

    const root = document.getElementById('rebuildOperationProgress');
    const journal = document.getElementById('rebuildOperationJournal');
    if (!root || !journal) return;
    const words = JSON.parse(root.dataset.words);
    const rows = journal.querySelector('tbody');
    const bar = root.querySelector('progress');
    const dateFormat = new Intl.DateTimeFormat(root.lang, { dateStyle: 'short', timeStyle: 'medium' });
    const label = (dict, key, fallback = '') => typeof key === 'string' && Object.hasOwn(dict, key) ? dict[key] : fallback;
    const idPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/;
    const uuid = id => typeof id === 'string' && idPattern.test(id);
    const integer = n => Number.isSafeInteger(n) && n >= 0;
    const node = stage => {
        const { nodeName, index, count } = stage ?? {};
        const name = typeof nodeName === 'string' && nodeName.length <= 120 && /^[\p{L}\p{M}\p{N} _().-]+(?![\s\S])/u.test(nodeName) &&
            !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(nodeName) ? nodeName : '';
        const position = (name || count > 1) && integer(index) && integer(count) && index >= 1 && index <= count
            ? words.position.replace('{index}', String(index)).replace('{count}', String(count)) : '';
        return [name, position].filter(Boolean).join(' · ');
    };
    const step = phase => label(words.stage, phase.step, words.unknownStage);
    const errorText = code => label(words.error, code, words.error.unconfirmed);
    const stageText = current => current ? [step(current), node(current)].filter(Boolean).join(' · ') : '';
    let generation = 0;
    root.querySelector('button').addEventListener('click', () => journal.showModal());

    function render(status, detail) {
        root.hidden = false;
        root.dataset.status = status;
        root.querySelector('[data-operation-status]').textContent = [words.status[status],
            ['failed', 'unknown'].includes(status) && errorText(detail?.error)].filter(Boolean).join(' · ');
        const current = detail?.current;
        root.querySelector('[data-progress-text]').textContent = stageText(current);
        const hasPlan = detail?.total > 0;
        if (hasPlan) bar.value = detail.percent;
        else bar.removeAttribute('value');
        root.querySelector('[data-progress-percent]').textContent = hasPlan ? `${detail.percent}%` : '';
        const entries = [];
        for (const event of detail?.events ?? []) {
            if (typeof event?.at !== 'string' || !Number.isFinite(Date.parse(event.at))) continue;
            const row = document.createElement('tr');
            const error = event.result === 'failed' || event.result === 'unknown';
            if (error) row.dataset.error = '';
            for (const text of [dateFormat.format(new Date(event.at)), step(event), node(event),
                label(words.result, event.result, words.result.unknown), error ? errorText(event.error) : '']) {
                row.insertCell().textContent = text;
            }
            entries.push(row);
        }
        rows.replaceChildren(...entries);
        rows.closest('table').hidden = entries.length === 0;
        journal.querySelector('[data-operation-empty]').hidden = entries.length > 0;
    }

    async function read(id, suffix) {
        if (!uuid(id)) return null;
        try {
            const url = new URL(`/api/cascade/rebuild/operations/${id}${suffix}`, location.origin).href;
            const response = await fetch(url, { method: 'GET', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
                redirect: 'error', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(4000) });
            if (response.status !== 200 || response.url !== url || response.redirected ||
                !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) return null;
            const data = await response.json();
            return data?.operationId === id ? data : null;
        } catch (_) { return null; }
    }

    async function readJournal(id, kind) {
        const p = await read(id, '/journal');
        if (!p || (kind ? p.kind !== kind : !['delete', 'apply'].includes(p.kind)) || !['running', 'succeeded', 'failed', 'unknown'].includes(p.status)
            || !integer(p.percent) || p.percent > 100 || !integer(p.total) || !integer(p.completed) || p.completed > p.total
            || !p.current || !Array.isArray(p.events) || p.events.length > 2048) return null;
        return p;
    }

    const pause = () => new Promise(resolve => setTimeout(resolve, 750));
    const isReceipt = (data, status) => data?.status === status && Object.keys(data).length === 2;
    async function track(id, kind, send, acknowledge) {
        const epoch = ++generation;
        const display = (status, detail) => { if (epoch === generation) render(status, detail); };
        let last;
        display('running');
        // Exactly one invocation can send the business request. Polling and
        // later reconciliation use only GET and never invoke it again.
        const write = Promise.resolve().then(send).then(value => ({ value }), error => ({ error }));
        let polling = true;
        const observer = (async () => {
            while (polling && epoch === generation) {
                const detail = await readJournal(id, kind);
                if (!polling || epoch !== generation) return;
                if (detail) {
                    last = detail;
                    display(detail.status === 'succeeded' ? 'running' : detail.status, detail);
                }
                await pause();
            }
        })();
        try {
            const result = await write;
            const acknowledged = acknowledge(result);
            const receipt = { ...result, acknowledged };
            if (!acknowledged) {
                // Allow a disconnected/errored HTTP request to settle. For
                // Apply only the original exact status receipt can resolve it.
                const deadline = performance.now() + 4000;
                do {
                    const settled = kind === 'apply' ? await read(id, '') : await readJournal(id, kind);
                    if (kind === 'apply' ? isReceipt(settled, 'succeeded') : settled?.status === 'succeeded') {
                        polling = false;
                        last = (kind === 'delete' ? settled : await readJournal(id, kind)) ?? last;
                        display('succeeded', last);
                        return { ...receipt, recovered: true };
                    }
                    if (kind === 'apply' && isReceipt(settled, 'not-dispatched') || kind === 'delete' && settled?.status === 'failed') break;
                    await pause();
                } while (performance.now() < deadline && epoch === generation);
            }
            // A journal failure cannot veto a matching HTTP acknowledgement.
            // One final GET may observe detail published just after the reply.
            polling = false;
            last = await readJournal(id, kind) ?? last;
            display(acknowledged || (last?.status === 'failed' ? 'failed' : 'unknown'), last);
            return receipt;
        } finally {
            polling = false;
            void observer.catch(() => {});
        }
    }

    // Require the durable resolution marker. Legacy Apply journal success is advisory.
    function resolvedApplyStatus(detail) {
        if (detail?.kind !== 'apply') return;
        if (detail.status === 'succeeded' && detail.applyOutcome === 'applied') return 'succeeded';
        if (detail.status === 'failed' && detail.applyOutcome === 'not-dispatched') return 'not-dispatched';
    }

    function resolutionStatus(detail) {
        if (!['resolve', 'main-cutover'].includes(detail?.recovery) || detail.kind !== 'apply') return;
        if (detail.status === 'rolled-back' && detail.applyOutcome === 'rolled-back') return 'rolled-back';
        if (detail.recovery === 'resolve' && detail.status === 'not-dispatched' && detail.applyOutcome === 'not-dispatched') return 'not-dispatched';
        return resolvedApplyStatus(detail);
    }

    async function watchResolution(id, isCurrent, onStage, accepted = false) {
        const epoch = ++generation;
        const active = () => epoch === generation && isCurrent();
        const deadline = performance.now() + 15 * 60 * 1000;
        // Once admitted, allow a transient status request timeout and keep the last stage visible.
        const statusGrace = 15_000;
        let missingDeadline = performance.now() + (accepted ? statusGrace : 4000);
        while (active()) {
            const detail = await read(id, '');
            if (!active()) return;
            const receipt = resolutionStatus(detail);
            if (receipt) {
                render(receipt === 'not-dispatched' ? 'failed' : receipt, receipt === 'not-dispatched' ? { error: 'refused' } : undefined);
                return detail;
            }
            if (detail?.kind === 'apply' && detail.recovery === 'resolve') {
                if (detail.status === 'unknown' && detail.applyOutcome === 'unknown') {
                    render('unknown');
                    return detail;
                }
                const current = detail.current;
                if (detail.status === 'running' && typeof current?.step === 'string' && current.step.startsWith('resolve-') &&
                    Object.hasOwn(words.stage, current.step) && integer(current.index) && integer(current.count) &&
                    current.index >= 1 && current.index <= current.count && current.count <= 1000000) {
                    const safe = { step: current.step, index: current.index, count: current.count };
                    render('running', { current: safe });
                    onStage(stageText(safe));
                    missingDeadline = performance.now() + statusGrace;
                }
            }
            if (performance.now() >= Math.min(deadline, missingDeadline)) return;
            await pause();
        }
    }

    async function restore(id, kind, isCurrent, receipt) {
        const epoch = generation;
        const detail = receipt === 'rolled-back' ? null : await readJournal(id, kind);
        if (isCurrent() && epoch === generation) {
            receipt = resolvedApplyStatus(detail) ?? receipt;
            const status = receipt === 'succeeded' || detail?.kind === 'delete' && detail.status === 'succeeded' ? 'succeeded'
                : receipt === 'rolled-back' ? 'rolled-back' : receipt === 'not-dispatched' || detail?.status === 'failed' ? 'failed'
                    : detail?.status === 'running' ? 'running' : 'unknown';
            render(status, detail);
        }
        return detail;
    }

    window.C3RebuildProgress = Object.freeze({ track, restore, resolvedApplyStatus, resolutionStatus, watchResolution });
})();
