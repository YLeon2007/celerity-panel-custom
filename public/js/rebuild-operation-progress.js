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
    const node = (stage, showPosition = true) => {
        const { nodeName, index, count } = stage ?? {};
        const name = typeof nodeName === 'string' && nodeName.length <= 120 && /^[\p{L}\p{M}\p{N} _().-]+(?![\s\S])/u.test(nodeName) &&
            !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(nodeName) ? nodeName : '';
        const position = showPosition && (name || count > 1) && integer(index) && integer(count) && index >= 1 && index <= count
            ? words.position.replace('{index}', String(index)).replace('{count}', String(count)) : '';
        return [name, position].filter(Boolean).join(' · ');
    };
    const step = phase => label(words.stage, phase.step, words.unknownStage);
    const errorText = code => label(words.error, code, words.error.unconfirmed);
    const stageText = (current, showPosition) => current ? [step(current), node(current, showPosition)].filter(Boolean).join(' · ') : '';
    let generation = 0, lastDetail, waitingTimer, stopSetupStream;
    const nextGeneration = () => {
        stopSetupStream?.();
        stopSetupStream = undefined;
        return ++generation;
    };
    const setupLog = root.querySelector('[data-setup-live-log]');
    const setupRows = setupLog?.querySelector('ol');
    const setupEmpty = setupLog?.querySelector('[data-setup-live-empty]');
    const isoTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z(?![\s\S])/;
    const fileSizeNumber = new Intl.NumberFormat(root.lang || 'en');
    function setupLogLabel(entry) {
        const text = label(words.setupLog ?? {}, entry?.code);
        if (!text) return '';
        const bytes = entry.fileBytes;
        // The size describes the whole file, not bytes already sent.
        if (entry.code !== 'agent-transfer' || !Number.isSafeInteger(bytes) || bytes < 1 || bytes > 32 * 1024 * 1024 ||
            typeof words.setupFileSize !== 'string') return text;
        return `${text} · ${words.setupFileSize.replace('{bytes}', fileSizeNumber.format(bytes))}`;
    }
    let logScope, logKey;

    function renderSetupLog(scope, entries) {
        if (!setupRows) return;
        if (scope !== logScope) {
            logScope = scope;
            setupLog.open = false;
        }
        setupLog.hidden = !scope;
        const texts = [];
        if (scope && Array.isArray(entries)) {
            for (const entry of entries.slice(-64)) {
                const text = setupLogLabel(entry);
                if (!text || typeof entry.at !== 'string' || !isoTime.test(entry.at) || !Number.isFinite(Date.parse(entry.at))) continue;
                texts.push(`${dateFormat.format(new Date(entry.at))} · ${text}`);
            }
        }
        const key = JSON.stringify(texts);
        if (logKey === key) return;
        logKey = key;
        setupRows.replaceChildren(...texts.map(text => {
            const item = document.createElement('li');
            item.textContent = text;
            return item;
        }));
        setupRows.hidden = !texts.length;
        setupEmpty.hidden = !!texts.length;
    }

    // Both callers supply fixed panel paths built from validated identifiers.
    // The browser reconnects transient failures with Last-Event-ID. The same-ID
    // GET loop stays active independently, including after a fatal HTTP refusal.
    function setupEvents(path, receive, onClosed, onInterrupted, onOpen) {
        let source;
        try {
            const url = new URL(path, location.origin);
            if (url.origin === location.origin) source = new EventSource(url.href);
        } catch { /* Read-only polling remains active. */ }
        if (!source) return;
        const close = () => {
            source?.close();
            source = undefined;
            window.removeEventListener?.('pagehide', close);
        };
        if (onOpen) source.addEventListener('open', () => { if (source) onOpen(); });
        source.addEventListener('setup-progress', event => {
            if (!source || event.origin !== location.origin || typeof event.data !== 'string' || event.data.length > 512 * 1024) return;
            let detail;
            try { detail = JSON.parse(event.data); } catch { return; }
            receive(detail);
        });
        source?.addEventListener('error', () => {
            if (!source) return;
            onInterrupted?.();
            if (source.readyState === EventSource.CLOSED) {
                close();
                onClosed?.();
            }
        });
        if (source) window.addEventListener?.('pagehide', close, { once: true });
        return close;
    }
    const waitSteps = new Set(['servers', 'probe-endpoints', 'profiles', 'publish', 'controller', 'wait-paths', 'traffic',
        'xray-restart', 'agent-reconcile', 'verify', 'ssh-connect', 'identity', 'core-install', 'service-start', 'agent-install',
        'l2tp-packages', 'l2tp-install', 'l2tp-restart', 'l2tp-verify', 'l2tp-remove', 'l2tp-recover']);
    const statusText = status => words.status[status] ?? words.status.running;
    const format = (template, values) => template?.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? '')) ?? '';
    const setupObservation = root.querySelector('[data-setup-observation]');
    function paintSetupObservation(message = '') {
        if (setupObservation && setupObservation.textContent !== message) setupObservation.textContent = message;
    }
    const workPercent = detail => detail?.work ? detail.work.percent : detail?.total > 0 ? detail.percent : null;
    const newId = () => {
        try {
            if (typeof window.crypto?.randomUUID === 'function') return window.crypto.randomUUID();
            const bytes = window.crypto.getRandomValues(new Uint8Array(16));
            bytes[6] = bytes[6] & 15 | 64;
            bytes[8] = bytes[8] & 63 | 128;
            const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
            return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
        } catch { return null; }
    };
    const headers = id => uuid(id) ? { 'X-Rebuild-Operation-Id': id, 'X-Rebuild-Operation-Journal': '1' } : {};
    root.querySelector('button').addEventListener('click', () => journal.showModal());

    function render(status, detail, setupScope = detail?.kind === 'onboarding-wizard' ? detail.operationId : undefined) {
        root.hidden = false;
        paintSetupObservation();
        renderSetupLog(setupScope, detail?.setupLog);
        lastDetail = detail;
        clearTimeout(waitingTimer);
        root.dataset.status = status;
        root.querySelector('[data-operation-status]').textContent = [statusText(status),
            ['failed', 'unknown'].includes(status) && errorText(detail?.error)].filter(Boolean).join(' · ');
        const current = detail?.current;
        const { stepNumber, stepCount } = detail?.work ?? {};
        const ordinal = integer(stepNumber) && integer(stepCount) && stepNumber > 0 && stepNumber <= stepCount
            ? format(words.ordinal, { index: stepNumber, count: stepCount }) : '';
        root.querySelector('[data-progress-text]').textContent = status === 'waiting' ? '' : [ordinal, stageText(current, !ordinal)].filter(Boolean).join(' · ');
        const rawPercent = workPercent(detail);
        const hideBar = status === 'waiting' || status === 'refused';
        const percent = integer(rawPercent) && rawPercent <= 100 && !hideBar
            ? Math.min(status === 'succeeded' ? 100 : 99, rawPercent) : null;
        bar.hidden = hideBar;
        if (percent !== null) bar.value = percent;
        else bar.removeAttribute('value');
        root.querySelector('[data-progress-percent]').textContent = percent === null ? '' : `${percent}%`;
        const waitingLabel = root.querySelector('[data-progress-wait]');
        const since = Date.parse(detail?.work?.startedAt);
        if (waitingLabel) {
            waitingLabel.textContent = '';
            if (status === 'running' && (waitSteps.has(current?.step) || root.dataset.maintenance === '1') && Number.isFinite(since)) {
                const tick = () => {
                    const seconds = Math.max(0, Math.floor((Date.now() - since) / 1000));
                    waitingLabel.textContent = seconds >= 3 ? format(words.wait, { seconds }) : '';
                    waitingTimer = setTimeout(tick, 1000);
                };
                tick();
            }
        }
        const entries = [];
        for (const event of detail?.events ?? []) {
            if (event?.type !== undefined || typeof event?.at !== 'string' || !Number.isFinite(Date.parse(event.at))) continue;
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

    async function read(id, suffix, base = '/api/cascade/rebuild/operations') {
        if (!uuid(id)) return null;
        try {
            const url = new URL(`${base}/${id}${suffix}`, location.origin).href;
            const response = await fetch(url, { method: 'GET', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
                redirect: 'error', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(4000) });
            if (response.status !== 200 || response.url !== url || response.redirected ||
                !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) return null;
            const data = await response.json();
            return data?.operationId === id ? data : null;
        } catch (_) { return null; }
    }

    const validJournal = (p, kind) => p && (kind ? p.kind === kind : ['delete', 'apply'].includes(p.kind)) &&
        ['running', 'succeeded', 'failed', 'unknown'].includes(p.status) && integer(p.percent) && p.percent <= 100 &&
        integer(p.total) && integer(p.completed) && p.completed <= p.total && p.current && Array.isArray(p.events) && p.events.length <= 2048;

    async function readJournal(id, kind) {
        const p = await read(id, '/journal');
        return validJournal(p, kind) ? p : null;
    }

    const pause = () => new Promise(resolve => setTimeout(resolve, 750));
    // New callers keep the exact HTTP result (or exception). A journal never
    // acknowledges a failed transport or alters the caller's retry policy.
    async function observe(id, kind, send, acknowledge = () => true) {
        if (!uuid(id)) return send();
        const epoch = nextGeneration();
        let polling = true, last;
        const show = (status, detail) => { if (epoch === generation) render(status, detail); };
        show('running');
        const pending = Promise.resolve().then(send);
        const observer = (async () => {
            while (polling && epoch === generation) {
                const detail = await readJournal(id, kind);
                if (!polling || epoch !== generation) return;
                if (detail) { last = detail; show(detail.status === 'succeeded' ? 'running' : detail.status, detail); }
                await pause();
            }
        })();
        let disposition;
        try {
            const value = await pending;
            try { disposition = acknowledge(value); } catch { /* Display only. */ }
            return value;
        } finally {
            polling = false;
            void observer.catch(() => {});
            // An explicit refusal in the original response outranks advisory
            // progress. Keep the journal rows and the caller's reply unchanged.
            const display = detail => show(disposition === true ? 'succeeded' : disposition === 'refused' ? 'refused'
                : detail?.status === 'failed' ? 'failed' : 'unknown', detail);
            display(last);
            if (epoch === generation) void readJournal(id, kind).then(detail => { if (detail) display(detail); }).catch(() => {});
        }
    }

    // Reload only observes the original operation and cannot submit it.
    async function resume(id, kind) {
        if (!uuid(id)) return;
        const epoch = nextGeneration();
        const deadline = performance.now() + 15 * 60 * 1000;
        const missingDeadline = performance.now() + 15_000;
        let last;
        render('running');
        while (epoch === generation && performance.now() < deadline) {
            const detail = await readJournal(id, kind);
            if (epoch !== generation) return;
            if (detail) {
                last = detail;
                render(detail.status, detail);
                if (detail.status !== 'running') return detail;
            } else if (!last && performance.now() >= missingDeadline) break;
            await pause();
        }
        if (epoch === generation) render('unknown', last);
    }

    const setupNodeId = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);
    const setupSteps = new Set(['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'service-start', 'agent-install', 'verify', 'finish']);
    const setupStage = value => setupSteps.has(value?.step) && integer(value.index) && integer(value.count) &&
        value.index >= 1 && value.index <= value.count;
    const setupWork = value => value && (value.stepNumber === null || integer(value.stepNumber)) &&
        (value.stepCount === null || integer(value.stepCount)) &&
        (value.percent === null || integer(value.percent) && value.percent <= 100);

    const matchesSetup = (detail, id, nodeId) => detail?.operationId === id && detail.nodeId === nodeId &&
        validJournal(detail, 'node-setup') && setupStage(detail.current) && (detail.work === undefined || setupWork(detail.work)) &&
        detail.events.every(event => setupStage(event) && typeof event.at === 'string' &&
            Number.isFinite(Date.parse(event.at)) && ['started', 'succeeded', 'failed', 'unknown'].includes(event.result)) &&
        (detail.status !== 'succeeded' || detail.current.step === 'finish') &&
        (detail.status !== 'failed' || detail.error === 'refused');

    // Only the original POST or the matching GET can settle the tab fence.
    // The stream is display-only; a missing read does not erase a known stage.
    function watchSetup(id, nodeId, onTerminal, sending = () => false) {
        if (!uuid(id) || !setupNodeId(nodeId)) return;
        const epoch = nextGeneration();
        const show = (status, detail) => { if (epoch === generation) render(status, detail, id); };
        const deadline = performance.now() + 15 * 60 * 1000;
        const missingDeadline = performance.now() + 15_000;
        let done = false, seen = false, streamAvailable = false, journalAvailable = false;
        let stopStream, last, lastSeenAt, revision = 0;
        const interrupted = () => {
            if (done || epoch !== generation) return;
            clearTimeout(waitingTimer);
            const wait = root.querySelector('[data-progress-wait]');
            if (wait) wait.textContent = '';
            const when = lastSeenAt === undefined ? words.observationNotSeen
                : format(words.observationLast, { time: dateFormat.format(lastSeenAt) });
            paintSetupObservation([words.observationInterrupted, when].filter(Boolean).join(' · '));
        };
        const settle = (status, detail) => {
            if (done) return;
            done = true;
            stopStream?.();
            show(status, detail);
            onTerminal(status);
        };
        async function lookup() {
            const detail = await read(id, '/journal', `/panel/nodes/${nodeId}/setup`);
            if (matchesSetup(detail, id, nodeId)) return detail;
        }
        show('unknown');
        void (async () => {
            while (!done && performance.now() < deadline) {
                const before = revision;
                const detail = await lookup();
                if (done) return;
                journalAvailable = Boolean(detail);
                if (detail) {
                    seen = true;
                    if (detail.status === 'failed' || (detail.status === 'succeeded' && !sending())) return settle(detail.status, detail);
                    if (detail.status !== 'running') {
                        streamAvailable = false;
                        stopStream?.();
                    }
                    if (before === revision || detail.status !== 'running') {
                        lastSeenAt = Date.now();
                        last = detail;
                        show(detail.status === 'succeeded' ? 'running' : detail.status, detail);
                    }
                    // Wait for the row to exist before connecting: the stream
                    // must not hit a premature 404 while the POST is admitted.
                    if (!stopStream && detail.status === 'running' && epoch === generation) {
                        stopStream = stopSetupStream = setupEvents(`/panel/nodes/${nodeId}/setup/${id}/events`, update => {
                            if (done || epoch !== generation || update?.status !== 'running' || !matchesSetup(update, id, nodeId)) return;
                            streamAvailable = true;
                            revision++;
                            lastSeenAt = Date.now();
                            last = update;
                            show('running', update);
                        }, () => { stopStream = undefined; }, () => {
                            streamAvailable = false;
                            if (!journalAvailable) interrupted();
                        }, () => {
                            if (done || epoch !== generation) return;
                            // The scoped stream opens after authorization and may
                            // omit an unchanged snapshot. No new stage was received.
                            streamAvailable = true;
                            paintSetupObservation();
                        });
                    }
                } else {
                    // A live scoped stream still observes this operation
                    // when the independent journal read is unavailable.
                    if (!streamAvailable && before === revision && (seen || !sending())) interrupted();
                    if (!seen && performance.now() >= missingDeadline) break;
                }
                await pause();
            }
            stopStream?.();
            interrupted();
        })();
        return () => {
            if (done) return;
            settle('succeeded', { setupLog: last?.setupLog });
            void lookup().then(detail => { if (detail?.status === 'succeeded') show('succeeded', detail); });
        };
    }

    function waiting(dialog) {
        const epoch = nextGeneration();
        const previous = root.dataset.status, detail = lastDetail;
        const parent = root.parentNode, next = root.nextSibling;
        if (dialog?.open && typeof dialog.append === 'function') {
            dialog.append(root);
            root.dataset.inConfirmation = '';
        }
        render('waiting', detail);
        return () => {
            if (root.hasAttribute?.('data-in-confirmation')) {
                root.removeAttribute('data-in-confirmation');
                parent?.insertBefore(root, next);
            }
            if (epoch === generation) render(previous ?? 'succeeded', detail);
        };
    }

    const isReceipt = (data, status) => data?.status === status && Object.keys(data).length === 2;
    async function track(id, kind, send, acknowledge, { mayNotDispatch = false } = {}) {
        const epoch = nextGeneration();
        const display = (status, detail) => { if (epoch === generation) render(status, detail); };
        let last;
        display('running');
        // Exactly one invocation can send the business request. Polling and
        // later reconciliation use only GET and never invoke it again.
        const dispatch = mayNotDispatch ? Promise.resolve().then(() => ({ request: send() })) : undefined;
        const write = (dispatch ? dispatch.then(({ request }) => request) : Promise.resolve().then(send))
            .then(value => ({ value }), error => ({ error }));
        // In this opt-in lane an undefined synchronous return proves no request
        // exists. Wait for that dispatch decision before starting any journal GET.
        if (dispatch && await dispatch.then(({ request }) => request === undefined, () => false)) {
            display('refused');
            return {};
        }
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
        if (detail.status === 'not-dispatched' && detail.applyOutcome === 'not-dispatched') return 'not-dispatched';
        return resolvedApplyStatus(detail);
    }

    async function watchResolution(id, isCurrent, onStage, accepted = false) {
        const epoch = nextGeneration();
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

    function paintMaintenance(status, detail) {
        if (root.dataset.maintenance !== '1') return;
        nextGeneration();
        render(status, detail);
    }
    window.C3RebuildProgress = Object.freeze({ track, restore, resolvedApplyStatus, resolutionStatus, watchResolution, newId, headers, observe, resume, watchSetup, setupEvents, setupLogLabel, waiting, paintMaintenance });
})();
