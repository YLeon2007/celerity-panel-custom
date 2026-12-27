(() => {
    'use strict';
    const root = document.getElementById('wizard-setup');
    if (!root) return;
    const { taskId, csrf } = root.dataset;
    const words = JSON.parse(root.dataset.words);
    const identity = window.C3SetupIdentity;
    const select = attr => root.querySelector(`[data-${attr}]`);
    const status = select('wizard-status'), list = select('wizard-nodes'), refresh = select('wizard-refresh');
    const nodeTemplate = select('wizard-node-template');
    const finish = select('wizard-finish'), saveOnly = select('wizard-save-only');
    const result = select('wizard-subscription'), subscription = select('subscription');
    const meter = document.getElementById('rebuildOperationProgress');
    const progressWords = JSON.parse(meter?.dataset.words ?? '{}');
    const dateFormat = new Intl.DateTimeFormat(meter?.lang || 'en', { dateStyle: 'short', timeStyle: 'medium' });
    const isoTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z(?![\s\S])/;
    const label = (dict, code) => dict && typeof code === 'string' && Object.hasOwn(dict, code) ? dict[code] : '';
    const nodeRows = new Map();
    const states = new Set(['awaiting', 'running', 'succeeded', 'failed', 'unknown']);
    const nodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
    const preEffect = new Set(['INVALID', 'NOT_FOUND', 'SESSION_REQUIRED', 'APPROVAL_REQUIRED', 'LOCK_REQUIRED',
        'LINKED', 'CLASSIC_LINKED', 'REVIEW', 'CREDENTIALS', 'STALE'].map(kind => `SETUP_IDENTITY_${kind}`));
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(taskId)) {
        status.textContent = words.unavailable;
        return;
    }
    const base = `/panel/wizard/progress/${taskId}`;
    const marker = `c3.wizard.pending:${taskId}`;
    let pending, snapshot, refusal, reading, timer, stopAt, outageAt;
    let closeEvents, streamNode, streamEpoch = 0, streamRevision = 0;
    let reachable = false, confirming = false, sending = false, paused = false, storageOkay = true, expired = false;

    // Keep only an indeterminate node receipt, never the approval, tag, or result link.
    function restoreMarker() {
        try {
            const raw = sessionStorage.getItem(marker);
            pending = raw ? JSON.parse(raw) : undefined;
            storageOkay = !raw || (nodeId(pending?.id) && typeof pending.wasFailed === 'boolean' && typeof pending.admitted === 'boolean');
            if (!storageOkay) pending = undefined;
        } catch { storageOkay = false; }
    }
    function saveMarker(next) {
        try {
            if (next) sessionStorage.setItem(marker, JSON.stringify(next));
            else sessionStorage.removeItem(marker);
            pending = next;
            return true;
        } catch { storageOkay = false; return false; }
    }
    restoreMarker();

    async function wire(path, options) {
        const url = new URL(path, location.origin).href;
        const response = await fetch(url, { credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
            redirect: 'error', ...options, headers: { Accept: 'application/json', ...options.headers } });
        if (response.url !== url || response.redirected ||
            !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) return {};
        return { status: response.status, data: await response.json() };
    }

    function valid(data) {
        return data?.taskId === taskId && states.has(data.state) && Array.isArray(data.nodes) &&
            data.nodes.length > 0 && data.nodes.length <= 2 &&
            data.nodes.every(node => nodeId(node?.id) && ['xray', 'hysteria'].includes(node.type) && states.has(node.state)) &&
            new Set(data.nodes.map(node => node.id)).size === data.nodes.length;
    }

    const scopedProgress = row => row?.kind === 'onboarding-wizard' && row.operationId === taskId &&
        typeof row.current?.step === 'string' && Array.isArray(row.events) && row.events.length <= 32;

    function disconnectEvents() {
        streamEpoch++;
        closeEvents?.();
        closeEvents = undefined;
    }

    function connectEvents() {
        if (closeEvents || paused) return;
        const epoch = ++streamEpoch;
        closeEvents = window.C3RebuildProgress?.setupEvents?.(`${base}/events`, progress => {
            // Setup actions, terminal status, navigation and the subscription
            // are driven exclusively by the scoped status GET and explicit clicks.
            if (paused || epoch !== streamEpoch || !scopedProgress(progress) || progress.status !== 'running') return;
            streamRevision++;
            window.C3Maintenance?.paint(progress);
            const update = progress.setupNode;
            const member = nodeId(update?.id) && snapshot?.nodes.find(node => node.id === update.id);
            if (!member || member.state === 'succeeded' || (member.state !== 'running' && pending?.id !== member.id)) return;
            streamNode = update;
            const row = nodeRows.get(member.id);
            if (row) renderNodeProgress(row, member);
        }, () => {
            if (epoch !== streamEpoch) return;
            streamEpoch++;
            closeEvents = undefined;
        });
    }

    function nextNode() {
        if (!identity || !csrf || !reachable || !storageOkay || pending || sending || snapshot?.state !== 'awaiting') return;
        const next = snapshot.nodes.find(node => node.state !== 'succeeded');
        if (next && ['awaiting', 'failed'].includes(next.state) &&
            !snapshot.nodes.some(node => ['running', 'unknown'].includes(node.state))) return next;
    }

    const nodeName = node => typeof node.name === 'string' && node.name.length <= 160 && node.name.trim() ? node.name : words.node;
    function append(parent, tag, text) {
        const element = document.createElement(tag);
        element.textContent = text;
        parent.appendChild(element);
        return element;
    }

    const setText = (element, text) => { if (element.textContent !== text) element.textContent = text; };

    function renderNodeProgress(row, node) {
        const live = streamNode?.id === node.id && (node.state === 'running' || pending?.id === node.id) ? streamNode : null;
        const { step, index, count } = live?.setupStage ?? (node.state === 'running' ? node.setupStage ?? {} : {});
        const phase = label(progressWords.stage, step);
        const ordinal = phase && Number.isSafeInteger(index) && Number.isSafeInteger(count) && index > 0 && index <= count
            ? progressWords.ordinal?.replace('{index}', String(index)).replace('{count}', String(count)) : '';
        const stage = row.querySelector('[data-wizard-node-stage]');
        stage.hidden = !phase;
        setText(stage, [ordinal, phase].filter(Boolean).join(' · '));

        const log = live?.setupLog ?? node.setupLog;
        const lines = (Array.isArray(log) ? log.slice(-64) : []).flatMap(entry => {
            const text = window.C3RebuildProgress?.setupLogLabel?.(entry) ?? label(progressWords.setupLog, entry?.code);
            if (!text || typeof entry.at !== 'string' || !isoTime.test(entry.at)) return [];
            const at = new Date(entry.at);
            return Number.isFinite(+at) && at.toISOString() === entry.at ? [`${dateFormat.format(at)} · ${text}`] : [];
        });
        const items = row.querySelector('ol');
        const key = JSON.stringify(lines);
        if (items.dataset.rendered === key) return;
        items.dataset.rendered = key;
        const scroll = items.scrollTop;
        items.replaceChildren(...lines.map(text => {
            const item = document.createElement('li');
            item.textContent = text;
            return item;
        }));
        items.hidden = !lines.length;
        items.scrollTop = scroll;
        row.querySelector('[data-wizard-node-log-empty]').hidden = !!lines.length;
    }

    function clearLink() {
        result.hidden = true;
        subscription.removeAttribute('href');
        subscription.textContent = '';
    }
    function render() {
        const view = snapshot?.state;
        const next = nextNode();
        const finishReason = view === 'failed' ? label(words.finishReasons, snapshot.finishCode) : '';
        const notice = !storageOkay || (pending && expired) ? words.unconfirmed :
            !reachable ? words.unavailable : (pending && view === 'awaiting' ? words.running : (finishReason || words[view]));
        if (status.textContent !== notice) status.textContent = notice;
        refresh.hidden = !(expired || !reachable || !storageOkay || view === 'unknown');
        refresh.disabled = Boolean(reading || confirming);
        finish.hidden = !(reachable && view === 'failed' && snapshot.finishRetryAllowed === true && csrf);
        finish.disabled = sending;
        saveOnly.hidden = !(reachable && view === 'awaiting' && !pending && !confirming && !sending && csrf &&
            snapshot.nodes.every(node => ['awaiting', 'failed'].includes(node.state)));
        select('wizard-fallback').hidden = !refusal && !expired && reachable &&
            storageOkay && !['failed', 'unknown'].includes(view) && !snapshot?.nodes.some(node => node.state === 'failed');
        const allDone = reachable && view === 'succeeded' && snapshot.nodes.every(node => node.state === 'succeeded');
        select('wizard-finished').hidden = !allDone;
        clearLink();
        if (allDone && typeof snapshot.subscription?.url === 'string') {
            try {
                const raw = snapshot.subscription.url;
                // Allow an absolute HTTP(S) URL (including a separately configured subscription host)
                // or a panel-relative path. Never interpret the data as HTML or activate other schemes.
                if (!/^(https?:\/\/|\/(?![\/\\]))/i.test(raw) || /[\s\p{Cc}\p{Cf}\\]/u.test(raw)) throw new Error();
                const address = new URL(raw, location.origin);
                if (!['http:', 'https:'].includes(address.protocol) || address.username || address.password) throw new Error();
                subscription.textContent = raw;
                subscription.href = address.href;
                result.hidden = false;
            } catch { /* No unsafe or malformed result link. */ }
        }
        const nodes = snapshot?.nodes ?? [];
        // Keep the native disclosure and its focus/scroll position while the
        // same task is polled; a fresh document reads history with GET again.
        const rendered = [...nodeRows.keys()];
        if (rendered.length !== nodes.length || nodes.some((node, i) => node.id !== rendered[i])) {
            nodeRows.clear();
            list.replaceChildren(...nodes.map(node => {
                const row = nodeTemplate.content.firstElementChild.cloneNode(true);
                row.dataset.nodeId = node.id;
                nodeRows.set(node.id, row);
                return row;
            }));
        }
        for (const node of nodes) {
            const row = nodeRows.get(node.id);
            row.dataset.state = node.state;
            setText(row.querySelector('[data-wizard-node-name]'), `${nodeName(node)} · ${node.type === 'xray' ? 'Xray' : 'Hysteria 2'}`);
            setText(row.querySelector('[data-wizard-node-state]'), words[node.state]);
            const failure = node.id === refusal?.id ? refusal.reason : node.state === 'failed' || node.state === 'unknown'
                ? (identity?.reason(node.code, node) ?? words[node.state]) : null;
            const error = row.querySelector('[data-wizard-node-error]');
            error.hidden = !failure;
            setText(error, failure ?? '');
            renderNodeProgress(row, node);
            const existing = row.querySelector('[data-wizard-start]');
            if (node.id === next?.id) {
                if (!existing) {
                    const button = append(row, 'button', words.start);
                    button.type = 'button';
                    button.className = 'btn btn-primary';
                    button.dataset.wizardStart = '';
                    button.addEventListener('click', () => {
                        const current = nextNode();
                        if (current?.id === node.id) void start(current);
                    });
                }
            } else existing?.remove();
        }
    }

    async function observe() {
        if (reading || paused) return;
        const request = new AbortController();
        reading = request;
        const markAtRead = pending;
        const streamAtRead = streamRevision;
        let response;
        try {
            response = await wire(`${base}/status`, { method: 'GET',
                signal: AbortSignal.any([request.signal, AbortSignal.timeout(4000)]) });
        } catch { /* Transport failure does not settle the action. */ }
        if (reading !== request) return;
        reading = undefined;
        const now = performance.now();
        reachable = response?.status === 200 && valid(response.data);
        if (reachable) {
            snapshot = response.data;
            outageAt = null;
            const settled = ['succeeded', 'failed', 'unknown'].includes(snapshot.state);
            if (settled) disconnectEvents();
            if (streamNode && (settled || streamAtRead === streamRevision ||
                !snapshot.nodes.some(node => node.id === streamNode.id && (node.state === 'running' || pending?.id === node.id)))) {
                streamNode = undefined;
            }
            const progress = snapshot.progress;
            if (scopedProgress(progress) && (snapshot.state !== 'running' || progress.status !== 'running' || streamAtRead === streamRevision)) {
                const verified = snapshot.state === 'succeeded' && snapshot.nodes.every(node => node.state === 'succeeded');
                window.C3Maintenance?.paint(progress.status === 'succeeded' && !verified ? { ...progress, status: 'running' } : progress);
            }
            if (pending && pending === markAtRead) {
                const row = snapshot.nodes.find(node => node.id === pending.id);
                if (['succeeded', 'failed', 'unknown'].includes(snapshot.state) || row?.state === 'succeeded' || row?.state === 'unknown' ||
                    (row?.state === 'failed' && (!pending.wasFailed || pending.admitted))) saveMarker(undefined);
                else if (!pending.admitted && row?.state === 'running') saveMarker({ ...pending, admitted: true });
            }
            if (snapshot.state !== 'awaiting') refusal = undefined;
        } else {
            outageAt ??= now;
        }
        const needsPoll = !reachable || snapshot.state === 'running' || Boolean(pending);
        expired = needsPoll && (now >= stopAt || (outageAt != null && now - outageAt >= 20000));
        render();
        if (needsPoll && !expired) {
            if (reachable && (snapshot.state === 'running' || (snapshot.state === 'awaiting' && pending))) connectEvents();
            timer = setTimeout(() => void observe(), 1500);
        } else disconnectEvents();
    }

    function watch() {
        clearTimeout(timer);
        disconnectEvents();
        stopAt = performance.now() + 45 * 60_000;
        outageAt = null;
        expired = false;
        if (pending || sending || snapshot?.state === 'running') connectEvents();
        void observe();
    }

    async function start(node) {
        if (confirming || nextNode()?.id !== node.id) return;
        confirming = true;
        refresh.disabled = true;
        saveOnly.hidden = true;
        let approval;
        try { approval = await identity.confirm(node.id, { taskId, type: node.type, name: nodeName(node) }); }
        finally { confirming = false; refresh.disabled = false; }
        if (!approval || paused || nextNode()?.id !== node.id) { if (!paused) render(); return; }
        if (!saveMarker({ id: node.id, wasFailed: node.state === 'failed', admitted: false })) { render(); return; }
        sending = true;
        refusal = undefined;
        render();
        try {
            const request = wire(`${base}/nodes/${node.id}/setup`, { method: 'POST',
                headers: { 'X-CSRF-Token': csrf, 'If-Match': approval.cardTag, 'Content-Type': 'application/json' },
                body: JSON.stringify(approval.identity ? { identity: approval.identity } : {}), signal: AbortSignal.timeout(12000) });
            approval = undefined;
            watch();
            const response = await request;
            if (response.status === 202 && response.data?.taskId === taskId && pending?.id === node.id) {
                if (!pending.admitted) saveMarker({ ...pending, admitted: true });
            } else if ([400, 403, 404, 409, 412].includes(response.status)) {
                const code = response.data?.code ?? response.data?.error?.code;
                if (preEffect.has(code)) {
                    refusal = { id: node.id, reason: identity.reason(code, response.data) ?? words.failed };
                    saveMarker(undefined);
                }
            }
        } catch { /* Lost acknowledgement: only status readback may settle the marker. */ }
        finally {
            sending = false;
            if (!paused) { render(); if (!reading && !expired) { clearTimeout(timer); void observe(); } }
        }
    }

    // This endpoint can only finish starter access on verified installations.
    // It never calls Setup and only an explicit click can send it.
    finish.addEventListener('click', async () => {
        if (finish.hidden || sending || paused) return;
        sending = true;
        render();
        try {
            const request = wire(`${base}/finish`, { method: 'POST', headers: {
                'X-CSRF-Token': csrf, 'Content-Type': 'application/json',
            }, body: '{}', signal: AbortSignal.timeout(12000) });
            watch();
            await request;
        } catch { /* Only the status endpoint can confirm completion. */ }
        finally {
            sending = false;
            if (!paused) {
                // Re-read after the finish response. A GET started before
                // it cannot confirm a persisted refusal or accepted retry.
                reading?.abort();
                reading = undefined;
                watch();
            }
        }
    });
    refresh.addEventListener('click', () => { if (!confirming) watch(); });
    window.addEventListener('pagehide', () => {
        paused = true;
        clearTimeout(timer);
        disconnectEvents();
        reading?.abort();
        reading = undefined;
        snapshot = undefined;
        streamNode = undefined;
        clearLink();
    });
    window.addEventListener('pageshow', event => {
        if (!event.persisted) return;
        paused = false;
        reachable = false;
        refusal = undefined;
        restoreMarker();
        render();
        watch();
    });
    watch();
})();
