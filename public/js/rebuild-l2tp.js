(() => {
    'use strict';

    const overviewUrl = '/panel/l2tp';
    const observation = 'x-rebuild-l2tp-observation';
    const interval = 2000, observationLimit = 300_000;
    const requestOptions = { mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error' };
    let reading, readVersion = 0, active = true;
    window.addEventListener('pagehide', () => { active = false; cancelRead(); });

    function cancelRead() {
        readVersion++;
        reading?.abort();
    }

    function nonce() {
        try { return Array.from(window.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join(''); }
        catch { return null; } // Without a nonce, a lost response cannot be attributed.
    }

    async function request(url, body, headers, signal) {
        const response = await fetch(url, { ...requestOptions, method: 'POST', headers, body, signal });
        let bodyUnavailable = false;
        const data = await response.json().catch(error => {
            bodyUnavailable = error?.name === 'TypeError' || error?.name === 'AbortError';
            return null;
        });
        return { response, data, bodyUnavailable };
    }

    const unknownOutcome = data => data?.outcome === 'unknown' || data?.error?.outcome === 'unknown';
    const noRetry = data => unknownOutcome(data) || data?.retryAllowed === false || data?.error?.retryAllowed === false;
    const ambiguous = (response, data) => response.status === 408 || response.status >= 500 || unknownOutcome(data);
    const makeDeadline = duration => {
        const monotonic = performance.now() + duration, wall = Date.now() + duration;
        return () => Math.min(monotonic - performance.now(), wall - Date.now());
    };

    async function readOverview(csrf, token, remaining) {
        if (!active || remaining() <= 0) return null;
        cancelRead();
        const version = readVersion;
        const read = new AbortController();
        reading = read;
        const timer = setTimeout(() => read.abort(), Math.min(remaining(), interval));
        const canceled = new Promise(resolve => read.signal.addEventListener('abort', () => resolve(null), { once: true }));
        const current = () => active && version === readVersion && !read.signal.aborted && remaining() > 0;
        try {
            const fetchView = async () => {
                const response = await fetch(overviewUrl, { ...requestOptions, method: 'GET', signal: read.signal,
                    headers: { Accept: 'text/html', ...(token && { [observation]: token }) } });
                if (!current() || response.status !== 200 || response.redirected
                    || response.url !== new URL(overviewUrl, location.origin).href
                    || !/^text\/html(?:;|$)/i.test(response.headers.get('content-type') || '')
                    || !/(?:^|,)\s*no-store\s*(?:,|$)/i.test(response.headers.get('cache-control') || '')) return null;
                // Keep the full page inert: never insert layout, scripts, or a login page.
                const template = document.createElement('template');
                template.innerHTML = await response.text();
                if (!current()) return null;
                const root = template.content.querySelector('#rebuild-l2tp');
                const view = root?.querySelector('[data-l2tp-view]');
                if (!view || !csrf || root.dataset.csrf !== csrf) return null;
                const echo = token && response.headers.get(observation);
                return { view, current, outcome: echo?.startsWith(`${token}:`) ? echo.slice(token.length + 1) : null };
            };
            const result = await Promise.race([fetchView(), canceled]);
            return current() ? result : null;
        } catch { return null; }
        finally {
            clearTimeout(timer);
            if (reading === read) reading = null;
        }
    }

    async function pollOverview(csrf, token, accept, onTick) {
        const remaining = makeDeadline(observationLimit);
        onTick?.(remaining());
        let next = observationLimit - interval;
        while (active && next > 0 && remaining() > 0) {
            await new Promise(resolve => setTimeout(resolve, Math.max(0, remaining() - next)));
            if (!active || remaining() <= 0) break;
            onTick?.(remaining());
            const snapshot = await readOverview(csrf, token, remaining);
            if (snapshot?.current() && accept(snapshot) && remaining() > 0) return true;
            do next -= interval; while (next > remaining());
        }
        if (active && remaining() > 0) await new Promise(resolve => setTimeout(resolve, remaining()));
        return false;
    }

    const operationKinds = Object.freeze({ install: 'l2tp-install', remove: 'l2tp-remove', cancel: 'l2tp-cancel',
        recover: 'l2tp-recover', create: 'l2tp-accounts', disable: 'l2tp-accounts', delete: 'l2tp-accounts',
        exit: 'l2tp-accounts', reconcile: 'l2tp-accounts', probe: 'l2tp-admission', verify: 'l2tp-admission',
        confirm: 'l2tp-admission', revoke: 'l2tp-admission' });
    const operationKey = scope => `c3:rebuild:l2tp:${scope}`;
    const journalId = id => typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/.test(id);
    function pendingId(scope) {
        try { const id = window.sessionStorage.getItem(operationKey(scope)); return journalId(id) ? id : null; }
        catch { return null; }
    }
    function forgetOperation(scope, id = pendingId(scope)) {
        if (!id || pendingId(scope) !== id) return;
        try { window.sessionStorage.removeItem(operationKey(scope)); } catch { /* Advisory. */ }
    }
    function knownRefusal(response, data, extra = []) {
        if (!response || response.ok || unknownOutcome(data)) return;
        const error = data?.error;
        if (error?.outcome === 'rolled_back') return 'rolled-back';
        if (error?.outcome === 'refused' || extra.includes(error?.code)
            || ([400, 403, 429].includes(response.status) && data && (typeof error?.code === 'string'
                || typeof data.code === 'string' || response.status === 429))) return 'failed';
    }
    const installRefused = (response, data) => response.status >= 400 && response.status < 500
        && !ambiguous(response, data) && data?.error?.outcome === 'refused' && typeof data.error.code === 'string';
    const mainMarkConflict = (response, data) => response.status === 409 && data?.outcome === undefined
        && data?.error?.code === 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
    const installMainMarkRefused = (response, data) => mainMarkConflict(response, data)
        && data.error.outcome === 'refused' && !noRetry(data);
    const installMainMarkUnknown = (response, data) => mainMarkConflict(response, data)
        && data.error.outcome === 'unknown' && data.error.retryAllowed === false;
    const recoveryMainMarkRefused = (response, data) => mainMarkConflict(response, data)
        && data.error.outcome === undefined && data.error.retryAllowed === false;
    function sendObserved(scope, send, acknowledge) {
        const progress = window.C3RebuildProgress;
        if (!progress?.observe || !progress.newId || !progress.headers) return send({});
        let id, headers;
        try {
            id = progress.newId();
            if (journalId(id)) headers = progress.headers(id);
        } catch { /* Journal unavailable. */ }
        if (!headers) return send({});
        try {
            // Probe/verify challenges cannot be recovered from the journal.
            if (scope !== 'probe' && scope !== 'verify') window.sessionStorage.setItem(operationKey(scope), id);
        } catch { /* Advisory. */ }
        return progress.observe(id, operationKinds[scope], () => send(headers), result => {
            const disposition = acknowledge(result);
            if (disposition) forgetOperation(scope, id);
            if (disposition === 'refused' || (scope === 'install' && installRefused(result.response, result.data))) return 'refused';
            return disposition === 'succeeded';
        });
    }
    function resumeOperations(scopes, onSettled) {
        const progress = window.C3RebuildProgress;
        if (!progress?.resume) {
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', () => resumeOperations(scopes, onSettled), { once: true });
            }
            return;
        }
        for (const scope of scopes) {
            const id = pendingId(scope), kind = operationKinds[scope];
            if (!id) continue;
            // Reload observes the original UUID only. No payload, ticket, CSRF
            // token, target or authentication material is restored from storage.
            void Promise.resolve().then(() => progress.resume(id, kind)).then(detail => {
                if (!active || pendingId(scope) !== id || detail?.operationId !== id || detail.kind !== kind
                    || !['succeeded', 'failed'].includes(detail.status)) return;
                forgetOperation(scope, id);
                onSettled?.();
            }).catch(() => {});
        }
    }

    const page = document.getElementById('rebuild-l2tp');
    if (!page) {
        const form = document.querySelector?.('[data-l2tp-remove]');
        if (form) bindRemove(form);
        resumeOperations(['remove', 'cancel']);
        return;
    }
    const words = JSON.parse(page.dataset.messages);
    const installChecks = JSON.parse(page.dataset.installChecks || '{}');
    const admissionWords = JSON.parse(page.dataset.admissionMessages || '{}');
    const windowWords = JSON.parse(page.dataset.oneWindowMessages || '{}');

    function post(url, body, signal, token, csrf = page.dataset.csrf, journalHeaders) {
        return request(url, JSON.stringify(body), { 'Content-Type': 'application/json', 'x-csrf-token': csrf,
            ...(token && { [observation]: token }), ...journalHeaders }, signal);
    }

    function postObserved(scope, url, body, token, csrf, acknowledge) {
        return sendObserved(scope, headers => post(url, body, undefined, token, csrf, headers), acknowledge);
    }

    function bindRemove(form, embedded) {
        const words = JSON.parse(form.dataset.messages);
        const status = form.querySelector('[data-remove-status]');
        const refresh = form.querySelector('[data-remove-refresh]');
        let submitted = false;
        embedded?.dialog.addEventListener('cancel', event => {
            event.preventDefault();
            if (!submitted) embedded.close();
        });
        form.addEventListener('submit', async event => {
            if (submitted || !active || (embedded && (!embedded.dialog.open || !form.isConnected))) {
                event.preventDefault(); return;
            }
            if (event.submitter?.value !== 'confirm') {
                if (event.submitter?.value === 'cancel' && window.C3RebuildProgress?.observe) {
                    event.preventDefault();
                    if (pendingId('cancel')) { status.textContent = words.uncertain; return; }
                    submitted = true;
                    for (const button of form.querySelectorAll('button')) button.disabled = true;
                    status.textContent = words.working;
                    const csrf = form.elements.namedItem('_csrf').value;
                    const body = new URLSearchParams({ decision: 'cancel', ticket: form.elements.namedItem('ticket').value });
                    const destination = new URL('/panel/nodes', location.origin).href;
                    const canceled = response => response.ok && response.redirected && response.url === destination;
                    try {
                        const { response } = await sendObserved('cancel', async headers => {
                            const response = await fetch(`${form.action}/cancel`, {
                                ...requestOptions, redirect: 'follow', method: 'POST', body,
                                headers: { Accept: 'application/json', 'x-csrf-token': csrf, ...headers },
                            });
                            const data = !response.ok && !response.redirected ? await response.json().catch(() => null) : null;
                            return { response, data };
                        }, ({ response, data }) => canceled(response) ? 'succeeded' : knownRefusal(response, data,
                            ['REBUILD_L2TP_REMOVE_CONFIRMATION_REQUIRED']));
                        if (canceled(response)) {
                            if (embedded) embedded.close();
                            else location.assign('/panel/nodes');
                            return;
                        }
                    } catch { /* Do not submit the ticket again. */ }
                    if (active) {
                        if (embedded) embedded.close(words.uncertain, true);
                        else { status.textContent = words.uncertain; refresh.hidden = false; }
                    }
                } else if (embedded) {
                    event.preventDefault();
                    if (event.submitter?.value === 'cancel') embedded.close();
                }
                return; // Without the shared UI, preserve the native standalone Cancel.
            }
            event.preventDefault();
            if (pendingId('remove')) { status.textContent = words.uncertain; return; }
            submitted = true;
            const csrf = form.elements.namedItem('_csrf').value;
            const body = new URLSearchParams({ decision: 'confirm', ticket: form.elements.namedItem('ticket').value });
            const token = nonce();
            for (const button of form.querySelectorAll('button')) button.disabled = true;
            status.textContent = words.working;
            let result;
            const removed = ({ response, data }) => response?.ok && !noRetry(data) && !ambiguous(response, data)
                && data?.executionMode === 'rebuild' && data.status === 'not_installed' && data.nodeId === form.dataset.nodeId;
            try {
                result = await sendObserved('remove', headers => request(form.action, body, {
                    Accept: 'application/json', 'x-csrf-token': csrf, ...(token && { [observation]: token }), ...headers,
                }), result => {
                    if (result.data?.error?.outcome === 'removed' && !unknownOutcome(result.data)) forgetOperation('remove');
                    return removed(result) ? 'succeeded' : knownRefusal(result.response, result.data,
                        ['REBUILD_L2TP_REMOVE_CONFIRMATION_REQUIRED', 'REBUILD_L2TP_REMOVE_PREVIEW_CHANGED']);
                });
            } catch { /* no reply */ }
            if (!active) return;
            const { response, data } = result ?? {};
            if (removed({ response, data })) {
                if (embedded) {
                    const refreshed = await refreshAcknowledged(csrf);
                    if (active) embedded.close('', !refreshed);
                } else location.assign(overviewUrl);
                return;
            }
            let message = 'requestFailed';
            if (!response || response.ok || ambiguous(response, data) || (noRetry(data) && !data?.error?.code)) {
                status.textContent = words.uncertain;
                if (await pollOverview(csrf, token, snapshot => snapshot.outcome === 'removed' && (!embedded || applyOverview(snapshot)))) {
                    forgetOperation('remove');
                    if (active) {
                        if (embedded) embedded.close();
                        else location.assign(overviewUrl);
                    }
                    return;
                }
                message = 'observationTimeout';
            } else if (response.status === 429) message = 'rateLimited';
            else if (response.status === 409 && data?.error?.code === 'REBUILD_L2TP_IDENTITY_CHANGED'
                && data.error.outcome === 'refused' && !noRetry(data) && /^[a-f0-9]{24}$/.test(form.dataset.nodeId)) {
                const id = form.dataset.nodeId;
                location.assign(`${overviewUrl}?identityChanged=${id}#relay-${id}`);
                return;
            }
            else if (data?.error?.outcome === 'removed') message = 'removeCleanupFailed';
            else if (response.status === 409 && data?.error?.code === 'REBUILD_ACCOUNT_EXIT_ASSIGNED') message = 'accountExitAssigned';
            else if (data?.error?.code === 'REBUILD_L2TP_RUNTIME_FOREIGN_CHANGE') message = 'runtimeForeignChange';
            else if (data?.error?.code === 'REBUILD_L2TP_HOST_NOT_READY' && data.error.check === 'NETWORK_OBSERVATION_REQUIRED') {
                message = 'runtimeNetworkNotReady';
            }
            if (active) {
                if (embedded) embedded.close(words[message], true);
                else {
                    status.textContent = words[message];
                    refresh.hidden = false;
                }
            }
        });
    }

    function removeDialog(preview, nodeId, csrf, name) {
        const source = preview.querySelector('form[data-l2tp-remove]');
        const action = `/panel/rebuild/relays/${nodeId}/l2tp/remove`;
        const ticket = source?.querySelector('input[name="ticket"]')?.value;
        if (!source || source.dataset.nodeId !== nodeId || source.getAttribute('action') !== action || source.method !== 'post'
            || source.querySelector('input[name="_csrf"]')?.value !== csrf || !hex(ticket, 64)) return null;
        const title = preview.querySelector('summary')?.textContent;
        const summary = preview.querySelector(':scope > p')?.textContent;
        const warning = source.querySelector(':scope > p:not([data-remove-status])')?.textContent;
        const cancel = source.querySelector('button[value="cancel"]')?.textContent;
        const confirm = source.querySelector('button[value="confirm"]')?.textContent;
        if (!title || !summary || !warning || !cancel || !confirm) return null;

        // Project only the dedicated preview's text and ticket. Never adopt any
        // live markup, edit fields, submit overrides, or scripts from the node card.
        const element = (tag, text = '') => Object.assign(document.createElement(tag), { textContent: text });
        const dialog = element('dialog');
        dialog.className = 'card';
        const heading = element('h2', `${title} — ${name}`);
        heading.id = 'rebuild-l2tp-remove-title';
        dialog.setAttribute('aria-labelledby', heading.id);
        const form = element('form');
        form.method = 'post';
        form.action = action;
        Object.assign(form.dataset, { l2tpRemove: '', nodeId, messages: source.dataset.messages });
        for (const [name, value] of [['_csrf', csrf], ['ticket', ticket]]) {
            form.append(Object.assign(element('input'), { type: 'hidden', name, value }));
        }
        const cancelButton = Object.assign(element('button', cancel), { value: 'cancel', className: 'btn', autofocus: true });
        const confirmButton = Object.assign(element('button', confirm), { value: 'confirm', className: 'btn btn-danger' });
        const status = element('p');
        status.dataset.removeStatus = '';
        status.setAttribute('role', 'status');
        form.append(element('p', warning), cancelButton, ' ', confirmButton, status);
        const content = element('div');
        content.className = 'card-body';
        content.append(heading, element('p', summary), form);
        dialog.append(content);
        return { dialog, form };
    }

    function followRemoveLink(event) {
        const link = event.currentTarget;
        if (!isCurrent(link) || busy || flow || requireRefresh || windowPointer) { event.preventDefault(); return; }
        if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        const row = link.closest('tr');
        const nodeId = row?.id.slice('relay-'.length);
        const path = `/panel/nodes/${nodeId}`;
        if (!hex(nodeId, 24) || row.id !== `relay-${nodeId}` || link.getAttribute('href') !== `${path}#rebuild-l2tp-remove`) return;
        event.preventDefault();
        void openRemove(link, nodeId, path, row.querySelector('th')?.textContent || nodeId);
    }

    async function openRemove(link, nodeId, path, name) {
        lockForAction();
        status.textContent = words.working;
        const csrf = page.dataset.csrf;
        let modal, failure = words.requestFailed;
        try {
            const response = await fetch(path, { ...requestOptions, method: 'GET', signal: AbortSignal.timeout(30_000),
                headers: { Accept: 'text/html' } });
            if (response.status === 429) failure = words.rateLimited;
            if (response.status === 200 && !response.redirected && response.url === new URL(path, location.origin).href
                && /^text\/html(?:;|$)/i.test(response.headers.get('content-type') || '')
                && /(?:^|,)\s*no-store\s*(?:,|$)/i.test(response.headers.get('cache-control') || '')) {
                const template = document.createElement('template');
                template.innerHTML = await response.text();
                const preview = template.content.querySelector('#rebuild-l2tp-remove');
                if (preview && csrf && isCurrent(link)) modal = removeDialog(preview, nodeId, csrf, name);
            }
            if (modal) {
                const { dialog, form } = modal;
                bindRemove(form, { dialog, close(message = '', locked = false) {
                    dialog.close();
                    dialog.remove();
                    busy = false;
                    requireRefresh = locked;
                    status.textContent = message || (locked ? words.refreshFailed : '');
                    updateMutations();
                    if (locked) refresh.focus();
                    else if (isCurrent(link)) link.focus();
                    else page.querySelector(`#relay-${nodeId} [data-install-url]`)?.focus();
                } });
                page.append(dialog);
                dialog.showModal();
                status.textContent = '';
                return;
            }
        } catch { modal?.dialog.remove(); }
        if (!isCurrent(link)) return;
        // Blocked/redirected previews keep the dedicated page as an explicit
        // fallback for its diagnostics. Don't automatically repeat its GET.
        const fallback = document.createElement('a');
        fallback.href = link.href;
        fallback.textContent = link.textContent;
        status.replaceChildren(`${failure} `, fallback);
        busy = false;
        updateMutations();
        fallback.focus();
    }

    function bindSecret(widget) {
        const value = widget.querySelector('[data-secret-value]');
        const eye = widget.querySelector('[data-show-secret]');
        const copy = widget.querySelector('[data-copy-secret]');
        const status = widget.querySelector('[role="status"]');
        const icon = eye.querySelector('i');
        let pending = null;

        function update() {
            const expanded = !value.hidden;
            const label = expanded || pending ? eye.dataset.hideLabel : eye.dataset.showLabel;
            eye.setAttribute('aria-label', label);
            eye.setAttribute('aria-expanded', String(expanded));
            eye.title = label;
            icon.className = expanded || pending ? 'ti ti-eye-off' : 'ti ti-eye';
            copy.disabled = Boolean(pending);
        }

        function hide() {
            const request = pending;
            pending = null;
            request?.abort();
            value.hidden = true;
            value.textContent = '';
            status.textContent = '';
            update();
        }

        async function reveal(request) {
            const { login, secretUrl } = widget.dataset;
            const { response, data } = await post(secretUrl, login === undefined ? {} : { login }, request.signal);
            // Abort is best-effort. Never publish a response from a request that has been hidden or superseded.
            if (request !== pending || !response.ok || typeof data?.secret !== 'string' || !data.secret) throw new Error();
            return data.secret;
        }

        async function useSecret(show) {
            if (!active || busy || requireRefresh || windowPointer || flow || !isCurrent(widget)) return;
            const clipboard = navigator.clipboard;
            const visible = !value.hidden;
            if (!show && (visible ? typeof clipboard?.writeText !== 'function'
                : typeof clipboard?.write !== 'function' || typeof window.ClipboardItem !== 'function')) {
                status.textContent = words.copyFailed;
                return;
            }
            const request = new AbortController();
            pending = request;
            status.textContent = words.working;
            update();
            let errorKey = show ? 'revealFailed' : 'copyFailed';
            try {
                if (show) {
                    const secret = await reveal(request);
                    if (request !== pending) return;
                    value.textContent = secret;
                    value.hidden = false;
                } else if (visible) {
                    await clipboard.writeText(value.textContent);
                } else {
                    // Start the clipboard write during the click (before fetch resolves) for browsers
                    // that require transient user activation. The secret never enters the DOM.
                    const blob = reveal(request).then(secret => {
                        if (request !== pending) throw new Error();
                        return new Blob([secret], { type: 'text/plain' });
                    }).catch(error => {
                        errorKey = 'revealFailed';
                        throw error;
                    });
                    const writing = (async () => clipboard.write([new window.ClipboardItem({ 'text/plain': blob })]))();
                    await Promise.all([blob, writing]);
                }
                if (request === pending) status.textContent = show ? '' : words.copied;
            } catch {
                if (request === pending) status.textContent = words[errorKey];
            } finally {
                if (request === pending) {
                    pending = null;
                    request.abort();
                    update();
                }
            }
        }

        eye.addEventListener('click', () => {
            if (pending || !value.hidden) hide();
            else void useSecret(true);
        });
        copy.addEventListener('click', () => { if (!pending) void useSecret(false); });
        update();
        return hide;
    }

    let hideSecrets = [], form, installs, installRecoveries, accountButtons, admissionButtons, removeLinks, recover, mutations, relayControls;
    const clearSecrets = () => hideSecrets.forEach(hide => hide());
    window.addEventListener('pagehide', clearSecrets);

    const status = page.querySelector('[data-action-status]');
    const refresh = page.querySelector('[data-refresh]');
    const review = page.querySelector('[data-review]');
    const dialog = page.querySelector('[data-admission-dialog]');
    const expected = { install: 'installed', create: 'created', disable: 'disabled', delete: 'deleted', exit: 'saved' };
    const installOutcomes = new Map([
        ['refused', 'installRefused'], ['busy', 'installBusy'], ['rolled_back', 'installRolledBack'],
        ['unknown', 'uncertain'], ['installed', 'installCleanupFailed'],
    ]);
    let busy = false, requireRefresh = false;
    let identityReview = false, reviewId = null, flow = null;
    const hex = (value, n) => typeof value === 'string' && value.length === n && /^[a-f0-9]+$/.test(value);
    const windowKey = operationKey('install-window');
    const windowStages = new Set(['probe', 'verify', 'confirm', 'install']);
    const refusedWindowStages = { 'confirm-invalid': 'confirm', 'install-refused': 'install' };
    const invalidPointer = Symbol('invalid L2TP operation pointer');
    function readWindowPointer() {
        let raw;
        try { raw = window.sessionStorage?.getItem(windowKey); } catch { return null; }
        if (raw == null) return null;
        try {
            const pointer = JSON.parse(raw);
            if (Object.keys(pointer).length === 3 && typeof pointer.stage === 'string'
                && (windowStages.has(pointer.stage) || Object.hasOwn(refusedWindowStages, pointer.stage))
                && journalId(pointer.id) && hex(pointer.nodeId, 24)) return pointer;
        } catch { /* A malformed marker cannot authorize a fresh dispatch. */ }
        return invalidPointer;
    }

    let windowPointer = readWindowPointer();
    const samePointer = (a, b) => journalId(a?.id) && a.id === b?.id && a.stage === b.stage && a.nodeId === b.nodeId;
    // This is only the exact session-bound receipt lookup key, not permission to write.
    // Reuse the UUID bits so no challenge, ticket, identity or proof is persisted.
    const windowNonce = ({ id }) => id.replaceAll('-', '');

    function forgetWindowPointer(pointer) {
        if (!samePointer(pointer, windowPointer)) return;
        try {
            if (!samePointer(pointer, readWindowPointer())) return;
            window.sessionStorage.removeItem(windowKey);
            windowPointer = readWindowPointer();
        } catch { /* Leave the tab fenced if the marker cannot be cleared. */ }
    }

    function storeWindowPointer(pointer) {
        try {
            window.sessionStorage.setItem(windowKey, JSON.stringify(pointer));
            windowPointer = readWindowPointer();
            return samePointer(pointer, windowPointer);
        } catch { return false; }
    }

    function markWindowRefusal(pointer, stage) {
        if (samePointer(pointer, readWindowPointer())) storeWindowPointer({ ...pointer, stage });
    }

    async function sendWindowStage(current, stage, url, body, acknowledged) {
        const progress = window.C3RebuildProgress;
        const id = progress?.newId?.();
        if (!progress?.observe || !journalId(id) || !current.csrf) return null;
        const headers = progress.headers?.(id);
        if (headers?.['X-Rebuild-Operation-Id'] !== id || headers['X-Rebuild-Operation-Journal'] !== '1') return null;
        const prior = readWindowPointer();
        if (prior === invalidPointer || (prior && !samePointer(prior, windowPointer)) || (windowPointer && !prior)) return null;
        const pointer = { stage, id, nodeId: current.nodeId };
        if (!storeWindowPointer(pointer)) return null;
        // In particular Install replaces the Confirm marker before even invoking
        // fetch, so reload must never claim non-dispatch once Install is armed.
        const continuation = stage === 'confirm' ? { 'x-rebuild-l2tp-install-continuation': '1' } : {};
        const token = stage === 'confirm' || stage === 'install' ? windowNonce(pointer) : null;
        try {
            const result = await progress.observe(id, operationKinds[stage], () => {
                if (!active || current !== flow || !dialog.open || !samePointer(pointer, readWindowPointer())) throw new Error();
                return post(url, body, undefined, token, current.csrf, { ...headers, ...continuation });
            }, ({ response, data }) => {
                if (stage === 'install' && installRefused(response, data)) return 'refused';
                return response.ok && !ambiguous(response, data) && !noRetry(data) && acknowledged(data);
            });
            return { ...result, pointer };
        } catch { return {}; } // Lost reply, not a retry signal.
    }
    const relayResults = new Map();
    function drawRelayResult(nodeId) {
        const row = page.querySelector(`#relay-${nodeId}`);
        const label = row?.querySelector('[data-relay-action-status]');
        const timer = row?.querySelector('[data-relay-action-timer]');
        if (!label || !timer) return;
        const { text = '', clock = '' } = relayResults.get(nodeId) ?? {};
        if (label.textContent !== text) label.textContent = text;
        label.hidden = !text;
        timer.textContent = clock;
        timer.hidden = !clock;
    }

    function setActionStatus(text, nodeId, clock = '') {
        if (status.textContent !== text) status.textContent = text;
        if (!hex(nodeId, 24)) return;
        relayResults.set(nodeId, { text, clock });
        drawRelayResult(nodeId);
    }

    const effectErrors = new Map([
        ['REBUILD_L2TP_IDENTITY_CHANGED', 'identityChanged'], ['REBUILD_L2TP_GRANT_CONFLICT', 'grantConflict'],
        ['REBUILD_L2TP_GRANT_CHANGED', 'grantConflict'],
        ...['UNAVAILABLE', 'INVALID', 'ENV_INVALID', 'REGISTRY_INVALID', 'PERSISTENCE_UNAVAILABLE']
            .map(suffix => [`REBUILD_L2TP_GRANT_${suffix}`, 'grantUnavailable']),
    ]);
    const admissionErrors = new Map([...effectErrors,
        ['REBUILD_L2TP_ADMISSION_CHALLENGE_INVALID', 'challengeInvalid'],
        ['REBUILD_L2TP_GRANT_LEGACY_SINGLETON_IN_USE', 'legacySingletonInUse'],
        ['REBUILD_L2TP_INSTALL_DISABLED', 'blocked'], ['REBUILD_L2TP_ACCOUNTS_BLOCKED', 'blocked'],
        ['REBUILD_BUSY', 'blocked'], ['REBUILD_LOCK_LOST', 'blocked'],
    ]);
    const accountBlocks = new Map([
        ['REBUILD_L2TP_ACCOUNTS_BLOCKED', 'accountReconcileRequired'],
        ['REBUILD_L2TP_ACCOUNTS_MANUAL_BLOCK', 'reconcileManualBlock'],
        ['REBUILD_L2TP_ACCOUNTS_PRE_EFFECT_BLOCKED', 'accountPreEffectBlocked'],
    ]);
    const isCurrent = element => active && page.contains(element);
    const topologyBlocked = error => error?.code === 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED' && error.check === 'REBUILD_LINKS_NOT_APPLIED';
    const installMapGuide = error => topologyBlocked(error) ||
        (error?.code === 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED' && error.check === 'KCP_LISTENER_UNSUPPORTED');
    const linkPreviewControl = '[data-l2tp-link-preview]';

    function clearLinkPreview(button) {
        if (!button) return;
        button.hidden = true;
        button.onclick = null;
    }

    function offerLinkPreview(container, response, data, nodeId, csrf, stillSelected) {
        const button = container?.querySelector(linkPreviewControl);
        const open = window.C3RebuildPreview?.openIncidentLinkPreview;
        const { linkId, outcome } = data?.error ?? {};
        const current = () => isCurrent(button) && page.dataset.csrf === csrf && stillSelected();
        if (!button || !csrf || !hex(nodeId, 24) || !hex(linkId, 24) || typeof open !== 'function' ||
            response.status !== 409 || outcome !== 'refused' || noRetry(data) || !topologyBlocked(data.error) || !current()) return;
        button.hidden = false;
        button.onclick = async () => {
            if (busy || requireRefresh || windowPointer) return;
            clearLinkPreview(button);
            if (!current()) return;
            busy = true;
            updateMutations();
            try { await open({ nodeId, linkId, csrf, current, installRefusal: true }); }
            finally { busy = false; updateMutations(); }
        };
    }

    function conflictNote(conflict) {
        const { field, sources } = conflict ?? {};
        const labels = admissionWords.conflictFields;
        const fieldNote = typeof field === 'string' && labels && Object.hasOwn(labels, field)
            ? ` ${admissionWords.conflictField.replace('{field}', labels[field])}` : '';
        const sourceNote = Array.isArray(sources) && sources.length >= 1 && sources.length <= 2
            && sources.every(source => source === 'env' || source === 'db')
            ? ` ${admissionWords.conflictSources.replace('{sources}', sources.map(source => source.toUpperCase()).join(', '))}` : '';
        return fieldNote + sourceNote;
    }
    const canReview = button => identityReview && reviewId !== null && button.dataset.admissionAction === 'reconfirm'
        && button.dataset.nodeId === reviewId;

    function updateRelayControls() {
        for (const { wrapper, control, reason } of relayControls) {
            const blocked = control.disabled || control.getAttribute('aria-disabled') === 'true';
            if (blocked) wrapper.tabIndex = 0;
            else wrapper.removeAttribute('tabindex');
            reason.hidden = (!requireRefresh && !windowPointer) || !active || busy;
            if (!reason.hidden) reason.textContent = words.refreshRequired;
        }
    }

    function updateMutations() {
        const locked = !active || busy || !!flow || requireRefresh || !!windowPointer;
        updateCensusControls(locked);
        for (const button of mutations) button.disabled = locked;
        for (const button of admissionButtons) button.disabled = !active || busy || !!flow || !!windowPointer || (requireRefresh && !canReview(button));
        for (const link of removeLinks) link.setAttribute('aria-disabled', String(locked));
        updateRelayControls();
        refresh.hidden = (!requireRefresh && !windowPointer) || busy;
        if (review) {
            review.hidden = !identityReview;
            review.href = reviewId === null ? '#rebuild-l2tp-relays' : `#relay-${reviewId}`;
        }
    }

    function markIdentityReview(nodeId) {
        requireRefresh = true;
        identityReview = true;
        reviewId = hex(nodeId, 24) ? nodeId : null;
        clearSecrets();
        const row = reviewId && document.getElementById(`relay-${reviewId}`);
        return row?.querySelector('[data-env-grant]') ? ` ${admissionWords.envReadOnly}` : '';
    }

    function applyOverview({ view, current }) {
        if (!current()) return false;
        const previous = page.querySelector('[data-l2tp-view]');
        if (!previous) return false;
        clearSecrets();
        cancelCensus();
        previous.replaceWith(view);
        bindView();
        for (const nodeId of relayResults.keys()) drawRelayResult(nodeId);
        return true;
    }

    async function refreshAcknowledged(csrf) {
        const snapshot = await readOverview(csrf, null, makeDeadline(interval));
        return (snapshot && applyOverview(snapshot)) || pollOverview(csrf, null, applyOverview);
    }

    async function finishAcknowledged(csrf, message, keepLocked = false, nodeId) {
        setActionStatus(message, nodeId);
        // Keep the old controls locked until a newer, validated response has
        // replaced the view. A reload is only the fallback if readback fails.
        requireRefresh = true;
        identityReview = false;
        updateMutations();
        const refreshed = await refreshAcknowledged(csrf);
        if (!active) return;
        requireRefresh = !refreshed || keepLocked;
        if (!refreshed) setActionStatus(`${message} ${words.refreshFailed}`, nodeId);
        updateMutations();
    }

    async function reconcileUnknown(csrf, token, accepted, nodeId) {
        requireRefresh = true;
        identityReview = false;
        updateMutations();
        let outcome;
        const confirmed = await pollOverview(csrf, token, snapshot => {
            if (applyOverview(snapshot) && accepted.includes(snapshot.outcome)) {
                outcome = snapshot.outcome;
                return true;
            }
            return false;
        }, hex(nodeId, 24) ? remaining => {
            const seconds = Math.max(0, Math.ceil(remaining / 1000));
            setActionStatus(words.checkingResult, nodeId, `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`);
        } : undefined);
        if (!confirmed) return null;
        requireRefresh = false;
        return outcome;
    }

    function lockForAction() {
        busy = true;
        for (const button of page.querySelectorAll(linkPreviewControl)) clearLinkPreview(button);
        for (const link of page.querySelectorAll('[data-l2tp-link-map]')) link.hidden = true;
        clearSecrets();
        updateMutations();
    }

    function installProgress(nodeId, csrf, consented) {
        const initial = hex(nodeId, 24) && page.querySelector(`[data-install-progress][data-progress-node="${nodeId}"]`);
        if (initial) initial.hidden = false;
        const progress = new AbortController();
        window.addEventListener('pagehide', () => progress.abort(), { once: true, signal: progress.signal });
        try {
            const stop = window.rebuildL2tpInstallProgress?.start(page, nodeId, consented);
            if (stop) progress.signal.addEventListener('abort', stop, { once: true });
        } catch { /* Progress is observational only. */ }
        // Item 2 can observe the outstanding synchronous POST without access
        // to its write or receipt nonce. Superseded reads cannot replace newer DOM.
        window.dispatchEvent(new CustomEvent('rebuild-l2tp:install-start', { detail: {
            nodeId, signal: progress.signal,
            async refresh() {
                if (progress.signal.aborted) return false;
                const snapshot = await readOverview(csrf, null, makeDeadline(interval));
                return !!snapshot && !progress.signal.aborted && applyOverview(snapshot);
            },
        } }));
        return () => {
            progress.abort();
            if (initial) initial.hidden = true;
            cancelRead();
        };
    }

    let openAdmission, openWindowInstall, resumeWindowInstall;

    if (dialog) {
        const field = name => dialog.querySelector(`[data-admission-${name}]`);
        const approvals = dialog.querySelectorAll('[data-admission-approve]');
        const cancel = field('cancel'), notice = field('status');
        const consoleCheck = field('console'), copyStatus = field('copy-status');
        const fields = ['name', 'endpoint', 'login', 'key-type', 'key', 'machine'];
        const hostKeyTypes = new Set(['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa', 'ssh-dss']);
        const installMeter = field('install-progress'), manualInstall = field('manual-install'), checkResult = field('check-result');
        const windowPercent = { probe: 0, verify: 25, confirm: 50, granted: 75, install: 75, cleanup: 75, finished: 100 };

        function showWindowStage(stage) {
            field('install-phase').textContent = windowWords[stage];
            const percent = windowPercent[stage];
            installMeter.querySelector('progress').value = percent;
            field('install-percent').textContent = `${percent}%`;
        }

        function draw(step, data) {
            flow.step = step;
            for (const item of dialog.querySelectorAll('[data-admission-step]')) {
                item.hidden = item.dataset.admissionStep !== step || (flow.oneWindow && step === 'confirm');
            }
            field('identity').hidden = !data;
            field('machine-row').hidden = step !== 'confirm';
            field('install-consequences').hidden = !flow.oneWindow || step !== 'confirm';
            field('install-effects').hidden = !flow.oneWindow || step !== 'confirm';
            consoleCheck.hidden = !data;
            copyStatus.textContent = '';
            if (data) {
                const host = data.host.includes(':') && !data.host.startsWith('[') ? `[${data.host}]` : data.host;
                field('endpoint').textContent = `${host}:${data.port}`;
                field('login').textContent = data.username;
                field('key-type').textContent = data.sshHostKeyType;
                field('key').textContent = data.sshHostKeySha256;
                field('machine').textContent = step === 'confirm' ? data.machineId : '';
            }
            for (const button of approvals) {
                button.hidden = button.dataset.admissionApprove !== step;
                if (button.dataset.admissionApprove === 'confirm' && button.dataset.standaloneLabel) {
                    button.textContent = flow.oneWindow ? windowWords.grantAndInstall : button.dataset.standaloneLabel;
                }
            }
        }

        function dismiss() {
            const oneWindow = flow?.oneWindow;
            flow = null;
            for (const name of fields) field(name).textContent = '';
            notice.textContent = '';
            copyStatus.textContent = '';
            consoleCheck.hidden = true;
            clearLinkPreview(dialog.querySelector(linkPreviewControl));
            if (oneWindow) {
                installMeter.hidden = manualInstall.hidden = checkResult.hidden = true;
                field('install-guide').hidden = field('install-ppp').hidden = true;
                const title = field('title');
                title.textContent = title.dataset.standaloneTitle;
            }
            if (dialog.open) dialog.close();
            updateMutations();
        }

        function matchesReceipt(current, action, data) {
            if (data?.nodeId !== current.nodeId) return false;
            if (action === 'revoke') return true;
            if (typeof data.host !== 'string' || !data.host || typeof data.username !== 'string' || !data.username
                || !Number.isInteger(data.port) || !hex(data.sshHostKeySha256, 64)) return false;
            if (action !== 'probe' && (!hex(data.machineId, 32) || ['host', 'port', 'username', 'sshHostKeySha256']
                .some(key => data[key] !== current.identity?.[key]))) return false;
            if (action === 'confirm') return data.machineId === current.identity.machineId;
            if (!hostKeyTypes.has(data.sshHostKeyType) || (action === 'verify' && data.sshHostKeyType !== current.identity?.sshHostKeyType)) return false;
            return hex(data.challenge, 64) && data.challenge !== current.identity?.challenge;
        }

        const continuationReceipt = (current, data) => matchesReceipt(current, 'confirm', data)
            && ['nodeId', 'host', 'port', 'username', 'sshHostKeySha256', 'machineId', 'continuationTicket']
                .every(key => Object.hasOwn(data, key)) && Object.keys(data).length === 7 && hex(data.continuationTicket, 64);
        const alive = current => active && flow === current && dialog.open;
        const stockInstall = current => page.querySelector(`#relay-${current.nodeId} [data-install-url]`);
        const canManuallyInstall = current => {
            const button = stockInstall(current);
            return button?.dataset.nodeId === current.nodeId && button.dataset.installUrl === current.installUrl;
        };
        const windowNotice = (current, message) => {
            notice.textContent = message;
            setActionStatus(message, current.nodeId);
        };
        function showInstalled(current) {
            showWindowStage('finished');
            field('install-ppp').hidden = false;
            windowNotice(current, words.installed);
        }

        async function readWindowResult(current) {
            const pointer = windowPointer;
            if (!alive(current) || !pointer?.id || current.checking || !samePointer(pointer, readWindowPointer())) return;
            current.checking = true;
            checkResult.disabled = true;
            const stage = refusedWindowStages[pointer.stage] ?? pointer.stage;
            const kind = operationKinds[stage];
            let journalRead;
            if (current.observing !== pointer.id) {
                current.observing = pointer.id;
                // Journal success is advisory; only the exact operation nonce
                // can acknowledge a Grant or Install whose HTTP reply was lost.
                journalRead = window.C3RebuildProgress?.resume?.(pointer.id, kind)?.catch(() => {});
            }
            try {
                if (stage !== 'confirm' && stage !== 'install') return; // No lost one-use challenge can be restored.
                if (pointer.stage === 'confirm') {
                    current.manual = null;
                    manualInstall.hidden = true;
                    field('install-effects').hidden = true;
                    windowNotice(current, words.uncertain);
                }
                const reply = await readOverview(current.csrf, windowNonce(pointer), makeDeadline(interval));
                if (!alive(current) || !samePointer(pointer, readWindowPointer()) || !reply?.current()) return;
                if (pointer.stage === 'confirm' && !current.rejectManual && reply.outcome === 'granted' && applyOverview(reply)) {
                    current.manual = pointer;
                    showWindowStage('granted');
                    windowNotice(current, windowWords.grantNotStarted);
                    checkResult.hidden = true;
                    manualInstall.hidden = !canManuallyInstall(current);
                    field('install-effects').hidden = manualInstall.hidden;
                } else if (pointer.stage === 'install' && reply.outcome === 'installed' && applyOverview(reply)) {
                    forgetWindowPointer(pointer);
                    checkResult.hidden = true;
                    showInstalled(current);
                }
            } finally {
                current.checking = false;
                checkResult.disabled = false;
                updateMutations();
                if (pointer.stage === 'confirm' || pointer.stage === 'install') void journalRead?.then(detail => {
                    if (alive(current) && samePointer(pointer, windowPointer) && !current.manual && !checkResult.hidden
                        && detail?.operationId === pointer.id && detail.kind === kind && detail.status === 'succeeded') {
                        // A late terminal journal can prompt one new read, never a write.
                        void readWindowResult(current);
                    }
                });
            }
        }

        function suspendWindow(current, message) {
            current.identity = current.manual = null;
            manualInstall.hidden = true;
            draw(null, null);
            windowNotice(current, message);
            checkResult.hidden = !windowPointer?.id;
            if (windowPointer?.id) void readWindowResult(current);
        }

        async function settleWindow(current, message, installed, pointer) {
            forgetWindowPointer(pointer);
            requireRefresh = true;
            checkResult.hidden = true;
            if (installed) showInstalled(current);
            else windowNotice(current, message);
            // Stale row controls are never used as a fallback for the spent
            // continuation. A fresh overview can expose a new explicit action.
            const reply = await readOverview(current.csrf, null, makeDeadline(interval));
            if (!alive(current)) return;
            requireRefresh = !reply || !applyOverview(reply);
        }

        async function installFromWindow(current, body) {
            const installed = data => data?.executionMode === 'rebuild' && data.status === 'installed'
                && data.nodeId === current.nodeId && !data.error;
            showWindowStage('install');
            windowNotice(current, words.working);
            while (alive(current)) {
                const result = await sendWindowStage(current, 'install', current.installUrl, body, installed);
                if (!alive(current)) return;
                if (!result?.response) return suspendWindow(current, result ? words.uncertain : windowWords.trackingUnavailable);
                const { response, data, pointer } = result;
                if (response.ok && !ambiguous(response, data) && !noRetry(data) && installed(data)) {
                    return settleWindow(current, words.installed, true, pointer);
                }
                if (installMainMarkRefused(response, data)) {
                    return settleWindow(current, words.mainDriftMarkRefused, false, pointer);
                }
                if (installMainMarkUnknown(response, data)) {
                    return suspendWindow(current, `${words.uncertain} ${words.mainDriftMarkRefused}`);
                }
                const { code, check, outcome } = data?.error ?? {};
                if (response.status === 409 && !unknownOutcome(data) && outcome === 'refused' && code === continuationInvalid) {
                    // Do not enable stock Install even if an unrelated grant is now visible.
                    markWindowRefusal(pointer, 'install-refused');
                    return suspendWindow(current, windowWords.continuationInvalid);
                }
                if (response.status === 409 && !unknownOutcome(data) && outcome === 'installed' && code === 'REBUILD_L2TP_INSTALLED_CLEANUP_FAILED') {
                    field('install-ppp').hidden = false;
                    return suspendWindow(current, words.installCleanupFailed);
                }
                const challenge = response.status === 409 && !noRetry(data) && cleanupChallenge(data?.error);
                const modal = challenge && page.querySelector('[data-foreign-cleanup-dialog]');
                if (modal && (!body.foreignCleanup || challenge.token !== body.foreignCleanup.token)) {
                    showWindowStage('cleanup');
                    windowNotice(current, words.installAwaitingCleanup);
                    const choice = await askForeignCleanup(modal, field('name').textContent, challenge);
                    if (!alive(current)) return;
                    if (!choice) return settleWindow(current, words.installCanceled, false, pointer);
                    // The server has spent the continuation. Foreign cleanup is
                    // a new explicitly approved request with its own scoped token.
                    body = { foreignCleanup: { token: challenge.token, fixXrayUnitMode: choice.fixXrayUnitMode } };
                    showWindowStage('install');
                    windowNotice(current, words.working);
                    continue;
                }
                if (response.status === 409 && !noRetry(data) && ['refused', 'busy', 'rolled_back'].includes(outcome)) {
                    const reason = installCheckNote(code, check);
                    field('install-guide').hidden = !installMapGuide(data.error);
                    const label = code === 'REBUILD_L2TP_IDENTITY_CHANGED' && outcome === 'refused'
                        ? admissionWords.identityChanged : words[installOutcomes.get(outcome)];
                    await settleWindow(current, label + reason, false, pointer);
                    if (!requireRefresh) offerLinkPreview(dialog, response, data, current.nodeId, current.csrf, () => alive(current));
                    return;
                }
                if (!ambiguous(response, data) && !noRetry(data) && knownRefusal(response, data)) {
                    return settleWindow(current, words[response.status === 429 ? 'rateLimited' : 'requestFailed'], false, pointer);
                }
                return suspendWindow(current, words.uncertain);
            }
        }

        async function runWindowAction(current, action) {
            if (!alive(current) || busy || current.checking) return;
            lockForAction();
            cancel.disabled = true;
            manualInstall.hidden = checkResult.hidden = true;
            for (const button of approvals) button.disabled = true;
            try {
                if (action === 'install') {
                    current.manual = null;
                    return await installFromWindow(current, {});
                }
                showWindowStage(action);
                notice.textContent = words.working;
                const body = action === 'probe' ? {} : { challenge: current.identity.challenge };
                const matches = data => action === 'confirm' ? continuationReceipt(current, data) : matchesReceipt(current, action, data);
                const result = await sendWindowStage(current, action, `${current.url}/${action}`, body, matches);
                const { response, data, pointer, bodyUnavailable } = result ?? {};
                const accepted = response?.ok && !ambiguous(response, data) && !noRetry(data) && matches(data);
                if (active && action === 'confirm' && response?.ok && !bodyUnavailable && !accepted) {
                    // Record an invalid receipt even if the original dialog has
                    // closed. Its exact marker must not offer stock Install later.
                    current.rejectManual = true;
                    markWindowRefusal(pointer, 'confirm-invalid');
                }
                if (!alive(current)) return;
                if (!response) return suspendWindow(current, result ? words.uncertain : windowWords.trackingUnavailable);
                if (accepted) {
                    if (action === 'confirm') {
                        // A valid reply is usable only in this live dialog. A GET
                        // can never recover a ticket or trigger this transition.
                        current.identity = null;
                        draw(null, null);
                        return await installFromWindow(current, { continuationTicket: data.continuationTicket });
                    }
                    forgetWindowPointer(pointer);
                    current.identity = data;
                    const next = action === 'probe' ? 'verify' : 'confirm';
                    draw(next, data);
                    showWindowStage(next);
                    notice.textContent = '';
                    return;
                }
                const code = data?.error?.code, key = admissionErrors.get(code);
                if (!ambiguous(response, data) && !noRetry(data) && (knownRefusal(response, data) || (response.status === 409 && key))) {
                    current.identity = null;
                    draw(null, null);
                    let message = admissionWords[key] ?? words[response.status === 429 ? 'rateLimited' : 'requestFailed'];
                    if (code === 'REBUILD_L2TP_GRANT_CONFLICT') message += conflictNote(data.error.conflict);
                    return await settleWindow(current, message, false, pointer);
                }
                suspendWindow(current, words.uncertain);
            } catch {
                if (alive(current)) suspendWindow(current, words.uncertain);
            } finally {
                busy = false;
                cancel.disabled = false;
                for (const button of approvals) button.disabled = false;
                updateMutations();
            }
        }

        function showInstallWindow(nodeId, nodeName) {
            const base = `/panel/rebuild/relays/${nodeId}/l2tp`;
            flow = { oneWindow: true, nodeId, url: `${base}/admission`, installUrl: `${base}/install`, csrf: page.dataset.csrf };
            field('title').textContent = windowWords.label;
            field('name').textContent = nodeName || nodeId;
            installMeter.hidden = false;
            draw(null, null);
            dialog.showModal();
            updateMutations();
            return flow;
        }

        openWindowInstall = button => {
            if (!isCurrent(button) || button.disabled || busy || flow || requireRefresh || windowPointer) return;
            const { nodeId, nodeName, admissionUrl, installWithAdmission } = button.dataset;
            const base = `/panel/rebuild/relays/${nodeId}/l2tp`;
            if (!hex(nodeId, 24) || admissionUrl !== `${base}/admission` || installWithAdmission !== `${base}/install`
                || [...windowStages].some(stage => pendingId(stage))) return;
            void runWindowAction(showInstallWindow(nodeId, nodeName), 'probe');
        };

        resumeWindowInstall = () => {
            if (windowPointer === invalidPointer) return setActionStatus(words.uncertain);
            if (!windowPointer || flow || busy || !active) return;
            const { nodeId, stage } = windowPointer;
            const current = showInstallWindow(nodeId, page.querySelector(`#relay-${nodeId} th[scope="row"]`)?.textContent);
            showWindowStage(refusedWindowStages[stage] ?? stage);
            suspendWindow(current, stage === 'install-refused' ? windowWords.continuationInvalid : words.uncertain);
        };

        async function advance(action) {
            const current = flow;
            if (!active || !current || busy) return;
            if (pendingId(action)) { notice.textContent = words.uncertain; return; }
            lockForAction();
            cancel.disabled = true;
            for (const button of approvals) button.disabled = true;
            notice.textContent = words.working;
            const mutating = action === 'confirm' || action === 'revoke';
            const success = action === 'confirm' ? 'granted' : 'revoked';
            const token = mutating ? nonce() : null;
            let errorText = mutating ? words.uncertain : admissionWords.checkUnavailable, stale = mutating, unknown = true;
            try {
                const body = action === 'verify' || action === 'confirm' ? { challenge: current.identity.challenge } : {};
                const { response, data } = await postObserved(action, `${current.url}/${action}`, body, token, current.csrf, result =>
                    result.response.ok && !noRetry(result.data) && matchesReceipt(current, action, result.data) ? 'succeeded'
                        : knownRefusal(result.response, result.data, ['REBUILD_L2TP_ADMISSION_CHALLENGE_INVALID']));
                if (!active || current !== flow) return;
                const blocked = noRetry(data);
                unknown = ambiguous(response, data) || response.ok;
                if (response.ok && !ambiguous(response, data) && !blocked && matchesReceipt(current, action, data)) {
                    unknown = false;
                    if (mutating) {
                        dismiss();
                        await finishAcknowledged(current.csrf, admissionWords[success], false, current.nodeId);
                    } else {
                        if (!await refreshAcknowledged(current.csrf)) {
                            if (!active) return;
                            current.identity = null;
                            requireRefresh = true;
                            identityReview = false;
                            draw(null, null);
                            notice.textContent = words.refreshFailed;
                            setActionStatus(words.refreshFailed, current.nodeId);
                            return;
                        }
                        if (!active || flow !== current) return;
                        current.identity = data;
                        draw(action === 'probe' ? 'verify' : 'confirm', data);
                        notice.textContent = '';
                    }
                    return;
                }
                if (response.ok && blocked) {
                    errorText = words.uncertain;
                    stale = true;
                } else if (!response.ok) {
                    const code = data?.error?.code, key = admissionErrors.get(code);
                    const reviewable = key === 'identityChanged' && response.status === 409 && data.error.outcome === 'refused';
                    stale = blocked || (key === 'identityChanged' && !reviewable) || code === 'REBUILD_L2TP_ACCOUNTS_BLOCKED'
                        || code === 'REBUILD_LOCK_LOST' || (mutating && (response.status >= 500 || response.status === 408));
                    if (unknownOutcome(data) || (key === 'identityChanged' && stale)) errorText = words.uncertain;
                    else if (response.status === 429) errorText = words.rateLimited;
                    else if (key) {
                        errorText = admissionWords[key];
                        if (code === 'REBUILD_L2TP_GRANT_CONFLICT') errorText += conflictNote(data.error.conflict);
                        if (reviewable) {
                            errorText += markIdentityReview(current.nodeId);
                            setActionStatus(errorText, current.nodeId);
                        }
                        if (key === 'grantUnavailable') stale = true;
                    }
                }
            } catch { /* Do not retry an ambiguous response or reuse its challenge. */ }
            finally {
                // GET cannot restore a lost approval challenge or reviewed identity.
                if (active && flow === current && unknown) {
                    current.identity = null;
                    draw(null, null);
                    notice.textContent = errorText;
                    setActionStatus(errorText, current.nodeId);
                    const outcome = await reconcileUnknown(current.csrf, token, mutating ? [success] : [], current.nodeId);
                    if (active && outcome) {
                        forgetOperation(action);
                        dismiss();
                        setActionStatus(admissionWords[outcome], current.nodeId);
                    } else if (active) {
                        stale = true;
                        errorText = words.observationTimeout;
                    }
                }
                busy = false;
                cancel.disabled = false;
                for (const button of approvals) button.disabled = false;
                updateMutations();
            }
            if (!active || flow !== current) return;
            current.identity = null;
            draw(null, null);
            notice.textContent = errorText;
            setActionStatus(errorText, current.nodeId);
            if (stale) {
                requireRefresh = true;
                identityReview = false;
                clearSecrets();
                updateMutations();
            }
        }

        openAdmission = button => {
            if (!isCurrent(button) || busy || flow || windowPointer || (requireRefresh && !canReview(button))) return;
            const { admissionAction, admissionUrl, nodeId, nodeName } = button.dataset;
            if (hex(nodeId, 24)) {
                relayResults.delete(nodeId);
                drawRelayResult(nodeId);
            }
            flow = { nodeId, url: admissionUrl, csrf: page.dataset.csrf, step: null, identity: null };
            field('name').textContent = nodeName;
            draw(admissionAction === 'revoke' ? 'revoke' : null, null);
            dialog.showModal();
            updateMutations();
            if (admissionAction !== 'revoke') void advance('probe');
        };
        for (const button of approvals) button.addEventListener('click', event => {
            if (event.detail > 1 || button.dataset.admissionApprove !== flow?.step) return;
            if (flow.oneWindow) void runWindowAction(flow, flow.step);
            else void advance(flow.step);
        });
        if (windowWords.label) {
            manualInstall.addEventListener('click', () => {
                if (manualInstall.hidden || !flow?.manual || !samePointer(flow.manual, readWindowPointer()) || !canManuallyInstall(flow)) return;
                void runWindowAction(flow, 'install');
            });
            checkResult.addEventListener('click', () => {
                if (!busy && flow?.oneWindow && !checkResult.hidden) void readWindowResult(flow);
            });
            dialog.addEventListener('close', () => { if (!dialog.open && flow?.oneWindow) dismiss(); });
        }
        field('copy-command').addEventListener('click', async () => {
            const identity = flow?.identity;
            if (!identity || consoleCheck.hidden) return;
            let message = words.copied;
            try { await navigator.clipboard.writeText(field('command').textContent); }
            catch { message = words.copyFailed; }
            if (flow?.identity === identity) copyStatus.textContent = message;
        });
        cancel.addEventListener('click', () => { if (!busy) dismiss(); });
        dialog.addEventListener('cancel', event => { event.preventDefault(); if (!busy) dismiss(); });
        window.addEventListener('pagehide', dismiss);
    }

    function closureNote(data, count) {
        return data?.sessionsTerminatedScope === 'request' && Number.isSafeInteger(count) && count >= 0
            ? ` ${words.requestClosures.replace('{count}', String(count))}` : '';
    }

    const inspectionMessages = new Map([
        ['host-inspection-unproved', 'reconcileHostInspection'],
        ['chap-projection-unproved', 'reconcileChapProjection'],
        ['ppp-unproved', 'reconcilePppInspection'],
        ['pidfd-getfd-eperm', 'reconcilePidfdGetfdEperm'],
        ['inspect-readback-unproved', 'reconcileInspectReadback'],
    ]);

    async function reconcileAccounts() {
        const url = recover?.dataset.reconcileUrl;
        if (!active || busy || flow || requireRefresh || windowPointer || !url) return;
        if (pendingId('reconcile')) { status.textContent = words.reconcileUnconfirmed; return; }
        lockForAction();
        status.textContent = words.working;
        const csrf = page.dataset.csrf, token = nonce();
        let message = 'reconcileUnconfirmed', note = '';
        let unknown = true;
        try {
            const { response, data } = await postObserved('reconcile', url, {}, token, csrf, ({ response, data }) =>
                response.ok && data?.executionMode === 'rebuild' && data.status === 'settled' && !noRetry(data) ? 'succeeded'
                    : knownRefusal(response, data, ['REBUILD_L2TP_RECONCILE_DISABLED', 'REBUILD_ACCOUNT_EXIT_ASSIGNED']));
            unknown = ambiguous(response, data) || response.ok;
            if (response.ok && !ambiguous(response, data) && data?.executionMode === 'rebuild') {
                if (data.status === 'settled' && !noRetry(data)) {
                    message = 'reconcileSettled';
                    note = closureNote(data, data.sessionsTerminated);
                    unknown = false;
                }
                if (data.status === 'pending') {
                    message = 'reconcileStillPending';
                    unknown = false;
                }
                if (data.status === 'inspection-unproved' && data.retryAllowed === false) {
                    unknown = false;
                    message = 'reconcileInspectionUnproved';
                    const detail = inspectionMessages.get(data.reason);
                    if (detail) note = ` ${words[detail]}`;
                }
            } else if (response.status === 429) {
                message = 'rateLimited';
            } else if (response.status === 409 && data?.error?.code === 'REBUILD_L2TP_RECONCILE_DISABLED') {
                message = 'recoveryIneligible';
            } else if (response.status === 409 && data?.error?.code === 'REBUILD_ACCOUNT_EXIT_ASSIGNED') {
                message = 'accountExitAssigned';
            } else if (response.status === 409 && data?.error?.code === 'REBUILD_L2TP_RUNTIME_FOREIGN_CHANGE'
                && data.error.retryAllowed === false && data.error.outcome === undefined && data.outcome === undefined) {
                message = 'runtimeForeignChange';
            } else if (response.status === 409 && data?.error?.code === 'REBUILD_L2TP_HOST_NOT_READY'
                && data.error.check === 'NETWORK_OBSERVATION_REQUIRED' && data.error.retryAllowed === false
                && data.error.outcome === undefined && data.outcome === undefined) {
                message = 'runtimeNetworkNotReady';
                if (installChecks.NETWORK_OBSERVATION_REQUIRED) note = ` ${installChecks.NETWORK_OBSERVATION_REQUIRED}`;
            } else if (response.status === 409 && data?.error?.retryAllowed === false
                && data.error.code === 'REBUILD_L2TP_ACCOUNTS_MANUAL_BLOCK') {
                message = 'reconcileManualBlock';
            } else if (effectErrors.has(data?.error?.code)) {
                message = data.error.code === 'REBUILD_L2TP_IDENTITY_CHANGED' ? 'reconcileManualBlock' : effectErrors.get(data.error.code);
            }
        } catch { /* A lost response does not establish whether the fence cleared. */ }
        if (!active) return;
        status.textContent = (words[message] ?? admissionWords[message]) + note;
        requireRefresh = true;
        if (message === 'reconcileSettled') await finishAcknowledged(csrf, status.textContent);
        else if (unknown && token) {
            const outcome = await reconcileUnknown(csrf, token, ['settled']);
            if (outcome) forgetOperation('reconcile');
            if (active) status.textContent = words[outcome ? 'reconcileSettled' : 'observationTimeout'];
        }
        busy = false;
        updateMutations();
    }

    // Install conflict keys are identifiers, not paths. Never render paths,
    // names or descriptions supplied by the Install response.
    const foreignPaths = new Map([
        ['SWAN_PROFILE_PRESENT', ['/etc/strongswan.d/celerity-rebuild-l2tp.conf']],
        ['IKE_PROFILE_PRESENT', ['/etc/ipsec.d/celerity-rebuild-l2tp.conf']],
        ['OPTIONS_PRESENT', ['/etc/ppp/options.xl2tpd']],
        ['STARTER_NOT_STOCK', ['/etc/ipsec.conf']],
        ['SECRETS_NOT_EMPTY', ['/etc/ipsec.secrets']],
        ['CHAP_NOT_EMPTY', ['/etc/ppp/chap-secrets']],
        ['LNS_NOT_STOCK', ['/etc/xl2tpd/xl2tpd.conf']],
        ['XRAY_UNIT_0666', ['/etc/systemd/system/xray.service']],
        ['XRAY_BRIDGE_UNIT_0666', ['/etc/systemd/system/xray-bridge.service']],
        ['UNIT_WRITABLE', ['/etc/systemd/system/xray.service', '/etc/systemd/system/xray-bridge.service']],
        ['NFT_DIR_PRESENT', ['/etc/celerity-rebuild-l2tp/']],
        ['DROPIN_PRESENT', ['/etc/systemd/system/xl2tpd.service.d/']],
        ['MODULES_LOAD_FOREIGN', ['/etc/modules-load.d/c3-l2tp.conf']],
        ['NETWORK_UNIT_ORPHANED', ['/etc/systemd/system/celerity-rebuild-l2tp-network.service']],
        ['LEGACY_NFT_PRESENT', ['/etc/nftables.d/celerity-l2tp.nft']],
        ['IPSEC_D_FOREIGN_CONF', ['/etc/ipsec.d/']],
        ['SWAN_TREE_NOT_STOCK', ['/etc/strongswan.d/', '/etc/strongswan.conf']],
        ['CONFFILE_UNKNOWN', ['/etc/ipsec.conf', '/etc/ipsec.secrets', '/etc/xl2tpd/xl2tpd.conf']],
        ['INCLUDE_FOREIGN', ['/etc/ipsec.conf', '/etc/ipsec.secrets']],
    ]);
    const xrayModeKeys = new Set(['XRAY_UNIT_0666', 'XRAY_BRIDGE_UNIT_0666']);
    const foreignCode = 'REBUILD_L2TP_FOREIGN_CONFIG';
    const changedForeignCode = 'REBUILD_L2TP_FOREIGN_CONFIG_CHANGED';
    const continuationInvalid = 'REBUILD_L2TP_INSTALL_CONTINUATION_INVALID';
    function installCheckNote(code, check) {
        if (typeof check === 'string' && Object.hasOwn(installChecks, check)) return ` ${installChecks[check]}`;
        if (code === 'REBUILD_L2TP_NOT_FRESH_RELAY' && windowWords.notFresh) return ` ${windowWords.notFresh}`;
        return '';
    }
    function cleanupChallenge(error) {
        if (!error || ![foreignCode, changedForeignCode].includes(error.code)
            || error.outcome !== 'refused' || error.check !== 'L2TP_FOREIGN_CONFIG') return;
        const { keys, cleanable, manual, cleanupToken } = error;
        if (![keys, cleanable, manual].every(list => Array.isArray(list) && list.length <= foreignPaths.size)
            || !keys.length || keys.length !== cleanable.length + manual.length) return;
        const partition = new Set([...cleanable, ...manual]);
        if (partition.size !== keys.length || new Set(keys).size !== keys.length
            || !keys.every(key => foreignPaths.has(key) && partition.has(key))) return;
        if (!manual.length && !hex(cleanupToken, 64)) return;
        return { cleanable, manual, token: cleanupToken, changed: error.code === changedForeignCode };
    }

    function askForeignCleanup(modal, relayName, { cleanable, manual, changed }) {
        const field = name => modal.querySelector(`[data-foreign-cleanup-${name}]`);
        const canConfirm = !manual.length;
        const confirm = field('confirm'), cancel = field('cancel');
        const xray = field('xray').querySelector('input');
        const modes = [...cleanable, ...manual].filter(key => xrayModeKeys.has(key));
        function list(name, keys) {
            const container = field(name);
            const items = keys.map(key => {
                const item = document.createElement('li'), reason = document.createElement('span');
                reason.textContent = installChecks[key];
                item.append(reason);
                for (const path of foreignPaths.get(key)) {
                    const label = document.createElement('code');
                    label.textContent = path;
                    item.append(' ', label);
                }
                return item;
            });
            container.querySelector('ul').replaceChildren(...items);
            container.hidden = !items.length;
        }
        field('title').textContent = modal.dataset.title.replace('{name}', () => relayName);
        field('changed').hidden = !changed;
        field('instructions').hidden = !canConfirm;
        list('files', cleanable.filter(key => !xrayModeKeys.has(key)));
        list('manual', manual);
        list('xray', modes);
        xray.checked = !!modes.length;
        xray.disabled = !modes.length || !canConfirm;
        confirm.hidden = confirm.disabled = !canConfirm;

        return new Promise((resolve, reject) => {
            const listeners = new AbortController();
            const options = { signal: listeners.signal };
            let choice, pressedOutside = false;
            const outside = event => {
                if (event.target !== modal) return false;
                const { left, right, top, bottom } = modal.getBoundingClientRect();
                return event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom;
            };
            modal.addEventListener('pointerdown', event => { pressedOutside = outside(event); }, options);
            modal.addEventListener('click', event => { if (pressedOutside && outside(event)) modal.close(); }, options);
            cancel.addEventListener('click', () => modal.close(), options);
            confirm.addEventListener('click', () => {
                if (!modal.open || !canConfirm || !active) return;
                choice = { fixXrayUnitMode: !!modes.length && xray.checked };
                modal.close();
            }, options);
            modal.addEventListener('close', () => { listeners.abort(); resolve(choice); }, options);
            window.addEventListener('pagehide', () => {
                listeners.abort();
                if (modal.open) modal.close();
                resolve();
            }, options);
            try { modal.showModal(); }
            catch (error) { listeners.abort(); reject(error); }
        });
    }

    async function mutate(action, url, body, match, nodeId, installButton) {
        if (!active || busy || flow || requireRefresh || windowPointer) return;
        if (pendingId(action)) { setActionStatus(words.uncertain, nodeId); return; }
        lockForAction();
        setActionStatus(words.working, nodeId);
        const csrf = page.dataset.csrf;
        let token = action === 'exit' ? null : nonce();
        let result = 'uncertain', note = '';
        const revocation = action === 'disable' || action === 'delete';
        const accepted = action === 'install' || action === 'exit' ? [expected[action]] : [expected[action], 'canceled'];
        let unknown = true;
        try {
            let response, data;
            for (;;) {
                unknown = true;
                const endProgress = action === 'install' && !window.C3RebuildProgress?.observe
                    ? installProgress(nodeId, csrf, !!body.foreignCleanup) : null;
                try {
                    ({ response, data } = await postObserved(action, url, body, token, csrf, ({ response, data }) => {
                        const canceled = accepted.includes('canceled') && data?.status === 'canceled' && data.recovered === true
                            && (!revocation || (data.sessionsTerminated === 0 && data.sessionsTerminatedScope === 'request'));
                        if (response.ok && !noRetry(data) && data?.executionMode === 'rebuild'
                            && (data.status === expected[action] || canceled) && match(data)) return 'succeeded';
                        if (action === 'install' && data?.error?.outcome === 'installed' && !unknownOutcome(data)) forgetOperation(action);
                        return knownRefusal(response, data, ['REBUILD_ACCOUNT_EXIT_ASSIGNED']);
                    }));
                }
                finally { endProgress?.(); }
                if (!active) return;
                unknown = ambiguous(response, data);
                const challenge = action === 'install' && response.status === 409 && !noRetry(data)
                    && cleanupChallenge(data?.error);
                const modal = challenge && page.querySelector('[data-foreign-cleanup-dialog]');
                if (!modal || !isCurrent(installButton)) break;

                setActionStatus(words.installAwaitingCleanup, nodeId);
                const choice = await askForeignCleanup(modal, installButton.dataset.nodeName, challenge);
                if (!active) return;
                const confirmed = choice && isCurrent(installButton);
                const next = confirmed && nonce();
                if (!next || next === token) {
                    setActionStatus(words[confirmed ? 'cryptoUnavailable' : 'installCanceled'], nodeId);
                    busy = false;
                    updateMutations();
                    if (isCurrent(installButton)) installButton.focus();
                    return;
                }
                token = next;
                body = { foreignCleanup: { token: challenge.token, fixXrayUnitMode: choice.fixXrayUnitMode } };
                setActionStatus(words.working, nodeId);
                // A drift reply loops back to the dialog, not directly to another POST.
            }
            const { code, outcome, check } = data?.error ?? {};
            const blocked = noRetry(data);
            if (response.ok && !blocked && !unknown) {
                const canceled = accepted.includes('canceled') && data?.status === 'canceled' && data.recovered === true
                    && (!revocation || (data.sessionsTerminated === 0 && data.sessionsTerminatedScope === 'request'));
                if (data?.executionMode === 'rebuild' && (data.status === expected[action] || canceled) && match(data)) {
                    result = data.status;
                    requireRefresh = true;
                    if (revocation && data.recovered === true) note = closureNote(data, data.sessionsTerminated);
                    clearSecrets();
                }
            } else if (response.status === 409 && !unknown && code === 'REBUILD_ACCOUNT_EXIT_ASSIGNED') {
                result = 'accountExitAssigned';
                requireRefresh = blocked;
            } else if (action === 'exit' && response.status === 409 && !unknown &&
                ['REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED', 'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED'].includes(code)) {
                result = code === 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED' ? 'exitGeoRefusal' : 'exitPlainRefusal';
                requireRefresh = true;
            } else if (response.status === 409 && blocked && !unknownOutcome(data) && accountBlocks.has(code)) {
                result = accountBlocks.get(code);
                requireRefresh = true;
                clearSecrets();
            } else if (code === 'REBUILD_L2TP_IDENTITY_CHANGED') {
                if (response.status === 409 && !blocked && outcome === 'refused') {
                    result = 'identityChanged';
                    note = markIdentityReview(nodeId ?? data.error.nodeId);
                }
            } else if (!unknownOutcome(data) && effectErrors.has(code)) {
                result = effectErrors.get(code);
                requireRefresh = true;
                clearSecrets();
            } else if (action === 'install' && installMainMarkRefused(response, data)) {
                result = 'mainDriftMarkRefused';
            } else if (action === 'install' && installMainMarkUnknown(response, data)) {
                note = ` ${words.mainDriftMarkRefused}`;
            } else if (action === 'install' && response.status === 409) {
                // Only show local copy; raw codes, exceptions and detail fields are never rendered.
                if ((!blocked || outcome === 'unknown' || (outcome === 'installed' && !unknownOutcome(data)))
                    && installOutcomes.has(outcome)
                    && (check !== 'FOREIGN_CONFIG_RESTORED' || outcome === 'rolled_back')
                    && (check === undefined || (typeof check === 'string' && Object.hasOwn(installChecks, check)))) {
                    result = installOutcomes.get(outcome);
                    note = installCheckNote(code, check);
                    if (outcome === 'refused' && !blocked && installMapGuide(data.error) && isCurrent(installButton)) {
                        const row = installButton.closest('tr');
                        const guide = row?.querySelector('[data-l2tp-link-map]');
                        if (guide) guide.hidden = false;
                        offerLinkPreview(row, response, data, nodeId, csrf, () => !flow && isCurrent(installButton));
                    }
                    const keys = data.error.keys;
                    if ([foreignCode, changedForeignCode].includes(code) && outcome === 'refused' && check === 'L2TP_FOREIGN_CONFIG'
                        && Array.isArray(keys) && keys.length > 0 && keys.length <= 24 && new Set(keys).size === keys.length
                        && keys.every(key => foreignPaths.has(key) && Object.hasOwn(installChecks, key))) {
                        note += ` ${keys.map(key => installChecks[key]).join(' ')}`;
                    }
                    if (outcome === 'installed' || outcome === 'rolled_back') {
                        requireRefresh = true;
                        clearSecrets();
                    }
                }
            } else if (!blocked && response.status !== 408 && response.status < 500) {
                result = response.status === 429 ? 'rateLimited' : 'requestFailed';
            } else if (revocation && data?.error?.retryAllowed === false) {
                note = closureNote(data.error, data.error.confirmedSessionsTerminated);
            }
        } catch { /* A lost response is not proof that the mutation failed. */ }
        if (!active) return;
        const exitCopy = action === 'exit' && { saved: page.dataset.exitSaved, exitGeoRefusal: page.dataset.exitGeoRefusal,
            exitPlainRefusal: page.dataset.exitPlainRefusal };
        let message = (exitCopy?.[result] ?? words[result] ?? admissionWords[result]) + note;
        if (action === 'install' && !accepted.includes(result) && !unknown
            && !['uncertain', 'installCleanupFailed', 'installRolledBack', 'identityChanged'].includes(result)) {
            message = words.installStopped.replace('{reason}', () => message);
        }
        setActionStatus(message, nodeId);
        if (accepted.includes(result) || result === 'installCleanupFailed' || result === 'installRolledBack') {
            await finishAcknowledged(csrf, message, result === 'installCleanupFailed', nodeId);
        } else if (unknown || result === 'uncertain') {
            if (token) {
                const outcome = await reconcileUnknown(csrf, token, accepted, nodeId);
                if (outcome) forgetOperation(action);
                if (active) setActionStatus(words[outcome ?? 'observationTimeout'] + (outcome ? '' : note), nodeId);
            } else {
                // An unbound GET cannot settle this request; leave the explicit refresh fallback.
                requireRefresh = true;
            }
        }
        busy = false;
        updateMutations();
    }

    async function recoverInstall({ installRecoveryUrl, nodeId }) {
        if (!active || busy || flow || requireRefresh || windowPointer) return;
        if (pendingId('recover')) { setActionStatus(words.installRecoveryUnconfirmed, nodeId); return; }
        lockForAction();
        setActionStatus(words.working, nodeId);
        const csrf = page.dataset.csrf, token = nonce();
        let message = 'installRecoveryUnconfirmed';
        try {
            const { response, data } = await postObserved('recover', installRecoveryUrl, {}, token, csrf, ({ response, data }) => {
                if (response.ok && !noRetry(data) && data?.executionMode === 'rebuild' && data.status === 'can_install_again'
                    && data.nodeId === nodeId) return 'succeeded';
                if (recoveryMainMarkRefused(response, data)) return 'refused';
                return knownRefusal(response, data,
                    ['REBUILD_L2TP_INSTALL_RECOVERY_NO_STATE', 'REBUILD_L2TP_INSTALL_RECOVERY_RECHECK', 'REBUILD_ACCOUNT_EXIT_ASSIGNED']);
            });
            if (response.ok && !ambiguous(response, data) && !noRetry(data) && data?.executionMode === 'rebuild'
                && data.status === 'can_install_again' && data.nodeId === nodeId) message = 'canInstallAgain';
            else if (recoveryMainMarkRefused(response, data)) message = 'mainDriftMarkRefused';
            else if (response.status === 503 && data?.error?.code === 'REBUILD_L2TP_INSTALL_RECOVERY_RECHECK'
                && data.nodeId === nodeId && data.error.retryAllowed === false
                && data.error.outcome === undefined && data.outcome === undefined) message = 'installRecoveryRecheck';
            else if (response.status === 409 && data?.error?.code === 'REBUILD_ACCOUNT_EXIT_ASSIGNED'
                && data.error.outcome === undefined && data.outcome === undefined) message = 'accountExitAssigned';
            else if (response.status === 409 && data?.error?.code === 'REBUILD_L2TP_INSTALL_RECOVERY_NO_STATE'
                && data.error.retryAllowed === false && data.error.outcome === undefined && data.outcome === undefined) {
                message = 'installRecoveryNoState';
            }
        } catch { /* An unconfirmed response is not permission to install. */ }
        if (!active) return;
        setActionStatus(words[message], nodeId);
        requireRefresh = true;
        if (message === 'canInstallAgain' || message === 'installRecoveryRecheck') await finishAcknowledged(csrf, status.textContent, false, nodeId);
        else if (message === 'installRecoveryUnconfirmed' && token) {
            const outcome = await reconcileUnknown(csrf, token, ['can_install_again'], nodeId);
            if (outcome) forgetOperation('recover');
            if (active) setActionStatus(words[outcome ? 'canInstallAgain' : message], nodeId);
        }
        busy = false;
        updateMutations();
    }

    function accountAction(action, login, password) {
        const body = action === 'create' ? { login, password } : { login };
        void mutate(action, `${page.dataset.accountUrl}/${action}`, body, data => data.login === login);
    }

    function generatePassword() {
        // 32 random bytes rendered as hex are accepted by the panel and CHAP backend.
        const bytes = window.crypto.getRandomValues(new Uint8Array(32));
        return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    }

    let censusControls = [], currentCensus;
    function cancelCensus() {
        const canceled = currentCensus;
        currentCensus = undefined;
        canceled?.controller.abort();
    }
    window.addEventListener('pagehide', () => updateCensusControls(true));

    function censusLocked() { return !active || busy || !!flow || requireRefresh || !!windowPointer; }

    function updateCensusControls(locked = censusLocked()) {
        if (locked) cancelCensus();
        for (const { widget, button, result } of censusControls) {
            button.disabled = locked || !page.dataset.csrf || !!currentCensus;
            if (locked) result.textContent = widget.dataset.unchecked;
        }
    }

    function bindCensus(widget) {
        const button = widget.querySelector('[data-check-relay-sessions]');
        const result = widget.querySelector('[data-relay-client-status]');
        button.addEventListener('click', async () => {
            const { nodeId, checking, zero, active: positive, unknown } = widget.dataset;
            const csrf = page.dataset.csrf;
            if (censusLocked() || currentCensus || button.disabled || !isCurrent(widget) || !hex(nodeId, 24) || !csrf) return;
            const controller = new AbortController();
            const pending = currentCensus = { controller };
            result.textContent = checking;
            updateCensusControls();
            const path = `/panel/rebuild/relays/${nodeId}/l2tp/session-census`;
            let message = unknown;
            try {
                const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(28_000)]);
                const { response, data } = await post(path, {}, signal, undefined, csrf);
                if (!signal.aborted && response.status === 200 && !response.redirected && response.url === new URL(path, location.origin).href
                    && data?.nodeId === nodeId && Object.keys(data).length === 2 && Number.isSafeInteger(data.activeSessions)
                    && data.activeSessions >= 0 && !Object.is(data.activeSessions, -0)) {
                    message = data.activeSessions === 0 ? zero : positive.replace('{count}', String(data.activeSessions));
                }
            } catch { /* A refusal/timeout is unknown, never zero. */ }
            if (currentCensus !== pending) return;
            currentCensus = undefined;
            if (!censusLocked() && isCurrent(widget)) result.textContent = page.dataset.csrf === csrf ? message : widget.dataset.unchecked;
            updateCensusControls();
        });
        return { widget, button, result };
    }

    function bindView() {
        censusControls = Array.from(page.querySelectorAll('[data-session-census]'), bindCensus);
        hideSecrets = Array.from(page.querySelectorAll('[data-secret-url]'), bindSecret);
        form = page.querySelector('[data-create]');
        installs = page.querySelectorAll('[data-install-url]');
        const windowInstalls = page.querySelectorAll('[data-install-with-admission]');
        installRecoveries = page.querySelectorAll('[data-install-recovery-url]');
        accountButtons = page.querySelectorAll('[data-account-action]');
        const exitForms = Array.from(page.querySelectorAll('[data-account-exit]'));
        admissionButtons = page.querySelectorAll('[data-admission-action]');
        removeLinks = page.querySelectorAll('[data-remove-link]');
        recover = page.querySelector('[data-reconcile]');
        mutations = [...installs, ...windowInstalls, ...installRecoveries, ...accountButtons, ...exitForms.map(form => form.querySelector('button')),
            ...[form?.querySelector('button[type="submit"]'), recover].filter(Boolean)];
        relayControls = Array.from(page.querySelectorAll('[data-relay-control]'), wrapper => {
            const control = wrapper.firstElementChild;
            const reason = wrapper.parentElement.querySelector('[data-relay-refresh-reason]');
            const explain = event => {
                if (!isCurrent(wrapper) || !(control.disabled || control.getAttribute('aria-disabled') === 'true')) return;
                event.preventDefault();
                event.stopPropagation();
                if (!active) return;
                const message = busy || !requireRefresh ? words.working : words.refreshRequired;
                reason.textContent = message;
                reason.hidden = false;
            };
            wrapper.addEventListener('click', explain);
            wrapper.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') explain(event);
            });
            return { wrapper, control, reason };
        });

        // Install notes: hover on desktop, tap to toggle on touch screens; a tap elsewhere closes them.
        for (const toggle of page.querySelectorAll('.l2tp-hint-toggle')) toggle.addEventListener('click', event => {
            event.preventDefault();
            const hint = toggle.closest('.l2tp-hint');
            const open = !hint.classList.contains('is-open');
            for (const other of page.querySelectorAll('.l2tp-hint.is-open')) other.classList.remove('is-open');
            hint.classList.toggle('is-open', open);
            toggle.setAttribute('aria-expanded', String(open));
        });
        for (const button of admissionButtons) button.addEventListener('click', () => openAdmission?.(button));
        for (const button of windowInstalls) button.addEventListener('click', event => { if (event.detail <= 1) openWindowInstall?.(button); });
        for (const link of removeLinks) link.addEventListener('click', followRemoveLink);
        for (const button of installs) button.addEventListener('click', () => {
            if (!isCurrent(button)) return;
            const { installUrl, nodeId } = button.dataset;
            void mutate('install', installUrl, {}, data => data.nodeId === nodeId, nodeId, button);
        });
        for (const button of installRecoveries) button.addEventListener('click', () => {
            if (isCurrent(button)) void recoverInstall(button.dataset);
        });
        for (const button of accountButtons) button.addEventListener('click', () => {
            if (!isCurrent(button) || busy || flow || requireRefresh || windowPointer) return;
            const { accountAction: action, login, confirm } = button.dataset;
            if (action === 'disable' || (action === 'delete' && window.confirm(`${confirm}\n${login}`))) accountAction(action, login);
        });
        for (const exitForm of exitForms) exitForm.addEventListener('submit', event => {
            event.preventDefault();
            if (!isCurrent(exitForm) || busy || flow || requireRefresh) return;
            const option = exitForm.querySelector('select').selectedOptions[0];
            if (!option || option.disabled) return;
            const [nodeId, variant, extra] = option.value.split(':');
            if (option.value !== 'inherit' && (!hex(nodeId, 24) || !['geo', 'plain'].includes(variant) || extra !== undefined)) return;
            const { relayId, login } = exitForm.dataset;
            const exit = option.value === 'inherit' ? null : { nodeId, relayGeo: variant === 'geo' };
            void mutate('exit', `${page.dataset.accountUrl}/exit`, { relayId, login, exit }, data =>
                data.relayId === relayId && data.login === login && typeof data.changed === 'boolean'
                && (exit === null ? data.exit === null : data.exit?.nodeId === exit.nodeId && data.exit?.relayGeo === exit.relayGeo));
        });
        form?.addEventListener('submit', event => {
            event.preventDefault();
            if (!isCurrent(event.currentTarget) || busy || flow || requireRefresh) return;
            const login = form.querySelector('input').value.trim();
            if (login === 'relay-bootstrap' || !/^[A-Za-z0-9._@-]{1,64}$/.test(login)) {
                status.textContent = words.invalidLogin;
                return;
            }
            let password;
            try { password = generatePassword(); }
            catch {
                status.textContent = words.cryptoUnavailable;
                return;
            }
            accountAction('create', login, password);
        });
        const button = recover;
        button?.addEventListener('click', () => { if (isCurrent(button)) void reconcileAccounts(); });
        updateMutations();
    }
    (page.ownerDocument ?? page).addEventListener?.('click', event => {
        if (event.target?.closest?.('.l2tp-hint')) return;
        for (const hint of page.querySelectorAll('.l2tp-hint.is-open')) hint.classList.remove('is-open');
    });
    bindView();
    if (windowPointer) resumeWindowInstall?.();
    else resumeOperations(Object.keys(operationKinds), () => {
        if (!busy && !flow && !windowPointer) void refreshAcknowledged(page.dataset.csrf);
    });
})();
