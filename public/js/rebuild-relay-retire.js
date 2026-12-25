'use strict';

(() => {
    const dialog = document.getElementById('relay-retire-dialog');
    if (!dialog?.dataset.csrf || typeof dialog.showModal !== 'function') return;
    const copy = JSON.parse(dialog.dataset.messages);
    const csrf = dialog.dataset.csrf;
    const target = dialog.querySelector('[data-retire-target]');
    const message = dialog.querySelector('[data-retire-message]');
    const status = dialog.querySelector('[data-retire-status]');
    const graph = dialog.querySelector('[data-retire-graph]');
    const approve = dialog.querySelector('[data-retire-confirm]');
    const close = dialog.querySelector('[data-retire-close]');
    const buttons = [...document.querySelectorAll('[data-retire-node]')];
    const validCount = n => Number.isSafeInteger(n) && n >= 0;
    const put = (key, name, value) => copy[key].replace(`{${name}}`, () => value);
    let selected = null, approval = null, submitting = false, reloadOnClose = false, clearGraph;

    function hideApproval() {
        clearGraph?.();
        clearGraph = undefined;
        approval = null;
        approve.hidden = true;
        approve.disabled = true;
        approve.textContent = '';
    }

    function applyPreview(context, preview) {
        if (preview?.nodeId !== context.id || !['online', 'abandon'].includes(preview.mode)) return false;
        if (preview.allowed === false) {
            showError(preview.code === 'REBUILD_NEIGHBOR_UNAVAILABLE' ? 'neighborUnavailable' : 'protectedChange');
            return true;
        }
        if (preview.allowed !== true || typeof preview.ticket !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/.test(preview.ticket)) return false;
        let decision, label;
        if (preview.mode === 'online') {
            if (!validCount(preview.activeClients)) return false;
            if (preview.activeClients === 0) {
                message.textContent = copy.onlineZero;
                label = copy.confirmDelete;
                decision = 'delete';
            } else {
                message.textContent = put('onlineForce', 'count', preview.activeClients);
                label = put('confirmForce', 'count', preview.activeClients);
                decision = 'force';
            }
        } else {
            if (preview.activeClients !== null) return false;
            const iso = preview.unavailableSince;
            const time = typeof iso === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z(?![\s\S])/.test(iso) ? Date.parse(iso) : NaN;
            const since = Number.isFinite(time) ? put('offlineSince', 'time', `${new Intl.DateTimeFormat(dialog.dataset.locale, {
                dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC',
            }).format(time)} (UTC)`) : copy.offlineSinceUnknown;
            const accounts = validCount(preview.accountCount) ? put('accountCount', 'count', preview.accountCount) : copy.accountCountUnknown;
            message.textContent = `${since}\n${accounts}`;
            label = copy.confirmAbandon;
            decision = 'abandon';
        }
        approval = { context, ticket: preview.ticket, decision };
        approve.textContent = label;
        approve.disabled = false;
        approve.hidden = false;
        if (decision !== 'force') {
            try { clearGraph = window.C3RebuildPreview?.showRetireGraph(graph, dialog, preview.previewGraph, context.id); }
            catch { /* The confirmation above does not depend on the graph. */ }
        }
        return true;
    }

    const kind = 'l2tp-retire', key = 'c3:rebuild:l2tp:retire-confirm';
    const uuid = id => typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/.test(id);
    function savedId() {
        try { const id = window.sessionStorage.getItem(key); return uuid(id) ? id : null; }
        catch { return null; }
    }
    function forget(id) {
        if (savedId() !== id) return;
        try { window.sessionStorage.removeItem(key); } catch { /* Advisory. */ }
    }
    function resume() {
        const progress = window.C3RebuildProgress, id = savedId();
        if (!progress?.resume || !id) return;
        void Promise.resolve().then(() => progress.resume(id, kind)).then(detail => {
            if (detail?.operationId === id && detail.kind === kind && ['succeeded', 'failed'].includes(detail.status)) forget(id);
        }).catch(() => {});
    }
    if (window.C3RebuildProgress || document.readyState !== 'loading') resume();
    else document.addEventListener('DOMContentLoaded', resume, { once: true });

    async function request(context, action, body, headers) {
        const response = await fetch(`/panel/rebuild/relays/${context.id}/retire/${action}`, {
            method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'x-csrf-token': csrf, ...headers },
            body: JSON.stringify(body),
        });
        return { response, data: await response.json() };
    }

    function post(context, action, body) {
        const progress = window.C3RebuildProgress;
        if (!progress?.observe || !progress.newId || !progress.headers) return request(context, action, body);
        let id, headers;
        try {
            id = progress.newId();
            if (uuid(id)) headers = progress.headers(id);
        } catch { /* Journal unavailable. */ }
        if (!headers) return request(context, action, body);
        if (action === 'confirm') {
            try { window.sessionStorage.setItem(key, id); } catch { /* Advisory. */ }
        }
        return progress.observe(id, kind, () => request(context, action, body, headers), ({ response, data }) => {
            if (response.ok && (action === 'confirm' && data?.nodeId === context.id && data.status === 'deleted'
                || action === 'preview' && data?.preview?.nodeId === context.id)) {
                forget(id);
                return true;
            }
            if (response.status === 409 && data?.error?.outcome !== 'unknown' && data?.error?.retryAllowed !== false
                && ['PREVIEW_CHANGED', 'REBUILD_RETIRE_CONFIRMATION_REQUIRED', 'REBUILD_RETIRE_DECISION_REQUIRED',
                    'REBUILD_ACCOUNT_EXIT_ASSIGNED'].includes(data?.error?.code)) {
                forget(id);
            }
            return false;
        });
    }

    function showError(key) {
        message.textContent = '';
        status.textContent = copy[key];
    }

    function showChangedPreview(context, response, data, allowReplacement = true) {
        if (response.status !== 409 || data?.error?.code !== 'PREVIEW_CHANGED') return false;
        if (!allowReplacement || data.preview === undefined) {
            showError('newPreviewRequired');
        } else {
            status.textContent = copy.changed;
            if (!applyPreview(context, data.preview)) showError('previewUnavailable');
        }
        return true;
    }

    function showNeighborRefusal(response, error) {
        if (response.status !== 409 || error?.code !== 'REBUILD_RETIRE_NEIGHBOR_REFUSED') return false;
        const name = typeof error.neighborName === 'string' && error.neighborName.length <= 160
            && /^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u.test(error.neighborName) ? error.neighborName : copy.neighborUnknown;
        message.textContent = '';
        const detail = error.reason === 'RUNTIME_FOREIGN_CHANGE' ? copy.neighborRuntimeForeignChange
            : error.reason === 'NETWORK_OBSERVATION_REQUIRED' ? copy.neighborNetworkNotReady : '';
        status.textContent = put('neighborRefused', 'name', name) + (detail ? ' ' + detail : '');
        return true;
    }

    function refusal(code) {
        if (code === 'REBUILD_ACCOUNT_EXIT_ASSIGNED') return 'accountExitAssigned';
        if (code === 'REBUILD_NEIGHBOR_UNAVAILABLE') return 'neighborUnavailable';
        if (code === 'REBUILD_RETIRE_PROTECTED_CHANGE') return 'protectedChange';
        if (code === 'REBUILD_RETIRE_CONFIRMATION_REQUIRED' || code === 'REBUILD_RETIRE_DECISION_REQUIRED') return 'newPreviewRequired';
        if (code === 'REBUILD_RETIRE_PREVIEW_UNAVAILABLE') return 'previewUnavailable';
        return null;
    }

    function lockTarget(id) {
        for (const button of buttons) if (button.dataset.retireNode === id) button.disabled = true;
    }

    async function previewRetirement(button, id, fromPrecheck = false) {
        if (button.disabled || selected || submitting) return;
        const context = Object.freeze({ id, fromPrecheck });
        selected = context;
        hideApproval();
        target.textContent = `${button.dataset.retireName} (${context.id})`;
        message.textContent = '';
        status.textContent = copy.loading;
        dialog.showModal();
        try {
            const { response, data } = await post(context, 'preview', {});
            if (selected !== context) return;
            status.textContent = '';
            if (showNeighborRefusal(response, data?.error)) return;
            if (showChangedPreview(context, response, data)) return;
            if (!response.ok || !applyPreview(context, data?.preview)) {
                showError(refusal(data?.error?.code) ?? 'previewUnavailable');
            }
        } catch {
            if (selected === context) showError('previewUnavailable');
        }
    }

    for (const button of buttons) {
        const id = button.dataset.retireNode;
        if (!/^[a-f0-9]{24}(?![\s\S])/.test(id)) continue;
        button.addEventListener('click', () => {
            if (button.disabled || selected || submitting) return;
            const deleteWindow = window.C3DeleteWindow;
            if (typeof deleteWindow?.open === 'function') {
                const preview = window.C3RebuildPreview;
                const chainStep = typeof preview?.removeUnreachable === 'function'
                    ? (linkId, onStepReceipt) => preview.removeUnreachable({ linkId, ordinaryOnly: true, onStepReceipt }) : undefined;
                return deleteWindow.open({ kind: 'node', id, proceed: () => previewRetirement(button, id, true), chainStep });
            }
            return previewRetirement(button, id);
        });
        button.disabled = false;
    }

    approve.addEventListener('click', async event => {
        if (!approval || approval.context !== selected || submitting || !dialog.open || event.detail > 1) return;
        const { context, ticket, decision } = approval;
        if (savedId()) { hideApproval(); showError('outcomeUnconfirmed'); return; }
        submitting = true;
        close.disabled = true;
        hideApproval();
        message.textContent = '';
        status.textContent = copy.deleting;
        try {
            const { response, data } = await post(context, 'confirm', { ticket, decision });
            if (response.ok && data?.nodeId === context.id && data.status === 'deleted') {
                lockTarget(context.id);
                if (context.fromPrecheck && dialog.open) {
                    // Retire deletes the original node, so no next step exists.
                    // Show its absence before the stock reload; persist nothing.
                    status.textContent = copy.targetAbsent;
                    close.textContent = copy.close;
                    reloadOnClose = true;
                } else location.reload();
                return;
            }
            if (showNeighborRefusal(response, data?.error)) return;
            if (showChangedPreview(context, response, data, decision !== 'abandon')) return;
            const code = data?.error?.code;
            if (response.status === 409 && code === 'REBUILD_RETIRE_DECISION_REQUIRED' && validCount(data.error.activeClients)
                && data.error.activeClients > 0) {
                status.textContent = put('forceRequired', 'count', data.error.activeClients);
                return;
            }
            const known = refusal(code);
            if (!response.ok && known) { showError(known); return; }
        } catch { /* A lost acknowledgement is not a clean refusal. */ }
        finally {
            submitting = false;
            close.disabled = false;
            close.focus();
        }
        lockTarget(context.id);
        showError('outcomeUnconfirmed');
    });

    close.addEventListener('click', () => { if (!submitting) dialog.close(); });
    dialog.addEventListener('cancel', event => { if (submitting) event.preventDefault(); });
    dialog.addEventListener('close', () => {
        if (dialog.open) return;
        selected = null;
        hideApproval();
        if (reloadOnClose) { reloadOnClose = false; location.reload(); }
    });
})();
