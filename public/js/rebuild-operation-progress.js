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
        clearOrdinaryApplyRecovery();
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
    let journalOpening = 0;
    function openJournal() {
        if (journal.open) return;
        journalOpening++;
        journal.showModal();
    }
    root.querySelector('button').addEventListener('click', openJournal);

    const localCopy = words.ordinaryRecovery;
    const recoveryPanel = root.dataset.ordinaryApplyJournal === '1' && journal.querySelector('[data-ordinary-recovery]');
    const recoveryRead = recoveryPanel?.querySelector?.('[data-recovery-read]');
    const recoveryNodes = recoveryPanel?.querySelector?.('[data-recovery-nodes]');
    const recoveryStatus = recoveryPanel?.querySelector?.('[data-recovery-status]');
    const recoveryOperation = recoveryPanel?.querySelector?.('[data-recovery-operation]');
    const deleteCopy = localCopy?.deleteRecovery;
    const deletePanel = recoveryPanel && journal.querySelector('[data-delete-recovery]');
    const deleteUi = deletePanel && Object.fromEntries(['operation', 'status', 'nodes', 'read', 'database', 'next', 'release']
        .map(key => [key, deletePanel.querySelector(`[data-delete-${key}]`)]));
    const recoveryActions = { 'can-return': 'return', 'can-complete': 'complete', 'can-restart': 'restart' };
    const recoveryProofs = { 'can-return': 'EXACT_PREIMAGE', 'can-complete': 'LAUNCH_PROVED', 'can-restart': 'MAIN_PREDECESSOR' };
    const recoveryResults = { complete: 'APPLIED_LOCALLY', return: 'RETURNED_LOCALLY', restart: 'RESTART_DISPATCHED' };
    // Only these fixed public codes may appear as diagnostics. Never render arbitrary reason text.
    const recoveryStops = new Set(['EXACT_PREIMAGE', 'LAUNCH_PROVED', 'MAIN_PREDECESSOR',
        'INSTALLATION_MISMATCH', 'REMOVE_PENDING', 'OUT_OF_SCOPE', 'JOURNAL_GENERATION', 'LEGACY_PENDING',
        'OPERATION_MISMATCH', 'BOOT_CHANGED', 'JOURNAL_RESIDUE', 'NO_BOUND_OUTCOME', 'BRIDGE_TRANSITION_UNFENCED',
        'POSTIMAGE_CHANGED', 'ACTIVE_BRIDGE_OUT_OF_SCOPE', 'ORDINARY_TAIL_UNFENCED', 'PUBLICATION_BOUNDARY_UNPROVED',
        'RESTART_OUTCOME_UNKNOWN', 'WRITER_BUSY', 'ALREADY_APPLIED', 'ALREADY_RETURNED', 'PAIR_ALREADY_PUBLISHED',
        'RETURN_NOT_REQUESTED', 'OBSERVATION_UNPROVED', 'PREIMAGE_CHANGED', 'BRIDGE_UNIT_CHANGED', 'RUNTIME_CHANGED',
        'START_NOT_AFTER_PUBLICATION', 'CONFIRMATION_STALE', 'APPLIED_LOCALLY', 'RETURNED_LOCALLY',
        'ACTION_ALREADY_CLAIMED', 'RUNNING_UNPROVED', 'STALE_UNLOCK_REQUIRED', 'RETAINED_LOCK']);
    const recoveryNodeId = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);
    const recoveryPath = view => `/rebuild/operations/${view.id}/${view.kind === 'delete' ? 'delete' : 'ordinary'}-recovery`;
    const activeRecovery = view => recoveryView === view && view.isCurrent() && (view.kind !== 'delete' || view.opening === journalOpening);
    const canUseRecovery = view => activeRecovery(view) && journal.open && !view.busy;
    const actionKey = (nodeId, action) => `${nodeId}/${action}`;
    const withoutOffers = nodes => nodes.map(row => row.action ? { nodeId: row.nodeId, nodeName: row.nodeName, state: 'unknown' } : row);
    const recoveryNodeLabel = row => [node(row,false),format(localCopy.node,{id:row.nodeId})].filter(Boolean).join(' · ');
    const recoveryTime = value => Number.isSafeInteger(value)&&Math.abs(value)<=8640000000000000 ? dateFormat.format(new Date(value)) : '';
    const recoveryDateText = (key,value) => recoveryTime(value) ? format(localCopy[key],{time:recoveryTime(value)}) : '';
    const recoveryRecordLabel = status => localCopy[status==='running'?'recordRunning':'recordUnknown'];
    let recoveryView;

    function clearOrdinaryApplyRecovery(id) {
        if (!recoveryView || id && id !== recoveryView.id) return;
        if (recoveryView.kind === 'delete') {
            deletePanel.hidden = true;
            deleteUi.nodes.replaceChildren();
            deleteUi.release.replaceChildren();
            for (const key of ['status', 'operation', 'database', 'next']) deleteUi[key].textContent = '';
        }
        recoveryView = undefined;
        recoveryPanel.hidden = true;
        recoveryNodes.replaceChildren();
        recoveryStatus.textContent = recoveryOperation.textContent = '';
    }

    function ordinaryRecoveryRows(data, view, deletion) {
        if (data?.operationId !== view.id || !['running','unknown'].includes(data.status) || !Array.isArray(data.nodes) || data.nodes.length > 16) return;
        const nodes = [], seen = new Set();
        for (const row of data.nodes) {
            if (!recoveryNodeId(row?.nodeId)) {
                if (deletion) return;
                continue;
            }
            const { nodeId, state, reason, action, confirmation } = row;
            if (seen.has(nodeId)) return; // A conflicting row must not grant authority.
            seen.add(nodeId);
            const safe = { nodeId, nodeName:node({nodeName:row.nodeName},false), state: state === 'stop' || label(recoveryActions, state) ? 'stop' : 'unknown', reason: recoveryStops.has(reason) ? reason : undefined };
            if (deletion && label(deleteCopy.reason, reason)) safe.reason = reason;
            if (deletion && label(deleteCopy.profileState, row.profileState)) safe.profileState = row.profileState;
            if (state === 'completed' && [recoveryResults.complete, recoveryResults.return].includes(reason)) Object.assign(safe, { state, reason });
            const offered = label(recoveryActions, state);
            if (offered && action === offered && reason === recoveryProofs[state] && uuid(confirmation)) {
                if (!view.suppressed.has(actionKey(nodeId, action)) && (!deletion || !deletion.released && deletion.linkState === 'not-committed')) {
                    Object.assign(safe, { state, action, confirmation });
                }
                else safe.reason = undefined;
            }
            nodes.push(safe);
        }
        return nodes;
    }

    const linkStates = ['committed', 'not-committed', 'unproved'];
    const releasedLinkState = state => state === 'committed' || state === 'not-committed';
    const exactKeys = (data, ...keys) => data && Object.keys(data).length === keys.length && keys.every(key => Object.hasOwn(data, key));
    function readDeleteInfo(data, view) {
        if (data?.kind !== 'delete' || !recoveryTime(data.updatedAt) || !linkStates.includes(data.linkState) ||
            data.linkId !== undefined && !recoveryNodeId(data.linkId) ||
            data.released !== undefined && (data.released !== true || !releasedLinkState(data.linkState)) ||
            view.suppressed.has('released') && data.released !== true) return;
        const { linkState, linkId, released, releaseConfirmation: confirmation } = data;
        const fencePending = !released && linkState === 'unproved' && data.fencePending === true;
        return { linkState, linkId, released, fencePending, confirmation: !released && data.nodes?.length > 0 &&
            (fencePending || releasedLinkState(linkState)) &&
            !view.suppressed.has(fencePending ? 'fence-commit' : 'release') && uuid(confirmation) ? confirmation : undefined };
    }

    function confirmDeleteReleased(view) {
        view.suppressed.add('released');
        // A bound release permits a new Preview. It does not acknowledge the
        // original DELETE as successful or clear a different kind of attempt.
        try {
            const storage = window.sessionStorage;
            if (storage?.getItem('c3.rebuild.pendingDelete') === view.id &&
                ['c3.rebuild.pendingApply', 'c3.rebuild.pendingReservePreparation'].every(key => storage.getItem(key) !== view.id)) {
                window.C3RebuildPreview?.finishApply?.(view.id);
            }
        } catch (_) { /* Keep the stock tab guard if its kind cannot be verified. */ }
    }

    function recoveryHeading(view, status, updatedAt) {
        const copy = view.kind === 'delete' ? deleteCopy : localCopy;
        return [format(copy.operation, { id: view.id }), status && copy[status === 'running' ? 'recordRunning' : 'recordUnknown'],
            recoveryDateText('lastUpdate', updatedAt)].filter(Boolean).join(' · ');
    }

    function renderDeleteDisposition(view) {
        const info = view.deleteInfo;
        const state = info?.linkState ?? 'unproved';
        deleteUi.database.textContent = [info?.linkId && format(deleteCopy.link, { id: info.linkId }), deleteCopy.linkState[state]].filter(Boolean).join(' · ');
        const guidance = state === 'committed' ? deleteCopy.nextNoRepeat : state === 'unproved' ? deleteCopy.nextUnproved
            : info.released ? deleteCopy.nextPreview : deleteCopy.waitForRelease;
        const syncNotice = info?.released && (view.releaseParticipants?.length
            ? format(deleteCopy.syncUsersAfterRelease, { nodes: view.releaseParticipants.join(', ') })
            : deleteCopy.syncUsersAfterReleaseCascade);
        deleteUi.next.textContent = [info?.released && deleteCopy.released, guidance, syncNotice].filter(Boolean).join(' ');
        deleteUi.release.replaceChildren();
        if (view.busy || !info?.confirmation) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm btn-outline';
        button.textContent = info.fencePending ? deleteCopy.fenceCommit : deleteCopy.release;
        button.onclick = event => {
            if (event.detail > 1 || !canUseRecovery(view) || view.deleteInfo !== info) return;
            return submitDeleteRecovery(view, { action: 'release', confirmation: info.confirmation });
        };
        deleteUi.release.append(button);
    }

    function renderOrdinaryRecovery(view) {
        const deleting = view.kind === 'delete';
        const ui = deleting ? deleteUi : { read: recoveryRead, status: recoveryStatus, nodes: recoveryNodes };
        if (deleting) renderDeleteDisposition(view);
        ui.read.disabled = view.busy;
        ui.status.textContent = view.message;
        ui.nodes.replaceChildren(...view.nodes.map(row => {
            const item = document.createElement('li');
            const result = document.createElement('div');
            const outcome = ['completed', 'dispatched'].includes(row.state) ? label(localCopy.result, row.reason) : '';
            const blocked = label({RETAINED_LOCK:localCopy.retainedLock,WRITER_BUSY:localCopy.writerBusy,
                ACTION_ALREADY_CLAIMED:localCopy.claimed},row.reason);
            const state = deleting && row.state === undefined ? '' : outcome || label(localCopy.state, row.state, localCopy.state.unknown);
            result.textContent = [recoveryNodeLabel(row), state].filter(Boolean).join(' · ');
            item.append(result);
            if (row.reason) {
                const reason = document.createElement('small');
                const detail = deleting ? label(deleteCopy.reason, row.reason) : '';
                reason.textContent = blocked || [detail, format(localCopy.reason, { code: row.reason })].filter(Boolean).join(' ');
                item.append(reason);
            }
            if (deleting && row.profileState) {
                const profile = document.createElement('div');
                profile.textContent = deleteCopy.profileState[row.profileState];
                item.append(profile);
            }
            if (!view.busy && row.action) {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn btn-sm btn-outline';
                button.textContent = localCopy.action[row.action];
                button.setAttribute('aria-label', `${button.textContent} · ${recoveryNodeLabel(row)}`);
                button.onclick = event => {
                    if (event.detail > 1 || !canUseRecovery(view) || !view.nodes.includes(row)) return;
                    return deleting ? submitDeleteRecovery(view, row) : submitOrdinaryRecovery(view, row);
                };
                const actions = document.createElement('div');
                actions.append(button);
                item.append(actions);
            }
            return item;
        }));
    }

    async function refreshOrdinaryRecovery(kind = 'apply') {
        const view = recoveryView, deleting = kind === 'delete';
        if (!view || deleting !== (view.kind === 'delete') || !canUseRecovery(view)) return;
        const opening = journalOpening;
        if (deleting) view.deleteInfo = undefined;
        Object.assign(view, { busy: true, message: localCopy.reading, nodes: withoutOffers(view.nodes) });
        renderOrdinaryRecovery(view);
        const session = window._networkCsrfToken;
        let reply;
        try { reply = await view.request(recoveryPath(view), { timeout: 60000, allowNotFound: true }); } catch (_) { /* Read only. */ }
        if (!activeRecovery(view) || deleting && (!journal.open || opening !== journalOpening)) return;
        const data = session === window._networkCsrfToken && reply?.status === 200 && reply.data;
        const deletion = deleting && readDeleteInfo(data, view);
        const nodes = data && (!deleting || deletion) && ordinaryRecoveryRows(data, view, deletion);
        if (deleting) {
            const roster = new Map(view.nodes.map(({ nodeId, nodeName }) => [nodeId, { nodeId, nodeName }]));
            if (nodes) {
                if (deletion.released) confirmDeleteReleased(view);
                // The directory may list only nodes with a recovery stage.
                // Keep the inspected roster when the release read returns none.
                if (nodes.length) view.releaseParticipants = nodes.map(row => row.nodeName || `#${row.nodeId}`);
                view.deleteInfo = deletion;
                for (const row of nodes) roster.set(row.nodeId, { ...row, nodeName: row.nodeName || roster.get(row.nodeId)?.nodeName });
                deleteUi.operation.textContent = recoveryHeading(view, data.status, data.updatedAt);
            }
            view.nodes = [...roster.values()];
            view.message = nodes ? deletion.released ? '' : view.suppressed.has('release') ? deleteCopy.releaseSent : nodes.length ? '' : deleteCopy.empty
                : reply?.status === 404 ? deleteCopy.unavailable : localCopy.readFailed;
            view.busy = false;
            renderOrdinaryRecovery(view);
            return;
        }
        if (nodes) {
            view.nodes = nodes;
            recoveryOperation.textContent = [format(localCopy.operation,{id:view.id}),recoveryRecordLabel(reply.data.status),
                recoveryDateText('lastUpdate',reply.data.updatedAt)].filter(Boolean).join(' · ');
        }
        Object.assign(view, { busy: false, message: nodes ? (nodes.length ? [recoveryDateText('unlockAt',reply.data.unlockAt),
            recoveryDateText('waitUntil',reply.data.waitUntil)].filter(Boolean).join(' ') : localCopy.empty)
            : reply?.status === 404 ? localCopy.unavailable : localCopy.readFailed });
        renderOrdinaryRecovery(view);
    }

    async function submitOrdinaryRecovery(view, { nodeId, nodeName, action, confirmation }) {
        const opening = journalOpening;
        if (!window.confirm(format(localCopy.confirm[action], { id: nodeName ? `${nodeName} (${nodeId})` : nodeId })) || !canUseRecovery(view)) return;
        Object.assign(view, { busy: true, message: localCopy.sending, nodes: withoutOffers(view.nodes) });
        renderOrdinaryRecovery(view);
        const key = actionKey(nodeId, action);
        let result = { nodeId, state: 'stop' }, message = localCopy.refused;
        try {
            const session = window._networkCsrfToken;
            const csrf = await view.getCsrf();
            if (csrf && session === window._networkCsrfToken && activeRecovery(view) && journal.open && journalOpening === opening) {
                // Retain the node/action fence even if another operation takes over while this reply is pending.
                view.suppressed.add(key);
                result = { nodeId, state: 'unknown' };
                message = '';
                const { status, data } = await view.request(`${recoveryPath(view)}/${nodeId}/${action}`, {
                    method: 'POST', csrf, body: { confirmed: true, confirmation }, timeout: 120000,
                });
                if (session === window._networkCsrfToken) {
                    // An intermediary's status (including a 4xx timeout) is not a node outcome.
                    if (status === 200 && data?.operationId === view.id && data.nodeId === nodeId &&
                        Object.keys(data).length === 4 && ['operationId', 'nodeId', 'state', 'reason'].every(key => Object.hasOwn(data, key))) {
                        const { state, reason } = data;
                        const success = state === (action === 'restart' ? 'dispatched' : 'completed') && reason === recoveryResults[action];
                        if (success || state === 'stop' && recoveryStops.has(reason) || state === 'unknown' && reason === 'ACTION_OUTCOME_UNKNOWN') {
                            result = { nodeId, state, reason };
                        }
                    }
                }
            }
        } catch (_) { /* Without an exact reply, a dispatched request remains unknown. */ }
        if (!activeRecovery(view)) return;
        if (result.state !== 'unknown') view.suppressed.delete(key);
        Object.assign(view, { busy: false, message, nodes: view.nodes.map(row => row.nodeId === nodeId ? {...result,nodeName:row.nodeName} : row) });
        renderOrdinaryRecovery(view);
    }

    async function submitDeleteRecovery(view, { nodeId, nodeName, action, confirmation }) {
        const opening = journalOpening, session = window._networkCsrfToken, info = view.deleteInfo;
        const current = () => activeRecovery(view) && journal.open && journalOpening === opening && session === window._networkCsrfToken;
        const release = action === 'release', fenceCommit = release && info.fencePending;
        const key = release ? fenceCommit ? 'fence-commit' : 'release' : actionKey(nodeId, action);
        const question = release ? format(fenceCommit ? deleteCopy.confirmFenceCommit : deleteCopy.confirmRelease, { id: view.id })
            : format(deleteCopy.confirm[action], { id: nodeName ? `${nodeName} (${nodeId})` : nodeId });
        if (view.suppressed.has(key) || !window.confirm(question) || !current() || view.busy) return;
        Object.assign(view, { busy: true, message: localCopy.sending, nodes: withoutOffers(view.nodes), deleteInfo: { ...info, confirmation: undefined } });
        renderOrdinaryRecovery(view);
        let result, message = localCopy.refused;
        try {
            const csrf = await view.getCsrf();
            if (csrf && current()) {
                // DELETE recovery actions are one-shot for this page, even after a close or an explicit refusal.
                view.suppressed.add(key);
                const suffix = release ? 'release' : `${nodeId}/${action}`;
                message = release ? fenceCommit ? deleteCopy.fenceCommitUnknown : deleteCopy.releaseUnknown : '';
                if (!release) result = { state: 'unknown' };
                const { status, data } = await view.request(`${recoveryPath(view)}/${suffix}`, {
                    method: 'POST', csrf, body: { confirmed: true, confirmation }, timeout: 120000,
                });
                if (!current()) return;
                if (status === 200 && data?.operationId === view.id) {
                    const { state, reason, profileState } = data;
                    if (release) {
                        if (fenceCommit && state === 'commit-fenced' && exactKeys(data, 'operationId', 'state')) {
                            message = deleteCopy.commitFenced;
                        } else if (!fenceCommit && state === 'released' && exactKeys(data, 'operationId', 'state', 'linkState') && data.linkState === info.linkState) {
                            confirmDeleteReleased(view);
                            view.deleteInfo.released = true;
                            message = '';
                        } else if (state === 'stop' && exactKeys(data, 'operationId', 'state', 'reason') &&
                            ['CONFIRMATION_STALE', 'RETAINED_LOCK', 'WRITER_BUSY', 'DELETE_RELEASE_UNPROVED',
                                'DELETE_PANEL_LIFETIME_UNPROVED', 'DELETE_PANEL_UNGUARDED', 'DELETE_PANEL_BOOT_CHANGED'].includes(reason)) {
                            message = [fenceCommit ? deleteCopy.fenceCommitUnknown : deleteCopy.releaseRefused,
                                label(deleteCopy.reason, reason), format(localCopy.reason, { code: reason })].filter(Boolean).join(' ');
                        }
                    } else if (data.nodeId === nodeId && (exactKeys(data, 'operationId', 'nodeId', 'state', 'reason') ||
                        label(deleteCopy.profileState, profileState) && exactKeys(data, 'operationId', 'nodeId', 'state', 'reason', 'profileState'))) {
                        const success = state === (action === 'restart' ? 'dispatched' : 'completed') && reason === recoveryResults[action];
                        if (success || state === 'stop' && (recoveryStops.has(reason) || label(deleteCopy.reason, reason)) ||
                            state === 'unknown' && reason === 'ACTION_OUTCOME_UNKNOWN') result = { state, reason, profileState };
                    }
                }
            }
        } catch (_) { /* A lost reply never authorizes a resend. */ }
        if (!current()) return;
        Object.assign(view, { busy: false, message, nodes: result ? view.nodes.map(row => row.nodeId === nodeId
            ? { nodeId, nodeName: row.nodeName, ...result } : row) : view.nodes });
        renderOrdinaryRecovery(view);
    }

    recoveryRead?.addEventListener('click', () => refreshOrdinaryRecovery());
    deleteUi?.read?.addEventListener('click', () => refreshOrdinaryRecovery('delete'));
    function bindOrdinaryApplyRecovery(id, isCurrent, request, getCsrf, suppressed, directory = false) {
        if (!recoveryRead || !localCopy || !uuid(id) || !isCurrent()) return;
        if (recoveryView?.id !== id || recoveryView.kind === 'delete') {
            if (recoveryView?.kind === 'delete') clearOrdinaryApplyRecovery();
            if (!directory && (lastDetail?.kind !== 'apply' || lastDetail.operationId !== id)) render('unknown');
            recoveryView = { id, isCurrent, request, getCsrf, suppressed, nodes: [], message: '', busy: false };
            recoveryPanel.hidden = false;
            recoveryOperation.textContent = format(localCopy.operation, { id });
            renderOrdinaryRecovery(recoveryView);
        }
        const view = recoveryView;
        return () => {
            if (!activeRecovery(view)) return false;
            openJournal();
            return true;
        };
    }

    // No sessionStorage ID or generic journal is needed for discovery.
    function bindOrdinaryRecoveryDirectory(request,getCsrf) {
        const directory=document.getElementById('rebuildRecoveryDirectory');
        if(!localCopy||!directory)return;
        const rows=document.getElementById('rebuildRecoveryDirectoryRows'), status=document.getElementById('rebuildRecoveryDirectoryStatus');
        const more=document.getElementById('rebuildRecoveryDirectoryMore'), refresh=document.getElementById('rebuildRecoveryDirectoryRead');
        const original=journal.querySelector('[data-original-journal]');
        let next, generation=0;
        const suppressed=new Map(), deleteSuppressed=new Map();
        async function page(after) {
            const turn=++generation, session=window._networkCsrfToken;
            status.textContent=localCopy.reading;
            rows.replaceChildren();
            more.hidden=true;
            refresh.disabled=true;
            try {
                const reply=await request('/rebuild/ordinary-recovery'+(after?`?after=${after}`:''),{timeout:15000});
                if(turn!==generation||session!==window._networkCsrfToken)return;
                const {operations,next:cursor}=reply?.data??{};
                if(reply.status!==200||!Array.isArray(operations)||operations.length>24||cursor!==null&&!uuid(cursor))throw new Error();
                const items=[];
                for(const op of operations){
                    if(!uuid(op?.operationId)||!['running','unknown'].includes(op.status)||!recoveryTime(op.updatedAt)||
                        !Array.isArray(op.nodes)||!op.nodes.length||op.nodes.length>16||!op.nodes.every(row=>recoveryNodeId(row?.nodeId)))throw new Error();
                    if(op.kind!==undefined&&op.kind!=='delete')throw new Error();
                    const deleting=op.kind==='delete';
                    const item=document.createElement('li'), button=document.createElement('button'), heading=document.createElement('div');
                    heading.textContent=recoveryHeading({id:op.operationId,kind:op.kind},op.status,op.updatedAt);
                    const roster=document.createElement('p');
                    roster.textContent=op.nodes.map(recoveryNodeLabel).join('; ');
                    button.type='button'; button.className='btn btn-sm btn-outline'; button.textContent=deleting?deleteCopy.inspect:localCopy.inspect;
                    button.onclick=()=>{
                        if(turn!==generation||session!==window._networkCsrfToken||journal.open||recoveryView?.busy)return;
                        const previous=recoveryView;
                        const ledger=deleting?deleteSuppressed:suppressed;
                        const fence=(!deleting&&previous?.kind!=='delete'&&previous?.id===op.operationId?previous.suppressed:ledger.get(op.operationId))??new Set();
                        ledger.set(op.operationId,fence);
                        clearOrdinaryApplyRecovery();
                        const isCurrent=()=>session===window._networkCsrfToken;
                        if(deleting){
                            recoveryView={id:op.operationId,kind:'delete',opening:journalOpening+1,isCurrent,request,getCsrf,suppressed:fence,message:'',busy:false,
                                nodes:op.nodes.map(({nodeId,nodeName})=>({nodeId,nodeName:node({nodeName},false)}))};
                            deletePanel.hidden=false;
                            deleteUi.operation.textContent=heading.textContent;
                            openJournal();
                        }else{
                            const open=bindOrdinaryApplyRecovery(op.operationId,isCurrent,request,getCsrf,fence,true);
                            if(!open?.())return;
                        }
                        const shown=recoveryView;
                        if(original)original.hidden=true;
                        journal.addEventListener('close',()=>{
                            if(journal.open&&recoveryView&&recoveryView!==shown&&(deleting||recoveryView.kind==='delete'))return;
                            if(original)original.hidden=false;
                            if(recoveryView!==shown)return;
                            clearOrdinaryApplyRecovery();
                            if(previous?.kind!=='delete'&&previous?.isCurrent()){
                                recoveryView=previous;
                                recoveryPanel.hidden=false;
                                recoveryOperation.textContent=format(localCopy.operation,{id:previous.id});
                                renderOrdinaryRecovery(previous);
                            }
                        },{once:true});
                        void refreshOrdinaryRecovery(deleting?'delete':'apply');
                    };
                    item.append(heading,roster,button);items.push(item);
                }
                rows.replaceChildren(...items);
                status.textContent=items.length?'':localCopy.directoryEmpty;
                next=cursor; more.hidden=!next;
            } catch (_) {
                if(turn===generation)status.textContent=localCopy.readFailed;
            } finally { if(turn===generation)refresh.disabled=false; }
        }
        refresh.addEventListener('click',()=>{void page();});
        more.addEventListener('click',()=>{if(next)void page(next);});
        directory.addEventListener('toggle',()=>{if(directory.open&&!generation)void page();});
    }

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
    window.C3RebuildProgress = Object.freeze({ track, restore, resolvedApplyStatus, resolutionStatus, watchResolution, newId, headers, observe, resume, watchSetup, setupEvents, setupLogLabel, waiting, paintMaintenance,
        bindOrdinaryApplyRecovery, bindOrdinaryRecoveryDirectory, clearOrdinaryApplyRecovery });
})();
