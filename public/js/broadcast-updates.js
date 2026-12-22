(() => {
    'use strict';
    const get = id => document.getElementById(id);
    const panel = get('broadcastUpdates');
    if (!panel) return;

    const base = '/panel/broadcast-updates';
    const storageKey = 'c3.broadcastUpdates.v1';
    const words = JSON.parse(panel.dataset.words);
    const idValid = id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(id) && id !== 'current';
    const kindValid = kind => kind === 'xray' || kind === 'agent';
    const active = status => status === 'queued' || status === 'running';
    const terminal = new Set(['skipped', 'succeeded', 'failed', 'rolled-back', 'stopped']);
    const versionValid = value => typeof value === 'string' && value.length <= 64 && /^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$/.test(value);
    const known = (catalogue, code) => typeof code === 'string' && Object.hasOwn(catalogue, code);
    const ownText = (catalogue, code, fallback) => known(catalogue, code) ? catalogue[code] : fallback;
    const nameText = value => typeof value === 'string' && value.trim() ? value.slice(0, 200) : words.unnamedNode;
    const validOperation = value => value && idValid(value.operationId) && kindValid(value.kind)
        && typeof value.status === 'string' && Array.isArray(value.rows);
    const sameRoster = (value, ids) => {
        if (value.rows.length !== ids.length) return false;
        const returned = new Set(value.rows.map(row => row?.nodeId));
        return returned.size === ids.length && ids.every(id => returned.has(id));
    };

    const selector = get('nodeSelector');
    const buttons = { xray: get('broadcastUpdateXray'), agent: get('broadcastUpdateAgent') };
    const dialog = get('broadcastUpdateDialog'), form = get('broadcastUpdateForm');
    const canary = get('broadcastUpdateCanary'), wave = get('broadcastUpdateWave'), version = get('broadcastUpdateVersion');
    const confirm = get('broadcastUpdateConfirm'), refresh = get('broadcastUpdateRefresh');
    const message = get('broadcastUpdateMessage'), result = get('broadcastUpdateResult'), rows = get('broadcastUpdateRows');
    const meter = result.querySelector('progress'), percent = result.querySelector('[data-progress-percent]');
    const stage = result.querySelector('[data-progress-text]');

    let marker, operation, draft, timer;
    let reading = false, submitting = false, ready = false, notice = words.checking;
    try {
        const stored = JSON.parse(sessionStorage.getItem(storageKey));
        if (kindValid(stored?.kind)) {
            if (idValid(stored.id)) marker = { kind: stored.kind, id: stored.id };
            else if (stored.pending === true && Array.isArray(stored.nodeIds) && stored.nodeIds.length
                && stored.nodeIds.every(idValid) && new Set(stored.nodeIds).size === stored.nodeIds.length) {
                marker = { kind: stored.kind, pending: true, before: idValid(stored.before) ? stored.before : null, nodeIds: stored.nodeIds };
            }
        }
    } catch (_) { /* Current operation can still be read from the server. */ }

    function saveMarker(value) {
        marker = value;
        try {
            if (value) sessionStorage.setItem(storageKey, JSON.stringify(value));
            else sessionStorage.removeItem(storageKey);
        } catch (_) { /* Storage can be blocked; keep the in-page fence. */ }
    }

    function selected() {
        const nodes = new Map();
        for (const chip of selector.querySelectorAll('[data-node-id][aria-pressed="true"]')) {
            if (idValid(chip.dataset.nodeId)) nodes.set(chip.dataset.nodeId, nameText(chip.querySelector('.chip-name')?.textContent));
        }
        return nodes;
    }

    function canStart() {
        return ready && !reading && !submitting && !marker?.pending && Boolean(panel.dataset.csrfToken)
            && (!operation || terminal.has(operation.status));
    }

    function sync() {
        const nodes = selected();
        const available = canStart();
        for (const button of Object.values(buttons)) button.disabled = !available || !nodes.size;
        const text = notice || (available && !nodes.size ? words.selectNodes : '');
        if (message.textContent !== text) message.textContent = text;
        refresh.hidden = !(marker?.pending || !ready || (operation && !terminal.has(operation.status) && !active(operation.status)));
        refresh.disabled = reading || submitting;
        confirm.disabled = !draft || !available || !draft.nodes.has(canary.value);
    }

    function render(value) {
        operation = value;
        if (!value) {
            result.hidden = true;
            delete result.dataset.operationId;
            rows.replaceChildren();
            return;
        }
        result.hidden = false;
        result.dataset.operationId = value.operationId;
        result.dataset.status = known(words.status, value.status) ? value.status : 'unknown';
        const text = `${words[value.kind]} · ${ownText(words.status, value.status, words.status.unknown)}`;
        if (stage.textContent !== text) stage.textContent = text;
        const amount = typeof value.progress === 'number' ? value.progress : value.progress?.percent;
        if (Number.isFinite(amount) && amount >= 0 && amount <= 100) {
            meter.value = amount;
            percent.textContent = `${Math.floor(amount)}%`;
        } else {
            meter.removeAttribute('value');
            percent.textContent = '';
        }
        const seen = new Set();
        const table = [];
        for (const row of value.rows) {
            if (!idValid(row?.nodeId) || seen.has(row.nodeId)) continue;
            seen.add(row.nodeId);
            const tr = document.createElement('tr');
            const status = ownText(words.status, row.status, words.status.unknown);
            tr.dataset.status = known(words.status, row.status) ? row.status : 'unknown';
            const reason = row.reason == null || row.reason === '' ? words.emptyValue
                : ownText(words.reason, row.reason, words.otherReason);
            const cells = [nameText(row.nodeName), versionValid(row.currentVersion) ? row.currentVersion : words.emptyValue,
                versionValid(row.targetVersion) ? row.targetVersion : words.emptyValue, status, reason];
            for (const [index, label] of cells.entries()) {
                const cell = document.createElement(index ? 'td' : 'th');
                if (!index) cell.scope = 'row';
                cell.textContent = label;
                tr.append(cell);
            }
            table.push(tr);
        }
        rows.replaceChildren(...table);
    }

    function request(path, method = 'GET', body) {
        const headers = { Accept: 'application/json' };
        if (method === 'POST') {
            headers['Content-Type'] = 'application/json';
            headers['X-CSRF-Token'] = panel.dataset.csrfToken;
        }
        return fetch(path, { method, headers, credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store',
            signal: AbortSignal.timeout(15_000), ...(body && { body: JSON.stringify(body) }) });
    }

    function track(value) {
        saveMarker({ kind: value.kind, id: value.operationId });
        render(value);
    }

    function schedule() {
        clearTimeout(timer);
        if (operation && active(operation.status) && !marker?.pending) timer = setTimeout(read, ready ? 1500 : 3500);
    }

    async function read() {
        if (reading || submitting || dialog.open) return;
        clearTimeout(timer);
        reading = true;
        sync();
        // At most one read in flight, and no submit can overtake it.
        const expected = marker;
        try {
            const res = await request(`${base}/${expected?.id || 'current'}`);
            if (res.status !== 200) throw Error();
            const { operation: value } = await res.json();
            if (value === null && !expected) render(null);
            else {
                if (!validOperation(value)) throw Error();
                if (expected?.id && (expected.id !== value.operationId || expected.kind !== value.kind)) throw Error();
                if (expected?.pending && (expected.before === value.operationId || expected.kind !== value.kind
                    || !sameRoster(value, expected.nodeIds))) throw Error();
                track(value);
            }
            ready = true;
            notice = '';
        } catch (_) {
            ready = false;
            notice = expected?.pending ? words.outcomeUnknown : words.unavailable;
        } finally {
            reading = false;
            sync();
            schedule();
        }
    }

    function open(kind) {
        const nodes = selected();
        if (!canStart() || dialog.open || !nodes.size) return;
        draft = { kind, nodes };
        get('broadcastUpdateTitle').textContent = words[kind];
        get('broadcastUpdateSelection').textContent = `${nodes.size} · ${Array.from(nodes.values()).join(', ')}`;
        const option = (id, label) => {
            const el = document.createElement('option');
            el.value = id;
            el.textContent = label;
            return el;
        };
        canary.replaceChildren(option('', words.chooseCanary), ...Array.from(nodes, ([id, name]) => option(id, name)));
        canary.value = '';
        wave.max = String(nodes.size);
        wave.value = '1';
        version.value = '';
        sync();
        dialog.showModal();
    }

    async function submit(event) {
        event.preventDefault();
        if (!dialog.open || !draft || !canStart() || !form.reportValidity()) return;
        const { kind, nodes } = draft;
        const nodeIds = [...nodes.keys()], actual = selected();
        const canaryId = canary.value, waveSize = Number(wave.value), targetVersion = version.value.trim();
        if (nodeIds.length !== actual.size || !nodeIds.every(id => actual.has(id)) || !nodes.has(canaryId)
            || !Number.isInteger(waveSize) || waveSize < 1 || waveSize > nodeIds.length || targetVersion.length > 64) return;

        const previous = marker;
        // Retain only the matching selectors, not form contents or session credentials.
        saveMarker({ kind, pending: true, before: previous?.id ?? null, nodeIds });
        submitting = true;
        notice = words.starting;
        draft = undefined;
        dialog.close();
        sync();
        let reconcile = false;
        try {
            const res = await request(base, 'POST', { kind, nodeIds, canaryId, waveSize, ...(targetVersion && { targetVersion }) });
            if (res.status === 202) {
                const { operation: value } = await res.json();
                if (!validOperation(value) || value.kind !== kind || value.operationId === previous?.id || !sameRoster(value, nodeIds)) throw Error();
                track(value);
                notice = '';
            } else if ([400, 401, 403, 404, 409, 422, 429].includes(res.status)) {
                saveMarker(previous);
                notice = res.status === 409 ? words.conflict : words.refused;
                ready = false;
                if (res.status === 409) {
                    saveMarker(undefined);
                    reconcile = true;
                }
            } else throw Error();
        } catch (_) {
            // No POST replay after an absent, malformed or mismatched acknowledgement.
            notice = words.outcomeUnknown;
            ready = false;
            reconcile = true;
        } finally {
            submitting = false;
            sync();
            if (reconcile) void read();
            else schedule();
        }
    }

    for (const [kind, button] of Object.entries(buttons)) button.addEventListener('click', () => open(kind));
    selector.addEventListener('broadcast-selection-change', sync);
    canary.addEventListener('change', sync);
    get('broadcastUpdateCancel').addEventListener('click', () => dialog.close());
    form.addEventListener('submit', submit);
    refresh.addEventListener('click', read);
    void read();
})();
