(() => {
    'use strict';

    const card = document.getElementById('setupIdentityCard');
    const dialog = document.getElementById('setupIdentityDialog');
    if (!dialog) return;

    const wizard = dialog.dataset.scope === 'wizard';
    const states = JSON.parse(dialog.dataset.states);
    const reasons = JSON.parse(dialog.dataset.reasons);
    const nodeIdValid = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);
    const taskIdValid = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
    const canonicalFingerprint = value => typeof value === 'string' &&
        /^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048](?![\s\S])/.test(value);
    const hasEndpointText = value => typeof value === 'string' && value.length > 0 && value.length <= 255 &&
        !/[\s\p{Cc}\p{Cf}]/u.test(value);
    const unavailable = Object.freeze({ status: 'unavailable' });
    const readModel = data => {
        if (!data || !['unbound', 'pinned', 'review'].includes(data.status) || typeof data.cardTag !== 'string' ||
            !/^"[a-f0-9]{64}"(?![\s\S])/.test(data.cardTag)) return unavailable;
        const { status, cardTag, pinnedFingerprint, trustSource } = data;
        const { host, port, username } = data.endpoint ?? {};
        if (!hasEndpointText(host) || !hasEndpointText(username) || !Number.isInteger(port) || port < 1 || port > 65535 ||
            (status === 'pinned' ? !canonicalFingerprint(pinnedFingerprint) : pinnedFingerprint !== undefined) ||
            (trustSource !== undefined && (status !== 'pinned' || !['tofu', 'fingerprint'].includes(trustSource)))) return unavailable;
        return { status, endpoint: { host, port, username }, cardTag, pinnedFingerprint, trustSource };
    };

    const start = document.getElementById('setupIdentityStart');
    const fingerprint = document.getElementById('setupIdentityFingerprint');
    const tofu = document.getElementById('setupIdentityTofu');
    const choice = dialog.querySelector('[data-setup-identity-choice]');
    const endpointLine = dialog.querySelector('[data-setup-identity-endpoint]');
    let attempt, revision = 0;

    function paint(root, { status, pinnedFingerprint, trustSource }) {
        root.dataset.status = status;
        root.querySelector('[data-setup-identity-status]').textContent = states[status];
        const pin = root.querySelector('[data-setup-identity-pin]');
        pin.hidden = status !== 'pinned';
        pin.querySelector('code').textContent = pinnedFingerprint ?? '';
        pin.querySelector('span').textContent = trustSource ? states[trustSource] : '';
    }

    async function readIdentity(nodeId, signal, taskId) {
        let model = unavailable;
        try {
            if (!nodeIdValid(nodeId) || (wizard && !taskIdValid(taskId))) return model;
            const path = wizard ? `/panel/wizard/progress/${taskId}/nodes/${nodeId}/identity` : `/panel/nodes/${nodeId}/setup-identity`;
            const url = new URL(path, location.origin).href;
            const timeout = AbortSignal.timeout(8000);
            const res = await fetch(url, {
                method: 'GET', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
                headers: { Accept: 'application/json' }, signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
            });
            if ((res.status === 200 || res.status === 409) && res.url === url && !res.redirected &&
                /^application\/json(?:\s*;|$)/i.test(res.headers.get('content-type') ?? '')) {
                const data = await res.json();
                if (res.status === 200) model = readModel(data);
                else if (data?.code === 'SETUP_IDENTITY_REVIEW') model = { status: 'review' };
            }
        } catch { /* Unavailable is not evidence of an unbound or pinned card. */ }
        return model;
    }

    async function refresh(nodeId, signal) {
        if (wizard || !card) return unavailable;
        const readRevision = ++revision;
        const model = await readIdentity(nodeId, signal);
        if (signal?.aborted || readRevision !== revision) return unavailable;
        paint(card, model);
        return model;
    }

    function permit() {
        if (!dialog.open || !attempt?.model) return false;
        const { status, cardTag } = attempt.model;
        if (status === 'pinned') return { cardTag };
        if (status !== 'unbound') return false;
        if (fingerprint.value) return canonicalFingerprint(fingerprint.value) && { cardTag, identity: { fingerprint: fingerprint.value } };
        return tofu.checked && { cardTag, identity: { trustOnFirstUse: true } };
    }

    function syncChoice() {
        tofu.disabled = Boolean(fingerprint.value);
        if (tofu.disabled) tofu.checked = false;
        start.disabled = !permit();
    }

    function paintDialog(model) {
        paint(dialog, model);
        const canStart = model.status === 'unbound' || model.status === 'pinned';
        endpointLine.hidden = !model.endpoint;
        for (const field of ['host', 'port', 'username']) {
            endpointLine.querySelector(`[data-${field}]`).textContent = model.endpoint?.[field] ?? '';
        }
        dialog.querySelector('[data-setup-identity-explain]').hidden = !canStart;
        dialog.querySelector('[data-setup-identity-effects]').hidden = !canStart;
        choice.hidden = model.status !== 'unbound';
        syncChoice();
    }

    function finish(approval = null) {
        const current = attempt;
        if (!current) return;
        attempt = null;
        current.read.abort();
        fingerprint.value = '';
        tofu.checked = false;
        start.disabled = true;
        if (dialog.open) dialog.close();
        current.resolve(approval);
    }

    function confirmSetup(nodeId, { taskId, type, name } = {}) {
        if (attempt || dialog.open) return null;
        if (wizard && !['xray', 'hysteria'].includes(type)) return null;
        return new Promise(resolve => {
            const current = { read: new AbortController(), resolve };
            attempt = current;
            fingerprint.value = '';
            tofu.checked = false;
            if (wizard) {
                dialog.querySelector('[data-setup-identity-name]').textContent = name ? ` — ${name}` : '';
                dialog.querySelector('[data-setup-identity-effects]').textContent =
                    type === 'xray' ? dialog.dataset.xrayEffects : dialog.dataset.hysteriaEffects;
            }
            paintDialog({ status: 'loading' });
            try { dialog.showModal(); } catch { finish(); return; }
            const read = wizard ? readIdentity(nodeId, current.read.signal, taskId) : refresh(nodeId, current.read.signal);
            void read.then(model => {
                if (attempt !== current || !dialog.open) return;
                current.model = model;
                paintDialog(model);
            });
        });
    }

    fingerprint.addEventListener('input', syncChoice);
    tofu.addEventListener('change', syncChoice);
    start.addEventListener('click', () => { const approval = permit(); if (approval) finish(approval); });
    document.getElementById('setupIdentityCancel').addEventListener('click', () => finish());
    dialog.addEventListener('cancel', event => { event.preventDefault(); finish(); });
    dialog.addEventListener('close', () => { if (!dialog.open) finish(); });
    window.addEventListener('pagehide', () => finish());
    function reason(code, details) {
        if (typeof code !== 'string' || !Object.hasOwn(reasons, code)) return undefined;
        const base = reasons[code];
        if (code !== 'SETUP_IDENTITY_LINKED' && code !== 'SETUP_IDENTITY_CLASSIC_LINKED') return base;
        const links = details?.links ?? details?.error?.links;
        if (!Array.isArray(links)) return base;
        const names = [...new Set(links.slice(0, 5).filter(row => nodeIdValid(row?.id)).map(({ id, name }) =>
            typeof name === 'string' && name.length <= 160 && name.trim() && !/[\p{Cc}\p{Cf}]/u.test(name) ? name.trim() : id))];
        return names.length ? `${base} ${dialog.dataset.linkLabel} ${names.join(', ')}` : base;
    }

    window.C3SetupIdentity = Object.freeze({ confirm: confirmSetup, refresh, reason });
})();
