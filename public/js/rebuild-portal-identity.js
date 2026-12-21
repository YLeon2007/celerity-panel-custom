(() => {
    const card = document.querySelector('[data-portal-identity]');
    if (!card) return;
    const { nodeId, csrf } = card.dataset;
    if (!/^[a-f0-9]{24}$/.test(nodeId) || !csrf) return;
    const rotationOnly = card.dataset.rotationOnly !== undefined;
    const setupSummary = document.getElementById('setupIdentityCard');
    const url = `/panel/nodes/${nodeId}/portal-identity`;
    const messages = JSON.parse(card.dataset.messages);
    const status = card.querySelector('[data-identity-status]');
    const endpoint = card.querySelector('[data-identity-endpoint]');
    const pinned = card.querySelector('[data-identity-pinned]');
    const observed = card.querySelector('[data-identity-observed]');
    const form = card.querySelector('[data-identity-confirm]');
    const help = form.querySelector('[data-identity-help]');
    const input = form.querySelector('input');
    const enrollButton = form.querySelector('button[type="submit"]');
    const probeButton = card.querySelector('[data-identity-probe]');
    const recheck = card.querySelector('[data-identity-recheck]');
    const recheckButton = recheck.querySelector('button');
    const dialog = card.querySelector('[data-identity-rotation]');

    const refusals = new Map([
        ['PORTAL_IDENTITY_INVALID', 'invalid'], ['PORTAL_IDENTITY_KEY_MISMATCH', 'mismatch'],
        ['PORTAL_IDENTITY_MACHINE_MISMATCH', 'machineMismatch'],
        ['PORTAL_IDENTITY_ENDPOINT_CHANGED', 'changed'], ['PORTAL_IDENTITY_BUSY', 'busy'],
        ['REBUILD_BUSY', 'busy'], ['REBUILD_L2TP_ACCOUNTS_BLOCKED', 'pendingAccounts'],
        ['REBUILD_LOCK_LOST', 'changed'],
        ['PORTAL_IDENTITY_ALREADY_SET', 'alreadySet'], ['PORTAL_IDENTITY_IN_USE', 'inUse'],
    ]);
    const fingerprint = value => typeof value === 'string'
        && /^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048](?![\s\S])/.test(value);
    const endpointTag = value => typeof value === 'string' && /^"[a-f0-9]{64}"(?![\s\S])/.test(value);
    const actionable = () => view?.status === 'pinned' || (!rotationOnly && view?.status === 'unbound');
    let view = null, working = false, refreshPending = false;

    const show = (key, binding) => {
        const label = binding && messages.bindingIdentifier.replace('{id}', binding);
        status.textContent = label ? `${messages[key]} ${label}` : messages[key];
    };
    const showFingerprint = (element, value) => {
        element.querySelector('code').textContent = value ?? '';
        element.hidden = !value;
    };
    const request = (path, options) => fetch(path, { credentials: 'same-origin', mode: 'same-origin',
        cache: 'no-store', redirect: 'error', ...options });
    const post = (path, body, tag) => request(path, { method: 'POST', headers: {
        'Content-Type': 'application/json', 'X-CSRF-Token': csrf, ...(tag ? { 'If-Match': tag } : {}),
    }, body: JSON.stringify(body) });

    async function readback() {
        view = null;
        try {
            const response = await request(url, { method: 'GET' });
            if (!response.ok) return;
            const data = await response.json();
            if (data?.nodeId !== nodeId || !['unbound', 'pinned', 'review'].includes(data.status)
                || !endpointTag(data.endpointTag) || (data.status === 'pinned' && !fingerprint(data.pinnedFingerprint))
                || typeof data.endpoint?.host !== 'string' || typeof data.endpoint.username !== 'string'
                || !Number.isInteger(data.endpoint.port)) return;
            view = data;
        } catch { /* A later recheck is read-only. */ }
    }

    function render({ key, recheckOnly = false, binding } = {}) {
        // Reveal the extra control only after a canonical pinned read. Once
        // visible, keep its recheck available instead of falling back to a
        // possibly stale Auto Setup summary after a failed readback.
        if (rotationOnly && view?.status === 'pinned') card.hidden = false;
        if (setupSummary) setupSummary.hidden = !card.hidden;
        show(key ?? view?.status ?? 'unavailable', binding);
        form.hidden = recheckOnly || !actionable();
        recheck.hidden = !recheckOnly && view !== null;
        endpoint.hidden = !view;
        if (view) {
            const { host, port, username } = view.endpoint;
            endpoint.querySelector('code').textContent = `${username}@${host.includes(':') ? `[${host}]` : host}:${port}`;
        }
        showFingerprint(pinned, view?.status === 'pinned' ? view.pinnedFingerprint : null);
        enrollButton.textContent = messages[view?.status === 'pinned' ? 'checkPinned' : 'confirm'];
        help.textContent = messages[view?.status === 'pinned' ? 'pinnedHelp' : 'help'];
    }

    function setWorking(active) {
        working = active;
        enrollButton.disabled = probeButton.disabled = input.disabled = recheckButton.disabled = active;
    }

    async function run(message, action, fallback) {
        setWorking(true);
        showFingerprint(observed, null);
        show(message);
        let result = fallback;
        try { result = await action(); }
        catch { /* Unexpected failures use the action's safe fallback. */ }
        finally {
            setWorking(false);
            render(result);
            if (refreshPending) {
                refreshPending = false;
                void refresh();
            }
        }
    }

    const refresh = async () => {
        if (working) return;
        input.value = '';
        await run('loading', readback);
    };

    const stale = () => ({ key: 'changed', recheckOnly: true });
    const uncertain = { key: 'uncertain', recheckOnly: true };
    const samePin = original => view?.endpointTag === original.endpointTag
        && view.status === 'pinned' && view.pinnedFingerprint === original.pinnedFingerprint;

    async function errorFrom(response) {
        if (response.status < 400 || response.status >= 500) return null;
        try { return (await response.json())?.error; }
        catch { return null; }
    }

    function refusal(error) {
        const key = refusals.get(error?.code);
        if (!key) return undefined;
        if (key === 'changed') return stale();
        const types = error.detail?.bindings;
        const binding = key === 'inUse' && Array.isArray(types)
            ? Object.entries(messages.bindingTypes).filter(([id]) => types.includes(id)).map(([, label]) => label).join(', ') : undefined;
        return { key, binding };
    }

    function askForReplacement(oldPin, newPin) {
        dialog.querySelector('[data-identity-was] code').textContent = oldPin;
        dialog.querySelector('[data-identity-now] code').textContent = newPin;
        dialog.returnValue = '';
        dialog.showModal();
        return new Promise(resolve => {
            dialog.addEventListener('close', () => resolve(dialog.returnValue === 'yes'), { once: true });
        });
    }

    async function replaceIfApproved(original, detail) {
        const oldPin = detail?.pinnedFingerprint;
        const newPin = detail?.observedFingerprint;
        if (original.status !== 'pinned' || original.pinnedFingerprint !== oldPin
            || !fingerprint(newPin) || oldPin === newPin) {
            await readback();
            return { key: 'keyChanged', recheckOnly: true };
        }
        // A conflict body does not grant authority over a newly saved endpoint or pin.
        await readback();
        if (!samePin(original)) return stale();
        input.value = newPin;
        showFingerprint(observed, newPin);
        show('keyChanged');
        if (!await askForReplacement(oldPin, newPin)) return { key: 'rotationCancelled' };
        show('working');
        await readback();
        if (!samePin(original)) {
            showFingerprint(observed, null);
            return stale();
        }
        return submit(original, { replace: true, expectedPin: oldPin, sshHostKeySha256: newPin });
    }

    async function submit(original, body) {
        let response;
        try { response = await post(url, body, original.endpointTag); }
        catch { /* Reconcile a lost reply with a read. */ }
        const error = response && await errorFrom(response);
        if (response?.status === 409 && error?.code === 'PORTAL_IDENTITY_KEY_CHANGED' && !body.replace) {
            return replaceIfApproved(original, error.detail);
        }
        await readback();
        showFingerprint(observed, null);
        if (view && view.endpointTag !== original.endpointTag) return stale();
        if (response?.status === 409 && error?.code === 'PORTAL_IDENTITY_KEY_CHANGED') {
            // A second conflict requires a new operator action and new consent.
            return { key: 'keyChanged', recheckOnly: true };
        }
        const verdict = refusal(error);
        if (verdict) return verdict;
        if (view?.status === 'review') return undefined;
        if (view?.status === 'pinned' && (body.sshHostKeySha256
            ? view.pinnedFingerprint === body.sshHostKeySha256 : response?.ok && original.status === 'unbound')) {
            return undefined;
        }
        return uncertain;
    }

    async function probe(original) {
        try {
            const response = await post(`${url}/probe`, {});
            if (!response.ok) {
                const error = await errorFrom(response);
                if (response.status === 409 && error?.code === 'PORTAL_IDENTITY_KEY_CHANGED') {
                    return await replaceIfApproved(original, error.detail);
                }
                if (error?.code === 'PORTAL_IDENTITY_ENDPOINT_CHANGED') await readback();
                return refusal(error) ?? { key: 'probeUnavailable' };
            }
            const data = await response.json();
            if (!fingerprint(data?.fingerprint) || !endpointTag(data.endpointTag)) return { key: 'probeUnavailable' };
            if (data.endpointTag !== original.endpointTag || data.pinnedFingerprint !== (original.pinnedFingerprint ?? null)) {
                await readback();
                return stale();
            }
            const changed = original.status === 'pinned' && original.pinnedFingerprint !== data.fingerprint;
            if (changed !== data.changed) return { key: 'probeUnavailable' };
            if (changed) {
                return await replaceIfApproved(original, { pinnedFingerprint: data.pinnedFingerprint, observedFingerprint: data.fingerprint });
            }
            input.value = data.fingerprint;
            showFingerprint(observed, data.fingerprint);
            return { key: original.status === 'pinned' ? 'probeMatches' : 'probeObserved' };
        } catch { return { key: 'probeUnavailable' }; }
    }

    form.addEventListener('submit', event => {
        event.preventDefault();
        if (rotationOnly || working || form.hidden || !actionable()) return;
        const value = input.value;
        if (value !== '' && !fingerprint(value)) return show('invalid');
        const original = view;
        input.value = '';
        void run('working', () => submit(original, value === '' ? {} : { sshHostKeySha256: value }), uncertain);
    });
    probeButton.addEventListener('click', () => {
        if (working || form.hidden || !actionable()) return;
        const original = view;
        void run('probing', () => probe(original), { key: 'probeUnavailable' });
    });
    recheckButton.addEventListener('click', refresh);
    card.addEventListener('c3:identity-refresh', () => {
        if (working) refreshPending = true;
        else void refresh();
    });
    void refresh();
})();
