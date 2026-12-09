(() => {
    const card = document.querySelector('[data-portal-identity]');
    if (!card) return;
    const { nodeId, csrf } = card.dataset;
    if (!/^[a-f0-9]{24}$/.test(nodeId) || !csrf) return;
    const url = `/panel/nodes/${nodeId}/portal-identity`;
    const messages = JSON.parse(card.dataset.messages);
    const status = card.querySelector('[data-identity-status]');
    const endpoint = card.querySelector('[data-identity-endpoint]');
    const target = endpoint.querySelector('code');
    const form = card.querySelector('[data-identity-confirm]');
    const input = form.querySelector('input');
    const confirm = form.querySelector('button');
    const recheck = card.querySelector('[data-identity-recheck]');
    const recheckButton = recheck.querySelector('button');
    const refusals = new Map([
        ['PORTAL_IDENTITY_INVALID', 'invalid'], ['PORTAL_IDENTITY_KEY_MISMATCH', 'mismatch'],
        ['PORTAL_IDENTITY_ENDPOINT_CHANGED', 'changed'], ['REBUILD_BUSY', 'busy'],
        ['REBUILD_L2TP_ACCOUNTS_BLOCKED', 'busy'], ['PORTAL_IDENTITY_ALREADY_SET', 'review'],
    ]);
    let view, working = false;
    const show = key => { status.textContent = messages[key]; };
    const request = options => fetch(url, { credentials: 'same-origin', mode: 'same-origin',
        cache: 'no-store', redirect: 'error', ...options });

    async function readback() {
        view = null;
        const response = await request({ method: 'GET' });
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (data?.nodeId !== nodeId || !['unbound', 'pinned', 'review'].includes(data.status)
            || typeof data.endpointTag !== 'string' || !/^"[a-f0-9]{64}"$/.test(data.endpointTag)
            || typeof data.endpoint?.host !== 'string' || typeof data.endpoint.username !== 'string'
            || !Number.isInteger(data.endpoint.port)) throw new Error();
        view = data;
        const { host, port, username } = view.endpoint;
        target.textContent = `${username}@${host.includes(':') ? `[${host}]` : host}:${port}`;
        endpoint.hidden = false;
    }

    function render(override, recheckOnly = false) {
        show(override ?? view?.status ?? 'unavailable');
        form.hidden = recheckOnly || view?.status !== 'unbound';
        recheck.hidden = !recheckOnly && view !== null;
        endpoint.hidden = !view;
    }

    async function refresh() {
        if (working) return;
        working = true;
        recheckButton.disabled = true;
        show('loading');
        try { await readback(); }
        catch { /* Offer a read-only retry if the card cannot be read. */ }
        finally {
            working = false;
            recheckButton.disabled = false;
            render();
        }
    }

    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (working || form.hidden || view?.status !== 'unbound') return;
        const fingerprint = input.value;
        if (!/^SHA256:[A-Za-z0-9+/]{43}(?![\s\S])/.test(fingerprint)) return show('invalid');
        working = true;
        confirm.disabled = input.disabled = true;
        show('working');
        let verdict;
        try {
            const response = await request({ method: 'POST', headers: {
                'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'If-Match': view.endpointTag,
            }, body: JSON.stringify({ sshHostKeySha256: fingerprint }) });
            if ([400, 409, 412].includes(response.status)) verdict = refusals.get((await response.json())?.error?.code);
        } catch { /* The write reply may have been lost. Read the stored status. */ }
        input.value = '';
        try { await readback(); }
        catch { /* Keep the mutation unavailable until a read succeeds. */ }
        finally {
            working = false;
            confirm.disabled = input.disabled = false;
            if (view?.status === 'pinned' || view?.status === 'review') render();
            else if (verdict && view) render(verdict, verdict === 'review');
            else render('uncertain', true);
        }
    });
    recheckButton.addEventListener('click', refresh);
    void refresh();
})();
