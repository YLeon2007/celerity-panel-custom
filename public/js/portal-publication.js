(function () {
    'use strict';

    const card = document.querySelector('[data-portal-publication]');
    const preview = window.C3RebuildPreview;
    if (!card || !preview?.publicationDraft) return;
    const { portalPublication: portalId, portalLabel, portalName, publicationCopy } = card.dataset;
    const copy = JSON.parse(publicationCopy);
    if (!copy.title) return;
    const find = key => card.querySelector(`[data-publication-${key}]`);
    const editor = find('editor'), links = find('links'), save = find('save'), reload = find('reload'), reset = find('reset');
    const status = find('status'), direct = find('direct'), entries = find('entries');
    const keys = ['publishMode', 'balancerStrategy', 'fallback', 'probeUrl', 'probeInterval'];
    const fields = Object.fromEntries(keys.map(key => [key, card.querySelector(`[data-setting="${key}"]`)]));
    const panelToken = window._networkCsrfToken;
    const publicId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/i.test(value);
    const cleanLabel = value => {
        const label = value.replace(/[\s\p{Cc}\p{Bidi_Control}]+/gu, ' ').replace(/\p{Cs}/gu, '').trim();
        // Match the subscription label limit without splitting a surrogate pair.
        return label.slice(0, 64).replace(/[\uD800-\uDBFF]$/, '').trim();
    };
    let draft, baseline, rows = [], busy = false, refreshRequired = false, attempted = false;

    function validDraft(data) {
        if (data?.portalId !== portalId || Object.hasOwn(data, 'error') || typeof data.configured !== 'boolean' ||
            !preview.publicationSettings(data.settings, copy) || !Array.isArray(data.links) || data.links.length > 4095) return false;
        const linkIds = new Set(), routeIds = new Set();
        for (const row of data.links) {
            if (!publicId(row?.linkId) || !publicId(row.bridgeId) || linkIds.has(row.linkId) ||
                (row.routeId !== null && (!preview.publicationRouteId(row.routeId) || routeIds.has(row.routeId))) ||
                (row.bridgeFlag !== undefined && typeof row.bridgeFlag !== 'string') ||
                typeof row.bridgeName !== 'string' || typeof row.subscriptionLabel !== 'string' || row.subscriptionLabel.length > 64 ||
                typeof row.publishInSubscription !== 'boolean' || typeof row.includeInBalancer !== 'boolean') return false;
            linkIds.add(row.linkId);
            if (row.routeId !== null) routeIds.add(row.routeId);
        }
        return true;
    }

    function payload() {
        return {
            settings: Object.fromEntries(keys.map(key => [key, fields[key].value])),
            links: rows.map(({ linkId, publish, label, balancer }) => ({ linkId, publishInSubscription: publish.checked,
                subscriptionLabel: label.value, includeInBalancer: balancer.checked })),
        };
    }

    function cell(row, value) {
        const td = document.createElement('td');
        if (typeof value === 'string') td.textContent = value;
        else td.append(value);
        row.append(td);
    }

    function control(type, label, name) {
        const field = document.createElement('input');
        field.type = type;
        field.setAttribute('aria-label', `${label} · ${name}`);
        return field;
    }

    function render(data) {
        draft = data;
        for (const key of keys) fields[key].value = data.settings[key];
        links.replaceChildren();
        rows = data.links.map(link => {
            const row = document.createElement('tr');
            const bridge = cleanLabel(link.bridgeName) || link.bridgeId;
            const label = control('text', copy.subscriptionLabel, bridge);
            label.className = 'form-control';
            label.maxLength = 64;
            label.value = link.subscriptionLabel;
            label.placeholder = bridge;
            const publish = control('checkbox', copy.publish, bridge);
            publish.checked = link.publishInSubscription;
            const balancer = control('checkbox', copy.balancer, bridge);
            balancer.checked = link.includeInBalancer;
            cell(row, bridge);
            cell(row, label);
            cell(row, publish);
            cell(row, balancer);
            cell(row, link.routeId === null ? copy.routePending : `#${link.routeId}`);
            links.append(row);
            return { ...link, bridge, publish, label, balancer };
        });
        if (!rows.length) {
            const row = document.createElement('tr'), td = document.createElement('td');
            td.colSpan = 5;
            td.textContent = copy.noLinks;
            row.append(td);
            links.append(row);
        }
        baseline = JSON.stringify(payload());
        editor.hidden = false;
    }

    function update() {
        editor.disabled = busy || refreshRequired || !rows.length;
        reload.disabled = busy;
        reset.disabled = busy || refreshRequired || !draft?.configured;
        save.disabled = busy || refreshRequired || !draft || !rows.length || (draft.configured && JSON.stringify(payload()) === baseline);
        if (!draft) return;
        const { publishMode, fallback } = payload().settings;
        direct.hidden = fallback !== 'direct';
        const labels = [];
        if (publishMode !== 'perExit') labels.push(portalLabel);
        if (publishMode === 'perExit' || publishMode === 'both') {
            for (const row of rows) {
                if (!row.publish.checked) continue;
                const portal = row.bridgeFlag && portalName ? `${row.bridgeFlag} ${portalName}`.trim() : portalLabel;
                const fields = { portal, label: cleanLabel(row.label.value) || row.bridge };
                labels.push(copy.entry.replace(/\{(portal|label)\}/g, (_, key) => fields[key]));
            }
        }
        entries.replaceChildren(...(labels.length ? labels : [copy.noEntries]).map(label => {
            const item = document.createElement('li');
            item.textContent = label;
            return item;
        }));
    }

    async function request(body) {
        if (busy) return;
        attempted = busy = true;
        update();
        status.textContent = body ? copy.saving : copy.loading;
        try {
            const { status: responseStatus, data } = await preview.publicationDraft(portalId, panelToken, body);
            if (window._networkCsrfToken !== panelToken) throw new Error('Session changed');
            if (responseStatus !== 200) {
                const code = data?.error?.code ?? data?.code;
                const typed = responseStatus >= 400 && responseStatus < 500 && preview.operationErrorText({ code });
                const csrf = responseStatus === 403 && data?.error === 'CSRF validation failed';
                refreshRequired = !body || !typed || code !== 'REBUILD_PUBLICATION_INVALID';
                status.textContent = csrf ? copy.sessionChanged : typed || (body ? copy.saveUnknown : copy.loadFailed);
                return;
            }
            const submitted = body?.links && new Set(body.links.map(link => link.linkId));
            if (!validDraft(data) || body?.reset && data.configured || submitted && (!data.configured || data.links.length !== submitted.size ||
                data.links.some(link => !submitted.has(link.linkId) || link.routeId === null))) throw new Error('Invalid draft receipt');
            render(data);
            refreshRequired = false;
            status.textContent = body ? copy.saved : data.configured ? '' : copy.unconfigured;
        } catch (_) {
            refreshRequired = true;
            status.textContent = body ? copy.saveUnknown : copy.loadFailed;
        } finally {
            busy = false;
            update();
        }
    }

    card.addEventListener('toggle', () => card.open && !attempted ? request() : undefined);
    card.addEventListener('input', update);
    reload.addEventListener('click', () => request());
    reset.addEventListener('click', () => reset.disabled ? undefined : request({ reset: true }));
    save.addEventListener('click', () => {
        if (save.disabled) return;
        const body = payload();
        if (!preview.publicationSettings(body.settings, copy)) {
            status.textContent = preview.operationErrorText({ code: 'REBUILD_PUBLICATION_INVALID' });
            return;
        }
        return request(body);
    });
    if (card.open) void request();
})();
