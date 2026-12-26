(() => {
    'use strict';

    const panel = document.getElementById('tab-admins');
    if (!panel) return;
    const $ = selector => panel.querySelector(selector);
    const copy = JSON.parse($('[data-admin-copy]').textContent);
    const endpoint = '/panel/settings/admins';
    const idPattern = /^[a-f0-9]{24}(?![\s\S])/;
    const operationPath = /^\/panel\/[a-z0-9-]+(?:\/[a-z0-9-]+)*(?:\?tab=[a-zA-Z0-9-]+)?(?:#[a-zA-Z0-9-]+)?(?![\s\S])/;
    const list = $('[data-admin-list]');
    const row = $('[data-admin-row]');
    const status = $('[data-admin-status]');
    const notice = $('[data-admin-notice]');
    const add = $('[data-admin-action="create"]');
    const refresh = $('[data-admin-refresh]');
    const dialog = $('dialog');
    const form = $('dialog form');
    const fields = $('dialog fieldset');
    const submit = $('[data-admin-confirm]');
    const cancel = $('[data-admin-cancel]');
    const errorBox = $('[data-admin-error]');
    const errorText = $('[data-admin-error-text]');
    const operationLink = $('[data-admin-operation]');
    const refusals = new Map([
        ['invalidPassword', 'invalidPassword'], ['invalidTotp', 'invalidTotp'], ['invalidNewPassword', 'invalidNewPassword'],
        ['passwordMismatch', 'passwordMismatch'], ['invalidUsername', 'invalidUsername'], ['duplicate', 'duplicate'],
        ['lastAdmin', 'lastAdmin'], ['ownAccount', 'ownAccount'], ['targetChanged', 'targetChanged'],
        ['targetMissing', 'targetChanged'], ['busy', 'busy'], ['rateLimited', 'rateLimited'], ['sessionRequired', 'sessionRequired'],
        ['rollbackRunning', 'rollbackRunning'],
        ['originInvalid', 'sessionRequired'], ['CSRF_AUTH_REQUIRED', 'sessionRequired'],
        ['CSRF_TOKEN_INVALID', 'sessionRequired'], ['CSRF_ORIGIN_INVALID', 'sessionRequired'],
    ]);
    let roster = new Map();
    let self;
    let selection;
    let loading = false;
    let loadingStarted = false;
    let saving = false;
    let needsRefresh = false;

    function setRoster(data) {
        if (!Array.isArray(data?.admins) || data.admins.some(admin => typeof admin?._id !== 'string'
            || !idPattern.test(admin._id) || typeof admin.username !== 'string' || typeof admin.self !== 'boolean'
            || typeof admin.twoFactorEnabled !== 'boolean')) throw new Error('Invalid roster');
        const actors = data.admins.filter(admin => admin.self);
        const entries = new Map(data.admins.map(admin => [admin._id, admin]));
        if (actors.length !== 1 || entries.size !== data.admins.length) throw new Error('Invalid roster');
        const fragment = document.createDocumentFragment();
        for (const admin of data.admins) {
            const item = row.content.cloneNode(true);
            const entry = item.querySelector('li');
            entry.dataset.adminId = admin._id;
            entry.querySelector('[data-admin-name]').textContent = admin.username;
            entry.querySelector('[data-admin-self]').hidden = !admin.self;
            entry.querySelector('[data-admin-own-password]').hidden = !admin.self;
            entry.querySelector('[data-admin-2fa]').textContent = admin.twoFactorEnabled ? copy.totpOn : copy.totpOff;
            if (admin.self) entry.querySelectorAll('[data-admin-action]').forEach(button => button.remove());
            fragment.append(item);
        }
        self = actors[0];
        roster = entries;
        list.replaceChildren(fragment);
        add.disabled = !panel.dataset.csrf;
    }

    async function load() {
        if (loading || saving) return;
        loadingStarted = true;
        loading = true;
        refresh.disabled = true;
        add.disabled = true;
        status.hidden = false;
        status.textContent = copy.loading;
        list.replaceChildren();
        self = undefined;
        roster.clear();
        try {
            const response = await fetch(endpoint, { credentials: 'same-origin', redirect: 'manual', cache: 'no-store',
                signal: AbortSignal.timeout(10000) });
            if (response.status === 401 || response.type === 'opaqueredirect') {
                status.textContent = copy.sessionRequired;
                return;
            }
            if (!response.ok) throw new Error('List unavailable');
            setRoster(await response.json());
            needsRefresh = false;
            status.hidden = true;
        } catch {
            status.textContent = copy.listUnavailable;
        } finally {
            loading = false;
            refresh.disabled = false;
        }
    }

    function showError(message, blocker) {
        errorBox.hidden = !message;
        errorText.textContent = message || '';
        operationLink.hidden = true;
        operationLink.removeAttribute('href');
        if (typeof blocker?.operation !== 'string' || !/^[a-z0-9-]{1,64}(?![\s\S])/.test(blocker.operation)
            || typeof blocker?.href !== 'string' || !operationPath.test(blocker.href)) return;
        const label = Object.hasOwn(copy.operations, blocker.operation) ? copy.operations[blocker.operation] : blocker.operation;
        errorText.textContent = `${message} ${copy.blockingOperation.replace('{operation}', () => label)}`;
        operationLink.href = blocker.href;
        operationLink.hidden = false;
    }

    function showFields(selector, visible) {
        panel.querySelectorAll(selector).forEach(group => {
            group.hidden = !visible;
            const field = group.querySelector('input');
            if (field) field.disabled = !visible;
        });
    }

    function open(action, target) {
        if (!panel.dataset.csrf || !self || loading || saving || needsRefresh || dialog.open) return;
        if (action !== 'create' && (!target || target.self)) return;
        form.reset();
        showError();
        selection = { action, id: target?._id };
        $('#panel-admin-dialog-title').textContent = copy[action];
        $('#panel-admin-confirm').textContent = copy[`${action}Confirm`].replace('{username}', () => target?.username || '');
        showFields('[data-admin-create-field]', action === 'create');
        showFields('[data-admin-full-access]', action === 'create');
        showFields('[data-admin-password-field]', action !== 'delete');
        showFields('[data-admin-totp-field]', self.twoFactorEnabled);
        submit.textContent = copy[action];
        submit.classList.toggle('btn-danger', action === 'delete');
        submit.classList.toggle('btn-primary', action !== 'delete');
        submit.disabled = false;
        dialog.showModal();
        if (action === 'delete') cancel.focus();
    }

    function close() {
        if (saving) return;
        form.reset();
        selection = undefined;
        dialog.close();
    }

    function requireRefresh(message) {
        needsRefresh = true;
        add.disabled = true;
        list.querySelectorAll('button[data-admin-action]').forEach(button => { button.disabled = true; });
        status.textContent = message;
        status.hidden = false;
        showError(message);
    }

    panel.addEventListener('click', event => {
        const button = event.target.closest('button[data-admin-action]');
        if (!button || button.disabled || !panel.contains(button)) return;
        const action = button.dataset.adminAction;
        if (action === 'create') return open(action);
        if (action === 'reset' || action === 'delete') open(action, roster.get(button.closest('li')?.dataset.adminId));
    });
    refresh.addEventListener('click', () => { notice.hidden = true; void load(); });
    cancel.addEventListener('click', close);
    dialog.addEventListener('cancel', event => { event.preventDefault(); close(); });
    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (!selection || saving || needsRefresh || !dialog.open) return;
        const { action, id } = selection;
        const creating = action === 'create';
        const deleting = action === 'delete';
        const path = creating ? endpoint : `${endpoint}/${id}${deleting ? '' : '/password'}`;
        const body = JSON.stringify(Object.fromEntries(new FormData(form)));
        form.querySelectorAll('input[type="password"], input[name="totpToken"]').forEach(input => { input.value = ''; });
        saving = true;
        fields.disabled = submit.disabled = cancel.disabled = true;
        showError();
        notice.hidden = true;
        try {
            const response = await fetch(path, {
                method: deleting ? 'DELETE' : 'POST', credentials: 'same-origin', redirect: 'manual', cache: 'no-store',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': panel.dataset.csrf }, body,
                signal: AbortSignal.timeout(30000),
            });
            if (response.type === 'opaqueredirect' || [301, 302, 303, 307, 308].includes(response.status)) {
                requireRefresh(copy.sessionRequired);
                return;
            }
            const data = await response.json();
            if (!response.ok && response.status >= 400 && response.status < 500) {
                const reason = refusals.get(data?.code);
                if (reason === 'targetChanged' || reason === 'sessionRequired') requireRefresh(copy[reason]);
                else showError(copy[reason] || copy.refused, reason === 'busy' ? data.blocker : null);
                return;
            }
            if (response.status !== (creating ? 201 : 200) || data?.ok !== true
                || typeof data._id !== 'string' || !idPattern.test(data._id) || (!creating && data._id !== id)) {
                throw new Error('Unconfirmed write');
            }
            saving = false;
            close();
            notice.textContent = copy[`${action}Done`];
            notice.hidden = false;
            void load();
        } catch {
            // Do not replay a mutation after a lost or indeterminate reply.
            requireRefresh(copy.outcomeUnknown);
        } finally {
            saving = false;
            fields.disabled = cancel.disabled = false;
            submit.disabled = needsRefresh || !dialog.open;
        }
    });

    const maybeLoad = () => { if (!loadingStarted && panel.classList.contains('active')) void load(); };
    new MutationObserver(maybeLoad).observe(panel, { attributes: true, attributeFilter: ['class'] });
    maybeLoad();
})();
