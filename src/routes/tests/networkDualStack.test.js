'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const ejs = require('ejs');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const vm = require('node:vm');
const { t } = require('../../middleware/i18n');

const id = '3'.repeat(24), source = '1'.repeat(24), target = '2'.repeat(24);
const origin = 'https://panel.example.test', linkPath = `/api/cascade/links/${id}`;
const token = 'a'.repeat(43);
const nextTurn = () => new Promise(resolve => setImmediate(resolve));

function controls() {
    class Control extends EventTarget {
        dataset = {};
        replaceChildren(...children) { this.children = children; }
        click() { this.onclick?.(); this.dispatchEvent(new Event('click')); }
        showModal() { this.open = true; }
        close() { this.open = false; this.onclose?.(); this.dispatchEvent(new Event('close')); }
    }
    const edit = new Control(), slot = new Control(), delayField = new Control();
    edit.dataset.editRebuildPath = id;
    edit.closest = () => ({ querySelector: () => slot });
    slot.dataset.pathStatusFor = id;
    const elements = new Map();
    const get = key => {
        if (!elements.has(key)) elements.set(key, new Control());
        return elements.get(key);
    };
    const form = get('rebuildPathGroupForm');
    form.elements = { ipVersion: new Control(), dualStack: new Control(), returnDelaySec: new Control() };
    form.querySelector = selector => selector === '[data-path-delay-field]' ? delayField : null;
    const document = { getElementById: get, createElement: () => new Control(), querySelectorAll: selector =>
        selector === '[data-edit-rebuild-path]' ? [edit] : [] };
    return { get, form, edit, slot, delayField, document };
}

async function boot(lang, fetch = () => assert.fail('unexpected fetch')) {
    const fixture = controls();
    const locales = require(`../../locales/${lang}.json`);
    const template = resolve(__dirname, '../../../views/partials/rebuild-preview.ejs');
    const html = await ejs.renderFile(template, { t: key => t(key, lang), locales });
    const asset = readFileSync(resolve(__dirname, '../../../public/js/rebuild-preview.js'));
    const hash = createHash('sha256').update(asset).digest('hex').slice(0, 16);
    assert.ok(html.includes(`/js/rebuild-preview.js?v=${hash}`));
    assert.match(html, /id="rebuildPathGroupForm"/);
    const window = { location: { origin }, _networkCsrfToken: token };
    const context = vm.createContext({ window, document: fixture.document, fetch, URL, AbortSignal, AbortController,
        setTimeout, clearTimeout });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    vm.runInContext(asset.toString(), context);
    return { ...fixture, preview: window.C3RebuildPreview, copy: locales.network.pathGroup,
        errors: locales.network.rebuildPreview.operationErrors };
}

for (const lang of ['en', 'ru', 'zh-CN']) test(`Preview renders both family checks and a degraded controller plan (${lang})`, async () => {
    const { get, copy, errors, preview } = await boot(lang);
    const dialog = get('rebuildPreview');
    const report = {
        allowed: true, previewId: 'a'.repeat(128),
        nodes: [{ nodeId: source, profiles: [{ profile: 'main', change: 'unchanged', protectedChanged: false, sections: [] }] }],
        pathControllers: [{ nodeId: source, action: 'install' }],
        ipv6Checks: [
            { linkId: id, family: 6, dualStack: true, ok: false, code: 'REBUILD_IPV6_TCP_UNAVAILABLE' },
            { linkId: id, family: 4, dualStack: true, ok: true },
        ],
    };
    const show = () => preview.confirmDeploy({ report, removing: false, lookupNode: () => ({ label: 'Fixture' }) });
    const approval = show();
    assert.equal(dialog.open, true);
    const details = get('rebuildPreviewDetails').textContent;
    assert.ok(details.includes(`TCP/IPv6 (#${id}) · ${copy.failed}`));
    assert.ok(details.includes(`TCP/IPv4 (#${id}) · ${copy.ok}`));
    assert.ok(details.includes(`Fixture · ${copy.actions.install}`));
    assert.ok(get('rebuildPreviewWarning').textContent.includes(copy.degraded.replace('{family}', 'IPv4').replace('{link}', `#${id}`)));
    assert.equal(get('rebuildPreviewApply').hidden, false);
    get('rebuildPreviewApply').click();
    assert.deepEqual({ ...await approval }, { expectedPreview: report.previewId });
    report.allowed = false;
    report.ipv6Refusal = 'REBUILD_PATHS_UNAVAILABLE';
    report.ipv6Checks[1] = { ...report.ipv6Checks[1], ok: false, code: 'REBUILD_IPV4_TCP_UNAVAILABLE' };
    const refusal = show();
    assert.equal(get('rebuildPreviewApply').hidden, true);
    assert.ok(get('rebuildPreviewWarning').textContent.includes(errors.REBUILD_PATHS_UNAVAILABLE));
    get('rebuildPreviewCancel').click();
    assert.equal(await refusal, null);
});

test('node card edits after a fresh detail read and shows live status separately from draft state', async () => {
    const ledger = [];
    const row = { _id: id, active: true, ipVersion: 6, name: 'Pinned', realityFingerprint: 'chrome' };
    const live = { activeFamily: 4, observedAt: new Date().toISOString(), lastSwitchAt: null, controller: 'running',
        paths: [{ family: 6, ok: false }, { family: 4, ok: true }] };
    const fixture = await boot('en', (url, options) => {
        assert.equal(options.credentials, 'same-origin');
        assert.equal(options.cache, 'no-store');
        const { pathname } = new URL(url);
        const entry = { path: pathname, method: options.method };
        ledger.push(entry);
        let body = { ...row };
        if (options.method === 'PUT') {
            entry.body = JSON.parse(options.body);
            entry.csrf = options.headers['x-csrf-token'];
            Object.assign(row, entry.body);
            body = { desiredSaved: true, executionMode: 'rebuild', linkId: id };
        } else if (pathname === `${linkPath}/path-status`) body = live;
        else assert.equal(pathname, linkPath);
        return { url, status: 200, headers: { get: () => 'application/json; charset=utf-8' }, json: async () => body };
    });
    const { get, form, edit, slot, delayField, copy } = fixture;
    const dialog = get('rebuildPathGroup'), status = get('rebuildPathGroupStatus');
    assert.equal(ledger.length, 0);
    edit.click();
    await nextTurn();
    assert.equal(dialog.open, true);
    assert.equal(form.hidden, false);
    assert.equal(form.elements.ipVersion.value, '6');
    form.elements.dualStack.checked = true;
    form.elements.dualStack.onchange();
    assert.equal(form.elements.ipVersion.disabled, true);
    assert.equal(delayField.hidden, false);
    form.elements.returnDelaySec.value = '22';
    const event = { preventDefault() {} };
    await Promise.all([form.onsubmit(event), form.onsubmit(event)]);
    assert.equal(status.textContent, copy.saved);
    assert.deepEqual(ledger, [{ path: linkPath, method: 'GET' },
        { path: linkPath, method: 'PUT', body: { dualStack: true, returnDelaySec: 22 }, csrf: token },
        { path: linkPath, method: 'GET' }]);
    dialog.close();
    const statusButton = slot.children[0];
    assert.equal(statusButton.textContent, copy.summary.replace('{seconds}', '22'));
    statusButton.click();
    await nextTurn();
    assert.equal(form.hidden, true);
    assert.match(status.textContent, /Active for new connections · IPv4/);
    assert.ok(status.textContent.includes(`IPv6 · ${copy.failed}`));
    assert.ok(status.textContent.includes(`IPv4 · ${copy.ok}`));
    assert.deepEqual(ledger.at(-1), { path: `${linkPath}/path-status`, method: 'GET' });
    dialog.close();
    live.observedAt = '2020-01-01T00:00:00.000Z';
    statusButton.click();
    await nextTurn();
    assert.ok(status.textContent.includes(copy.active.replace('{family}', copy.noObservation)));
    assert.ok(status.textContent.includes(`IPv4 · ${copy.noObservation}`));
    dialog.close();
});

test('path group schema derives exact identities and preserves sparse legacy link snapshots', async () => {
    const Link = require('../../models/cascadeLinkModel');
    const { pathGroupFor } = require('../../services/rebuildPathGroup');
    const { linkSnapshotBytes } = require('../../services/rebuildLinkSnapshot');
    const raw = { _id: id, portalNode: source, bridgeNode: target, name: 'Pinned', tunnelUuid: 'fixture' };
    const old = new Link(raw);
    assert.equal(old.validateSync(), undefined);
    for (const field of ['dualStack', 'returnDelaySec', 'pathGroup', 'ipVersion']) assert.equal(Object.hasOwn(old.toObject(), field), false);
    const before = linkSnapshotBytes(old.toObject());
    const draft = new Link({ ...raw, dualStack: true, returnDelaySec: 25 });
    assert.ok(draft.validateSync().errors.pathGroup);
    draft.pathGroup = pathGroupFor(draft);
    assert.equal(draft.validateSync(), undefined);
    assert.notDeepEqual(linkSnapshotBytes(draft.toObject()), before);
    const bad = Link.hydrate(draft.toObject());
    bad.pathGroup.paths[0].hops[0].family = 4;
    await assert.rejects(bad.validate(), error => error.errors.pathGroup?.message === 'REBUILD_PATH_GROUP_INVALID');
    draft.dualStack = draft.returnDelaySec = draft.pathGroup = undefined;
    assert.equal(draft.validateSync(), undefined);
    assert.deepEqual(linkSnapshotBytes(draft.toObject()), before);
    for (const data of [{ dualStack: 'true' }, { dualStack: true, returnDelaySec: '25' },
        { dualStack: true, returnDelaySec: 301 }, { dualStack: true, returnDelaySec: null }]) {
        const errors = new Link({ ...raw, ...data }).validateSync().errors;
        assert.ok(errors[typeof data.dualStack === 'string' ? 'dualStack' : 'returnDelaySec']);
    }
});
