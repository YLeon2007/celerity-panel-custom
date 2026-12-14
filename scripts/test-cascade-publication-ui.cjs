'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { createHash, webcrypto } = require('node:crypto');
const { join } = require('node:path');
const vm = require('node:vm');
const ejs = require('ejs');
const { t, getLocale } = require('../src/middleware/i18n');
const { issuePanelCsrfToken, requirePanelCsrf } = require('../src/routes/panel/csrf');
const { operationErrorMessage, publicOperationErrorCode } = require('../src/services/rebuildOperationErrors');

const root = join(__dirname, '..');
const portalId = '1'.repeat(24), bridgeId = '2'.repeat(24), linkId = '3'.repeat(24);
const settings = { publishMode: 'single', balancerStrategy: 'random', fallback: 'block',
    probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '1m' };
const exit = { linkId, bridgeId, routeId: 7, label: 'West <exit>', publishInSubscription: true, includeInBalancer: false };
const publication = { schema: 1, settings: { ...settings, publishMode: 'both', fallback: 'direct' }, exits: [exit] };
const errors = ['REBUILD_PUBLICATION_INVALID', 'REBUILD_PUBLICATION_UNSUPPORTED', 'REBUILD_PUBLICATION_STALE'];
const read = file => readFileSync(join(root, file), 'utf8');

function asset(html, name) {
    const text = read(`public/js/${name}.js`);
    const digest = createHash('sha256').update(text).digest('hex').slice(0, 16);
    assert.ok(html.includes(`/js/${name}.js?v=${digest}"`), name);
    return text;
}

function preview(lang, decide, { document = {}, ...contextGlobals } = {}) {
    const html = ejs.render(read('views/partials/rebuild-preview.ejs'), { lang, locales: getLocale(lang), t: key => t(key, lang) },
        { filename: join(root, 'views/partials/rebuild-preview.ejs') });
    const elements = new Map();
    const element = (suffix = '') => {
        if (!elements.has(suffix)) elements.set(suffix, {});
        return elements.get(suffix);
    };
    const prompts = [];
    element().showModal = () => {
        element().open = true;
        const apply = element('Apply');
        prompts.push({ allowed: !apply.hidden, button: apply.textContent,
            details: element('Details').textContent, warning: element('Warning').textContent });
        queueMicrotask(() => decide(prompts.length) && !apply.hidden ? apply.onclick({ detail: 1 }) : element('Cancel').onclick());
    };
    element().close = () => { element().open = false; element().onclose(); };
    const window = contextGlobals.window ?? {};
    const context = vm.createContext({ URL, AbortController, AbortSignal, setTimeout, clearTimeout,
        fetch() { assert.fail('confirmation only returns an approval'); }, ...contextGlobals, window,
        document: { getElementById: id => element(id.replace('rebuildPreview', '')), ...document } });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    vm.runInContext(asset(html, 'rebuild-preview'), context);
    return { prompts, preview: window.C3RebuildPreview };
}

function reportFor(after, token = 'b') {
    return { allowed: false, previewId: token.repeat(128), acceptClientChanges: token.repeat(64), clientChangesConfirmable: true,
        nodes: [{ nodeId: portalId, role: 'portal', profiles: [{ profile: 'main', change: 'replace', protectedChanged: true, sections: ['routing'] }] }],
        clientChanges: [{ nodeId: portalId, inbounds: [{ tag: 'clients', port: 443, changes: [
            { field: 'cascadePublication', before: 'SECRET-BEFORE', after: 'SECRET-AFTER' },
        ] }] }], cascadePublications: [{ nodeId: portalId, before: null, after }] };
}

for (const lang of ['en', 'ru', 'zh-CN']) test(`publication Preview has localized details, refusals and fresh consent (${lang})`, async () => {
    const copy = key => t(`network.cascadePublication.${key}`, lang);
    const { prompts, preview: ui } = preview(lang, call => call !== 2);
    const confirm = report => ui.confirmDeploy({ report, removing: false, lookupNode: () => ({ label: 'Portal' }) });
    assert.equal(await confirm(reportFor(publication)), null);
    assert.deepEqual({ ...await confirm(reportFor(publication, 'c')) }, { expectedPreview: 'c'.repeat(128), acceptClientChanges: 'c'.repeat(64) });
    assert.deepEqual(prompts.map(p => p.button), ['review', 'apply', 'review', 'apply'].map(key => t(`network.rebuildPreview.clientChanges.${key}`, lang)));
    for (const prompt of prompts) {
        assert.ok(prompt.details.includes(t('network.rebuildPreview.clientChanges.fields.cascadePublication', lang)));
        for (const value of [copy('legacy'), copy('modes.both'), 'West <exit>', '#7']) assert.ok(prompt.details.includes(value), value);
        assert.ok(prompt.warning.includes(copy('directWarning')));
        assert.doesNotMatch(prompt.details, /SECRET-|gstatic|https:\/\//);
    }
    for (const code of errors) {
        assert.equal(publicOperationErrorCode(code), code);
        assert.equal(ui.operationErrorText({ code, message: 'private' }), operationErrorMessage(code, lang));
    }
    const stale = reportFor(publication);
    stale.transitRefusal = { code: 'REBUILD_PUBLICATION_STALE', message: 'private' };
    assert.equal(await confirm(stale), null);
    assert.equal(prompts.at(-1).allowed, false);
    assert.ok(prompts.at(-1).warning.includes(operationErrorMessage('REBUILD_PUBLICATION_STALE', lang)));
});

test('publication Preview fails closed on missing or unbound display data', async () => {
    const { prompts, preview: ui } = preview('en', () => false);
    const confirm = report => ui.confirmDeploy({ report, removing: false, lookupNode: () => null });
    for (const report of [
        { ...reportFor(publication), cascadePublications: undefined },
        { ...reportFor(publication), allowed: true, clientChangesConfirmable: false, clientChanges: [] },
        { ...reportFor(publication), cascadePublications: [{ ...reportFor(publication).cascadePublications[0], nodeId: bridgeId }] },
        reportFor({ ...publication, settings: { ...publication.settings, publishMode: 'unrecognized-private-value' } }),
    ]) {
        assert.equal(await confirm(report), null);
        assert.equal(prompts.at(-1).allowed, false);
        assert.doesNotMatch(prompts.at(-1).details, /SECRET-|unrecognized-private-value/);
    }
});

const renderCard = (lang, c3Rebuild = true, overrides = {}) => ejs.render(read('views/node-form.ejs'), {
    lang, t: key => t(key, lang), locales: getLocale(lang), csrfToken: issuePanelCsrfToken(session),
    c3Rebuild, error: null, groups: [], panelDomain: '', panelAcmeEmail: '', lastInitScript: '', candidateNodes: [], baseUrl: '', cascadeLinks: [],
    node: { _id: portalId, name: 'Portal <name>', flag: '🌐', type: 'xray', cascadeRole: 'portal', active: true, groups: [], ...overrides },
}, { filename: join(root, 'views/node-form.ejs') });
const session = { session: { authenticated: true } };

class Element {
    constructor(tag = '', selectors = {}) {
        Object.assign(this, { tag, selectors, children: [], events: {}, dataset: {}, value: '', textContent: '', disabled: false, open: false });
    }
    querySelector(key) { return this.selectors[key]; }
    addEventListener(key, fn) { this.events[key] = fn; }
    fire(key) { return this.events[key]?.({ target: this }); }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute() {}
}

test('portal card opens read-only and writes one exact CSRF-protected draft', async () => {
    const lang = 'ru';
    const html = renderCard(lang);
    assert.ok(html.includes('Пользователь увидит'));
    assert.ok(html.includes('data-portal-name="Portal &lt;name&gt;"'));
    for (const other of [renderCard(lang, false), renderCard(lang, true, { cascadeRole: 'relay' }),
        renderCard(lang, true, { useCustomConfig: true }), renderCard(lang, true, { active: false })]) {
        assert.ok(!other.includes('data-portal-publication'));
    }
    const script = asset(html, 'portal-publication');
    const csrf = html.match(/window\._networkCsrfToken = "([A-Za-z0-9_-]{43})"/)[1];
    const label = key => t(`network.cascadePublication.${key}`, lang);
    const values = { ...settings };
    const fields = Object.fromEntries(Object.keys(values).map(key => [`[data-setting="${key}"]`, new Element()]));
    const selectors = Object.fromEntries(['editor', 'links', 'save', 'reset', 'reload', 'status', 'direct', 'entries'].map(key => [`[data-publication-${key}]`, new Element()]));
    const card = new Element('details', { ...fields, ...selectors });
    card.dataset = { portalPublication: portalId, portalLabel: '🌐 Portal <name>', portalName: 'Portal <name>', publicationCopy: JSON.stringify(getLocale(lang).network.cascadePublication) };
    const elements = key => selectors[`[data-publication-${key}]`];
    const calls = [];
    const row = { linkId, bridgeId, routeId: null, bridgeName: 'West <exit>', bridgeFlag: '🇱🇻', publishInSubscription: true, subscriptionLabel: '', includeInBalancer: true };
    const dashboard = 'https://panel.example.test';
    const path = `${dashboard}/api/cascade/rebuild/portals/${portalId}/publication`;
    let outcome = 200, release;
    const window = { _networkCsrfToken: csrf, location: { origin: dashboard }, _networkRebuildPreviewI18n: getLocale(lang).network.rebuildPreview };
    const context = vm.createContext({ window, URL, AbortSignal, document: {
        querySelector: key => key === '[data-portal-publication]' ? card : null,
        createElement: tag => new Element(tag), createTextNode: value => Object.assign(new Element(), { textContent: value }),
    }, fetch: async (url, options) => {
        const { method, headers, body } = options;
        assert.equal(url, path);
        assert.equal(options.credentials, 'same-origin');
        assert.equal(options.redirect, 'error');
        const payload = body && JSON.parse(body);
        calls.push({ method, payload });
        if (method === 'PUT') {
            assert.equal(headers['x-csrf-token'], csrf);
            let passed = false;
            requirePanelCsrf({ ...session, method, protocol: 'https', headers: { ...headers, host: 'panel.example.test', origin: dashboard } },
                { status() { assert.fail('the real CSRF guard rejected the request'); } }, () => { passed = true; });
            assert.ok(passed);
            if (release === undefined) await new Promise(resolve => { release = resolve; });
        }
        const status = method === 'PUT' ? outcome : 200;
        return { status, url, headers: { get: () => 'application/json' }, json: async () => status !== 200
            ? { error: { code: 'REBUILD_PUBLICATION_STALE', message: 'private' } }
            : payload?.reset ? { portalId, configured: false, settings, links: [row] }
            : { portalId, configured: method === 'PUT', settings: payload?.settings ?? settings, links: [method === 'PUT'
                ? { ...row, ...payload.links[0], routeId: 7 } : row] } };
    } });
    vm.runInContext(asset(html, 'rebuild-preview'), context);
    vm.runInContext(script, context);
    assert.deepEqual(calls, []);
    card.open = true;
    await card.fire('toggle');
    assert.deepEqual(calls.map(call => call.method), ['GET']);
    const mode = fields['[data-setting="publishMode"]'];
    const fallback = fields['[data-setting="fallback"]'];
    assert.equal(fallback.value, 'block');
    assert.equal(elements('direct').hidden, true);
    mode.value = 'both'; fallback.value = 'direct';
    card.fire('input');
    assert.equal(elements('direct').hidden, false);
    assert.deepEqual(elements('entries').children.map(entry => entry.textContent), ['🌐 Portal <name>', '🇱🇻 Portal <name> → West <exit>']);
    assert.equal(elements('links').children.length, 1);
    const [, labelCell, publishCell, balancerCell, routeCell] = elements('links').children[0].children;
    assert.equal(routeCell.textContent, label('routePending'));
    publishCell.children[0].checked = false;
    card.fire('input');
    assert.deepEqual(elements('entries').children.map(entry => entry.textContent), ['🌐 Portal <name>']);
    publishCell.children[0].checked = true;
    balancerCell.children[0].checked = false;
    labelCell.children[0].value = 'Custom <route>';
    card.fire('input');
    assert.equal(elements('entries').children[1].textContent, '🇱🇻 Portal <name> → Custom <route>');
    assert.equal(calls.length, 1);
    const saving = elements('save').fire('click');
    await elements('save').fire('click');
    release();
    await saving;
    assert.deepEqual(calls, [{ method: 'GET', payload: undefined }, { method: 'PUT', payload: {
        settings: { ...settings, publishMode: 'both', fallback: 'direct' }, links: [{ linkId, publishInSubscription: true,
            subscriptionLabel: 'Custom <route>', includeInBalancer: false }],
    } }]);
    assert.equal(elements('status').textContent, label('saved'));
    assert.equal(elements('links').children[0].children[4].textContent, '#7');
    assert.equal(elements('save').disabled, true);
    assert.equal(elements('reset').disabled, false);
    await elements('reset').fire('click');
    assert.deepEqual(calls.at(-1), { method: 'PUT', payload: { reset: true } });
    assert.equal(elements('reset').disabled, true);
    assert.equal(elements('status').textContent, label('saved'));
    outcome = 409;
    mode.value = 'perExit'; card.fire('input');
    await elements('save').fire('click');
    assert.equal(elements('status').textContent, operationErrorMessage('REBUILD_PUBLICATION_STALE', lang));
    await elements('save').fire('click');
    assert.deepEqual(calls.map(call => call.method), ['GET', 'PUT', 'PUT', 'PUT']);
    delete row.bridgeFlag;
    await elements('reload').fire('click');
    assert.deepEqual(calls.map(call => call.method), ['GET', 'PUT', 'PUT', 'PUT', 'GET']);
    mode.value = 'both'; card.fire('input');
    assert.equal(elements('entries').children[1].textContent, '🌐 Portal <name> → West <exit>');
});

test('the existing link button deploys publication only on two explicit confirmations', async () => {
    const lang = 'en';
    const calls = [], csrf = issuePanelCsrfToken(session);
    const status = new Element();
    const button = new Element();
    button.dataset.deployRebuildLink = linkId;
    button.closest = selector => selector === '.cascade-link-actions'
        ? { dataset: { linkApplyResult: 'applied' }, querySelector: () => status } : null;
    const old = { ...publication, settings: { ...settings, publishMode: 'perExit' } };
    const window = { _networkCsrfToken: csrf, location: { origin: 'https://panel.example.test' }, crypto: webcrypto };
    const { prompts } = preview(lang, call => call !== 2, {
        window,
        document: { querySelectorAll: selector => selector === '[data-deploy-rebuild-link]' ? [button] : [] },
        async fetch(url, options) {
            const path = new URL(url).pathname;
            assert.equal(options.method, 'POST');
            assert.equal(options.headers['x-csrf-token'], csrf);
            calls.push([path, JSON.parse(options.body)]);
            const report = reportFor(publication, calls.length === 1 ? 'b' : 'c');
            report.cascadePublications[0].before = old;
            const data = path.endsWith('/topology/deploy') ? { ...report, allowed: true, executionMode: 'rebuild', status: 'succeeded',
                operationId: options.headers['X-Rebuild-Operation-Id'] } : report;
            return { url, status: 200, headers: { get: () => 'application/json' }, json: async () => data };
        },
    });
    await button.fire('click');
    assert.deepEqual(calls, [['/api/cascade/rebuild/preview', { linkId }]]);
    assert.equal(prompts.length, 2);
    assert.ok(prompts[0].details.includes(t('network.cascadePublication.modes.perExit', lang)));
    assert.ok(prompts[0].details.includes(t('network.cascadePublication.modes.both', lang)));
    await button.fire('click');
    assert.equal(prompts.length, 4);
    assert.deepEqual(calls, [['/api/cascade/rebuild/preview', { linkId }], ['/api/cascade/rebuild/preview', { linkId }],
        ['/api/cascade/topology/deploy', { linkId, expectedPreview: 'c'.repeat(128), acceptClientChanges: 'c'.repeat(64) }]]);
    assert.equal(status.textContent, 'applied');
});
