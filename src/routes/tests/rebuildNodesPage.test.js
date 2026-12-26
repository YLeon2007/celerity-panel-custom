'use strict';

const assert = require('node:assert/strict');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const path = require('node:path');
const { readFileSync } = require('node:fs');
const { createHash, randomUUID } = require('node:crypto');
const vm = require('node:vm');
const { test, after } = require('node:test');
const express = require('express');
const { escapeXML } = require('ejs');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { mainDriftWriterFixture } = require('../../services/tests/helpers/mainDriftWriterFixture');
const nodes = require('../panel/nodes');
const { i18nMiddleware, t: translate } = require('../../middleware/i18n');
const { requireAuth } = require('../panel/helpers');
const auth = require('../../middleware/auth');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const HyNode = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const Settings = require('../../models/settingsModel');
const cache = require('../../services/cacheService');
const assetRevision = file => createHash('sha256').update(readFileSync(path.resolve(__dirname, '../../../public', file))).digest('hex').slice(0, 16);

after(() => require('../../services/sshPoolService').closeAll());

const legacyAssets = [
    'https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.4/cytoscape.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/dagre/0.8.5/dagre.min.js',
    'https://cdn.jsdelivr.net/npm/cytoscape-dagre@2.5.0/cytoscape-dagre.min.js',
    '/js/network-link-state.js?v=' + createHash('sha256').update(readFileSync(
        path.resolve(__dirname, '../../../public/js/network-link-state.js'))).digest('hex').slice(0, 16),
];

function mount(t, rebuild, customize = (_req, _res) => {}, nodeRows = []) {
    t.mock.method(HyNode, 'find', () => ({ populate: () => ({ sort: async () => nodeRows }) }));
    t.mock.method(Link, 'countDocuments', async () => 0);
    t.mock.method(Settings, 'get', async () => ({}));
    t.mock.method(cache, 'getGroups', async () => []);
    const admin = panelAdminFixture('fixture-operator');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const app = express();
    app.set('views', path.resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(i18nMiddleware);
    app.use('/panel', requireAuth, (req, res, next) => {
        res.locals.c3Rebuild = rebuild;
        res.locals.csrfToken = issuePanelCsrfToken(req);
        customize(req, res);
        next();
    }, nodes);
    return { app, session, get: url => request(app, url, { method: 'GET', session }) };
}

const tagId = (html, id) => html.match(new RegExp(`<[^>]+\\bid="${id}"[^>]*>`))?.[0] ?? '';
const mapDictionary = html => html.match(/<script type="application\/json" id="networkI18n">([^]*?)<\/script>/)?.[1];
const scripts = html => [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);

const drift = require('../../services/mainDrift');
const markCode = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
const markFailure = () => Object.assign(new Error('private-config-marker'), { code: markCode, expected: 'private-fingerprint-marker' });
const langs = ['en', 'ru', 'zh-CN'];

test('authenticated node list renders separate localized MAIN statuses without private diagnostics', async t => {
    const statuses = ['drift', 'awaiting', 'read_failed', 'matched', 'unknown'];
    const nodes = statuses.map((status, i) => ({ _id: String(i + 1).repeat(24), name: `fixture-${status}`,
        ip: `192.0.2.${i + 1}`, active: true, status: 'online', type: 'xray', groups: [] }));
    const time = new Date('2026-12-24T11:22:33.456Z');
    let reads = 0;
    drift.configureMainDrift({ collection(name) {
        assert.equal(name, 'c3maindrift');
        return { find(filter, options) {
            assert.deepEqual(filter, { _id: { $in: nodes.map(node => node._id) } });
            assert.deepEqual(options.projection, { status: 1, operationId: 1, time: 1, lastDrift: 1 });
            reads++;
            return { toArray: async () => statuses.slice(0, -1).map((status, i) => ({ _id: nodes[i]._id,
                status, operationId: i === 0 ? 'operation-abc' : `operation-${i}`, time, revision: 'private-revision-marker',
                expected: 'private-fingerprint-marker', config: 'private-config-marker', source: 'private-source-marker',
                keys: 'private-keys-marker', clients: 'private-clients-marker', actor: 'private-actor-marker' })) };
        } };
    } }, { enabled: true });
    t.after(() => drift.configureMainDrift(null, { enabled: false }));
    const { app, session } = mount(t, true, undefined, nodes);
    assert.equal((await request(app, '/panel/nodes', { method: 'GET' })).status, 302);
    assert.equal(reads, 0);
    for (const lang of langs) {
        const page = await request(app, `/panel/nodes?lang=${lang}`, { method: 'GET', session });
        assert.equal(page.status, 200);
        assert.equal(page.headers['cache-control'], 'no-store');
        assert.doesNotMatch(page.body, /private-(?:config|fingerprint|revision|source|keys|clients|actor)-marker/);
        for (const status of statuses) {
            const badges = [...page.body.matchAll(new RegExp(`<span ([^>]+)data-main-drift-status="${status}"[^>]*>([^<]+)</span>`, 'g'))];
            assert.equal(badges.length, 2, `${lang}: desktop and mobile ${status}`);
            const label = translate(`nodes.mainDrift.${status}`, lang).replace(/\{(nodeId|operationId|time)\}/g,
                (_, key) => ({ nodeId: nodes[0]._id, operationId: 'operation-abc', time: time.toISOString() })[key]);
            for (const badge of badges) {
                assert.equal(badge[1].includes('badge-warning'), status === 'drift');
                assert.equal(badge[2].trim(), escapeXML(label));
            }
        }
    }
    assert.equal(reads, langs.length);
    drift.configureMainDrift(null, { enabled: false });
    const disabled = await request(app, '/panel/nodes', { method: 'GET', session });
    assert.equal(disabled.status, 200);
    assert.equal(/<span\b[^>]* data-main-drift-status=/.test(disabled.body), false);
    assert.equal(reads, langs.length);
});

test('an actual MAIN drift remains visible as history in the mounted node table after mark and confirm', async t => {
    const { rows } = mainDriftWriterFixture(t);
    const id = '1'.repeat(24);
    const { get } = mount(t, true, undefined, [{ _id: id, type: 'xray', name: 'fixture-relay',
        ip: '192.0.2.1', active: true, status: 'online', groups: [] }]);
    const image = outboundTag => ({ routing: { rules: [{ outboundTag }] } });
    const original = await drift.beginMainWrite([id], { operationId: 'previous-apply' });
    await drift.confirmMainWrite(original, id, image('installed'));
    await drift.readMainForDrift(id, () => image('private-manual-edit'));
    const detected = rows.get(id).time.toISOString();
    async function check(status, history) {
        for (const lang of langs) {
            const { status: httpStatus, body } = await get(`/panel/nodes?lang=${lang}`);
            assert.equal(httpStatus, 200);
            assert.deepEqual([...body.matchAll(/<span\b[^>]* data-main-drift-status="([a-z_]+)"/g)].map(match => match[1]), [status, status]);
            const historical = [...body.matchAll(/<span\b([^>]* data-main-drift-history[^>]*)>([^<]+)<\/span>/g)];
            assert.equal(historical.length, history ? 2 : 0, `${lang}: ${status} shows history in desktop and mobile`);
            const previous = escapeXML(translate('nodes.mainDrift.historical', lang).replace(/\{(operationId|time)\}/g,
                (_, key) => ({ operationId: 'previous-apply', time: detected })[key]));
            for (const [, attrs, text] of historical) {
                assert.doesNotMatch(attrs, /badge-warning/);
                assert.equal(text.trim(), previous);
            }
            assert.doesNotMatch(body, /private-manual-edit/);
            assert.ok(!body.includes(rows.get(id).expected ?? 'unused-marker'));
        }
    }
    await check('drift', false);

    const sync = await drift.beginMainWrite([id], { operationId: 'next-sync' });
    await check('unknown', true);
    await drift.confirmMainWrite(sync, id, image('synced'), 'readback');
    await check('awaiting', true);
    const failure = new Error('private read failure');
    await assert.rejects(drift.readMainForDrift(id, () => { throw failure; }), error => error === failure);
    await check('read_failed', true);
    await drift.readMainForDrift(id, () => image('synced'));
    await check('matched', true);
});

test('Apply returns the exact localized MAIN mark refusal without claiming handback', async t => {
    const { app, get, session } = mount(t, true);
    session.adminUsername = 'fixture-operator';
    let attempts = 0;
    app.use('/api/cascade', auth, routerForRebuild({ service: { execute() { attempts++; throw markFailure(); } } }));
    await get('/panel/nodes');
    for (const lang of langs) {
        const operationId = randomUUID();
        const reply = await request(app, `/api/cascade/topology/deploy?lang=${lang}`, {
            session, sessionID: 'fixture-session', headers: { 'x-csrf-token': session.panelCsrfToken,
                'content-type': 'application/json', 'x-rebuild-operation-id': operationId },
            body: { linkId: '4'.repeat(24), expectedPreview: 'a'.repeat(64) },
        });
        assert.equal(reply.status, 409);
        assert.deepEqual(JSON.parse(reply.body), { error: { code: markCode,
            message: translate(`network.rebuildPreview.operationErrors.${markCode}`, lang) }, operationId, applyOutcome: 'unknown' });
        assert.doesNotMatch(reply.body, /private-/);
    }
    assert.equal(attempts, langs.length);
});

test('Apply projects a native MAIN marker reason without turning its callback into handback proof', async t => {
    const { app, get, session } = mount(t, true);
    session.adminUsername = 'fixture-operator';
    app.use('/api/cascade', auth, routerForRebuild({ service: { execute() {
        return { status: 'not-dispatched', failure: { phase: null, reason: markCode, expected: 'private-fingerprint-marker' } };
    } } }));
    await get('/panel/nodes');
    const operationId = randomUUID();
    const reply = await request(app, '/api/cascade/topology/deploy?lang=en', {
        session, sessionID: 'fixture-session', headers: { 'x-csrf-token': session.panelCsrfToken,
            'content-type': 'application/json', 'x-rebuild-operation-id': operationId },
        body: { linkId: '4'.repeat(24), expectedPreview: 'a'.repeat(64) },
    });
    assert.equal(reply.status, 409);
    const body = JSON.parse(reply.body);
    assert.equal(body.error.code, markCode);
    assert.equal(body.error.outcome, 'unknown');
    assert.equal(body.error.retryAllowed, false);
    assert.ok(body.error.message.includes(translate(`network.rebuildPreview.operationErrors.${markCode}`, 'en')));
    assert.equal(body.error.handbackConfirmed, undefined);
    assert.equal(body.applyOutcome, 'unknown');
    assert.doesNotMatch(reply.body, /private-/);
    const poll = await request(app, `/api/cascade/rebuild/operations/${operationId}`, {
        method: 'GET', session, sessionID: 'fixture-session',
    });
    assert.equal(poll.status, 200);
    assert.deepEqual(JSON.parse(poll.body), { operationId, status: 'unknown' });
});

test('node card Setup returns the localized typed MAIN refusal in its journal response', async t => {
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'false';
    t.after(() => { if (previous === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = previous; });
    const { app, get, session } = mount(t, false);
    session.adminUsername = 'fixture-operator';
    const id = '5'.repeat(24);
    const node = { _id: id, type: 'xray', name: 'fixture-setup' };
    t.mock.method(HyNode, 'findById', async selected => selected === id ? node : null);
    t.mock.method(HyNode, 'findByIdAndUpdate', async () => assert.fail('typed refusal must not write setup status'));
    t.mock.method(require('../../services/nodeSetupIdentity'), 'withSetupIdentity', async (card, run) => {
        assert.equal(card, node);
        return run(); // Held identity/transport is the test boundary.
    });
    let attempts = 0;
    t.mock.method(require('../../services/nodeSetup'), 'setupXrayNodeWithAgent', async () => { attempts++; throw markFailure(); });
    await get('/panel/nodes');
    for (const lang of langs) {
        const reply = await request(app, `/panel/nodes/${id}/setup?lang=${lang}`, {
            session, sessionID: 'fixture-session', headers: { 'x-csrf-token': session.panelCsrfToken,
                'content-type': 'application/json', 'x-rebuild-operation-journal': '1' },
        });
        assert.equal(reply.status, 409);
        assert.deepEqual(JSON.parse(reply.body), { success: false, code: markCode,
            error: translate(`network.rebuildPreview.operationErrors.${markCode}`, lang) });
        assert.doesNotMatch(reply.body, /private-/);
    }
    assert.equal(attempts, langs.length);
});

function boot(html, { restore = false, blockedStorage = false, failAt = -1 } = {}) {
    const inline = scripts(html).find(js => js.includes('function loadNetworkScripts()'));
    assert.ok(inline, 'page contains its graph loader');
    const start = inline.indexOf('// ==================== View Tabs');
    const end = inline.indexOf('// ==================== DRAG-AND-DROP', start);
    assert.ok(end > start && start >= 0);
    const selected = [], events = [], window = {}, elements = new Map();
    const document = {
        createElement: () => ({}),
        body: { appendChild(script) {
            selected.push({ src: script.src, type: script.type });
            if (selected.length - 1 === failAt) script.onerror?.();
            else script.onload?.();
        } },
        getElementById(id) {
            const tag = tagId(html, id);
            if (!tag) return null;
            if (!elements.has(id)) elements.set(id, {
                dispatchEvent(event) { events.push([id, event.type]); return true; },
                style: { display: tag.includes('display:none') ? 'none' : '' },
                classList: new Set(tag.match(/class="([^"]+)"/)?.[1].split(' ') || []),
            });
            const node = elements.get(id);
            node.classList.remove = node.classList.delete;
            return node;
        },
    };
    const sessionStorage = {
        getItem() { if (blockedStorage) throw Error('Storage disabled'); return restore ? 'network' : null; },
        removeItem() {},
    };
    const context = vm.createContext({ Event, window, document, sessionStorage, setTimeout: () => {} });
    for (const js of scripts(html)) {
        if (/^\s*window\._networkCsrfToken\s*=/.test(js)) vm.runInContext(js, context);
    }
    vm.runInContext(inline.slice(start, end), context);
    return { selected, events, window, switchView: view => context.switchNodesView(view),
        mapOpen: () => document.getElementById('viewNetwork').style.display !== 'none',
        listOpen: () => document.getElementById('viewList').style.display !== 'none' };
}

for (const rebuild of [false, true]) {
    test(`${rebuild ? 'Rebuild explicit fallback' : 'Classic default'} keeps the original loader and forms`, async t => {
        const { app, session, get } = mount(t, rebuild);
        const page = await get(rebuild ? '/panel/nodes?map=classic' : '/panel/nodes');
        assert.equal(page.status, 200);
        const ui = boot(page.body);
        assert.equal(ui.mapOpen(), rebuild);
        assert.equal(ui.listOpen(), !rebuild);
        if (!rebuild) ui.switchView('network');
        assert.equal(ui.window._c3Rebuild, rebuild);
        const asset = rebuild ? 'network.js' : 'network.min.js';
        const digest = createHash('sha256').update(readFileSync(path.resolve(__dirname, '../../../public/js', asset))).digest('hex');
        const selected = [...legacyAssets, `/js/${asset}?v=${digest.slice(0, 16)}`].map(src => ({ src, type: undefined }));
        assert.deepEqual(ui.selected, selected);
        const afterFailure = boot(page.body, { failAt: 1 });
        if (!rebuild) afterFailure.switchView('network');
        assert.deepEqual(afterFailure.selected, selected, 'legacy loader continues after a failed dependency');
        assert.ok(tagId(page.body, 'btnAddLink'));
        assert.ok(tagId(page.body, 'addLinkForm'));
        assert.equal(/<option value="kcp">/.test(page.body), rebuild);
        assert.equal(/name="kcpMtu"[^>]*min="576" max="1460"/.test(page.body), rebuild);
        const styleTemplateIds = [...page.body.matchAll(/<[^>]+\sid\s*=\s*(?:"rebuildPreviewGraphStyles"|'rebuildPreviewGraphStyles'|rebuildPreviewGraphStyles(?=[\s>]))/g)];
        assert.equal(styleTemplateIds.length, rebuild ? 1 : 0, 'only the Rebuild fallback has one preview stylesheet template');
        let classicHtml = page.body;
        if (rebuild) {
            const template = /<template id="rebuildPreviewGraphStyles">([\s\S]*?)<\/template>/.exec(page.body);
            assert.ok(template, 'the preview stylesheet must be in an inert template');
            assert.equal(template[1].trim(), `<link rel="stylesheet" href="/css/network-map.css?v=${assetRevision('css/network-map.css')}">`);
            classicHtml = page.body.slice(0, template.index) + page.body.slice(template.index + template[0].length);
        }
        assert.doesNotMatch(classicHtml, /\/js\/network\/dist\/|\/css\/network-map\.css/);
        if (!rebuild) return;

        const service = { locks: { run: callback => callback() } };
        app.use('/api/cascade', auth, routerForRebuild({ service }));
        const post = headers => request(app, '/api/cascade/links', { session, sessionID: 'fixture-session', headers, body: {} });
        const without = await post({});
        assert.equal(without.status, 403);
        assert.equal(JSON.parse(without.body).code, 'CSRF_TOKEN_INVALID');
        const withPageToken = await post({ 'x-csrf-token': ui.window._networkCsrfToken });
        assert.equal(withPageToken.status, 400);
        assert.equal(JSON.parse(withPageToken.body).error.code, 'REBUILD_INVALID_REQUEST');
    });
}

test('Rebuild defaults to modern with its session CSRF and the shared preview dialog', async t => {
    const { app, get, session } = mount(t, true);
    const page = await get('/panel/nodes');
    assert.equal(page.status, 200);
    const ui = boot(page.body);
    assert.equal(ui.mapOpen(), false);
    assert.equal(ui.listOpen(), true);
    assert.deepEqual(ui.selected, []);
    ui.switchView('network');
    ui.switchView('list');
    assert.deepEqual(ui.events, [['viewNetwork', 'network:hide']]);
    ui.switchView('network');
    assert.equal(ui.mapOpen(), true);
    assert.equal(ui.listOpen(), false);
    assert.deepEqual(ui.selected, [{ src: `/js/network/dist/index.js?v=${assetRevision('js/network/dist/index.js')}`, type: 'module' }]);
    assert.ok(session.panelCsrfToken && ui.window._networkCsrfToken === session.panelCsrfToken,
        'the modern module gets the authenticated panel session token');
    app.use('/api/cascade', auth, routerForRebuild({ service: {} }));
    const token = await request(app, '/api/cascade/rebuild/csrf-token', { method: 'GET', session });
    assert.equal(token.status, 200);
    assert.ok(JSON.parse(token.body).csrfToken === ui.window._networkCsrfToken);
    assert.equal(ui.window._networkI18n, undefined);
    assert.doesNotMatch(page.body, /cytoscape(?:-dagre)?\.min\.js|\/js\/network(?:\.min)?\.js|\/css\/network\.min\.css/);
    assert.ok(page.body.includes(`/css/network-map.css?v=${assetRevision('css/network-map.css')}`));
    assert.match(page.body, /href="\/panel\/nodes\?map=classic"/);
    assert.match(tagId(page.body, 'networkRoot'), /data-link-actions="true"/);
    assert.equal([...page.body.matchAll(/<dialog\b[^>]*\bid="rebuildPreview"/g)].length, 1);
    assert.ok(tagId(page.body, 'rebuildPreviewApply'));
    assert.ok(tagId(page.body, 'rebuildPreviewCancel'));
    assert.ok(scripts(page.body).some(js => /^\s*window\._networkRebuildPreviewI18n\s*=/.test(js)));
    for (const part of ['nm-bar', 'nm-body', 'nm-stage', 'nm-insp', 'nm-state']) assert.match(page.body, new RegExp(`class="${part}"`));
    const toolbar = page.body.match(/<div\b[^>]*id="networkToolbar"[^]*?(?=<div\b[^>]*id="listActions")/)?.[0] ?? '';
    assert.match(tagId(toolbar, 'btnAddLink'), /^<button\b[^>]*\btype="button"[^>]*\bdisabled\b/);
    assert.doesNotMatch(tagId(toolbar, 'btnAddLink'), /\s(?:hidden\b|onclick=|style=)/);
    assert.equal([...page.body.matchAll(/\bid="btnAddLink"/g)].length, 1);
    for (const id of ['addLinkForm', 'addLinkModal', 'btnAutoLayout']) assert.equal(tagId(page.body, id), '');
    assert.deepEqual([...page.body.matchAll(/data-nm-view="([^"]+)"/g)].map(m => m[1]), ['chains', 'graph', 'geo']);
    assert.equal(boot(page.body, { restore: true }).mapOpen(), true);
    assert.equal(boot(page.body, { blockedStorage: true }).mapOpen(), false);
});

test('mounted node list and edit page render unreachable removal only with the exact Rebuild opt-in', async t => {
    const previous = process.env.C3_REBUILD_REMOVE_UNREACHABLE;
    t.after(() => {
        if (previous === undefined) delete process.env.C3_REBUILD_REMOVE_UNREACHABLE;
        else process.env.C3_REBUILD_REMOVE_UNREACHABLE = previous;
    });
    const node = new HyNode({ _id: '1'.repeat(24), type: 'xray', name: 'Fixture portal', ip: '192.0.2.1', cascadeRole: 'portal' });
    const chain = value => ({ select() { return this; }, populate() { return this; }, lean() { return this; },
        sort() { return this; }, then(resolve, reject) { return Promise.resolve(value).then(resolve, reject); } });
    let rebuild = true;
    const { get } = mount(t, true, (_req, res) => { res.locals.c3Rebuild = rebuild; });
    t.mock.method(HyNode, 'find', () => chain([node]));
    t.mock.method(HyNode, 'findById', () => chain(node));
    t.mock.method(Link, 'find', () => chain([]));
    for (const [mode, flag, expected] of [[true, undefined, false], [true, 'true', false], [true, '1', true], [false, '1', false]]) {
        rebuild = mode;
        if (flag === undefined) delete process.env.C3_REBUILD_REMOVE_UNREACHABLE;
        else process.env.C3_REBUILD_REMOVE_UNREACHABLE = flag;
        const list = await get('/panel/nodes?map=modern');
        const edit = await get(`/panel/nodes/${node._id}`);
        for (const page of [list, edit]) {
            assert.equal(page.status, 200);
            assert.equal(page.body.includes('data-remove-unreachable-node='), expected);
            assert.equal(page.body.includes('"removeUnreachable":'), expected);
        }
        if (mode) assert.match(tagId(list.body, 'networkRoot'), /data-link-actions="true"/);
    }
});

test('map URLs open the tab, redirects preserve accepted flags, and Classic cannot opt into modern', async t => {
    const { app, get } = mount(t, true);
    for (const [suffix, query] of [['', 'view=network'], ['?map=classic', 'map=classic'], ['?map=modern', 'map=modern'],
        ['?map[]=classic', 'view=network'], ['?map=classic&map=modern', 'view=network'], ['?map=elsewhere', 'view=network']]) {
        const redirect = await get(`/panel/network${suffix}`);
        assert.equal(redirect.status, 302);
        assert.equal(redirect.headers.location, `/panel/nodes?${query}`);
        const followed = await get(redirect.headers.location);
        assert.equal(followed.status, 200);
        const ui = boot(followed.body, { blockedStorage: true });
        assert.equal(ui.mapOpen(), true);
        assert.equal(ui.listOpen(), false);
        assert.equal(ui.selected.some(s => s.type === 'module'), query !== 'map=classic');
    }
    const fallback = await get('/panel/nodes?map=classic');
    assert.match(fallback.body, /href="\/panel\/nodes\?map=modern"/);
    assert.match(fallback.body, /href="\?map=classic&amp;lang=zh-CN"/);
    assert.equal(boot((await get('/panel/nodes?map[]=classic')).body).mapOpen(), false);
    const denied = await request(app, '/panel/nodes?map=classic', { method: 'GET' });
    assert.equal(denied.headers.location, '/panel/login');
});

test('Classic explicit map URLs never load the modern mount', async t => {
    const { get } = mount(t, false);
    for (const flag of ['modern', 'classic']) {
        const redirect = await get(`/panel/network?map=${flag}`);
        const page = await get(redirect.headers.location);
        const ui = boot(page.body, { blockedStorage: true });
        assert.equal(redirect.headers.location, `/panel/nodes?map=${flag}`);
        assert.equal(ui.mapOpen(), true);
        assert.equal(ui.selected.at(-1).src.startsWith('/js/network.min.js?v='), true);
        assert.doesNotMatch(page.body, /\/js\/network\/dist\/|id="networkRoot"/);
    }
});

test('modern locale payload is limited, translated, and safe inside an HTML script element', async t => {
    const marker = '</script><script>fixture()</script>\u2028\u2029&';
    const { get } = mount(t, true, (req, res) => {
        if (req.query.fixture !== '1') return;
        res.locals.csrfToken = marker;
        const { t: translate, locales } = res.locals;
        res.locals.t = key => key === 'network.loadingTopology' ? marker : translate(key);
        res.locals.locales = { ...locales, network: { ...locales.network, map: { ...locales.network.map, searchPlaceholder: marker } } };
    });
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const page = await get(`/panel/nodes?map=modern&lang=${lang}`);
        assert.equal(page.status, 200);
        const { network } = require(`../../locales/${lang}.json`);
        const { map, mkcpAppliedUnverified } = network;
        const data = JSON.parse(mapDictionary(page.body));
        assert.equal(data.map.searchPlaceholder, map.searchPlaceholder);
        assert.equal(data.map.status.deployed, map.status.deployed);
        assert.equal(data.map.status.unknown, map.status.unknown);
        assert.equal(data.mkcpAppliedUnverified, mkcpAppliedUnverified);
        assert.equal(data.tunnelUnknown, map.tunnelUnknown);
        assert.deepEqual(data.map.linkActions, map.linkActions);
        for (const key of ['deploySuccess', 'deployFailed', 'chainDeploySuccess', 'chainDeployFailed', 'deleteSuccess',
            'csrfTokenInvalid', 'csrfTokenRefreshed', 'csrfAuthRequired', 'csrfOriginInvalid', 'csrfSavedDraft']) {
            assert.equal(typeof network[key], 'string', `${lang}: ${key} is explicitly translated`);
            assert.equal(data[key], network[key]);
        }
        assert.deepEqual(data.map.edit, map.edit);
        for (const key of ['open', 'submit', 'endpointsHint', 'noChanges', 'unapplied', 'apply'])
            assert.ok(map.edit[key], `${lang}: missing edit label ${key}`);
        if (map.linkEditNotice) assert.ok(!page.body.includes(`<p>${escapeXML(map.linkEditNotice)}</p>`));
        const add = page.body.match(/<button\b[^>]*id="btnAddLink"[^>]*>([^]*?)<\/button>/)?.[1] ?? '';
        assert.ok(add.trim().endsWith(escapeXML(network.addLink)));
        assert.ok(page.body.includes(map.openClassic));
        assert.equal(data.confirmUndeploy, undefined);
    }
    const adversarial = await get('/panel/nodes?fixture=1');
    assert.equal(adversarial.status, 200);
    const raw = mapDictionary(adversarial.body);
    assert.doesNotMatch(raw, /[<\u2028\u2029]/u);
    const parsed = JSON.parse(raw);
    assert.equal(parsed.loadingTopology, marker);
    assert.equal(parsed.map.searchPlaceholder, marker);
    assert.equal(boot(adversarial.body).window._networkCsrfToken, marker);
    assert.doesNotMatch(adversarial.body, /<script>fixture\(\)<\/script>/);
});

test('a tokenless modern mount is read-only and emits no CSRF bootstrap', async t => {
    const { get } = mount(t, true, (_req, res) => { delete res.locals.csrfToken; });
    const page = await get('/panel/nodes?map=modern');
    assert.equal(page.status, 200);
    assert.match(tagId(page.body, 'networkRoot'), /data-read-only="true"/);
    assert.doesNotMatch(tagId(page.body, 'networkRoot'), /data-link-actions|data-save-positions/);
    assert.equal(tagId(page.body, 'btnAddLink'), '');
    assert.ok(page.body.includes(`<p>${escapeXML(translate('network.map.readOnlyNotice'))}</p>`));
    assert.equal(boot(page.body).window._networkCsrfToken, undefined);
});

test('the authenticated Rebuild mount reaches the effective link health handler', async t => {
    const prior = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (prior === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = prior;
    });
    const id = '0123456789abcdef01234567';
    const row = { _id: id, mode: 'forward', status: 'deployed' };
    t.mock.method(Link, 'findById', received => {
        assert.equal(received, id);
        return { select: () => Object.assign(Promise.resolve(row), { lean: async () => row }) };
    });
    const health = t.mock.method(require('../../services/cascadeService'), 'healthCheckLink', async received => {
        assert.equal(received, row);
        return false;
    });
    const app = express();
    // Same order as index.js: the Rebuild router falls through for health.
    app.use('/api/cascade', requireAuth, routerForRebuild({ service: {} }));
    app.use('/api/cascade', requireAuth, require('../cascade'));
    const response = await request(app, `/api/cascade/links/${id}/health`, {
        method: 'GET', session: { authenticated: true },
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(JSON.parse(response.body).healthy, false);
    assert.equal(health.mock.callCount(), 1);
});
