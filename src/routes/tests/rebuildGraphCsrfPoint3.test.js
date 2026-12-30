'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { IncomingMessage, ServerResponse, request: httpRequest } = require('node:http');
const { Socket } = require('node:net');
const { tmpdir } = require('node:os');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const { createHash, webcrypto, randomUUID } = require('node:crypto');
const { render } = require('../panel/helpers');
const express = require('express');
const auth = require('../../middleware/auth');
const { t } = require('../../middleware/i18n');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { removalError } = require('../../services/rebuildRemovalPlan');
const { persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
const { fixture: retainedCutover } = require('../../services/tests/helpers/rebuildRetainedMainFixture');

const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');

const root = path.resolve(__dirname, '../../..');
const assetUrl = file => `/js/${file}?v=` + createHash('sha256')
    .update(readFileSync(path.join(root, 'public/js', file))).digest('hex').slice(0, 16);
const origin = 'https://graph.example.invalid';
const hostname = new URL(origin).host;
const refreshPath = '/api/cascade/rebuild/csrf-token';
const previewPath = '/api/cascade/rebuild/preview';
const deployPath = '/api/cascade/topology/deploy';
const linkId = 'a'.repeat(24);
const previewId = 'b'.repeat(64);
const signedRemovalPreview = 'b'.repeat(128);
const removalSelection = { linkId, remove: true };
const removePath = '/api/cascade/links/' + linkId;
const operationIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const csrf = code => ({ error: 'CSRF validation failed', code });

// Real Express dispatch and auth/CSRF guards, no sockets listening or connecting.
function makeApp(previewFailure, deployFailure, locks, deployResult = async () => ({}), removalPreview = () => ({
    allowed: true, previewId: signedRemovalPreview, nodes: [{ nodeId: '1'.repeat(24), profiles: [profile('main', [])] }],
})) {
    const admin = panelAdminFixture('fixture');
    const peer = panelAdminFixture('different-actor', 'a00000000000000000000002');
    const { startPanelOperation: admitPanel } = require('../../services/panelAdminAdmission').createAdminAdmission({
        readAdmin: async session => await admin.readAdmin(session) ?? await peer.readAdmin(session),
    });
    const browser = { ...admin.session }, other = { ...browser };
    const otherActor = { ...peer.session };
    const stale = issuePanelCsrfToken({ session: browser });
    const fresh = issuePanelCsrfToken({ session: other });
    const calls = [];
    const service = { locks, execute: async input => {
        calls.push(input);
        if (input.preview && previewFailure) throw previewFailure;
        if (input.preview) return input.remove ? removalPreview() : { allowed: true, previewId, nodes: [] };
        if (deployFailure) throw deployFailure;
        return deployResult(input);
    } };
    const app = express();
    app.set('trust proxy', 1);
    app.use(express.json());
    app.use((req, res, next) => {
        // Model the entry's CORS header and the already-resolved authentication state.
        res.set('Access-Control-Allow-Origin', 'https://cors.example.invalid');
        if (['fixture=session', 'fixture=both'].includes(req.headers.cookie)) {
            req.session = browser;
            req.sessionID = 'main-session';
        }
        if (req.headers.cookie === 'fixture=other') {
            req.session = other;
            req.sessionID = 'another-session';
        }
        if (req.headers.cookie === 'fixture=other-actor') {
            req.session = otherActor;
            req.sessionID = 'main-session';
        }
        if (['fixture=api', 'fixture=both'].includes(req.headers.cookie)) req.apiKey = { scopes: ['nodes:read'] };
        if (req.headers.cookie === 'fixture=api-write') req.apiKey = { scopes: ['nodes:read', 'nodes:write'] };
        next();
    });
    app.use('/api/cascade', (req, res, next) => req.apiKey ? next() : auth(req, res, next),
        routerForRebuild({ service, Link: {}, Node: {}, operations: persistence().operations, admitPanel }));
    const request = (url, { method = 'GET', headers = {}, body } = {}) => new Promise(resolve => {
        const req = new IncomingMessage(new Socket());
        Object.assign(req, { url, method, headers: { host: hostname, 'x-forwarded-proto': 'https',
            ...(body ? { 'content-length': String(Buffer.byteLength(body)) } : {}), ...Object.fromEntries(new Headers(headers)) } });
        if (body) req.push(body);
        req.push(null);
        const res = new ServerResponse(req);
        res.end = bytes => {
            const response = new Response(bytes, { status: res.statusCode, headers: res.getHeaders() });
            Object.defineProperty(response, 'url', { value: origin + url });
            resolve(response);
        };
        app(req, res);
    });
    return { request, stale, fresh, calls, rotate: () => { browser.panelCsrfToken = fresh; } };
}

function response(url, body, status = 200, options = {}) {
    const res = new Response(typeof body === 'string' ? body : JSON.stringify(body), { status,
        headers: { 'content-type': options.type || 'application/json' } });
    Object.defineProperties(res, { url: { value: options.url || url }, redirected: { value: !!options.redirected } });
    return res;
}

// Render the complete templates; only the DOM/Cytoscape APIs and Fetch are
// modelled. Missing rendered IDs are not filled in by the harness.
function mount(view, lang, csrfToken, rebuild, send, { onDialog, confirm = () => true, useModernMap = false,
    clock, card, trackApply = false, sessionStorage = { getItem: () => 'network', removeItem() {} } } = {}) {
    let html;
    render({ locals: { t: key => t(key, lang), locales: require(`../../locales/${lang}.json`), lang, csrfToken, c3Rebuild: rebuild },
        render(layout, data) { assert.equal(layout, 'layout'); html = data.content; },
    }, view, {
        nodes: [], groups: [], nodesCount: 0, linksCount: 0, ipProtocolCount: {},
        panelDomain: hostname, loadBalancingEnabled: false, useModernMap,
    });
    const tags = new Map(), resources = [], requests = [], confirmations = [], alerts = [];
    let runAsset;
    function element() {
        const children = [], classes = new Set();
        return { style: {}, children, listeners: {},
            addEventListener(event, callback) { this.listeners[event] = callback; },
            classList: { add: k => classes.add(k), remove: k => classes.delete(k), contains: k => classes.has(k) },
            querySelector: selector => selector === '.info-loading' ? children.find(child => child.className === 'info-loading') : null,
            querySelectorAll: () => [],
            appendChild(child) {
                children.push(child);
                if (child.id) tags.set(child.id, child);
                if (child.src) { runAsset(child.src); child.onload?.(); }
            },
            remove() { this.removed = true; },
        };
    }
    for (const [, id, rest] of html.matchAll(/\bid="([\w-]+)"([^>]*)/g)) {
        tags.set(id, Object.assign(element(), { hidden: /(?:^|\s)hidden(?:\s|$)/.test(rest) }));
    }
    const waiting = tags.get('rebuildPreviewWaiting');
    if (waiting) waiting.textContent = html.match(/\bid="rebuildPreviewWaiting"[^>]*>([^<]*)</)[1];
    const dialog = tags.get('rebuildPreview');
    if (dialog && onDialog) {
        dialog.showModal = () => { assert.ok(!dialog.open); dialog.open = true; onDialog(dialog); };
        dialog.close = () => { if (dialog.open) { dialog.open = false; dialog.onclose?.(); } };
    }
    const document = {
        readyState: 'complete', body: element(), createElement: element,
        addEventListener(event, callback) {
            assert.equal(event, 'visibilitychange');
            assert.equal(typeof callback, 'function');
        },
        getElementById: id => tags.get(id) ?? null,
        querySelectorAll: selector => card && selector === '[data-apply-node-settings]' ? [card] : [],
        querySelector(selector) {
            if (selector === '.network-loading') return document.body.querySelector(selector);
            if (selector === '.info-loading') return tags.get('nodeInfoBody')?.querySelector(selector);
            return null;
        },
    };
    if (!useModernMap) tags.get('btnAddLink').parentElement = element();
    const handlers = {}, drawn = [];
    const emptyEdge = Object.assign([], { filter: () => emptyEdge, data: () => undefined });
    const cytoscape = () => ({
        on(event, query, cb) { handlers[event + query] = cb; },
        edges: () => emptyEdge, nodes: () => [], getElementById: () => emptyEdge,
        elements: () => ({ remove() {}, unselect() {} }),
        add(elements) { drawn.push(elements); }, fit() {},
    });
    const context = vm.createContext({ document, URL, AbortController, AbortSignal, setTimeout() {}, clearTimeout() {}, setInterval() {},
        MutationObserver: class { observe() {} },
        location: { origin }, sessionStorage, cytoscape,
        confirm: message => { confirmations.push(message); return confirm(message); },
        alert: message => { alerts.push(message); },
        fetch: async (url, init = {}) => {
            const target = new URL(url, origin);
            const call = { url: target.href, pathname: target.pathname, ...init };
            requests.push(call);
            return send(call);
        },
    });
    context.window = context;
    if (trackApply) context.crypto = webcrypto;
    runAsset = src => {
        resources.push(src);
        if (/^\/js\/(network|rebuild-preview|rebuild-apply-lock)\.js\?/.test(src)) {
            vm.runInContext(readFileSync(path.join(root, 'public', src.split('?')[0]), 'utf8'), context);
        }
    };
    for (const [, src, code] of html.matchAll(/<script(?: src="([^"]+)"[^>]*)?>([\s\S]*?)<\/script>/g)) {
        if (src) runAsset(src);
        else if (['_networkCsrfToken', '_networkRebuildPreviewI18n', '_rebuildApplyLock'].some(key => code.includes(key))) vm.runInContext(code, context);
    }
    // Keep the map's startup timers dormant and model time only after mounting.
    if (clock) Object.assign(context, clock);
    const openEdge = () => handlers.tapedge({ target: { data: () => ({ linkId, label: 'Graph fixture' }) } });
    return { context, document, requests, resources, openEdge, confirmations, alerts, html, drawn,
        get: suffix => document.getElementById('rebuildPreview' + suffix),
        refresh: () => document.getElementById('btnRefresh').listeners.click(),
        toast: () => document.getElementById('toast')?.textContent };
}

function previewClock() {
    let now = 0, next = 0;
    const timers = new Map();
    return {
        setTimeout(callback, ms) { timers.set(++next, { callback, due: now + ms }); return next; },
        clearTimeout(id) { timers.delete(id); },
        advance(ms) {
            now += ms;
            for (const [id, timer] of timers) if (timer.due <= now) {
                timers.delete(id);
                timer.callback();
            }
        },
        pending: () => timers.size,
    };
}

for (const [lang, surface, outcome, timeoutCopy] of [
    ['ru', 'node', 'timeout', 'Предпросмотр не уложился в 180 с'],
    ['en', 'legacy delete', 'timeout', 'Preview did not finish within 180 seconds'],
    ['zh-CN', 'legacy deploy', 'timeout', '预览未能在 180 秒内完成'],
    ['en', 'modern chain', 'timeout', 'Preview did not finish within 180 seconds'],
    ['ru', 'modern delete', 'timeout', 'Предпросмотр не уложился в 180 с'],
    ['en', 'legacy delete', 'cancel'],
    ['en', 'legacy deploy', 'refuse'],
]) test(`Preview deadline (${surface}/${lang}): ${outcome}`, async testContext => {
    const clock = previewClock(), body = withResolversForTest(), opened = withResolversForTest();
    const app = makeApp();
    const nodeId = '1'.repeat(24), status = {};
    const card = { dataset: { applyNodeSettings: nodeId }, closest: () => ({ querySelector: () => status }),
        addEventListener(event, handler) { assert.equal(event, 'click'); this.click = handler; } };
    const modern = surface.startsWith('modern'), removing = surface.endsWith('delete');
    const ui = mount('nodes', lang, app.stale, true, call => {
        // Headers arrive immediately. The deadline also covers consuming JSON.
        call.signal?.addEventListener('abort', () => body.reject(new DOMException('Body aborted', 'AbortError')));
        const res = response(call.url, {}, outcome === 'refuse' ? 409 : 200);
        res.json = () => body.promise;
        return res;
    }, { clock, card, useModernMap: modern, onDialog: opened.resolve });
    let action;
    if (modern) {
        assert.ok(ui.html.includes(assetUrl('network/dist/index.js')));
        const { createActions } = await import('../../../public/js/network/src/core/actions.js');
        const previous = { window: global.window, fetch: global.fetch };
        Object.assign(global, { window: ui.context, fetch: ui.context.fetch });
        testContext.after(() => Object.assign(global, previous));
        const edgeId = `link-${linkId}`;
        const actions = createActions({ index: { links: new Map([[edgeId, {}]]) },
            refreshAfterWrite: () => assert.fail('Preview alone did not mutate') });
        const run = () => removing ? actions.remove(edgeId) : actions.deployChain(edgeId);
        action = run();
        assert.equal(await run(), false, 'an overlapping action is fenced');
    } else {
        action = surface === 'node' ? card.click()
            : removing ? ui.context._cascadeDelete(linkId) : ui.context._cascadeDeploy(linkId);
    }
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    assert.equal(get('Waiting')?.hidden, false, 'rendered wait indicator is visible during Preview');
    assert.equal(get('Waiting').textContent, t('network.rebuildPreview.waiting', lang));
    const [call] = ui.requests;
    assert.equal(call.pathname, previewPath);
    assert.equal(call.method, 'POST');
    assert.deepEqual(JSON.parse(call.body), surface === 'node' ? { nodeId }
        : removing ? { linkId, remove: true } : modern ? { linkId } : { linkId, expectedTopologyRevision: null });
    assert.equal(clock.pending(), 1);
    await new Promise(resolve => setImmediate(resolve));
    clock.advance(135_000);
    assert.equal(get('Waiting').hidden, false);
    assert.equal(ui.requests[0].signal.aborted, false);
    if (outcome === 'timeout') {
        clock.advance(44_999);
        assert.equal(ui.requests[0].signal.aborted, false);
        clock.advance(1);
    } else {
        body.resolve(outcome === 'refuse' ? { error: { code: 'REBUILD_BUSY' } }
            : { allowed: true, removal: true, previewId: signedRemovalPreview,
                nodes: [{ nodeId, profiles: [profile('main', []), profile('bridge', [])] }] });
    }
    await openedBy({ ...ui, opened: opened.promise }, action);
    assert.equal(get('Waiting').hidden, true);
    assert.equal(clock.pending(), 0);
    assert.equal(ui.requests[0].signal.aborted, outcome === 'timeout');
    if (outcome === 'timeout') assert.equal(get('Warning').textContent, timeoutCopy);
    if (outcome === 'refuse') assert.equal(get('Warning').textContent, t('network.rebuildPreview.operationErrors.REBUILD_BUSY', lang));
    assert.equal(get('Apply').hidden, outcome !== 'cancel');
    get('Cancel').onclick();
    await action;
    if (outcome === 'cancel') assert.equal(ui.toast(), t('network.rebuildPreview.cancelled', lang));
    if (surface === 'node') assert.equal(card.disabled, false);
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
});

function dispatch(app, call) {
    if (call.pathname === '/api/cascade/topology') return response(call.url, { nodes: [], edges: [] });
    if (call.pathname === '/api/cascade/links' && !call.method) return response(call.url, { links: [], topologyRevision: 7, deployedRevision: 6 });
    return app.request(call.pathname, { method: call.method, body: call.body,
        headers: { cookie: 'fixture=session', ...Object.fromEntries(new Headers(call.headers)),
            ...(['POST', 'DELETE'].includes(call.method) ? { origin } : {}) } });
}

test('rebuild nodes drawer keeps Delete but offers no strict Undeploy action', async () => {
    const ui = mount('nodes', 'ru', '', true, () => assert.fail('unexpected strict request'));
    ui.openEdge();
    const drawer = ui.document.getElementById('nodeInfoBody').innerHTML;
    assert.match(drawer, /id="btnDelete"/);
    assert.doesNotMatch(drawer, /id="btnUndeploy"|_cascadeUndeploy\(/);
    await ui.context._cascadeUndeploy(linkId);
    assert.deepEqual(ui.requests, []);
});

for (const [reason, copyKey] of [
    ['RUNTIME_FOREIGN_CHANGE', 'neighborRuntimeForeignChange'],
    ['NETWORK_OBSERVATION_REQUIRED', 'neighborNetworkNotReady'],
]) test(`link remove preview preserves ${reason} and never dispatches deletion`, async () => {
    const { checkNeighborRefusal } = require('../../services/rebuildNeighborRefusal');
    const previewFailure = checkNeighborRefusal(Object.assign(new Error('/private/diag'), {
        code: 'REBUILD_L2TP_APPLY_NETWORK_REFUSED', reason,
    }), '212 East');
    const app = makeApp(previewFailure);
    const req = { method: 'POST', body: JSON.stringify({ linkId, remove: true }), headers: {
        cookie: 'fixture=session', origin, 'content-type': 'application/json', 'x-csrf-token': app.stale,
    } };
    assert.equal((await app.request(previewPath, { ...req, headers: { ...req.headers, cookie: 'fixture=api' } })).status, 403);
    assert.deepEqual(app.calls, []);
    const projected = await app.request(previewPath, req);
    assert.equal(projected.status, 409);
    const body = await projected.json();
    assert.deepEqual(body, { error: {
        code: 'REBUILD_RETIRE_NEIGHBOR_REFUSED', neighborName: '212 East', reason,
    } });
    const texts = new Set();
    for (const lang of ['en', 'ru', 'zh-CN']) {
        let opened;
        const shown = new Promise(resolve => { opened = resolve; });
        const ui = mount('nodes', lang, app.stale, true, call => dispatch(app, call), { onDialog: opened });
        const action = ui.context._cascadeDelete(linkId);
        await openedBy({ opened: shown, confirmations: ui.confirmations }, action);
        assert.deepEqual(ui.requests.filter(call => call.method).map(call => call.pathname), [previewPath]);
        const copy = require(`../../locales/${lang}.json`).nodes.retireRelay;
        const warning = ui.document.getElementById('rebuildPreviewWarning');
        assert.equal(typeof copy[copyKey], 'string');
        texts.add(copy[copyKey]);
        assert.equal(warning.textContent, copy.neighborRefused.replace('{name}', '212 East') + ' ' + copy[copyKey]);
        assert.equal(warning.innerHTML, undefined);
        assert.equal(ui.document.getElementById('rebuildPreviewApply').hidden, true);
        ui.document.getElementById('rebuildPreviewCancel').onclick();
        await action;
    }
    assert.equal(texts.size, 3);
    assert.equal(app.calls.length, 4);
    assert.ok(app.calls.every(call => call.preview === true && call.remove === true));
});

for (const [view, lang, actionCopy] of [['network', 'ru', /Повторите действие вручную/], ['nodes', 'en', /Retry the action manually/]]) {
    test(`${view} (${lang}): stale session token is reread from real rebuild route, never replaying preview`, async () => {
        const app = makeApp();
        const ui = mount(view, lang, app.stale, true, call => dispatch(app, call));
        assert.ok(ui.resources.some(src => src.startsWith('/js/network.js?')));
        ui.openEdge();
        assert.match(ui.document.getElementById('nodeInfoBody').innerHTML, /window\._cascadeDeploy\('/);
        app.rotate();
        await ui.context._cascadeDeploy(linkId);
        assert.match(ui.toast(), actionCopy);
        assert.match(ui.toast(), /\(CSRF_TOKEN_INVALID\)/);
        assert.ok(!ui.toast().includes(app.fresh) && !ui.toast().includes('CSRF validation failed'));
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, refreshPath]);
        assert.deepEqual(app.calls, []);
        const [write, read] = ui.requests;
        assert.equal(write.headers['x-csrf-token'], app.stale);
        assert.deepEqual(JSON.parse(write.body), { expectedTopologyRevision: null, linkId });
        assert.equal(read.method, 'GET');
        assert.equal(read.cache, 'no-store');
        assert.equal(read.headers?.['x-csrf-token'], undefined);
        assert.equal(read.headers?.Authorization, undefined);
        for (const call of ui.requests) {
            assert.equal(new URL(call.url).origin, origin);
            assert.equal(call.mode, 'same-origin');
            assert.equal(call.credentials, 'same-origin');
            assert.equal(call.redirect, 'error');
        }
        // Only a new explicit operator action consumes the reread token.
        await ui.context._cascadeDeploy(linkId);
        assert.deepEqual(ui.requests.slice(2, 4).map(call => [call.pathname, call.headers['x-csrf-token'] === app.fresh]),
            [[previewPath, true], [deployPath, true]]);
        assert.deepEqual(app.calls.map(call => call.preview), [true, false]);
        assert.doesNotMatch(ui.toast(), /CSRF_/);
    });

    test(`${view}: stock still selects the minified graph without rebuild recovery`, () => {
        const ui = mount(view, lang, 'fixture', false, () => assert.fail('unexpected fetch'));
        const version = require('node:crypto').createHash('sha256')
            .update(readFileSync(path.join(root, 'public/js/network.min.js'))).digest('hex').slice(0, 16);
        assert.ok(ui.resources.includes('/js/network.min.js?v=' + version));
        assert.ok(!ui.resources.some(src => src.startsWith('/js/network.js?')));
        assert.equal(ui.document.getElementById('rebuildPreview'), null);
        assert.equal(ui.context.C3RebuildPreview, undefined);
    });
}

test('rebuild token route is session-only, non-cacheable and not CORS-readable', async () => {
    const app = makeApp();
    const get = headers => app.request(refreshPath, { headers });
    const a = await get({ cookie: 'fixture=session', 'sec-fetch-site': 'same-origin' });
    assert.equal(a.status, 200);
    assert.equal(a.headers.get('cache-control'), 'no-store');
    assert.equal(a.headers.get('access-control-allow-origin'), null);
    assert.deepEqual(await a.json(), { csrfRequired: true, csrfToken: app.stale });
    assert.equal((await get({})).status, 401);
    for (const headers of [{ cookie: 'fixture=api' }, { cookie: 'fixture=session', origin: 'http://' + hostname },
        { cookie: 'fixture=session', 'sec-fetch-site': 'same-site' }]) {
        const denied = await get(headers);
        assert.equal(denied.status, 403);
        assert.equal(await denied.text(), 'Forbidden');
    }
});

test('mounted rebuild token GET accepts literal null Origin only with exact same-origin metadata', async () => {
    const app = makeApp();
    for (const [site, status] of [[undefined, 403], ['same-site', 403], ['cross-site', 403],
        ['none', 403], ['Same-Origin', 403], ['same-origin, same-origin', 403], ['same-origin', 200]]) {
        const res = await app.request(refreshPath, { headers: {
            cookie: 'fixture=session', origin: 'null', ...(site === undefined ? {} : { 'sec-fetch-site': site }),
        } });
        assert.equal(res.status, status, `Sec-Fetch-Site: ${site}`);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        assert.equal(res.headers.get('access-control-allow-origin'), null);
        if (status === 200) {
            assert.deepEqual(await res.json(), { csrfRequired: true, csrfToken: app.stale });
        } else {
            assert.equal(await res.text(), 'Forbidden');
        }
    }
    for (const [cookie, status] of [[undefined, 401], ['fixture=api', 403], ['fixture=both', 403]]) {
        const res = await app.request(refreshPath, { headers: { cookie, origin: 'null', 'sec-fetch-site': 'same-origin' } });
        assert.equal(res.status, status);
        if (status === 403) {
            assert.equal(res.headers.get('cache-control'), 'no-store');
            assert.equal(res.headers.get('access-control-allow-origin'), null);
            assert.equal(await res.text(), 'Forbidden');
        }
    }
    assert.deepEqual(app.calls, []);
});

for (const [code, copy] of [['CSRF_AUTH_REQUIRED', /Sign in to the panel again/],
    ['CSRF_ORIGIN_INVALID', /configured address/]]) {
    test(`${code} produces actionable text but does not reread`, async () => {
        const ui = mount('nodes', 'en', 'fixture', true, ({ url }) => response(url, csrf(code), 403));
        await ui.context._cascadeDeploy(linkId);
        assert.match(ui.toast(), copy);
        assert.ok(ui.toast().endsWith(`(${code})`));
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
    });
}

for (const [label, rejected] of [
    ['arbitrary 403', url => response(url, { error: 'restricted' }, 403)],
    ['unknown CSRF code', url => response(url, csrf('CSRF_TOKEN_EXPIRED'), 403)],
    ['nested CSRF-looking code', url => response(url, { error: { code: 'CSRF_TOKEN_INVALID' } }, 403)],
    ['conflicting outcome in error envelope', url => response(url, { ...csrf('CSRF_TOKEN_INVALID'), desiredSaved: true }, 403)],
    ['non-CSRF error discriminator', url => response(url, { error: 'another error', code: 'CSRF_TOKEN_INVALID' }, 403)],
    ['unparseable 403', url => response(url, '{', 403)],
    ['401 with CSRF-shaped JSON', url => response(url, csrf('CSRF_TOKEN_INVALID'), 401)],
    ['network failure after dispatch', () => { throw new TypeError('Failed to fetch'); }],
    ['mutating redirect', url => response(url, csrf('CSRF_TOKEN_INVALID'), 403, { redirected: true })],
]) {
    test(`${label}: do not reread or replay the failed deploy`, async () => {
        const ui = mount('nodes', 'en', 'fixture', true, ({ pathname, url }) => {
            if (pathname === previewPath) return response(url, { nodes: [], allowed: true, previewId });
            assert.equal(pathname, deployPath);
            return rejected(url);
        });
        await ui.context._cascadeDeploy(linkId);
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, deployPath]);
        assert.doesNotMatch(ui.toast(), /session token|Sign in to the panel|configured address/);
        assert.equal(ui.document.getElementById('toast').className, 'toast show error');
    });
}

for (const [label, rejectedRead] of [
    ['rejected response', url => response(url, { error: 'Authentication required' }, 401)],
    ['API-key mode', url => response(url, { csrfRequired: false, csrfToken: 'b'.repeat(43) })],
    ['wrong URL', url => response(url, { csrfRequired: true, csrfToken: 'b'.repeat(43) }, 200, { url: origin + '/login' })],
    ['foreign URL', url => response(url, { csrfRequired: true, csrfToken: 'b'.repeat(43) }, 200, { url: 'https://foreign.invalid/' })],
    ['redirected response', url => response(url, { csrfRequired: true, csrfToken: 'b'.repeat(43) }, 200, { redirected: true })],
    ['HTML login page', url => response(url, '<form></form>', 200, { type: 'text/html' })],
    ['same rejected token', url => response(url, { csrfRequired: true, csrfToken: 'a'.repeat(43) })],
    ['invalid token', url => response(url, { csrfRequired: true, csrfToken: 'bad token' })],
    ['transport rejection', () => { throw new TypeError('Failed to fetch'); }],
]) {
    test(`${label}: failed token reread keeps the original code and asks to reload`, async () => {
        const oldToken = 'a'.repeat(43);
        let writeCount = 0;
        const ui = mount('network', 'en', oldToken, true, ({ pathname, url }) => {
            if (pathname === refreshPath) return rejectedRead(url);
            assert.equal(pathname, previewPath);
            return response(url, writeCount++ === 0 ? csrf('CSRF_TOKEN_INVALID') : { error: 'Forbidden' }, 403);
        });
        await ui.context._cascadeDeploy(linkId);
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, refreshPath]);
        assert.match(ui.toast(), /Reload the topology page.*\(CSRF_TOKEN_INVALID\)/);
        await ui.context._cascadeDeploy(linkId);
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, refreshPath, previewPath]);
        assert.ok(ui.requests[2].headers['x-csrf-token'] === oldToken);
    });
}

test('session change between accepted preview and deploy refreshes once without resending apply', async () => {
    const app = makeApp();
    const ui = mount('nodes', 'en', app.stale, true, call => {
        if (call.pathname === deployPath) app.rotate();
        return dispatch(app, call);
    });
    await ui.context._cascadeDeploy(linkId);
    assert.match(ui.toast(), /Retry the action manually.*\(CSRF_TOKEN_INVALID\)/);
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, deployPath, refreshPath]);
    assert.deepEqual(app.calls.map(call => call.preview), [true]);
    assert.deepEqual(JSON.parse(ui.requests[1].body), { expectedTopologyRevision: null, linkId, expectedPreview: previewId });
});

test('a concurrent refresh cannot change the token of an already started workflow', async () => {
    const app = makeApp();
    const heldPreview = withResolversForTest();
    const accepted = withResolversForTest();
    let previews = 0;
    const ui = mount('nodes', 'en', app.stale, true, async call => {
        const result = await dispatch(app, call);
        if (call.pathname === previewPath && ++previews === 1) {
            assert.equal(result.status, 200);
            accepted.resolve();
            await heldPreview.promise;
        }
        return result;
    });
    const first = ui.context._cascadeDeploy(linkId);
    await Promise.race([accepted.promise, first.then(() => assert.fail('first preview did not reach the hold'))]);
    app.rotate();
    await ui.context._cascadeDeploy(linkId);
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, previewPath, refreshPath]);
    heldPreview.resolve();
    await first;
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, previewPath, refreshPath, deployPath]);
    assert.ok(ui.requests[3].headers['x-csrf-token'] === app.stale);
    assert.deepEqual(app.calls.map(call => call.preview), [true]);
    assert.match(ui.toast(), /\(CSRF_TOKEN_INVALID\)/);
});

test('a saved quick-create draft is not lost or saved again after the apply is refused', async () => {
    const app = makeApp();
    const ui = mount('nodes', 'en', app.stale, true, call => {
        if (call.pathname === '/api/cascade/links' && call.method === 'POST') {
            app.rotate();
            return response(call.url, { executionMode: 'rebuild', status: 'awaiting_preview', desiredSaved: true,
                linkId, preview: { nodes: [], allowed: true, previewId } });
        }
        return dispatch(app, call);
    });
    for (const [id, value] of Object.entries({ quickLinkName: 'fixture link', quickLinkMode: 'reverse',
        quickPortalId: 'c'.repeat(24), quickBridgeId: 'd'.repeat(24), quickTunnelPort: '10086', quickTunnelProtocol: 'vless' })) {
        ui.document.getElementById(id).value = value;
    }
    ui.document.getElementById('quickAutoDeploy').checked = true;
    await ui.document.getElementById('quickLinkForm').listeners.submit({ preventDefault() {} });
    assert.match(ui.toast(), /The link was saved\. Use Deploy on that link instead of saving it again\./);
    assert.match(ui.toast(), /\(CSRF_TOKEN_INVALID\)/);
    const writes = ui.requests.filter(call => call.method === 'POST');
    assert.deepEqual(writes.map(call => call.pathname), ['/api/cascade/links', deployPath]);
    assert.equal(ui.requests.filter(call => call.pathname === refreshPath).length, 1);
    assert.deepEqual(app.calls, []);
});

test('delete refusal after preview never resends DELETE or marks it accepted', async () => {
    const app = makeApp(), previewOpened = withResolversForTest(), refusedOpened = withResolversForTest();
    let opens = 0;
    const ui = mount('network', 'ru', app.stale, true, async call => {
        if (call.method !== 'DELETE') return dispatch(app, call);
        app.rotate();
        const res = await dispatch(app, call);
        assert.equal(res.status, 403);
        assert.deepEqual(await res.clone().json(), csrf('CSRF_TOKEN_INVALID'));
        return res;
    }, { trackApply: true, onDialog: dialog => (++opens === 1 ? previewOpened : refusedOpened).resolve(dialog) });
    const action = ui.context._cascadeDelete(linkId);
    await openedBy({ ...ui, opened: previewOpened.promise }, action);
    assert.equal(ui.get('Apply').hidden, false);
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
    ui.get('Apply').onclick();
    await openedBy({ ...ui, opened: refusedOpened.promise }, action);
    assert.equal(ui.get('Title').textContent, t('network.rebuildPreview.refused', 'ru'));
    assert.match(ui.get('Warning').textContent, /Повторите действие вручную.*\(CSRF_TOKEN_INVALID\)/);
    assert.equal(ui.get('Apply').hidden, true);
    assert.equal(ui.context.C3RebuildPreview.applyPending(), false);
    ui.get('Apply').onclick();
    ui.get('Cancel').onclick();
    await action;
    assert.deepEqual(ui.requests.filter(call => call.method).map(call => [call.method, call.pathname]),
        [['POST', previewPath], ['DELETE', removePath], ['GET', refreshPath]]);
    assertRemovalWrite(ui.requests[1], app.stale, { expectedPreview: signedRemovalPreview });
    assert.deepEqual(app.calls.map(call => [call.preview, call.remove]), [[true, true]]);
    assert.equal(ui.confirmations.length, 0);
    assert.equal(ui.toast(), undefined);
});

test('bridge placeholder refusal: actual Deploy toast uses localized guidance only for the dedicated code', async () => {
    const bridge = 'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED';
    for (const lang of ['en', 'ru', 'zh-CN']) {
        for (const code of [bridge, 'REBUILD_L2TP_APPLY_NETWORK_REFUSED']) {
            const app = makeApp(undefined, Object.assign(new Error('private fixture detail'), { code }));
            const ui = mount('nodes', lang, app.stale, true, call => dispatch(app, call));
            await ui.context._cascadeDeploy(linkId);
            assert.ok(ui.toast().includes(t(code === bridge ? 'network.bridgePlaceholderUnproved'
                : `network.rebuildPreview.operationErrors.${code}`, lang)));
            assert.doesNotMatch(ui.toast(), /REBUILD_L2TP_APPLY_/);
            assert.doesNotMatch(ui.toast(), /private fixture detail/);
            assert.deepEqual(app.calls.map(call => call.preview), [true, false]);
        }
    }
});

const mainUnresolved = 'REBUILD_MAIN_CUTOVER_UNRESOLVED';
const transitGuard = 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE';
const privateText = '<private-host-wire>/etc/fixture';
const cutoverFault = (failure, code = mainUnresolved) => Object.assign(new Error(privateText), {
    code, failure, retryAllowed: true, outcome: 'rolled-back', stderr: privateText, preview: { raw: privateText },
});
const checkpointFailures = [
    ['agent-stop', 'REBUILD_AGENT_STOP_UNCONFIRMED'],
    ['main-publication', 'REBUILD_MAIN_PUBLICATION_UNCONFIRMED'],
    ['xray-restart', 'REBUILD_MAIN_RESTART_UNCONFIRMED'],
    ['agent-start', 'REBUILD_AGENT_START_UNCONFIRMED'],
    ['agent-reconcile', 'REBUILD_NODE_USER_SYNC_UNCONFIRMED'],
];

test('Rebuild cutover response appends only allowlisted authority check IDs', async () => {
    const phase = 'agent-stop', reason = 'REBUILD_MAIN_AUTHORITY_UNPROVED';
    const checks = ['cc-agent.service:OnFailure', 'xray.service:ConflictedBy', 'list-jobs'];
    const labels = require('../../locales/en.json').network.rebuildPreview.mainCutover;
    let accessorReads = 0;
    for (const [why, detail, suffix] of [
        [reason, { checks }, ` (${checks.join(', ')})`],
        [reason, { checks: [...checks, privateText] }, ''],
        [reason, { checks: ['other.service:OnFailure'] }, ''],
        [reason, { checks: [Object.assign(Object.create(null), { token: 'list-jobs' })] }, ''],
        [reason, { checks: [checks[0], , checks[2]] }, ''],
        [reason, { get checks() { accessorReads++; return checks; } }, ''],
        [checkpointFailures[0][1], { checks }, ''],
    ]) {
        const app = makeApp(undefined, cutoverFault(
            Object.defineProperties({ phase, reason: why, raw: privateText }, Object.getOwnPropertyDescriptors(detail))));
        const res = await app.request(deployPath, { method: 'POST', headers: {
            cookie: 'fixture=session', origin, 'content-type': 'application/json',
            'x-csrf-token': app.stale, 'accept-language': 'en',
        }, body: JSON.stringify({ linkId, expectedPreview: previewId }) });
        assert.equal(res.status, 409);
        const body = await res.json();
        assert.deepEqual(body, { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
            failure: { phase, reason: why, ...(suffix && { checks }) },
            message: `${labels.unknown} ${labels.phase[phase]} ${labels.reason[why]}${suffix}` } });
        const ui = mount('nodes', 'en', 'fixture', true, () => assert.fail('presentation must not fetch'));
        const { describeApplyFailure } = ui.context.C3RebuildPreview;
        assert.equal(describeApplyFailure(409, { ...body.error, message: privateText }).message, body.error.message);
    }
    assert.equal(accessorReads, 0);
});

test('Rebuild cutover HTTP projects only public fields; the guard is a distinct preflight refusal', async t => {
    let failure, settled;
    const service = { async execute() { if (settled) return settled; throw failure; } };
    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const app = express(), session = { ...admin.session };
    const token = issuePanelCsrfToken({ session });
    app.use(express.json(), (req, res, next) => { Object.assign(req, { session, sessionID: 'fixture-session' }); next(); });
    app.use('/api/cascade', auth, routerForRebuild({ service, Link: {}, Node: {} }));
    // Exercise actual HTTP parsing/writing without binding an IP listener.
    const dir = mkdtempSync(path.join(tmpdir(), 'rebuild-http-'));
    const socketPath = path.join(dir, 'http.sock');
    const server = app.listen(socketPath);
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true, force: true });
    });
    await require('node:events').once(server, 'listening');
    const post = async (lang, path = deployPath) => {
        const { res, text } = await new Promise((resolve, reject) => {
            const req = httpRequest({ socketPath, path, method: 'POST', agent: false, headers: {
                host: hostname, origin: `http://${hostname}`, 'content-type': 'application/json',
                'x-csrf-token': token, 'accept-language': lang,
            } }, res => {
                let text = '';
                res.setEncoding('utf8').on('data', chunk => { text += chunk; });
                res.once('error', reject).once('end', () => resolve({ res, text }));
            });
            req.once('error', reject).end(JSON.stringify({ linkId, expectedPreview: previewId }));
        });
        assert.equal(res.statusCode, 409);
        assert.ok(!text.includes(privateText));
        return JSON.parse(text);
    };
    failure = cutoverFault({ phase: 'xray-restart', reason: checkpointFailures[2][1] });
    assert.equal((await post('en')).error.outcome, 'unknown');
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover;
        for (const [phase, reason] of checkpointFailures) {
            failure = cutoverFault({ phase, reason, raw: privateText });
            assert.deepEqual(await post(lang), { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
                failure: { phase, reason }, message: [labels.unknown, labels.phase[phase], labels.reason[reason]].join(' ') } });
        }
        const reconcile = 'REBUILD_AGENT_RECONCILE_UNPROVED';
        for (const [phase, reason, checkId, accepted] of [
            ['agent-reconcile', reconcile, 'journal-timeout', true],
            ['agent-reconcile', reconcile, 'denied:5', true],
            ['agent-reconcile', reconcile, 'denied:6', false],
            ['agent-reconcile', reconcile, 'deadline\n', false],
            ['agent-reconcile', reconcile, privateText, false],
            ['agent-start', reconcile, 'unit-changed', false],
            ['agent-reconcile', 'REBUILD_AGENT_START_UNCONFIRMED', 'unit-changed', false],
        ]) {
            failure = cutoverFault({ phase, reason, checkId, stderr: privateText });
            assert.deepEqual((await post(lang)).error.failure, { phase, reason, ...(accepted && { checkId }) });
        }
        for (const [reason, message] of Object.entries(labels.reason)) {
            failure = cutoverFault({ phase: null, reason });
            assert.deepEqual(await post(lang), { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
                failure: { phase: null, reason }, message: `${labels.unknown} ${message}` } });
        }
        failure = cutoverFault({ phase: 'agent-start', reason: privateText });
        assert.deepEqual(await post(lang), { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
            failure: { phase: 'agent-start', reason: null }, message: [labels.unknown, labels.phase['agent-start']].join(' ') } });
        let accessorReads = 0;
        for (const detail of [null, { phase: 'not-dispatched', reason: '__proto__' },
            Object.create({ phase: 'agent-start', reason: checkpointFailures[3][1] }),
            new Proxy({}, { getOwnPropertyDescriptor() { throw new Error(privateText); } }),
            { get phase() { accessorReads++; }, get reason() { accessorReads++; } }]) {
            failure = cutoverFault(detail);
            assert.deepEqual(await post(lang), { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
                failure: { phase: null, reason: null }, message: labels.unknown } });
        }
        assert.equal(accessorReads, 0);
        failure = cutoverFault({ phase: 'xray-restart', reason: checkpointFailures[2][1] }, transitGuard);
        assert.deepEqual(await post(lang, previewPath), { error: { code: transitGuard, outcome: 'not-dispatched',
            reason: 'guarded-preflight', retryAllowed: false, message: labels.guardedPreflight } });
        const reason = 'REBUILD_MAIN_CAS_UNPROVED';
        settled = { status: 'rolled-back', failure: { phase: null, reason }, raw: privateText };
        assert.deepEqual(await post(lang), { error: { code: 'REBUILD_MAIN_CUTOVER_ROLLED_BACK', outcome: 'rolled-back', retryAllowed: false,
            failure: { phase: null, reason }, message: `${labels.rolledBack} ${labels.reason[reason]}` } });
        settled = { ...settled, status: 'not-dispatched', handbackConfirmed: true };
        assert.deepEqual(await post(lang), { error: { code: mainUnresolved, outcome: 'unknown', retryAllowed: false,
            failure: { phase: null, reason }, message: `${labels.unknown} ${labels.reason[reason]}` } });
        settled = undefined;
        failure = Object.assign(new Error(privateText), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
        assert.deepEqual(await post(lang), { error: { code: 'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED',
            outcome: 'handback-unconfirmed', retryAllowed: false, message: labels.handbackUnconfirmed } });
    }
});

for (const lang of ['en', 'ru', 'zh-CN']) test(`rendered Rebuild (${lang}): unknown cutover is close-only through fresh readback`, async () => {
    const [phase, reason] = checkpointFailures[4];
    const app = makeApp(undefined, cutoverFault({ phase, reason, raw: privateText }));
    const confirm = withResolversForTest(), refused = withResolversForTest(), reading = withResolversForTest();
    const topology = withResolversForTest();
    const source = '2'.repeat(24), target = '3'.repeat(24);
    let opened = 0;
    const ui = mount('nodes', lang, app.stale, true, async call => {
        if (call.pathname === '/api/cascade/topology') {
            reading.resolve();
            await topology.promise;
            return response(call.url, {
                nodes: [source, target].map(id => ({ data: { id, label: 'Read back node' }, position: { x: 0, y: 0 } })),
                edges: [{ data: { id: 'link-' + linkId, linkId, source, target, mode: 'forward', status: 'offline' } }],
            });
        }
        return dispatch(app, call);
    }, { onDialog: dialog => (++opened === 1 ? confirm : refused).resolve(dialog) });
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    ui.openEdge();
    const button = ui.document.getElementById('nodeInfoBody').innerHTML.match(/onclick="(window\._cascadeDeploy\('[a-f0-9]+'\))"/);
    assert.ok(button, 'Expected a rendered Rebuild button');
    const action = vm.runInContext(button[1], ui.context);
    await openedBy({ ...ui, opened: confirm.promise }, action);
    get('Apply').onclick();
    const dialog = await openedBy({ ...ui, opened: refused.promise }, action);
    await reading.promise;
    const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover;
    assert.equal(get('Title').textContent, labels.title);
    assert.equal(get('Warning').textContent, [labels.unknown, labels.phase[phase], labels.reason[reason]].join(' '));
    assert.equal(get('Warning').innerHTML, undefined);
    assert.equal(get('Apply').hidden, true);
    get('Apply').onclick();
    assert.ok(dialog.open);
    topology.resolve();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(ui.drawn.at(-1).find(item => item.data.id === source).data.displayLabel, 'Read back node');
    assert.equal(ui.drawn.at(-1).find(item => item.data.linkId === linkId).data.status, 'offline');
    assert.ok(dialog.open);
    assert.equal(get('Title').textContent, labels.title);
    get('Cancel').onclick();
    await action;
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath, deployPath, '/api/cascade/topology', '/api/cascade/links']);
    assert.deepEqual(app.calls.map(call => call.preview), [true, false]);
});

test('rendered map shows scoped runtime 409 details and keeps a separate fence for unknown Apply', async () => {
    const lang = 'ru', labels = require('../../locales/ru.json').network.rebuildPreview;
    const runtime = labels.mainCutover.runtimeRead;
    const source = '2'.repeat(24), target = '3'.repeat(24), localName = 'Локальный узел';
    const checkId = 'runtime-unit', reason = 'REBUILD_MAIN_RUNTIME_UNPROVED';
    const notDispatched = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', unknownCode = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const diagnostic = id => runtime.diagnostic.replace('{node}', `${localName} (#${source})`)
        .replace('{checkId}', id).replace('{check}', runtime.checks[id]);
    // This wire contract is produced in the server branch. Drive the published graph controller unchanged.
    for (const [name, applyOutcome, code, outcome, handbackConfirmed, bound] of [
        ['confirmed', 'not-dispatched', notDispatched, 'not-dispatched', true, true],
        ['unknown', 'unknown', unknownCode, 'unknown', undefined, true],
        ['unbound', 'unknown', unknownCode, 'unknown', undefined, false],
        ['contradictory outer receipt', 'not-dispatched', unknownCode, 'unknown', undefined, true],
        ['contradictory inner receipt', 'unknown', notDispatched, 'not-dispatched', true, true],
        ['unconfirmed handback', 'not-dispatched', notDispatched, 'not-dispatched', false, true],
    ]) {
        const app = makeApp();
        const confirm = withResolversForTest(), verdict = withResolversForTest();
        const journalCheckId = 'runtime-agent';
        const detail = { code: `STEP:prepare:NATIVE_STEP:${source}`, nodeId: source, action: 'read', reason, checkId: journalCheckId };
        const pollRows = [
            { ...detail, code: `STEP:prepare:NATIVE_STEP:${target}` },
            { ...detail, code: `STEP:other:NATIVE_STEP:${source}` },
            { ...detail, action: 'apply' }, { ...detail, checkId: privateText }, detail,
        ];
        let operationId, opens = 0;
        const ui = mount('network', lang, app.stale, true, call => {
            if (call.pathname === '/api/cascade/topology') return response(call.url, {
                nodes: [{ id: source, label: localName }, { id: target, label: 'Peer' }].map(data => ({ data, position: { x: 0, y: 0 } })),
                edges: [{ data: { id: 'link-' + linkId, linkId, source, target, mode: 'forward', status: 'offline' } }],
            });
            if (call.pathname === deployPath) {
                operationId = new Headers(call.headers).get('X-Rebuild-Operation-Id');
                assert.match(operationId, operationIdPattern);
                return response(call.url, { operationId: bound ? operationId : randomUUID(), applyOutcome,
                    error: { code, outcome, handbackConfirmed, retryAllowed: false, message: privateText,
                        failure: { phase: 'read', reason, nodeId: source, checkId, nodeName: privateText } } }, 409);
            }
            if (call.pathname === `/api/cascade/rebuild/operations/${operationId}` && name === 'unknown') {
                assert.equal(call.method, 'GET');
                return response(call.url, { operationId, status: 'unknown', transitRefusal: { code: unknownCode, detail: pollRows.shift() } });
            }
            return dispatch(app, call);
        }, { trackApply: true, onDialog: dialog => (++opens === 1 ? confirm : verdict).resolve(dialog) });
        await ui.refresh();
        assert.ok(ui.resources.includes(assetUrl('rebuild-preview.js')));
        const action = ui.context._cascadeDeploy(linkId);
        await openedBy({ ...ui, opened: confirm.promise }, action);
        ui.get('Apply').onclick();
        const dialog = await openedBy({ ...ui, opened: verdict.promise }, action);
        const confirmed = name === 'confirmed', knownUnknown = name === 'unknown';
        assert.equal(ui.get('Title').textContent, confirmed ? labels.refused : labels.applyUnknownTitle, name);
        const warning = confirmed ? `${runtime.notDispatched} ${diagnostic(checkId)}` : knownUnknown
            ? `${labels.applyUnknownWarning} ${labels.mainCutover.unknown} ${diagnostic(checkId)}` : labels.applyUnknownWarning;
        assert.equal(ui.get('Warning').textContent, warning, name);
        assert.equal(ui.get('Warning').innerHTML, undefined);
        assert.equal(ui.get('Apply').hidden, true, name);
        assert.equal(ui.context.C3RebuildPreview.applyPending(), !confirmed, name);
        if (knownUnknown) {
            for (const _ of pollRows.slice(0, -1)) {
                await ui.get('Lookup').onclick();
                assert.equal(ui.get('Warning').textContent, warning);
            }
            await ui.get('Lookup').onclick();
            assert.deepEqual(pollRows, []);
            assert.equal(ui.get('Warning').textContent, `${labels.applyUnknownWarning} ${diagnostic(journalCheckId)}`);
            assert.equal(ui.get('Title').textContent, labels.applyUnknownTitle);
            assert.equal(ui.context.C3RebuildPreview.applyPending(), true);
        }
        ui.get('Apply').onclick();
        assert.equal(dialog.open, true);
        ui.get('Cancel').onclick();
        await action;
        if (!confirmed) {
            const reopened = ui.context._cascadeDeploy(linkId);
            assert.equal(ui.get('Title').textContent, labels.applyUnknownTitle);
            if (knownUnknown) assert.equal(ui.get('Warning').textContent, `${labels.applyUnknownWarning} ${diagnostic(journalCheckId)}`);
            ui.get('Cancel').onclick();
            await reopened;
        }
        assert.deepEqual(ui.requests.filter(call => call.method === 'POST').map(call => call.pathname), [previewPath, deployPath]);
    }
});

test('a scoped runtime journal refusal is only shown after a matching terminal Apply receipt', async () => {
    const lang = 'en', labels = require('../../locales/en.json').network.rebuildPreview;
    const runtime = labels.mainCutover.runtimeRead, operationId = randomUUID(), nodeId = 'a'.repeat(24);
    const statusPath = `/api/cascade/rebuild/operations/${operationId}`;
    const journal = { operationId, kind: 'apply', status: 'failed', error: 'refused',
        completed: 0, total: 0, percent: 0, current: { step: 'starting' }, events: [],
        transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: {
            code: `STEP:prepare:NATIVE_STEP:${nodeId}`, nodeId, action: 'read',
            reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId: 'runtime-unit', nodeName: privateText,
        } } };
    const storage = new Map([['c3.rebuild.pendingApply', operationId]]);
    let status = 'unknown';
    const ui = mount('network', lang, 'A'.repeat(43), true, call => {
        assert.equal(call.method, 'GET');
        if (call.pathname === statusPath) return response(call.url, { operationId, status });
        assert.equal(call.pathname, `${statusPath}/journal`);
        return response(call.url, journal);
    }, { onDialog() {}, sessionStorage: { getItem: key => storage.get(key), removeItem: key => storage.delete(key) } });
    // Attach the shipped journal reader to the restored shared dialog using its rendered locale data.
    const progress = ui.document.getElementById('rebuildOperationProgress');
    const modal = ui.document.getElementById('rebuildOperationJournal');
    const child = { addEventListener() {}, removeAttribute() {}, replaceChildren() {}, closest: () => ({}) };
    const [, words] = ui.html.match(/data-words="([^"]+)"/);
    progress.lang = lang;
    progress.dataset = { words: words.replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&') };
    const setupLog = ui.html.includes('data-setup-live-log') ? { querySelector: () => child } : null;
    progress.querySelector = selector => selector === '[data-setup-live-log]' ? setupLog : child;
    modal.querySelector = () => child;
    assert.ok(ui.resources.includes(assetUrl('rebuild-operation-progress.js')));
    vm.runInContext(readFileSync(path.join(root, 'public/js/rebuild-operation-progress.js'), 'utf8'), ui.context);
    await ui.get('Lookup').onclick();
    assert.equal(ui.get('Title').textContent, labels.applyUnknownTitle);
    assert.equal(ui.get('Warning').textContent, labels.applyUnknownWarning);
    assert.equal(ui.get('Apply').hidden, true);
    assert.equal(storage.get('c3.rebuild.pendingApply'), operationId);
    assert.deepEqual(ui.requests.map(call => call.pathname), [statusPath]);
    status = 'not-dispatched';
    await ui.get('Lookup').onclick();
    const diagnostic = runtime.diagnostic.replace('{node}', `#${nodeId}`).replace('{checkId}', 'runtime-unit')
        .replace('{check}', runtime.checks['runtime-unit']);
    assert.equal(ui.get('Title').textContent, labels.applyNotDispatched);
    assert.equal(ui.get('Warning').textContent, `${runtime.notDispatched} ${diagnostic}`);
    assert.equal(ui.get('Warning').hidden, false);
    assert.equal(ui.get('Apply').hidden, true);
    assert.equal(storage.size, 0);
    assert.deepEqual(ui.requests.map(call => call.pathname), [statusPath, statusPath, `${statusPath}/journal`]);
    ui.get('Cancel').onclick();
});

test('shipped preview does not render unknown enums, arbitrary messages, or old envelope details', () => {
    const ui = mount('nodes', 'en', 'fixture', true, () => assert.fail('presentation must not fetch'));
    const { describeApplyFailure } = ui.context.C3RebuildPreview;
    const labels = require('../../locales/en.json').network.rebuildPreview.mainCutover;
    for (const error of [
        { code: mainUnresolved },
        { code: mainUnresolved, outcome: 'rolled-back', retryAllowed: true, failure: { phase: 'agent-start' } },
        { code: mainUnresolved, outcome: 'unknown', retryAllowed: false, failure: { phase: 'constructor', reason: privateText } },
    ]) {
        const result = describeApplyFailure(409, { ...error, message: privateText });
        assert.equal(result.title, labels.title);
        assert.equal(result.message, labels.unknown);
    }
    assert.equal(describeApplyFailure(409, { code: 'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED' }), null);
    const handback = { code: 'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED', outcome: 'handback-unconfirmed', retryAllowed: false, message: privateText };
    assert.equal(describeApplyFailure(409, handback).message, labels.handbackUnconfirmed);
    const notDispatched = { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', outcome: 'not-dispatched', retryAllowed: false };
    assert.equal(describeApplyFailure(409, notDispatched).message, labels.unknown);
    assert.equal(describeApplyFailure(409, { ...notDispatched, handbackConfirmed: true }).message, labels.notDispatched);
});

test('legacy account layout Preview is localized and close-only, without submitting Apply', async () => {
    const lang = 'ru';
    const legacy = Object.assign(new Error(privateText), { code: 'REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY' });
    const opened = withResolversForTest();
    const app = makeApp(legacy);
    const ui = mount('nodes', lang, app.stale, true, call => dispatch(app, call), { onDialog: opened.resolve });
    const action = ui.context._cascadeDeploy(linkId);
    const dialog = await openedBy({ ...ui, opened: opened.promise }, action);
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    assert.equal(get('Warning').textContent, 'Сначала выполните обычное применение релея');
    assert.equal(get('Apply').hidden, true);
    dialog.close();
    await action;
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
});

test('Rebuild guard at preview stays close-only and never submits Apply', async () => {
    const lang = 'ru';
    const opened = withResolversForTest();
    const app = makeApp(cutoverFault(null, transitGuard));
    const ui = mount('nodes', lang, app.stale, true, call => dispatch(app, call), { onDialog: opened.resolve });
    const action = ui.context._cascadeDeploy(linkId);
    const dialog = await openedBy({ ...ui, opened: opened.promise }, action);
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    assert.equal(get('Warning').textContent, t('network.rebuildPreview.mainCutover.guardedPreflight', lang));
    assert.equal(get('Apply').hidden, true);
    get('Apply').onclick();
    assert.ok(dialog.open);
    get('Cancel').onclick();
    await action;
    assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
    assert.deepEqual(app.calls.map(call => call.preview), [true]);
});

for (const [view, lang, protocol] of [['nodes', 'ru', 'tcp'], ['network', 'zh-CN', 'udp'], ['network', 'en', null]]) {
    test(`account-port D: ${view}/${lang} Preview refusal is localized and close-only`, async () => {
        const opened = withResolversForTest();
        const marker = '<raw-observer-diagnostic>';
        const code = protocol ? 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION' : 'REBUILD_L2TP_ACCOUNT_PORTS_UNCONFIRMED';
        const port = 32327;
        const ui = mount(view, lang, 'fixture', true, call => {
            assert.equal(call.pathname, previewPath);
            assert.equal(call.method, 'POST');
            return response(call.url, { error: { code, protocol, port, message: marker } }, 409);
        }, { onDialog: opened.resolve });
        const action = ui.context._cascadeDeploy(linkId);
        const dialog = await openedBy({ ...ui, opened: opened.promise }, action);
        const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
        const expected = protocol ? t('network.rebuildPreview.accountExitPortCollision', lang)
            .replace('{protocol}', protocol.toUpperCase()).replace('{port}', port)
            : t('network.rebuildPreview.accountExitPortsUnconfirmed', lang);
        assert.equal(get('Warning').textContent, expected);
        assert.notEqual(get('Warning').textContent, marker);
        assert.equal(get('Warning').innerHTML, undefined);
        assert.equal(get('Apply').hidden, true);
        get('Apply').onclick();
        assert.ok(dialog.open);
        get('Cancel').onclick();
        await action;
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
        assert.ok(ui.resources.includes(assetUrl('rebuild-preview.js')));
    });
}

const portalId = 'c'.repeat(24), gatewayId = 'd'.repeat(24), relayId = 'e'.repeat(24), unknownId = 'f'.repeat(24);
const portalLabel = 'North <b>Harbor</b>\n$& {name}', cleanPortalLabel = 'North <b>Harbor</b> $& {name}';
const profile = (profile, sections, options = {}) => ({ profile, change: sections.length ? 'replace' : 'unchanged',
    sections, protectedChanged: false, ...options });

function assertRemovalWrite(call, csrfToken, body) {
    assert.equal(call.method, 'DELETE');
    assert.equal(call.pathname, removePath);
    const headers = new Headers(call.headers);
    const operationId = headers.get('x-rebuild-operation-id');
    assert.match(operationId, operationIdPattern);
    assert.equal(headers.get('x-rebuild-operation-journal'), '1');
    assert.equal(headers.get('x-csrf-token'), csrfToken);
    assert.equal(headers.get('content-type'), 'application/json');
    assert.deepEqual(JSON.parse(call.body), body);
    return operationId;
}

function mountRemoval(app, send = call => dispatch(app, call)) {
    let opened = withResolversForTest();
    const ui = mount('network', 'en', app.stale, true, send,
        { trackApply: true, onDialog: dialog => opened.resolve(dialog) });
    return { ...ui, async waitForDialog(action) {
        const dialog = await openedBy({ ...ui, opened: opened.promise }, action);
        opened = withResolversForTest();
        return dialog;
    } };
}

test('rendered removal cancels Drop consent and then sends only the fresh plan and approval', async () => {
    const reports = [], replies = [];
    const app = makeApp(undefined, undefined, undefined, async ({ expectedPreview }) => ({ allowed: true, previewId: expectedPreview }),
        () => {
            const round = String(reports.length + 1);
            return { allowed: false, previewId: round.repeat(128), acceptClientChanges: round.repeat(64),
                clientChangesConfirmable: true,
                nodes: [{ nodeId: portalId, role: 'portal', profiles: [profile('main', ['inbounds', 'routing'], { protectedChanged: true })] }],
                clientChanges: [{ nodeId: portalId, nodeName: 'North Portal', inbounds: [
                    { tag: 'retired-in', port: 8443, changes: [{ field: 'removed' }] },
                ] }],
                removalFallbacks: [{ nodeId: portalId, nodeName: 'North Portal', tag: 'retained-in', label: 'Retained inbound' }],
            };
        });
    const ui = mountRemoval(app, async call => {
        const res = await dispatch(app, call);
        if (call.pathname === previewPath) reports.push(await res.clone().json());
        if (call.method === 'DELETE') replies.push({ status: res.status, data: await res.clone().json() });
        return res;
    });
    const labels = ui.context._networkRebuildPreviewI18n;
    for (const expectedPreviews of [1, 2]) {
        const action = ui.context._cascadeDelete(linkId);
        const dialog = await ui.waitForDialog(action);
        assert.equal(ui.get('Apply').textContent, labels.linkRemoval.review);
        assert.equal(ui.get('Apply').hidden, false);
        const details = ui.get('Details').textContent;
        const drop = labels.clientChanges.inboundRemoved.replace('{tag}', 'retired-in').replace('{port}', '8443');
        for (const text of [drop, labels.linkRemoval.fallbackTitle, 'North Portal · retained-in (Retained inbound)']) {
            assert.ok(details.includes(text), text);
        }
        assert.equal(ui.get('Details').innerHTML, undefined);
        assert.equal(reports.length, expectedPreviews);
        assert.equal(reports.at(-1).removal, true);
        assert.equal(reports.at(-1).allowed, false);
        ui.get('Apply').onclick({ detail: 1 });
        await ui.waitForDialog(action);
        assert.equal(ui.get('Title').textContent, labels.linkRemoval.confirmTitle);
        assert.equal(ui.get('Apply').textContent, labels.linkRemoval.confirm);
        ui.get('Apply').onclick({ detail: 2 });
        assert.equal(dialog.open, true);
        assert.deepEqual(ui.requests.map(call => [call.method, call.pathname]),
            Array.from({ length: expectedPreviews }, () => ['POST', previewPath]));
        assert.equal(app.calls.length, expectedPreviews);
        if (expectedPreviews === 1) {
            ui.get('Cancel').onclick();
            await action;
            assert.equal(dialog.open, false);
            assert.equal(ui.toast(), undefined);
            assert.equal(app.calls.length, 1);
            continue;
        }
        ui.get('Apply').onclick({ detail: 1 });
        ui.get('Apply').onclick({ detail: 1 });
        await action;
    }
    const [{ previewId: cancelledPreview, acceptClientChanges: cancelledConsent },
        { previewId: expectedPreview, acceptClientChanges }] = reports;
    assert.notEqual(expectedPreview, cancelledPreview);
    assert.notEqual(acceptClientChanges, cancelledConsent);
    const writes = ui.requests.filter(call => call.method);
    assert.deepEqual(writes.map(call => [call.method, call.pathname]), [['POST', previewPath], ['POST', previewPath], ['DELETE', removePath]]);
    assert.deepEqual(writes.slice(0, 2).map(call => JSON.parse(call.body)), [removalSelection, removalSelection]);
    const approval = { expectedPreview, acceptClientChanges };
    const operationId = assertRemovalWrite(writes[2], app.stale, approval);
    assert.deepEqual(app.calls.map(({ progress, ...input }) => input), [
        ...Array.from({ length: 2 }, () => ({ ...removalSelection, preview: true, expectedPreview: undefined })),
        { ...removalSelection, preview: false, ...approval },
    ]);
    assert.deepEqual(replies, [{ status: 200, data: { allowed: true, previewId: expectedPreview, removal: true,
        executionMode: 'rebuild', deleted: linkId, operationId, kind: 'delete', deleteOutcome: 'applied' } }]);
    assert.equal(ui.toast(), 'Deleted');
    assert.equal(ui.context.C3RebuildPreview.applyPending(), false);
});

for (const mode of ['preview', 'before dispatch', 'after dispatch']) {
    test(`rendered removal distinguishes the typed exit refusal ${mode}`, async () => {
        const code = 'REBUILD_EXIT_IN_USE', nodeName = 'North Portal';
        const removalRefusal = { code, nodeId: portalId, nodeName };
        const refused = { removal: true, allowed: false, nodes: [], removalRefusal };
        const failure = Object.assign(removalError(code, portalId, nodeName), { message: privateText });
        const app = makeApp(mode === 'preview' ? failure : undefined, mode === 'after dispatch' ? failure : undefined,
            undefined, async () => refused);
        const replies = [], lookups = [];
        const ui = mountRemoval(app, async call => {
            const res = await dispatch(app, call);
            if (!res.ok && ['POST', 'DELETE'].includes(call.method)) replies.push({ status: res.status, data: await res.clone().json() });
            if (call.pathname.startsWith(operationPath)) lookups.push([call.method, call.pathname, res.status]);
            return res;
        });
        const labels = ui.context._networkRebuildPreviewI18n;
        const localized = labels.linkRemoval.blockedNode.replace('{node}', nodeName)
            .replace('{reason}', labels.linkRemoval.reasons[code]);
        const action = ui.context._cascadeDelete(linkId);
        await ui.waitForDialog(action);
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
        let operationId;
        if (mode !== 'preview') {
            assert.equal(ui.get('Apply').hidden, false);
            ui.get('Apply').onclick();
            await ui.waitForDialog(action);
            operationId = assertRemovalWrite(ui.requests[1], app.stale, { expectedPreview: signedRemovalPreview });
        }
        const unknown = mode === 'after dispatch';
        assert.deepEqual(replies, [{ status: 409, data: { error: { code, removalRefusal }, ...(operationId && {
            operationId, kind: 'delete', deleteOutcome: unknown ? 'unknown' : 'not-dispatched',
        }) } }]);
        assert.equal(ui.get('Title').textContent, unknown ? labels.applyUnknownTitle : labels.refused);
        assert.equal(ui.get('Warning').textContent, unknown ? labels.deleteUnknownWarning : localized);
        assert.equal(ui.get('Warning').innerHTML, undefined);
        assert.equal(ui.get('Apply').hidden, true);
        assert.equal(ui.context.C3RebuildPreview.applyPending(), unknown);
        ui.get('Apply').onclick();
        ui.get('Cancel').onclick();
        await action;
        if (unknown) {
            const reopened = ui.context._cascadeDelete(linkId);
            await ui.waitForDialog(reopened);
            assert.equal(ui.get('Title').textContent, labels.applyUnknownTitle);
            assert.equal(ui.get('Details').textContent, `${labels.operationId}: ${operationId}`);
            assert.equal(ui.get('Lookup').hidden, false);
            await ui.get('Lookup').onclick();
            assert.equal(ui.get('Title').textContent, labels.applyUnknownTitle);
            assert.equal(ui.get('Apply').hidden, true);
            assert.equal(ui.context.C3RebuildPreview.applyPending(), true);
            assert.deepEqual(lookups, [['GET', `${operationPath}${operationId}/delete`, 404]]);
            ui.get('Cancel').onclick();
            await reopened;
        }
        assert.deepEqual(ui.requests.filter(call => ['POST', 'DELETE'].includes(call.method)).map(call => [call.method, call.pathname]),
            [['POST', previewPath], ...(operationId ? [['DELETE', removePath]] : [])]);
        assert.deepEqual(app.calls.map(call => [call.preview, call.remove]), [[true, true], ...(operationId ? [[false, true]] : [])]);
        assert.equal(ui.toast(), undefined);
    });
}

for (const [mode, code, outcome, wrongId] of [
    ['unsaved journal', 'REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED', 'not-dispatched'],
    ['unproved preflight', 'REBUILD_DELETE_RECOVERY_UNPROVED', 'not-dispatched'],
    ['same code without pre-dispatch proof', 'REBUILD_DELETE_RECOVERY_UNPROVED', 'unknown'],
    ['wrong operation', 'REBUILD_DELETE_RECOVERY_UNPROVED', 'not-dispatched', true],
]) test(`surface: shipped DELETE dialog: ${mode}`, async () => {
    const app = makeApp();
    const ui = mountRemoval(app, call => {
        if (call.method !== 'DELETE') return dispatch(app, call);
        const operationId = new Headers(call.headers).get('x-rebuild-operation-id');
        return response(call.url, { operationId: wrongId ? randomUUID() : operationId, kind: 'delete', deleteOutcome: outcome,
            error: { code, message: privateText, ...(outcome === 'not-dispatched' && { outcome }) } }, 409);
    });
    assert.ok(ui.resources.includes(assetUrl('rebuild-preview.js')));
    const labels = ui.context._networkRebuildPreviewI18n;
    const copy = require('../../locales/en.json').network.ordinaryApplyRecovery;
    const action = ui.context._cascadeDelete(linkId);
    await ui.waitForDialog(action);
    ui.get('Apply').onclick();
    await ui.waitForDialog(action);
    const known = !wrongId && outcome === 'not-dispatched';
    assert.equal(ui.get('Title').textContent, known ? labels.refused : labels.applyUnknownTitle);
    assert.equal(ui.get('Warning').textContent, known ? mode === 'unsaved journal' ? copy.deleteBindingUnsaved
        : copy.deleteRecovery.peerPreflightUnproved : labels.deleteUnknownWarning);
    assert.equal(ui.get('Warning').innerHTML, undefined);
    assert.equal(ui.get('Apply').hidden, true);
    assert.equal(ui.context.C3RebuildPreview.applyPending(), !known);
    ui.get('Cancel').onclick();
    await action;
    assert.deepEqual(ui.requests.filter(call => ['POST', 'DELETE'].includes(call.method)).map(call => [call.method, call.pathname]),
        [['POST', previewPath], ['DELETE', removePath]]);
});

async function mountPreview(view, lang, { exitImpact, protectedChanged = false, allowed = !protectedChanged,
    native = true, approve = true, reportId = previewId, clientChanges, deploy } = {}) {
    const opened = withResolversForTest();
    const nodes = [
        { nodeId: portalId, role: 'portal', exitImpact, profiles: [profile('main', ['inbounds', 'routing'], { protectedChanged }),
            profile('bridge', ['inbounds'], { tunnelMigration: 'legacy-to-vless-reverse' })] },
        // Reports from older servers can omit role; the topology still knows it.
        { nodeId: gatewayId, profiles: [profile('main', []), profile('bridge', ['outbounds'])] },
        { nodeId: relayId, profiles: [profile('main', []), profile('bridge', [])] },
        { nodeId: unknownId, profiles: [profile('main', ['routing', 'reverse', 'dns']), profile('bridge', [])] },
    ];
    const csrfToken = deploy?.stale ?? 's'.repeat(43);
    const ui = mount(view, lang, csrfToken, true, call => {
        const { pathname, url, method } = call;
        if (pathname === '/api/cascade/topology') return response(url, { edges: [], nodes: [
            [portalId, portalLabel, 'portal'], [gatewayId, 'West Exit', 'bridge'], [relayId, 'Middle', 'relay'],
        ].map(([id, label, cascadeRole]) => ({ data: { id, label, cascadeRole }, position: { x: 0, y: 0 } })) });
        if (pathname === '/api/cascade/links' && !method) return response(url, { links: [], topologyRevision: 7, deployedRevision: 6 });
        if (pathname === previewPath) {
            const { remove } = JSON.parse(call.body);
            return response(url, { allowed, nodes, previewId: reportId, ...clientChanges, ...(remove === true && { removal: true }) });
        }
        if (pathname === deployPath && deploy) return dispatch(deploy, call);
        const receipt = { executionMode: 'rebuild', status: 'succeeded', allowed: true, previewId: reportId,
            operationId: new Headers(call.headers).get('x-rebuild-operation-id') };
        if (pathname === removePath && method === 'DELETE') return response(url, {
            ...receipt, removal: true, deleted: linkId, kind: 'delete', deleteOutcome: 'applied',
        });
        assert.ok(pathname === deployPath && method === 'POST');
        return response(url, receipt);
    }, { onDialog: native ? opened.resolve : undefined, confirm: () => approve, trackApply: true });
    assert.equal(await ui.refresh(), true);
    return { ...ui, csrfToken, opened: opened.promise, writes: () => ui.requests.filter(call => call.method) };
}

test('Classic Deploy shows the portal identity instruction and sends no Apply', async () => {
    const lang = 'ru';
    const ui = await mountPreview('network', lang, { allowed: false, clientChanges: {
        transitBlocked: true, transitRefusal: 'REBUILD_PORTAL_IDENTITY_REQUIRED',
    } });
    const action = ui.context._cascadeDeploy(linkId);
    const dialog = await openedBy(ui, action);
    assert.ok(ui.resources.includes(assetUrl('network.js')));
    assert.ok(ui.resources.includes(assetUrl('rebuild-preview.js')));
    assert.equal(ui.get('Warning').textContent, t('network.rebuildPreview.portalIdentityRequired', lang));
    assert.match(ui.get('Warning').textContent, /«Закрепить идентичность узла»/);
    assert.equal(ui.get('Apply').hidden, true);
    ui.get('Apply').onclick();
    assert.equal(dialog.open, true);
    ui.get('Cancel').onclick();
    await action;
    assert.deepEqual(ui.writes().map(call => [call.method, call.pathname]), [['POST', previewPath]]);
});

test('Classic Deploy sends the two Preview-bound tokens only after its explicit client-change confirmation', async () => {
    const consent = 'e'.repeat(64), reportId = 'b'.repeat(128), lang = 'ru';
    const deploy = makeApp(undefined, undefined, undefined, async () => ({ allowed: true, previewId: reportId }));
    const ui = await mountPreview('network', lang, { reportId, deploy, protectedChanged: true, clientChanges: {
        acceptClientChanges: consent, clientChangesConfirmable: true,
        clientChanges: [{ nodeId: portalId, nodeName: 'Portal', inbounds: [
            { tag: 'vless-main', port: 443, changes: [{ field: 'port', before: 443, after: 8443 }] },
        ] }],
    } });
    const action = ui.context._cascadeDeploy(linkId);
    await openedBy(ui, action);
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
    assert.match(ui.get('Details').textContent, /443 → 8443/);
    ui.get('Apply').onclick();
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
    assert.equal(ui.get('Apply').textContent, 'Применить с изменением клиентских параметров');
    ui.get('Apply').onclick({ detail: 2 });
    assert.equal(ui.get('').open, true, 'a double click cannot approve the second dialog');
    ui.get('Apply').onclick({ detail: 1 });
    await action;
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath, deployPath]);
    const selection = { linkId, expectedPreview: reportId, acceptClientChanges: consent };
    assert.deepEqual(JSON.parse(ui.writes()[1].body), selection);
    assert.deepEqual(deploy.calls, [{ ...selection, preview: false, remove: false }]);
});

const copy = {
    ru: {
        lost: `после удаления у портала ${cleanPortalLabel} не останется выхода — клиенты этого портала потеряют интернет`,
        partial: `После удаления у портала ${cleanPortalLabel} пропадёт выход по умолчанию — геомаршруты сохранятся.`,
        blocked: `После удаления у портала ${cleanPortalLabel} не будет выхода — у клиентов этого портала не будет интернета.`,
        portal: 'портал: меняется вход и маршруты', gateway: 'шлюз: меняется выход', unchanged: 'ретранслятор: без изменений',
        unknown: 'Узел №4 — узел: меняются маршруты, обратные туннели и DNS', settings: 'Параметры подключения клиентов не изменятся.',
        protected: 'Параметры подключения клиентов изменились бы.', refused: 'Применение запрещено. Конфигурация нод не изменена.',
    },
    en: {
        lost: `After removal, portal ${cleanPortalLabel} will have no exit — clients of this portal will lose internet access.`,
        partial: `After removal, portal ${cleanPortalLabel} will lose its default exit — geo routes will remain.`,
        blocked: `After removal, portal ${cleanPortalLabel} will have no exit — its clients will have no internet access.`,
        portal: 'portal: inbound and routing will change', gateway: 'gateway: outbound will change', unchanged: 'relay: no changes',
        unknown: 'Node #4 — node: routing, reverse tunnels, and DNS will change', settings: 'Client connection settings will not change.',
        protected: 'Client connection settings would change.', refused: 'Apply refused. Node configurations were not changed.',
    },
};

function assertSummary(text, expected, protectedChanged = false) {
    for (const label of [cleanPortalLabel, 'West Exit', 'Middle', expected.portal, expected.gateway, expected.unchanged,
        expected.unknown, expected.settings, 'VLESS Reverse Proxy']) assert.ok(text.includes(label), `Missing: ${label}\n${text}`);
    assert.equal(text.includes(expected.protected), protectedChanged);
    for (const value of [portalId, gatewayId, relayId, unknownId, 'main replace', 'inbounds', 'outbounds', 'bridge unchanged']) {
        assert.ok(!text.includes(value), `Raw preview data: ${value}`);
    }
}

async function openedBy(ui, action) {
    return Promise.race([ui.opened, action.then(() => assert.fail(
        'No rendered Preview dialog. Native prompts: ' + JSON.stringify(ui.confirmations)))]);
}

for (const view of ['nodes', 'network']) for (const [lang, expected] of Object.entries(copy)) {
    test(`${view} (${lang}): Remove highlights total exit loss before named, deduplicated details; Cancel never deletes`, async () => {
        const ui = await mountPreview(view, lang, { exitImpact: 'lost' });
        const action = ui.context._cascadeDelete(linkId);
        const dialog = await openedBy(ui, action);
        assert.deepEqual(ui.resources.filter(src => /^\/js\/(rebuild-preview|network)\.js\?/.test(src)),
            [assetUrl('rebuild-preview.js'), assetUrl('network.js')]);
        assert.ok(dialog.open);
        assert.equal([...ui.html.matchAll(/<dialog[^>]*id="rebuildPreview"/g)].length, 1);
        assert.match(ui.html, /<dialog[^>]*id="rebuildPreview"[^>]*aria-labelledby="rebuildPreviewTitle"[^>]*>/);
        assert.match(ui.html, /id="rebuildPreviewWarning"[\s\S]*id="rebuildPreviewDetails"[\s\S]*id="rebuildPreviewCancel"[^>]*autofocus/);
        assert.equal(ui.get('Warning').hidden, false);
        assert.equal(ui.get('Warning').textContent, expected.lost);
        assert.equal(ui.get('Warning').innerHTML, undefined);
        assertSummary(ui.get('Details').textContent, expected);
        assert.equal(ui.get('Details').innerHTML, undefined);
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
        assert.deepEqual(JSON.parse(ui.writes()[0].body), removalSelection);
        ui.get('Cancel').onclick();
        await action;
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
        assert.equal(dialog.open, false);
        assert.equal(ui.toast(), lang === 'ru' ? 'Применение отменено.' : 'Apply cancelled.');
    });

    test(`${view} (${lang}): Remove with a healthy alternative has no warning and sends the exact preview once`, async () => {
        // The ordinary no-consent path still accepts the older Preview ID format.
        const reportId = lang === 'en' ? previewId : signedRemovalPreview;
        const ui = await mountPreview(view, lang, { reportId });
        const action = ui.context._cascadeDelete(linkId);
        await openedBy(ui, action);
        assert.equal(ui.get('Warning').hidden, true);
        assert.equal(ui.get('Warning').textContent, '');
        assertSummary(ui.get('Details').textContent, expected);
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
        assert.equal(ui.get('Apply').hidden, false);
        ui.get('Apply').onclick();
        ui.get('Apply').onclick();
        await action;
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath, removePath]);
        assertRemovalWrite(ui.writes()[1], ui.csrfToken, { expectedPreview: reportId });
        assert.equal(ui.context.C3RebuildPreview.applyPending(), false);
    });
}

for (const [lang, expected] of Object.entries(copy)) {
    test(`Remove (${lang}): partial and blocked exit impacts use distinct copy`, async () => {
        for (const [exitImpact, text] of [['default-lost', expected.partial], ['blocked', expected.blocked]]) {
            const ui = await mountPreview('network', lang, { exitImpact });
            const action = ui.context._cascadeDelete(linkId);
            const dialog = await openedBy(ui, action);
            assert.equal(ui.get('Warning').textContent, text);
            dialog.close(); // Like the native Escape action: close without approval.
            await action;
            assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
        }
    });

    test(`Deploy (${lang}): protected settings refuse Apply; exit warning is Remove-only`, async () => {
        const ui = await mountPreview('nodes', lang, { exitImpact: 'lost', protectedChanged: true, allowed: true });
        const action = ui.context._cascadeDeploy(linkId);
        await openedBy(ui, action);
        assert.equal(ui.get('Title').textContent, expected.refused);
        assert.equal(ui.get('Warning').hidden, true);
        assert.equal(ui.get('Apply').hidden, true);
        assertSummary(ui.get('Details').textContent, expected, true);
        ui.get('Apply').onclick(); // Even activation of the hidden control cannot send a write.
        assert.equal(ui.get('').open, true);
        ui.get('Cancel').onclick();
        await action;
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
        assert.equal(ui.toast(), expected.refused);
    });

    test(`Remove (${lang}): text-only fallback puts the warning first and respects Cancel`, async () => {
        const ui = await mountPreview('nodes', lang, { exitImpact: 'lost', native: false, approve: false });
        await ui.context._cascadeDelete(linkId);
        assert.equal(ui.confirmations.length, 1);
        assert.ok(ui.confirmations[0].startsWith(expected.lost + '\n'), ui.confirmations[0]);
        assertSummary(ui.confirmations[0], expected);
        assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
    });
}

test('a missing Preview ID cannot be approved or sent', async () => {
    const ui = await mountPreview('nodes', 'en', { native: false, reportId: null });
    await ui.context._cascadeDelete(linkId);
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
    assert.equal(ui.confirmations.length, 0);
    assert.equal(ui.toast(), t('network.rebuildPreview.unavailable', 'en'));
});

test('modern nodes share one report dialog and refuse malformed reports without prompting', async () => {
    const opened = withResolversForTest();
    const ui = mount('nodes', 'ru', 'fixture', true, () => assert.fail('shared preview must not fetch'),
        { useModernMap: true, onDialog: opened.resolve });
    assert.equal([...ui.html.matchAll(/<dialog[^>]*id="rebuildPreview"/g)].length, 1);
    assert.deepEqual(ui.resources.filter(src => src.startsWith('/js/rebuild-preview')), [assetUrl('rebuild-preview.js')]);
    const { confirmReport, showRefusal } = ui.context.C3RebuildPreview;
    const request = { removing: true, lookupNode: () => ({ label: 'Modern Portal', role: 'portal' }) };
    const good = { allowed: true, removal: true, previewId,
        nodes: [{ nodeId: portalId, exitImpact: 'lost', profiles: [profile('main', [])] }] };
    for (const report of [null, { ...good, previewId: previewId + '\n' }, { ...good, allowed: 'true' },
        { ...good, nodes: [null] }, { ...good, nodes: [{ nodeId: portalId, profiles: [null] }] },
        { ...good, nodes: [{ nodeId: portalId, profiles: [profile('main', [], { protectedChanged: 'false' })] }] }]) {
        assert.equal(await confirmReport({ ...request, report }), null);
    }
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    assert.equal(get('').open, undefined);
    const accepted = confirmReport({ ...request, report: good });
    assert.equal(await openedBy({ ...ui, opened: opened.promise }, accepted), get(''));
    assert.match(get('Warning').textContent, /у портала Modern Portal/);
    assert.match(get('Details').textContent, /Modern Portal — портал: без изменений/);
    assert.equal(get('Cancel').textContent, t('common.cancel', 'ru'));
    get('Apply').onclick();
    assert.equal(await accepted, previewId);
    const refused = showRefusal('Fixture refusal <not-a-tag>');
    assert.equal(get('').open, true);
    assert.equal(get('Title').textContent, copy.ru.refused);
    assert.equal(get('Warning').textContent, 'Fixture refusal <not-a-tag>');
    assert.equal(get('Warning').innerHTML, undefined);
    assert.equal(get('Apply').hidden, true);
    assert.equal(get('Cancel').textContent, t('common.close', 'ru'));
    get('Cancel').onclick();
    await refused;
});

test('a concurrent preview cannot replace the warning or send a second write', async () => {
    const reportId = 'd'.repeat(128);
    const ui = await mountPreview('network', 'en', { exitImpact: 'lost', reportId });
    const removing = ui.context._cascadeDelete(linkId);
    await openedBy(ui, removing);
    await ui.context._cascadeDeploy(linkId);
    assert.equal(ui.get('Warning').textContent, copy.en.lost);
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath, previewPath]);
    ui.get('Apply').onclick();
    await removing;
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath, previewPath, removePath]);
    assertRemovalWrite(ui.writes()[2], ui.csrfToken, { expectedPreview: reportId });
});

test('a refused preview without native dialog can be read but never approved', async () => {
    const ui = await mountPreview('network', 'en', { native: false, protectedChanged: true });
    await ui.context._cascadeDeploy(linkId);
    assert.equal(ui.confirmations.length, 0);
    assert.equal(ui.alerts.length, 1);
    assert.ok(ui.alerts[0].startsWith(copy.en.refused));
    assertSummary(ui.alerts[0], copy.en, true);
    assert.deepEqual(ui.writes().map(call => call.pathname), [previewPath]);
});

const lockPath = '/api/cascade/rebuild/lock';
const releasePath = '/api/cascade/rebuild/release-cutover';
test('held operation is visible only to the panel inspector, with localized text and no new action', async () => {
    const { makeLocks } = require('../../services/rebuildLocks');
    const heldOperation = { kind: 'node-setup', operationId: randomUUID() };
    let row;
    const locks = makeLocks({ async insertOne(value) { row = value; return { acknowledged: true }; },
        async findOne() { return row; }, async deleteMany() { assert.fail('not a release'); } });
    await assert.rejects(locks.run((_verify, retain) => { retain(); throw Error('modeled uncertainty'); },
        { allowStaleUnlock: false, heldOperation }), /modeled uncertainty/);
    const app = makeApp(undefined, undefined, locks);
    const browser = 'fixture=session';
    for (const [headers, expected] of [
        [{ cookie: browser, origin, 'sec-fetch-site': 'same-origin' }, heldOperation],
        [{ cookie: `fixture=${'other'}` }, heldOperation],
        [{ cookie: `fixture=${'api-write'}`, origin, 'sec-fetch-site': 'same-origin' }, undefined],
        [{ cookie: browser, origin: 'https://foreign.invalid' }, undefined],
        [{ cookie: browser, origin, 'sec-fetch-site': 'same-site' }, undefined],
    ]) {
        const res = await app.request(lockPath, { headers });
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        assert.equal(res.headers.get('access-control-allow-origin'), null);
        assert.deepEqual(await res.json(), { locked: true, stale: false, ...(expected && { heldOperation: expected }) });
    }
    assert.equal((await app.request(lockPath)).status, 401);
    for (const [view, lang, useModernMap] of [['nodes', 'ru', true], ['network', 'en', false], ['nodes', 'zh-CN', false]]) {
        const ui = mount(view, lang, app.stale, true, call => dispatch(app, call), { useModernMap });
        const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
        const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover.lock.heldOperation;
        assert(ui.resources.includes(assetUrl('rebuild-apply-lock.js')));
        await get('Inspect').onclick();
        assert.equal(get('Status').textContent, `${labels['node-setup']} · ${heldOperation.operationId}`);
        assert.equal(get('Release').hidden, true);
        assert.equal(get('Release').disabled, true);
        await get('Release').onclick();
        assert.deepEqual(ui.requests.map(({ pathname, method }) => [pathname, method ?? 'GET']), [[lockPath, 'GET']]);
    }
});

test('the shipped lock inspector ignores unknown labels and malformed held operation IDs', async () => {
    const labels = require('../../locales/en.json').network.rebuildPreview.mainCutover.lock;
    for (const heldOperation of [undefined, { kind: 'constructor', operationId: randomUUID() },
        { kind: 'node-setup', operationId: '<em>untrusted</em>' }]) {
        const ui = mount('nodes', 'en', 'fixture-csrf', true, ({ pathname }) => response(origin + pathname,
            { locked: true, stale: false, heldOperation }));
        const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
        await get('Inspect').onclick();
        assert.equal(get('Status').textContent, labels.busy);
        assert.equal(get('Release').hidden, true);
        await get('Release').onclick();
        assert.deepEqual(ui.requests.map(({ pathname, method }) => [pathname, method ?? 'GET']), [[lockPath, 'GET']]);
    }
});
for (const [lang, outcome, check] of [['ru', 'committed'], ['en', 'not-committed'], ['zh-CN', 'not-proved', 'owner']]) {
    test(`shipped Mongo Resolve ${lang} displays only the exact ${outcome} receipt`, async () => {
        const operationId = randomUUID();
        const path = `/api/cascade/rebuild/held-operations/${operationId}/resolve`;
        const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover.lock.mongoOnly;
        const calls = [];
        const ui = mount('nodes', lang, 'fixture-csrf', true, ({ pathname, method, body, headers }) => {
            if (pathname === lockPath) {
                calls.push([method ?? 'GET', pathname]);
                return response(origin + pathname, { locked: true, stale: false,
                    heldOperation: { kind: 'draft-cancel', operationId, resolveAvailable: true } });
            }
            if (pathname === path) {
                calls.push([method, pathname]);
                assert.equal(new Headers(headers).get('x-csrf-token'), 'fixture-csrf');
                assert.deepEqual(JSON.parse(body), {});
                return response(origin + pathname, { operationId, outcome, retryAllowed: false, ...(check && { check }) });
            }
            assert.notEqual(method, 'POST');
            return response(origin + pathname, { nodes: [], links: [] });
        });
        const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
        assert(ui.resources.includes(assetUrl('rebuild-apply-lock.js')));
        await get('Inspect').onclick();
        assert.equal(get('Release').hidden, false);
        assert.equal(get('Release').textContent, labels.resolve);
        await Promise.all([get('Release').onclick(), get('Release').onclick()]);
        assert.deepEqual(calls, [['GET', lockPath], ['POST', path]]);
        assert.equal(get('Release').hidden, true);
        assert.equal(get('Status').textContent, [labels[outcome], check && labels.check[check]].filter(Boolean).join(' '));
    });
}
for (const [lang, outcome] of [['ru', 'succeeded'], ['en', 'not-dispatched'], ['zh-CN', 'unknown']]) {
    test(`lock inspector ${lang} resolves a retained membership operation as ${outcome}`, async () => {
        const operationId = '89ab0123-4567-489a-89ab-456789ab0123';
        const readPath = `/api/cascade/rebuild/operations/${operationId}`;
        const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover.lock;
        const calls = [];
        const ui = mount('nodes', lang, 'fixture-csrf', true, async ({ pathname, method, headers, body }) => {
            if (![lockPath, readPath, `${readPath}/resolve`].includes(pathname)) {
                assert.notEqual(method, 'POST');
                return response(origin + pathname, { nodes: [], links: [] });
            }
            calls.push([method ?? 'GET', pathname]);
            if (pathname === lockPath) return response(origin + pathname, { locked: true, stale: false, membershipOperation: { operationId } });
            if (pathname === readPath) return response(origin + pathname, { operationId, kind: 'apply', recovery: 'resolve', status: outcome });
            assert.equal(new Headers(headers).get('x-csrf-token'), 'fixture-csrf');
            assert.deepEqual(JSON.parse(body), {});
            return response(origin + pathname, { operationId, status: 'running' }, 202);
        }, { useModernMap: true, confirm: () => { throw Error('Resolve is not stale unlock'); } });
        const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
        await get('Inspect').onclick();
        assert.equal(get('Status').textContent, labels.membership?.retained);
        assert.equal(get('Release').hidden, false);
        await Promise.all([get('Release').onclick(), get('Release').onclick()]);
        assert.deepEqual(calls, [['GET', lockPath], ['POST', `${readPath}/resolve`], ['GET', readPath]]);
        assert.equal(get('Status').textContent, labels.membership[outcome]);
        assert.equal(get('Release').hidden, true);
    });
}
for (const [view, lang, modern] of [['nodes', 'ru', true], ['network', 'en', false], ['nodes', 'zh-CN', false]]) {
    test(`rendered ${view}/${lang} inspects and explicitly releases a retained MAIN lock`, async t => {
        const f = await retainedCutover(t);
        const app = makeApp(undefined, undefined, f.locks);
        const labels = require(`../../locales/${lang}.json`).network.rebuildPreview.mainCutover.lock;
        const paths = [];
        const ui = mount(view, lang, app.stale, true, async ({ pathname, method, headers, body }) => {
            if (![lockPath, releasePath].includes(pathname)) {
                assert.notEqual(method, 'POST');
                return response(origin + pathname, { nodes: [], links: [] });
            }
            paths.push(pathname);
            const res = await app.request(pathname, { method, body, headers: { ...headers, cookie: 'fixture=session', origin,
                    'accept-language': lang, 'sec-fetch-site': 'same-origin' } });
            assert.equal(res.headers.get('cache-control'), 'no-store');
            assert.equal(res.headers.get('access-control-allow-origin'), null);
            const text = await res.clone().text();
            assert(![f.identity.operationId, f.identity.fenceId, f.identity.planDigest, f.file, 'relay-private-label'].some(s => text.includes(s)));
            return res;
        }, { useModernMap: modern });
        const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
        assert(ui.resources.includes(assetUrl('rebuild-apply-lock.js')));
        assert.match(ui.html, /id="rebuildApplyLockRelease" hidden disabled/);
        assert.deepEqual(paths, []);
        await get('Release').onclick();
        await get('Inspect').onclick();
        assert.deepEqual(paths, [lockPath]);
        assert.equal(get('Release').hidden, false);
        assert.equal(get('Status').textContent, `${labels.phase['not-dispatched']} ${labels.available}`);
        await Promise.all([get('Release').onclick(), get('Release').onclick()]);
        assert.deepEqual(paths, [lockPath, releasePath]);
        assert.equal(get('Status').textContent, labels.released);
        assert.equal(get('Release').hidden, true);
        assert.equal(f.row(), null);
        assert.equal(f.deletes.length, 1);
        assert.equal(await f.locks.run(() => 'fresh Apply'), 'fresh Apply');
    });
}

test('release endpoint rejects missing auth, API keys, CSRF drift, foreign origin and extra body fields', async t => {
    const f = await retainedCutover(t), app = makeApp(undefined, undefined, f.locks);
    const { releaseTicket } = (await f.locks.status({ inspectCutover: true })).cutover;
    for (const [overrides, extraBody, status] of [
        [{ cookie: '' }, {}, 401], [{ cookie: 'fixture=api-write' }, {}, 403],
        [{ 'x-csrf-token': app.fresh }, {}, 403], [{ origin: 'https://foreign.invalid' }, {}, 403],
        [{}, { phase: 'not-dispatched' }, 400], [{}, { releaseTicket: { $ne: null } }, 400],
    ]) {
        const res = await app.request(releasePath, { method: 'POST', headers: { cookie: 'fixture=session', origin,
            'x-csrf-token': app.stale, 'content-type': 'application/json', ...overrides }, body: JSON.stringify({ releaseTicket, ...extraBody }) });
        assert.equal(res.status, status);
    }
    for (const headers of [{ cookie: 'fixture=api-write' }, { cookie: 'fixture=session', origin: 'https://foreign.invalid' }]) {
        const res = await app.request(lockPath, { headers });
        assert.deepEqual(await res.json(), { locked: true, stale: false });
    }
    assert.equal(f.deletes.length, 0);
});

test('unknown phase stays inspect-only; a lost release ACK never yields retry copy', async t => {
    const f = await retainedCutover(t, 'checkpoint'), good = await retainedCutover(t);
    const fault = makeApp(undefined, undefined, f.locks);
    const app = makeApp(undefined, undefined, good.locks);
    good.hooks.afterDelete = () => { throw new Error(privateText); };
    const paths = [];
    const ui = mount('nodes', 'ru', app.stale, true, async ({ pathname, method, headers, body }) => {
        paths.push(pathname);
        const target = paths.length === 1 ? fault : app;
        return target.request(pathname, { method, body, headers: { ...headers, origin, cookie: 'fixture=session' } });
    }, { useModernMap: true });
    const get = suffix => ui.document.getElementById('rebuildApplyLock' + suffix);
    await get('Inspect').onclick();
    assert.equal(get('Release').hidden, true);
    const labels = require('../../locales/ru.json').network.rebuildPreview.mainCutover;
    assert.equal(get('Status').textContent, `${labels.lock.phase.unknown} ${labels.phase['agent-stop']} ${labels.lock.retained}`);
    await get('Release').onclick();
    await get('Inspect').onclick();
    await get('Release').onclick();
    assert.equal(get('Status').textContent, labels.lock.releaseUnconfirmed);
    assert.equal(get('Release').hidden, true);
    assert.equal(good.row(), null, 'delete may have committed');
    await get('Release').onclick();
    assert.deepEqual(paths, [lockPath, lockPath, releasePath]);
});

test('localized link Preview failures render close-only on the Rebuild map', async () => {
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const code = 'REBUILD_INVALID_EDGE_ROLE';
        const app = makeApp(Object.assign(new Error(privateText), { code }));
        const opened = withResolversForTest();
        const ui = mount('nodes', lang, app.stale, true, call => dispatch(app, call), { onDialog: opened.resolve });
        const action = ui.context._cascadeDeploy(linkId);
        const dialog = await openedBy({ ...ui, opened: opened.promise }, action);
        assert.equal(ui.document.getElementById('rebuildPreviewWarning').textContent,
            t(`network.rebuildPreview.operationErrors.${code}`, lang));
        assert.equal(ui.document.getElementById('rebuildPreviewApply').hidden, true);
        dialog.close();
        await action;
        assert.deepEqual(ui.requests.map(call => call.pathname), [previewPath]);
    }
});

const collisionCode = 'REBUILD_LISTENER_COLLISION';
function listenerCollision(name = 'Сервер 2', inboundTag = 'subscriber-in', port = 24443) {
    const nodes = ['portal', 'bridge'].map((cascadeRole, i) => ({ _id: String(i + 1).repeat(24),
        name: i ? name : 'Portal 1', ip: `192.0.2.${i + 1}`, type: 'xray', cascadeRole,
        port: i ? 24443 : 24444, xray: { security: 'none', inboundTag: i ? inboundTag : 'vless-in' } }));
    try {
        composeRebuildProfiles({ nodes, bridgesWithClientInbound: new Set([nodes[1]._id]), links: [{
            _id: linkId, portalNode: nodes[0]._id, bridgeNode: nodes[1]._id, mode: 'forward',
            tunnelPort: port, tunnelUuid: 'fixture-private-tunnel-uuid', tunnelEncryption: 'none',
        }] });
    } catch (error) {
        assert.equal(error.code, collisionCode);
        return error;
    }
    assert.fail('expected the stock composer to reject the duplicate listener');
}

for (const [lang, message] of Object.entries({
    ru: 'Порт 24443 на сервере «Сервер 2» уже занят (subscriber-in). Выберите другой порт',
    en: 'Port 24443 on server “Сервер 2” is already in use (subscriber-in). Choose a different port.',
    'zh-CN': '服务器“Сервер 2”上的端口 24443 已被占用（subscriber-in）。请选择其他端口。',
})) test(`listener collision (${lang}): mounted Preview and Apply expose the occupying inbound`, async () => {
    const error = listenerCollision();
    const expected = { code: collisionCode, message, listenerCollision: { port: 24443, nodeName: 'Сервер 2', inboundTag: 'subscriber-in' } };
    for (const duringPreview of [true, false]) {
        const app = duringPreview ? makeApp(error) : makeApp(undefined, error);
        let refused;
        const ui = mount('nodes', lang, app.stale, true, async call => {
            const reply = await dispatch(app, { ...call, headers: { ...call.headers, 'Accept-Language': lang } });
            if (call.pathname === (duringPreview ? previewPath : deployPath)) refused = reply.clone();
            return reply;
        });
        await ui.context._cascadeDeploy(linkId);
        assert.equal(refused?.status, 409);
        assert.deepEqual(await refused.json(), { error: expected });
        assert.ok(ui.alerts.some(text => text.includes(message)), ui.alerts.join("\n"));
        assert.deepEqual(app.calls.map(call => call.preview), duringPreview ? [true] : [true, false]);
        // This is also the formatter used by the shipped map on all three actions.
        assert.equal(ui.context.C3RebuildPreview.describeApplyFailure(409, { ...expected, message: '<private config>' })?.message, message);
    }
});

test('listener collision: unsafe or missing context never surfaces config or raw messages', async () => {
    const fallback = 'Порт уже занят. Выберите другой порт';
    const details = { port: 24443, nodeName: 'Forged name', inboundTag: 'forged-tag' };
    const forged = Object.assign(new Error('<private config>'), { code: collisionCode, listenerCollision: details });
    for (const error of [forged, listenerCollision('<unsafe name>'), listenerCollision('Server 2', 'unsafe\ntag')]) {
        const app = makeApp(error);
        const reply = await app.request(previewPath, { method: 'POST', body: JSON.stringify({ linkId }),
            headers: { cookie: 'fixture=session', origin, 'content-type': 'application/json', 'x-csrf-token': app.stale } });
        assert.equal(reply.status, 409);
        assert.deepEqual(await reply.json(), { error: { code: collisionCode, message: fallback } });
    }
    const ui = mount('nodes', 'ru', 'fixture', true, () => assert.fail('presentation must not fetch'));
    for (const listenerCollision of [undefined, { ...details, port: '24443' }, { ...details, port: 65536 },
        { ...details, nodeName: 'Unsafe\u202eLabel' }, { ...details, inboundTag: '<unsafe>' }]) {
        const error = { code: collisionCode, listenerCollision, message: '<private config>' };
        assert.equal(ui.context.C3RebuildPreview.describeApplyFailure(409, error)?.message, fallback);
    }
});

const operationPath = '/api/cascade/rebuild/operations/';
const applyHeaders = (op, token) => ({ cookie: 'fixture=session', origin,
    'content-type': 'application/json', 'x-csrf-token': token, 'x-rebuild-operation-id': op });
const validDeploy = { allowed: true, previewId, nodes: [] };

test('Apply status is read-only and session/actor bound; duplicate IDs cannot dispatch', async () => {
    const entered = withResolversForTest(), result = withResolversForTest();
    const app = makeApp(undefined, undefined, undefined, () => { entered.resolve(); return result.promise; });
    const id = randomUUID();
    const post = (operation = id, token = app.stale) => app.request(deployPath, { method: 'POST',
        body: JSON.stringify({ linkId, expectedPreview: previewId }), headers: applyHeaders(operation, token) });
    const get = (operation = id, headers = {}) => app.request(operationPath + operation,
        { headers: { cookie: 'fixture=session', ...headers } });
    assert.equal((await post(id, app.fresh)).status, 403);
    assert.equal((await post('invalid')).status, 400);
    assert.equal((await get()).status, 404);
    assert.equal(app.calls.length, 0);
    const apply = post();
    await entered.promise;
    const pending = await get();
    assert.equal(pending.headers.get('cache-control'), 'no-store');
    assert.equal(pending.headers.has('access-control-allow-origin'), false);
    assert.deepEqual(await pending.json(), { operationId: id, status: 'unknown' });
    assert.equal((await get(id, { cookie: 'fixture=other' })).status, 404);
    assert.equal((await get(id, { cookie: 'fixture=other-actor' })).status, 404);
    assert.equal((await get(id, { cookie: 'fixture=api' })).status, 403);
    assert.equal((await get(id, { origin: 'https://foreign.invalid' })).status, 403);
    assert.equal((await get(id, { 'sec-fetch-site': 'same-site' })).status, 403);
    assert.equal((await post()).status, 409);
    assert.equal(app.calls.length, 1);
    result.resolve(validDeploy);
    assert.deepEqual(await (await apply).json(), { executionMode: 'rebuild', status: 'succeeded', operationId: id, ...validDeploy });
    assert.deepEqual(await (await get()).json(), { operationId: id, status: 'succeeded' });
    assert.equal((await post()).status, 409);
    assert.equal(app.calls.length, 1);
});

test('Apply status distinguishes typed predispatch denial from an ambiguous 409', async () => {
    for (const [failure, expected] of [[listenerCollision(), 'not-dispatched'],
        [Object.assign(new Error('private fixture detail'), { code: 'REBUILD_PREVIEW_CHANGED' }), 'unknown'],
        [Object.assign(new Error('private fixture detail'), { code: 'REBUILD_READBACK_MISMATCH' }), 'unknown']]) {
        const app = makeApp(undefined, failure);
        const id = randomUUID();
        const reply = await app.request(deployPath, { method: 'POST', headers: applyHeaders(id, app.stale),
            body: JSON.stringify({ linkId, expectedPreview: previewId }) });
        assert.equal(reply.status, 409);
        const body = await reply.json();
        assert.equal(body.applyOutcome, expected);
        assert.equal(body.operationId, id);
        assert.equal(body.error.code, failure.code);
        assert.doesNotMatch(JSON.stringify(body), /private fixture detail/);
        assert.deepEqual(await (await app.request(operationPath + id, { headers: { cookie: 'fixture=session' } })).json(),
            { operationId: id, status: expected });
        assert.equal(app.calls.length, 1);
    }
});

test('unconfirmed Apply with noChanges cannot be looked up as succeeded', async () => {
    const app = makeApp(undefined, undefined, undefined, async () => ({ ...validDeploy, noChanges: true,
        previewId: 'c'.repeat(128) }));
    const id = randomUUID();
    const reply = await app.request(deployPath, { method: 'POST', headers: applyHeaders(id, app.stale),
        body: JSON.stringify({ linkId, expectedPreview: previewId }) });
    assert.equal(reply.status, 200);
    assert.deepEqual(await (await app.request(operationPath + id, { headers: { cookie: 'fixture=session' } })).json(),
        { operationId: id, status: 'unknown' });
    assert.equal(app.calls.length, 1);
});

test('classic Rebuild lost Apply body shows unknown, checks only the original ID and never replays', async () => {
    const app = makeApp(undefined, undefined, undefined, async () => validDeploy);
    const lang = 'ru', labels = require(`../../locales/${lang}.json`).network.rebuildPreview;
    let check = 0, operationId, opens = 0;
    const ui = mount('network', lang, app.stale, true, async call => {
        if (call.pathname === deployPath) {
            assert.equal(operationId, undefined);
            operationId = call.headers['X-Rebuild-Operation-Id'];
            const actual = await dispatch(app, call);
            assert.equal((await actual.json()).operationId, operationId);
            return response(call.url, '{');
        }
        if (call.pathname.startsWith(operationPath)) {
            assert.equal(call.method, 'GET');
            assert.equal(call.pathname, operationPath + operationId);
            if (++check === 1) return response(call.url, {}, 404);
            if (check === 2) return response(call.url, { operationId: randomUUID(), status: 'succeeded' });
        }
        return dispatch(app, call);
    }, { onDialog: () => { opens++; }, trackApply: true });
    const get = suffix => ui.document.getElementById('rebuildPreview' + suffix);
    const tick = () => new Promise(resolve => setImmediate(resolve));
    const run = () => ui.context._cascadeDeploy(linkId);
    const first = run();
    await tick();
    get('Apply').onclick();
    await tick();
    assert.equal(opens, 2);
    assert.equal(get('Title').textContent, labels.applyUnknownTitle);
    assert.equal(get('Details').textContent, `${labels.operationId}: ${operationId}`);
    assert.equal(get('Apply').hidden, true);
    assert.ok(ui.requests.some(call => call.pathname === '/api/cascade/topology'));
    get('Cancel').onclick();
    await first;
    const second = run();
    await tick();
    assert.equal(opens, 3);
    for (let i = 0; i < 2; i++) {
        await get('Lookup').onclick();
        assert.equal(get('Title').textContent, labels.applyUnknownTitle);
    }
    await get('Lookup').onclick();
    assert.equal(get('Title').textContent, labels.applyConfirmed);
    assert.equal(get('Apply').hidden, true);
    get('Cancel').onclick();
    await second;
    assert.equal(check, 3);
    assert.equal(app.calls.filter(call => !call.preview).length, 1);
    assert.equal(ui.requests.filter(call => call.pathname === deployPath).length, 1);
});

test('typed mKCP diagnostics do not certify no dispatch on paths with late admission checks', async () => {
    const { refuseStaleKcpPreview } = require('../../services/rebuildKcpAdmission');
    const digest = 'b'.repeat(128), consent = 'c'.repeat(64);
    for (const [selector, expected] of [[{ linkId }, 'not-dispatched'],
        [{ linkId, acceptClientChanges: consent }, 'unknown'], [{ nodeId: linkId }, 'unknown']]) {
        const app = makeApp(undefined, undefined, undefined, () => refuseStaleKcpPreview());
        const id = randomUUID();
        const reply = await app.request(deployPath, { method: 'POST', headers: applyHeaders(id, app.stale),
            body: JSON.stringify({ ...selector, expectedPreview: digest }) });
        assert.equal(reply.status, 409);
        const body = await reply.json();
        assert.equal(body.error.code, 'REBUILD_PREVIEW_CHANGED');
        assert.equal(body.applyOutcome, expected);
        assert.deepEqual(await (await app.request(operationPath + id, { headers: { cookie: 'fixture=session' } })).json(),
            { operationId: id, status: expected });
        assert.equal(app.calls.length, 1);
    }
});

test('chain Apply accepts only explicit link-bound consent and tracks validation refusals', async () => {
    const expectedPreview = 'b'.repeat(128), acceptClientChanges = 'c'.repeat(64);
    const app = makeApp(undefined, undefined, undefined, async () => ({ ...validDeploy, previewId: expectedPreview }));
    const chainPath = '/api/cascade/chain/deploy';
    const confirm = (body, id = randomUUID(), token = app.stale, path = chainPath) => app.request(path, {
        method: 'POST', headers: applyHeaders(id, token), body: JSON.stringify(body),
    });
    const consent = { expectedPreview, acceptClientChanges };
    assert.equal((await confirm({ ...consent, linkId }, randomUUID(), app.fresh)).status, 403);
    for (const body of [consent, { ...consent, nodeId: linkId }, { ...consent, linkId, domainLinkId: 'd'.repeat(24) },
        { ...consent, linkId, acceptClientChanges: 'malformed' }, { linkId: 'malformed', expectedPreview }]) {
        const id = randomUUID();
        const reply = await confirm(body, id);
        assert.equal(reply.status, 400);
        assert.deepEqual(await reply.json(), { error: { code: 'REBUILD_INVALID_REQUEST',
            message: t('network.rebuildPreview.operationErrors.REBUILD_INVALID_REQUEST', 'ru') }, operationId: id, applyOutcome: 'not-dispatched' });
        assert.deepEqual(await (await app.request(operationPath + id, { headers: { cookie: 'fixture=session' } })).json(),
            { operationId: id, status: 'not-dispatched' });
    }
    assert.equal(app.calls.length, 0);
    assert.equal((await confirm({ ...consent, linkId })).status, 200);
    assert.equal((await confirm({ ...consent, linkId }, randomUUID(), app.stale, deployPath)).status, 200);
    assert.equal((await confirm({ linkId, expectedPreview })).status, 200);
    const input = { linkId, preview: false, remove: false, expectedPreview };
    assert.deepEqual(app.calls, [{ ...input, acceptClientChanges }, { ...input, acceptClientChanges }, input]);
});

test('reload retains only the Apply ID and a missing receipt never reopens Rebuild writes', async t => {
    const original = makeApp(undefined, undefined, undefined, async () => validDeploy);
    const restarted = makeApp();
    const values = new Map();
    const sessionStorage = { getItem: key => values.get(key) ?? null,
        setItem: (key, value) => values.set(key, value), removeItem: key => values.delete(key) };
    const lang = 'en', labels = require(`../../locales/${lang}.json`).network.rebuildPreview;
    let operationId, available = false;
    const open = send => mount('network', lang, original.stale, true, send, { onDialog() {}, trackApply: true, sessionStorage });
    const firstPage = open(async call => {
        const res = await dispatch(original, call);
        if (call.pathname !== deployPath) return res;
        operationId = (await res.json()).operationId;
        return response(call.url, '{');
    });
    const get = (page, suffix) => page.document.getElementById('rebuildPreview' + suffix);
    const tick = () => new Promise(resolve => setImmediate(resolve));
    const first = firstPage.context._cascadeDeploy(linkId);
    await tick();
    get(firstPage, 'Apply').onclick();
    await tick();
    assert.match(operationId, /^[0-9a-f-]{36}$/);
    assert.deepEqual([...values.values()], [operationId]);
    get(firstPage, 'Cancel').onclick();
    await first;

    const reloaded = open(call => dispatch(available ? original : restarted, call));
    assert.equal(get(reloaded, 'Title').textContent, labels.applyUnknownTitle);
    assert.equal(get(reloaded, 'Apply').hidden, true);
    assert.equal(get(reloaded, 'Details').textContent, `${labels.operationId}: ${operationId}`);
    assert.equal(reloaded.requests.filter(call => call.pathname.startsWith(operationPath)).length, 0);
    await get(reloaded, 'Lookup').onclick();
    assert.equal(get(reloaded, 'Title').textContent, labels.applyUnknownTitle);
    assert.deepEqual([...values.values()], [operationId]);
    get(reloaded, 'Cancel').onclick();
    await tick();
    const remove = reloaded.context._cascadeDelete(linkId);
    await tick();
    assert.equal(get(reloaded, 'Title').textContent, labels.applyUnknownTitle);
    get(reloaded, 'Cancel').onclick();
    await remove;

    // Exercise the modern transport source without rebuilding the map bundle.
    const { createRebuildClient } = await import('../../../public/js/network/src/core/api.js');
    t.mock.method(global, 'fetch', () => assert.fail('pending modern client made a request'));
    Object.defineProperty(global, 'window', { value: reloaded.context, configurable: true });
    t.after(() => { delete global.window; });
    const blocked = createRebuildClient().deployChain(linkId, previewId, undefined, operationId);
    const denial = assert.rejects(blocked, /Apply remains unresolved/);
    assert.equal(get(reloaded, 'Title').textContent, labels.applyUnknownTitle);
    get(reloaded, 'Cancel').onclick();
    await denial;

    const tryAgain = reloaded.context._cascadeDeploy(linkId);
    await tick();
    assert.equal(get(reloaded, 'Title').textContent, labels.applyUnknownTitle);
    available = true;
    await get(reloaded, 'Lookup').onclick();
    assert.equal(get(reloaded, 'Title').textContent, labels.applyConfirmed);
    assert.equal(get(reloaded, 'Apply').hidden, true);
    get(reloaded, 'Cancel').onclick();
    await tryAgain;
    assert.equal(reloaded.context.C3RebuildPreview.applyPending(), false);
    assert.equal(values.size, 0);
    assert.deepEqual(reloaded.requests.filter(call => call.method).map(call => [call.method, call.pathname]),
        Array(2).fill(['GET', operationPath + operationId]));
    assert.equal(restarted.calls.length, 0);
    assert.equal(original.calls.filter(call => !call.preview).length, 1);
});

test('scoped Preview distinguishes non-production mode from a chain flag without reflecting arbitrary values', async () => {
    for (const lang of ['ru', 'en']) for (const scopedModeIssue of ['test', 'development', 'empty', 'other', 'chain', privateText]) {
        const ui = mount('network', lang, '', true, () => assert.fail('unexpected request'), { onDialog() {} });
        const report = { allowed: false, previewId, transitBlocked: true, transitRefusal: 'REBUILD_ORDINARY_SCOPED_MODE',
            scopedModeIssue, nodes: [] };
        const pending = ui.context.C3RebuildPreview.confirmDeploy({ report, removing: false, lookupNode: () => null });
        const text = ui.document.getElementById('rebuildPreviewWarning').textContent;
        assert.ok(!text.includes(privateText));
        if (scopedModeIssue === 'chain') {
            assert.match(text, /C3_REBUILD_CHAIN_APPLY/);
            assert.doesNotMatch(text, /NODE_ENV/);
        } else if (scopedModeIssue !== privateText) {
            assert.match(text, lang === 'ru' ? /Панель запущена не в production-режиме: NODE_ENV=/ : /not running in production mode: NODE_ENV=/);
            if (['test', 'development'].includes(scopedModeIssue)) assert.ok(text.includes(`NODE_ENV=${scopedModeIssue}`));
        }
        assert.equal(ui.document.getElementById('rebuildPreviewApply').hidden, true);
        ui.document.getElementById('rebuildPreviewCancel').onclick();
        assert.equal(await pending, null);
    }
});

test('scoped Preview shows localized, allowlisted hold checks without allowing Apply', async () => {
    const nodeId = '1'.repeat(24), code = 'REBUILD_ORDINARY_SCOPED_WINDOW_READINESS';
    const checks = ['cc-agent.service:UnitFile', 'xray.service:Wants'];
    for (const lang of ['ru', 'en']) for (const [extra, visible] of [
        [{ check: checks[0], checks }, true], [{ check: 'agent-config' }, true],
        [{ checkId: 'runtime-proof-route' }, true], [{ checkId: privateText }, false],
        [{ checkId: 'runtime-proof-users', reason: 'CHANNEL' }, false],
        [{ check: checks[0], checks: [...checks, privateText] }, false],
        [{ check: privateText }, false], [{ check: 'agent-config', reason: 'CHANNEL' }, false],
    ]) {
        const ui = mount('network', lang, '', true, () => assert.fail('unexpected request'), { onDialog() {} });
        const detail = { code: 'SCOPE:ACQUIRE', reason: 'OPEN', nodeId, ...extra };
        const report = { allowed: false, previewId, transitBlocked: true, transitRefusal: { code, detail },
            nodes: [{ nodeId, profiles: [{ change: 'replace', protectedChanged: false, sections: ['routing'] }] }] };
        const pending = ui.context.C3RebuildPreview.confirmDeploy({ report, removing: false, lookupNode: () => null });
        const text = ui.document.getElementById('rebuildPreviewWarning').textContent;
        assert.ok(!text.includes(privateText));
        assert.equal(text.includes(extra.check ?? extra.checkId), visible);
        assert.equal(ui.document.getElementById('rebuildPreviewApply').hidden, true);
        assert.equal(text.includes('systemd'), Boolean(visible && extra.checks));
        if (visible) {
            assert.ok(text.includes(nodeId));
            assert.ok(text.includes(lang === 'ru' ? 'Проверка' : 'Check'));
            if (extra.checks) assert.ok(text.includes(checks[1]));
        }
        ui.document.getElementById('rebuildPreviewCancel').onclick();
        assert.equal(await pending, null);
    }
});

test('client consent shows the full destination and distinguishes duplicate node names', async () => {
    const ui = mount('network', 'en', '', true, () => assert.fail('unexpected request'), { onDialog() {} });
    const [a, b] = ['1', '2'].map(prefix => prefix + '0'.repeat(23));
    const host = [63, 63, 63, 61].map(size => 'a'.repeat(size)).join('.');
    const before = `${host}:443`, after = `${host}:65535`;
    const report = { allowed: false, previewId: 'a'.repeat(128), acceptClientChanges: 'b'.repeat(64), clientChangesConfirmable: true,
        nodes: [a, b].map(nodeId => ({ nodeId, profiles: [{ change: 'replace', protectedChanged: true, sections: ['inbounds'] }] })),
        clientChanges: [a, b].map(nodeId => ({ nodeId, nodeName: 'Duplicate name', inbounds: [{ tag: 'clients', port: 443,
            changes: [{ field: 'dest', before, after }] }] })),
    };
    const pending = ui.context.C3RebuildPreview.confirmDeploy({ report, removing: false, lookupNode: () => null });
    const details = ui.document.getElementById('rebuildPreviewDetails').textContent;
    assert.ok(details.includes(`${before} → ${after}`));
    for (const id of [a, b]) assert.ok(details.includes(`Duplicate name (#${id})`));
    ui.document.getElementById('rebuildPreviewCancel').onclick();
    assert.equal(await pending, null);
});
