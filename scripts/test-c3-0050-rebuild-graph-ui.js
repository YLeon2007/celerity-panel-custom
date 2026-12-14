'use strict';

// Isolated UI regression: real EJS and its selected asset, with DOM, graph
// rendering and fetch adapters. No HTTP server, database or node transport.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const ejs = require('ejs');
const en = require('../src/locales/en.json');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const csrfToken = 'synthetic-csrf';
const linksUrl = '/api/cascade/links';
const previewUrl = '/api/cascade/rebuild/preview';
const portCheckUrl = linksUrl + '/port-check?';
const nodes = [
    { _id: '000000000000000000000001', name: 'Portal', ip: '192.0.2.1', cascadeRole: 'portal' },
    { _id: '000000000000000000000002', name: 'Bridge', ip: '192.0.2.2', cascadeRole: 'bridge' },
];
const [portal, bridge] = nodes;
const linkId = '000000000000000000000003';
const link = { _id: linkId, name: 'Existing link', active: true, status: 'deployed', mode: 'reverse',
    portalNode: portal._id, bridgeNode: bridge._id, tunnelPort: 10086 };
const render = (view, c3Rebuild, locale = en) => ejs.render(read('views/' + view + '.ejs'), {
    c3Rebuild, csrfToken, nodes: [], groups: [], nodesCount: 2, linksCount: 1, loadBalancingEnabled: false,
    t: key => key.split('.').reduce((value, part) => value?.[part], locale) ?? key,
}, { filename: path.join(root, 'views', `${view}.ejs`) });
const attr = (tag, name) => tag.match(new RegExp('(?:^|\\s)' + name + '="([^"]*)"'))?.[1];
const tags = html => [...html.replace(/<!--[\s\S]*?-->/g, '').matchAll(/<[a-z][\w-]*(?:[^'"<>]|"[^"]*"|'[^']*')*>/gi)].map(m => m[0]);
const origin = 'http://127.0.0.1:3000';
const reply = (body, status = 200, url) => ({ ok: status < 300, status, url, async json() { return body; } });
const tick = () => new Promise(resolve => setImmediate(resolve));

async function graphUI(t, { rebuild = true, confirmations = [], preview = { allowed: true },
    inventory = nodes, savedLink = link, responses = {}, view = 'nodes', locale = en } = {}) {
    const html = render(view, rebuild, locale);
    const requests = [], errors = [], unexpected = [], timers = new Map(), observers = new Map(), toasts = [];
    const elements = new Map(), taps = new Map();
    let sequence = 0, assetUrl, entries = [], rows = [link];
    const snapshot = () => ({ topologyRevision: 12, deployedRevision: 11, links: rows });
    const collection = items => Object.assign(items, { toArray: () => items,
        filter: fn => collection(Array.prototype.filter.call(items, fn)), data: (...args) => items[0]?.data(...args) });
    const graph = {
        on(event, selector, handler) { if (handler) taps.set(event + ':' + selector, handler); },
        resize() {}, fit() {}, zoom() {}, pan() {},
        nodes: () => collection(entries.filter(e => e.group === 'nodes')),
        edges: () => collection(entries.filter(e => e.group === 'edges')),
        getElementById(id) { return entries.find(e => e.id() === id) || { length: 0 }; },
        elements: () => ({ remove() { entries = []; }, unselect() {} }),
        add(data) { entries = data.map(({ group, data, position }) => ({ group, length: 1,
            id: () => data.id, position: () => position,
            data(key, value) { if (value !== undefined) data[key] = value; return key === undefined ? data : data[key]; },
        })); },
    };
    function element(tag = '') {
        const listeners = new Map(), classes = new Set((attr(tag, 'class') || '').split(' '));
        const dataset = Object.fromEntries([...tag.matchAll(/\sdata-([\w-]+)="([^"]*)"/g)]
            .map(([, key, value]) => [key.replace(/-([a-z])/g, (_, part) => part.toUpperCase()), value]));
        const el = { tag, dataset, value: attr(tag, 'value') ?? '', defaultValue: attr(tag, 'value') ?? '',
            hidden: /\shidden(?=\s|>)/.test(tag), disabled: /\sdisabled(?=\s|>)/.test(tag), checked: /\schecked(?=\s|>)/.test(tag),
            style: { display: attr(tag, 'style')?.match(/display:\s*([^;]+)/)?.[1] ?? '' },
            innerHTML: '', textContent: '', options: [], appendChild(option) {
                this.options.push(option);
                option.remove = () => this.options.splice(this.options.indexOf(option), 1);
            }, reset() {},
            querySelector: () => null, querySelectorAll: () => [], getAttribute: key => attr(tag, key),
            classList: { contains: value => classes.has(value),
                add(value) { classes.add(value); changed(); }, remove(value) { classes.delete(value); changed(); },
                toggle(value, on) { if (on) this.add(value); else this.remove(value); } },
            addEventListener(type, fn) { listeners.set(type, [...(listeners.get(type) || []), fn]); },
            async dispatch(type) {
                for (const fn of listeners.get(type) || []) await fn.call(el, { target: el, preventDefault() {} });
            },
        };
        function changed() { if (observers.has(el)) queueMicrotask(observers.get(el)); }
        return el;
    }
    for (const tag of tags(html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, ''))) {
        const id = attr(tag, 'id');
        if (id) elements.set(id, element(tag));
    }
    const get = id => elements.get(id) ?? null;
    for (const [formId, switcherId] of [['addLinkForm', 'modeSwitcher'], ['quickLinkForm', 'quickModeSwitcher']]) {
        const form = get(formId);
        if (!form) continue;
        const formHtml = html.match(new RegExp('<form id="' + formId + '"[\\s\\S]*?</form>'))[0];
        const formTags = tags(formHtml);
        const field = tag => get(attr(tag, 'id')) || element(tag);
        for (const tag of formTags.filter(tag => attr(tag, 'name'))) form[attr(tag, 'name')] = field(tag);
        for (const [, tag, optionHtml] of formHtml.matchAll(/(<select[^>]*>)([\s\S]*?)<\/select>/g)) {
            const select = form[attr(tag, 'name')] || get(attr(tag, 'id'));
            select.options = tags(optionHtml).filter(tag => tag.startsWith('<option')).map(element);
            select.value = (select.options.find(opt => /\sselected(?=\s|>)/.test(opt.tag)) ?? select.options[0])?.value ?? '';
        }
        const submit = field(formTags.find(tag => attr(tag, 'type') === 'submit'));
        form.querySelector = selector => selector === '[type="submit"]' ? submit : null;
        const modeButtons = formTags.filter(tag => attr(tag, 'data-mode')).map(element);
        if (get(switcherId)) get(switcherId).querySelectorAll = selector => selector === '.mode-btn' ? modeButtons : [];
        const controls = formTags.filter(tag => attr(tag, 'name')).map(tag => form[attr(tag, 'name')]);
        const initial = controls.map(field => field.value);
        form.reset = () => controls.forEach((field, i) => { field.value = initial[i]; });
    }
    const refusals = [];
    const confirm = () => confirmations.shift() ?? true;
    const window = { location: { origin }, alert: message => refusals.push(message),
        confirm,
        crypto: { randomUUID: require('node:crypto').randomUUID }, showToast: (...args) => toasts.push(args) };
    const document = {
        readyState: 'complete', getElementById: get, createElement: () => element(), addEventListener() {},
        querySelector(selector) {
            const match = selector.match(/^#addLinkForm \[name="([^"]+)"\]$/);
            return match ? get('addLinkForm')[match[1]] : null; // no canvas animation or loading decoration
        },
        body: { appendChild(script) {
            if (/^\/js\/network(?:\.min)?\.js\?/.test(script.src)) assetUrl = script.src;
            script.onload(); // resolve external graph library loading without network
        } },
    };
    const context = vm.createContext({ window, document, cytoscape: () => graph, AbortController, AbortSignal, URL, URLSearchParams,
        setTimeout(fn, delay) { timers.set(++sequence, { fn, delay }); return sequence; },
        clearTimeout: id => timers.delete(id), setInterval() {},
        MutationObserver: class { constructor(fn) { this.fn = fn; } observe(el) { observers.set(el, this.fn); } },
        confirm,
        alert(message) { errors.push(message); }, console: { error: (...args) => errors.push(args) },
        async fetch(input, options = {}) {
            const absolute = new URL(input, origin);
            assert.equal(absolute.origin, origin);
            const url = absolute.pathname + absolute.search;
            const method = options.method || 'GET';
            requests.push({ url, method, headers: options.headers, body: options.body && JSON.parse(options.body) });
            if (method === 'GET' && url === linksUrl) return reply(snapshot());
            const override = responses[method + ' ' + url];
            if (override) return reply(override.body, override.status, absolute.href);
            if (method === 'GET' && url === linksUrl + '/' + linkId) return reply(savedLink);
            if (method === 'GET' && url === '/api/nodes') return reply(inventory, 200, absolute.href);
            if (method === 'GET' && url === '/api/cascade/topology/activation-policy') return reply({});
            if (method === 'GET' && url === '/api/cascade/topology') return reply({
                nodes: nodes.map(n => ({ data: { id: n._id, label: n.name }, position: { x: 0, y: 0 } })),
                edges: rows.map(l => ({ data: { ...l, id: 'link-' + l._id, linkId: l._id,
                    source: l.portalNode, target: l.bridgeNode, label: l.name } })),
            });
            if (method === 'POST' && url === previewUrl) return reply({ nodes: [], previewId: 'remove-proof', ...preview });
            if (method === 'DELETE' && url === linksUrl + '/' + linkId) {
                rows = [];
                return reply({ executionMode: 'rebuild', deleted: linkId });
            }
            if (method === 'POST' && url === linksUrl + '/' + linkId + '/undeploy') return reply({ success: true });
            if (method === 'GET' && url.startsWith(portCheckUrl)) {
                if (rebuild) return reply({ error: { code: 'REBUILD_STRICT_DISABLED' } }, 409);
                return reply({ available: false, port: 10087, code: 'TUNNEL_PORT_IN_USE' });
            }
            if (method === 'PUT' && url === linksUrl + '/' + linkId) return rebuild ? reply({ executionMode: 'rebuild',
                status: 'saved', desiredSaved: true, linkId }, 200, absolute.href) : reply(snapshot());
            if (method === 'POST' && url === linksUrl) return rebuild
                ? reply({ executionMode: 'rebuild', desiredSaved: true, linkId: '000000000000000000000004',
                    status: 'awaiting_preview', preview: { allowed: false, nodes: [] } }, 201, absolute.href)
                : reply(snapshot(), 201);
            unexpected.push(method + ' ' + url);
            throw Error('Unexpected fixture request');
        },
    });
    t.after(() => {
        assert.deepEqual(unexpected, []);
        assert.deepEqual(errors, []);
    });
    const labels = html.match(/window\._networkRebuildPreviewI18n = [^\n]+/);
    const previewAsset = html.match(/src="(\/js\/rebuild-preview\.js\?v=[a-f0-9]{16})"/)?.[1];
    if (rebuild) {
        assert.ok(get('rebuildPreview') && labels && previewAsset, 'render the real shared Preview and its labels');
        vm.runInContext(labels[0], context);
        vm.runInContext(read('public' + previewAsset.split('?')[0]), context, { filename: previewAsset });
    } else {
        assert.equal(previewAsset, undefined);
    }
    if (view === 'nodes') {
        const start = html.indexOf('window._networkCsrfToken =');
        const end = html.indexOf('// Restore network view after page load', start);
        assert.ok(start >= 0 && end > start, 'load the real nodes graph script and UI bindings');
        vm.runInContext(html.slice(start, end) + '\nloadNetworkScripts();', context);
    } else {
        const bootstrap = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].find(([, code]) => code.includes('window._networkCsrfToken ='));
        vm.runInContext(bootstrap[1], context);
        assetUrl = html.match(/src="(\/js\/network(?:\.min)?\.js\?v=[a-f0-9]{16})"/)[1];
    }
    assert.match(assetUrl, rebuild ? /^\/js\/network\.js\?v=.+$/ : /^\/js\/network\.min\.js\?v=[a-f0-9]{16}$/);
    vm.runInContext(read('public' + assetUrl.split('?')[0]), context, { filename: assetUrl });
    async function flush(delay) {
        await tick();
        for (const [key, task] of timers) if (task.delay === delay) { timers.delete(key); await task.fn(); }
        await tick();
    }
    await flush(30); // initial graph load from the normal init() path
    const info = get('nodeInfoBody');
    return { get, graph, window, assetUrl, flush, toasts, refusals, html,
        checks: () => requests.filter(req => req.url.startsWith(portCheckUrl)),
        writes: () => requests.filter(req => req.method !== 'GET'),
        tapEdge() { taps.get('tap:edge')({ target: graph.getElementById('link-' + linkId) }); },
        actionIds: () => tags(info.innerHTML).filter(tag => tag.startsWith('<button')).map(tag => attr(tag, 'id')),
        async clickAction(id) {
            const tag = tags(info.innerHTML).find(tag => attr(tag, 'id') === id);
            assert.ok(tag, 'drawer action not rendered: ' + id);
            await vm.runInContext(attr(tag, 'onclick'), context);
        },
    };
}

async function openCreate(ui, kind) {
    const quick = kind === 'quick';
    const form = ui.get(quick ? 'quickLinkForm' : 'addLinkForm');
    const modal = ui.get(quick ? 'quickLinkModal' : 'addLinkModal');
    if (quick) {
        // Quick has no built-in opener today; activate its shipped modal as an integration would.
        ui.get('quickPortalId').value = portal._id;
        ui.get('quickBridgeId').value = bridge._id;
        ui.get('quickLinkName').value = 'New link';
        modal.classList.add('active');
    } else {
        await ui.get('btnAddLink').dispatch('click');
        assert(form.portalNodeId.options.some(opt => opt.value === portal._id) || form.portalNodeId.innerHTML.includes(portal._id));
        assert(form.bridgeNodeId.options.some(opt => opt.value === bridge._id) || form.bridgeNodeId.innerHTML.includes(bridge._id));
        form.portalNodeId.value = portal._id;
        form.bridgeNodeId.value = bridge._id;
        form.name.value = 'New link';
    }
    assert(modal.classList.contains('active'));
    const port = quick ? ui.get('quickTunnelPort') : form.tunnelPort;
    const auto = quick ? ui.get('quickAutoDeploy') : form.autoDeploy;
    const switcher = ui.get(quick ? 'quickModeSwitcher' : 'modeSwitcher');
    const mode = value => switcher?.querySelectorAll('.mode-btn').find(btn => btn.getAttribute('data-mode') === value).dispatch('click');
    port.value = '10087';
    await port.dispatch('input');
    await mode('forward');
    await ui.flush(300);
    return { port, auto, mode, form, modal, hintId: quick ? 'quickPortConflictHint' : 'portConflictHint' };
}

for (const kind of ['main', 'quick']) {
    test(`rebuild ${kind} create skips unavailable port checks and never asserts availability`, async t => {
        const ui = await graphUI(t);
        const { form, modal, port, auto, mode, hintId } = await openCreate(ui, kind);
        if (kind === 'main') assert.equal(ui.get('linkIpVersionHint').textContent, en.network.ipVersion4Hint);
        assert.deepEqual(ui.checks(), [], 'opening and changing a valid listener must not probe the strict route');
        assert.equal(ui.get(hintId), null, 'no advisory status (unknown, checking, occupied or available) in rebuild');
        assert(!(port.getAttribute('aria-describedby') || '').split(' ').includes(hintId));
        if (kind === 'main') assert.match(ui.get('tunnelPortHint').textContent, /bridge/i);
        // A cached clash must not become a classic submit gate; rebuild uses server validation/preview.
        port.value = '10086';
        await port.dispatch('change');
        await mode('reverse');
        if (kind === 'quick') {
            await ui.get('quickSwapBtn').dispatch('click');
            await ui.get('quickSwapBtn').dispatch('click');
        }
        auto.checked = true;
        await form.dispatch('submit');
        await ui.flush(300);
        assert.deepEqual(ui.checks(), []);
        const [created, ...extra] = ui.writes();
        assert.deepEqual(extra, []);
        assert.equal(created?.url, linksUrl);
        assert.equal(created.method, 'POST');
        assert.equal(created.body.tunnelPort, 10086);
        assert.equal(created.body.autoDeploy, true);
        assert.equal(created.body.interactivePreview, true);
        assert.equal(created.headers['x-csrf-token'], csrfToken);
        assert.equal(modal.classList.contains('active'), false);
        assert.deepEqual(ui.refusals, [en.network.rebuildPreview.refused]);
        assert.equal(ui.toasts.length, 1);
        assert.equal(ui.toasts[0][1], 'error');
        assert(ui.toasts[0][0].endsWith(en.network.rebuildPreview.refused));
    });

    test(`classic ${kind} create retains the listener probe, warning and occupied deploy block`, async t => {
        const ui = await graphUI(t, { rebuild: false });
        const { form, port, auto, hintId } = await openCreate(ui, kind);
        assert.deepEqual(ui.checks().map(req => req.url), [portCheckUrl + 'nodeId=' + bridge._id + '&port=10087']);
        assert(port.getAttribute('aria-describedby').includes(hintId));
        assert.match(ui.get(hintId).textContent, /10087.*already in use/i);
        auto.checked = true;
        await form.dispatch('submit');
        assert.deepEqual(ui.writes(), []);
        auto.checked = false;
        await form.dispatch('submit');
        assert.equal(ui.writes()[0]?.body.autoDeploy, false, 'classic draft save remains possible');
    });
}

const inventory = [{ ...portal, name: 'Portal <node>', xrayVersion: '26.3.27' },
    { ...bridge, xrayVersion: 'Xray 26.11.9 (Xray, Penetrates Everything.) abc1234 (go1.25.3 linux/amd64)' }];
const fingerprintConflict = { status: 409, body: { error: { code: 'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED' },
    fingerprintIssue: { dialerId: bridge._id, version: '26.11.9', fingerprint: 'random', allowed: ['chrome', 'firefox', 'safari'] } } };
const listenerConflict = { status: 409, body: { error: { code: 'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED' },
    fingerprintIssue: { endpointId: bridge._id, endpointRole: 'listener', version: '27.0.1', fingerprint: 'random', allowed: ['chrome', 'firefox'] } } };

test('rebuild create blocks incompatible saves in both directions and preserves choice', async t => {
    const ui = await graphUI(t, { inventory });
    const { form, auto, mode } = await openCreate(ui, 'main');
    const picker = form.realityFingerprint;
    const random = picker.options.find(opt => opt.value === 'random');
    const hint = ui.get('linkFingerprintHint');
    assert.equal(picker.value, 'chrome');
    assert.match(hint.textContent, /Listener: Bridge.*26\.11\.9/);
    picker.value = 'random';
    await mode('reverse');
    assert.equal(picker.value, 'random');
    assert.equal(random.disabled, true);
    assert.match(hint.textContent, /Dialer: Bridge.*26\.11\.9.*random.*chrome, firefox, safari/);
    assert.equal(ui.get('linkModalSubmit').disabled, true);
    auto.checked = false;
    await form.dispatch('submit');
    auto.checked = true;
    await form.dispatch('submit');
    assert.deepEqual(ui.writes(), []);
    form.bridgeNodeId.value = '';
    await form.bridgeNodeId.dispatch('change');
    assert.doesNotMatch(hint.textContent, /26\.11\.9/);
    form.bridgeNodeId.value = bridge._id;
    await mode('forward');
    assert.equal(random.disabled, true);
    assert.match(hint.textContent, /Listener: Bridge.*26\.11\.9.*random/);
    auto.checked = false;
    await form.dispatch('submit');
    assert.deepEqual(ui.writes(), []);
    assert.equal(picker.value, 'random');
});

test('rebuild interrelay form disables Safari on a 27.0 listener, but still submits explicit Firefox', async t => {
    const ui = await graphUI(t, { inventory: [{ ...inventory[0], cascadeRole: 'relay' },
        { ...inventory[1], cascadeRole: 'relay', xrayVersion: '27.0.1' }] });
    const { form, auto } = await openCreate(ui, 'main');
    const picker = form.realityFingerprint;
    assert.equal(picker.options.find(opt => opt.value === 'safari').disabled, true);
    picker.value = 'firefox';
    auto.checked = false;
    await form.dispatch('submit');
    assert.equal(ui.writes()[0].body.realityFingerprint, 'firefox');
});

test('rebuild edit retains the visibly incompatible saved choice until the operator replaces it', async t => {
    const ui = await graphUI(t, { inventory, savedLink: { ...link, tunnelSecurity: 'reality', realityFingerprint: 'legacy-value' } });
    ui.tapEdge();
    await ui.clickAction('btnEdit');
    const form = ui.get('addLinkForm');
    assert.equal(form.realityFingerprint.value, 'legacy-value');
    assert.equal(form.realityFingerprint.options.find(opt => opt.value === 'legacy-value').disabled, true);
    assert.match(ui.get('linkFingerprintHint').textContent, /Bridge.*26\.11\.9.*legacy-value.*chrome, firefox, safari/);
    await form.dispatch('submit');
    assert.deepEqual(ui.writes(), []);
    form.realityFingerprint.value = 'safari';
    await form.realityFingerprint.dispatch('change');
    await form.dispatch('submit');
    assert.deepEqual(ui.writes().map(write => [write.method, write.body.realityFingerprint]), [['PUT', 'safari']]);
    await ui.get('btnAddLink').dispatch('click');
    assert.equal(form.realityFingerprint.value, 'chrome');
    assert.ok(!form.realityFingerprint.options.some(opt => opt.value === 'legacy-value'));
});

test('rebuild legacy empty fingerprint stays unset instead of taking the create default', async t => {
    const ui = await graphUI(t, { inventory, savedLink: { ...link, tunnelSecurity: 'reality', realityFingerprint: '' } });
    ui.tapEdge();
    await ui.clickAction('btnEdit');
    const form = ui.get('addLinkForm');
    assert.equal(form.realityFingerprint.value, '');
    assert.equal(form.realityFingerprint.options.find(opt => opt.value === '').textContent, '(no saved preset)');
    await form.dispatch('submit');
    assert.equal(ui.writes()[0].method, 'PUT');
    assert.ok(!Object.hasOwn(ui.writes()[0].body, 'realityFingerprint'));
});

test('rebuild quick form keeps auditing the restricted endpoint after mode changes and swaps', async t => {
    const ui = await graphUI(t, { inventory });
    const { form, auto, mode } = await openCreate(ui, 'quick');
    const hint = ui.get('quickFingerprintHint');
    assert.match(hint.textContent, /Listener: Bridge.*26\.11\.9.*chrome/);
    await ui.get('quickSwapBtn').dispatch('click');
    assert.match(hint.textContent, /Bridge.*26\.11\.9.*chrome, firefox, safari/);
    await mode('reverse');
    assert.match(hint.textContent, /Listener: Bridge.*26\.11\.9/);
    const security = ui.get('quickTunnelSecurity');
    security.value = 'none';
    await security.dispatch('change');
    assert.equal(hint.textContent, '');
    security.value = 'reality';
    await security.dispatch('change');
    auto.checked = false;
    await form.dispatch('submit');
    assert.equal(ui.writes()[0].body.realityFingerprint, 'chrome');
});

test('unknown hint permits submit but authoritative draft refusal does not retry or report a save', async t => {
    const ui = await graphUI(t, { inventory: [portal, { ...bridge, xrayVersion: 'custom build 26.11.9' }],
        responses: { ['POST ' + linksUrl]: fingerprintConflict } });
    const { form, modal, mode } = await openCreate(ui, 'main');
    const hint = ui.get('linkFingerprintHint');
    assert.match(hint.textContent, /Cannot confirm.*before applying/);
    assert.doesNotMatch(hint.textContent, /26\.11\.9/);
    form.realityFingerprint.value = 'random';
    await mode('reverse');
    await form.dispatch('submit');
    assert.equal(ui.writes().length, 1);
    assert.equal(ui.writes()[0].headers['x-csrf-token'], csrfToken);
    assert.equal(modal.classList.contains('active'), true);
    assert.match(ui.toasts.at(-1)[0], /Bridge.*26\.11\.9.*random.*chrome, firefox, safari/);
    assert.doesNotMatch(ui.toasts.at(-1)[0], /was saved/);
    assert.equal(ui.toasts.at(-1)[1], 'error');
});

test('a draft response that confirms a save but refuses Preview cannot trigger a second write', async t => {
    const ui = await graphUI(t, { responses: { ['POST ' + linksUrl]: { status: 409,
        body: { ...fingerprintConflict.body, desiredSaved: true, linkId } } } });
    const { form, modal } = await openCreate(ui, 'main');
    await form.dispatch('submit');
    assert.deepEqual(ui.writes().map(write => write.url), [linksUrl]);
    assert.equal(modal.classList.contains('active'), false);
    assert.match(ui.toasts.at(-1)[0], /The link was saved.*not applied.*Bridge.*26\.11\.9/);
    assert.equal(ui.toasts.at(-1)[1], 'error');
});

test('Preview refusal identifies the authoritative listener and sends no Apply', async t => {
    const ui = await graphUI(t, { inventory, responses: { ['POST ' + previewUrl]: listenerConflict } });
    ui.tapEdge();
    await ui.clickAction('btnDeploy');
    assert.deepEqual(ui.writes().map(write => write.url), [previewUrl]);
    assert.match(ui.refusals[0], /Listener: Bridge.*27\.0\.1.*random.*Allowed: chrome, firefox\./);
    assert.ok(ui.refusals[0].endsWith(en.network.rebuildPreview.refused));
});

test('a fingerprint refusal on Apply after the draft save never reports deployment success', async t => {
    const deployUrl = '/api/cascade/topology/deploy';
    const previewId = 'a'.repeat(64);
    const ui = await graphUI(t, { inventory, responses: { ['POST ' + linksUrl]: { status: 200,
        body: { executionMode: 'rebuild', status: 'awaiting_preview', desiredSaved: true, linkId,
            preview: { allowed: true, previewId, nodes: [] } } }, ['POST ' + deployUrl]: fingerprintConflict } });
    const { form, modal } = await openCreate(ui, 'main');
    await form.dispatch('submit');
    assert.deepEqual(ui.writes().map(write => write.url), [linksUrl, deployUrl]);
    assert.equal(ui.writes()[1].body.expectedPreview, previewId);
    assert.equal(modal.classList.contains('active'), false);
    assert.match(ui.toasts.at(-1)[0], /The link was saved.*not applied.*Bridge.*26\.11\.9.*chrome, firefox, safari/);
    assert.equal(ui.toasts.at(-1)[1], 'error');
});

const kcp = { kcpMtu: 1460, kcpTti: 32, kcpUplinkCapacity: 80, kcpDownlinkCapacity: 300, kcpHeader: 'wireguard' };
for (const view of ['nodes', 'network']) for (const rebuild of [true, false]) {
    const setup = (t, options = {}) => graphUI(t, { view, rebuild, ...options });
    test(`${view}/${rebuild ? 'source mKCP round trip' : 'minified mKCP refusal'}`, async t => {
        const ui = await setup(t, { savedLink: { ...link, ...kcp, tunnelTransport: 'kcp', tunnelSecurity: 'tls' } });
        const { form, auto } = await openCreate(ui, 'main');
        const section = ui.get('kcpSection');
        if (!rebuild) {
            assert.ok(!section);
            assert.ok(!form.tunnelTransport.options.some(opt => opt.value === 'kcp'));
            form.tunnelTransport.value = 'kcp';
            await form.dispatch('submit');
            assert.equal(ui.writes().length, 0);
            assert.deepEqual(ui.toasts.at(-1), [en.network.classicKcpRebuildOnly, 'error']);
            return;
        }
        assert.equal(section.hidden, true);
        assert.equal(section.disabled, true);
        const reality = form.tunnelSecurity.options.find(opt => opt.value === 'reality');
        if (reality) form.tunnelSecurity.value = 'reality';
        form.tunnelTransport.value = 'kcp';
        await form.tunnelTransport.dispatch('change');
        assert.equal(section.hidden, false);
        assert.equal(section.disabled, false);
        if (reality) assert.equal(reality.disabled, true);
        assert.equal(form.tunnelSecurity.value, 'none');
        assert.deepEqual(form.kcpHeader.options.map(opt => opt.value), ['none', 'wechat', 'dtls', 'srtp', 'wireguard']);
        for (const [key, value] of Object.entries(kcp)) form[key].value = String(value);
        auto.checked = false;
        await form.dispatch('submit');
        const [create] = ui.writes();
        assert.equal(create.method, 'POST');
        assert.equal(create.body.tunnelTransport, 'kcp');
        for (const [key, value] of Object.entries(kcp)) assert.equal(create.body[key], value);
        assert.ok(!Object.hasOwn(create.body, 'kcpPassword'));
        assert.equal(section.hidden, true, 'closing the modal restores the TCP default');

        ui.tapEdge();
        await ui.clickAction('btnEdit');
        assert.equal(form.tunnelTransport.value, 'kcp');
        assert.equal(form.tunnelSecurity.value, 'tls');
        assert.equal(form.kcpMtu.value, kcp.kcpMtu);
        assert.equal(form.kcpHeader.value, 'wireguard');
        form.kcpTti.value = '';
        await form.dispatch('submit');
        const edit = ui.writes()[1];
        assert.equal(edit.method, 'PUT');
        assert.ok(!Object.hasOwn(edit.body, 'kcpTti'), 'an empty edit is not a reset');
        assert.equal(edit.body.kcpMtu, kcp.kcpMtu);
        assert.equal(edit.body.kcpHeader, kcp.kcpHeader);

        await openCreate(ui, 'main');
        auto.checked = false;
        await form.dispatch('submit');
        const nonKcp = ui.writes()[2];
        assert.equal(nonKcp.body.tunnelTransport, 'tcp');
        for (const key of Object.keys(kcp)) assert.ok(!Object.hasOwn(nonKcp.body, key));
    });
}

for (const view of ['nodes', 'network']) for (const lang of ['en', 'ru', 'zh-CN']) {
    const locale = require('../src/locales/' + lang + '.json');
    test(`${view}/${lang} version refusal explains the failure and sends no Apply`, async t => {
        const ui = await graphUI(t, { view, locale, responses: { ['POST ' + previewUrl]: {
            status: 409, body: { error: { code: 'REBUILD_XRAY_VERSION_TOO_OLD', message: 'private diagnostic' } },
        } } });
        await ui.window._cascadeDeploy(linkId);
        assert.deepEqual(ui.writes().map(call => call.url), [previewUrl]);
        // This DOM has no showModal. The shared Preview shows a blocking alert.
        assert.equal(ui.refusals.length, 1);
        assert.equal(ui.refusals[0].split('\n')[0], locale.network.rebuildCoreTooOld);
        assert.doesNotMatch(ui.refusals[0], /private diagnostic/);
        assert.ok(ui.html.includes(locale.network.kcpHint));
        assert.ok(ui.html.includes(locale.network.kcpHeaderWechat));
        for (const [key, min, max, def] of [['kcpMtu', 576, 1460, 1350], ['kcpTti', 10, 100, 20],
            ['kcpUplinkCapacity', 1, 1000, 100], ['kcpDownlinkCapacity', 1, 1000, 100]]) {
            assert.match(ui.html, new RegExp(`name="${key}"[^>]*value="${def}" min="${min}" max="${max}" step="1"`));
        }
    });
}
