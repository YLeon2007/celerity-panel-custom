'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const ejs = require('ejs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');

const id = '3'.repeat(24);
const fallbackPath = path.resolve(__dirname, '../../../public/js/network.js');

test('map edits round-trip a numeric IPv6 family and omit an unchanged or absent family', async () => {
    const { editPatch, projectEditFields, editValues } = await import('../../../public/js/network/src/core/edit-fields.js');
    const old = projectEditFields({ _id: id, name: 'Draft' });
    assert.equal(editValues(old).ipVersion, 4);
    assert.deepEqual(editPatch(old, { name: 'Rename', ipVersion: 4 }), { name: 'Rename' });
    assert.deepEqual(editPatch(old, { ipVersion: 6 }), { ipVersion: 6 });
    const v6 = projectEditFields({ _id: id, name: 'Draft', ipVersion: 6 });
    assert.equal(editValues(v6).ipVersion, 6);
    assert.deepEqual(editPatch(v6, { name: 'Rename', ipVersion: 6 }), { name: 'Rename' });
    assert.deepEqual(editPatch(v6, { ipVersion: 4 }), { ipVersion: 4 });
    assert.throws(() => projectEditFields({ name: 'Draft', ipVersion: 5 }));
    assert.throws(() => editPatch(v6, { tunnelTransport: 'kcp' }), { key: 'ipVersionKcpOnlyV4' });
});

test('the rendered fallback map exposes the family control only in Rebuild', async () => {
    const file = path.resolve(__dirname, '../../../views/network.ejs');
    const render = c3Rebuild => ejs.renderFile(file, { c3Rebuild, csrfToken: '', t: key => key, nodesCount: 0, linksCount: 0 });
    const selector = /<select[^>]+name="ipVersion"[\s\S]+?<option value="4">IPv4<\/option>[\s\S]+?<option value="6">IPv6<\/option>/;
    const rebuild = await render(true);
    assert.ok(selector.test(rebuild), 'Rebuild has an IPv4/IPv6 select');
    assert.match(rebuild, /name="dualStack"/);
    assert.match(rebuild, /name="returnDelaySec"/);
    const digest = createHash('sha256').update(readFileSync(fallbackPath)).digest('hex').slice(0, 16);
    const url = `/js/network.js?v=${digest}`;
    assert.ok(rebuild.includes(url));
    const nodesView = readFileSync(path.resolve(__dirname, '../../../views/nodes.ejs'), 'utf8');
    assert.ok(nodesView.includes(`window._c3Rebuild ? '${url}' : '/js/network.min.js?`));
    const classic = await render(false);
    assert.ok(!/name="(?:ipVersion|dualStack|returnDelaySec)"/.test(classic), 'Classic has no family fields');
    assert.ok(classic.includes('/js/network.min.js?'));
});

async function submitFallbackEdit(saved, edit) {
    const portalNode = '1'.repeat(24), bridgeNode = '2'.repeat(24);
    const endpoint = `/api/cascade/links/${id}`;
    const origin = 'https://panel.example.test';
    const source = readFileSync(fallbackPath, 'utf8');
    const boot = '    // ==================== START ====================';
    assert.ok(source.includes(boot));

    const control = (name = '', type = 'text') => ({
        name, type, checked: false, value: '', dataset: {}, style: {}, options: [],
        setAttribute(key, value) { if (key === 'data-has-ipv6') this.dataset.hasIpv6 = value; },
        appendChild(option) { this.options.push(option); },
        get selectedOptions() { return this.options.filter(option => option.value === this.value); },
    });
    const form = Object.fromEntries([
        'name', 'linkId', 'mode', 'portalNodeId', 'bridgeNodeId', 'tunnelPort', 'tunnelProtocol', 'tunnelTransport',
        'tunnelSecurity', 'ipVersion', 'returnDelaySec', 'tunnelDomain', 'realityDest', 'realitySni', 'realityShortIds',
        'realityPrivateKey', 'realityPublicKey', 'realityFingerprint', 'muxConcurrency', 'priority',
    ].map(name => [name, control(name)]));
    for (const name of ['autoDeploy', 'muxEnabled', 'tunnelEncryption', 'dualStack']) form[name] = control(name, 'checkbox');
    Object.assign(form.ipVersion.dataset, { noPortal: 'missing portal IPv6', kcp: 'mKCP needs IPv4' });
    form.tunnelSecurity.options = [{ value: 'none' }, { value: 'tls' }, { value: 'reality' }];
    form.realityFingerprint.options = [{ value: '' }, { value: 'chrome' }, { value: 'firefox' }];
    const btn = {};
    const active = new Set();
    const elements = {
        addLinkForm: form, selectPortal: form.portalNodeId, selectBridge: form.bridgeNodeId,
        linkIdInput: form.linkId, modeHint: {}, linkModalSubmit: btn,
        addLinkModal: { classList: { add: key => active.add(key), remove: key => active.delete(key), contains: key => active.has(key) } },
        geoRoutingEnabled: control('', 'checkbox'), geoRoutingDomains: control(), geoRoutingGeoip: control(),
    };
    const controls = [...Object.values(form), elements.geoRoutingEnabled, elements.geoRoutingDomains, elements.geoRoutingGeoip];
    Object.assign(form, {
        querySelector: selector => selector === '[type="submit"]' ? btn : null,
        querySelectorAll: selector => selector === 'input, select, textarea' ? controls : [],
        reset() {},
    });
    const document = {
        readyState: 'loading', addEventListener() {}, createElement: () => control(),
        getElementById: key => elements[key] ?? null,
        querySelector: selector => selector === '#addLinkForm [name="realityFingerprint"]' ? form.realityFingerprint : null,
    };
    const requests = [];
    let reloads = 0, errors = 0;
    const window = { _c3Rebuild: true, _networkCsrfToken: 'c'.repeat(43), location: { origin },
        showToast(_message, type) { if (type === 'error') ++errors; },
        reload: async () => { ++reloads; } };
    const fetch = async (target, options) => {
        const url = new URL(target, origin);
        const json = body => ({ url: url.href, ok: true, status: 200, json: async () => body });
        if (options?.method === 'PUT') {
            requests.push({ url: url.href, method: options.method, csrf: options.headers['x-csrf-token'], body: JSON.parse(options.body) });
            return json({ executionMode: 'rebuild', desiredSaved: true, linkId: id, status: 'saved' });
        }
        if (target === '/api/nodes') return json([
            { _id: portalNode, name: 'Portal', ipv6: '2001:db8::1' }, { _id: bridgeNode, name: 'Relay', ipv6: '2001:db8::2' },
        ]);
        if (target === '/api/cascade/links') return json({ topologyRevision: 7, deployedRevision: 7, links: [] });
        if (target === endpoint) return json({
            name: 'Pinned reverse link', portalNode, bridgeNode, mode: 'reverse', tunnelSecurity: 'reality',
            realityFingerprint: '', realitySni: ['front.example.test'], realityShortIds: ['aaaa'], ...saved,
        });
        throw new Error('Unexpected fixture request');
    };
    // Evaluate the shipped script and open/submit its real modal. Replace only graph reload and expose handlers before boot.
    runInNewContext(source.replace(boot, `    window.openEdit = openEditLinkModal;
    window.submit = onAddLinkSubmit;
    loadTopology = window.reload;
${boot}`), { window, document, fetch, URL, clearTimeout, cytoscape() {} });
    await window.openEdit(id);
    assert.ok(active.has('active'));
    edit(form, elements);
    await window.submit({ target: form, preventDefault() {} });

    assert.equal(requests.length, 1);
    const [request] = requests;
    assert.equal(request.method, 'PUT');
    assert.equal(request.url, origin + endpoint);
    assert.ok(request.csrf === window._networkCsrfToken, 'PUT retained the panel CSRF header');
    assert.equal(errors, 0, 'the editor accepted the save response');
    assert.equal(reloads, 1);
    return request.body;
}

test('fallback Rebuild editor sends only the changed family of a reverse REALITY link', async () => {
    const v6 = await submitFallbackEdit({}, form => { form.ipVersion.value = '6'; });
    assert.deepEqual(Object.keys(v6), ['ipVersion']);
    assert.equal(v6.ipVersion, 6);
    const v4 = await submitFallbackEdit({ ipVersion: 6, realityFingerprint: 'chrome',
        realityPrivateKey: 'synthetic-saved-private', realityPublicKey: 'synthetic-saved-public' },
    form => { form.ipVersion.value = '4'; });
    assert.deepEqual(Object.keys(v4), ['ipVersion']);
    assert.equal(v4.ipVersion, 4);
});

test('fallback dialog enables, retimes and disables dual mode without unrelated PUT fields', async () => {
    assert.deepEqual(await submitFallbackEdit({ ipVersion: 6 }, form => {
        form.dualStack.checked = true;
        form.returnDelaySec.value = '18';
    }), { dualStack: true, returnDelaySec: 18 });
    assert.deepEqual(await submitFallbackEdit({ dualStack: true, returnDelaySec: 10 }, form => {
        assert.equal(form.dualStack.checked, true);
        assert.equal(form.returnDelaySec.value, '10');
        form.returnDelaySec.value = '30';
    }), { returnDelaySec: 30 });
    assert.deepEqual(await submitFallbackEdit({ dualStack: true, returnDelaySec: 18 }, form => {
        form.dualStack.checked = false;
        form.ipVersion.value = '6';
    }), { ipVersion: 6, dualStack: false });
});

test('fallback Rebuild family PUT preserves rename and explicit Save & Deploy intent', async () => {
    const body = await submitFallbackEdit({ ipVersion: 4 }, form => {
        form.ipVersion.value = '6';
        form.name.value = 'New name';
        form.autoDeploy.checked = true;
    });
    assert.deepEqual(Object.keys(body).sort(), ['autoDeploy', 'ipVersion', 'name']);
    assert.equal(body.ipVersion, 6);
    assert.equal(body.name, 'New name');
    assert.equal(body.autoDeploy, true);
});

test('fallback Rebuild family change keeps explicit REALITY, priority and geo edits in the PUT', async () => {
    const editCases = [
        ['realityPrivateKey', {}, form => { form.realityPrivateKey.value = 'synthetic-private-edit'; }, 'synthetic-private-edit'],
        ['realityPublicKey', {}, form => { form.realityPublicKey.value = 'synthetic-public-edit'; }, 'synthetic-public-edit'],
        ['realityPrivateKey', { realityPrivateKey: 'synthetic-saved-key' }, form => { form.realityPrivateKey.value = ''; }, ''],
        ['realityFingerprint', {}, form => { form.realityFingerprint.value = 'firefox'; }, 'firefox'],
        ['priority', {}, form => { form.priority.value = '20'; }, 20],
    ];
    for (const [field, saved, change, expected] of editCases) {
        const body = await submitFallbackEdit(saved, form => {
            form.ipVersion.value = '6';
            change(form);
        });
        assert.equal(body.ipVersion, 6);
        assert.ok(body[field] === expected, `PUT retained explicit ${field} edit`);
    }
    const geo = await submitFallbackEdit({ geoRouting: { enabled: true, domains: ['test'] } }, (form, elements) => {
        form.ipVersion.value = '6';
        elements.geoRoutingEnabled.checked = false;
    });
    assert.equal(geo.ipVersion, 6);
    assert.equal(geo.geoRouting?.enabled, false);
});

test('fallback Rebuild editor keeps the ordinary PUT when the family is unchanged', async () => {
    const body = await submitFallbackEdit({ ipVersion: 6 }, form => { form.name.value = 'New name'; });
    assert.ok(!Object.hasOwn(body, 'ipVersion'));
    assert.equal(body.name, 'New name');
    assert.equal(body.mode, 'reverse');
    assert.ok(!Object.hasOwn(body, 'autoDeploy'));
});

for (const dual of [false, true]) test(dual
    ? 'map create form admits only the selected valid path mode (true)'
    : 'map form blocks the wrong listener and mKCP before submitting IPv6', async () => {
    class Element {
        constructor(tag) {
            this.tag = tag;
            this.children = [];
            this.handlers = {};
            this.dataset = {};
            this.style = {};
            this.classList = { toggle() {} };
            this.isConnected = true;
            this.textContent = '';
        }
        setAttribute(k, v) {
            if (k === 'data-mode') this.dataset.mode = v;
            else this[k] = v;
        }
        get value() { return this._value ?? (this.tag === 'select' ? this.children[0]?.value ?? '' : ''); }
        set value(value) { this._value = String(value); }
        get valueAsNumber() { return Number(this.value); }
        appendChild(el) { el.parentNode = this; this.children.push(el); }
        append(...els) { els.forEach(el => this.appendChild(el)); }
        replaceChildren(...els) { this.children = []; this.append(...els.filter(el => el instanceof Element)); }
        addEventListener(name, fn) { this.handlers[name] = fn; }
        remove() { this.isConnected = false; }
        *walk() { yield this; for (const el of this.children) yield* el.walk(); }
    }
    const { renderCreateForm } = await import('../../../public/js/network/src/ui/create-form.js');
    const source = '1'.repeat(24), target = '2'.repeat(24);
    const store = { on: () => () => {}, index: { links: new Map(), nodes: new Map([
        [source, { id: source, label: 'Portal', type: 'xray', cascadeRole: 'portal', hasIpv6: false }],
        [target, { id: target, label: 'Bridge', type: 'xray', cascadeRole: 'bridge', hasIpv6: true }],
    ]) } };
    const previous = { Node: global.Node, document: global.document, window: global.window };
    const make = tag => new Element(tag);
    Object.assign(global, { Node: Element, document: { createElement: make, createTextNode: text => Object.assign(make('#text'), { textContent: text }),
        getElementById: () => null }, window: {} });
    try {
        const body = make('div');
        const calls = [];
        const dispose = renderCreateForm(body, { source, target, store, actions: { createAndDeploy: async data => {
            calls.push(data);
            return { status: 'saved', linkId: id };
        } } });
        const find = predicate => [...body.walk()].find(predicate);
        const form = find(el => el.tag === 'form');
        const family = find(el => el.name === 'ipVersion');
        const transport = find(el => el.name === 'tunnelTransport');
        const change = el => form.handlers.change({ target: el });
        const submit = () => form.handlers.submit({ preventDefault() {} });
        const shown = key => Boolean(find(el => el.textContent === key && !el.hidden));
        assert.equal(family.value, '4');
        family.value = '6';
        change(family);
        await submit();
        assert.ok(shown('ipVersionNoPortalIpv6'));
        assert.equal(calls.length, 0);
        find(el => el.dataset.mode === 'forward').handlers.click();
        assert.ok(!shown('ipVersionNoPortalIpv6'));
        transport.value = 'kcp';
        change(transport);
        await submit();
        assert.ok(shown('ipVersionKcpOnlyV4'));
        assert.equal(calls.length, 0);
        assert.equal(family.value, '6');
        transport.value = 'tcp';
        change(transport);
        if (dual) {
            const toggle = find(el => el.name === 'dualStack');
            const delay = find(el => el.name === 'returnDelaySec');
            toggle.checked = true;
            change(toggle);
            assert.ok(family.disabled);
            await submit();
            assert.ok(shown('pathGroup.needBoth'));
            assert.equal(calls.length, 0);
            store.index.nodes.get(source).hasIpv6 = true;
            delay.value = '301';
            change(delay);
            await submit();
            assert.ok(shown('pathGroup.badDelay'));
            assert.equal(calls.length, 0);
            delay.value = '24';
            change(delay);
        }
        await submit();
        assert.equal(calls.length, 1);
        assert.deepEqual([calls[0].mode, calls[0].ipVersion, calls[0].autoApply], ['forward', 6, undefined]);
        assert.deepEqual([calls[0].dualStack, calls[0].returnDelaySec], dual ? [true, 24] : [undefined, undefined]);
        dispose();
    } finally {
        for (const [key, value] of Object.entries(previous)) {
            if (value === undefined) delete global[key];
            else global[key] = value;
        }
    }
});
