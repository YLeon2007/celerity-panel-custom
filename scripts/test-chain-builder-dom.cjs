const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { once } = require('node:events');
const { request: httpRequest } = require('node:http');
const { pathToFileURL } = require('node:url');
const { createHash, randomUUID, webcrypto } = require('node:crypto');
const { setImmediate: tick } = require('node:timers/promises');

const id = n => n.toString(16).padStart(24, '0');
const [P, R, S, G, H, RES, A, B] = [1, 2, 3, 4, 5, 6, 10, 11].map(id);
const batchId = '5b578adf-d853-42d1-bac3-2c717efddbc0';
const strings = require('../src/locales/en.json');
const words = strings.network.map.chainBuilder;
const i18nEl = { textContent: JSON.stringify(strings.network) };
const proposalBody = { intent: 'reserve-add-observation', linkId: A, reserveNodeId: RES };
const readyReserve = { allowed: true, reserveNodeId: RES };

const inventory = () => new Map([[P, 'portal'], [R, 'relay'], [S, 'relay'], [G, 'bridge'], [H, 'bridge'], [RES, 'relay']]
    .map(([id, cascadeRole]) => [id, { id, type: 'xray', label: `${cascadeRole}-${id.slice(-1)}`, cascadeRole }]));

class Element {
    constructor(tag = 'div') {
        this.tagName = tag;
        this.attributes = new Map();
        this.listeners = new Map();
        this.children = [];
        this.dataset = {};
        this.value = '';
        this.isConnected = true;
    }
    setAttribute(key, value) { this.attributes.set(key, value); this[key] = key !== 'value' && value === '' ? true : value; }
    getAttribute(key) { return this.attributes.get(key); }
    removeAttribute(key) { this.attributes.delete(key); }
    addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, new Set()); this.listeners.get(type).add(fn); }
    removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
    async fire(type, event = { target: this, preventDefault() {} }) {
        await Promise.all([...this.listeners.get(type) || [], this[`on${type}`]].filter(Boolean).map(fn => fn(event)));
        if (event.bubbles) await this.parent?.fire(type, event);
    }
    showModal() { this.open = true; }
    close() { this.open = false; void this.fire('close'); }
    focus() { /* Not a native focus test. */ }
    get valueAsNumber() { return this.value ? Number(this.value) : NaN; }
    get options() { return this.children; }
    get textContent() { return this.text ?? this.children.map(child => child.textContent).join(''); }
    set textContent(value) { this.text = value; this.children = []; }
    appendChild(child) {
        if (this.tagName === 'select' && !this.children.length) this.value = child.value;
        this.children.push(child);
        child.parent = this;
    }
    append(...children) { children.forEach(child => this.appendChild(child)); }
    replaceChildren(...children) { this.children = []; this.append(...children); }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(child => child !== this); }
    find(match) { return match(this) ? this : this.children.map(child => child.find(match)).find(Boolean); }
    querySelector() { return this.find(el => el.tagName === 'button' && !el.disabled); }
}

function restoreGlobals(t) {
    const previous = { window: global.window, Node: global.Node, document: global.document, fetch: global.fetch };
    t.after(() => Object.assign(global, previous));
}

test('shipped wizard binds a simple fork reserve and requires explicit clearing when the mode changes', async t => {
    const dist = join(__dirname, '../public/js/network/dist');
    const chunk = readFileSync(join(dist, 'index.js'), 'utf8').match(/import\("(\.\/chunks\/chain-builder-[A-Z0-9]+\.js)"\)/)?.[1];
    assert.ok(chunk, 'shipped entry lazy-loads the chain builder');
    const { openChainBuilder } = await import(pathToFileURL(join(dist, chunk)));
    const { createRebuildClient } = await import('../public/js/network/src/core/api.js');
    restoreGlobals(t);
    global.Node = Element;
    const origin = 'https://panel.invalid', csrf = 'A'.repeat(43);
    global.window = { crypto: webcrypto, location: { origin }, _networkCsrfToken: csrf };
    const root = new Element();
    global.document = { createElement: tag => new Element(tag), createTextNode(text) { const node = new Element('#text'); node.textContent = text; return node; },
        getElementById: key => key === 'networkI18n' ? i18nEl : null };
    const sent = [];
    global.fetch = async (url, options) => {
        sent.push([url, options.method, options.headers['x-csrf-token'], options.headers['Content-Type'], options.body]);
        return { url, status: 201, ok: true, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({}) };
    };
    const client = createRebuildClient();
    openChainBuilder({ root, reserveEnabled: true, opener: new Element('button'), store: { index: { nodes: inventory(), links: new Map() } },
        actions: { async createChainAndDeploy(body) { await client.saveChainDraft(body); return { status: 'retained' }; } } });
    const name = key => root.find(el => el.name === key);
    const label = key => root.find(el => el.tagName === 'button' && el.textContent === key);
    const aria = key => root.find(el => el.getAttribute('aria-label') === key);
    const form = root.find(el => el.tagName === 'form');
    const change = async (key, value) => { name(key).value = value; await name(key).fire('change'); };
    const add = async (key, value, role) => {
        await change(key, value);
        await aria(words.addRole.replace('{role}', role)).fire('click');
    };
    await change('portalId', P);
    await add('relays', R, words.relays);
    await add('gateways', G, words.gateways);
    await change('reserveRelayId', RES);
    await add('gateways', H, words.gateways);
    assert.equal(name('reserveRelayId').disabled, true);
    assert.equal(name('reserveRelayId').value, RES);
    const hint = root.find(el => el.id === name('reserveRelayId').getAttribute('aria-describedby'));
    assert.ok(hint, 'the hint is associated with the reserve selector');
    assert.equal(hint.textContent, words.reserveModeChanged ?? 'map.chainBuilder.reserveModeChanged');
    await form.fire('submit');
    assert.equal(sent.length, 0);
    const warning = root.find(el => el.className === 'nm-alert warn' && el.getAttribute('role') === 'status');
    assert.ok(warning, 'the general warning is distinct from per-hop live status');
    assert.equal(warning.textContent, hint.textContent);
    await label(words.clearReserve).fire('click');
    assert.equal(name('reserveRelayId').disabled, true);
    assert.equal(hint.textContent, words.forkReserveUnsupported ?? 'map.chainBuilder.forkReserveUnsupported');
    await form.fire('submit');
    assert.ok(root.textContent.includes(words.geoRequired));
    name('domains').value = 'domain:one.test, geosite:two';
    await name('domains').fire('input');
    assert.equal(name('reserveRelayId').disabled, false);
    assert.equal(hint.textContent, words.forkReserveHint ?? 'map.chainBuilder.forkReserveHint');
    await change('reserveRelayId', RES);
    await aria(words.up.replace('{name}', 'bridge-5')).fire('click');
    assert.equal(name('reserveRelayId').disabled, true);
    await form.fire('submit');
    assert.equal(sent.length, 0);
    const all = (node, key) => [...(node.name === key ? [node] : []), ...node.children.flatMap(child => all(child, key))];
    const controls = all(form, 'domains');
    assert.equal(controls.length, 2);
    for (const [index, control] of controls.entries()) { control.value = index ? 'domain:geo.test' : ''; await control.fire('input'); }
    assert.equal(name('reserveRelayId').disabled, false);
    await form.fire('submit');
    await form.fire('submit');
    assert.equal(sent.length, 1);
    const [url, method, token, contentType, json] = sent[0];
    assert.deepEqual([url, method, token, contentType], [`${origin}/api/cascade/rebuild/chain-drafts`, 'POST', csrf, 'application/json']);
    const body = JSON.parse(json);
    assert.match(body.batchId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
    const stock = { mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality' };
    assert.deepEqual(body, { batchId: body.batchId, portalId: P, relayIds: [R], gatewayIds: [H, G], reserveRelayId: RES,
        links: [{ ...stock, portalNodeId: P, bridgeNodeId: R, tunnelPort: 10086 },
            { ...stock, portalNodeId: R, bridgeNodeId: H, tunnelPort: 10086 },
            { ...stock, portalNodeId: R, bridgeNodeId: G, tunnelPort: 10087,
                geoRouting: { enabled: true, domains: ['domain:geo.test'], geoip: [] } }] });
});

test('per-hop controls keep their pair on reorder and serialize a mixed draft on the stock POST wire', async t => {
    const { openChainBuilder } = await import('../public/js/network/src/ui/chain-builder.js');
    const { createRebuildClient } = await import('../public/js/network/src/core/api.js');
    const express = require('express');
    const { issuePanelCsrfToken, requirePanelCsrf } = require('../src/routes/panel/csrf');
    restoreGlobals(t);
    global.Node = Element;
    const session = { authenticated: true };
    const token = issuePanelCsrfToken({ session });
    const origin = 'http://panel.invalid';
    const endpoint = '/api/cascade/rebuild/chain-drafts';
    global.window = { crypto: webcrypto, _networkCsrfToken: token, location: { origin } };
    const root = new Element();
    global.document = { createElement: tag => new Element(tag), createTextNode(text) { const node = new Element('#text'); node.textContent = text; return node; },
        getElementById: key => key === 'networkI18n' ? i18nEl : null };
    const sent = [];
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => { req.session = session; next(); });
    // Modeled save receipt, real HTTP body and CSRF middleware, no persistence.
    app.post(endpoint, requirePanelCsrf, (req, res) => {
        sent.push({ url: `${req.protocol}://${req.get('host')}${req.originalUrl}`, method: req.method,
            csrf: req.get('x-csrf-token'), type: req.get('content-type'), body: req.body });
        res.json({});
    });
    const scratch = mkdtempSync(join(tmpdir(), 'chain-wire-'));
    const socketPath = join(scratch, 's');
    const listener = app.listen(socketPath);
    t.after(async () => {
        await new Promise(resolve => listener.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    });
    await once(listener, 'listening');
    global.fetch = (url, options) => new Promise((resolve, reject) => {
        const address = new URL(url);
        const req = httpRequest({ socketPath, agent: false, path: address.pathname + address.search, method: options.method,
            headers: { ...options.headers, Host: address.host, Origin: origin }, signal: options.signal }, res => {
            res.setEncoding('utf8');
            let payload = '';
            res.on('data', chunk => { payload += chunk; });
            res.on('error', reject);
            res.on('end', () => resolve({ url, status: res.statusCode, ok: res.statusCode >= 200 && res.statusCode < 300,
                headers: new Headers(res.headers), json: async () => JSON.parse(payload) }));
        });
        req.on('error', reject);
        req.end(options.body);
    });
    const nodes = inventory();
    nodes.get(R).port = 10087;
    const links = new Map([
        ['a', { source: R, target: S, mode: 'reverse', tunnelPort: 10086 }],
        ['b', { source: S, target: R, mode: 'reverse', tunnelPort: 10088 }],
    ]);
    const client = createRebuildClient();
    openChainBuilder({ root, reserveEnabled: true, opener: new Element('button'), store: { index: { nodes, links } },
        actions: { async createChainAndDeploy(body) { await client.saveChainDraft(body); return { status: 'retained' }; } } });
    const control = (key, owner = root) => owner.find(el => el.name === key);
    const aria = label => root.find(el => el.getAttribute('aria-label') === label);
    const click = label => aria(label).fire('click');
    const on = (el, type) => el.fire(type, { target: el, bubbles: true, preventDefault() {} });
    const set = async (key, value, owner, type = 'change') => {
        const el = control(key, owner);
        assert.ok(el, `missing ${key}`);
        if (typeof value === 'boolean') el.checked = value;
        else el.value = String(value);
        await on(el, type);
    };
    const add = async (key, value) => { await set(key, value); await click(words.addRole.replace('{role}', words[key])); };
    const form = root.find(el => el.tagName === 'form');
    const hops = () => root.find(el => el.getAttribute('data-chain-rows') === '').children;
    await set('portalId', P);
    await add('relays', R);
    await add('gateways', G);
    const [ingress, exit] = hops();
    for (const row of [ingress, exit]) {
        for (const [key, value] of Object.entries({ mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp',
            tunnelSecurity: 'reality', ipVersion: '4', priority: '100', returnDelaySec: '10' })) {
            assert.equal(control(key, row)?.value, value, key);
        }
        assert.ok(!control('dualStack', row).checked);
    }
    assert.deepEqual([ingress, exit].map(row => control('tunnelPort', row).value), ['10086', '10088']);
    await set('reserveRelayId', RES);
    await set('mode', 'forward', exit);
    assert.equal(control('reserveRelayId').disabled, true, 'even the last hop controls reserve eligibility');
    assert.equal(control('reserveRelayId').value, RES);
    await form.fire('submit');
    assert.equal(sent.length, 0);
    await set('mode', 'reverse', exit);
    assert.equal(control('reserveRelayId').disabled, false);
    await root.find(el => el.getAttribute('data-chain-clear-reserve') === '').fire('click');
    await set('mode', 'forward', ingress);
    assert.deepEqual(hops().map(row => control('tunnelPort', row).value), ['10088', '10089']);
    assert.ok(ingress.textContent.includes(strings.network.map.listensOn.replace('{name}', 'relay-2')));
    await set('tunnelSecurity', 'tls', ingress);
    await set('tunnelProtocol', 'vmess', ingress);
    await set('tlsServerName', 'test.example', ingress);
    await set('ipVersion', 6, ingress);
    await set('tunnelPort', 10086, ingress, 'input');
    await form.fire('submit');
    assert.equal(sent.length, 0);
    assert.ok(ingress.textContent.includes(words.portConflict));
    await set('tunnelPort', 11000, ingress, 'input');
    await add('gateways', H);
    const alternative = hops()[2];
    await set('mode', 'forward', alternative);
    await set('tunnelTransport', 'kcp', alternative);
    await set('dualStack', true, alternative);
    await form.fire('submit');
    assert.equal(sent.length, 0);
    assert.ok(ingress.textContent.includes(words.ipv6Required));
    assert.ok(alternative.textContent.includes(words.kcpOnlyV4));
    nodes.get(H).hasIpv6 = true;
    await set('tunnelTransport', 'grpc', alternative);
    await form.fire('submit');
    assert.equal(sent.length, 0);
    assert.ok(alternative.textContent.includes(words.ipv6Required), 'dual stack requires IPv6 on the dialer as well');
    nodes.get(R).hasIpv6 = true;
    await set('returnDelaySec', 25, alternative);
    await set('priority', 90, alternative);
    await set('tunnelPort', 11001, alternative, 'input');
    const details = alternative.find(el => el.tagName === 'details');
    assert.equal(details.open, true, 'invalid hop settings expand');
    await set('domains', 'geosite:follow-gateway', alternative, 'input');
    await add('relays', S);
    assert.equal(hops()[0], ingress, 'a surviving endpoint pair keeps its controls');
    assert.equal(control('mode', hops()[3]).value, 'reverse', 'a changed endpoint pair starts with Add Link defaults');
    assert.equal(control('domains', hops()[3]).value, 'geosite:follow-gateway', 'Geo belongs to the gateway, not its upstream relay');
    await click(words.removeNode.replace('{name}', 'relay-3'));
    await click(words.up.replace('{name}', 'bridge-5'));
    for (const [i, row] of [ingress, alternative, exit].entries()) assert.equal(hops()[i], row);
    assert.equal(control('domains', alternative).value, 'geosite:follow-gateway');
    await set('domains', '', alternative, 'input');
    await set('geoip', 'de', exit, 'input');
    await set('tunnelPort', 11000, exit, 'input');
    await form.fire('submit');
    assert.equal(sent.length, 0);
    assert.ok(ingress.textContent.includes(words.samePort));
    assert.ok(exit.textContent.includes(words.samePort));
    await set('tunnelPort', 10088, exit, 'input');
    await form.fire('submit');
    await form.fire('submit');
    assert.equal(sent.length, 1);
    const [request] = sent;
    assert.match(request.body.batchId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
    assert.deepEqual(request, { url: `${origin}${endpoint}`, method: 'POST', csrf: token,
        type: 'application/json', body: { batchId: request.body.batchId, portalId: P, relayIds: [R], gatewayIds: [H, G], links: [
            { portalNodeId: P, bridgeNodeId: R, tunnelPort: 11000, mode: 'forward', tunnelProtocol: 'vmess', tunnelTransport: 'tcp',
                tunnelSecurity: 'tls', tlsServerName: 'test.example', ipVersion: 6 },
            { portalNodeId: R, bridgeNodeId: H, tunnelPort: 11001, mode: 'forward', tunnelProtocol: 'vless', tunnelTransport: 'grpc',
                tunnelSecurity: 'none', dualStack: true, returnDelaySec: 25, priority: 90 },
            { portalNodeId: R, bridgeNodeId: G, tunnelPort: 10088, mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp',
                tunnelSecurity: 'reality', geoRouting: { enabled: true, domains: [], geoip: ['de'] } },
        ] } });
});

async function suggestionFixture(t, { reserveEnabled = false } = {}) {
    const { openChainBuilder } = await import('../public/js/network/src/ui/chain-builder.js');
    restoreGlobals(t);
    global.Node = Element;
    global.window = { crypto: webcrypto };
    const root = new Element();
    global.document = { createElement: tag => new Element(tag), createTextNode(text) { const node = new Element('#text'); node.textContent = text; return node; },
        getElementById: key => key === 'networkI18n' ? i18nEl : null };
    const nodes = inventory(), index = { nodes, links: new Map() }, sent = [];
    const open = () => openChainBuilder({ root, store: { index }, reserveEnabled, opener: new Element('button'),
        actions: { async createChainAndDeploy(body) { sent.push(body); return { status: 'inputRefused', reason: 'portConflict' }; } } });
    open();
    const control = (name, scope = root) => scope.find(el => el.name === name);
    const click = label => root.find(el => el.getAttribute('aria-label') === label).fire('click');
    const set = async (name, value, scope, type = 'change') => {
        const el = control(name, scope);
        assert.ok(el, `Missing control ${name}`);
        if (typeof value === 'boolean') el.checked = value; else el.value = String(value);
        await el.fire(type, { target: el, bubbles: true, preventDefault() {} });
    };
    const add = async (key, value) => { await set(key, value); await click(words.addRole.replace('{role}', words[key])); };
    const rows = () => root.find(el => el.getAttribute('data-chain-rows') === '').children;
    const port = row => control('tunnelPort', row).value;
    const read = (row, key) => row.find(el => el.getAttribute(`data-chain-${key}`) === '')?.textContent;
    const submit = () => root.find(el => el.tagName === 'form').fire('submit');
    return { root, open, nodes, control, set, click, add, rows, port, read, submit, sent };
}

async function livePortFixture(t) {
    const ui = await suggestionFixture(t);
    // Capture the token when the workflow opens, just like the mounted map.
    ui.root.find(el => el.tagName === 'dialog').close();
    const origin = 'https://panel.fixture.invalid', token = 'a'.repeat(43);
    Object.assign(window, { location: { origin }, _networkCsrfToken: token });
    const calls = [];
    global.fetch = (url, options) => new Promise((resolve, reject) => {
        const body = JSON.parse(options.body);
        const forward = body.mode === 'forward';
        const receipt = body.candidates ? { listenerId: forward ? body.targetId : body.sourceId, protocol: body.tunnelTransport === 'kcp' ? 'udp' : 'tcp',
            tunnelPort: body.tunnelPort, state: 'occupied', suggestedPort: body.candidates[0] } : {};
        calls.push({ url, options, body, reject, reply(overrides = {}) {
            resolve({ url, ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }),
                json: async () => ({ ...receipt, ...overrides }) });
        } });
        // Deliberately ignore signal: the controller must also check identity.
    });
    const choose = async () => { await ui.set('portalId', P); await ui.add('gateways', G); return ui.rows()[0]; };
    ui.open();
    return { ...ui, origin, token, calls, choose, row: await choose(),
        pick: (row, key) => row.find(el => el.getAttribute(`data-chain-${key}`) === '') };
}

const portCopy = (key, port) => (words[key] ?? `map.chainBuilder.${key}`).replace('{port}', port);

test('wizard IPv6 checks are manual, selection-bound and never edit the tunnel settings', async t => {
    const ui = await livePortFixture(t);
    const { row } = ui;
    const check = ui.pick(row, 'ipv6-check');
    assert.ok(check?.hidden);
    assert.equal(check.textContent, words.ipv6CheckAction);
    assert.deepEqual(ui.calls, []);
    await ui.set('ipVersion', '6', row);
    assert.equal(check.hidden, false);
    assert.deepEqual(ui.calls, []);
    const port = ui.port(row);
    const first = check.fire('click');
    await check.fire('click');
    const [call] = ui.calls;
    assert.equal(ui.calls.length, 1);
    assert.equal(call.url, `${ui.origin}/api/cascade/rebuild/chain-ipv6/check`);
    assert.deepEqual(call.body, { sourceId: P, targetId: G, mode: 'reverse' });
    assert.equal(call.options.headers['x-csrf-token'], ui.token);
    assert.equal(ui.read(row, 'ipv6-live'), words.ipv6CheckPending);
    await ui.set('mode', 'forward', row);
    call.reply({ ...call.body, state: 'address-reachable' });
    await first;
    assert.ok(call.options.signal.aborted);
    assert.equal(ui.read(row, 'ipv6-live'), '');
    for (const [state, peer, copy] of [['address-reachable', P, 'ipv6CheckUnknown'],
        ['not-checked', G, 'ipv6CheckUnknown'], ['address-reachable', G, 'ipv6CheckReachable']]) {
        const pending = check.fire('click');
        const next = ui.calls.at(-1);
        assert.deepEqual(next.body, { sourceId: P, targetId: G, mode: 'forward' });
        next.reply({ ...next.body, targetId: peer, state });
        await pending;
        assert.equal(ui.read(row, 'ipv6-live'), words[copy]);
    }
    assert.equal(ui.port(row), port);
    assert.equal(ui.control('ipVersion', row).value, '6');
    assert.deepEqual(ui.sent, []);
    const closing = check.fire('click');
    const late = ui.calls.at(-1);
    ui.root.find(el => el.tagName === 'dialog').close();
    late.reply({ ...late.body, state: 'address-reachable' });
    await closing;
    assert.ok(late.options.signal.aborted);
    assert.equal(ui.read(row, 'ipv6-live'), '');
});

test('live chain port suggestion requires a separate explicit click and avoids saved and sibling draft ports', async t => {
    const ui = await livePortFixture(t);
    const { row } = ui;
    ui.nodes.get(P).chainPortHints = { tcp: [10088], udp: [] };
    await ui.add('gateways', H);
    assert.deepEqual(ui.rows().map(ui.port), ['10086', '10087']);
    await ui.set('tunnelPort', 12000, row, 'input');
    await ui.set('tunnelPort', 10086, row, 'input');
    assert.equal(ui.calls.length, 0, 'editing alone never sends SSH observation or save');
    const check = ui.pick(row, 'port-check'), use = ui.pick(row, 'port-use');
    assert.ok(check && use, 'manual live port actions');
    const pending = check.fire('click');
    const [call] = ui.calls;
    assert.equal(call.url, `${ui.origin}/api/cascade/rebuild/chain-ports/check`);
    assert.equal(call.options.method, 'POST');
    assert.equal(call.options.mode, 'same-origin');
    assert.equal(call.options.credentials, 'same-origin');
    assert.equal(call.options.redirect, 'error');
    assert.equal(call.options.cache, 'no-store');
    assert.equal(call.options.headers['x-csrf-token'], ui.token);
    assert.deepEqual(call.body, { sourceId: P, targetId: G, mode: 'reverse', tunnelTransport: 'tcp', tunnelPort: 10086,
        candidates: Array.from({ length: 12 }, (_, i) => i + 10089) });
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckPending'));
    assert.ok(use.hidden);
    call.reply();
    await pending;
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckOccupied', 10086));
    assert.equal(ui.port(row), '10086', 'manual value unchanged by the occupied receipt');
    assert.equal(use.hidden, false);
    assert.equal(use.textContent, portCopy('portCheckUse', 10089));
    await use.fire('click');
    assert.equal(ui.port(row), '10089');
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckFree', 10089));
    assert.equal(ui.sent.length, 0);
    await ui.set('mode', 'forward', row);
    assert.equal(ui.port(row), '10089', 'explicitly chosen alternate stays pinned');
    await ui.set('domains', 'domain:fixture.invalid', ui.rows()[1], 'input');
    await ui.submit();
    assert.equal(ui.sent[0].links[0].tunnelPort, 10089);
    assert.equal(ui.calls.length, 1, 'save never replays the observation');
});

test('failed, mismatched, and contradictory live results remain unchecked and preserve the current port', async t => {
    const ui = await livePortFixture(t);
    const { row } = ui;
    const check = ui.pick(row, 'port-check'), use = ui.pick(row, 'port-use');
    for (const finish of [call => call.reject(new Error('fixture unreachable')),
        call => call.reply({ state: 'not-checked', suggestedPort: null }),
        call => call.reply({ state: 'free', suggestedPort: call.body.candidates[0] }),
        call => call.reply({ listenerId: G }), call => call.reply({ protocol: 'udp' }),
        call => call.reply({ tunnelPort: 65000 }), call => call.reply({ suggestedPort: 65000 })]) {
        const pending = check.fire('click');
        finish(ui.calls.at(-1));
        await pending;
        assert.equal(ui.read(row, 'port-live'), portCopy('portCheckUnknown'));
        assert.ok(use.hidden);
        assert.equal(ui.port(row), '10086');
    }
    assert.equal(ui.sent.length, 0);
});

test('late live results cannot escape changed input, changed direction, or a closed dialog', async t => {
    const ui = await livePortFixture(t);
    const { row } = ui;
    const check = ui.pick(row, 'port-check'), use = ui.pick(row, 'port-use');
    const first = check.fire('click');
    const old = ui.calls[0];
    await ui.set('tunnelPort', 12010, row, 'input');
    await ui.set('tunnelPort', 10086, row, 'input');
    const second = check.fire('click');
    ui.calls[1].reply({ state: 'free', suggestedPort: null });
    await second;
    old.reply();
    await first;
    assert.equal(old.options.signal.aborted, true);
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckFree', 10086));
    assert.ok(use.hidden);

    const third = check.fire('click');
    const reverse = ui.calls[2];
    await ui.set('mode', 'forward', row);
    await ui.set('tunnelTransport', 'kcp', row);
    const fourth = check.fire('click');
    const forward = ui.calls[3];
    assert.equal(forward.body.mode, 'forward');
    assert.equal(forward.body.tunnelTransport, 'kcp');
    reverse.reply();
    await third;
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckPending'));
    ui.root.find(el => el.tagName === 'dialog').close();
    ui.open();
    const newRow = await ui.choose();
    forward.reply();
    await fourth;
    assert.equal(forward.options.signal.aborted, true);
    assert.ok(ui.pick(newRow, 'port-live').hidden);
    assert.ok(ui.pick(newRow, 'port-use').hidden);
    assert.equal(ui.port(newRow), '10086');
    assert.equal(ui.sent.length, 0);
});

test('a port check without delivery times out unchecked even if fetch ignores abort', async t => {
    const ui = await livePortFixture(t);
    const { row } = ui;
    let deadline;
    const timer = t.mock.method(global, 'setTimeout', (fn, ms) => {
        assert.equal(ms, 12000);
        deadline = fn;
        return 0;
    });
    const pending = ui.pick(row, 'port-check').fire('click');
    timer.mock.restore();
    deadline();
    const [call] = ui.calls;
    assert.equal(call.options.signal.aborted, true);
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckUnknown'));
    call.reply();
    await pending;
    assert.equal(ui.read(row, 'port-live'), portCopy('portCheckUnknown'));
    assert.equal(ui.port(row), '10086');
    assert.ok(ui.pick(row, 'port-use').hidden);
});

test('visible local port proposals use the ordered listener and protocol, but Save locks the displayed number', async t => {
    const ui = await suggestionFixture(t);
    ui.nodes.get(P).chainPortHints = { tcp: [10086, 10087], udp: [10086] };
    ui.nodes.get(G).chainPortHints = { tcp: [10086], udp: [] };
    await ui.set('portalId', P);
    await ui.add('gateways', G);
    const [row] = ui.rows();
    const details = row.find(el => el.tagName === 'details');
    assert.equal(ui.port(row), '10088', 'skip saved TCP reservations on the reverse listener');
    assert.equal(details.find(el => el.name === 'tunnelPort'), ui.control('tunnelPort', row));
    assert.ok(!details.open);
    assert.match(ui.read(row, 'port-summary'), /10088/);
    assert.match(ui.read(row, 'listener'), /portal-1.*TCP/);
    await ui.set('mode', 'forward', row);
    assert.equal(ui.port(row), '10087');
    assert.match(ui.read(row, 'listener'), /bridge-4.*TCP/);
    await ui.set('tunnelTransport', 'kcp', row);
    assert.equal(ui.port(row), '10086');
    assert.match(ui.read(row, 'listener'), /bridge-4.*mKCP \(UDP\)/);
    assert.equal(ui.sent.length, 0);
    await ui.submit();
    assert.equal(ui.sent[0].links[0].tunnelPort, 10086);
    await ui.set('tunnelTransport', 'tcp', row);
    assert.equal(ui.port(row), '10086', 'known refusal and transport change must not pick a new port');
    assert.equal(ui.read(row, 'port-hint'), words.portHintConflict);
    await ui.submit();
    assert.equal(ui.sent[1].links[0].tunnelPort, 10086, 'DTO hints do not change serialization admission');
    await ui.add('relays', R);
    await ui.click(words.removeNode.replace('{name}', 'relay-2'));
    assert.equal(ui.rows()[0], row);
    assert.equal(ui.port(row), '10086');
    await ui.set('tunnelPort', 12001, row, 'input');
    await ui.set('mode', 'reverse', row);
    assert.equal(ui.port(row), '12001');
});

test('exhausted proposals remain empty, and a manually entered port is still submittable', async t => {
    const ui = await suggestionFixture(t);
    ui.nodes.get(P).chainPortHints = { tcp: Array.from({ length: 65535 - 10086 + 1 }, (_, n) => 10086 + n), udp: [] };
    await ui.set('portalId', P);
    await ui.add('gateways', G);
    const [row] = ui.rows();
    assert.equal(ui.port(row), '', 'no occupied last-resort number');
    assert.equal(ui.read(row, 'port-hint'), words.portHintExhausted);
    await ui.submit();
    assert.equal(ui.sent.length, 0);
    await ui.set('tunnelPort', 9999, row, 'input');
    await ui.submit();
    assert.equal(ui.sent[0].links[0].tunnelPort, 9999);
});

test('Keep this port fixes the displayed proposal for the ordered pair without sending a request', async t => {
    const ui = await suggestionFixture(t);
    ui.nodes.get(G).chainPortHints = { tcp: [10086], udp: [] };
    await ui.set('portalId', P);
    await ui.add('gateways', G);
    const [row] = ui.rows();
    const keep = row.find(el => el.tagName === 'button' && el.textContent === words.keepPort);
    assert.ok(keep && !keep.disabled);
    await keep.fire('click');
    await ui.set('mode', 'forward', row);
    assert.equal(ui.read(row, 'port-summary'), words.chosenPort.replace('{port}', 10086));
    assert.equal(ui.read(row, 'port-hint'), words.portHintConflict);
    assert.equal(ui.sent.length, 0);
});

test('family hints describe saved cards without changing the selected family or reserve rules', async t => {
    const ui = await suggestionFixture(t, { reserveEnabled: true });
    Object.assign(ui.nodes.get(P), { hasIpv4: true, hasIpv6: true });
    Object.assign(ui.nodes.get(R), { hasIpv4: true, hasIpv6: false });
    Object.assign(ui.nodes.get(G), { hasIpv4: true, hasIpv6: true });
    await ui.set('portalId', P);
    await ui.add('relays', R);
    await ui.add('gateways', G);
    const [row] = ui.rows();
    const hint = () => ui.read(row, 'family-hint')?.replace(/^Selected: [^.]+\. /, '');
    assert.match(hint() ?? '', /IPv4, IPv6/, 'the reverse listener card has IPv6; the dialer card does not');
    assert.equal(ui.control('ipVersion', row).value, '4');
    await ui.set('ipVersion', 6, row);
    await ui.set('mode', 'forward', row);
    assert.equal(hint(), words.familyHint.replace('{families}', 'IPv4'));
    assert.equal(ui.control('ipVersion', row).value, '6');
    await ui.set('mode', 'reverse', row);
    ui.nodes.get(R).hasIpv6 = true;
    await ui.set('tunnelTransport', 'kcp', row);
    assert.equal(hint(), words.familyHint.replace('{families}', 'IPv4'));
    assert.equal(ui.control('ipVersion', row).value, '6');
    await ui.set('tunnelTransport', 'tcp', row);
    await ui.set('tunnelSecurity', 'reality', row);
    assert.equal(hint(), words.familyHint.replace('{families}', `IPv4, IPv6, ${words.familyDual}`));
    await ui.set('reserveRelayId', RES);
    assert.equal(hint(), words.familyHint.replace('{families}', 'IPv4, IPv6'));
    await ui.set('dualStack', true, row);
    assert.equal(hint(), words.familyHint.replace('{families}', 'IPv4, IPv6'));
    assert.equal(ui.control('dualStack', row).checked, true);
    await ui.submit();
    assert.equal(ui.sent.length, 0, 'stock reserve incompatibility still applies');
    await ui.set('dualStack', false, row);
    await ui.submit();
    assert.equal(ui.sent[0].links[0].ipVersion, 6);
    assert.equal(ui.sent[0].reserveRelayId, RES);
});

test('manual REALITY controls live only in Advanced and a partial pair cannot submit', async t => {
    const ui = await suggestionFixture(t);
    await ui.set('portalId', P);
    await ui.add('gateways', G);
    const [row] = ui.rows(), advanced = row.find(el => el.tagName === 'details');
    assert.ok(advanced.find(el => el.name === 'realitySni'), 'manual REALITY SNI is in the advanced disclosure');
    assert.match(ui.read(row, 'reality-hint'), /Save/);
    const privateKey = advanced.find(el => el.name === 'realityPrivateKey');
    assert.equal(privateKey.type, 'password');
    assert.ok(!advanced.open);
    await ui.set('realityPrivateKey', 'test-only-private', row, 'input');
    await ui.submit();
    assert.equal(ui.sent.length, 0);
    assert.equal(advanced.open, true);
    assert.ok(row.textContent.includes(words.realityKeyPair));
    await ui.set('realityPublicKey', 'test-only-public', row, 'input');
    await ui.set('realitySni', 'manual.example', row, 'input');
    await ui.set('realityFingerprint', 'firefox', row);
    await ui.submit();
    const [link] = ui.sent[0].links;
    assert.deepEqual(link.realitySni, ['manual.example']);
    assert.equal(link.realityFingerprint, 'firefox');
    assert.ok(link.realityPrivateKey === 'test-only-private' && link.realityPublicKey === 'test-only-public');
    await ui.set('tunnelSecurity', 'none', row);
    assert.equal(privateKey.parent.parent.hidden, true);
    await ui.submit();
    assert.ok(Object.keys(ui.sent[1].links[0]).every(key => !key.startsWith('reality')));
});

for (const intent of ['cancel', 'escape', 'refused', 'busy dialog', 'apply', 'fork handoff', 'lost apply', 'lost save']) {
    test(`ordinary chain Preview DOM: ${intent} issues only the expected writes`, async t => {
        const { createActions } = await import('../public/js/network/src/core/actions.js');
        const fork = intent === 'fork handoff';
        restoreGlobals(t);
        const preview = new Element();
        const elements = new Map(['Title', 'Details', 'Warning', 'Apply', 'Cancel', 'Body'].map(key => [`rebuildPreview${key}`, new Element()]));
        elements.set('rebuildPreview', preview);
        const reserveDialog = new Element();
        const reserveStatus = new Element();
        const reserveList = new Element();
        const reserveForm = new Element('form');
        reserveForm.elements = { nodeId: new Element('select') };
        const rowElements = new Map(['save', 'preview', 'gateway', 'anchor', 'state', 'live'].map(key => [`[data-reserve-${key}]`, new Element()]));
        reserveForm.querySelector = selector => rowElements.get(selector);
        const reserveElements = new Map([
            ['[data-reserve-close]', new Element()], ['[data-reserve-relay]', new Element()], ['[data-reserve-chains]', reserveList],
            ['[data-reserve-row]', { content: { firstElementChild: { cloneNode: () => reserveForm } } }],
        ]);
        reserveDialog.querySelector = selector => reserveElements.get(selector);
        elements.set('rebuildRelayReserve', reserveDialog);
        elements.set('rebuildRelayReserveStatus', reserveStatus);
        const card = new Element('button');
        card.dataset = { relayReserve: R, nodeName: 'Primary relay' };
        const pathElements = new Map(['', 'Title', 'Status', 'Form', 'Close'].map(key => [`rebuildPathGroup${key}`, new Element()]));
        for (const [key, value] of pathElements) elements.set(key, value);
        const pathDialog = elements.get('rebuildPathGroup'), pathText = elements.get('rebuildPathGroupStatus');
        const nodes = inventory();
        const report = { allowed: intent !== 'refused', previewId: 'a'.repeat(128), nodes: [{ nodeId: R, profiles:
            ['main', 'bridge'].map(profile => ({ profile, change: 'unchanged', protectedChanged: false, sections: [] })) }] };
        const calls = [], tracked = [], observed = [];
        let pauses = 0;
        let reserveGateway = H, reserveGeo = {}, reserveDesired = null, reserveApplied = null, reserveRound = 0;
        const reservePath = '/rebuild/relay-reserve/';
        const reserveTicket = 'b'.repeat(128);
        const token = 'a'.repeat(43);
        global.document = { getElementById: id => id === 'networkI18n' ? i18nEl : elements.get(id),
            querySelectorAll: selector => selector === '[data-relay-reserve]' ? [card] : [],
            createElement: tag => new Element(tag) };
        global.window = { location: { origin: 'https://panel.invalid' }, crypto: webcrypto, _networkCsrfToken: token,
            _networkRebuildPreviewI18n: { ...strings.network.rebuildPreview, relayReserve: strings.network.relayReserve, cancel: 'Cancel', close: 'Close', lang: 'en' },
            C3RebuildProgress: { newId: randomUUID, headers: id => ({ 'X-Rebuild-Operation-Id': id, 'X-Rebuild-Operation-Journal': '1' }),
                async observe(id, kind, send, acknowledge = () => true) {
                    const entry = { id, kind };
                    observed.push(entry);
                    const response = await send();
                    entry.ack = acknowledge(response);
                    return response;
                }, waiting() { pauses++; }, async track(id, kind, send, classify) {
                tracked.push([id, kind]);
                try { const value = await send(); assert.equal(classify({ value }), 'succeeded'); return { value }; }
                catch (error) { return { error }; }
            } } };
        global.fetch = async (url, options) => {
            const route = url.slice('https://panel.invalid/api/cascade'.length);
            const data = options.body ? JSON.parse(options.body) : undefined;
            calls.push([options.method, route, data, options.headers]);
            if (options.method !== 'GET') assert.equal(options.headers['x-csrf-token'], token);
            let reply;
            const saved = { batchId, linkId: A, linkIds: fork ? [A, B, id(12)] : [A, B], desiredSaved: true, reserveRelayId: RES };
            if (route === '/rebuild/chain-drafts') {
                if (intent === 'lost save') throw Error('lost save reply');
                reply = saved;
            }
            else if (route === '/rebuild/preview' && data.intent === 'reserve-add-observation') {
                assert.deepEqual(data, proposalBody);
                reply = readyReserve;
            } else if (route === '/rebuild/preview') {
                const reserve = calls.some(([, path]) => path === `${reservePath}${A}`);
                if (reserve && fork) {
                    reserveRound++;
                    const roster = [[RES, 'Cold relay', 'main'], [G, 'Default exit', 'bridge'], [H, 'Geo exit', 'bridge'], [P, 'Portal', 'main']];
                    const removal = reserveDesired === null;
                    if (removal) roster.reverse();
                    reply = { allowed: true, previewId: reserveRound.toString(16).repeat(128),
                        nodes: roster.map(([nodeId, name, profile]) => ({ nodeId, name,
                            profiles: [{ profile, change: 'replace', protectedChanged: false, sections: ['routing'] }] })),
                        reserveRestart: { nodes: (removal ? roster : roster.slice(0, 3)).map(([nodeId, , profile]) => ({ nodeId, profile,
                            estimatedSeconds: [5, 10], ppp: nodeId === RES })), consentToken: reserveRound.toString(16).repeat(64) } };
                } else reply = reserve ? { ...report, previewId: reserveTicket } : report;
            }
            else if (route === `/rebuild/chain-drafts/${batchId}`) reply = options.method === 'GET' ? saved : { batchId, deleted: true };
            else if (route === `/links/${A}/deploy`) {
                if (intent === 'lost apply') throw Error('lost');
                reply = { ...report, operationId: options.headers['X-Rebuild-Operation-Id'], executionMode: 'rebuild', status: 'succeeded' };
            } else if (route === `${reservePath}${R}`) reply = { chains: [{ linkId: A, gatewayId: reserveGateway,
                gatewayName: 'Gateway', ...reserveGeo, reserveNodeId: reserveDesired, appliedReserveNodeId: reserveApplied,
                options: [{ nodeId: RES, name: 'Bound reserve' }, { nodeId: S, name: 'Other reserve' }] }] };
            else if (route === `${reservePath}${A}`) { reserveDesired = data.nodeId; reply = {}; }
            else if (route === '/topology/deploy') {
                reserveApplied = reserveDesired;
                reply = { ...report, previewId: fork ? reserveRound.toString(16).repeat(128) : reserveTicket,
                    operationId: options.headers['X-Rebuild-Operation-Id'], executionMode: 'rebuild', status: 'succeeded' };
            } else if (route === `/links/${A}/path-status`) {
                reply = { activePathId: 'reserve', activeFamily: 4, controller: 'running', observedAt: new Date().toISOString(),
                    paths: [{ pathId: 'primary', family: 4, ok: false }, { pathId: 'reserve', family: 4, ok: true }] };
            } else throw Error(`Unexpected route ${route}`);
            return { url, ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => reply };
        };
        const renderFile = require('ejs').renderFile;
        const { t: translate } = require('../src/middleware/i18n');
        const html = await renderFile(join(__dirname, '../views/partials/rebuild-preview.ejs'), {
            lang: 'en', locales: strings, t: key => translate(key, 'en'), canEditRelayReserve: true,
        });
        const context = vm.createContext({
            window, document, fetch, AbortController, AbortSignal, Error, URL, setTimeout, clearTimeout,
            Option: function (label, value) { return { label, value }; },
        });
        vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
        vm.runInContext(readFileSync(require.resolve('../public/js/rebuild-preview.js'), 'utf8'), context);
        const store = { index: { nodes, links: new Map() }, model: { roleOf: node => node.cascadeRole }, async refreshAfterWrite() {} };
        const actions = createActions(store);
        const payload = { batchId, portalId: P, relayIds: [R], gatewayIds: fork ? [G, H] : [G],
            links: fork ? [{}, {}, {}] : [{}, {}], reserveRelayId: RES };
        if (intent === 'busy dialog') preview.open = true;
        const done = actions.createChainAndDeploy(payload);
        assert.equal((await actions.createChainAndDeploy({ ...payload, batchId: randomUUID() })).status, 'busy');
        await tick();
        assert.deepEqual(calls.map(([method, path]) => [method, path]), [['POST', '/rebuild/chain-drafts'],
            ...(intent === 'lost save' ? [['GET', `/rebuild/chain-drafts/${batchId}`]] : []), ['POST', '/rebuild/preview']]);
        assert.deepEqual(calls.at(-1)[2], { linkId: A });
        const beforePreviewClose = calls.length;
        if (intent !== 'busy dialog') {
            assert.equal(preview.open, true);
            assert.equal(elements.get('rebuildPreviewApply').hidden, intent === 'refused');
            assert.equal(elements.get('rebuildPreviewWarning').textContent.includes(words.cancelWarning), !['refused', 'lost save'].includes(intent));
            if (intent === 'escape') {
                await preview.fire('cancel');
                preview.close();
            } else if (['apply', 'fork handoff', 'lost apply'].includes(intent)) elements.get('rebuildPreviewApply').onclick();
            else elements.get('rebuildPreviewCancel').onclick();
        }
        if (intent === 'lost apply') {
            await tick();
            assert.equal(preview.open, true);
            assert.equal(elements.get('rebuildPreviewApply').hidden, true);
            elements.get('rebuildPreviewCancel').onclick();
        }
        const result = await done;
        assert.equal(result.status, { cancel: 'cancelled', escape: 'cancelled', refused: 'retained', 'busy dialog': 'retained',
            apply: 'applied', 'fork handoff': 'applied', 'lost apply': 'applyUnknown', 'lost save': 'retained' }[intent]);
        assert.equal(typeof result.openReserve === 'function', intent === 'apply' || fork);
        if (intent === 'cancel' || intent === 'escape') {
            assert.deepEqual(calls.slice(2).map(([method, path]) => [method, path]), [['DELETE', `/rebuild/chain-drafts/${batchId}`]]);
        } else if (intent === 'apply' || fork || intent === 'lost apply') {
            assert.deepEqual(calls.slice(2).map(([method, path, body]) => [method, path, body]),
                [['POST', `/links/${A}/deploy`, { expectedPreview: report.previewId }]]);
            assert.deepEqual(tracked, [[calls[2][3]['X-Rebuild-Operation-Id'], 'apply']]);
            assert.equal(calls[2][3]['X-Rebuild-Operation-Journal'], '1');
        } else assert.equal(calls.length, beforePreviewClose);
        if (fork) {
            const current = window.C3RebuildPreview;
            window.C3RebuildPreview = { ...current, allPortalRelayReserve: false };
            assert.equal(await result.openReserve(null, 'Unbound reserve'), false);
            assert.equal(calls.length, 3);
            window.C3RebuildPreview = current;
            reserveGateway = G;
            for (const badGeo of [{ geoGatewayId: H }, {}, { geoGatewayId: S, geoGatewayName: 'Wrong exit' }]) {
                reserveGeo = badGeo;
                assert.equal(await result.openReserve(null, 'Unbound reserve'), true);
                assert.equal(reserveList.children.length, 0);
                reserveDialog.close();
            }
            reserveGeo = { geoGatewayId: H, geoGatewayName: 'Bound Geo exit' };
            assert.equal(await result.openReserve(null, 'Unbound reserve'), true);
            assert.match(rowElements.get('[data-reserve-gateway]').textContent, /Gateway.*Bound Geo exit/);
            assert.deepEqual(calls.slice(3).map(([method, path]) => [method, path]), Array.from({ length: 4 }, () => ['GET', reservePath + R]));
            await reserveForm.fire('submit');
            await tick();
            const save = calls.at(-2);
            assert.equal(save[3]['X-Rebuild-Operation-Journal'], '1');
            assert.deepEqual(observed.at(-1), { id: save[3]['X-Rebuild-Operation-Id'], kind: 'reserve-draft', ack: true });
            assert.equal(calls.at(-1)[3]['X-Rebuild-Operation-Id'], undefined, 'readback is not the draft operation');
            const button = rowElements.get('[data-reserve-preview]');
            const apply = elements.get('rebuildPreviewApply');
            const warning = elements.get('rebuildPreviewWarning');
            const beforeConsent = pauses;
            const attempt = button.fire('click');
            await tick();
            assert.equal(apply.hidden, false);
            assert.match(warning.textContent, /Cold relay.*5.*10/);
            assert.match(warning.textContent, /PPP/);
            apply.onclick();
            await tick();
            assert.equal(preview.open, true);
            assert.equal(pauses, beforeConsent + 2, 'both fork consent dialogs pause the shared scale');
            assert.equal(calls.filter(([, path]) => path === '/topology/deploy').length, 0);
            elements.get('rebuildPreviewCancel').onclick();
            await attempt;
            const next = button.fire('click');
            await tick();
            apply.onclick();
            await tick();
            apply.onclick();
            await next;
            assert.deepEqual(calls.slice(7).map(([method, path, body]) => [method, path, body]), [
                ['POST', '/rebuild/preview', proposalBody],
                ['PUT', reservePath + A, { nodeId: RES }], ['GET', reservePath + R, undefined],
                ['POST', '/rebuild/preview', { linkId: A }], ['POST', '/rebuild/preview', { linkId: A }],
                ['POST', '/topology/deploy', { linkId: A, expectedPreview: '2'.repeat(128), acceptPortalRestart: '2'.repeat(64) }],
                ['GET', reservePath + R, undefined],
            ]);
            const stages = calls.slice(7).filter(([method]) => method !== 'GET').map(call => call[3]['X-Rebuild-Operation-Id']);
            assert.ok(stages.every(Boolean));
            assert.equal(new Set(stages).size, 5, 'observation, Save, each Preview and Apply have distinct UUIDs');
            const live = rowElements.get('[data-reserve-live]');
            await live.children[0].fire('click');
            await tick();
            assert.match(pathText.textContent, /Entire portal.*Gateway.*Bound Geo exit/);
            assert.match(pathText.textContent, /Relay path for new connections · Reserve relay · IPv4/);
            assert.match(pathText.textContent, /Primary relay · Unavailable\nReserve relay · Available/);
            assert.deepEqual(calls.at(-1).slice(0, 3), ['GET', `/links/${A}/path-status`, undefined]);
            pathDialog.close();
            reserveDialog.close();
            const owned = [id(13), id(14), id(15)];
            const marker = { nodeId: RES, inboundLinkId: owned[0], outboundLinkId: owned[1], geoOutboundLinkId: owned[2] };
            const links = new Map([[owned[1], { source: RES, target: G }], [owned[2], { source: RES, target: H }]]);
            const mapControls = current.relayReserveControls({ linkId: A, rebuildAppliedRelayReserve: marker }, key => links.get(key), key => nodes.get(key));
            assert.match(mapControls[0].textContent, /Entire portal.*bridge-4.*bridge-5/);
            await mapControls[1].fire('click');
            await tick();
            assert.match(pathText.textContent, /Entire portal.*bridge-4.*bridge-5/);
            assert.deepEqual(calls.at(-1).slice(0, 3), ['GET', `/links/${A}/path-status`, undefined]);
            pathDialog.close();
            assert.equal(current.relayReserveControls({ linkId: A, rebuildRelayReserve: marker }, key => links.get(key), key => nodes.get(key)).length, 1);
            // Withdrawal is saved from the stock card, then confirmed via the stock map Deploy.
            const beforeWithdrawal = calls.length;
            await card.fire('click');
            reserveForm.elements.nodeId.value = '';
            await reserveForm.fire('submit');
            await tick();
            assert.equal(reserveDesired, null);
            assert.equal(reserveApplied, RES);
            assert.equal(live.children.length, 1, 'the applied path remains visible while removal is a draft');
            reserveDialog.close();
            store.index.links.set(`link-${A}`, { linkId: A, rebuildAppliedRelayReserve: marker });
            const withdrawal = actions.deploy(`link-${A}`);
            await tick();
            assert.equal(apply.hidden, false);
            assert.match(warning.textContent, /Portal · MAIN/);
            apply.onclick();
            await tick();
            assert.equal(calls.at(-1)[1], '/rebuild/preview');
            apply.onclick();
            await withdrawal;
            assert.equal(reserveApplied, null);
            assert.deepEqual(calls.slice(beforeWithdrawal).map(([method, path, body]) => [method, path, body]), [
                ['GET', reservePath + R, undefined], ['PUT', reservePath + A, { nodeId: null }], ['GET', reservePath + R, undefined],
                ['POST', '/rebuild/preview', { linkId: A }],
                ['POST', '/topology/deploy', { linkId: A, expectedPreview: '3'.repeat(128), acceptPortalRestart: '3'.repeat(64) }],
            ]);
        }
        if (intent === 'apply') {
            assert.equal(await result.openReserve(null, 'Unbound reserve'), true);
            assert.equal(reserveStatus.textContent, 'Unbound reserve');
            assert.equal(reserveList.children.length, 0);
            reserveDialog.close();
            reserveGateway = G;
            assert.equal(await result.openReserve(null, 'Unbound reserve'), true);
            assert.equal(reserveForm.elements.nodeId.value, RES);
            assert.equal(reserveForm.elements.nodeId.disabled, true);
            assert.equal(rowElements.get('[data-reserve-preview]').getAttribute('aria-disabled'), 'true');
            assert.deepEqual(calls.slice(3).map(([method, path]) => [method, path]), [['GET', reservePath + R], ['GET', reservePath + R]]);
            // Stock Save is a separate action; only its readback enables stock Preview.
            await reserveForm.fire('submit');
            await tick();
            assert.equal(rowElements.get('[data-reserve-preview]').getAttribute('aria-disabled'), 'false');
            assert.deepEqual(calls.slice(5).map(([method, path, body]) => [method, path, body]), [
                ['POST', '/rebuild/preview', proposalBody],
                ['PUT', reservePath + A, { nodeId: RES }], ['GET', reservePath + R, undefined],
            ]);
            const reserveAttempt = rowElements.get('[data-reserve-preview]').fire('click');
            await tick();
            assert.equal(preview.open, true);
            assert.equal(calls.at(-1)[1], '/rebuild/preview');
            assert.deepEqual(calls.at(-1)[2], { linkId: A });
            elements.get('rebuildPreviewApply').onclick();
            await reserveAttempt;
            assert.deepEqual(calls.slice(9).map(([method, path, body]) => [method, path, body]), [
                ['POST', '/topology/deploy', { linkId: A, expectedPreview: reserveTicket }], ['GET', reservePath + R, undefined],
            ]);
            assert.equal(reserveApplied, RES);
            assert.notEqual(tracked[0][0], tracked[1][0]);
        }
    });
}

async function reserveDialogFixture(route, { lang = 'en', nodeSelection = false, restore = async () => {} } = {}) {
    const { t } = require('../src/middleware/i18n');
    const copy = key => t(`network.relayReserve.${key}`, lang);
    const root = join(__dirname, '..');
    const html = await require('ejs').renderFile(join(root, 'views/partials/rebuild-preview.ejs'), {
        lang, locales: require(`../src/locales/${lang}.json`), t: key => t(key, lang), canEditRelayReserve: true,
    });
    const parts = html.match(/<script src="(\/js\/rebuild-preview\.js)\?v=([0-9a-f]{16})"><\/script>/);
    assert.ok(parts, 'the shared partial selects one cache-versioned Preview script');
    const script = readFileSync(join(root, 'public', parts[1]));
    assert.equal(parts[2], createHash('sha256').update(script).digest('hex').slice(0, 16));
    assert.doesNotMatch(html, /data-reserve-snapshot/);
    const row = () => {
        const form = new Element('form');
        form.elements = { nodeId: new Element('select') };
        const controls = Object.fromEntries(['save', 'preview', 'gateway', 'anchor', 'state', 'live'].map(key => [key, new Element()]));
        form.querySelector = selector => controls[selector.slice('[data-reserve-'.length, -1)];
        return form;
    };
    const opener = new Element('button'), dialog = new Element(), status = new Element(), list = new Element();
    const frame = new Element(), meter = new Element(), marker = new Element();
    frame.append(meter, marker);
    Object.defineProperties(meter, { parentNode: { get: () => meter.parent }, nextSibling: { get: () => marker } });
    Object.defineProperty(marker, 'parentNode', { get: () => marker.parent });
    meter.hasAttribute = key => meter.attributes.has(key);
    const appendToDialog = dialog.append.bind(dialog);
    dialog.append = child => { child.remove(); appendToDialog(child); };
    frame.insertBefore = (child, before) => { child.remove(); frame.children.splice(frame.children.indexOf(before), 0, child); child.parent = frame; };
    const linkButton = new Element('button');
    if (nodeSelection) linkButton.dataset.applyNodeSettings = R;
    else linkButton.dataset.deployRebuildLink = B;
    linkButton.closest = () => null;
    const preview = new Element(), close = new Element();
    const elements = new Map(['Title', 'Details', 'Warning', 'Apply', 'Cancel', 'Body', 'Lookup', 'Resolve', 'Resolution', 'Followup']
        .map(key => [`rebuildPreview${key}`, new Element()]));
    elements.set('rebuildPreview', preview);
    elements.set('rebuildRelayReserve', dialog);
    elements.set('rebuildRelayReserveStatus', status);
    elements.set('rebuildOperationProgress', meter);
    opener.dataset = { relayReserve: R, nodeName: 'Primary relay', snapshotMissing: 'true' };
    const preparation = new Element('section');
    preparation.hidden = true;
    const prep = Object.fromEntries(['cancel', 'confirm', 'summary', 'warning'].map(key => [key, new Element()]));
    preparation.querySelector = selector => prep[selector.slice('[data-reserve-prepare-'.length, -1)];
    const dialogNodes = { close, relay: new Element(), chains: list,
        row: { content: { firstElementChild: { cloneNode: row } } }, preparation };
    dialog.querySelector = selector => dialogNodes[selector.slice('[data-reserve-'.length, -1)];
    const document = { getElementById: id => elements.get(id),
        querySelectorAll: selector => selector === '[data-relay-reserve]' ? [opener]
            : selector === (nodeSelection ? '[data-apply-node-settings]' : '[data-deploy-rebuild-link]') ? [linkButton] : [],
        createElement: tag => new Element(tag) };
    const calls = [], observed = [], csrf = 'a'.repeat(43), origin = 'https://panel.invalid';
    const window = { location: { origin }, crypto: webcrypto, _networkCsrfToken: csrf, C3RebuildProgress: {
        newId: randomUUID, headers: id => ({ 'X-Rebuild-Operation-Id': id, 'X-Rebuild-Operation-Journal': '1' }),
        restore, resolutionStatus: () => undefined,
        async observe(id, kind, send, acknowledge) {
            const entry = { id, kind, acknowledged: false };
            observed.push(entry);
            const response = await send();
            entry.acknowledged = acknowledge(response);
            return response;
        },
    } };
    const fetch = async (url, options) => {
        calls.push({ url, ...options });
        const [data, status = 200] = await route(options.method, new URL(url).pathname, options.body && JSON.parse(options.body));
        return { url, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => JSON.parse(JSON.stringify(data)) };
    };
    const context = vm.createContext({ window, document, fetch, URL, AbortController, AbortSignal, setTimeout, clearTimeout,
        Option: function (label, value) { this.textContent = label; this.value = value; } });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    vm.runInContext(script.toString(), context);
    return { opener, linkButton, dialog, close, status, calls, observed, origin, csrf, copy, preview, window, elements, meter, frame, marker, preparation, prep,
        form: id => list.children.find(form => form.dataset.reserveChain === id) };
}

const deployedTicket = 'a'.repeat(128);
const guidancePreviewPath = '/api/cascade/rebuild/preview';
const guidanceProfile = { profile: 'main', change: 'unchanged', sections: [], protectedChanged: false };
const previewPart = (fixture, key) => fixture.elements.get(`rebuildPreview${key}`);
const wire = fixture => fixture.calls.map(({ method, url, body }) => [method, new URL(url).pathname, body ? JSON.parse(body) : undefined]);

for (const lang of ['en', 'ru', 'zh-CN']) test(`shipped scoped Preview shows a close-only no-change verdict (${lang})`, async () => {
    const f = await reserveDialogFixture(() => assert.fail('unexpected HTTP request'), { lang });
    const report = { allowed: false, transitBlocked: true, transitRefusal: 'REBUILD_ORDINARY_SCOPED_EXACT_PROFILES',
        previewGuidance: { kind: 'no-changes' }, previewId: deployedTicket, nodes: [{ nodeId: R, profiles: [guidanceProfile] }] };
    let cancelled = 0;
    const opening = f.window.C3RebuildPreview.confirmReport({ report, removing: false, lookupNode: () => null, onCancel: () => { cancelled++; } });
    assert.equal(previewPart(f, 'Title').textContent, { en: 'No changes', ru: 'Нет изменений', 'zh-CN': '没有变更' }[lang]);
    assert.equal(previewPart(f, 'Apply').hidden, true);
    assert.equal(previewPart(f, 'Followup').hidden, true);
    await previewPart(f, 'Cancel').fire('click');
    assert.equal(await opening, null);
    assert.equal(cancelled, 0, 'a no-change verdict cannot cancel a saved Build draft');
    assert.deepEqual(wire(f), []);
});

for (const scenario of ['no proof', 'profile drift', 'path refusal']) test(`shipped scoped Preview still refuses: ${scenario}`, async () => {
    const f = await reserveDialogFixture(() => assert.fail('unexpected HTTP request'));
    const report = { allowed: false, transitBlocked: true, transitRefusal: scenario === 'path refusal'
        ? 'REBUILD_ORDINARY_SCOPED_PATH_READINESS' : 'REBUILD_ORDINARY_SCOPED_EXACT_PROFILES', previewId: deployedTicket,
        nodes: [{ nodeId: R, profiles: [{ ...guidanceProfile, change: scenario === 'profile drift' ? 'replace' : 'unchanged' }] }],
        ...(scenario !== 'no proof' && { previewGuidance: { kind: 'no-changes' } }),
    };
    const opening = f.window.C3RebuildPreview.confirmReport({ report, removing: false, lookupNode: () => null });
    assert.equal(previewPart(f, 'Title').textContent, f.window._networkRebuildPreviewI18n.refused);
    assert.equal(previewPart(f, 'Apply').hidden, true);
    await previewPart(f, 'Cancel').fire('click');
    assert.equal(await opening, null);
    assert.deepEqual(wire(f), []);
});

for (const scenario of ['unique', 'ambiguous', 'wrong selector']) test(`shipped node Preview guidance: ${scenario}`, async () => {
    const error = { code: 'REBUILD_NODE_SELECTION_DISABLED' };
    if (scenario !== 'ambiguous') error.previewGuidance = { kind: 'incident-link', nodeId: scenario === 'unique' ? R : P, linkId: A };
    const f = await reserveDialogFixture((method, path, body) => {
        assert.equal(method, 'POST');
        assert.equal(path, guidancePreviewPath);
        if (body.nodeId === R && !body.linkId) return [{ error }, 409];
        assert.deepEqual(body, { nodeId: R, linkId: A, intent: 'incident-link-observation' });
        return [{ allowed: true, nodes: [{ nodeId: R, profiles: [guidanceProfile] }] }];
    }, { nodeSelection: true });
    const pending = f.linkButton.fire('click');
    await tick();
    assert.equal(f.preview.open, true);
    assert.equal(previewPart(f, 'Apply').hidden, true);
    assert.deepEqual(wire(f), [['POST', guidancePreviewPath, { nodeId: R }]]);
    const choice = previewPart(f, 'Followup');
    if (scenario === 'unique') {
        assert.equal(choice.hidden, false);
        assert.ok(choice.textContent.includes(A));
        await choice.fire('click');
        await tick();
        assert.equal(f.preview.open, true);
        assert.equal(previewPart(f, 'Apply').hidden, true, 'following the link is read-only even with an allowed report');
        assert.deepEqual(wire(f), [['POST', guidancePreviewPath, { nodeId: R }],
            ['POST', guidancePreviewPath, { nodeId: R, linkId: A, intent: 'incident-link-observation' }]]);
    } else assert.equal(choice.hidden, true);
    await previewPart(f, 'Cancel').fire('click');
    await pending;
    assert.ok(f.calls.every(({ url }) => new URL(url).pathname === guidancePreviewPath));
});

for (const reason of ['predecessor-profile-mismatch', 'private-host-details']) test(`shipped maps get bounded scope guidance: ${reason}`, async () => {
    const f = await reserveDialogFixture(() => assert.fail('unexpected HTTP request'));
    const error = { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED', message: 'private raw error',
        previewGuidance: { kind: 'short-link-scope', reason } };
    const failure = f.window.C3RebuildPreview.describePreviewFailure(409, error);
    assert.ok(failure, 'both maps use the shared Preview refusal formatter');
    const copy = f.window._networkRebuildPreviewI18n.previewGuidance;
    assert.equal(failure.message, reason.startsWith('predecessor') ? copy.shortLinkReasons[reason] : copy.shortLinkUnproved);
    assert.doesNotMatch(failure.message, /private|https?:/);
    assert.equal(f.window.C3RebuildPreview.describePreviewFailure(400, error), null);
});

test('shipped Apply unknown lookup stays read-only for the original session and ID', async () => {
    let journalReads = 0;
    const f = await reserveDialogFixture((method, path) => {
        assert.equal(method, 'GET');
        assert.equal(path, `/api/cascade/rebuild/operations/${operationId}`);
        return [{ operationId: randomUUID(), status: 'succeeded' }];
    }, { async restore() { journalReads++; } });
    const shared = f.window.C3RebuildPreview;
    const operationId = shared.beginApply();
    const pending = shared.showApplyUnknown(operationId);
    const lookup = previewPart(f, 'Lookup');
    assert.deepEqual(wire(f), [], 'no automatic status request or Resolve');
    assert.equal(lookup.hidden, false);
    assert.equal(previewPart(f, 'Resolve').hidden, false, 'explicit Resolve remains available');
    await lookup.fire('click');
    assert.equal(shared.applyPending(), true, 'a mismatched ID must stay unknown');
    f.window._networkCsrfToken = 'b'.repeat(43);
    await lookup.fire('click');
    assert.equal(f.calls.length, 1, 'do not issue a status request for the prior session');
    assert.equal(journalReads, 0, 'do not fall back to a journal on a mismatched ID');
    assert.equal(shared.applyPending(), true);
    await previewPart(f, 'Cancel').fire('click');
    await pending;
});

for (const kind of ['apply', 'delete']) test(`shipped ${kind} lookup treats only an exact terminal receipt as confirmed`, async () => {
    let state = 'missing', journalReads = 0;
    const f = await reserveDialogFixture((method, path) => {
        assert.equal(method, 'GET');
        assert.equal(path, `/api/cascade/rebuild/operations/${operationId}${kind === 'delete' ? '/delete' : ''}`);
        if (state === 'missing') return [{}, 404];
        if (state === 'wrong kind') return [{ operationId, kind: kind === 'apply' ? 'delete' : 'apply', status: 'succeeded' }];
        return [{ operationId, ...(kind === 'delete' && { kind }), status: state }];
    }, { async restore() { journalReads++; } });
    const shared = f.window.C3RebuildPreview;
    const operationId = shared.beginApply(kind);
    const statuses = [];
    const pending = shared.showApplyUnknown(operationId, undefined, status => statuses.push(status));
    const lookup = previewPart(f, 'Lookup');
    assert.deepEqual(wire(f), []);
    for (state of ['missing', 'wrong kind', 'unknown']) {
        await lookup.fire('click');
        assert.equal(shared.applyPending(), true);
        assert.equal(journalReads, 0);
        assert.deepEqual(statuses, []);
    }
    state = 'succeeded';
    await lookup.fire('click');
    await tick();
    assert.equal(shared.applyPending(), false);
    assert.deepEqual(statuses, ['succeeded']);
    assert.equal(f.calls.length, 4);
    assert.equal(journalReads, 1, 'only the exact terminal status may restore progress display');
    await previewPart(f, 'Cancel').fire('click');
    await pending;
});

const reserveGet = `/api/cascade/rebuild/relay-reserve/${R}`;
const reserveRow = (linkId, fields) => ({ linkId, gatewayId: G, gatewayName: 'Gateway',
    reserveNodeId: null, appliedReserveNodeId: null, options: [{ nodeId: RES, name: 'Cold relay' }], ...fields });
const reserveButton = (form, action) => form.querySelector(`[data-reserve-${action}]`);

for (const scenario of ['observation refused', 'wrong observed reserve', 'extra node', 'protected MAIN', 'escape', 'wrong Apply proof', 'scope changed on refresh']) {
    test(`R2 reserve preparation stops on ${scenario}`, async () => {
        const deploy = '/api/cascade/topology/deploy';
        const bridgeMissing = 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING';
        const localized = strings.network.rebuildPreview.operationErrors[bridgeMissing];
        const nodes = [{ nodeId: RES, profiles: [guidanceProfile,
            { profile: 'bridge', change: 'create', protectedChanged: false, sections: ['inbounds', 'outbounds', 'routing'] }] }];
        const report = { allowed: true, nodes, previewId: deployedTicket, idleRelayPreparation: { nodeId: RES, mainRestart: true } };
        const before = [['GET', reserveGet, undefined], ['POST', guidancePreviewPath, proposalBody]];
        const selected = ['POST', guidancePreviewPath, { nodeId: RES }];
        const applied = ['POST', deploy, { nodeId: RES, expectedPreview: deployedTicket }];
        let reads = 0;
        const f = await reserveDialogFixture((method, path, body) => {
            if (method === 'GET' && path === reserveGet) {
                return [{ chains: [reserveRow(A, ++reads > 1 ? { gatewayId: H } : {})] }];
            }
            if (path === guidancePreviewPath && body.intent === proposalBody.intent) {
                assert.deepEqual(body, proposalBody);
                if (scenario === 'wrong observed reserve') return [{ allowed: true, reserveNodeId: S }];
                if (scenario === 'observation refused') return [{ error: {
                    code: 'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH', message: f.copy('snapshotProfileMismatch'),
                } }, 409];
                return [{ error: { code: bridgeMissing, message: localized } }, 409];
            }
            if (path === guidancePreviewPath) {
                assert.deepEqual(body, { nodeId: RES });
                if (scenario === 'extra node') return [{ ...report, nodes: [...nodes, { nodeId: S, profiles: [guidanceProfile] }] }];
                if (scenario === 'protected MAIN') {
                    return [{ ...report, nodes: [{ nodeId: RES, profiles: [{ ...guidanceProfile, protectedChanged: true }, nodes[0].profiles[1]] }] }];
                }
                return [report];
            }
            assert.deepEqual([method, path, body], applied);
            const operationId = f.calls.at(-1).headers['X-Rebuild-Operation-Id'];
            return [{ executionMode: 'rebuild', status: 'succeeded', ...report, operationId,
                ...(scenario === 'wrong Apply proof' && { idleRelayPreparation: { nodeId: S, mainRestart: true } }) }];
        });
        await f.opener.fire('click');
        const row = f.form(A);
        row.elements.nodeId.value = RES;
        await row.fire('submit');
        await tick();
        if (scenario === 'observation refused' || scenario === 'wrong observed reserve') {
            assert.deepEqual(wire(f), before);
            assert.equal(f.status.textContent, f.copy(scenario === 'observation refused' ? 'snapshotProfileMismatch' : 'prepareRefused'));
        } else if (scenario === 'extra node' || scenario === 'protected MAIN') {
            assert.deepEqual(wire(f), [...before, selected]);
            assert.equal(f.status.textContent, localized);
        } else {
            assert.equal(f.dialog.open, true);
            assert.equal(f.preparation.hidden, false);
            assert.equal(f.prep.warning.textContent, f.copy('prepareWarning'));
            assert.deepEqual(wire(f), [...before, selected]);
            if (scenario === 'escape') {
                let prevented = false;
                await f.dialog.fire('cancel', { preventDefault() { prevented = true; } });
                await tick();
                assert.equal(prevented, true);
                assert.equal(f.dialog.open, true);
                assert.equal(f.status.textContent, f.copy('prepareCancelled'));
                assert.deepEqual(wire(f), [...before, selected]);
            } else {
                await f.prep.confirm.fire('click');
                await tick();
                const fenced = scenario === 'wrong Apply proof';
                assert.deepEqual(wire(f), [...before, selected, applied, ...(fenced ? [] : [before[0]])]);
                assert.equal(f.status.textContent, f.copy(fenced ? 'prepareUnconfirmed' : 'preparedRefreshRequired'));
                assert.equal(f.observed.at(-1).acknowledged, !fenced);
                assert.equal(f.window.C3RebuildPreview.applyPending(), fenced);
                if (fenced) {
                    await row.fire('submit');
                    await f.close.fire('click');
                    await f.opener.fire('click');
                    assert.deepEqual(wire(f), [...before, selected, applied]);
                }
            }
        }
        assert.equal(f.preparation.hidden, true);
        assert.equal(f.preview.open, undefined);
        assert.deepEqual(f.frame.children, [f.meter, f.marker]);
    });
}

test('a saved reserve with missing BRIDGE shows clear-and-save guidance, not preparation', async () => {
    const code = 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING';
    const f = await reserveDialogFixture((method, path, body) => {
        if (method === 'GET') return [{ chains: [reserveRow(A, { reserveNodeId: RES })] }];
        assert.deepEqual([method, path, body], ['POST', guidancePreviewPath, { linkId: A }]);
        return [{ error: { code, message: 'private fixture diagnostic' } }, 409];
    });
    await f.opener.fire('click');
    const pending = reserveButton(f.form(A), 'preview').fire('click');
    await tick();
    const message = previewPart(f, 'Warning').textContent;
    assert.equal(message, strings.network.rebuildPreview.operationErrors[code]);
    assert.match(message, /clear the reserve selection and save/);
    assert.doesNotMatch(message, /node card|private fixture diagnostic/i);
    assert.equal(previewPart(f, 'Apply').hidden, true);
    assert.equal(f.preparation.hidden, true);
    await previewPart(f, 'Cancel').fire('click');
    await pending;
    assert.deepEqual(wire(f), [['GET', reserveGet, undefined], ['POST', guidancePreviewPath, { linkId: A }]]);
});

test('a manual reserve Save observes the original PUT inside the dialog, then enables a separate Preview', async () => {
    const ack = Promise.withResolvers();
    const savePath = `/api/cascade/rebuild/relay-reserve/${A}`;
    let desired = null;
    const f = await reserveDialogFixture(async (method, path, body) => {
        if (method === 'GET' && path === reserveGet) return [{ snapshotMissing: true, chains: [
            reserveRow(A, { reserveNodeId: desired, snapshotMissing: true }), reserveRow(B, { snapshotMissing: 'true' }),
        ] }];
        if (method === 'POST' && path === guidancePreviewPath) {
            assert.deepEqual(body, proposalBody);
            return [readyReserve];
        }
        assert.deepEqual([method, path, body], ['PUT', savePath, { nodeId: RES }]);
        await ack.promise;
        desired = RES;
        return [{ success: true }];
    });
    await f.opener.fire('click');
    const row = f.form(A);
    try {
        row.elements.nodeId.value = RES;
        await row.elements.nodeId.fire('change');
        await row.fire('submit');
        await tick();
        assert.equal(f.meter.parentNode, f.dialog, 'original PUT meter is in the native modal');
        assert.equal(reserveButton(row, 'snapshot'), undefined, 'even an old positive advisory does not expose an action');
        assert.equal(reserveButton(f.form(B), 'snapshot'), undefined);
        await row.fire('submit');
        await reserveButton(row, 'preview').fire('click');
        assert.deepEqual(f.calls.map(call => call.method), ['GET', 'POST', 'PUT']);
        const { url, mode, credentials, headers, body } = f.calls[2];
        assert.equal(url, f.origin + savePath);
        assert.deepEqual(JSON.parse(body), { nodeId: RES });
        assert.equal(mode, 'same-origin');
        assert.equal(credentials, 'same-origin');
        assert.equal(headers['Content-Type'], 'application/json');
        assert.equal(headers['x-csrf-token'], f.csrf);
        assert.equal(headers['X-Rebuild-Operation-Journal'], '1');
        assert.deepEqual(f.observed, [
            { id: f.calls[1].headers['X-Rebuild-Operation-Id'], kind: 'preview', acknowledged: true },
            { id: headers['X-Rebuild-Operation-Id'], kind: 'reserve-draft', acknowledged: false },
        ]);
    } finally {
        ack.resolve();
        await tick();
    }
    assert.equal(f.observed[1].acknowledged, true);
    assert.deepEqual(f.frame.children, [f.meter, f.marker]);
    assert.equal(f.status.textContent, f.copy('saved'));
    assert.equal(reserveButton(row, 'preview').getAttribute('aria-disabled'), 'false');
    assert.deepEqual(f.calls.map(call => call.method), ['GET', 'POST', 'PUT', 'GET']);
    assert.equal(f.preview.open, undefined);
});

for (const readbackCommits of [false, true]) {
    test(`bound reserve Save with a lost reply only reconciles with GET (saved=${readbackCommits})`, async () => {
        const ack = Promise.withResolvers();
        const savePath = `/api/cascade/rebuild/relay-reserve/${A}`;
        let desired = null;
        const f = await reserveDialogFixture(async (method, path, body) => {
            if (method === 'GET' && path === reserveGet) return [{ chains: [reserveRow(A, { reserveNodeId: desired })] }];
            if (method === 'POST' && path === guidancePreviewPath) {
                assert.deepEqual(body, proposalBody);
                return [readyReserve];
            }
            assert.deepEqual([method, path, body], ['PUT', savePath, { nodeId: RES }]);
            await ack.promise;
            if (readbackCommits) desired = RES;
            throw Error('simulated original Save receipt delivery loss');
        });
        const intent = { relayId: R, linkId: A, gatewayId: G, reserveId: RES };
        const open = () => f.window.C3RebuildPreview.openChainRelayReserve(intent, f.opener);
        await open();
        try {
            await f.form(A).fire('submit');
            await tick();
            await f.form(A).fire('submit');
            assert.deepEqual(f.calls.map(call => call.method), ['GET', 'POST', 'PUT']);
        } finally {
            ack.resolve();
            await tick();
        }
        assert.equal(f.status.textContent, f.copy(readbackCommits ? 'saved' : 'saveUnconfirmed'));
        assert.deepEqual(f.frame.children, [f.meter, f.marker]);
        assert.equal(f.observed[1].acknowledged, false, 'GET cannot acknowledge the lost original PUT');
        await f.close.fire('click');
        await open();
        await f.form(A).fire('submit');
        assert.deepEqual(f.calls.map(call => [call.method, new URL(call.url).pathname]), [
            ['GET', reserveGet], ['POST', guidancePreviewPath], ['PUT', savePath], ['GET', reserveGet], ['GET', reserveGet],
        ]);
    });
}

const snapshotRefusals = [
    ['REBUILD_RESERVE_SNAPSHOT_MISSING', 'snapshotRequired'],
    ['REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH', 'snapshotProfileMismatch'],
    ['REBUILD_APPLIED_SNAPSHOT_ACCOUNT_STATE', 'snapshotAccountState'],
];

for (const [code, key] of snapshotRefusals) {
    test(`reserve Save, reserve Preview and ordinary scoped Preview show bounded ${code} only on 409`, async () => {
        const savePath = `/api/cascade/rebuild/relay-reserve/${A}`, previewPath = '/api/cascade/rebuild/preview';
        let error, status;
        const f = await reserveDialogFixture((method, path, body) => {
            if (method === 'GET' && path === reserveGet) return [{ chains: [reserveRow(A, { snapshotMissing: true }), reserveRow(B, { reserveNodeId: RES })] }];
            if (method === 'POST' && path === previewPath && body.intent === 'reserve-add-observation') {
                assert.deepEqual(body, proposalBody);
                return [readyReserve];
            }
            assert.ok(path === savePath || path === previewPath);
            assert.deepEqual([method, body], path === savePath ? ['PUT', { nodeId: RES }] : ['POST', { linkId: B }]);
            return [{ error }, status];
        });
        const labels = f.window._networkRebuildPreviewI18n;
        const warning = f.elements.get('rebuildPreviewWarning');
        const localized = f.copy(key);
        const expectPreview = async (button, expected) => {
            const attempt = button.fire('click');
            await tick();
            assert.equal(f.preview.open, true);
            assert.equal(f.elements.get('rebuildPreviewApply').hidden, true);
            assert.equal(warning.textContent, expected);
            f.elements.get('rebuildPreviewCancel').onclick();
            await attempt;
        };
        for (const [replyStatus, message, expose] of [
            [409, localized, true],
            [409, '<b>profile disagreement</b>', true],
            [409, 'x'.repeat(512), true],
            [409, 'x'.repeat(513), false],
            [409, 'invalid\ncontrol', false],
            [409, 'invalid\u202econtrol', false],
            [409, ' ', false],
            [422, localized, false],
        ]) {
            error = { code, message };
            status = replyStatus;
            await f.opener.fire('click');
            const edit = f.form(A);
            edit.elements.nodeId.value = RES;
            await edit.fire('submit');
            await tick();
            assert.equal(f.status.textContent, expose ? message : f.copy('saveRefused'));
            assert.equal(edit.elements.nodeId.value, RES);
            assert.equal(reserveButton(edit, 'snapshot'), undefined);
            await expectPreview(reserveButton(f.form(B), 'preview'), expose ? message : labels.unavailable);
            await f.close.fire('click');
            await expectPreview(f.linkButton, expose ? message : labels.unavailable);
            assert.equal(f.window.C3RebuildPreview.describePreviewFailure(status, error)?.message, expose ? message : undefined,
                'map Preview can use the same typed refusal without enabling it for Apply');
            assert.equal(f.window.C3RebuildPreview.describeOperationFailure(status, error), null,
                'unrelated Apply and DELETE do not interpret these Preview/Save errors');
        }
        assert.deepEqual(f.calls.filter(call => call.method !== 'GET').map(call => new URL(call.url).pathname),
            Array.from({ length: 8 }, () => [previewPath, savePath, previewPath, previewPath]).flat());
    });
}

for (const [code, key] of [...snapshotRefusals, ['REBUILD_RESERVE_IDENTITY_UNPINNED', 'identityRequired']]) {
    test(`bound reserve handoff allows only a later manual Save after ${code}`, async () => {
        let desired = null, gatewayId = H, attempts = 0;
        const savePath = `/api/cascade/rebuild/relay-reserve/${A}`;
        const f = await reserveDialogFixture((method, path, body) => {
            if (method === 'GET' && path === reserveGet) return [{ chains: [
                reserveRow(A, { gatewayId, reserveNodeId: desired, snapshotMissing: true }),
                reserveRow(B, { snapshotMissing: true }),
            ] }];
            if (method === 'POST' && path === guidancePreviewPath) {
                assert.deepEqual(body, proposalBody);
                return [readyReserve];
            }
            assert.deepEqual([method, path, body], ['PUT', savePath, { nodeId: RES }]);
            if (++attempts === 1) return [{ error: { code, message: f.copy(key) } }, 409];
            desired = RES;
            return [{ success: true }];
        });
        const intent = { relayId: R, linkId: A, gatewayId: G, reserveId: RES };
        const open = () => f.window.C3RebuildPreview.openChainRelayReserve(intent, f.opener);
        await open();
        assert.equal(f.form(A), undefined, 'a flag on a row with the wrong gateway is not authority');
        assert.equal(f.form(B), undefined, 'an eligible sibling row is not authority for the handoff');
        await f.close.fire('click');
        gatewayId = G;
        await open();
        const row = f.form(A);
        await row.fire('submit');
        await tick();
        assert.equal(f.status.textContent, f.copy(key));
        assert.equal(row.elements.nodeId.value, RES);
        assert.equal(desired, null);
        assert.equal(attempts, 1, 'refused Save is not replayed automatically');
        assert.equal(reserveButton(row, 'save').getAttribute('aria-disabled'), 'false');
        await row.fire('submit');
        await tick();
        assert.equal(f.status.textContent, f.copy('saved'));
        assert.notEqual(f.observed[1].id, f.observed[3].id);
        assert.deepEqual(f.calls.filter(call => call.method !== 'GET').map(call => new URL(call.url).pathname),
            [guidancePreviewPath, savePath, guidancePreviewPath, savePath]);
    });
}

test('all explicit chain-builder locale keys and interpolation slots match', () => {
    const leaves = (catalogue, prefix = '') => Object.keys(catalogue).sort().flatMap(key => {
        const value = catalogue[key];
        return value && typeof value === 'object' && !Array.isArray(value)
            ? leaves(value, `${prefix}${key}.`) : [[`${prefix}${key}`, value]];
    });
    const shape = catalogue => leaves(catalogue).map(([key, value]) => {
        assert.equal(typeof value, 'string', key);
        return [key, (value.match(/\{\w+\}/g) ?? []).sort()];
    });
    const english = new Map(leaves(words));
    for (const locale of ['ru', 'zh-CN']) {
        const translated = require(`../src/locales/${locale}.json`).network.map.chainBuilder;
        assert.deepEqual(shape(translated), shape(words));
        for (const [key, value] of leaves(translated)) assert.notEqual(value, english.get(key), `${locale} ${key}`);
    }
});
