'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { t, getLocale } = require('../src/middleware/i18n');

const root = path.join(__dirname, '..');
const file = name => readFileSync(path.join(root, name), 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));
const report = (kind, id, overrides = {}) => ({
    version: 1, target: { kind, id, label: `Label ${id}`, presence: 'present' }, coverage: 'complete',
    dependencies: [], blockers: [], hosts: [], links: [], chain: { state: 'none', steps: [] },
    clientImpact: { kind: 'unknown' }, actions: { standard: true, unreachable: false, retire: false, chain: false },
    ...overrides,
});
const node = '000000000000000000000001', peer = '000000000000000000000002';
const first = '000000000000000000000003', second = '000000000000000000000004';
const third = '000000000000000000000005', other = '000000000000000000000006';
const op = '91000000-2345-4abc-8967-000000000001';
const receiptFor = (linkId, operationId = op) => ({ kind: 'delete', linkId, operationId, status: 'succeeded' });
const links = [
    { id: first, source: node, target: other, label: 'Hop 1' },
    { id: second, source: peer, target: node, label: 'Hop 2' },
];
const hosts = [node, peer].map((id, i) => ({ id, label: `Host ${i + 1}`, role: i ? 'bridge' : 'portal', disposition: 'not-verified' }));
const ordered = report('node', node, { links, hosts, blockers: ['NODE_LINK_DEPENDENCIES'],
    chain: { state: 'ordered', steps: [first, second] },
    actions: { standard: false, unreachable: false, retire: false, chain: true },
});
const absent = id => report('link', id, { target: { kind: 'link', id, label: id, presence: 'absent' },
    coverage: 'partial', blockers: ['target-absent'],
    actions: { standard: false, unreachable: false, retire: false, chain: false },
});

function fixture(lang = 'en', { realGraph = false, importGraph } = {}) {
    const source = file('public/js/delete-window.js');
    const partial = file('views/partials/delete-window.ejs');
    const requests = [], graphs = [], destroyed = [];
    const window = new EventTarget();
    window.location = { origin: 'https://fixture.invalid' };
    window._networkCsrfToken = 'A'.repeat(43);
    const elements = new Map();
    let stockModal = null;
    const document = {
        getElementById: id => elements.get(id) || null,
        querySelector: selector => selector === 'dialog[open]' ? (dialog.open ? dialog : stockModal)
            : selector === 'dialog[open]:not(#deleteWindow)' ? stockModal : null,
        createElement: tag => new Element(tag),
        createElementNS: (_ns, tag) => new Element(tag),
        createTextNode: value => String(value),
    };
    class Element extends EventTarget {
        constructor(tag) { super(); this.tagName = tag; this.children = []; this.text = ''; this.hidden = false;
            this.isConnected = true; this.open = false; this.dataset = {}; this.style = {}; this.attrs = new Map();
            this.clientWidth = 700; this.className = ''; this.classList = { add: value => { this.className += ` ${value}`; } }; }
        set textContent(text) { this.children = []; this.text = String(text); }
        get childElementCount() { return this.children.length; }
        get textContent() { return this.text + this.children.map(child => typeof child === 'string' ? child : child.textContent).join(''); }
        append(...nodes) { this.children.push(...nodes); }
        appendChild(node) { this.append(node); }
        setAttribute(name, value) { this.attrs.set(name, String(value)); }
        replaceChildren(...nodes) { this.children = []; this.text = ''; this.append(...nodes); }
        focus() { document.activeElement = this; }
        click() { if (!this.disabled) this.dispatchEvent(new Event('click')); }
        showModal() { this.open = true; this.shows = (this.shows || 0) + 1; }
        close() { this.open = false; queueMicrotask(() => this.dispatchEvent(new Event('close'))); }
    }
    for (const match of partial.matchAll(/<([a-z]+)[^>]*\bid="([^"]+)"/g)) elements.set(match[2], new Element(match[1]));
    const part = (suffix = '') => elements.get(`deleteWindow${suffix}`);
    const dialog = part();
    const copy = vm.runInNewContext(partial.match(/^<%([\s\S]*?)%>/)[1] + '\ndeleteCopy', {
        t: key => t(key, lang), locales: getLocale(lang), lang,
    });
    const copyNode = part('Copy');
    copyNode.textContent = JSON.stringify(copy);
    const trigger = new Element('button');
    trigger.focus();
    function graphModule() {
        // Execute the real Preview, card, curve and DOM helpers from source.
        // Only browser layout primitives and the vendored Dagre layout are modeled.
        const loadSource = (name, bindings, exports) => vm.runInNewContext(
            file(`public/js/network/src/${name}.js`).replace(/^import [^\n]+\n/gm, '').replace(/^export /gm, '') + '\n' + exports,
            { document, Node: Element, ...bindings });
        const dom = loadSource('ui/dom', {}, '({ h, svg, clear })');
        const card = loadSource('views/graph-card', { ...dom,
            roleTag: (role, label) => dom.h(`span.nm-role.${role}`, null, label), dot: state => dom.h(`span.nm-dot.${state}`),
        }, '({ CARD_W, CARD_H, renderGraphCard, graphCurve })');
        const edgeLanes = loadSource('views/edge-lanes', {}, 'edgeLanes');
        const cytoscape = ({ elements }) => ({ layout: () => ({ run() {} }),
            nodes: () => elements.filter(el => el.group === 'nodes').map(({ data }, i) => ({
                id: () => data.id, position: () => ({ x: i * 260, y: i * 20 }),
            })), destroy() {},
        });
        cytoscape.use = () => {};
        return loadSource('views/preview-graph', { ...dom, ...card, edgeLanes, cytoscape, cytoscapeDagre: {},
            ResizeObserver: class { observe() {} disconnect() {} },
        }, '({ mount })');
    }
    vm.runInNewContext(source.replace(/\bimport\(/g, 'importPreviewModule('), {
        window, document, URL, TextDecoder, AbortController, setTimeout, clearTimeout,
        fetch(url, options) {
            const reply = withResolversForTest();
            requests.push({ url: String(url), ...options, reply: (body, status = 200) => reply.resolve(new Response(JSON.stringify(body), {
                status, headers: { 'Content-Type': 'application/json' },
            })) });
            return reply.promise; // Intentionally ignores AbortSignal.
        },
        async importPreviewModule(url) {
            assert.match(String(url), /^\/js\/network\/dist\/preview-graph\.js\?v=(?:DELETE_GRAPH_REV|[a-f0-9]+)$/);
            if (importGraph) return importGraph();
            const actual = realGraph ? graphModule() : null;
            return { mount(container, graph, graphCopy, fail) {
                graphs.push(graph);
                const dispose = actual?.mount(container, graph, graphCopy, fail);
                return () => { dispose?.(); destroyed.push(graph); };
            } };
        },
    });
    const action = name => part('Actions').children.find(el => el.dataset.deleteAction === name);
    return { open: options => window.C3DeleteWindow.open(options),
        previewRefused: (...args) => window.C3DeleteWindow.previewRefused?.(...args), part, dialog, copy, requests, graphs, destroyed,
        trigger, document, action, showStock: () => { stockModal = { open: true }; }, hideStock: () => { stockModal = null; },
        changeSession: () => { window._networkCsrfToken = 'B'.repeat(43); }, pagehide: () => window.dispatchEvent(new Event('pagehide')),
        cancel: () => dialog.dispatchEvent(new Event('cancel', { cancelable: true })),
        read: async (index, body, status) => { requests[index].reply(body, status); await tick(); },
    };
}

test('one dialog replaces stale data, aborts its old GET, and restores focus without a handoff', async () => {
    const ui = fixture();
    const proceed = () => assert.fail('open/close must not invoke the writer');
    ui.open({ kind: 'node', id: node, proceed });
    assert.equal(ui.document.activeElement, ui.part('Close'));
    assert.equal(ui.action('standard'), undefined);
    ui.open({ kind: 'node', id: peer, proceed });
    assert.equal(ui.dialog.shows, 1);
    assert.equal(ui.requests[0].signal.aborted, true);
    await ui.read(1, report('node', peer));
    assert.match(ui.part('Target').textContent, new RegExp(peer));
    await ui.read(0, ordered);
    assert.match(ui.part('Target').textContent, new RegExp(peer));
    assert.equal(ui.action('chain'), undefined);
    ui.cancel();
    assert.equal(ui.dialog.open, false);
    assert.equal(ui.document.activeElement, ui.trigger);
    assert.deepEqual(ui.requests.map(({ method, url }) => [method, url]), [
        ['GET', `/panel/delete-precheck/node/${node}`], ['GET', `/panel/delete-precheck/node/${peer}`],
    ]);
});

test('a displayed stock Preview refusal rereads once after dismissal without sending another Preview', async () => {
    const ui = fixture('ru');
    const done = withResolversForTest();
    const reason = 'На сервере нельзя проверить профиль';
    const calls = [];
    ui.open({ kind: 'node', id: node, chainStep: id => { calls.push(id); ui.showStock(); return done.promise; } });
    await ui.read(0, ordered);
    ui.action('chain').click();
    ui.previewRefused(second, 'unrelated');
    ui.previewRefused(first, reason);
    assert.equal(ui.requests.length, 1);
    ui.hideStock();
    done.resolve();
    await tick();
    assert.equal(ui.requests.length, 2);
    assert.equal(ui.requests[1].url, `/panel/delete-precheck/node/${node}`);
    await ui.read(1, ordered);
    assert.equal(ui.part('Status').textContent, reason);
    assert.equal(ui.action('chain'), undefined);
    assert.deepEqual(calls, [first]);
});

test('a failed fresh read keeps the stock Preview refusal and offers no action', async () => {
    const ui = fixture('ru');
    const done = withResolversForTest();
    const reason = 'На сервере нельзя проверить профиль';
    const calls = [];
    const options = { kind: 'link', id: first, unreachable: () => { calls.push(first); ui.showStock(); return done.promise; } };
    const value = report('link', first, { links, actions: { ...ordered.actions, chain: false, unreachable: true } });
    ui.open(options);
    await ui.read(0, value);
    ui.action('unreachable').click();
    ui.previewRefused(first, reason);
    assert.equal(ui.dialog.open, false);
    assert.equal(ui.requests.length, 1);
    ui.hideStock();
    done.resolve();
    await tick();
    assert.equal(ui.dialog.open, true);
    await ui.read(1, {}, 503);
    assert.equal(ui.part('Status').textContent, reason);
    assert.equal(ui.part('Body').textContent, 'Свежие данные прочитать не удалось.');
    assert.equal(ui.part('Actions').childElementCount, 0);
    assert.deepEqual(calls, [first]);
    const check = ['GET', `/panel/delete-precheck/link/${first}`];
    assert.deepEqual(ui.requests.map(({ method, url }) => [method, url]), [check, check]);
    ui.cancel();
    ui.open(options);
    await ui.read(2, value);
    assert.equal(ui.part('Status').textContent, ui.copy.ready);
    assert.ok(ui.action('unreachable'));
    assert.deepEqual(ui.requests.map(({ method, url }) => [method, url]), [check, check, check]);
    assert.deepEqual(calls, [first]);
});

test('known exit refusal paints the exact link and names its owner, without repeating unverified on every card', async () => {
    const ui = fixture('ru', { realGraph: true });
    const result = report('link', first, { hosts: hosts.map(host => ({ ...host, flag: '🇱🇻' })), links,
        blockers: ['exit-in-use'], exitRefusals: [{ linkId: first, portalNames: ['Ingress owner'] }],
        actions: { standard: false, unreachable: false, retire: false, chain: false } });
    ui.open({ kind: 'link', id: first, proceed: () => assert.fail('known exit refusal') });
    await ui.read(0, result);
    assert.equal(ui.action('standard'), undefined);
    assert.match(ui.part('Status').textContent, /Ingress owner/);
    assert.equal(ui.graphs[0].edges.find(edge => edge.id === first).state, 'blocking');
    assert.equal(ui.graphs[0].nodes.find(row => row.id === node).flag, '🇱🇻');
    assert.match(ui.part('Graph').textContent, /Hop 1/);
    assert.equal(ui.part('Body').textContent.split(ui.copy.dispositions['not-verified']).length, 2);
});

test('single-step chain handoff with an exit refusal binds the roster and current session', async () => {
    for (const outcome of ['graph-changed', 'not-dispatched']) {
        const ui = fixture();
        const lifecycle = withResolversForTest();
        const previewEdges = links.map(link => ({ ...link, state: link.id === second ? 'removed' : 'retained' }));
        let guard;
        ui.open({ kind: 'node', id: node, chainStep(id, receive) {
            assert.equal(id, second);
            guard = receive;
            return lifecycle.promise;
        } });
        await ui.read(0, { ...ordered, blockers: ['exit-in-use'],
            exitRefusals: [{ linkId: first, portalNames: ['Ingress owner'] }], chain: { state: 'ordered', steps: [second] } });
        ui.action('chain').click();
        assert.equal(ui.part().open, false, 'stock Preview owns the intentional handoff');
        assert.equal(guard?.current?.(), true, 'handoff must carry a live dispatch guard');
        assert.equal(guard.matchesGraph({ edges: [...previewEdges].reverse() }), true);
        assert.equal(guard.matchesGraph({ edges: [previewEdges[1]] }), false);
        assert.equal(guard.matchesGraph({ edges: [{ ...previewEdges[0], state: 'removed' }, previewEdges[1]] }), false);
        assert.equal(guard.matchesGraph({ edges: [{ ...previewEdges[0], target: peer }, previewEdges[1]] }), false);
        if (outcome === 'not-dispatched') {
            ui.changeSession();
            assert.equal(guard.current(), false);
        }
        lifecycle.resolve({ kind: 'delete', linkId: second, status: outcome });
        await tick();
        assert.equal(guard.current(), false);
        assert.equal(ui.part().open, true);
        assert.equal(ui.part('Status').textContent, outcome === 'graph-changed' ? ui.copy.chainChanged : ui.copy.chainSessionChanged);
        assert.equal(ui.action('chain'), undefined);
        assert.equal(ui.requests.length, 1, 'no automatic readback or continuation');
    }
});

test('the localized deletion lead names both records and separates blocking dependencies from the full link list', async () => {
    for (const [lang, label, firstLabel, lead, dependencies, allLinks] of [
        ['ru', 'Северный выход', 'Релей → выход', 'Чтобы удалить «Северный выход», сначала удалите связь «Релей → выход».',
            'Мешает удалению', 'Все связи по данным панели'],
        ['en', 'North exit', 'Relay to exit', 'To delete “North exit”, first remove the link “Relay to exit”.',
            'What blocks deletion', 'All links recorded by the panel'],
        ['zh-CN', '北方出口', '中继到出口', '要删除「北方出口」，请先移除链路「中继到出口」。',
            '阻碍删除的项目', '面板记录的所有链路'],
    ]) {
        const ui = fixture(lang);
        ui.open({ kind: 'node', id: node, chainStep: () => assert.fail('display only') });
        await ui.read(0, { ...ordered, target: { ...ordered.target, label },
            dependencies: [{ kind: 'incident-link', id: first, label: firstLabel }],
            links: [{ ...links[0], label: firstLabel }, links[1]] });
        assert.equal(ui.part('Status').textContent, lead, lang);
        assert.deepEqual(ui.part('Body').children.filter(row => row.tagName === 'h3').slice(0, 2).map(heading => heading.textContent),
            [dependencies, allLinks], lang);
        if (lang === 'ru') {
            assert.equal(ui.copy.graph.roles.relay, 'Релей');
            assert.match(ui.copy.reasons['retire-required'], /выводом релея из эксплуатации/);
        } else {
            assert.doesNotMatch(JSON.stringify(ui.copy), /\bRebuild\b/i);
        }
        ui.cancel();
    }
});

test('unavailable, truncated, and blocked reports have distinct human copy and no action', async () => {
    const ui = fixture('zh-CN');
    const options = { kind: 'node', id: node, proceed: () => assert.fail('must not hand off'), unreachable: () => assert.fail('must not hand off') };
    ui.open(options);
    await ui.read(0, report('node', peer));
    assert.equal(ui.part('Status').textContent, ui.copy.unavailable);
    ui.open(options);
    await ui.read(1, report('node', node, { coverage: 'partial' }));
    assert.equal(ui.part('Status').textContent, ui.copy.truncated);
    assert.equal(ui.part('Actions').children.length, 0);
    ui.open(options);
    const unknownCode = 'JOURNAL_NOT_ATTESTED';
    await ui.read(2, report('node', node, { blockers: [unknownCode],
        actions: { standard: false, unreachable: false, retire: false, chain: false },
        chain: { state: 'ambiguous', steps: [] },
    }));
    assert.equal(ui.part('Status').textContent, ui.copy.blocked);
    assert.ok(ui.part('Body').textContent.includes(ui.copy.reasonUnknown));
    assert.ok(!ui.part('Body').textContent.includes(unknownCode));
    assert.ok(ui.part('Codes').textContent.includes(unknownCode));
    assert.equal(ui.part('Actions').children.length, 0);
});

test('HTTP errors and oversized reports never grant a handoff', async () => {
    const ui = fixture();
    const options = { kind: 'node', id: node, proceed: () => assert.fail('must not hand off') };
    ui.open(options);
    await ui.read(0, report('node', node), 503);
    assert.equal(ui.part('Status').textContent, ui.copy.unavailable);
    ui.open(options);
    await ui.read(1, { ...report('node', node), extra: 'x'.repeat(300_000) });
    assert.equal(ui.part('Status').textContent, ui.copy.unavailable);
    assert.equal(ui.action('standard'), undefined);
});

test('ordinary, unreachable, and retirement callbacks require their own explicit click', async () => {
    const ui = fixture('ru');
    const calls = [];
    const options = { kind: 'node', id: node, proceed: () => calls.push('proceed'), unreachable: () => calls.push('unreachable') };
    ui.open(options);
    await ui.read(0, report('node', node));
    ui.cancel();
    assert.deepEqual(calls, []);
    ui.open(options);
    await ui.read(1, report('node', node, { actions: { standard: false, unreachable: true, retire: false, chain: false } }));
    ui.action('unreachable').click();
    assert.deepEqual(calls, ['unreachable']);
    ui.open(options);
    await ui.read(2, report('node', node, { actions: { standard: false, unreachable: false, retire: true, chain: false } }));
    ui.action('retire').click();
    assert.deepEqual(calls, ['unreachable', 'proceed']);
    ui.open(options);
    await ui.read(3, report('node', node));
    ui.action('standard').click();
    assert.deepEqual(calls, ['unreachable', 'proceed', 'proceed']);
    assert.equal(ui.requests.length, 4);
});

test('chain hands off only its first step and never resumes or reads until a fresh explicit opening', async () => {
    const ui = fixture();
    const pending = withResolversForTest(), calls = [];
    const options = { kind: 'link', id: second, proceed: () => assert.fail('out-of-order target'),
        unreachable: () => assert.fail('chain must not skip to fallback'),
        chainStep: id => { calls.push(id); return pending.promise; } };
    ui.open(options);
    await ui.read(0, report('link', second, { ...ordered, target: report('link', second).target,
        actions: { ...ordered.actions, standard: true, unreachable: true } }));
    assert.deepEqual(ui.part('Actions').children.map(row => row.dataset.deleteAction), ['chain']);
    const firstButton = ui.action('chain');
    firstButton.click();
    firstButton.click();
    assert.deepEqual(calls, [first]);
    assert.equal(ui.dialog.open, false);
    pending.resolve(receiptFor(first));
    await tick();
    assert.equal(ui.requests.length, 1);
    assert.equal(ui.dialog.open, false);
    ui.open(options);
    await ui.read(1, report('link', second, { links: [{ ...links[1], label: 'Fresh hop' }] }));
    assert.ok(ui.action('standard'));
    assert.equal(ui.action('chain'), undefined);
    assert.deepEqual(calls, [first]);
});

test('stock success, refusal and unconfirmed outcomes never trigger a second handoff or an advisory read', async () => {
    for (const [stock, fail] of [
        [receiptFor(first), false],
        [{ ...receiptFor(first), status: 'unknown' }, false],
        [{ kind: 'delete', linkId: first, status: 'refused' }, false],
        [receiptFor(second), false],
        [undefined, true],
    ]) {
        const ui = fixture();
        const calls = [];
        const opts = { kind: 'node', id: node, chainStep: id => {
            calls.push(id);
            ui.showStock();
            return fail ? Promise.reject(Error('lost stock reply')) : Promise.resolve(stock);
        } };
        ui.open(opts);
        await ui.read(0, ordered);
        ui.action('chain').click();
        await tick();
        assert.equal(ui.dialog.open, false);
        assert.equal(ui.open(opts), false, 'do not cover the original stock status');
        assert.equal(ui.requests.length, 1);
        ui.hideStock();
        ui.open(opts);
        await ui.read(1, { ...ordered, blockers: ['operation-unknown'],
            actions: { standard: false, unreachable: false, retire: false, chain: false },
            operation: { id: op, status: 'journal' } });
        assert.equal(ui.part('Status').textContent, ui.copy.reasons['operation-unknown']);
        assert.equal(ui.part('Actions').children.length, 0);
        const statusLink = ui.part('Body').children.find(row => row.tagName === 'a');
        assert.equal(statusLink.href, `/api/cascade/rebuild/operations/${op}/journal`);
        assert.deepEqual(calls, [first]);
    }
});

test('explicit reopening obeys the new server order and cannot show old steps while reading', async () => {
    const ui = fixture();
    const calls = [];
    const opts = { kind: 'node', id: node, chainStep: id => calls.push(id), proceed: () => calls.push(node) };
    const thirdLink = { id: third, source: other, target: node, label: 'New server choice' };
    ui.open(opts);
    await ui.read(0, ordered);
    const old = ui.action('chain');
    old.click();
    ui.open(opts);
    assert.equal(ui.action('chain'), undefined);
    assert.equal(ui.action('standard'), undefined);
    await ui.read(1, { ...ordered, links: [thirdLink, ...links], chain: { state: 'ordered', steps: [third, second, first] } });
    assert.match(ui.action('chain').textContent, /New server choice/);
    old.click();
    assert.deepEqual(calls, [first]);
    ui.action('chain').click();
    assert.deepEqual(calls, [first, third]);
    ui.open(opts);
    await ui.read(2, { ...ordered, coverage: 'partial' });
    assert.equal(ui.action('chain'), undefined);
    assert.equal(ui.action('standard'), undefined);
    assert.ok(ui.requests.every(row => row.method === 'GET' && row.url === `/panel/delete-precheck/node/${node}`));
});

test('a proven step offers a single explicit GET for the original object and renders the new order', async () => {
    const ui = fixture('ru');
    const pending = withResolversForTest();
    const calls = [];
    let followup;
    ui.open({ kind: 'node', id: node, chainStep: (id, fromReceipt) => {
        calls.push(id);
        followup = fromReceipt?.(receiptFor(id));
        return pending.promise;
    } });
    await ui.read(0, ordered);
    ui.action('chain').click();
    assert.equal(followup?.label, 'Проверить снова');
    assert.equal(followup.target, ordered.target.label);
    assert.equal(ui.dialog.open, false);
    assert.equal(ui.requests.length, 1);
    followup.open();
    followup.open();
    pending.resolve();
    await tick();
    assert.deepEqual(ui.requests.map(({ method, url }) => [method, url]),
        Array(2).fill(['GET', `/panel/delete-precheck/node/${node}`]));
    assert.equal(ui.action('chain'), undefined, 'do not reuse the old plan while reading');
    await ui.read(1, { ...ordered, links: [links[1]], chain: { state: 'ordered', steps: [second] } });
    assert.match(ui.action('chain').textContent, /Hop 2/);
    assert.deepEqual(calls, [first]);
});

test('a proved deletion of the original link has the stock absence text and no follow-up', async () => {
    const ui = fixture();
    let followup;
    ui.open({ kind: 'link', id: first, chainStep: (id, fromReceipt) => { followup = fromReceipt?.(receiptFor(id)); } });
    await ui.read(0, { ...ordered, target: report('link', first).target });
    ui.action('chain').click();
    await tick();
    assert.deepEqual({ ...followup }, { absent: ui.copy.absent });
    assert.equal(ui.dialog.open, false);
    assert.equal(ui.requests.length, 1);
});

test('an independently removed original or a session change during recheck cannot show another action', async () => {
    for (const changed of [false, true]) {
        const ui = fixture();
        let followup;
        ui.open({ kind: 'link', id: second, chainStep: (id, receive) => {
            followup = receive(receiptFor(id));
            if (followup) followup.open();
        } });
        await ui.read(0, { ...ordered, target: report('link', second).target });
        ui.action('chain').click();
        assert.equal(ui.requests.length, 2);
        assert.equal(ui.requests[1].url, `/panel/delete-precheck/link/${second}`);
        if (changed) ui.changeSession();
        await ui.read(1, changed ? report('link', second) : absent(second));
        assert.equal(ui.dialog.open, !changed);
        if (!changed) assert.equal(ui.part('Status').textContent, ui.copy.absent);
        assert.equal(ui.part('Actions').childElementCount, 0);
    }
});

test('wrong, missing or ambiguous receipts and stale choices never grant a recheck', async () => {
    for (const [mode, receipt] of [
        ['unknown', { ...receiptFor(first), status: 'unknown' }],
        ['refused', { ...receiptFor(first), status: 'refused' }],
        ['lost', undefined], ['wrong link', receiptFor(second)], ['no operation', receiptFor(first, null)],
        ['closed', receiptFor(first)], ['switched object', receiptFor(first)], ['reopened', receiptFor(first)],
        ['different session', receiptFor(first)], ['page left', receiptFor(first)],
    ]) {
        const ui = fixture();
        const stock = withResolversForTest();
        let receive;
        const options = { kind: 'node', id: node, chainStep: (_id, fromReceipt) => { receive = fromReceipt; return stock.promise; } };
        ui.open(options);
        await ui.read(0, ordered);
        ui.action('chain').click();
        const followup = receive?.(receipt);
        if (['closed', 'switched object', 'reopened', 'different session', 'page left'].includes(mode)) {
            assert.ok(followup?.open, mode);
            if (mode === 'switched object') ui.open({ ...options, id: peer });
            if (mode === 'reopened') ui.open(options);
            if (mode === 'different session') ui.changeSession();
            if (mode === 'page left') ui.pagehide();
            if (mode === 'closed') { stock.resolve(); await tick(); }
            const n = ui.requests.length;
            followup.open();
            assert.equal(ui.requests.length, n, mode);
            if (n === 2) await ui.read(1, report('node', mode === 'switched object' ? peer : node));
        } else {
            assert.equal(followup, undefined, mode);
            assert.equal(ui.requests.length, 1, mode);
        }
        stock.resolve();
        await tick();
    }
});

test('an absent target reports row absence without treating it as the original settlement', async () => {
    const ui = fixture();
    ui.open({ kind: 'link', id: first, proceed: () => assert.fail('absent row cannot be deleted') });
    await ui.read(0, absent(first));
    assert.equal(ui.part('Status').textContent, ui.copy.absent);
    assert.equal(ui.part('Actions').children.length, 0);
    assert.equal(ui.requests.length, 1);
});

const threeLinks = [...links, { id: third, source: '000000000000000000000007', target: peer, label: 'Hop 3' }];
const linkChain = (id, remaining = threeLinks) => report('link', id, {
    links: remaining, chain: { state: 'ordered', steps: remaining.map(link => link.id) },
    actions: { standard: true, unreachable: false, retire: false, chain: true },
});
const originalFor = id => ({ ...receiptFor(id), expectedPreview: 'a'.repeat(128) });

test('Part 2: an original checked receipt refreshes the pinned last-link selector, without previewing the next link', async () => {
    const ui = fixture();
    const inFlight = withResolversForTest(), invoked = [];
    let acknowledge;
    ui.open({ kind: 'link', id: second, chainStep: (id, receive) => {
        invoked.push(id);
        acknowledge = receive;
        return inFlight.promise;
    } });
    await ui.read(0, linkChain(second));
    ui.action('chain').click();
    assert.deepEqual(invoked, [first]);
    assert.equal(ui.requests.length, 1, 'no successor read before original acknowledgement');
    const receipt = originalFor(first);
    acknowledge(receipt);
    inFlight.resolve(receipt);
    await tick();
    assert.equal(ui.requests[1]?.url, `/panel/delete-precheck/link/${third}`, 'the original last step remains the read anchor');
    await ui.read(1, linkChain(third, [{ ...links[1], label: 'Relabelled survivor' }, threeLinks[2]]));
    assert.equal(ui.dialog.open, true);
    assert.match(ui.action('chain')?.textContent, /Relabelled survivor/);
    assert.deepEqual(invoked, [first], 'rendering the next step is not consent or a Preview');
});

test('Part 2: closing and reopening rejects a late original receipt and its stale action', async () => {
    const ui = fixture();
    const prior = withResolversForTest(), replacement = withResolversForTest(), called = [];
    let receivePrior, receiveCurrent;
    ui.open({ kind: 'link', id: second, chainStep(id, receive) { called.push(id); receivePrior = receive; return prior.promise; } });
    await ui.read(0, linkChain(second));
    const staleButton = ui.action('chain');
    staleButton.click();
    ui.part('Close').click();
    ui.open({ kind: 'link', id: first, chainStep(id, receive) { called.push(id); receiveCurrent = receive; return replacement.promise; } });
    await ui.read(1, linkChain(first));
    staleButton.click();
    assert.deepEqual(called, [first]);
    ui.action('chain').click();
    assert.deepEqual(called, [first, first]);
    assert.equal(receivePrior.current(), false);
    assert.equal(receivePrior(originalFor(first)), false);
    prior.resolve(originalFor(first));
    await tick();
    assert.equal(ui.requests.length, 2);
    assert.equal(ui.part('Status').textContent, ui.copy.chainWaiting);
    assert.equal(receiveCurrent.current(), true);
    const fresh = { ...originalFor(first), operationId: '91000000-2345-4abc-8967-000000000002' };
    assert.equal(receiveCurrent(fresh), true);
    replacement.resolve(fresh);
    await tick();
    assert.equal(ui.requests[2].url, `/panel/delete-precheck/link/${third}`);
    await ui.read(2, linkChain(third, threeLinks.slice(1)));
    assert.equal(ui.part('Status').textContent, ui.copy.chainNext);
});

test('Part 2: an obsolete successor read cannot replace a newer opening even if abort is ignored', async () => {
    const ui = fixture();
    ui.open({ kind: 'link', id: second, chainStep(id, receive) { const result = originalFor(id); receive(result); return result; } });
    await ui.read(0, linkChain(second));
    ui.action('chain').click();
    await tick();
    assert.equal(ui.requests[1].url, `/panel/delete-precheck/link/${third}`);
    ui.cancel();
    ui.open({ kind: 'node', id: node, proceed: () => assert.fail('no automatic action') });
    assert.equal(ui.requests[1].signal.aborted, true);
    await ui.read(2, report('node', node));
    await ui.read(1, linkChain(third, threeLinks.slice(1)));
    assert.equal(ui.part('Target').textContent, report('node', node).target.label);
    assert.ok(ui.action('standard'));
    assert.equal(ui.action('chain'), undefined);
});

test('Part 2: unavailable, partial, and unknown successor reads stop without falling back', async () => {
    const valid = linkChain(third, threeLinks.slice(1));
    for (const [body, status, reason] of [
        [{}, 503, 'refreshUnavailable'],
        [{ ...valid, coverage: 'partial' }, 200, 'truncated'],
        [{ ...valid, blockers: ['operation-unknown'], operation: { id: op, status: 'journal' },
            actions: { standard: false, unreachable: false, retire: false, chain: false } }, 200, 'operation-unknown'],
    ]) {
        const ui = fixture();
        ui.open({ kind: 'link', id: second, chainStep(id, receive) { const result = originalFor(id); receive(result); return result; },
            proceed: () => assert.fail('no ordinary fallback'), unreachable: () => assert.fail('no panel-only fallback') });
        await ui.read(0, linkChain(second));
        ui.action('chain').click();
        await tick();
        await ui.read(1, body, status);
        assert.equal(ui.part('Status').textContent, ui.copy[reason] || ui.copy.reasons[reason]);
        assert.equal(ui.part('Actions').childElementCount, 0);
        assert.ok(ui.part('Body').textContent.includes(ui.copy.chainReopen));
        assert.equal(ui.requests.length, 2);
    }
});

test('advisory graph selects only the requested node or link and is disposed on close', async () => {
    const ui = fixture('en', { realGraph: true });
    function descendants(element) {
        return [element, ...element.children.filter(child => typeof child !== 'string').flatMap(descendants)];
    }
    const boxes = () => descendants(ui.part('Graph'));
    const marks = (css) => boxes().filter(element => (element.className || element.attrs.get('class') || '').split(' ').includes(css));
    ui.open({ kind: 'node', id: node });
    await ui.read(0, ordered);
    assert.equal(ui.graphs[0].kind, 'remove-node');
    assert.deepEqual(Array.from(ui.graphs[0].nodes.filter(n => n.state === 'removed'), n => n.id), [node]);
    assert.equal(ui.graphs[0].edges.some(e => e.state === 'removed'), false);
    assert.equal(marks('rebuild-graph-node-cross').length, 1);
    assert.equal(marks('rebuild-graph-node-cross')[0].textContent, '×');
    assert.equal(marks('rebuild-graph-cross').length, 1);
    assert.equal(marks('rebuild-graph-cross')[0].textContent, '!');
    assert.deepEqual(Array.from(ui.graphs[0].edges.filter(e => e.state === 'blocking'), e => e.id), [first]);
    ui.cancel();
    assert.equal(ui.destroyed.length, 1);
    ui.open({ kind: 'link', id: second });
    await ui.read(1, report('link', second, { hosts, links }));
    assert.equal(ui.graphs[1].kind, 'remove-link');
    assert.deepEqual(Array.from(ui.graphs[1].edges.filter(e => e.state === 'removed'), e => e.id), [second]);
    assert.equal(ui.graphs[1].nodes.some(n => n.state === 'removed'), false);
    assert.equal(marks('rebuild-graph-node-cross').length, 0);
    assert.equal(marks('rebuild-graph-cross').length, 1);
    assert.equal(marks('rebuild-graph-cross')[0].textContent, '×');
    assert.ok(Number.isFinite(Number(marks('rebuild-graph-cross')[0].attrs.get('x'))));
});

test('a late graph import rejection cannot clear a reopened target', async () => {
    const old = withResolversForTest();
    let imports = 0;
    const ui = fixture('en', { importGraph: () => ++imports === 1 ? old.promise : {
        mount(container) { container.textContent = 'Second graph'; return () => {}; },
    } });
    ui.open({ kind: 'node', id: node });
    await ui.read(0, ordered);
    ui.open({ kind: 'node', id: peer });
    await ui.read(1, report('node', peer));
    assert.equal(ui.part('Graph').textContent, 'Second graph');
    old.reject(new Error('Obsolete import failed'));
    await tick();
    assert.equal(ui.part('Graph').hidden, false);
    assert.equal(ui.part('Graph').textContent, 'Second graph');
    assert.equal(ui.part('GraphFallback').hidden, true);
});

test('closing the advisory drops its pending read without replacing the stock modal', async () => {
    const ui = fixture();
    const opts = { kind: 'node', id: node, chainStep: () => { ui.showStock(); } };
    ui.open(opts);
    ui.cancel();
    assert.equal(ui.requests[0].signal.aborted, true);
    await ui.read(0, ordered);
    assert.equal(ui.dialog.open, false);
    ui.open(opts);
    await ui.read(1, ordered);
    ui.action('chain').click();
    assert.equal(ui.open(opts), false);
    assert.equal(ui.requests.length, 2);
});
