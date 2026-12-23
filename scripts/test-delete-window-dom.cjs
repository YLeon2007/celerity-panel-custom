'use strict';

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
const third = '000000000000000000000005', other = '000000000000000000000006', unrelated = '000000000000000000000007';
const op = '91000000-2345-4abc-8967-000000000001';
const nextOp = '91000000-2345-4abc-8967-000000000002';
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
    const elements = new Map();
    let stockModal = null;
    const document = {
        getElementById: id => elements.get(id) || null,
        querySelector: selector => selector === 'dialog[open]' ? (dialog.open ? dialog : stockModal) : null,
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
            const reply = Promise.withResolvers();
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
    return { open: options => window.C3DeleteWindow.open(options), part, dialog, copy, requests, graphs, destroyed,
        trigger, document, action, showStock: () => { stockModal = { open: true }; }, hideStock: () => { stockModal = null; },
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

test('each chain button waits for a bound receipt, a separate absence proof and a fresh original report', async () => {
    const ui = fixture();
    const calls = [], receipt = Promise.withResolvers();
    ui.open({ kind: 'node', id: node, proceed: () => assert.fail('chain must not invoke node delete'), chainStep(id) {
        calls.push(id);
        return calls.length === 1 ? receipt.promise : receiptFor(id, nextOp);
    } });
    await ui.read(0, ordered);
    const old = ui.action('chain');
    assert.ok(old.textContent.includes('Hop 1'));
    assert.deepEqual(calls, []);
    old.click();
    old.click();
    assert.deepEqual(calls, [first]);
    assert.equal(ui.dialog.open, false);
    assert.equal(ui.requests.length, 1);
    receipt.resolve(receiptFor(first));
    await tick();
    assert.equal(ui.requests[1].url, `/panel/delete-precheck/link/${first}`);
    await ui.read(1, absent(first));
    assert.deepEqual(calls, [first]);
    assert.equal(ui.action('chain'), undefined);
    assert.equal(ui.requests[2]?.url, `/panel/delete-precheck/node/${node}`);
    await ui.read(2, report('node', node, { links: [{ ...links[1], label: 'Fresh hop 2' }], hosts,
        chain: { state: 'ordered', steps: [second] }, actions: ordered.actions }));
    const next = ui.action('chain');
    assert.notEqual(next, old);
    assert.ok(next.textContent.includes('Fresh hop 2'));
    old.click();
    assert.deepEqual(calls, [first]);
    next.click();
    await tick();
    assert.equal(ui.requests[3].url, `/panel/delete-precheck/link/${second}`);
    await ui.read(3, absent(second));
    assert.deepEqual(calls, [first, second]);
    assert.equal(ui.action('chain'), undefined);
    assert.equal(ui.action('standard'), undefined);
    assert.equal(ui.requests[4]?.url, `/panel/delete-precheck/node/${node}`);
    await ui.read(4, report('node', node));
    assert.ok(ui.action('refresh'));
    ui.action('refresh').click();
    assert.equal(ui.requests[5].url, `/panel/delete-precheck/node/${node}`);
    await ui.read(5, report('node', node));
    assert.ok(ui.action('standard'));
    assert.deepEqual(calls, [first, second]);
});

test('unknown, mismatched and unconfirmed chain outcomes freeze the original target without replay', async () => {
    for (const [stock, readback, expectedReads] of [
        [{ ...receiptFor(first), status: 'unknown' }, null, 1],
        [receiptFor(second), null, 1],
        [{ ...receiptFor(first), kind: 'apply' }, null, 1],
        [{ kind: 'delete', linkId: first, status: 'succeeded' }, null, 1],
        [receiptFor(first, 'not-a-uuid'), null, 1],
        [receiptFor(first, `${op}\n`), null, 1],
        [{ ...receiptFor(first), error: { code: 'unknown' } }, null, 1],
        [receiptFor(first), report('link', first), 2],
        [receiptFor(first), absent(second), 2],
        [receiptFor(first), { ...absent(first), blockers: ['inventory-incomplete'] }, 2],
    ]) {
        const ui = fixture();
        let calls = 0;
        const chainStep = () => { calls++; if (!readback) ui.showStock(); return stock; };
        ui.open({ kind: 'node', id: node, chainStep });
        await ui.read(0, ordered);
        ui.action('chain').click();
        await tick();
        if (readback) await ui.read(1, readback);
        else assert.equal(ui.dialog.open, false, 'must not cover the original stock status');
        ui.hideStock();
        ui.open({ kind: 'node', id: node, chainStep });
        assert.equal(ui.part('Target').textContent, ordered.target.label);
        assert.equal(ui.part('Status').textContent, ui.copy.chainUnknown);
        assert.equal(ui.part('Actions').children.length, 0);
        assert.equal(ui.requests.length, expectedReads);
        const statusLink = ui.part('Body').children.find(row => row.tagName === 'a');
        if (stock.linkId === first && stock.kind === 'delete' && stock.operationId === op) {
            assert.equal(statusLink?.href, `/api/cascade/rebuild/operations/${op}/journal`);
            assert.ok(statusLink.textContent.includes(op));
        } else assert.equal(statusLink, undefined);
        ui.cancel();
        ui.open({ kind: 'link', id: second, chainStep });
        assert.equal(ui.action('chain'), undefined, 'do not reopen another step from the frozen plan');
        assert.equal(ui.requests.length, expectedReads);
        ui.cancel();
        ui.open({ kind: 'node', id: other, proceed: () => calls++ });
        assert.equal(ui.action('standard'), undefined, 'an endpoint cannot bypass the frozen plan even if the row disappears');
        assert.equal(ui.requests.length, expectedReads);
        ui.cancel();
        ui.open({ kind: 'node', id: unrelated, proceed: () => calls++ });
        await ui.read(expectedReads, report('node', unrelated));
        assert.ok(ui.action('standard'), 'the unrelated target remains available');
        assert.equal(calls, 1);
    }
});

test('a selected link removed first requires a separate original refresh and fresh evidence for the exact remaining link', async () => {
    const ui = fixture();
    const calls = [];
    const initial = report('link', first, { links, hosts, chain: ordered.chain, actions: ordered.actions });
    ui.open({ kind: 'link', id: first, chainStep: id => { calls.push(id); return receiptFor(id, calls.length === 1 ? op : nextOp); } });
    await ui.read(0, initial);
    ui.action('chain').click();
    await tick();
    await ui.read(1, absent(first));
    assert.equal(ui.action('chain'), undefined);
    await ui.read(2, absent(first));
    assert.equal(ui.action('chain'), undefined);
    await ui.read(3, report('link', second, { links: [links[1]], hosts }));
    assert.equal(ui.part('Target').textContent, initial.target.label);
    assert.match(ui.action('chain').textContent, /Hop 2/);
    assert.deepEqual(calls, [first]);
    ui.action('chain').click();
    await tick();
    await ui.read(4, absent(second));
    await ui.read(5, absent(first));
    assert.equal(ui.part('Status').textContent, ui.copy.chainFinishedAbsent);
    assert.equal(ui.part('Actions').children.length, 0);
    assert.deepEqual(ui.requests.map(({ method, url }) => [method, url]), [first, first, first, second, second, first]
        .map(id => ['GET', `/panel/delete-precheck/link/${id}`]));
    assert.deepEqual(calls, [first, second]);
});

test('rechecks reject a missing original node and a widened, reordered, missing or reattached remaining plan', async () => {
    const next = { ...links[1], id: third, source: other, target: node, label: 'Hop 3' };
    const before = { ...ordered, links: [...links, next], chain: { state: 'ordered', steps: [first, second, third] } };
    const candidates = [
        { ...absent(node), target: { ...absent(node).target, kind: 'node' } },
        { ...before, coverage: 'partial' },
        { ...before, links: [links[1], next], chain: { state: 'ordered', steps: [third, second] } },
        { ...before, links: [links[1], next, { ...links[0], id: other }], chain: { state: 'ordered', steps: [second, third, other] } },
        { ...before, links: [{ ...links[1], source: other }, next], chain: { state: 'ordered', steps: [second, third] } },
        report('node', node, { links: [links[1]] }),
    ];
    for (const fresh of candidates) {
        const ui = fixture();
        const calls = [];
        const options = { kind: 'node', id: node, chainStep: id => { calls.push(id); return receiptFor(id); } };
        ui.open(options);
        await ui.read(0, before);
        ui.action('chain').click();
        await tick();
        await ui.read(1, absent(first));
        assert.equal(ui.requests[2].url, `/panel/delete-precheck/node/${node}`);
        await ui.read(2, fresh);
        assert.equal(ui.part('Status').textContent, ui.copy.chainChanged);
        assert.equal(ui.part('Actions').children.length, 0);
        ui.cancel();
        ui.open(options);
        assert.equal(ui.part('Status').textContent, ui.copy.chainChanged);
        assert.equal(ui.action('chain'), undefined);
        assert.equal(ui.requests.length, 3);
        assert.deepEqual(calls, [first]);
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
    assert.equal(marks('rebuild-graph-cross').length, 0);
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
    const old = Promise.withResolvers();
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

test('a stock refusal does not request absence or expose a subsequent Preview', async () => {
    const ui = fixture();
    const calls = [];
    ui.open({ kind: 'node', id: node, chainStep: id => {
        calls.push(id);
        return { kind: 'delete', linkId: id, status: 'refused' };
    } });
    await ui.read(0, ordered);
    ui.action('chain').click();
    await tick();
    assert.deepEqual(calls, [first]);
    assert.equal(ui.requests.length, 1);
    assert.equal(ui.part('Status').textContent, ui.copy.chainRefused);
    assert.equal(ui.part('Actions').children.length, 0);
});

test('closing during independent readback freezes the original target and discards a late absence', async () => {
    const ui = fixture();
    ui.open({ kind: 'node', id: node, chainStep: receiptFor });
    await ui.read(0, ordered);
    ui.action('chain').click();
    await tick();
    assert.equal(ui.part('Status').textContent, ui.copy.chainChecking);
    ui.cancel();
    assert.ok(ui.requests[1].signal.aborted);
    await ui.read(1, absent(first));
    ui.open({ kind: 'node', id: node });
    assert.equal(ui.part('Status').textContent, ui.copy.chainUnknown);
    assert.equal(ui.action('chain'), undefined);
    assert.equal(ui.requests.length, 2);
});
