'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const vm = require('node:vm');
const { getLocale, t } = require('../src/middleware/i18n');

const shared = readFileSync(require.resolve('../public/js/rebuild-preview.js'), 'utf8');
const partial = readFileSync(require.resolve('../views/partials/rebuild-preview.ejs'), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));
const deferred = () => withResolversForTest();
const graph = { version: 1, kind: 'remove-link', nodes: [
    { id: 'portal', label: 'Preview portal', state: 'changed', role: 'portal', flag: '🇺🇸', status: 'online' },
    { id: 'gateway', label: 'Preview gateway', state: 'retained', role: 'bridge', flag: '', status: 'unknown' },
], edges: [{ id: 'selected', source: 'portal', target: 'gateway', state: 'removed' }] };
const report = { allowed: true, removal: true, previewId: 'a'.repeat(128), nodes: [{ nodeId: 'a'.repeat(24), role: 'portal',
    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }] };

const sharedRules = [{ selectorText: ':is(#networkRoot, #rebuildPreviewGraph) .nmg-card' }];
function fixture(load, clock, stylesheet, modernStyles = { sheet: { cssRules: sharedRules } }) {
    const parts = new Map();
    const window = new EventTarget();
    const lang = 'en';
    const labels = vm.runInNewContext(partial.match(/^<%([\s\S]*?)%>/)[1] + '\npreviewLabels', {
        t: key => t(key, lang), lang, locales: getLocale(lang), locals: {},
    });
    Object.assign(window, { _networkRebuildPreviewI18n: labels, location: { origin: 'https://fixture.invalid' } });
    const element = id => {
        if (!id.startsWith('rebuildPreview')) return null;
        if (!parts.has(id)) parts.set(id, {
            hidden: true, isConnected: true, childElementCount: 0,
            replaceChildren() { this.childElementCount = 0; },
            showModal() { this.open = true; },
            close() { this.open = false; queueMicrotask(() => this.onclose()); },
        });
        return parts.get(id);
    };
    let now = 0;
    const document = { readyState: 'loading', getElementById: id =>
        id === 'rebuildPreviewGraphStyles' ? (stylesheet ? { content: { firstElementChild: stylesheet } } : null) :
            id === 'networkMapStyles' ? modernStyles : element(id),
    head: { append(link) { link.start(); } }, addEventListener() {}, querySelector: () => null };
    // Substitute only the import boundary; the companion Firefox test loads the emitted module unchanged.
    vm.runInNewContext(shared.replace(/\bimport\(/g, 'load('),
        { window, document, load, performance: { now: clock || (() => now) }, URL });
    const part = suffix => element('rebuildPreview' + suffix);
    const show = (previewGraph, value = report) => window.C3RebuildPreview.confirmRemove({
        report: { ...value, previewGraph }, lookupNode: () => ({ label: 'Stock text node' }),
    });
    const deploy = (previewGraph, allowed = true) => window.C3RebuildPreview.confirmDeploy({ removing: false,
        report: { ...report, removal: false, allowed, previewGraph }, lookupNode: () => ({ label: 'Stock text node' }),
    });
    return { show, deploy, part, labels, age(ms) { now += ms; }, cancel: () => part('Cancel').onclick(), navigate: () => window.dispatchEvent(new Event('pagehide')) };
}

const stock = ui => {
    assert.ok(ui.part('Details').textContent.includes('Stock text node'));
    assert.equal(ui.part('Apply').textContent, ui.labels.remove);
    assert.equal(ui.part('Apply').hidden, false);
};

test('Apply and Add accept only the supplied plan graph on a confirmable Preview', async () => {
    const mounted = [];
    const ui = fixture(async () => ({ mount(container, supplied) {
        container.childElementCount = 1;
        mounted.push(JSON.parse(JSON.stringify(supplied)));
    } }));
    for (const [kind, state] of [['apply', 'added'], ['add-reserve', 'reserve-added']]) {
        const model = { ...graph, kind, nodes: graph.nodes.map((n, i) => ({ ...n, state: i ? 'retained' : 'restarting' })),
            edges: graph.edges.map(e => ({ ...e, state })) };
        let pending = ui.deploy(model);
        await flush();
        assert.equal(ui.part('Apply').hidden, false);
        assert.equal(ui.part('Graph').hidden, false);
        assert.deepEqual(mounted.at(-1), model);
        ui.cancel();
        assert.equal(await pending, null);
        for (const [candidate, allowed] of [[model, false], [{ ...model, edges: [] }, true],
            [{ ...model, nodes: [{ ...model.nodes[0], state: 'removed' }, model.nodes[1]] }, true]]) {
            pending = ui.deploy(candidate, allowed);
            await flush();
            assert.equal(ui.part('Apply').hidden, !allowed);
            assert.equal(ui.part('Graph').hidden, true);
            assert.ok(ui.part('Details').textContent.includes('Stock text node'));
            ui.cancel();
            assert.equal(await pending, null);
        }
    }
    assert.equal(mounted.length, 2);
});

test('optional graph mounts lazily from Preview, then destroys on close or navigation', async () => {
    let loads = 0, mounts = 0, destroys = 0;
    const ui = fixture(async url => {
        loads++;
        assert.match(url, /^https:\/\/fixture\.invalid\/js\/network\/dist\/preview-graph\.js\?v=[a-f0-9]{16}$/);
        return { mount(container, supplied) {
            mounts++;
            assert.deepEqual(JSON.parse(JSON.stringify(supplied)), graph);
            container.childElementCount = 1;
            return () => { destroys++; };
        } };
    });
    const absent = ui.show();
    stock(ui);
    assert.equal(loads, 0);
    ui.cancel();
    assert.equal(await absent, null);
    const first = ui.show(graph);
    await flush();
    stock(ui);
    assert.equal(loads, 1);
    assert.equal(mounts, 1);
    assert.equal(ui.part('Graph').hidden, false);
    ui.cancel();
    assert.equal(await first, null);
    assert.equal(destroys, 1);
    assert.equal(ui.part('Graph').hidden, true);
    assert.equal(ui.part('Graph').childElementCount, 0);
    const next = ui.show(graph);
    await flush();
    ui.navigate();
    assert.equal(destroys, 2);
    assert.equal(ui.part('Graph').hidden, true);
    ui.cancel();
    assert.equal(await next, null);
    assert.equal(destroys, 2);
});

test('invalid graphs, late imports and partial renderer failure leave the stock confirmation intact', async () => {
    const module = deferred();
    let imports = 0, mounts = 0;
    const ui = fixture(() => { imports++; return module.promise; });
    const malformed = [null, { ...graph, version: 2 }, { ...graph, kind: 'remove-reserve' },
        { ...graph, nodes: [graph.nodes[0], graph.nodes[0]] }, { ...graph, edges: [{ ...graph.edges[0], target: 'unknown' }] },
        { ...graph, nodes: [{ ...graph.nodes[0], label: { html: 'invalid' } }, graph.nodes[1]] },
        ...['role', 'flag', 'status', 'ip'].map(key => ({ ...graph, nodes: [
            { ...graph.nodes[0], [key]: '<unexpected>' }, graph.nodes[1],
        ] }))];
    for (const candidate of malformed) {
        const pending = ui.show(candidate);
        stock(ui);
        assert.equal(ui.part('Graph').hidden, true);
        ui.cancel();
        assert.equal(await pending, null);
    }
    assert.equal(imports, 0);
    let pending = ui.show(graph);
    await flush();
    ui.cancel();
    await pending;
    pending = ui.show();
    module.resolve({ mount() { mounts++; } });
    await flush();
    stock(ui);
    assert.equal(mounts, 0);
    assert.equal(ui.part('Graph').hidden, true);
    ui.cancel();
    await pending;

    const stalled = deferred();
    const late = fixture(() => stalled.promise);
    pending = late.show(graph);
    late.age(60_000);
    stalled.resolve({ mount() { mounts++; } });
    await flush();
    assert.equal(mounts, 0);
    stock(late);
    late.cancel();
    await pending;

    const broken = fixture(async () => ({ mount(container) { container.childElementCount = 1; throw new Error('renderer fault'); } }));
    pending = broken.show(graph);
    await flush();
    stock(broken);
    assert.equal(broken.part('Graph').hidden, true);
    assert.equal(broken.part('Graph').childElementCount, 0);
    broken.cancel();
    assert.equal(await pending, null);
});

test('a rejected import from a dismissed dialog cannot clear a newer graph', async () => {
    const obsolete = deferred();
    let attempt = 0;
    const ui = fixture(() => ++attempt === 1 ? obsolete.promise : Promise.resolve({
        mount(container) { container.childElementCount = 1; return () => {}; },
    }));
    const first = ui.show(graph);
    await flush();
    ui.cancel();
    await first;
    const second = ui.show(graph);
    await flush();
    assert.equal(ui.part('Graph').hidden, false);
    obsolete.reject(new Error('late asset failure'));
    await flush();
    assert.equal(ui.part('Graph').hidden, false);
    assert.equal(ui.part('Graph').childElementCount, 1);
    ui.cancel();
    await second;
});

test('classic Preview loads its shared styles only for a valid graph and can recover from a failed stylesheet', async () => {
    let starts = 0, removals = 0, mounts = 0;
    let link;
    const stylesheet = { cloneNode(deep) {
        assert.equal(deep, true);
        link = new EventTarget();
        Object.assign(link, { remove() { removals++; }, start() { starts++; } });
        return link;
    } };
    const ui = fixture(async () => ({ mount() { mounts++; return () => {}; } }), undefined, stylesheet);
    const absent = ui.show();
    await flush();
    stock(ui);
    assert.equal(starts, 0);
    ui.cancel();
    await absent;
    const failing = ui.show(graph);
    await flush();
    assert.equal(starts, 1);
    assert.equal(mounts, 0);
    link.dispatchEvent(new Event('error'));
    await flush();
    stock(ui);
    assert.equal(removals, 1);
    assert.equal(ui.part('Graph').hidden, true);
    ui.cancel();
    await failing;
    const ready = ui.show(graph);
    await flush();
    assert.equal(starts, 2);
    assert.equal(mounts, 0);
    link.sheet = { cssRules: sharedRules };
    link.dispatchEvent(new Event('load'));
    await flush();
    assert.equal(mounts, 1);
    ui.cancel();
    await ready;
});

test('a synchronous optional graph setup failure cannot close the stock review', async () => {
    const ui = fixture(() => assert.fail('failed graph clock must not load the bundle'),
        () => { throw new Error('optional graph clock unavailable'); });
    const pending = ui.show(graph);
    const result = pending.then(value => ({ value }), error => ({ error }));
    await flush();
    stock(ui);
    assert.equal(ui.part('Graph').hidden, true);
    assert.equal(typeof ui.part('Apply').onclick, 'function');
    ui.cancel();
    assert.deepEqual(await result, { value: null });
});

test('modern Preview keeps the graph hidden when the map stylesheet failed', async () => {
    const stylesheet = { sheet: { cssRules: [] }, disabled: false };
    let mounts = 0;
    const ui = fixture(async () => ({ mount() { mounts++; } }), undefined, undefined, stylesheet);
    const failed = ui.show(graph);
    await flush();
    stock(ui);
    assert.equal(ui.part('Graph').hidden, true);
    assert.equal(mounts, 0);
    ui.cancel();
    await failed;
    stylesheet.sheet = { cssRules: sharedRules };
    const ready = ui.show(graph);
    await flush();
    assert.equal(ui.part('Graph').hidden, false);
    assert.equal(mounts, 1);
    ui.cancel();
    await ready;
});
