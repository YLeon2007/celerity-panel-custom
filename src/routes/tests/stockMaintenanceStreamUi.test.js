'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const ejs = require('ejs');

const id = '9dfacd9c-2a12-4c66-9c68-a15cbc870923';
const views = path.resolve(__dirname, '../../../views');
const t = key => key;

function dom(html, { widget = true, fetch } = {}) {
    const elements = new Map(), streams = [], painted = [];
    const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
    function node() {
        const listeners = new Map();
        return {
            listeners, style: {}, dataset: {}, parentElement: {}, children: [],
            classList: { toggle() {}, add() {}, remove() {} }, addEventListener: (event, fn) => listeners.set(event, fn),
            appendChild(child) { this.children.push(child); }, querySelectorAll: () => [], querySelector: selector => find(selector.slice(1)),
        };
    }
    function find(id) {
        if (!ids.has(id)) return null;
        if (!elements.has(id)) elements.set(id, node());
        return elements.get(id);
    }
    class EventSource {
        constructor(url) { this.url = url; streams.push(this); }
        close() { this.closed = true; }
        send(value) { this.onmessage({ data: JSON.stringify(value) }); }
    }
    const context = {
        window: widget ? { C3Maintenance: { paint: detail => painted.push(detail) } } : {},
        document: { getElementById: find, createElement: node }, EventSource, JSON,
        fetch: fetch || (() => assert.fail('unexpected scripted request')),
        alert: () => assert.fail('unexpected alert'),
    };
    const script = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g)].find(m => m[1].includes('new EventSource'));
    assert.ok(script, 'stock inline stream handler was rendered');
    vm.runInNewContext(script[1], context);
    return { streams, painted, find };
}

function delivered(stream, kind, step) {
    const detail = { operationId: id, kind, status: 'running', current: { step, index: 1, count: 1 },
        work: { completedWeight: 2, totalWeight: 3, percent: 66 }, events: [] };
    for (const mismatch of [{ operationId: id + '-other' }, { kind: 'other-kind' }]) {
        stream.send({ type: 'maintenance-progress', progress: { ...detail, ...mismatch } });
    }
    stream.send({ type: 'maintenance-progress', progress: detail });
    return detail;
}

test('rendered Marzban client paints only the accepted task, with one unchanged start POST', async () => {
    const html = await ejs.renderFile(path.join(views, 'partials/settings/migration.ejs'), { t, marzbanCfg: null, migrationGroups: [] });
    const allPosts = [];
    for (const widget of [false, true]) {
        const posts = [];
        const page = dom(html, { widget, fetch: async (url, opts) => {
            posts.push(structuredClone({ url, ...opts }));
            return { ok: true, json: async () => ({ taskId: id }) };
        } });
        const values = { 'mig-baseUrl': 'https://fixture.invalid', 'mig-username': 'fixture', 'mig-password': 'fixture',
            'mig-path': 'sub', 'mig-defaultGroup': '', 'mig-onlyActive': '', 'mig-importVless': '' };
        for (const [id, value] of Object.entries(values)) Object.assign(page.find(id), { value, checked: true });
        await page.find('migBtnStart').listeners.get('click')();
        const [stream] = page.streams;
        assert.equal(stream.url, '/panel/migration/status/' + id + (widget ? '?progress=1' : ''));
        stream.send({ type: 'progress', progress: 2, total: 99, imported: 1, skipped: 1 });
        const detail = delivered(stream, 'marzban-migration', 'import-users');
        assert.deepEqual(page.painted, widget ? [detail] : []);
        assert.equal(page.find('migPTotal').textContent, widget ? 3 : 99);
        assert.equal(page.find('migPBar').parentElement.hidden, widget);
        stream.send({ type: 'done', success: true, imported: 2, skipped: 1, errors: 0, conflicts: [] });
        assert.equal(stream.closed, true);
        assert.equal(page.find('migFImported').textContent, 2);
        assert.equal(posts.length, 1);
        assert.equal(posts[0].method, 'POST');
        assert.equal(posts[0].url, '/panel/migration/start');
        allPosts.push(posts[0]);
    }
    assert.deepEqual(allPosts[0], allPosts[1]);
});

test('rendered wizard preserves the native valid form and exact-task stream handling', async () => {
    const file = path.join(views, 'wizard.ejs');
    const html = await ejs.renderFile(file, { t, step: 'progress', taskId: id, panelDomain: '', error: null, defaults: null });
    for (const widget of [false, true]) {
        const page = dom(html, { widget });
        const [stream] = page.streams;
        assert.equal(stream.url, '/panel/wizard/progress/' + id + '/stream?progress=1');
        const detail = delivered(stream, 'onboarding-wizard', 'sync-xray');
        assert.deepEqual(page.painted, widget ? [detail] : []);
        stream.send({ type: 'done', success: false, starterSubscription: null });
        assert.match(page.find('progress-status').innerHTML, /wizard\.installPartial/);
        assert.equal(stream.closed, true);
    }
    const form = await ejs.renderFile(file, { t, step: 'self-host', taskId: null, panelDomain: '', error: null,
        csrfToken: 'fixture-csrf', defaults: { hyPort: 443, hyPortRange: '', hyDomain: '', xrayPort: 8443 } });
    assert.match(form, /<form method="POST" action="\/panel\/wizard\/self-host" id="selfhost-form"/);
    const page = dom(form);
    page.find('chk-hy').checked = true;
    page.find('selfhost-form').listeners.get('submit')({ preventDefault: () => assert.fail('valid native POST was intercepted') });
    assert.equal(page.streams.length, 0);
});
