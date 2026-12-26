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
            appendChild(child) { this.children.push(child); }, append(...children) { this.children.push(...children); },
            replaceChildren(...children) { this.children = children; }, querySelectorAll: () => [], querySelector: selector => find(selector.slice(1)),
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

test('rendered Marzban wizard shows each localized conflict as text', async () => {
    const html = await ejs.renderFile(path.join(views, 'partials/settings/migration.ejs'), { t, marzbanCfg: null, migrationGroups: [] });
    const page = dom(html, { fetch: async () => ({ ok: true, json: async () => ({ taskId: id }) }) });
    for (const [id, value] of Object.entries({ 'mig-baseUrl': 'https://fixture.invalid', 'mig-username': 'fixture',
        'mig-password': 'fixture', 'mig-path': 'sub', 'mig-defaultGroup': '', 'mig-onlyActive': '', 'mig-importVless': '' })) {
        Object.assign(page.find(id), { value, checked: true });
    }
    await page.find('migBtnStart').listeners.get('click')();
    const marzbanUsername = '<img src=x onerror=fixture()>', reason = '此用户 ID 已存在（不区分大小写）。请选择其他 ID。';
    page.streams[0].send({ type: 'done', success: true, imported: 1, skipped: 1, errors: 0,
        conflicts: [{ marzbanUsername, code: 'USER_ID_CASE_CONFLICT', reason }] });
    const body = page.find('migConflictsBody');
    assert.equal(body.innerHTML, undefined, 'conflict rows must not interpret imported IDs as HTML');
    const [row] = body.children;
    assert.equal(row.children[0].children[0].textContent, marzbanUsername);
    assert.equal(row.children[1].textContent, reason);
    assert.equal(page.find('migFConflicts').textContent, 1);
});

test('rendered wizard submits only its native save-cards form', async () => {
    const form = await ejs.renderFile(path.join(views, 'wizard.ejs'), { t, step: 'self-host', panelDomain: '', error: null,
        csrfToken: 'fixture-csrf', defaults: { hyPort: 443, hyDomain: '', xrayPort: 8443 } });
    assert.match(form, /<form method="POST" action="\/panel\/wizard\/self-host" id="selfhost-form"/);
    assert.match(form, /name="selfHostAction" value="save-cards"/);
    assert.equal(/new EventSource|setup-pinned|\/nodes\/[^/]+\/setup/.test(form), false);
    const submit = { addEventListener(event, listener) { assert.equal(event, 'submit'); this.listener = listener; } };
    const elements = { 'selfhost-form': submit, 'chk-hy': { checked: true, addEventListener() {} },
        'chk-xray': { checked: false, addEventListener() {} } };
    const script = [...form.matchAll(/<script>([\s\S]*?)<\/script>/g)].find(match => match[1].includes('selfhost-form'));
    assert.ok(script);
    vm.runInNewContext(script[1], { window: {}, document: { getElementById: id => elements[id] },
        fetch: () => assert.fail('wizard must not issue scripted requests') });
    submit.listener({ preventDefault: () => assert.fail('valid native save was intercepted') });
});
