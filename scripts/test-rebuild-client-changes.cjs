'use strict';

// Socket-free template + shipped shared-script DOM seam. The wire responses
// here model the backend contract; the test does not boot the panel.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const vm = require('node:vm');
const ejs = require('ejs');
const { t } = require('../src/middleware/i18n');

const root = resolve(__dirname, '..');
const ids = [...'abcdefg'].map((_, i) => i.toString(16).repeat(24));
const csrf = 'x'.repeat(43), previewId = '1'.repeat(128), acceptClientChanges = '2'.repeat(64);
const origin = 'https://panel.invalid';
const preview = '/api/cascade/rebuild/preview', deploy = '/api/cascade/topology/deploy';
const statusPath = `/api/nodes/${ids[0]}/status`;
const previewCall = ['POST', preview, { nodeId: ids[0] }];
const applyCall = ['POST', deploy, { nodeId: ids[0], expectedPreview: previewId, acceptClientChanges }];
const secret = 'never-render-key';
const nodes = ['relay', 'portal', 'bridge', 'standalone', 'relay', 'portal', 'bridge'].map((cascadeRole, i) => ({
    _id: ids[i], name: `Node ${i}`, ip: `192.0.2.${i + 1}`, cascadeRole, groups: [], status: 'offline',
    type: i === 5 ? 'hysteria' : 'xray', active: i !== 4, useCustomConfig: i === 6,
}));
const copyFor = lang => require(`../src/locales/${lang}.json`).network.rebuildPreview.clientChanges;
function render(lang, view = 'nodes', overrides = {}) {
    return ejs.renderFile(resolve(root, `views/${view}.ejs`), {
        t: key => t(key, lang), lang, locales: require(`../src/locales/${lang}.json`),
        nodes, node: nodes[0], groups: [], ipProtocolCount: {}, loadBalancingEnabled: false, linksCount: 0,
        c3Rebuild: true, c3RemoveUnreachable: false, csrfToken: csrf,
        cascadeLinks: [], candidateNodes: [], panelDomain: '', panelAcmeEmail: '', lastInitScript: '', baseUrl: '', error: null, ...overrides,
    });
}
function element() {
    return { textContent: '', hidden: true, disabled: false, open: false, dataset: {},
        set innerHTML(_) { assert.fail('Preview must never use innerHTML'); },
        addEventListener(name, fn) { this[`on${name}`] = fn; },
        click() { if (!this.disabled) return this.onclick?.(); },
        showModal() { this.open = true; }, close() { if (this.open) { this.open = false; this.onclose?.(); } },
    };
}
const flush = () => new Promise(resolve => setImmediate(resolve));
function report() {
    return { allowed: false, previewId, acceptClientChanges, clientChangesConfirmable: true,
        clientChanges: [{ nodeId: ids[0], nodeName: 'Relay <north>', inbounds: [
            { tag: 'vless-main', port: 443, changes: [
                { field: 'port', before: 443, after: 8443 },
                { field: 'sni', before: ['old.example'], after: ['new.example'] },
                { field: 'keys', before: secret, after: { privateKey: secret } },
            ] },
            { tag: 'vmess-extra', port: 9000, changes: [{ field: 'transport', before: 'tcp', after: 'ws' }] },
        ] }],
        nodes: [{ nodeId: ids[0], role: 'relay', profiles: [
            { profile: 'main', change: 'replace', sections: ['inbounds'], protectedChanged: true, config: secret },
            { profile: 'bridge', change: 'unchanged', sections: [], protectedChanged: false },
        ] }],
    };
}
const receipt = () => ({ ...report(), allowed: true, status: 'succeeded', executionMode: 'rebuild' });

async function fixture(lang, respond) {
    const html = await render(lang);
    const [, asset, rev] = html.match(/src="(\/js\/rebuild-preview\.js)\?v=([a-f0-9]{16})"/);
    const bytes = readFileSync(resolve(root, 'public' + asset));
    assert.equal(createHash('sha256').update(bytes).digest('hex').slice(0, 16), rev);
    const parts = Object.fromEntries(['Body', 'Title', 'Warning', 'Details', 'Apply', 'Cancel'].map(key => [key, element()]));
    const dialog = element(), badge = element();
    const buttons = [...html.matchAll(/data-apply-node-settings="([a-f0-9]{24})"/g)].map(([, id]) => {
        const button = element();
        button.status = element();
        button.dataset = { applyNodeSettings: id, nodeName: nodes.find(n => n._id === id).name };
        button.closest = () => ({ querySelector: () => button.status });
        return button;
    });
    const calls = [], window = { location: { origin }, _networkCsrfToken: csrf };
    const context = {
        window, URL, AbortSignal,
        document: {
            getElementById: id => id === 'rebuildPreview' ? dialog : parts[id.replace('rebuildPreview', '')],
            querySelectorAll: selector => selector === '[data-apply-node-settings]' ? buttons
                : selector.startsWith('[data-node-status-badge]') ? [badge] : [],
        },
        async fetch(url, init) {
            assert.equal(url.startsWith(origin + '/'), true);
            assert.equal(init.credentials, 'same-origin');
            assert.equal(init.redirect, 'error');
            const hit = [init.method, new URL(url).pathname, init.body && JSON.parse(init.body)];
            calls.push(hit);
            if (hit[0] === 'POST') assert.equal(init.headers['x-csrf-token'], csrf);
            const reply = await respond(hit);
            assert.ok(reply, `unexpected request ${hit[0]} ${hit[1]}`);
            const status = reply.status ?? 200;
            return { status, ok: status === 200, url, headers: { get: () => 'application/json' }, json: async () => reply.data };
        },
    };
    vm.runInNewContext(html.match(/window\._networkRebuildPreviewI18n = [^\n]+;/)[0], context);
    vm.runInNewContext(bytes.toString(), context);
    return { parts, dialog, buttons, calls, context, window, badge, copy: copyFor(lang) };
}

for (const lang of ['ru', 'en', 'zh-CN']) {
    test(`${lang}: a draft-only relay opens shared Preview, confirms twice and reads back once`, async () => {
        const html = await render(lang);
        assert.deepEqual([...html.matchAll(/data-apply-node-settings="([a-f0-9]+)"/g)].map(m => m[1]).sort(),
            ids.slice(0, 3).flatMap(id => [id, id]));
        assert.ok((await render(lang, 'node-form')).includes(`data-apply-node-settings="${ids[0]}"`));
        assert.ok(!(await render(lang, 'nodes', { c3Rebuild: false })).includes('data-apply-node-settings='));
        assert.ok(!(await render(lang, 'nodes', { csrfToken: '' })).includes('data-apply-node-settings='));
        const f = await fixture(lang, ([, path]) => path === preview ? { data: report() }
            : path === deploy ? { data: receipt() } : path === statusPath && { data: { status: 'online', lastError: secret } });
        const pending = f.buttons[0].click();
        await flush();
        assert.deepEqual(f.calls, [previewCall]);
        assert.equal(f.parts.Apply.hidden, false);
        assert.notEqual(f.parts.Apply.textContent, f.copy.apply);
        for (const match of ['Relay <north>', 'vless-main', '443 → 8443', 'old.example → new.example', 'vmess-extra', 'tcp → ws', f.copy.keyChanged]) {
            assert.ok(f.parts.Details.textContent.includes(match), match);
        }
        assert.ok(!f.parts.Details.textContent.includes(secret));
        await f.buttons.findLast(b => b.dataset.applyNodeSettings === ids[0]).click();
        f.parts.Apply.click();
        await flush();
        assert.deepEqual(f.calls, [previewCall]);
        assert.equal(f.parts.Apply.textContent, f.copy.apply);
        if (lang === 'ru') assert.equal(f.parts.Apply.textContent, 'Применить с изменением клиентских параметров');
        assert.ok(f.parts.Warning.textContent.includes(f.copy.warning));
        assert.equal(f.parts.Cancel.textContent, t('common.cancel', lang));
        f.parts.Apply.click(); f.parts.Apply.click();
        await pending;
        assert.deepEqual(f.calls, [previewCall, applyCall, ['GET', statusPath, undefined]]);
        assert.equal(f.badge.textContent, t('nodes.statusOnline', lang));
        assert.ok(f.buttons[0].status.textContent.includes(f.copy.applied));
    });
}

test('card Cancel at either stage and a session change after review cannot dispatch', async () => {
    for (const mode of ['first', 'second', 'session']) {
        const f = await fixture('en', ([, path]) => path === preview && { data: report() });
        const pending = f.buttons[0].click();
        await flush();
        if (mode !== 'first') { f.parts.Apply.click(); await flush(); }
        if (mode === 'session') { f.window._networkCsrfToken = 'y'.repeat(43); f.parts.Apply.click(); }
        else f.parts.Cancel.click();
        await pending;
        assert.deepEqual(f.calls, [previewCall]);
    }
});

test('only a matched receipt starts card readback; no write is replayed', async () => {
    for (const mode of ['stale', 'lost', 'mismatch']) {
        const f = await fixture('en', ([, path]) => {
            if (path === preview) return { data: report() };
            if (mode === 'stale') return { status: 409, data: { error: { code: 'REBUILD_PREVIEW_CHANGED', message: secret } } };
            if (mode === 'lost') throw new Error(secret);
            return { data: { ...receipt(), nodes: [{ ...receipt().nodes[0], nodeId: ids[1] }] } };
        });
        const pending = f.buttons[0].click();
        await flush();
        f.parts.Apply.click(); await flush(); f.parts.Apply.click();
        await pending;
        assert.deepEqual(f.calls, [previewCall, applyCall]);
        assert.ok(!f.buttons[0].status.textContent.includes(secret));
        assert.ok(!f.buttons[0].status.textContent.includes(f.copy.applied));
    }
});

test('shared Deploy will not override Remove, transit, scoped, routing or account vetoes, or a malformed confirmation', async () => {
    for (const [mutate, removing] of [
        [() => {}, true], [r => { r.transitBlocked = true; }], [r => { r.transitRefusal = 'live-scoped-transition-unavailable'; }],
        [r => { r.nodes[0].routingServiceRequired = true; }], [r => { r.accountExitPreviewOnly = true; }],
        [r => { delete r.clientChangesConfirmable; }], [r => { r.acceptClientChanges += '\n'; }],
        [r => { r.clientChanges[0].nodeId = ids[1]; }], [r => { r.clientChanges[0].inbounds[0].changes.push({ field: '__proto__', after: secret }); }],
        [r => { r.error = { code: secret }; }],
    ]) {
        const f = await fixture('en', () => assert.fail('confirming must not perform I/O'));
        const data = report(); mutate(data);
        const options = { report: data, removing: !!removing, lookupNode: () => null };
        const pending = removing ? f.window.C3RebuildPreview.confirmReport(options) : f.window.C3RebuildPreview.confirmDeploy(options);
        assert.equal(f.dialog.open, true);
        assert.equal(f.parts.Apply.hidden, true);
        assert.ok(!f.parts.Details.textContent.includes(secret));
        f.parts.Cancel.click();
        assert.equal(await pending, null);
    }
});

test('new Deploy confirmation approves an object, while stock confirmation remains a protected-change veto', async () => {
    const f = await fixture('en', () => assert.fail('confirming must not perform I/O'));
    const options = { report: report(), removing: false, lookupNode: () => null };
    const stock = f.window.C3RebuildPreview.confirmReport(options);
    assert.equal(f.parts.Apply.hidden, true);
    f.parts.Cancel.click();
    assert.equal(await stock, null);
    const pending = f.window.C3RebuildPreview.confirmDeploy(options);
    f.parts.Apply.click(); await flush(); f.parts.Apply.click();
    assert.equal(JSON.stringify(await pending), JSON.stringify({ expectedPreview: previewId, acceptClientChanges }));
});

test('Modern source Deploy and chain serialize the same two tokens and read back once', async () => {
    const { createActions } = await import('../public/js/network/src/core/actions.js');
    for (const [action, path, extra] of [
        ['deploy', `/api/cascade/links/${ids[1]}/deploy`, {}],
        ['deployChain', '/api/cascade/chain/deploy', { linkId: ids[1] }],
    ]) {
        const f = await fixture('en', ([, route]) => route === preview ? { data: report() } : route === path && { data: receipt() });
        let refreshes = 0;
        const store = { index: { links: new Map([[`link-${ids[1]}`, {}]]), nodes: new Map() },
            refreshAfterWrite: () => { refreshes++; } };
        const previous = { window: global.window, document: global.document, fetch: global.fetch };
        try {
            f.window.showToast = () => {};
            Object.assign(global, { window: f.window, document: f.context.document, fetch: f.context.fetch });
            const pending = createActions(store)[action](`link-${ids[1]}`);
            await flush();
            assert.deepEqual(f.calls, [['POST', preview, { linkId: ids[1] }]]);
            f.parts.Apply.click(); await flush();
            assert.equal(f.calls.length, 1);
            assert.equal(f.parts.Apply.textContent, f.copy.apply);
            f.parts.Apply.click();
            assert.equal(await pending, true);
            assert.deepEqual(f.calls[1], ['POST', path, { ...extra, expectedPreview: previewId, acceptClientChanges }]);
            assert.equal(refreshes, 1);
        } finally {
            Object.assign(global, previous);
        }
    }
});
