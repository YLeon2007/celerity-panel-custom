'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');
const ejs = require('ejs');
const { t } = require('../../../middleware/i18n');

const root = resolve(__dirname, '../../../..');
const id = 'a'.repeat(24), otherId = 'b'.repeat(24);
const path = nodeId => `/panel/rebuild/relays/${nodeId}/l2tp/session-census`;
const origin = 'http://fixture.invalid';
const csrf = 'a'.repeat(43);
const locales = ['ru', 'en', 'zh-CN'];
// In shared-tree development the locale owner integrates these leaves. Test
// the same catalogue both before (via the packet) and after integration.
const packet = process.env.C3_L2TP_LOCALE_PACKET && JSON.parse(readFileSync(process.env.C3_L2TP_LOCALE_PACKET, 'utf8'));
const template = resolve(root, 'views/rebuild-l2tp.ejs');
const script = readFileSync(resolve(root, 'public/js/rebuild-l2tp.js'), 'utf8');
const digest = createHash('sha256').update(script).digest('hex').slice(0, 16);
const relay = id => ({ id, name: 'Fixture relay', ip: '192.0.2.1', status: 'installed', bound: true, canRemove: true });
const words = ['check', 'checking', 'zero', 'active', 'unknown'];
const key = item => `l2tp.sessionCensus.${item}`;
const translate = (k, lang) => packet?.[lang]?.[k] ?? t(k, lang);
const render = (lang, overrides) => ejs.renderFile(template, {
    t: k => translate(k, lang), lang, csrfToken: csrf, relays: [relay(id), relay(otherId)], accounts: [],
    canCheckRelaySessions: true, canManageAccounts: false, rebuildL2tpScriptVersion: digest, ...overrides,
});

function events(fields = {}) {
    const listeners = new Map();
    return { ...fields, addEventListener(name, fn) { listeners.set(name, [...listeners.get(name) ?? [], fn]); },
        fire(name) { return Promise.all((listeners.get(name) ?? []).map(fn => fn({ type: name }))); } };
}

function widgetFromHtml(html, id) {
    const group = html.match(new RegExp(`<div data-session-census data-node-id="${id}"([\\s\\S]*?)</div>`));
    assert.ok(group, 'fixture requires the actual rendered relay control');
    const dataset = Object.fromEntries([...group[1].matchAll(/data-(unchecked|checking|zero|active|unknown)="([^\"]+)"/g)]
        .map(([, key, value]) => [key, value]));
    dataset.nodeId = id;
    const status = { textContent: group[1].match(/role="status">([^<]+)<\/p>/)[1] };
    const button = events({ disabled: /disabled data-check-relay-sessions/.test(group[1]) });
    assert.match(group[1], new RegExp(`aria-describedby="relay-session-census-${id}"`));
    return { dataset, status, button, querySelector(selector) {
        return { '[data-check-relay-sessions]': button, '[data-relay-client-status]': status }[selector];
    } };
}

function boot(html, fetch) {
    const widgets = [widgetFromHtml(html, id), widgetFromHtml(html, otherId)];
    const window = events();
    const refresh = {};
    const page = { dataset: { csrf, messages: '{}' }, contains: widget => widgets.includes(widget),
        querySelectorAll: selector => selector === '[data-session-census]' ? widgets : [],
        querySelector: selector => selector === '[data-refresh]' ? refresh : null };
    runInNewContext(script, { document: { getElementById: () => page, readyState: 'complete' }, window, fetch,
        AbortSignal, AbortController, URL, location: { origin } }, { filename: 'public/js/rebuild-l2tp.js' });
    return { window, page, widgets };
}

function response(url, data, status = 200) {
    return { status, url: origin + url, redirected: false, json: async () => data };
}

test('real L2TP EJS renders localized, unobserved census only on actionable installed relay rows', async () => {
    if (packet) assert.deepEqual(Object.keys(packet).sort(), [...locales].sort());
    for (const locale of locales) {
        if (packet) assert.deepEqual(Object.keys(packet[locale]).sort(), words.map(key).sort());
        const html = await render(locale);
        assert.ok(html.includes(`<script src="/js/rebuild-l2tp.js?v=${digest}" defer></script>`));
        const widget = widgetFromHtml(html, id);
        assert.equal(widget.status.textContent, translate('rebuildL2tp.oneWindow.pppNotChecked', locale));
        assert.equal(widget.button.disabled, true);
        for (const word of words) {
            const value = translate(key(word), locale);
            assert.notEqual(value, key(word));
            assert.ok(html.includes(value));
            assert.deepEqual(value.match(/\{\w+\}/g) ?? [], word === 'active' ? ['{count}'] : []);
        }
    }
    for (const overrides of [{ canCheckRelaySessions: false }, { accountsPending: true }, { reconcileViewOnly: true },
        { relays: [{ ...relay(id), bound: false }] }, { relays: [{ ...relay(id), status: 'installing' }] }]) {
        assert.doesNotMatch(await render('en', overrides), /data-check-relay-sessions/);
    }
});

test('shipped L2TP script reads one selected relay per click and keeps zero, active and unknown separate', async () => {
    const calls = [];
    let reply;
    const { widgets: [first, second] } = boot(await render('en'), (url, options) => {
        calls.push({ url, options });
        return reply(url);
    });
    assert.deepEqual(calls, [], 'no request on page boot');
    assert.equal(first.button.disabled, false);
    const zero = async url => response(url, { nodeId: id, activeSessions: 0 });
    reply = zero;
    await first.button.fire('click');
    assert.equal(first.status.textContent, translate(key('zero'), 'en'));
    reply = async url => response(url, { nodeId: otherId, activeSessions: 7 });
    await second.button.fire('click');
    assert.equal(second.status.textContent, translate(key('active'), 'en').replace('{count}', '7'));
    for (const invalid of [async url => response(url, { nodeId: id, activeSessions: null }),
        async url => response(url, { nodeId: id, activeSessions: '0' }),
        async url => response(url, { nodeId: otherId, activeSessions: 0 }),
        async url => response(url, { nodeId: id, activeSessions: 0, users: ['private'] }),
        async url => response(url, { nodeId: id, activeSessions: 0 }, 403),
        async () => { throw new Error('private transport detail'); }]) {
        reply = invalid;
        await first.button.fire('click');
        assert.equal(first.status.textContent, translate(key('unknown'), 'en'));
    }
    assert.equal(second.status.textContent, translate(key('active'), 'en').replace('{count}', '7'));
    assert.deepEqual(calls.map(call => call.url), [path(id), path(otherId), ...Array(6).fill(path(id))]);
    for (const { options } of calls) {
        assert.deepEqual(JSON.parse(options.body), {});
        assert.equal(options.method, 'POST');
        assert.equal(options.cache, 'no-store');
        assert.equal(options.credentials, 'same-origin');
        assert.equal(options.redirect, 'error');
        assert.deepEqual(Object.entries(options.headers), [['Content-Type', 'application/json'], ['x-csrf-token', csrf]]);
    }
});

test('shipped L2TP script ignores duplicate clicks and stale result after pagehide', async () => {
    let resolveResponse, signal, calls = 0;
    const { window, widgets: [first, second] } = boot(await render('zh-CN'), (_url, options) => {
        calls++;
        signal = options.signal;
        return new Promise(resolve => { resolveResponse = resolve; }); // Deliberately ignore cancellation.
    });
    const click = first.button.fire('click');
    assert.equal(first.status.textContent, translate(key('checking'), 'zh-CN'));
    assert.equal(first.button.disabled, true);
    assert.equal(second.button.disabled, true);
    await first.button.fire('click');
    await second.button.fire('click');
    assert.equal(calls, 1);
    await window.fire('pagehide');
    assert.equal(signal.aborted, true);
    resolveResponse(response(path(id), { nodeId: id, activeSessions: 6 }));
    await click;
    assert.equal(first.status.textContent, translate('rebuildL2tp.oneWindow.pppNotChecked', 'zh-CN'));
    assert.equal(second.status.textContent, translate('rebuildL2tp.oneWindow.pppNotChecked', 'zh-CN'));
    assert.equal(calls, 1);
});
