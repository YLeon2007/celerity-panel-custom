'use strict';

// Render the stock page; load the stock script into jsdom without a server or resource loading.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { JSDOM } = require('jsdom');
const { getLocale, t } = require('../src/middleware/i18n');

const [relay, reserve, anchor, ownLink, gateway, geoGateway] = '123456'.split('').map(c => c.repeat(24));
const csrf = 'a'.repeat(43);
const origin = 'https://panel.fixture.invalid';
const previewPath = '/api/cascade/rebuild/preview';
const getPath = `/api/cascade/rebuild/relay-reserve/${relay}`;
const savePath = `/api/cascade/rebuild/relay-reserve/${anchor}`;
const get = ['GET', getPath, undefined];
const preview = ['POST', previewPath, { linkId: anchor }];
const clear = ['PUT', savePath, { nodeId: null }];
const proposal = ['POST', previewPath, { intent: 'reserve-add-observation', linkId: anchor, reserveNodeId: reserve }];
const ownPreview = ['POST', previewPath, { intent: 'reserve-first-apply-preview', linkId: ownLink, nodeId: reserve }];
const closeOnly = ['rebuildPreviewCancel'];
const report = { allowed: true, previewId: 'b'.repeat(128), nodes: [{ nodeId: reserve,
    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }] };

async function fixture(test, lang, { desired, applied = null, split = true, reply }) {
    const nodes = [relay, reserve].map(_id => ({ _id, name: `Relay ${_id[0]}`, cascadeRole: 'relay',
        active: true, type: 'xray', status: 'deployed', groups: [] }));
    const locales = getLocale(lang);
    const html = await ejs.renderFile(join(__dirname, '../views/nodes.ejs'), {
        t: key => t(key, lang), lang, locales, nodes, groups: [], linksCount: 4, ipProtocolCount: {},
        loadBalancingEnabled: false, c3Rebuild: true, c3RelayReserve: true, csrfToken: csrf, useModernMap: true,
    });
    const { window } = new JSDOM(html, { url: origin, runScripts: 'outside-only' });
    const { document } = window;
    // jsdom 24 lacks AbortSignal.any. Use Node's native signal/controller pair
    // for the mocked fetch, which consumes only the web AbortSignal API.
    if (typeof window.AbortSignal.any !== 'function') {
        window.AbortSignal = AbortSignal;
        window.AbortController = AbortController;
    }
    const calls = [], unexpected = [];
    test.after(() => { window.close(); assert.deepEqual(unexpected, []); });
    // jsdom does not implement the native top layer. Keep the real element, DOM events and handlers.
    window.HTMLDialogElement.prototype.showModal ??= function () { this.open = true; };
    window.HTMLDialogElement.prototype.close ??= function () {
        if (!this.open) return;
        this.open = false;
        window.queueMicrotask(() => this.dispatchEvent(new window.Event('close')));
    };
    window._networkCsrfToken = csrf;
    window.fetch = async (url, init) => {
        const parsed = new URL(url);
        const req = [init.method, parsed.pathname, init.body && JSON.parse(init.body)];
        calls.push(req);
        try {
            assert.equal(parsed.origin, origin);
            assert.equal(init.credentials, 'same-origin');
            if (init.method !== 'GET') assert.equal(init.headers['x-csrf-token'], csrf);
            let data, status = 200;
            if (req[0] === 'GET' && req[1] === getPath) {
                data = { chains: [{ linkId: anchor, gatewayId: gateway, gatewayName: 'Default exit',
                    ...(split && { geoGatewayId: geoGateway, geoGatewayName: 'Geo exit' }),
                    reserveNodeId: desired, appliedReserveNodeId: applied,
                    options: desired === null && applied !== null ? [] : [{ nodeId: reserve, name: 'R2' }] }] };
            } else if (req[0] === 'PUT' && req[1] === savePath) {
                assert.deepEqual(req, clear);
                desired = null;
                status = 204;
            } else {
                [status, data] = reply(req, locales);
            }
            return { status, url, headers: new window.Headers({ 'Content-Type': 'application/json' }), json: async () => data };
        } catch (error) { unexpected.push(error); throw error; }
    };
    const labels = Array.from(document.scripts).find(script => script.textContent.includes('window._networkRebuildPreviewI18n ='));
    const source = readFileSync(join(__dirname, '../public/js/rebuild-preview.js'), 'utf8');
    const revision = createHash('sha256').update(source).digest('hex').slice(0, 16);
    assert.ok(document.querySelector(`script[src="/js/rebuild-preview.js?v=${revision}"]`));
    window.eval(labels.textContent);
    window.eval(source);
    const find = selector => document.querySelector(selector);
    const wait = async (check, message) => {
        for (let i = 0; i < 30 && !check(); i++) await new Promise(resolve => setImmediate(resolve));
        assert.ok(check(), message);
    };
    find(`#nodesTable [data-relay-reserve="${relay}"]`).click();
    const select = () => find(`[data-reserve-chain="${anchor}"] select`);
    const choose = value => {
        select().value = value;
        select().dispatchEvent(new window.Event('change', { bubbles: true }));
    };
    const actions = () => Array.from(document.querySelectorAll('#rebuildPreview button:not([hidden])'), button => button.id);
    const idle = () => !find('[data-reserve-close]').hasAttribute('aria-disabled');
    await wait(select, 'stock reserve row rendered');
    assert.deepEqual(calls, [get]);
    return { find, calls, wait, select, choose, actions, idle };
}

function firstApplyRefusal(locales) {
    return [409, { error: { code: 'REBUILD_RELAY_RESERVE_FIRST_APPLY_REQUIRED',
        message: locales.network.relayReserve.firstApplyRequired,
        previewGuidance: { kind: 'reserve-first-apply', anchorLinkId: anchor, reserveNodeId: reserve, linkId: ownLink } } }];
}

for (const [lang, none] of [['en', 'No reserve'], ['ru', 'Без резерва'], ['zh-CN', '无备用中继']]) {
    test(`saved Add refuses with only Close and the real clear-and-save path (${lang})`, async test => {
        const f = await fixture(test, lang, { desired: reserve, reply(req, locales) {
            assert.deepEqual(req, preview);
            return firstApplyRefusal(locales);
        } });
        const button = f.find('[data-reserve-preview]');
        assert.equal(button.getAttribute('aria-disabled'), 'false');
        button.click();
        await f.wait(() => f.find('#rebuildPreview').open, 'reserve refusal opened');
        assert.deepEqual(f.actions(), closeOnly, 'no own-link Preview, Apply, or other follow-up');
        const warning = f.find('#rebuildPreviewWarning').textContent;
        assert.ok(warning.includes(none), 'guidance names the actual empty choice');
        assert.equal(warning, t('network.relayReserve.firstApplyDraft', lang));
        assert.equal(f.find('#rebuildPreviewCancel').textContent, t('common.close', lang));
        assert.deepEqual(f.calls, [get, preview]);
        f.find('#rebuildPreviewCancel').click();
        await f.wait(f.idle, 'reserve editor unblocked after Close');
        assert.equal(f.select().value, reserve, 'no automatic withdrawal');
        assert.equal(f.select().options[0].textContent, none);
        f.choose('');
        assert.equal(f.find('[data-reserve-save]').getAttribute('aria-disabled'), 'false');
        assert.deepEqual(f.calls, [get, preview], 'choice alone cannot write');
        f.find('[data-reserve-save]').click();
        await f.wait(() => f.idle() && f.calls.length === 4, 'explicit Save and readback completed');
        assert.deepEqual(f.calls, [get, preview, clear, get]);
        assert.equal(f.select().value, '');
        assert.equal(button.getAttribute('aria-disabled'), 'true', 'a cleared unapplied draft has nothing to preview');
    });

    test(`reserve Preview displays the localized L2TP grant refusal with only Close (${lang})`, async test => {
        const code = 'REBUILD_RELAY_RESERVE_L2TP_GRANT_PRESENT';
        const message = t(`network.rebuildPreview.operationErrors.${code}`, lang);
        const f = await fixture(test, lang, { desired: reserve, reply(req) {
            assert.deepEqual(req, preview);
            return [409, { error: { code, message: 'Unlocalized server text that must not be displayed' } }];
        } });
        f.find('[data-reserve-preview]').click();
        await f.wait(() => f.find('#rebuildPreview').open, 'grant refusal opened');
        assert.deepEqual(f.actions(), closeOnly);
        assert.equal(f.find('#rebuildPreviewWarning').textContent, message);
        assert.equal(f.find('#rebuildPreviewCancel').textContent, t('common.close', lang));
        f.find('#rebuildPreviewCancel').click();
        await f.wait(f.idle, 'reserve editor unblocked after Close');
        assert.deepEqual(f.calls, [get, preview]);
    });
}

test('draftless first Apply still opens the stock Preview for the bound own link', async test => {
    const f = await fixture(test, 'en', { desired: null, reply(req, locales) {
        if (req[2]?.intent === proposal[2].intent) {
            assert.deepEqual(req, proposal);
            return firstApplyRefusal(locales);
        }
        assert.deepEqual(req, ownPreview);
        return [200, report];
    } });
    f.choose(reserve);
    f.find('[data-reserve-save]').click();
    await f.wait(() => f.find('#rebuildPreview').open, 'draftless advisory opened');
    assert.deepEqual(f.actions(), [...closeOnly, 'rebuildPreviewFollowup']);
    assert.equal(f.find('#rebuildPreviewFollowup').textContent, t('network.relayReserve.openOwnLinkPreview', 'en'));
    assert.deepEqual(f.calls, [get, proposal]);
    f.find('#rebuildPreviewFollowup').click();
    await f.wait(() => f.find('#rebuildPreview').open && !f.find('#rebuildPreviewApply').hidden, 'own-link confirmation opened');
    assert.deepEqual(f.calls, [get, proposal, ownPreview]);
    f.find('#rebuildPreviewCancel').click();
    await f.wait(f.idle, 'cancelled own-link confirmation');
    assert.deepEqual(f.calls, [get, proposal, ownPreview]);
});

test('applied reserve retains its status and a real Remove Preview after explicit withdrawal', async test => {
    const f = await fixture(test, 'en', { desired: reserve, applied: reserve, split: false, reply(req) {
        assert.deepEqual(req, preview);
        return [200, report];
    } });
    const button = f.find('[data-reserve-preview]');
    assert.ok(f.find(`[data-reserve-path-status="${anchor}"]`));
    assert.equal(button.getAttribute('aria-disabled'), 'true');
    button.click();
    assert.deepEqual(f.calls, [get]);
    f.choose('');
    f.find('[data-reserve-save]').click();
    await f.wait(() => f.idle() && button.getAttribute('aria-disabled') === 'false', 'withdrawal now available to preview');
    assert.ok(f.find(`[data-reserve-path-status="${anchor}"]`), 'Save did not disconnect the applied reserve');
    button.click();
    await f.wait(() => f.find('#rebuildPreview').open, 'Remove Preview opened');
    assert.deepEqual(f.actions(), [...closeOnly, 'rebuildPreviewApply']);
    f.find('#rebuildPreviewCancel').click();
    await f.wait(f.idle, 'cancelled Remove Preview');
    assert.deepEqual(f.calls, [get, clear, get, preview]);
});

test('reserve editor and its RU/EN/zh-CN errors make no future-release promise', async () => {
    const promises = /next version|следующей версии|下一版本/i;
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const locales = require(`../src/locales/${lang}.json`);
        const errors = locales.network.rebuildPreview.operationErrors;
        for (const code of ['REBUILD_RELAY_RESERVE_R2_NOT_IDLE', 'REBUILD_RELAY_RESERVE_L2TP_GRANT_PRESENT']) {
            assert.ok(errors[code]);
            assert.doesNotMatch(errors[code], promises, `${lang}: ${code}`);
        }
        const html = await ejs.renderFile(join(__dirname, '../views/partials/rebuild-preview.ejs'), {
            t: key => t(key, lang), lang, locales, canEditRelayReserve: true,
        });
        const { window } = new JSDOM(html);
        try { assert.equal(window.document.querySelector('[data-reserve-future-support]'), null); }
        finally { window.close(); }
    }
});