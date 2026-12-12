'use strict';

const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces, tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox } = require('../../../browser-assets-wave8/firefox-bidi.cjs');
const { t } = require('../../middleware/i18n');

const root = join(__dirname, '../../..');
const applyKey = 'c3.rebuild.pendingApply', deleteKey = 'c3.rebuild.pendingDelete';
const csrf = 'b'.repeat(43);
const manual = '#rebuildPreviewManual', resolveButton = '#rebuildPreviewResolve', lookup = '#rebuildPreviewLookup';
const $ = selector => `document.querySelector(${JSON.stringify(selector)})`;
const visible = selector => `${$(selector)}.offsetWidth > 0`;
const storage = key => `sessionStorage.getItem(${JSON.stringify(key)})`;

test('Firefox keeps an unknown Apply fenced until explicit operation-bound tab dismissal', { timeout: 45000 }, async suite => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const directory = mkdtempSync(join(tmpdir(), 'or-ui-'));
    const browser = new Firefox(), requests = [], errors = [];
    const assets = new Map(['js/rebuild-preview.js', 'js/rebuild-operation-progress.js', 'css/rebuild-progress.css'].map(file => {
        const bytes = readFileSync(join(root, 'public', file));
        return [`/${file}?v=${createHash('sha256').update(bytes).digest('hex').slice(0, 16)}`, bytes];
    }));
    let state;
    const server = createServer(async (req, res) => {
        const send = (status, type, body) => { res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
        const json = (status, data) => send(status, 'application/json', JSON.stringify(data));
        try {
            const url = new URL(req.url, 'http://fixture.invalid');
            if (assets.has(req.url)) return send(200, url.pathname.endsWith('.js') ? 'text/javascript' : 'text/css', assets.get(req.url));
            if (req.url === '/seed' || req.url === '/') {
                const { lang, id, deletion } = state;
                const html = await ejs.renderFile(join(root, 'views/partials/rebuild-preview.ejs'), {
                    lang, t: key => t(key, lang), locales: require(`../../locales/${lang}.json`),
                });
                for (const asset of assets.keys()) assert(html.includes(asset));
                const seed = req.url === '/seed' ? `sessionStorage.setItem('${applyKey}','${id}');sessionStorage.setItem('${deleteKey}','${deletion}');` : '';
                return send(200, 'text/html; charset=utf-8', `<!doctype html><script>window._networkCsrfToken='${csrf}';${seed}</script>${html}`);
            }
            if (req.url === '/favicon.ico') return send(404, 'text/plain', '');
            requests.push([req.method, req.url]);
            const target = `/api/cascade/rebuild/operations/${state.id}`;
            if (req.method === 'POST') {
                assert.equal(req.url, `${target}/resolve`);
                assert.equal(req.headers['x-csrf-token'], csrf);
                let body = '';
                for await (const chunk of req) body += chunk;
                assert.deepEqual(JSON.parse(body), {});
                state.started = true;
                return json(202, { operationId: state.id, status: 'running' });
            }
            assert.equal(req.method, 'GET');
            if (req.url === `${target}/journal`) return json(404, {});
            assert.equal(req.url, target);
            return json(200, { operationId: state.wrong ? randomUUID() : state.id, kind: 'apply', recovery: 'resolve',
                status: 'unknown', applyOutcome: 'unknown', reason: state.started ? 'ordinary-unconfirmed' : 'evidence-missing' });
        } catch (error) { errors.push(error); return json(500, {}); }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const origin = `http://127.0.0.1:${server.address().port}`;
    try {
        await browser.start(directory);
        for (const lang of ['ru', 'en', 'zh-CN']) await suite.test(lang, async () => {
            state = { lang, id: randomUUID(), deletion: randomUUID() };
            requests.length = 0;
            const text = key => t(`network.rebuildPreview.${key}`, lang);
            await browser.navigate(origin + '/seed');
            await browser.wait(visible(resolveButton));
            assert.equal(await browser.evaluate($(manual) + '.hidden'), true);
            await browser.click(resolveButton);
            await browser.wait(visible(manual));
            assert.equal(await browser.evaluate($(manual) + '.textContent'), text('resolveManualConfirm'));
            assert.equal(await browser.evaluate($('#rebuildPreviewResolution') + '.textContent'), text('resolveManualWarning'));
            assert.equal(await browser.evaluate(storage(applyKey)), state.id);
            await browser.navigate(origin + '/');
            await browser.wait(visible(lookup));
            assert.equal(await browser.evaluate($(manual) + '.hidden'), true);
            await browser.click(lookup);
            await browser.wait(visible(manual));
            state.wrong = true;
            await browser.click(manual);
            await browser.wait($(manual) + '.hidden');
            assert.equal(await browser.evaluate(storage(applyKey)), state.id);
            state.wrong = false;
            await browser.click(lookup);
            await browser.wait(visible(manual));
            await browser.click(manual);
            await browser.wait(`${$('#rebuildPreviewTitle')}.textContent === ${JSON.stringify(text('resolveManualCleared'))}`);
            assert.equal(await browser.evaluate(storage(applyKey)), null);
            assert.equal(await browser.evaluate(storage(deleteKey)), state.deletion);
            assert.notEqual(await browser.evaluate($('#rebuildOperationProgress') + '.dataset.status'), 'succeeded');
            assert.equal(await browser.evaluate('C3RebuildPreview.applyPending()'), true);
            assert.deepEqual(requests.filter(([method]) => method === 'POST'), [['POST', `/api/cascade/rebuild/operations/${state.id}/resolve`]]);
            assert.deepEqual(errors, []);
        });
    } finally {
        try { await browser.close(); }
        finally { await new Promise(resolve => server.close(resolve)); rmSync(directory, { force: true, recursive: true }); }
    }
});
