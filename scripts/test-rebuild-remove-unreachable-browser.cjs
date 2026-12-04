'use strict';

// In a private loopback-only netns with Node 22, pinned EJS and Firefox ESR.
// Real rendered templates and shipped JS; HTTP models the writer and readbacks.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { once } = require('node:events');
const { networkInterfaces } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { t, getLocale } = require('../src/middleware/i18n');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');

const root = path.resolve(__dirname, '..');
const [source, target, linkId] = ['1', '2', '3'].map(n => n.repeat(24));
const csrf = 'A'.repeat(43), token = 'f'.repeat(64), ordinaryToken = 'a'.repeat(64);
const marker = '<img data-fixture-injected src="/unexpected">';
const base = `/api/cascade/rebuild/links/${linkId}/remove-unreachable`;
const nodePage = `/panel/nodes/${source}`;
const normalPreview = '/api/cascade/rebuild/preview', normalDelete = `/api/cascade/links/${linkId}`;
const sourceNode = { _id: source, name: 'Portal', type: 'xray', cascadeRole: 'portal', active: true, groups: [] };
const targetNode = { ...sourceNode, _id: target, name: 'Relay', cascadeRole: 'relay' };
const graph = {
    nodes: [sourceNode, targetNode].map(n => ({ data: { ...n, id: n._id, label: n.name, status: 'online' } })),
    edges: [{ data: { id: `link-${linkId}`, linkId, source, target, mode: 'forward', status: 'deployed' } }],
};
const modal = 'document.getElementById("rebuildPreview")';
const apply = '#rebuildPreviewApply', close = '#rebuildPreviewCancel';
const visibleDialog = `${modal}.open`;
const warning = 'document.getElementById("rebuildPreviewWarning").textContent';
const details = 'document.getElementById("rebuildPreviewDetails").textContent';
const card = `#nodesTable [data-remove-unreachable-node="${source}"]`;
const cardLink = `${card} [data-remove-unreachable-link]`;
const mapLink = '.nm-insp [data-remove-unreachable-link]';
const previewBody = mode => ({ linkId, mode, ...(mode === 'ordinary' ? {} : { token }),
    skipped: mode === 'ordinary' ? [] : [
        { nodeId: target, side: 'target', name: marker },
        ...(mode === 'panel-only' ? [{ nodeId: source, side: 'source', name: 'Portal' }] : []),
    ],
    changes: mode === 'one-side' ? [{ role: 'bridge', profile: 'bridge', type: 'inbound', tag: 'owned-inbound', secret: 'private-config-fixture' }] : [],
    dependencies: [],
});

test('rendered node cards and shipped map share one unreachable-link workflow', { timeout: 100000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.TMPDIR);
    const scratch = mkdtempSync(path.join(process.env.TMPDIR, 'unreachable-browser-'));
    const browser = new Firefox();
    const requests = [], errors = [];
    let scenario, present, reads, pageReads, holdRead, waiting, reply;
    const reset = (mode, response) => {
        scenario = mode; present = true; reads = 0; pageReads = 0; holdRead = false; waiting = null; reply = response;
        requests.length = errors.length = 0;
    };
    const server = createServer(async (req, res) => {
        const send = (data, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(data) : data);
        };
        try {
            const url = new URL(req.url, 'http://fixture.invalid');
            const route = url.pathname;
            if (['/panel/nodes', nodePage].includes(route) && req.method === 'GET') {
                pageReads++;
                const lang = url.searchParams.get('lang') || 'en';
                const edit = route === nodePage;
                const html = await ejs.renderFile(path.join(root, edit ? 'views/node-form.ejs' : 'views/nodes.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), c3Rebuild: !url.searchParams.has('classic'),
                    c3RemoveUnreachable: url.searchParams.get('unreachable') === '1',
                    csrfToken: csrf, useModernMap: !url.searchParams.has('classic'), nodesMapQuery: url.searchParams.get('map'),
                    nodes: [sourceNode, targetNode], groups: [], linksCount: 1, ipProtocolCount: {}, loadBalancingEnabled: false,
                    node: sourceNode, error: null, panelDomain: '', panelAcmeEmail: '', lastInitScript: '', candidateNodes: [], baseUrl: '',
                    cascadeLinks: present ? [{ _id: linkId, name: 'Cascade', portalNode: sourceNode, bridgeNode: targetNode }] : [],
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}`, 200, 'text/html; charset=utf-8');
            }
            if (route === '/api/cascade/topology' && req.method === 'GET') {
                reads++;
                if (holdRead) await new Promise(resolve => { waiting = resolve; });
                return send({ ...graph, edges: present ? graph.edges : [] });
            }
            if (req.method === 'GET' && /^\/(js|css|img)\//.test(route)) {
                try {
                    return send(readFileSync(path.join(root, 'public', route)), 200,
                        route.endsWith('.js') ? 'text/javascript' : route.endsWith('.css') ? 'text/css' : 'image/svg+xml');
                } catch (_) { return send('', 404, 'text/plain'); }
            }
            assert.equal(req.headers['x-csrf-token'], csrf);
            assert.match(req.headers.origin, /^http:\/\/127\.0\.0\.1:/);
            const parts = [];
            for await (const part of req) parts.push(part);
            const body = JSON.parse(Buffer.concat(parts).toString());
            requests.push([req.method, route, body]);
            if (route === `${base}/preview`) return reply?.preview
                ? send(reply.preview.data, reply.preview.status) : send(previewBody(scenario));
            if (route === `${base}/confirm`) {
                if (reply?.drop) {
                    // Lose the result after response headers, not before the
                    // browser's HTTP stack knows the request got a response.
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                    return res.write('{', () => res.destroy());
                }
                if (reply?.confirm) return send(reply.confirm.data, reply.confirm.status);
                present = false;
                return send({ outcome: scenario === 'panel-only' ? scenario : 'deleted', deleted: linkId });
            }
            if (route === normalPreview) return send({ allowed: true, previewId: ordinaryToken,
                nodes: [source, target].map(nodeId => ({ nodeId, profiles: ['main', 'bridge'].map(profile => ({
                    profile, change: 'replace', protectedChanged: false, sections: ['routing'],
                })) })) });
            if (route === normalDelete && req.method === 'DELETE') {
                present = false;
                return send({ executionMode: 'rebuild', allowed: true, previewId: ordinaryToken, deleted: linkId });
            }
            throw Error(`unexpected route: ${req.method} ${route}`);
        } catch (err) { errors.push(err.message); send({}, 500); }
    });
    server.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        await browser.start(scratch);
        const open = async ({ map = false, lang = 'en', classic = false, enabled = true, edit = false } = {}) => {
            await browser.navigate(`http://127.0.0.1:${server.address().port}${edit ? nodePage : '/panel/nodes'}?lang=${lang}${map ? '&map=modern' : ''}${classic ? '&classic' : ''}${enabled ? '&unreachable=1' : ''}`);
        };
        const words = lang => getLocale(lang).network.removeUnreachable;
        const verifyAsset = async name => {
            const file = `js/${name}`;
            const digest = bytes => createHash('sha256').update(bytes).digest('hex');
            const expected = digest(readFileSync(path.join(root, 'public', file)));
            const revision = expected.slice(0, 16);
            assert.equal(await browser.evaluate(`[...document.scripts].some(s => new URL(s.src || location.href).pathname + new URL(s.src || location.href).search === ${JSON.stringify(`/${file}?v=${revision}`)})`), true);
            const response = await fetch(`http://127.0.0.1:${server.address().port}/${file}?v=${revision}`);
            assert.equal(response.status, 200);
            assert.equal(digest(Buffer.from(await response.arrayBuffer())), expected);
        };
        const openCard = async () => {
            assert.equal(await browser.evaluate(`${JSON.stringify(card)} && !!document.querySelector(${JSON.stringify(card)})`), true, 'real node-card link affordance');
            await browser.click(`${card} summary`);
            await browser.wait(`!!document.querySelector(${JSON.stringify(cardLink)})`);
        };
        const openMapEdge = async () => {
            await browser.wait('!!document.querySelector(".nmc-pill[data-link]")');
            await browser.click('.nmc-pill[data-link]');
        };
        const postPreview = ['POST', `${base}/preview`, {}];
        const confirm = (body = { token }) => ['POST', `${base}/confirm`, body];
        const waitForResult = text => browser.wait(`${visibleDialog} && ${warning}.includes(${JSON.stringify(text)})`);

        reset('ordinary');
        await open({ map: true, enabled: false }); await openMapEdge();
        assert.equal(await browser.evaluate(`!!document.querySelector(${JSON.stringify(mapLink)})`), false);
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node]")'), false);
        assert.equal(await browser.evaluate(`(() => {
            const btn = Array.from(document.querySelectorAll('.nm-link-actions button')).find(b => b.textContent === ${JSON.stringify(t('network.map.linkActions.remove', 'en'))});
            if (!btn) return false;
            btn.id = 'fixture-ordinary-remove'; return true;
        })()`), true, 'ordinary Remove is still available');
        await browser.click('#fixture-ordinary-remove'); await browser.wait(visibleDialog);
        await browser.click(apply); await browser.wait('!document.querySelector(".nmc-pill[data-link]")');
        assert.deepEqual(requests, [['POST', normalPreview, { linkId, remove: true }], ['DELETE', normalDelete, { expectedPreview: ordinaryToken }]]);
        await open({ edit: true, enabled: false });
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node]")'), false);

        reset('one-side');
        await open({ lang: 'ru' }); await openCard(); await verifyAsset('rebuild-preview.js');
        await browser.click(cardLink); await browser.wait(visibleDialog);
        assert.equal(await browser.evaluate(warning), words('ru').oneSideWarning);
        assert.ok(await browser.evaluate(`${details}.includes(${JSON.stringify(marker)}) && ${details}.includes('inbound') && ${details}.includes('owned-inbound')`));
        assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
        assert.equal(await browser.evaluate(`${details}.includes('private-config-fixture')`), false);
        await browser.click(close);
        await browser.wait(`!${visibleDialog}`);
        assert.deepEqual(requests, [postPreview]);
        await browser.click(cardLink); await browser.wait(visibleDialog);
        const priorReads = reads;
        holdRead = true;
        await browser.click(apply);
        await browser.wait(`!${visibleDialog}`);
        assert.deepEqual(requests, [postPreview, postPreview, confirm()]);
        for (let i = 0; i < 30 && !waiting; i++) await new Promise(resolve => setTimeout(resolve, 50));
        assert.ok(waiting, 'card readback began before the result');
        holdRead = false; waiting();
        await waitForResult(words('ru').deleted);
        assert.equal(await browser.evaluate(`!!document.querySelector(${JSON.stringify(cardLink)})`), false);
        assert.ok(reads > priorReads); assert.equal(pageReads, 1);

        reset('panel-only');
        await open({ map: true, lang: 'zh-CN' }); await verifyAsset('network/dist/index.js'); await openMapEdge();
        await browser.click(mapLink); await browser.wait(visibleDialog);
        assert.equal(await browser.evaluate(warning), words('zh-CN').panelOnlyWarning);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').textContent`), words('zh-CN').confirmPanelOnly);
        await browser.click(apply); await waitForResult(words('zh-CN').panelOnlyDeleted);
        assert.deepEqual(requests, [postPreview, confirm({ token, panelOnly: true })]);
        assert.equal(await browser.evaluate('!!document.querySelector(".nmc-pill[data-link]")'), false);
        assert.equal(pageReads, 1);

        for (const [code, key, surface] of [
            ['REBUILD_UNREACHABLE_APPLY_UNKNOWN', 'applyUnknown', 'map'],
            ['REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN', 'settlementUnknown', 'card'],
            [null, 'confirmUnknown', 'card'],
        ]) {
            reset('one-side', code ? { confirm: { status: 409, data: { error: { code, message: marker } } } } : { drop: true });
            await open({ map: surface === 'map' });
            if (surface === 'map') await openMapEdge(); else await openCard();
            const button = surface === 'map' ? mapLink : cardLink;
            await browser.click(button); await browser.wait(visibleDialog);
            const before = reads;
            await browser.evaluate(`(() => { const b = document.querySelector('${apply}'); b.click(); b.click(); return true; })()`);
            await waitForResult(words('en')[key]);
            assert.equal(await browser.evaluate(`${warning}.includes(${JSON.stringify(marker)})`), false);
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            assert.deepEqual(requests, [postPreview, confirm()]);
            assert.ok(reads > before); assert.equal(pageReads, 1);
            await browser.click(close); await browser.wait(`!${visibleDialog}`);
            await browser.click(button); await waitForResult(words('en')[key]);
            assert.deepEqual(requests, [postPreview, confirm()], 'no repeat after an unknown result');
        }

        for (const [code, reason] of [
            ['REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED', 'Could not verify authority to change MAIN on the reachable node.'],
            ['PRIVATE_UNKNOWN_REFUSAL', ''],
        ]) {
            reset('one-side', { preview: { status: 409, data: { error: { code, message: marker } } } });
            await open(); await openCard(); await browser.click(cardLink); await waitForResult(words('en').refused);
            assert.equal(await browser.evaluate(warning), [words('en').refused, reason].filter(Boolean).join(' '));
            assert.deepEqual(requests, [postPreview]);
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
        }

        const hiddenDependencyMessage = 'private-dependency-fixture';
        const blocked = { ...previewBody('one-side'), changes: [], dependencies: [{ kind: 'route-group', id: target, message: hiddenDependencyMessage }] };
        delete blocked.token;
        reset('one-side', { preview: { status: 200, data: blocked } });
        await open({ map: true }); await openMapEdge(); await browser.click(mapLink); await waitForResult(words('en').refused);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
        assert.ok(await browser.evaluate(`${details}.includes('Route group · ${target}') && !${details}.includes(${JSON.stringify(hiddenDependencyMessage)})`));
        assert.deepEqual(requests, [postPreview]);

        for (const token of [undefined, 'opaque.fixture-token', 'A'.repeat(64), `${'a'.repeat(64)}\n`]) {
            reset('panel-only', { preview: { status: 200, data: { ...previewBody('panel-only'), token } } });
            await open(); await openCard(); await browser.click(cardLink); await waitForResult(words('en').refused);
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            assert.deepEqual(requests, [postPreview]);
        }

        reset('one-side', { confirm: { status: 409, data: { error: { code: 'REBUILD_PREVIEW_CHANGED' } } } });
        await open(); await openCard(); await browser.click(cardLink); await browser.wait(visibleDialog);
        await browser.click(apply); await waitForResult(words('en').confirmRefused);
        assert.deepEqual(requests, [postPreview, confirm()]);

        for (const map of [true, false]) {
            reset('ordinary'); await open({ map });
            if (map) await openMapEdge(); else await openCard();
            await browser.click(map ? mapLink : cardLink);
            await browser.wait(`${visibleDialog} && document.querySelector('${apply}').textContent === ${JSON.stringify(t('network.rebuildPreview.remove', 'en'))}`);
            assert.deepEqual(requests, [postPreview, ['POST', normalPreview, { linkId, remove: true }]]);
            await browser.click(apply);
            await browser.wait(map ? '!document.querySelector(".nmc-pill[data-link]")' : `!document.querySelector(${JSON.stringify(cardLink)})`);
            assert.deepEqual(requests, [postPreview, ['POST', normalPreview, { linkId, remove: true }], ['DELETE', normalDelete, { expectedPreview: ordinaryToken }]]);
            assert.equal(pageReads, 1);
        }

        reset('one-side');
        const editCard = `[data-remove-unreachable-node="${source}"]`;
        const editLink = `${editCard} [data-remove-unreachable-link]`;
        await open({ edit: true });
        assert.deepEqual(errors, [], 'render the node detail template');
        await verifyAsset('rebuild-preview.js');
        // The list already tests the summary click. Open the detail disclosure
        // through the native property (which queues the real toggle event).
        await browser.evaluate(`document.querySelector('${editCard}').open = true`);
        try { await browser.wait(`!!document.querySelector('${editLink}')`, 3000); }
        catch (error) {
            const state = await browser.evaluate(`(() => { const el = document.querySelector('${editCard}'); return [el.open, el.innerText, typeof window.C3RebuildPreview, typeof window._networkCsrfToken]; })()`);
            throw Error(`Node card did not open: ${JSON.stringify({ state, reads, errors })}`, { cause: error });
        }
        await browser.click(editLink); await browser.wait(visibleDialog);
        await browser.click(apply); await waitForResult(words('en').deleted);
        assert.equal(await browser.evaluate(`!!document.querySelector('${editLink}, [data-node-cascade-link]')`), false);
        assert.deepEqual(requests, [postPreview, confirm()]);
        assert.equal(pageReads, 1);

        await open({ classic: true });
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node]")'), false);
        assert.deepEqual(errors, []);
    } finally {
        waiting?.();
        await browser.close();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    }
});
