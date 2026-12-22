'use strict';

// Node 22 and pinned Firefox, in a loopback-only netns. Optionally set
// C3_PREVIEW_GRAPH_SCREENSHOTS to an existing private output directory.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { getLocale, t } = require('../src/middleware/i18n');

const root = resolve(__dirname, '..');
const [portal, relay, gateway, reserve, linkId, second, reserveLink] = [...'1234567'].map(d => d.repeat(24));
const csrf = 'A'.repeat(43);
const nodes = [[portal, 'Map-only portal', 'portal'], [relay, 'Map-only relay', 'relay'],
    [gateway, 'Map-only gateway', 'bridge'], [reserve, 'Map-only reserve', 'relay']]
    .map(([_id, name, cascadeRole]) => ({ _id, name, cascadeRole, type: 'xray', active: true, groups: [] }));
const edge = (id, source, target) => ({ data: { id: `link-${id}`, linkId: id, source, target, mode: 'forward', status: 'deployed' } });
const topology = { nodes: nodes.map(node => ({ data: { ...node, id: node._id, label: node.name, status: 'online' } })),
    edges: [edge(linkId, portal, relay), edge(second, relay, gateway), edge(reserveLink, reserve, portal)] };
const preview = '/api/cascade/rebuild/preview', reserveRead = `/api/cascade/rebuild/relay-reserve/${relay}`;
const graphModule = '/js/network/dist/preview-graph.js';
const graphBytes = readFileSync(join(root, 'public', graphModule));
const graphRev = createHash('sha256').update(graphBytes).digest('hex').slice(0, 16);
const graphHost = '#rebuildPreviewGraph';
const dialog = 'document.getElementById("rebuildPreview")';
const apply = '#rebuildPreviewApply', cancel = '#rebuildPreviewCancel';
const quote = JSON.stringify;
const q = selector => `document.querySelector(${quote(selector)})`;

const names = {
    ru: ['Основной вход', 'Действующий шлюз', 'Резервный узел'],
    en: ['Preview portal', 'Preview relay', 'Preview exit <west>'],
    'zh-CN': ['主入口', '华东区域中继节点国际出口网关', '超长名称测试：国际出口备用节点跨区域容灾线路监控及切换验证🌐'],
};

function report(withdraw, lang) {
    const label = names[lang];
    return { allowed: true, ...(!withdraw && { removal: true }), previewId: 'a'.repeat(128),
        nodes: [{ nodeId: portal, role: 'portal', profiles: [
            { profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] },
            { profile: 'bridge', change: 'unchanged', protectedChanged: false, sections: [] },
        ] }], previewGraph: { version: 1, kind: withdraw ? 'remove-reserve' : 'remove-link', nodes: [
            { id: portal, label: label[0], state: 'changed' }, { id: relay, label: label[1], state: 'retained' },
            { id: withdraw ? reserve : gateway, label: label[2], state: withdraw ? 'retained' : 'removed' },
        ], edges: [
            { id: linkId, source: portal, target: relay, state: 'retained' },
            { id: withdraw ? reserveLink : second, source: relay, target: withdraw ? reserve : gateway,
                state: withdraw ? 'reserve-removed' : 'removed' },
        ] } };
}

test('native Preview renders only the returned graph; fallbacks and cancel send no mutation', { timeout: 95_000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.TMPDIR);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'preview-graph-'));
    const browser = new Firefox();
    const previews = [], mutations = [], errors = [], assets = [];
    let mode = 'present', lang = 'en', releaseAsset, exit, topologyReads = 0;
    const server = createServer(async (req, res) => {
        const { pathname, searchParams } = new URL(req.url, 'http://fixture.invalid');
        const send = (body, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? quote(body) : body);
        };
        try {
            if (req.method === 'POST' && pathname === preview) {
                assert.equal(req.headers['x-csrf-token'], csrf);
                let raw = '';
                for await (const bytes of req) raw += bytes;
                const body = JSON.parse(raw);
                const withdraw = mode === 'withdraw';
                assert.deepEqual(body, withdraw ? { linkId } : { linkId, remove: true });
                previews.push(body);
                const view = report(withdraw, lang);
                if (mode === 'missing') delete view.previewGraph;
                if (mode === 'malformed') view.previewGraph.edges[1].target = 'not-in-preview';
                return send(view);
            }
            if (req.method !== 'GET') {
                mutations.push([req.method, pathname]);
                return send({}, 500);
            }
            if (pathname === '/panel/nodes') {
                const lang = searchParams.get('lang');
                const html = await ejs.renderFile(join(root, 'views/nodes.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), useModernMap: true,
                    nodesMapQuery: searchParams.get('map'), c3Rebuild: true, c3RelayReserve: true, csrfToken: csrf,
                    nodes, groups: [], linksCount: topology.edges.length, ipProtocolCount: {}, loadBalancingEnabled: false,
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css">${html}`, 200, 'text/html; charset=utf-8');
            }
            if (pathname === '/api/cascade/topology') { topologyReads++; return send(topology); }
            if (pathname === reserveRead) return send({ chains: [{ linkId, gatewayId: gateway, gatewayName: 'Шлюз',
                reserveNodeId: null, appliedReserveNodeId: reserve, options: [{ nodeId: reserve, name: 'Резерв' }] }] });
            if (pathname.startsWith('/api/cascade/rebuild/operations/')) return send({}, 404);
            if (pathname === graphModule) {
                assert.equal(searchParams.get('v'), graphRev);
                const assetMode = mode;
                assets.push(assetMode);
                if (assetMode === 'broken') return send('', 404, 'text/plain');
                if (assetMode === 'late') await new Promise(done => { releaseAsset = done; });
                return send(graphBytes, 200, 'text/javascript');
            }
            if (/^\/(js|css|img|fonts|vendor)\//.test(pathname)) {
                try {
                    const type = pathname.endsWith('.js') ? 'text/javascript' : pathname.endsWith('.css') ? 'text/css'
                        : pathname.endsWith('.json') ? 'application/json' : pathname.endsWith('.svg') ? 'image/svg+xml' : 'application/octet-stream';
                    return send(readFileSync(join(root, 'public', pathname)), 200, type);
                } catch (err) { if (err.code !== 'ENOENT') throw err; }
            } else if (pathname.startsWith('/api/')) throw Error(`Unexpected GET ${pathname}`);
            return send('', 404, 'text/plain');
        } catch (err) { errors.push(err); return send({}, 500); }
    });
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        await browser.start(scratch);
        assert.match(await browser.evaluate('navigator.userAgent'), /Firefox\//);
        await browser.send('session.subscribe', { events: ['network.beforeRequestSent'] });
        const origin = `http://127.0.0.1:${server.address().port}`;
        const page = async (locale, map = true) => {
            lang = locale;
            await browser.navigate(`${origin}/panel/nodes?lang=${locale}${map ? '&map=modern' : ''}`);
            await browser.evaluate(`(() => {
                window.previewGraphPaint = new Set();
                // Cytoscape can paint text into an offscreen texture first.
                for (const ctx of [CanvasRenderingContext2D, window.OffscreenCanvasRenderingContext2D].filter(Boolean)) {
                    const fillText = ctx.prototype.fillText;
                    ctx.prototype.fillText = function(text, ...args) {
                        if (this.fillStyle === '#f8fafc') window.previewGraphPaint.add(text.trim());
                        return fillText.call(this, text, ...args);
                    };
                }
            })()`);
        };
        const choose = async lang => {
            const selector = `.nmc-pill[data-link="link-${linkId}"]`;
            await browser.wait(`!!${q(selector)}`);
            await browser.click(selector);
            const text = quote(t('network.map.linkActions.remove', lang));
            await browser.wait(`(() => {
                const button = [...document.querySelectorAll('.nm-link-actions button')].find(b => b.textContent === ${text});
                if (button) button.id = 'fixture-remove'; return !!button;
            })()`);
        };
        const openRemoval = async lang => {
            await browser.click('#fixture-remove');
            await browser.wait(`${dialog}.open && ${q(apply)}.textContent === ${quote(t('network.rebuildPreview.remove', lang))}`);
        };
        const empty = `${q(graphHost)}.hidden && !${q(graphHost)}.childElementCount`;
        const close = async () => {
            await browser.click(cancel);
            await browser.wait(`!${dialog}.open && ${q(cancel)}.onclick === null && ${empty}`);
        };
        const verify = async (lang, withdraw = false) => {
            const copy = getLocale(lang).network.rebuildPreview.previewGraph;
            await browser.wait(`!${q(graphHost)}.hidden && !!${q(`${graphHost} canvas`)}?.width`, 5000);
            assert.equal(await browser.evaluate(`${q(`${graphHost} h3`)}.textContent`), withdraw ? copy.removeReserveTitle : copy.removeLinkTitle);
            const plot = q(`${graphHost} [role="img"]`);
            const label = await browser.evaluate(`${plot}.getAttribute('aria-label')`);
            const [entry, middle, exit] = names[lang];
            const affectedLink = withdraw ? copy.reserveRemovedEdge : copy.removedEdge;
            assert.equal(label, [`${entry} (${copy.changedNode})`, `${middle} (${copy.retainedNode})`,
                `${exit} (${withdraw ? copy.retainedNode : copy.removedNode})`, `${entry} → ${middle} (${copy.retainedEdge})`,
                `${middle} → ${exit} (${affectedLink})`].join('; '));
            assert.equal(await browser.evaluate(`getComputedStyle(${plot}).pointerEvents`), 'none');
            const expected = [copy.retainedNode, copy.changedNode, ...(!withdraw ? [copy.removedNode] : []),
                copy.retainedEdge, affectedLink];
            assert.deepEqual(await browser.evaluate(`[...document.querySelectorAll('${graphHost} li')].map(li => li.lastChild.textContent)`), expected);
            assert.equal(await browser.evaluate(`document.querySelectorAll('${graphHost} .rebuild-graph-node-cross').length`), withdraw ? 0 : 1);
            const details = await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`);
            assert.ok(details.includes(t('network.rebuildPreview.routing', lang)));
            // Check the actual canvas painted all three expected colors (not just a mounted legend).
            const rgb = withdraw ? [249, 168, 212] : [248, 113, 113];
            await browser.wait(`(() => {
                const colors = new Set();
                for (const canvas of document.querySelectorAll('${graphHost} canvas')) {
                    const rgba = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data;
                    for (let i = 0; i < rgba.length; i += 4) if (rgba[i+3] === 255) colors.add(rgba[i]*65536 + rgba[i+1]*256 + rgba[i+2]);
                }
                return ${quote([rgb, [250, 204, 21], [148, 163, 184]])}.every(([r,g,b]) => colors.has(r*65536 + g*256 + b));
            })()`, 5000);
            const painted = await browser.evaluate('[...window.previewGraphPaint].filter(text => text !== "×")');
            const expectedLines = {
                ru: [entry, 'Действующий', 'шлюз', exit],
                en: [entry, middle, 'Preview exit', '<west>'],
                'zh-CN': [entry],
            }[lang];
            for (const line of expectedLines) assert.ok(painted.includes(line), `Firefox did not paint ${quote(line)}: ${quote(painted)}`);
            if (lang === 'zh-CN') {
                const others = painted.filter(line => line !== entry);
                assert.equal(others.length, 4, quote(painted));
                const middleLines = others.filter(line => middle.includes(line));
                assert.equal(middleLines.length, 2, quote(painted));
                assert.equal(middleLines.join(''), middle);
                const longLines = others.filter(line => !middleLines.includes(line));
                assert.match(longLines[1], /…$/);
                assert.ok(exit.startsWith(longLines.join('').slice(0, -1)), quote(longLines));
            } else {
                assert.deepEqual(new Set(painted), new Set(expectedLines));
            }
            assert.deepEqual(await browser.evaluate(`(() => {
                const plot = ${plot}, r = plot.getBoundingClientRect();
                return [...plot.querySelectorAll('[title]')].map(node => {
                    const { x, y, width, height } = node.getBoundingClientRect();
                    const hit = document.elementFromPoint(x + width / 2, y + height / 2);
                    return [node.title, width > 0 && height > 0 && x >= r.left && y >= r.top
                        && x + width <= r.right && y + height <= r.bottom, hit === node];
                });
            })()`), names[lang].map(name => [name, true, true]));
        };
        const paint = () => browser.evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');
        const screenshot = async name => {
            if (!process.env.C3_PREVIEW_GRAPH_SCREENSHOTS) return;
            await paint();
            const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
            writeFileSync(join(process.env.C3_PREVIEW_GRAPH_SCREENSHOTS, `${name}.png`), Buffer.from(data, 'base64'));
        };

        await page('en'); await choose('en');
        assert.equal(await browser.evaluate(`${q('.nm-insp')}.textContent.includes('Map-only relay')`), true);
        assert.deepEqual(assets, []);
        const reads = topologyReads;
        await openRemoval('en'); await verify('en'); await screenshot('link-removal-en'); await close();
        const details = await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`);
        for (const fallback of ['missing', 'malformed']) {
            mode = fallback;
            await openRemoval('en');
            assert.equal(await browser.evaluate(empty), true);
            assert.equal(await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`), details);
            await close();
        }
        assert.deepEqual(assets, ['present']);
        assert.equal(topologyReads, reads, 'the Preview never re-queries the map');

        mode = 'withdraw';
        await page('ru', false);
        await browser.click(`#nodesTable [data-relay-reserve="${relay}"]`);
        const reserveButton = `[data-reserve-chain="${linkId}"] [data-reserve-preview]`;
        await browser.wait(`${q(reserveButton)}?.getAttribute('aria-disabled') === 'false'`);
        await browser.click(reserveButton);
        await browser.wait(`${dialog}.open && !${q(apply)}.hidden`);
        await verify('ru', true); await screenshot('reserve-withdrawal-ru'); await close();
        await browser.wait(`${q('[data-reserve-close]')}.getAttribute('aria-disabled') === null`);
        await browser.click('[data-reserve-close]');

        mode = 'present';
        await page('zh-CN'); await choose('zh-CN'); await openRemoval('zh-CN'); await verify('zh-CN');
        await screenshot('link-removal-zh-CN');
        await page('en'); await choose('en'); // navigate while mounted
        assert.equal(await browser.evaluate(empty), true);
        mode = 'late';
        await openRemoval('en');
        await browser.wait(empty);
        assert.equal(assets.at(-1), 'late');
        await close();
        mode = 'missing';
        await openRemoval('en');
        releaseAsset(); releaseAsset = undefined;
        await browser.wait(`performance.getEntriesByName(${quote(`${origin}${graphModule}?v=${graphRev}`)}).length === 1`);
        await paint();
        assert.equal(await browser.evaluate(empty), true);
        await close();

        for (const fallback of ['broken', 'renderer-fails']) {
            mode = fallback;
            await page('en'); await choose('en');
            if (mode === 'renderer-fails') await browser.evaluate('(window.ResizeObserver = undefined, true)');
            await openRemoval('en');
            await browser.wait(`performance.getEntriesByName(${quote(`${origin}${graphModule}?v=${graphRev}`)}).length === 1`);
            await paint();
            assert.equal(await browser.evaluate(empty), true);
            assert.equal(await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`), details);
            await close();
        }
        assert.deepEqual(assets, ['present', 'withdraw', 'present', 'late', 'broken', 'renderer-fails']);
        assert.deepEqual(previews, [true, true, true, false, true, true, true, true, true]
            .map(remove => remove ? { linkId, remove } : { linkId }));
        assert.deepEqual(mutations, []);
        assert.deepEqual(errors, []);
        const responses = browser.events.filter(evt => evt.method === 'network.responseCompleted');
        assert.ok(responses.some(evt => evt.params.request.url === `${origin}${graphModule}?v=${graphRev}`));
        const internetRequests = browser.events.filter(evt => evt.method === 'network.beforeRequestSent')
            .map(evt => evt.params.request.url).filter(url => /^https?:/.test(url));
        assert.ok(internetRequests.includes(`${origin}${graphModule}?v=${graphRev}`));
        assert.deepEqual(internetRequests.filter(url => !url.startsWith(`${origin}/`)), []);
    } finally {
        releaseAsset?.();
        if (browser.child?.exitCode === null && browser.socket?.readyState === 1) {
            await browser.send('browser.close').catch(() => {});
            if (browser.child.exitCode === null) await once(browser.child, 'exit', { signal: AbortSignal.timeout(5000) }).catch(() => {});
        }
        exit = await browser.close();
        await new Promise(done => server.close(done));
        rmSync(scratch, { recursive: true, force: true });
    }
    assert.ok(exit.pid && exit.exitCode === 0 && exit.signalCode === null && exit.profileRemoved, quote(exit));
    console.log(`PREVIEW_GRAPH_FIREFOX_PASS: ${previews.length} Preview receipts, ${mutations.length} mutations, browser exit ${exit.exitCode}`);
});
