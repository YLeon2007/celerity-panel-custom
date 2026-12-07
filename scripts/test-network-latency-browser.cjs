'use strict';

// Run in a private loopback-only netns with C3_REBUILD_CHAIN_APPLY unset.
// CYTOSCAPE_JS is the verified local Classic renderer (instead of its CDN).
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox, sleep } = require('./anyorder-browser-acceptance/firefox.cjs');
const locales = require('../src/locales/ru.json');

const root = path.resolve(__dirname, '..');
const file = name => path.join(root, name);
const q = JSON.stringify;
const call = (fn, ...args) => `(${fn})(${args.map(q).join(',')})`;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const id = n => n.toString(16).padStart(24, '0');
const edgeId = i => `link-${id(40 + i)}`;
const link = i => `[data-link="${edgeId(i)}"]`;

// Synthetic production-shaped projection: fan-in, relay transit, two exits,
// nearby countries and dispersed portals; no live inventory or RTT samples.
const nodes = [
    ['portal', 'US', 0, 0], ['relay', 'DE', 370, 0], ['portal', 'JP', 0, 125],
    ['bridge', 'GB', 760, 0], ['portal', 'CZ', 0, 250], ['relay', 'PL', 370, 250],
    ['bridge', 'NL', 760, 250], ['portal', 'FI', 0, 375], ['relay', 'SE', 370, 375],
    ['bridge', 'AU', 760, 375], ['standalone', 'CA', 760, 515],
].map(([cascadeRole, country, x, y], n) => ({
    data: { id: id(n + 1), label: `Fixture ${cascadeRole} ${country}`, cascadeRole, country, type: 'xray', status: 'online' },
    position: { x, y },
}));
const pairs = [
    [0, 1, 37], [2, 1, null], [1, 3, 26], [4, 5, 11], [5, 6, 18], [7, 8, 9],
    [8, 9, null], [1, 6, null, 'deployed'], [5, 3, null, 'deployed'], [8, 5, null, 'deployed'],
    [4, 6, null, 'deployed', true],
];
function topology(after) {
    const now = Date.now();
    const edges = pairs.map(([source, target, ms, status = 'online', hasUnappliedChanges = false], i) => ({ data: {
        id: edgeId(i), linkId: id(40 + i), source: nodes[source].data.id, target: nodes[target].data.id,
        label: `Fixture link ${i}`, active: true, rebuildApplied: true, applicationState: 'applied', hasUnappliedChanges,
        mode: i === 6 ? 'forward' : 'reverse', status, tunnelProtocol: 'vless', tunnelTransport: 'tcp',
        latencyMs: after && i < 2 ? [null, 62][i] : ms, tunnelPort: 24401 + i, priority: i < 7 ? 10 : 100,
        ...(status === 'online' && { observationExpiresAt: now + 80000, lastHealthCheck: new Date(now - 500).toISOString() }),
    } }));
    if (after) {
        // Raw values intentionally survive the wire: the renderer must consult
        // the shared presentation rule instead of appending any non-null RTT.
        edges[2].data.latencyMs = '26';
        edges[3].data.latencyMs = -11;
        Object.assign(edges[4].data, { observationExpiresAt: now - 1000, lastHealthCheck: new Date(now - 121000).toISOString() });
        edges[5].data.latencyMs = 0;
        edges[7].data.latencyMs = 55; // not online
        Object.assign(edges[8].data, { status: 'online', latencyMs: 14, observationExpiresAt: now + 3200,
            lastHealthCheck: new Date(now - 116800).toISOString() });
    }
    return { nodes, edges };
}

async function page(modern, c3Rebuild) {
    const locals = {
        lang: 'ru', locales, t: key => key.split('.').reduce((o, k) => o?.[k], locales) ?? key,
        title: 'RTT fixture', page: 'nodes', nodes: [], groups: [], linksCount: pairs.length, ipProtocolCount: {},
        c3Rebuild, csrfToken: '', useModernMap: modern, nodesMapQuery: modern ? 'map=modern' : 'map=classic',
        loadBalancingEnabled: false,
    };
    const content = await ejs.renderFile(file('views/nodes.ejs'), locals);
    const html = await ejs.renderFile(file('views/layout.ejs'), { ...locals, content });
    // Keep actual lazy loaders, assets and styling; CSP excludes external assets.
    return html.replace('https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.4/cytoscape.min.js', '/fixture-cytoscape.js');
}

function pillGeometry(pillSelector, pathSelector) {
    const pill = document.querySelector(pillSelector), text = pill.querySelector('.ms');
    const arc = document.querySelector(pathSelector), rect = pill.getBoundingClientRect();
    const point = arc.getPointAtLength(arc.getTotalLength() / 2).matrixTransform(arc.getScreenCTM());
    const x = rect.x + rect.width / 2, y = rect.y + rect.height / 2;
    const hit = pill.contains(document.elementFromPoint(x, y));
    const crowded = [...document.querySelectorAll('.nmg-card,.nmc-card')].some(card => {
        const c = card.getBoundingClientRect();
        return c.width && c.height && rect.left < c.right && rect.right > c.left && rect.top < c.bottom && rect.bottom > c.top;
    });
    return { text: text?.textContent, hit, crowded, center: [x, y], distance: Math.hypot(point.x - x, point.y - y),
        height: text?.getBoundingClientRect().height };
}

function classicGeometry(id) {
    const container = document.querySelector('#cy');
    const { cy } = container._cyreg, edge = cy.getElementById(id), mid = edge.renderedMidpoint();
    const zoom = cy.zoom();
    const rect = container.getBoundingClientRect();
    const ctx = document.createElement('canvas').getContext('2d');
    const painted = [];
    const fill = ctx.fillText;
    ctx.fillText = function (s, x, y, ...rest) {
        if (s === edge.style('label')) {
            const point = new DOMPoint(x, y).matrixTransform(this.getTransform());
            const scale = Math.hypot(this.getTransform().a, this.getTransform().b);
            painted.push({ font: parseFloat(this.font) * scale, distance: Math.hypot(point.x - mid.x, point.y - mid.y) });
        }
        return fill.call(this, s, x, y, ...rest);
    };
    // The texture renderer and this uncached text draw both use Cytoscape's
    // eleTextBiggerThanMin gate. Do not force visibility or override the scale.
    ctx.translate(cy.pan().x, cy.pan().y);
    ctx.scale(zoom, zoom);
    cy.renderer().drawElementText(ctx, edge);
    const point = [rect.x + mid.x, rect.y + mid.y];
    return { zoom, painted, point, hit: container.contains(document.elementFromPoint(...point)) };
}

function geoGeometry(selector) {
    const group = document.querySelector(`.nmo ${selector}`);
    const text = group.querySelector('.arc-latency'), path = group.querySelector('.arc'), hit = group.querySelector('.arc-hit');
    const length = path.getTotalLength(), matrix = path.getScreenCTM();
    const rect = text?.getBoundingClientRect();
    const at = f => path.getPointAtLength(length * f).matrixTransform(matrix);
    const anchors = [0.5, 0.35, 0.65].map(f => at(f));
    const pos = anchors.find(p => rect && Math.abs(rect.x + rect.width / 2 - p.x) < 2 && p.y - rect.bottom >= 1 && p.y - rect.bottom <= 12);
    const hitPoint = [0.5, 0.35, 0.65, 0.25, 0.75].map(f => at(f)).find(p => document.elementFromPoint(p.x, p.y) === hit);
    const overlapsNode = [...document.querySelectorAll('.nmo .mk .halo,.nmo .mk .flag,.nmo .mk .lbl,.nmo .mk.cdn rect')].some(node => {
        const b = node.getBoundingClientRect();
        return rect && b.width && b.height && rect.left < b.right && rect.right > b.left && rect.top < b.bottom && rect.bottom > b.top;
    });
    const visible = text && getComputedStyle(text).visibility === 'visible' && rect.width > 0 && rect.height > 0;
    return { text: text?.textContent, visible: !!visible, height: rect?.height, above: !!pos, overlapsNode,
        pointer: text && getComputedStyle(text).pointerEvents, hitPoint: hitPoint && [hitPoint.x, hitPoint.y] };
}

test('native Firefox RTT: Classic (both assets), Chains, Graph, Geo', { timeout: 90000 }, async t => {
    assert.ok(!Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'), 'chain apply must be unset');
    const ip = (...args) => execFileSync('ip', args, { encoding: 'utf8' }).trim();
    assert.match(ip('-o', 'link', 'show'), /^\d+: lo: <[^\n]*\bUP\b[^\n]*$/);
    for (const family of ['-4', '-6']) assert.equal(ip(family, 'route', 'show', 'default'), '');
    const renderer = fs.readFileSync(process.env.CYTOSCAPE_JS);
    const pages = { '/classic': await page(false, true), '/legacy': await page(false, false), '/modern': await page(true, true) };
    let after = false, reads = 0, navigations = 0;
    const served = new Map(), unexpected = [];
    const server = http.createServer((req, res) => {
        const { pathname, search } = new URL(req.url, 'http://fixture.invalid');
        const send = (body, type, status = 200) => res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }).end(body);
        if (req.method === 'GET') {
            if (Object.hasOwn(pages, pathname)) {
                navigations++;
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(pages[pathname], 'text/html; charset=utf-8');
            }
            if (pathname === '/api/cascade/topology') { reads++; return send(q(topology(after)), 'application/json'); }
            if (pathname === '/api/cascade/topology/activation-policy') return send('{"blocked":false}', 'application/json');
            if (pathname === '/api/cascade/links') return send(q({ topologyRevision: 1, deployedRevision: 1,
                links: topology(after).edges.map(({ data: l }) => ({ ...l, _id: l.linkId, name: l.label, portalNode: l.source, bridgeNode: l.target })),
            }), 'application/json');
            if (pathname === '/fixture-cytoscape.js') return send(renderer, 'text/javascript');
            if (pathname === '/favicon.ico') return send('', 'text/plain', 404);
            const asset = file('public' + pathname);
            const mime = { '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml',
                '.png': 'image/png', '.woff2': 'font/woff2' }[path.extname(asset)];
            if (mime && asset.startsWith(file('public') + path.sep) && fs.existsSync(asset) && fs.statSync(asset).isFile()) {
                const bytes = fs.readFileSync(asset);
                served.set(pathname + search, sha(bytes));
                return send(bytes, mime);
            }
        }
        unexpected.push(`${req.method} ${pathname}`);
        return send('', 'text/plain', 404);
    });
    const scratch = fs.mkdtempSync(path.join(tmpdir(), 'latency-firefox-'));
    const browser = new Firefox();
    const cy = 'document.querySelector("#cy")._cyreg.cy';
    const legacyDrawerRtt = `Array.from(document.querySelectorAll('#nodeInfoModal.active .info-field'))
        .find(row => row.querySelector('.info-label')?.textContent.trim() === ${q(locales.network.drawerLatency)})
        ?.lastElementChild.textContent.trim()`;
    const oldLabel = i => `${cy}.getElementById(${q(edgeId(i))}).style('label')`;
    const pill = (view, i) => `${view === 'chains' ? '.nmc .nm-pill' : '.nmg-pills '}${link(i)}`;
    const modernLabel = (view, i) => `document.querySelector(${q(view === 'geo' ? `.nmo ${link(i)}` : pill(view, i))})?.querySelector(${q(view === 'geo' ? '.arc-latency' : '.ms')})?.textContent`;
    const verified = (asset, versioned = true) => {
        const digest = sha(fs.readFileSync(file('public' + asset)));
        assert.equal(served.get(asset + (versioned ? `?v=${digest.slice(0, 16)}` : '')), digest, asset);
    };
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        await browser.start(scratch);
        const { browserName, browserVersion } = browser.session.capabilities;
        assert.equal(browserName, 'firefox');
        t.diagnostic(`${browserName} ${browserVersion}, private loopback, chain apply unset, Classic renderer SHA256 ${sha(renderer)}`);
        for (const view of ['classic', 'legacy', 'chains', 'graph', 'geo']) {
            const legacy = view === 'legacy', classic = view === 'classic' || legacy;
            const label = i => classic ? oldLabel(i) : modernLabel(view, i);
            const getPill = () => browser.evaluate(call(pillGeometry, pill(view, 0),
                view === 'chains' ? `.nmc .nm-conn${link(0)}` : '.nmg-edges .nm-conn'));
            const scrollPill = () => browser.evaluate(`document.querySelector(${q(pill(view, 0))}).scrollIntoView({ block: 'center', inline: 'nearest' })`);
            const setViewport = width => browser.send('browsingContext.setViewport', { context: browser.context,
                viewport: { width, height: 1000 }, devicePixelRatio: 1 });
            const before = reads;
            after = false;
            served.clear();
            await browser.navigate(`http://127.0.0.1:${server.address().port}/${classic ? view : 'modern'}`);
            if (classic) {
                await browser.wait(`document.querySelector('#cy')._cyreg?.cy.edges().length === ${pairs.length}`, 6000);
                assert.equal(await browser.evaluate('window._c3Rebuild'), !legacy);
                verified(legacy ? '/js/network.min.js' : '/js/network.js');
                verified('/js/network-link-state.js');
            } else {
                await browser.wait(`!!document.querySelector('.nmc .nm-pill${link(0)}')`, 6000);
                if (view === 'chains') await browser.wait(`!!document.querySelector('.nmc .nm-conn${link(0)}[d]')`, 6000);
                if (view !== 'chains') await browser.click(`[data-nm-view="${view}"]`);
                if (view === 'graph') await browser.wait(`document.querySelectorAll('.nmg-edges .nm-conn[d]').length === ${pairs.length}`, 6000);
                if (view === 'geo') await browser.wait(`document.querySelectorAll('.nmo .arc[d]').length === ${pairs.length} && document.querySelectorAll('.nmo path.land').length > 100`, 6000);
                verified('/js/network/dist/index.js');
                verified('/css/network-map.css');
                if (view !== 'chains') {
                    const assets = [...served.keys()].filter(url => new RegExp(`/chunks/${view}-[^/]+\\.js$`).test(url));
                    assert.equal(assets.length, 1);
                    verified(assets[0], false);
                }
                if (view === 'geo') verified('/vendor/world-110m.json', false);
            }
            assert.ok(reads > before);
            const pageCount = navigations;
            const documentId = await browser.evaluate('performance.timeOrigin');
            await t.test(`${view}: online numeric label`, async t => {
                if (view === 'chains') await scrollPill();
                const text = await browser.evaluate(label(0));
                let target;
                if (classic) {
                    const g = await browser.evaluate(call(classicGeometry, edgeId(0)));
                    t.diagnostic(q(g));
                    assert.ok(g.hit && g.painted.some(p => p.font >= 8 && p.distance < 12));
                    target = g.point;
                } else assert.equal(text, '37 мс');
                if (view === 'geo') {
                    const g = await browser.evaluate(call(geoGeometry, link(0)));
                    t.diagnostic(q(g));
                    assert.ok(g.visible && g.above && g.height >= 9 && !g.overlapsNode && g.hitPoint);
                    assert.equal(g.pointer, 'none');
                    target = g.hitPoint;
                } else if (!classic) {
                    const g = await getPill();
                    t.diagnostic(q(g));
                    assert.ok(g.hit && !g.crowded && g.distance < 40 && g.height >= 8);
                    target = g.center;
                }
                await browser.pointer(...target);
                const title = classic ? '#nodeInfoModal.active #nodeInfoTitleText' : '.nm-insp.open h3';
                await browser.wait(`document.querySelector(${q(title)})?.textContent.trim() === 'Fixture link 0'`, 2500);
                if (!classic) await browser.wait("getComputedStyle(document.querySelector('.nm-insp')).transform === 'none'", 2000);
                const drawerRtt = legacy ? await browser.evaluate(legacyDrawerRtt) : null;
                await browser.click(classic ? '#nodeInfoClose' : '.nm-insp.open .nm-insp-head button:last-child');
                await browser.wait(`!document.querySelector(${q(title)}) && ${classic ? 'true' : "getComputedStyle(document.querySelector('.nm-insp')).visibility === 'hidden'"}`, 2500);
                if (classic) assert.equal(text, 'R VLESS :24401 37 мс');
                if (legacy) assert.equal(drawerRtt, '37 мс');
            });
            await t.test(`${view}: crowded/small display`, async t => {
                if (classic) {
                    try {
                        await browser.evaluate(`void ${cy}.zoom({level: 0.15, renderedPosition: {x: ${cy}.width()/2, y: ${cy}.height()/2}})`);
                        const g = await browser.evaluate(call(classicGeometry, edgeId(0)));
                        t.diagnostic(q(g));
                        assert.equal(g.zoom, 0.15);
                        assert.ok(g.hit && await browser.evaluate(label(0)), 'edge and label data are still present');
                        assert.deepEqual(g.painted, [], 'Cytoscape must not draw the edge label at low zoom');
                    } finally { await browser.evaluate(`void ${cy}.fit(50)`); }
                    const restored = await browser.evaluate(call(classicGeometry, edgeId(0)));
                    t.diagnostic(q(restored));
                    assert.ok(restored.hit && restored.painted.some(p => p.font >= 8 && p.distance < 12), 'fit restores label paint');
                } else if (view === 'chains') {
                    // This view has no own map zoom: stress the native scrolling lane.
                    await setViewport(950);
                    try {
                        await scrollPill();
                        const g = await getPill();
                        t.diagnostic(q(g));
                        assert.ok(g.hit && !g.crowded && g.distance < 40 && g.height >= 8);
                    } finally { await setViewport(1440); }
                } else if (view === 'graph') {
                    const gc = "document.querySelector('.nmg-cy')._cyreg.cy";
                    const zoom = await browser.evaluate(`${gc}.zoom()`);
                    await browser.evaluate(`void ${gc}.zoom({level: 0.3, renderedPosition: {x: ${gc}.width()/2, y: ${gc}.height()/2}})`);
                    await browser.wait("document.querySelector('.nmg-pills').classList.contains('tiny')", 2000);
                    assert.equal(await browser.evaluate(`document.querySelector(${q(pill(view, 0))}).getBoundingClientRect().width`), 0);
                    assert.equal(await browser.evaluate("getComputedStyle(document.querySelector('.nmg-edges .nm-hit')).pointerEvents"), 'stroke');
                    await browser.evaluate(`void ${gc}.zoom({level: ${zoom}, renderedPosition: {x: ${gc}.width()/2, y: ${gc}.height()/2}})`);
                    await browser.wait("!document.querySelector('.nmg-pills').classList.contains('tiny')", 2000);
                } else {
                    const zoomOut = '.nmo .nm-zoom button:nth-child(2)';
                    const zoomLevel = 'document.querySelector(".nmo > svg").__zoom.k';
                    const zoom = await browser.evaluate(zoomLevel);
                    for (let i = 0; i < 5 && await browser.evaluate(zoomLevel) > 0.8; i++) {
                        await browser.click(zoomOut);
                        await sleep(240);
                    }
                    assert.equal(await browser.evaluate(zoomLevel), 0.8);
                    assert.ok(zoom > 0.8);
                    const zoomed = await Promise.all(pairs.slice(0, 7).flatMap(([,, value], i) => value === null ? []
                        : [browser.evaluate(call(geoGeometry, link(i)))]));
                    t.diagnostic(q(zoomed));
                    assert.ok(zoomed.every(g => !!g.text), 'numeric RTT data still available at small zoom');
                    assert.ok(zoomed.some(g => !g.visible) && zoomed.some(g => g.visible), 'hide only congested RTT labels');
                    assert.ok(zoomed.filter(g => g.visible).every(g => g.above && !g.overlapsNode && g.pointer === 'none'));
                    await browser.click('.nmo .nm-zoom button:last-child');
                    await browser.wait(`${zoomLevel} === ${zoom}`, 2500);
                }
            });
            await t.test(`${view}: online null has no RTT or dash`, async () => {
                const text = await browser.evaluate(label(1));
                if (classic) assert.match(text, /^R VLESS :24402$/);
                else assert.equal(text, undefined);
            });
            await t.test(`${view}: native HTTP refresh without navigation`, async t => {
                const before = reads;
                if (view === 'geo') await browser.evaluate('window.fixturePriorArc = document.querySelector(".nmo .arc[d]")');
                after = true;
                // The isolated server publishes a new projected observation in
                // the same envelope used after Apply/Sync. No mutation is sent.
                if (view !== 'geo') await browser.click(classic ? '#btnRefresh' : '#btnNetworkRefresh');
                const deadline = Date.now() + (view === 'geo' ? 12000 : 2500);
                while (reads === before && Date.now() < deadline) await sleep(50);
                assert.ok(reads > before, 'stock refresh/poll must fetch the new observation');
                // Wait for a rendered status independent of the RTT label.
                await browser.wait(classic ? `${cy}.getElementById(${q(edgeId(1))}).data('latencyMs') === 62`
                    : view === 'geo' ? 'document.querySelector(".nmo .arc[d]") && !window.fixturePriorArc.isConnected'
                        : 'document.querySelector("#btnNetworkRefresh:not(:disabled)")', 3000);
                await browser.evaluate('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))');
                const values = await browser.evaluate(`[${label(0)}, ${label(1)}]`);
                assert.equal(await browser.evaluate('performance.timeOrigin'), documentId);
                assert.equal(navigations, pageCount);
                assert.deepEqual(values, classic ? ['R VLESS :24401', 'R VLESS :24402 62 мс'] : [null, '62 мс']);
                if (view === 'geo') {
                    const g = await browser.evaluate(call(geoGeometry, link(1)));
                    t.diagnostic(q(g));
                    assert.ok(g.visible && g.above && !g.overlapsNode, 'the refreshed RTT must also be painted in its new spot');
                }
            });
            if (classic) {
                await t.test(`${view}: normalized RTT after refresh`, async () => {
                    const labels = await browser.evaluate(`[${[2, 3, 4, 5, 7].map(label).join(', ')}]`);
                    assert.deepEqual(labels, ['R VLESS :24403', 'R VLESS :24404', 'R VLESS :24405', 'R VLESS :24406 0 мс', 'R VLESS :24408'],
                        'reject strings, negatives, expired and non-online RTT; keep numeric zero');
                });
                await t.test(`${view}: RTT expires without another HTTP read`, async () => {
                    const before = reads;
                    assert.match(await browser.evaluate(label(8)), /^R VLESS :24409 14 ?(?:ms|мс)$/);
                    await browser.wait(`${label(8)} === 'R VLESS :24409'`, 4500);
                    assert.equal(reads, before);
                });
            }
            if (legacy) await t.test('legacy: no RTT placeholder in the refreshed edge inspector', async () => {
                const { point, hit } = await browser.evaluate(call(classicGeometry, edgeId(0)));
                assert.ok(hit);
                await browser.pointer(...point);
                await browser.wait("document.querySelector('#nodeInfoModal.active #nodeInfoTitleText')?.textContent.trim() === 'Fixture link 0'", 2500);
                assert.equal(await browser.evaluate(legacyDrawerRtt), undefined);
            });
        }
        assert.deepEqual(unexpected, [], 'only expected read-only fixture requests');
        assert.deepEqual(browser.events.filter(e => e.method === 'log.entryAdded' && e.params.level === 'error'
            && !/Content-Security-Policy/.test(e.params.text || '')).map(e => e.params.text), []);
    } finally {
        if (browser.socket?.readyState === 1 && browser.child.exitCode === null) {
            const exited = once(browser.child, 'exit');
            await browser.send('browser.close').catch(() => {});
            await Promise.race([exited, sleep(5000)]);
        }
        const cleanup = await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        fs.rmSync(scratch, { recursive: true, force: true });
        t.diagnostic(`Firefox exit=${cleanup.exitCode}, signal=${cleanup.signalCode}, disposable profile removed=${cleanup.profileRemoved}`);
        assert.deepEqual([cleanup.exitCode, cleanup.signalCode, cleanup.profileRemoved], [0, null, true]);
    }
});
