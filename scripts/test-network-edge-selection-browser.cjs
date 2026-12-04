'use strict';

// Run with the pinned Firefox BiDi driver in a loopback-only network namespace.
// Usage: node this-script APP_TREE DRIVER CLASSIC_CYTOSCAPE NEW_EVIDENCE_DIR
// APP_TREE supplies built public assets and locales. Only the page shell and
// read-only API are fixtures; paths, pills, hit testing and drawers are real.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { once } = require('node:events');
const { networkInterfaces } = require('node:os');
const { createHash } = require('node:crypto');

assert.equal(process.argv.length, 6, 'usage: test-network-edge-selection-browser.cjs APP_TREE DRIVER CLASSIC_CYTOSCAPE NEW_EVIDENCE_DIR');
const [root, driver, classicCy, out] = process.argv.slice(2).map(p => path.resolve(p));
const { Firefox, sleep } = require(driver);
const locale = require(path.join(root, 'src/locales/en.json')).network;
const [portal, relay, gateway, tcp, grpc, parallel, opposite] = '1234567'.split('').map(c => c.repeat(24));
const nodes = [
    [portal, 'Portal USA', 'portal', 'US', 0, 40],
    [relay, 'Relay 212', 'relay', 'DE', 365, 0],
    [gateway, 'gateway USA RDPOneDash', 'bridge', 'US', 730, 65],
].map(([id, label, cascadeRole, country, x, y]) => ({ data: { id, label, cascadeRole, country, type: 'xray', status: 'online' }, position: { x, y } }));
const edge = (linkId, source, target, label, tunnelTransport, status, tunnelPort) => ({ data: {
    id: 'link-' + linkId, linkId, source, target, label, tunnelTransport, tunnelPort, status,
    tunnelProtocol: 'vless', mode: 'reverse', active: true, priority: 100, rebuildApplied: true,
    ...(status === 'online' ? { latencyMs: 18, observationExpiresAt: Date.now() + 89000, lastHealthCheck: Date.now() } : {}),
} });
const shared = [edge(tcp, portal, relay, 'Portal TCP', 'tcp', 'online', 24401),
    edge(grpc, relay, gateway, 'Gateway gRPC', 'grpc', 'deployed', 24402)];
const second = edge(parallel, relay, gateway, 'Gateway TCP (parallel)', 'tcp', 'online', 24403);
second.data.priority = 200;
// Synthetic readback only: an active bridge -> relay return is not a valid Rebuild edge.
const otherWay = edge(opposite, gateway, relay, 'Synthetic return gRPC', 'grpc', 'deployed', 24404);
const cases = { shared, parallel: [...shared, second], opposite: [...shared, otherWay], mixed: [...shared, second, otherWay] };
const q = JSON.stringify;
const selector = (surface, id) => `${surface} [data-link="${id}"]`;
const js = (fn, ...args) => `(${fn})(${args.map(q).join(',')})`;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const assets = {}, api = [], failures = [];
let topology;

function page(legacy) {
    const base = '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css">';
    if (!legacy) return base + `<link rel="stylesheet" href="/css/network-map.css">
        <script type="application/json" id="networkI18n">${q(locale).replace(/</g, '\\u003c')}</script>
        <div id="viewNetwork"><div id="networkToolbar">${['chains', 'graph', 'geo'].map(name => `<button data-nm-view="${name}">${name}</button>`).join('')}</div>
        <div class="network-page" id="networkRoot" data-read-only="true"><div class="nm-bar"></div>
        <div class="nm-body"><div class="nm-stage"></div><aside class="nm-insp"></aside><div class="nm-state"></div></div></div></div>
        <script type="module" src="/js/network/dist/index.js"></script>`;
    return base + `<link rel="stylesheet" href="/css/network.min.css"><div class="network-page">
        ${['btnAutoLayout', 'btnFitView', 'btnRefresh', 'btnAddLink'].map(id => `<button id="${id}">${id}</button>`).join('')}
        <div id="cy" class="cytoscape-canvas"></div></div>
        <div class="modal-overlay" id="nodeInfoModal"><div class="modal-card modal-card-sm"><div class="modal-header"><h3 id="nodeInfoTitleText"></h3>
        <button class="modal-close" id="nodeInfoClose">×</button></div><div class="modal-body" id="nodeInfoBody"></div></div></div>
        <div class="modal-overlay" id="addLinkModal"><button id="modalClose"></button><button id="modalCancel"></button><form id="addLinkForm"></form></div>
        <script>window._networkI18n=${q(locale).replace(/</g, '\\u003c')};</script>
        <script src="/fixture-cytoscape.js"></script>
        ${fs.existsSync(path.join(root, 'public/js/network-link-state.js')) ? '<script src="/js/network-link-state.js"></script>' : ''}
        <script src="/js/network.min.js"></script>`;
}

const server = http.createServer((req, res) => {
    const route = new URL(req.url, 'http://fixture.invalid').pathname;
    const send = (body, type, status = 200) => { res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
    if (req.method !== 'GET') { failures.push(`${req.method} ${route}`); return send('', 'text/plain', 405); }
    if (route === '/modern' || route === '/classic') return send(page(route === '/classic'), 'text/html');
    if (route === '/favicon.ico') return send('', 'text/plain', 404);
    if (route.startsWith('/api/')) {
        api.push(route);
        if (route === '/api/cascade/topology') return send(q(topology), 'application/json');
        if (route === '/api/cascade/links') return send(q({ topologyRevision: 12, deployedRevision: 12,
            links: topology.edges.map(({ data: l }) => ({ ...l, _id: l.linkId, name: l.label, portalNode: l.source, bridgeNode: l.target })) }), 'application/json');
        if (route === '/api/cascade/topology/activation-policy') return send('{}', 'application/json');
        failures.push(route); return send('', 'text/plain', 404);
    }
    const file = route === '/fixture-cytoscape.js' ? classicCy : path.resolve(root, 'public', '.' + route);
    const mime = { '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.json': 'application/json' }[path.extname(file)];
    if (mime && (file === classicCy || file.startsWith(path.join(root, 'public') + path.sep)) && fs.existsSync(file) && fs.statSync(file).isFile()) {
        const body = fs.readFileSync(file);
        assets[route] = sha(body);
        return send(body, mime);
    }
    failures.push(route); return send('', 'text/plain', 404);
});

// Sample the centreline itself, not bounding-box corners or synthetic events.
function svgGeometry(visible, hit) {
    const p = document.querySelector(visible), target = document.querySelector(hit);
    if (!p || !target) return null;
    const matrix = p.getScreenCTM(), length = p.getTotalLength(), points = [];
    for (let i = 2; i < 99; i++) {
        const at = p.getPointAtLength(length * i / 100).matrixTransform(matrix);
        const x = Math.round(at.x), y = Math.round(at.y);
        if (document.elementFromPoint(x, y) === target) points.push([x, y]);
    }
    const css = getComputedStyle(p);
    return { d: p.getAttribute('d'), length, stroke: css.stroke, width: css.strokeWidth,
        display: css.display, points: points.length, point: points[Math.floor(points.length / 2)] };
}

async function run() {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    fs.mkdirSync(out);
    const browser = new Firefox(), rows = [];
    let engine;
    const check = async (name, work) => {
        const row = { name };
        rows.push(row);
        try { await work(row); row.pass = true; }
        catch (err) { row.pass = false; row.error = String(err); }
        console.log(row.pass ? 'PASS' : 'FAIL', name, row.error || '');
    };
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        const origin = `http://127.0.0.1:${server.address().port}`;
        await browser.start(out);
        engine = browser.session.capabilities;
        async function expectDrawer(l, classic = false) {
            const title = classic ? '#nodeInfoModal.active #nodeInfoTitleText' : '.nm-insp.open h3';
            const body = classic ? '#nodeInfoBody' : '.nm-insp-body';
            await browser.wait(`document.querySelector(${q(title)})?.textContent.trim() === ${q(l.label)}`, 1600);
            const text = await browser.evaluate(`document.querySelector(${q(body)}).textContent`);
            assert.match(text, new RegExp(String(l.tunnelPort)));
            return text;
        }
        async function closeDrawer(classic = false) {
            if (classic) {
                await browser.click('#nodeInfoClose');
                await browser.wait('!document.querySelector("#nodeInfoModal.active")');
                await sleep(320);
                return;
            }
            // The title mounts before the slide-in ends. Scrolling the moving
            // close button into view can pan the overflow-hidden map body.
            await browser.wait(`(() => {
                const drawer = document.querySelector('.nm-insp.open');
                return drawer && getComputedStyle(drawer).transform === 'none';
            })()`, 2500);
            await browser.click('.nm-insp.open .nm-insp-head button:last-child');
            await browser.wait(`(() => {
                const drawer = document.querySelector('.nm-insp');
                return !drawer.classList.contains('open') && getComputedStyle(drawer).visibility === 'hidden';
            })()`, 2500);
        }
        async function capture(name) {
            if (process.env.EDGE_SCREENSHOTS !== '1') return;
            const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
            fs.writeFileSync(path.join(out, `${name}.png`), Buffer.from(data, 'base64'));
        }
        await check('policy-chains', async row => {
            // The effective route follows one preferred edge. The unprojected
            // physical peer must still have its own clickable inventory row.
            const edges = structuredClone(cases.parallel);
            const setting = { nodeId: gateway, relayGeo: false };
            Object.assign(edges[0].data, { rebuildExit: setting, appliedRebuildExit: setting });
            topology = { nodes, edges };
            await browser.navigate(origin + '/modern');
            await browser.wait('!!document.querySelector(".nmc-pill")', 4000);
            row.pills = await browser.evaluate(`Array.from(document.querySelectorAll('.nmc-pill'), e => e.dataset.link).sort()`);
            assert.deepEqual(row.pills, shared.map(l => l.data.id).sort());
            row.selectors = [];
            for (const { data: l } of edges) {
                const rowSelector = `.nmc-srow[data-target="link:${l.id}"]`;
                await browser.click(rowSelector);
                await expectDrawer(l);
                row.selectors.push(rowSelector);
                await closeDrawer();
            }
        });
        for (const [kind, edges] of Object.entries(cases)) {
            topology = { nodes, edges };
            const links = edges.map(e => e.data);
            await browser.navigate(origin + '/modern');
            if (kind !== 'mixed') await check(`${kind}-chains`, async row => {
                await browser.wait('!!document.querySelector(".nmc-pill")', 3000);
                row.pills = await browser.evaluate(`Array.from(document.querySelectorAll('.nmc-pill'), e => e.dataset.link)`);
                const expected = links.filter(l => l.linkId !== opposite);
                assert.deepEqual([...new Set(row.pills)].sort(), expected.map(l => l.id).sort());
                for (const l of expected) {
                    await browser.click(`.nmc .nm-pill[data-link="${l.id}"]`);
                    await expectDrawer(l);
                    await closeDrawer();
                }
            });
            await check(`${kind}-graph`, async row => {
                await browser.click('[data-nm-view="graph"]');
                await browser.wait(`document.querySelectorAll('.nmg-edges .nm-conn[d]').length === ${edges.length}`, 4000);
                const counts = await browser.evaluate(`(()=>{const cy=document.querySelector('.nmg-cy')._cyreg.cy;return {nodes:cy.nodes().map(n=>n.id()),edges:cy.edges().map(e=>e.id())};})()`);
                assert.deepEqual(counts.nodes.sort(), nodes.map(n => n.data.id).sort());
                assert.deepEqual(counts.edges.sort(), links.map(l => l.id).sort());
                row.strokes = {};
                row.pills = {};
                await capture(`${kind}-graph`);
                // Probe native pills first so a hidden stroke cannot hide their result.
                for (const l of links) {
                    const pill = selector('.nmg-pills', l.id);
                    row.pills[l.linkId] = await browser.evaluate(js(s => {
                        const e = document.querySelector(s), r = e.getBoundingClientRect();
                        return { label: e.getAttribute('aria-label'), text: e.textContent, cls: e.className, rect: r.toJSON(),
                            hit: document.elementFromPoint(Math.round(r.x + r.width / 2), Math.round(r.y + r.height / 2))?.closest('[data-link]') === e };
                    }, pill));
                    assert.ok(row.pills[l.linkId].hit && row.pills[l.linkId].label.startsWith(l.label + ':'));
                    assert.ok(row.pills[l.linkId].cls.split(' ').includes(l.status), `wrong badge tone for ${l.label}`);
                    await browser.click(pill);
                    await expectDrawer(l);
                    await closeDrawer();
                }
                for (const [i, l] of links.entries()) {
                    const group = `.nmg-edges > g:nth-child(${i + 1})`;
                    row.strokes[l.linkId] = await browser.evaluate(js(svgGeometry, `${group} .nm-conn`, `${group} .nm-hit`));
                }
                assert.equal(new Set(Object.values(row.strokes).map(s => s.d)).size, edges.length, 'visible strokes must not share a path');
                if (row.strokes[opposite]) {
                    assert.ok(row.strokes[opposite].length < row.strokes[grpc].length * 1.5,
                        'the return curve should connect facing card sides instead of looping behind both cards');
                }
                for (const [i, l] of links.entries()) {
                    const group = `.nmg-edges > g:nth-child(${i + 1})`;
                    const geometry = await browser.evaluate(js(svgGeometry, `${group} .nm-conn`, `${group} .nm-hit`));
                    assert.ok(geometry.length > 0 && geometry.stroke !== 'none' && geometry.point, `no exposed hit stroke for ${l.label}`);
                    await browser.pointer(...geometry.point);
                    await expectDrawer(l);
                    await closeDrawer();
                }
            });
            await check(`${kind}-geo`, async row => {
                await browser.click('[data-nm-view="geo"]');
                await browser.wait(`document.querySelectorAll('.nmo .arc[d]').length === ${edges.length} && document.querySelectorAll('.nmo path.land[d]').length > 100`, 4000);
                row.arcs = {};
                await capture(`${kind}-geo`);
                for (const l of links) {
                    const group = selector('.nmo', l.id);
                    // Hit-test the current screen coordinates after the previous
                    // drawer has closed, not a snapshot from before any clicks.
                    const geometry = row.arcs[l.linkId] = await browser.evaluate(js(svgGeometry, `${group} .arc`, `${group} .arc-hit`));
                    assert.ok(geometry.length > 0 && geometry.stroke !== 'none' && geometry.point, `no exposed hit arc for ${l.label}`);
                    await browser.pointer(...geometry.point);
                    await expectDrawer(l);
                    await closeDrawer();
                }
            });
            await check(`${kind}-classic`, async row => {
                await browser.navigate(origin + '/classic');
                const cy = "document.querySelector('#cy')._cyreg";
                await browser.wait(`${cy}?.cy.edges().length === ${edges.length}`, 4000);
                row.edges = {};
                for (const l of links) {
                    const point = await browser.evaluate(`(()=>{const e=${cy}.cy.getElementById(${q(l.id)}),p=e.renderedMidpoint(),r=document.querySelector('#cy').getBoundingClientRect();return [p.x+r.x,p.y+r.y];})()`);
                    row.edges[l.linkId] = point;
                    await browser.pointer(...point);
                    await expectDrawer(l, true);
                    await closeDrawer(true);
                }
            });
        }
    } finally {
        await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        fs.writeFileSync(path.join(out, 'evidence.json'), q({ engine, assets, api, failures, rows,
            console: browser.events?.filter(e => e.method === 'log.entryAdded').map(e => e.params.text) }));
    }
    assert.deepEqual(failures, []);
    assert.equal(rows.length, 16);
    assert.ok(rows.every(r => r.pass), 'one or more native rendering cases failed');
}
run().catch(err => { console.error(err); process.exitCode = 1; });
