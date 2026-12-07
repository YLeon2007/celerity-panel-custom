'use strict';

// Native Firefox, real nodes templates and shipped assets, read-only API fixture.
// Run in a private loopback-only netns with C3_REBUILD_CHAIN_APPLY unset.
// CYTOSCAPE_JS points at a local Cytoscape distribution (no CDN).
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

const root = path.resolve(__dirname, '..');
const file = name => path.join(root, name);
const locales = require('../src/locales/ru.json');
const labels = locales.network;
const q = JSON.stringify;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const id = n => n.toString(16).padStart(24, '0');
const cases = [
    { kind: 'null', mode: 'reverse', routeState: null },
    { kind: 'missing', mode: 'forward' },
    // The list DTO's lifecycle projection sends this sentinel, not an omitted field.
    { kind: 'unknown', mode: 'reverse', routeState: 'unknown' },
    { kind: 'no bridge exit', mode: 'reverse', routeState: 'no_bridge_exit', routeText: labels.routeNoBridge },
    { kind: 'complete', mode: 'forward', routeState: 'complete', routeText: labels.routeComplete },
];
const nodes = cases.flatMap(({ kind }, i) => ['portal', 'relay'].map((cascadeRole, j) => ({
    data: { id: id(1 + i * 2 + j), label: `Fixture ${cascadeRole} ${kind}`, cascadeRole, type: 'xray' },
    position: { x: 150 + j * 480, y: 100 + i * 180 },
})));
const links = cases.map(({ kind, mode, ...state }, i) => ({
    _id: id(32 + i), name: `Fixture link ${kind}`, mode, active: true, status: 'deployed',
    rebuildApplied: true, applicationState: 'applied', tunnelState: 'unknown',
    portalNode: nodes[i * 2].data.id, bridgeNode: nodes[i * 2 + 1].data.id,
    tunnelPort: 24401 + i, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none',
    ...(Object.hasOwn(state, 'routeState') && { routeState: state.routeState }),
}));
const edges = links.map(({ _id, name, portalNode, bridgeNode, routeState, ...fields }) => ({ data: {
    ...fields, id: `link-${_id}`, linkId: _id, label: name, source: portalNode, target: bridgeNode,
} }));

async function page(c3Rebuild) {
    const locals = {
        lang: 'ru', locales, t: key => key.split('.').reduce((obj, k) => obj?.[k], locales) ?? key,
        title: 'Fixture', page: 'nodes', nodes: [], groups: [], linksCount: links.length, ipProtocolCount: {},
        c3Rebuild, csrfToken: '', useModernMap: false, nodesMapQuery: 'map=classic', loadBalancingEnabled: false,
    };
    const content = await ejs.renderFile(file('views/nodes.ejs'), locals);
    const html = await ejs.renderFile(file('views/layout.ejs'), { ...locals, content });
    // Preserve the real lazy loader and any CSP-blocked CDN fallbacks. Preset
    // node positions mean the optional dagre scripts are not needed for selection.
    return html.replace('https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.4/cytoscape.min.js', '/fixture-cytoscape.js');
}

test('native Firefox: Rebuild and Classic edge inspector', { timeout: 60000 }, async t => {
    assert.ok(!Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'));
    const ip = (...args) => execFileSync('ip', args, { encoding: 'utf8' }).trim();
    assert.match(ip('-o', 'link', 'show'), /^\d+: lo: <[^\n]*\bUP\b[^\n]*$/);
    for (const family of ['-4', '-6']) assert.equal(ip(family, 'route', 'show', 'default'), '');
    assert.ok(process.env.CYTOSCAPE_JS, 'set CYTOSCAPE_JS to a verified local distribution');
    const renderer = fs.readFileSync(process.env.CYTOSCAPE_JS);
    const pages = { '/rebuild': await page(true), '/classic': await page(false) };
    const api = { '/api/cascade/topology': { nodes, edges }, '/api/cascade/links': { links, topologyRevision: 1, deployedRevision: 1 },
        '/api/cascade/topology/activation-policy': { blocked: false } };
    const served = new Map(), unexpected = [];
    const server = http.createServer((req, res) => {
        const { pathname, search } = new URL(req.url, 'http://fixture.invalid');
        const send = (body, type, status = 200) => res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }).end(body);
        if (req.method === 'GET') {
            if (Object.hasOwn(pages, pathname)) {
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(pages[pathname], 'text/html; charset=utf-8');
            }
            if (Object.hasOwn(api, pathname)) return send(q(api[pathname]), 'application/json');
            if (pathname === '/fixture-cytoscape.js') return send(renderer, 'text/javascript');
            if (pathname === '/favicon.ico') return send('', 'text/plain', 404);
            const asset = file('public' + pathname);
            const mime = { '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' }[path.extname(asset)];
            if (mime && asset.startsWith(file('public') + path.sep) && fs.existsSync(asset) && fs.statSync(asset).isFile()) {
                const bytes = fs.readFileSync(asset);
                if (/^\/js\/network(?:\.min)?\.js$/.test(pathname)) served.set(pathname + search, digest(bytes));
                return send(bytes, mime);
            }
        }
        unexpected.push(`${req.method} ${pathname}`);
        return send('', 'text/plain', 404);
    });
    const scratch = fs.mkdtempSync(path.join(tmpdir(), 'route-panel-firefox-'));
    const browser = new Firefox();
    let cleanup;
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        await browser.start(scratch);
        const { browserName, browserVersion } = browser.session.capabilities;
        assert.equal(browserName, 'firefox');
        t.diagnostic(`${browserName} ${browserVersion}, loopback only, chain apply unset, renderer SHA256 ${digest(renderer)}`);
        for (const [surface, asset] of [['rebuild', 'network.js'], ['classic', 'network.min.js']]) {
            const rebuild = surface === 'rebuild';
            const sha = digest(fs.readFileSync(file(`public/js/${asset}`)));
            await browser.navigate(`http://127.0.0.1:${server.address().port}/${surface}`);
            const graph = "document.querySelector('#cy')._cyreg";
            await browser.wait(`${graph}?.cy.edges().length === ${cases.length}`);
            assert.equal(await browser.evaluate('window._c3Rebuild'), rebuild);
            assert.equal(served.get(`/js/${asset}?v=${sha.slice(0, 16)}`), sha);
            t.diagnostic(`${surface} SHA256 ${sha}`);
            for (const [i, { kind, mode, routeText }] of cases.entries()) {
                await t.test(`${surface} ${kind} (${mode})`, async () => {
                    const { _id, name, tunnelPort, routeState } = links[i];
                    if (rebuild) {
                        assert.equal(await browser.evaluate(`${graph}.cy.getElementById(${q(`link-${_id}`)}).data('routeState')`),
                            routeState, 'drawer must receive the routeState from the links GET');
                    }
                    const [x, y] = await browser.evaluate(`(() => {
                        const edge = ${graph}.cy.getElementById(${q(`link-${_id}`)}), p = edge.renderedMidpoint();
                        const canvas = document.querySelector('#cy'), r = canvas.getBoundingClientRect();
                        const x = p.x + r.x, y = p.y + r.y;
                        return canvas.contains(document.elementFromPoint(x, y)) ? [x, y] : [];
                    })()`);
                    assert.ok(Number.isFinite(x) && Number.isFinite(y), 'edge midpoint must hit the map canvas');
                    await browser.pointer(x, y);
                    await browser.wait(`document.querySelector('#nodeInfoModal.active #nodeInfoTitleText')?.textContent === ${q(name)}`);
                    const drawer = await browser.evaluate(`(() => {
                        const body = document.querySelector('#nodeInfoModal.active #nodeInfoBody');
                        const fields = Array.from(body.querySelectorAll('.info-field'), field => [
                            field.querySelector('.info-label')?.textContent.trim(), field.lastElementChild.textContent.trim(),
                        ]);
                        return { fields, text: body.innerText, banner: !!Array.from(body.querySelectorAll('.info-summary .info-hint'))
                            .find(hint => hint.textContent === ${q(labels.fullRouteUnconfirmed)}) };
                    })()`);
                    await browser.click('#nodeInfoClose');
                    await browser.wait('!document.querySelector("#nodeInfoModal.active")');
                    const fields = new Map(drawer.fields);
                    assert.equal(fields.get(labels.drawerTunnelPort), String(tunnelPort));
                    assert.match(fields.get(labels.drawerProtocolTransport), /VLESS \/ tcp \/ NONE/i);
                    assert.match(drawer.text, new RegExp(mode === 'reverse' ? labels.modeReverse : labels.modeForward));
                    assert.equal(fields.get(labels.selectedSegment), `${nodes[i * 2].data.label} → ${nodes[i * 2 + 1].data.label}`);
                    assert.equal(fields.get(labels.routeEntry), nodes[i * 2].data.label);
                    assert.equal(fields.get(labels.routeExit), nodes[i * 2 + 1].data.label);
                    assert.ok(fields.get(labels.routeEncryption));
                    if (rebuild) {
                        assert.ok(fields.get(labels.linkState.label));
                        assert.doesNotMatch(drawer.text, /Готовность клиента|PPP\/L2TP|Xray\/VLESS\/REALITY/);
                    } else {
                        assert.ok(fields.get(labels.applicationStateLabel));
                    }
                    const expectedRoute = routeText ?? (rebuild ? undefined : labels.routeUnknown);
                    assert.deepEqual({ routeRows: drawer.fields.filter(([key]) => key === labels.routeStateLabel).map(([, text]) => text),
                        banner: drawer.banner }, { routeRows: expectedRoute ? [expectedRoute] : [], banner: !rebuild });
                });
            }
        }
        assert.deepEqual(unexpected, [], 'only read-only fixture requests');
        const jsErrors = browser.events.filter(e => e.method === 'log.entryAdded' && e.params.level === 'error'
            && !/Content-Security-Policy/.test(e.params.text || '')).map(e => e.params.type);
        assert.deepEqual(jsErrors, [], 'no unexpected browser console errors');
    } finally {
        if (browser.socket?.readyState === 1) {
            const exited = once(browser.child, 'exit');
            await browser.send('browser.close').catch(() => {});
            await Promise.race([exited, sleep(5000)]);
        }
        cleanup = await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        fs.rmSync(scratch, { recursive: true, force: true });
        t.diagnostic(`Firefox exit=${cleanup.exitCode} signal=${cleanup.signalCode} disposable profile removed=${cleanup.profileRemoved}`);
    }
    assert.deepEqual({ exitCode: cleanup.exitCode, signalCode: cleanup.signalCode, profileRemoved: cleanup.profileRemoved },
        { exitCode: 0, signalCode: null, profileRemoved: true });
});
