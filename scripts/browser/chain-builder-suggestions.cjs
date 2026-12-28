'use strict';

// Run in a private network namespace with only lo up and a private TMPDIR.
// Real Firefox, EJS, generated entry/chunks, stock Save and Preview clients;
// only topology and HTTP outcomes are synthetic. No app, database or nodes.
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const { join } = require('node:path');
const { createHash } = require('node:crypto');
const ejs = require('ejs');
const { Firefox, sleep } = require('../../browser-assets-wave8/firefox-bidi.cjs');
const { getLocale, t } = require('../../src/middleware/i18n');

const root = join(__dirname, '../..'), q = JSON.stringify;
const [portal, relay, other, gateway, linkId] = ['1', '2', '3', '4', '5'].map(c => c.repeat(24));
const csrf = 'A'.repeat(43), lang = 'en', locales = getLocale(lang), words = locales.network.map.chainBuilder;
const prefix = '/api/cascade', savePath = `${prefix}/rebuild/chain-drafts`, previewPath = `${prefix}/rebuild/preview`;
const topologyPath = `${prefix}/topology`;
const journalPath = /^\/api\/cascade\/rebuild\/operations\/[0-9a-f-]{36}\/journal$/;
const stock = { mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality' };
const cards = [[portal, 'Portal A', 'portal', [10086, 10087]], [relay, 'Relay A', 'relay', []],
    [other, 'Relay B', 'relay', []], [gateway, 'Gateway A', 'bridge', [10088]]].map(([id, label, cascadeRole, tcp]) => ({
    data: { id, label, cascadeRole, type: 'xray', active: true, hasIpv4: true, hasIpv6: true, chainPortHints: { tcp, udp: [] } },
}));
const manual = { realitySni: 'cover.example', realityFingerprint: 'firefox',
    realityPrivateKey: 'fixture-only-private', realityPublicKey: 'fixture-only-public' };
const scope = 'dialog.nm-chain-builder';
const hop = `${scope} .nm-chain-hop`;
const first = `${hop}:first-child`;
const control = (name, scope = first) => `${scope} [name="${name}"]`;
const aria = label => `${scope} [aria-label=${q(label)}]`;
const texts = (selector, expected) => `document.querySelector(${q(selector)})?.textContent === ${q(expected)}`;
const sha16 = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 16);

async function fixturePage() {
    const partial = name => ejs.renderFile(join(root, `views/partials/${name}.ejs`), options);
    const options = { t: key => t(key, lang), lang, locales, c3Rebuild: true, useModernMap: true, nodesMapQuery: true,
        canManageLinks: true, panelToken: csrf, csrfToken: csrf, nodes: [], groups: [], linksCount: 0,
        ipProtocolCount: {}, loadBalancingEnabled: false };
    const [nodes, toolbar, map, preview] = await Promise.all([ejs.renderFile(join(root, 'views/nodes.ejs'), options),
        partial('network-map-toolbar'), partial('network-map'), partial('rebuild-preview')]);
    const entry = nodes.match(/script\.src = '(\/js\/network\/dist\/index\.js\?v=[a-f0-9]{16})'/)?.[1];
    assert.ok(entry, 'entry URL from the actual nodes page');
    return `<!doctype html><html lang="en"><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css">
        <div id="networkToolbar">${toolbar}</div><div id="viewNetwork">${map}</div>${preview}
        <script type="module" src="${entry}"></script></html>`;
}

async function main() {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo'], 'use a loopback-only network namespace');
    assert.ok(process.env.TMPDIR, 'use a private TMPDIR');
    const page = await fixturePage(), wire = [], served = new Map(), failures = [];
    let saves = 0;
    const server = http.createServer(async (req, res) => {
        const url = new URL(req.url, 'http://fixture.invalid'), route = url.pathname;
        const send = (body, type, status = 200) => res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }).end(body);
        const json = (body, status) => send(q(body), 'application/json', status);
        try {
            if (route.startsWith('/api/')) wire.push([req.method, route]);
            if (req.method === 'GET' && route === '/') {
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'");
                return send(page, 'text/html');
            }
            if (req.method === 'GET' && route === topologyPath) return json({ nodes: cards, edges: [] });
            if (req.method === 'GET' && route === '/favicon.ico') return send('', 'text/plain', 404);
            const script = /^\/js\/(?:network\/dist\/(?:index\.js|chunks\/[\w-]+\.js)|rebuild-(?:preview|operation-progress)\.js)$/.test(route);
            const css = /^\/css\/(?:style\.min|network-map|rebuild-progress)\.css$/.test(route);
            if (req.method === 'GET' && (script || css)) {
                const bytes = readFileSync(join(root, 'public', route));
                if (url.searchParams.has('v')) assert.equal(url.searchParams.get('v'), sha16(bytes), route);
                served.set(route, sha16(bytes));
                return send(bytes, script ? 'text/javascript' : 'text/css');
            }
            if (req.method === 'POST' && (route === savePath || route === previewPath)) {
                assert.equal(req.headers['x-csrf-token'] === csrf, true, 'stock CSRF header');
                assert.match(req.headers['content-type'], /^application\/json/);
                let data = '';
                for await (const chunk of req) data += chunk;
                const body = JSON.parse(data);
                if (route === previewPath) {
                    assert.deepEqual(body, { linkId });
                    return json({ allowed: true, previewId: 'a'.repeat(128), nodes: [
                        { nodeId: gateway, profiles: ['main', 'bridge'].map(profile => ({
                            profile, change: 'replace', protectedChanged: false, sections: ['routing'],
                        })) },
                    ] });
                }
                assert.match(body.batchId, /^[0-9a-f-]{36}$/);
                assert.deepEqual(Object.keys(body).sort(), ['batchId', 'gatewayIds', 'links', 'portalId', 'relayIds']);
                assert.deepEqual([body.portalId, body.relayIds, body.gatewayIds], [portal, [], [gateway]]);
                assert.equal(body.links.length, 1);
                const { realityPrivateKey, realityPublicKey, ...row } = body.links[0];
                const endpoints = { portalNodeId: portal, bridgeNodeId: gateway };
                if (++saves === 1) {
                    assert.ok(realityPrivateKey === undefined && realityPublicKey === undefined, 'automatic fields omitted');
                    assert.deepEqual(row, { ...stock, ...endpoints, tunnelPort: 10088 });
                    return json({ error: { code: 'REBUILD_LISTENER_COLLISION' } }, 409);
                }
                assert.equal(saves, 2, 'no replay');
                assert.ok(realityPrivateKey === manual.realityPrivateKey && realityPublicKey === manual.realityPublicKey, 'explicit fixture key pair');
                assert.deepEqual(row, { ...stock, ...endpoints, mode: 'forward', tunnelPort: 19100, ipVersion: 6,
                    realitySni: [manual.realitySni], realityFingerprint: manual.realityFingerprint });
                return json({ batchId: body.batchId, desiredSaved: true, linkId, linkIds: [linkId] }, 201);
            }
            if (req.method === 'GET' && journalPath.test(route)) {
                return json({}, 404); // Existing progress polling only, never a new wizard request.
            }
            failures.push(`${req.method} ${route}`);
            return send('', 'text/plain', 404);
        } catch (error) {
            failures.push(`${req.method} ${route}: ${error.message}`);
            return json({}, 500);
        }
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const browser = new Firefox();
    async function add(name, id) {
        await browser.fill(control(name, scope), id);
        await browser.click(aria(words.addRole.replace('{role}', words[name])));
    }
    const save = `${scope} button[type=submit]`;
    let shutdown;
    try {
        await browser.start(process.env.TMPDIR);
        await browser.navigate(`http://127.0.0.1:${server.address().port}/`);
        await browser.wait('document.querySelector("#btnBuildChain")?.disabled === false');
        await browser.click('#btnBuildChain');
        await browser.wait(`Boolean(document.querySelector(${q(`${scope}[open]`)}))`);
        await browser.fill(control('portalId', scope), portal);
        await add('gateways', gateway);
        const summary = `${first} [data-chain-port-summary]`;
        assert.equal(await browser.evaluate(`document.querySelector(${q(summary)})?.textContent`),
            words.proposedPort.replace('{port}', 10088), 'saved reservation hints are visible in the shipped wizard');
        const visible = selector => browser.evaluate(`document.querySelector(${q(selector)}).checkVisibility({ contentVisibilityAuto: true })`);
        assert.equal(await visible(summary), true);
        assert.equal(await visible(control('tunnelPort')), false);
        assert.equal(await visible(control('realityPrivateKey')), false);
        assert.deepEqual(wire, [['GET', topologyPath]], 'node selection must not call an advisory API');
        await browser.click(save);
        await browser.wait(texts(`${scope} .nm-alert.warn[role=status]`, words.portConflict));
        const afterRefusal = wire.length;
        await browser.click(`${first} summary`);
        await browser.fill(control('mode'), 'forward');
        await browser.wait(texts(summary, words.chosenPort.replace('{port}', 10088)));
        await browser.wait(texts(`${first} [data-chain-port-hint]`, words.portHintConflict));
        await browser.fill(control('tunnelPort'), '19100');
        await browser.fill(control('ipVersion'), '6');
        for (const [key, value] of Object.entries(manual)) await browser.fill(control(key), value);
        await add('relays', relay);
        await add('relays', other);
        await browser.click(aria(words.up.replace('{name}', 'Relay B')));
        assert.match(await browser.evaluate(`document.querySelector(${q(`${first} legend`)}).textContent`), /Portal A → Relay B/);
        await browser.click(aria(words.removeNode.replace('{name}', 'Relay A')));
        await browser.click(aria(words.removeNode.replace('{name}', 'Relay B')));
        await browser.wait(texts(summary, words.chosenPort.replace('{port}', 19100)));
        assert.equal(await browser.evaluate(`document.querySelector(${q(control('ipVersion'))}).value`), '6');
        assert.equal(await browser.evaluate(`document.querySelector(${q(control('mode'))}).value`), 'forward');
        assert.equal(wire.length, afterRefusal, 'editing and reordering must not send any requests');
        await browser.click(save);
        await browser.wait('document.querySelector("#rebuildPreview")?.open === true && document.querySelector("#rebuildPreviewApply")?.hidden === false');
        assert.deepEqual(wire.filter(([method]) => method !== 'GET'), [
            ['POST', savePath], ['POST', savePath], ['POST', previewPath],
        ], 'only explicit Saves and stock Preview; no Apply without consent');
        assert.ok(wire.filter(([method]) => method === 'GET').every(([, route]) => route === topologyPath
            || journalPath.test(route)), 'no new read path');
        assert.deepEqual(failures, []);
        assert.ok([...served.keys()].some(route => /\/chain-builder-[A-Z0-9]+\.js$/.test(route)));
    } finally {
        const child = browser.child;
        if (browser.socket?.readyState === WebSocket.OPEN && child?.exitCode === null && child?.signalCode === null) {
            const exited = once(child, 'exit');
            await browser.send('browser.close').catch(() => {});
            await Promise.race([exited, sleep(2500)]);
        }
        shutdown = await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
    }
    assert.equal(shutdown.exitCode, 0, 'owned browser exited naturally');
    assert.equal(shutdown.profileRemoved, true);
    console.log(JSON.stringify({ pass: true, browser: browser.session.capabilities.browserVersion, wire, assets: Object.fromEntries(served), shutdown }));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
