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
const { assertBrokenPreviewStyleReads, assertNoEscapedBrokenPreviewStyleReads, STYLE_READ_HEADER } =
    require('./rebuild-preview-graph-wire-proof.cjs');

const root = resolve(__dirname, '..');
const mapBaseline = process.env.C3_PREVIEW_MAP_BASE;
const assetPins = new Set(['/js/network/dist/index.js', '/js/rebuild-preview.js', '/js/rebuild-relay-retire.js', '/css/network-map.css']);
const digest = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 16);
const [portal, relay, gateway, reserve, linkId, second, reserveLink] = [...'1234567'].map(d => d.repeat(24));
const csrf = 'A'.repeat(43);
const nodes = [[portal, 'Map-only portal', 'portal'], [relay, 'Map-only relay', 'relay'],
    [gateway, 'Map-only gateway', 'bridge'], [reserve, 'Map-only reserve', 'relay']]
    .map(([_id, name, cascadeRole]) => ({ _id, name, cascadeRole, type: 'xray', active: true, groups: [] }));
const edge = (id, source, target) => ({ data: { id: `link-${id}`, linkId: id, source, target, mode: 'forward', status: 'deployed' } });
const topology = { nodes: nodes.map(node => ({ data: { ...node, id: node._id, label: node.name, status: 'online' } })),
    edges: [edge(linkId, portal, relay), edge(second, relay, gateway), edge(reserveLink, reserve, portal)],
    positions: {} };
for (const [i, row] of topology.nodes.entries()) {
    Object.assign(row.data, { flag: ['🇺🇸', '🇩🇪', '🇨🇳', '🇳🇱'][i], onlineUsers: i + 2 });
}
const preview = '/api/cascade/rebuild/preview', reserveRead = `/api/cascade/rebuild/relay-reserve/${relay}`;
const precheck = `/panel/delete-precheck/link/${linkId}`;
const retirePrecheck = `/panel/delete-precheck/node/${relay}`;
const retirePreview = `/panel/rebuild/relays/${relay}/retire/preview`;
const graphModule = '/js/network/dist/preview-graph.js';
const graphBytes = readFileSync(join(root, 'public', graphModule));
const graphRev = createHash('sha256').update(graphBytes).digest('hex').slice(0, 16);
const graphHost = '#rebuildPreviewGraph';
const dialog = 'document.getElementById("rebuildPreview")';
const apply = '#rebuildPreviewApply', cancel = '#rebuildPreviewCancel';
const quote = JSON.stringify;
const q = selector => `document.querySelector(${quote(selector)})`;

const names = {
    ru: ['Основной вход', 'Действующий шлюз', 'Основной выход', 'Резервный узел'],
    en: ['Preview portal', 'Preview relay', 'Preview exit <west>', 'Preview node 4'],
    'zh-CN': ['主入口', '华东区域中继节点国际出口网关', '超长名称测试：国际出口备用节点跨区域容灾线路监控及切换验证🌐', '第四个节点'],
};

function graphFor(withdraw, lang) {
    const node = (id, i, state, role, flag, status) => ({ id, label: names[lang][i], state, role, flag, status });
    return { version: 1, kind: withdraw ? 'remove-reserve' : 'remove-link', nodes: [
        node(portal, 0, 'changed', 'portal', '🇺🇸', 'online'),
        node(relay, 1, 'retained', 'relay', '🇩🇪', 'pending'),
        node(gateway, 2, 'retained', 'bridge', '🇨🇳', 'online'),
        node(reserve, 3, 'retained', withdraw ? 'bridge' : 'standalone', '🇳🇱', 'offline'),
    ], edges: [
        { id: linkId, source: portal, target: relay, state: 'retained' },
        { id: second, source: relay, target: gateway, state: withdraw ? 'retained' : 'removed' },
        { id: reserveLink, source: withdraw ? relay : gateway, target: reserve,
            state: withdraw ? 'reserve-removed' : 'retained' },
    ] };
}

function report(withdraw, lang) {
    return { allowed: true, ...(!withdraw && { removal: true }), previewId: 'a'.repeat(128),
        nodes: [{ nodeId: portal, role: 'portal', profiles: [
            { profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] },
            { profile: 'bridge', change: 'unchanged', protectedChanged: false, sections: [] },
        ] }], previewGraph: graphFor(withdraw, lang) };
}

function planned(kind, lang, abandon = false) {
    const before = graphFor(true, lang);
    const retire = kind === 'retire-node';
    const extra = '8'.repeat(24);
    return { version: 1, kind, nodes: before.nodes.map((n, i) => ({ ...n,
        state: retire ? (i === 1 ? (abandon ? 'removed' : 'removed-restarting') : 'restarting') :
            kind === 'apply' || i === 0 || i === 3 ? 'restarting' : i === 2 ? 'updated' : 'retained',
    })), edges: retire ? before.edges.map(e => ({ ...e, state: [e.source, e.target].includes(relay) ? 'removed' : 'retained' }))
        : [...before.edges.slice(0, 2).map(e => ({ ...e, state: 'retained' })),
            { id: reserveLink, source: kind === 'apply' ? relay : portal, target: reserve, state: kind === 'apply' ? 'added' : 'reserve-added' },
            ...(kind === 'add-reserve' ? [{ id: extra, source: reserve, target: gateway, state: 'reserve-added' }] : [])] };
}

test('native Preview renders only the returned graph; fallbacks and cancel send no mutation', { timeout: 125_000 }, async testContext => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.TMPDIR);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'preview-graph-'));
    const browser = new Firefox();
    const previews = [], retireReads = [], mutations = [], errors = [], assets = [], styleRequests = [];
    let mode = 'present', lang = 'en', releaseAsset, exit, topologyReads = 0, styleReads = 0, pageRoot = root;
    let retireClose, failed = false;
    const diagnostic = (label, detail) => {
        try { testContext.diagnostic(`${label}: ${quote(detail)}`); } catch { /* never replace the test error */ }
    };
    // Observe the stock driver's integer viewport point without adding pointer actions.
    const mouse = browser.mouse.bind(browser);
    browser.mouse = actions => {
        if (retireClose) {
            const move = actions.find(action => action.type === 'pointerMove');
            if (move) retireClose.point = [move.x, move.y];
            if (actions.some(action => action.type === 'pointerDown')) retireClose.pressRequested = true;
        }
        return mouse(actions);
    };
    const recordRetireCloseFailure = async () => {
        const state = { ...retireClose, context: browser.context };
        const deadline = Error('Retire close diagnostic snapshot deadline');
        let timer, evaluationId, evaluationRequest;
        try {
            if (browser.socket?.readyState !== 1 || !browser.context) throw Error('browser context unavailable');
            const snapshot = browser.evaluate(`(() => {
                const dlg = document.querySelector('#relay-retire-dialog');
                const graph = document.querySelector('#relayRetireGraph');
                const button = document.querySelector('[data-retire-close]');
                const rect = button?.getBoundingClientRect();
                const center = rect ? [Math.round(rect.x + rect.width / 2), Math.round(rect.y + rect.height / 2)] : null;
                const info = el => el ? { tag: el.tagName, id: el.id, className: el.getAttribute('class'),
                    retireClose: !!el.closest('[data-retire-close]') } : null;
                const hit = point => point ? info(document.elementFromPoint(...point)) : null;
                return { url: location.href, readyState: document.readyState, focused: document.hasFocus(),
                    viewport: [innerWidth, innerHeight], dialogOpen: dlg?.open ?? null,
                    openDialogs: Array.from(document.querySelectorAll('dialog[open]'), info),
                    graphHidden: graph?.hidden ?? null, graphChildren: graph?.childElementCount ?? null,
                    button: info(button), buttonBox: rect?.toJSON() ?? null, buttonDisabled: button?.disabled ?? null,
                    activeElement: info(document.activeElement), hitAtPoint: hit(${quote(state.point)}), center, hitAtCenter: hit(center) };
            })()`);
            evaluationId = browser.seq;
            evaluationRequest = browser.pending.get(evaluationId);
            state.page = await Promise.race([snapshot, new Promise((_, reject) => {
                timer = setTimeout(() => reject(deadline), 1750);
            })]);
        } catch (error) { state.pageUnavailable = String(error); }
        finally {
            clearTimeout(timer);
            // Do not leave the driver's 30s command timer armed if diagnostics time out.
            // Clear only the failure observer's own request, never the original wait.
            if (evaluationRequest && browser.pending.get(evaluationId) === evaluationRequest) {
                browser.pending.delete(evaluationId);
                clearTimeout(evaluationRequest.timer);
                evaluationRequest.reject(deadline);
            }
        }
        diagnostic('Retire close failure', state);
        if (process.env.C3_PREVIEW_GRAPH_SCREENSHOTS) {
            writeFileSync(join(process.env.C3_PREVIEW_GRAPH_SCREENSHOTS, 'retire-close-failure.json'), quote(state), { flag: 'wx', mode: 0o600 });
        }
    };
    const server = createServer(async (req, res) => {
        const { pathname, searchParams } = new URL(req.url, 'http://fixture.invalid');
        const send = (body, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? quote(body) : body);
        };
        try {
            if (req.method === 'POST' && pathname === retirePreview) {
                assert.equal(req.headers['x-csrf-token'], csrf);
                let raw = '';
                for await (const bytes of req) raw += bytes;
                assert.deepEqual(JSON.parse(raw), {});
                retireReads.push(mode);
                const abandon = mode === 'retire-abandon';
                return send({ preview: { nodeId: relay, mode: abandon ? 'abandon' : 'online', activeClients: abandon ? null : mode === 'retire-force' ? 2 : 0,
                    accountCount: 2, unavailableSince: null, allowed: true, ticket: 'f'.repeat(64), previewGraph: planned('retire-node', lang, abandon) } });
            }
            if (req.method === 'POST' && pathname === preview) {
                assert.equal(req.headers['x-csrf-token'], csrf);
                let raw = '';
                for await (const bytes of req) raw += bytes;
                const body = JSON.parse(raw);
                const addition = ['apply', 'add-reserve', 'styles-broken'].includes(mode);
                const withdraw = mode === 'withdraw';
                assert.deepEqual(body, addition || withdraw ? { linkId } : { linkId, remove: true });
                previews.push(body);
                if (addition) {
                    const kind = mode === 'add-reserve' ? mode : 'apply';
                    const graph = planned(kind, lang);
                    return send({ ...report(true, lang), previewGraph: graph,
                        nodes: graph.nodes.filter(n => n.state !== 'retained').map(n => ({ nodeId: n.id, role: n.role,
                            profiles: report(true, lang).nodes[0].profiles })),
                        ...(kind === 'add-reserve' && { portalRestart: { nodeId: portal, version: '26.3.27', consentToken: 'c'.repeat(64) } }) });
                }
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
                const useModernMap = !searchParams.has('classic');
                let html = await ejs.renderFile(join(pageRoot, 'views/nodes.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), useModernMap,
                    nodesMapQuery: searchParams.get('map'), c3Rebuild: true, c3RelayReserve: true, csrfToken: csrf,
                    nodes, groups: [], linksCount: topology.edges.length, ipProtocolCount: {}, loadBalancingEnabled: false,
                });
                // Reuse the real layout's local CSS without adding its chrome or CDN requests to this fixture.
                const layout = await ejs.renderFile(join(pageRoot, 'views/layout.ejs'), {
                    lang, title: '', page: 'nodes', t: key => key, content: '', classicNodesCss: !useModernMap,
                });
                const styles = layout.match(/<link rel="stylesheet" href="\/css\/[^">]+">/g) || [];
                // Give the failed fetch a fresh URL so Firefox's in-memory CSS
                // cache cannot satisfy it from an earlier navigation.
                if (mode === 'styles-broken') html = html.replace(/(\/css\/network-map\.css\?v=[a-f0-9]{16})"/, '$1&amp;fixture=broken"');
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><meta charset="utf-8">${styles.join('')}${html}`, 200, 'text/html; charset=utf-8');
            }
            if (pathname === '/api/cascade/topology') { topologyReads++; return send(topology); }
            if (pathname === precheck) return send({ version: 1, target: { kind: 'link', id: linkId, label: 'Selected link', presence: 'present' },
                coverage: 'complete', dependencies: [], blockers: [], hosts: [], links: [],
                chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
                actions: { standard: true, unreachable: false, retire: false, chain: false } });
            if (pathname === retirePrecheck) return send({ version: 1, target: { kind: 'node', id: relay, label: 'Selected relay', presence: 'present' },
                coverage: 'complete', dependencies: [], blockers: ['retire-required'], hosts: [], links: [],
                chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
                actions: { standard: false, unreachable: false, retire: true, chain: false } });
            if (pathname === reserveRead) return send({ chains: [{ linkId, gatewayId: gateway, gatewayName: 'Шлюз',
                reserveNodeId: mode === 'add-reserve' ? reserve : null, appliedReserveNodeId: mode === 'add-reserve' ? null : reserve,
                options: [{ nodeId: reserve, name: 'Резерв' }] }] });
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
                    const bytes = readFileSync(join(pageRoot, 'public', pathname));
                    if (assetPins.has(pathname)) assert.equal(searchParams.get('v'), digest(bytes), pathname);
                    if (pathname === '/css/network-map.css') {
                        styleReads++;
                        const broken = searchParams.get('fixture') === 'broken';
                        const read = { id: String(styleReads), url: `http://${req.headers.host}${req.url}`,
                            referer: req.headers.referer, method: req.method, destination: req.headers['sec-fetch-dest'], status: null };
                        styleRequests.push(read);
                        if (mode === 'styles-broken') {
                            // Exact per-response join to the server's counted request, not a clock match.
                            res.setHeader(STYLE_READ_HEADER, read.id);
                            res.once('finish', () => { read.status = res.statusCode; });
                        }
                        if (broken) return send('', 404, 'text/plain');
                    }
                    return send(bytes, 200, type);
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
        await browser.send('session.subscribe', { events: [
            'network.beforeRequestSent', 'browsingContext.navigationStarted', 'browsingContext.domContentLoaded',
        ] });
        const origin = `http://127.0.0.1:${server.address().port}`;
        const page = async (locale, map = true) => {
            lang = locale;
            // Give only this document a unique Referer so null-navigation CSS events can be attributed exactly.
            const fixtureNav = mode === 'styles-broken' ? '&fixtureNav=broken-preview' : '';
            const pageUrl = `${origin}/panel/nodes?lang=${locale}${map ? '&map=modern' : '&classic=1'}${fixtureNav}`;
            return { pageUrl, result: await browser.navigate(pageUrl) };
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
            const before = [previews.length, mutations.length];
            await browser.click('#fixture-remove');
            const standard = '#deleteWindow [data-delete-action="standard"]';
            await browser.wait(`!!${q(standard)}`);
            assert.deepEqual([previews.length, mutations.length], before);
            await browser.click(standard);
            await browser.wait(`${dialog}.open && ${q(apply)}.textContent === ${quote(t('network.rebuildPreview.remove', lang))}`);
        };
        const empty = `${q(graphHost)}.hidden && !${q(graphHost)}.childElementCount`;
        const close = async () => {
            await browser.click(cancel);
            await browser.wait(`!${dialog}.open && ${q(cancel)}.onclick === null && ${empty}`);
        };
        const verify = async (lang, withdraw = false) => {
            const { rebuildPreview: { previewGraph: copy }, map } = getLocale(lang).network;
            const expected = graphFor(withdraw, lang);
            const nodeStates = { changed: copy.changedNode, retained: copy.retainedNode };
            const edgeStates = { retained: copy.retainedEdge, removed: copy.removedEdge, 'reserve-removed': copy.reserveRemovedEdge };
            const affectedLink = edgeStates[withdraw ? 'reserve-removed' : 'removed'];
            await browser.wait(`!${q(graphHost)}.hidden && !!${q(`${graphHost} .nm-conn[d]`)}`, 5000);
            assert.equal(await browser.evaluate(`${q(`${graphHost} h3`)}.textContent`), withdraw ? copy.removeReserveTitle : copy.removeLinkTitle);
            const plot = q(`${graphHost} [role="img"]`);
            const label = await browser.evaluate(`${plot}.getAttribute('aria-label')`);
            const name = id => expected.nodes.find(n => n.id === id).label;
            assert.equal(label, [...expected.nodes.map(n => `${n.label} (${nodeStates[n.state]}, ${map.role[n.role]}, ${map.status[n.status]})`),
                ...expected.edges.map(e => `${name(e.source)} → ${name(e.target)} (${edgeStates[e.state]})`)].join('; '));
            assert.deepEqual(await browser.evaluate(`[...document.querySelectorAll('${graphHost} li')].map(li => li.lastChild.textContent)`),
                [copy.retainedNode, copy.changedNode, copy.retainedEdge, affectedLink]);
            const details = await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`);
            assert.ok(details.includes(t('network.rebuildPreview.routing', lang)));
            if (lang === 'zh-CN') assert.match(details, /将更改路由[\s\S]*客户端连接设置不会更改。/);
            const observed = await browser.evaluate(`(() => {
                const plot = ${plot}, box = plot.getBoundingClientRect();
                return {
                    cards: [...plot.querySelectorAll('.nmg-card')].map(card => {
                        const name = card.querySelector('.nm'), rect = card.getBoundingClientRect();
                        return { title: card.title, label: name.textContent, flag: card.querySelector('.flag').textContent,
                            role: card.querySelector('.nm-role').textContent, status: card.querySelector('.nm-dot').className,
                            outline: getComputedStyle(card).outlineColor, truncated: name.scrollHeight > name.clientHeight,
                            painted: rect.width > 100 && rect.height > 30 && rect.left >= box.left && rect.right <= box.right
                                && rect.top >= box.top && rect.bottom <= box.bottom,
                            bounded: getComputedStyle(name).webkitLineClamp === '2' };
                    }),
                    lines: [...plot.querySelectorAll('path')].map(p => [getComputedStyle(p).stroke, getComputedStyle(p).strokeDasharray, p.getTotalLength() > 0]),
                    crosses: [...plot.querySelectorAll('.rebuild-graph-cross')].map(e => e.textContent),
                    forbidden: !!plot.querySelector('.users,.nm-pill,.nm-hit,.rebuild-graph-node-cross,[role=button],a,button'),
                };
            })()`);
            assert.deepEqual(observed.cards.map(c => [c.title, c.label, c.flag, c.role, c.status]), expected.nodes.map(n =>
                [n.label, n.label, n.flag, map.role[n.role], 'nm-dot ' + n.status]));
            assert.ok(observed.cards.every(c => c.painted && c.bounded), quote(observed.cards));
            assert.equal(observed.cards[0].outline, 'rgb(250, 204, 21)');
            if (lang === 'zh-CN') assert.ok(observed.cards[2].truncated);
            const retained = ['rgb(148, 163, 184)', 'none', true];
            const removed = withdraw ? ['rgb(249, 168, 212)', '6px, 5px', true] : ['rgb(248, 113, 113)', 'none', true];
            assert.deepEqual(observed.lines, withdraw ? [retained, retained, removed] : [retained, removed, retained]);
            assert.deepEqual(observed.crosses, ['×']);
            assert.equal(observed.forbidden, false);
        };
        const paint = () => browser.evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');
        const screenshot = async (name, clip) => {
            if (!process.env.C3_PREVIEW_GRAPH_SCREENSHOTS) return;
            await browser.evaluate('document.fonts.ready.then(() => true)');
            await paint();
            const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context, ...(clip && { clip }) });
            writeFileSync(join(process.env.C3_PREVIEW_GRAPH_SCREENSHOTS, `${name}.png`), Buffer.from(data, 'base64'));
        };

        if (mapBaseline) {
            assert.ok(process.env.C3_PREVIEW_GRAPH_SCREENSHOTS);
            let mapBefore;
            for (const [where, renderedRoot] of [['before', mapBaseline], ['after', root]]) {
                pageRoot = renderedRoot;
                await page('en');
                await browser.click('#networkToolbar [data-nm-view="graph"]');
                await browser.wait(`document.querySelectorAll('#networkRoot .nmg-card:not(.internet)').length === 4 && !!document.querySelector('#networkRoot path.nm-conn[d]')`);
                await paint();
                const geometry = await browser.evaluate(`(() => ({
                    cards: [...document.querySelectorAll('#networkRoot .nmg-card')].map(e => [e.outerHTML, getComputedStyle(e).backgroundColor]),
                    paths: [...document.querySelectorAll('#networkRoot path.nm-conn')].map(e => [e.getAttribute('d'), getComputedStyle(e).stroke]),
                }))()`);
                if (mapBefore) assert.deepEqual(geometry, mapBefore);
                mapBefore = geometry;
                const map = await browser.evaluate(`(() => {
                    const r = document.querySelector('#networkRoot .nmg-cards').getBoundingClientRect();
                    return {type:'box', x:Math.ceil(r.left), y:Math.ceil(r.top), width:Math.floor(r.width)-2, height:Math.floor(Math.min(r.height,innerHeight-r.top))-2};
                })()`);
                await screenshot('map-graph-' + where, map);
            }
        }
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
        const classicStyleBefore = styleReads;
        await page('ru', false);
        assert.equal(styleReads, classicStyleBefore, 'the idle classic page must not load Preview styles');
        await browser.click(`#nodesTable [data-relay-reserve="${relay}"]`);
        const reserveButton = `[data-reserve-chain="${linkId}"] [data-reserve-preview]`;
        await browser.wait(`${q(reserveButton)}?.getAttribute('aria-disabled') === 'false'`);
        await browser.click(reserveButton);
        await browser.wait(`${dialog}.open && !${q(apply)}.hidden`);
        await verify('ru', true);
        assert.equal(styleReads, classicStyleBefore + 1, 'a real reserve Preview loads the pinned shared styles');
        await screenshot('reserve-withdrawal-ru'); await close();
        await browser.wait(`${q('[data-reserve-close]')}.getAttribute('aria-disabled') === null`);
        await browser.click('[data-reserve-close]');

        mode = 'present';
        const setViewport = (width, height) => browser.send('browsingContext.setViewport', {
            context: browser.context, viewport: { width, height }, devicePixelRatio: 1,
        });
        await page('zh-CN'); await choose('zh-CN'); await openRemoval('zh-CN'); await verify('zh-CN');
        await screenshot('link-removal-zh-CN');
        await setViewport(390, 820);
        await paint();
        await verify('zh-CN');
        assert.equal(await browser.evaluate(`(() => {
            const viewport = ${q(`${graphHost} .rebuild-graph-viewport`)};
            const [a,b] = ${q(graphHost)}.querySelectorAll('.nmg-card');
            const body = ${q('#rebuildPreviewBody')};
            return a.getBoundingClientRect().top < b.getBoundingClientRect().top && viewport.scrollHeight <= viewport.clientHeight
                && body.scrollHeight > body.clientHeight;
        })()`), true);
        await screenshot('link-removal-zh-CN-narrow');
        await browser.evaluate(`(() => {
            ${q(`${graphHost} .nmg-card:last-child`)}.scrollIntoView({ block: 'end', behavior: 'instant' });
        })()`);
        await paint();
        assert.ok(await browser.evaluate(`(() => {
            const last = ${q(`${graphHost} .nmg-card:last-child`)}.getBoundingClientRect();
            const body = ${q('#rebuildPreviewBody')}.getBoundingClientRect();
            const action = ${q(apply)}.getBoundingClientRect();
            return last.top >= body.top && last.bottom <= body.bottom && action.bottom < innerHeight;
        })()`));
        await screenshot('link-removal-zh-CN-narrow-scroll');
        await setViewport(1440, 1000);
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

        const plannedUI = async (kind, locale, host = graphHost, abandon = false) => {
            const graph = planned(kind, locale, abandon);
            const copy = getLocale(locale).network.rebuildPreview.previewGraph;
            const retire = kind === 'retire-node';
            const addReserve = kind === 'add-reserve';
            await browser.wait(`!${q(host)}.hidden && !!${q(`${host} .nm-conn[d]`)}`);
            const seen = await browser.evaluate(`(() => {
                const host = ${q(host)}, plot = host.querySelector('.rebuild-graph-plot');
                const cards = [...host.querySelectorAll('.nmg-card')];
                return { title: host.querySelector('h3').textContent,
                    cards: cards.map(e => [e.title, [...e.classList].find(c => c.startsWith('preview-'))]),
                    legend: [...host.querySelectorAll('li')].map(li => li.lastChild.textContent),
                    lines: [...host.querySelectorAll('path')].map(e => [getComputedStyle(e).stroke, getComputedStyle(e).strokeDasharray, e.getTotalLength() > 0]),
                    marks: [...host.querySelectorAll('.rebuild-graph-lines text')].map(e => e.textContent),
                    nodeMarks: [...host.querySelectorAll('.rebuild-graph-node-mark')].map(e => e.textContent),
                    nodeCrosses: [...host.querySelectorAll('.rebuild-graph-node-cross')].map(e => e.textContent),
                    restart: getComputedStyle(cards[0]).outlineColor,
                    nameClamped: getComputedStyle(cards[2].querySelector('.nm')).webkitLineClamp === '2',
                    overflow: document.documentElement.scrollWidth > innerWidth,
                    caption: plot.getAttribute('aria-label') };
            })()`);
            assert.equal(seen.title, copy[retire ? 'retireNodeTitle' : addReserve ? 'addReserveTitle' : 'applyTitle']);
            assert.deepEqual(seen.cards, graph.nodes.map(n => [n.label, `preview-${n.state}`]));
            assert.deepEqual(seen.legend, retire ? (abandon ? [copy.removedNode, copy.restartingNode, copy.removedEdge]
                : [copy.restartingNode, copy.removedRestartingNode, copy.removedEdge])
                : addReserve ? [copy.retainedNode, copy.updatedNode, copy.restartingNode, copy.retainedEdge, copy.reserveAddedEdge]
                    : [copy.restartingNode, copy.retainedEdge, copy.addedEdge]);
            const tones = { retained: ['rgb(148, 163, 184)', 'none', true], removed: ['rgb(248, 113, 113)', 'none', true],
                added: ['rgb(74, 222, 128)', 'none', true], 'reserve-added': ['rgb(74, 222, 128)', '6px, 5px', true] };
            assert.deepEqual(seen.lines, graph.edges.map(e => tones[e.state]));
            assert.deepEqual(seen.marks, retire ? ['×', '×', '×'] : addReserve ? ['+', '+'] : ['+']);
            assert.deepEqual(seen.nodeMarks, retire ? (abandon ? ['↻', '↻', '↻'] : ['↻', '×↻', '↻', '↻'])
                : addReserve ? ['↻', '~', '↻'] : ['↻', '↻', '↻', '↻']);
            assert.deepEqual(seen.nodeCrosses, abandon ? ['×'] : []);
            assert.equal(seen.restart, 'rgb(250, 204, 21)');
            assert.ok(seen.nameClamped && seen.caption.includes(names[locale][2]));
            assert.equal(seen.overflow, false);
        };
        for (const [kind, locale, theme, width] of [['apply', 'ru', 'light', 1440], ['add-reserve', 'zh-CN', 'dark', 390]]) {
            mode = kind;
            await setViewport(width, 1000);
            const ordinary = kind === 'apply';
            await page(locale, ordinary);
            await browser.evaluate(`(() => {
                document.documentElement.style.colorScheme = ${quote(theme)};
                document.body.style.backgroundColor = ${quote(theme === 'light' ? '#f8fafc' : '#111113')};
                return true;
            })()`);
            const reads = previews.length;
            if (ordinary) {
                await choose(locale);
                await browser.click('.nm-link-actions button.primary');
            } else {
                await browser.click(`.mobile-nodes-list [data-relay-reserve="${relay}"]`);
                await browser.wait(`${q(reserveButton)}?.getAttribute('aria-disabled') === 'false'`);
                await browser.click(reserveButton);
            }
            assert.equal(await browser.evaluate('getComputedStyle(document.documentElement).colorScheme'), theme);
            await browser.wait(`${dialog}.open && !${q(apply)}.hidden`);
            assert.deepEqual(previews.slice(reads), [{ linkId }]);
            await plannedUI(kind, locale);
            await screenshot(`${kind}-${locale}-${theme}-${width}`);
            if (!ordinary) {
                assert.equal(await browser.evaluate(`${q(apply)}.textContent`), t('network.rebuildPreview.clientChanges.review', locale));
                await browser.click(apply);
                await browser.wait(`${dialog}.open && ${q(apply)}.textContent === ${quote(t('network.rebuildPreview.portalRestart.confirm', locale))}`);
                assert.deepEqual(previews.slice(reads), [{ linkId }]);
                assert.deepEqual(mutations, []);
                await plannedUI(kind, locale);
                await screenshot('add-reserve-consent-zh-CN-dark-390');
            }
            await close();
        }

        mode = 'styles-broken';
        await setViewport(1440, 1000);
        const stylesheetUrl = `${origin}/css/network-map.css?v=${digest(readFileSync(join(pageRoot, 'public/css/network-map.css')))}&fixture=broken`;
        const stylesBeforeFailure = styleReads;
        const eventsBeforeFailure = browser.events.length;
        const { pageUrl, result } = await page('en');
        assert.equal(result.url, pageUrl);
        // The stock map action remains wired even though the fixture has denied its CSS.
        await browser.wait(`!!${q(`.nmc-pill[data-link="link-${linkId}"]`)}`);
        await browser.evaluate(`${q(`.nmc-pill[data-link="link-${linkId}"]`)}.click()`);
        await browser.wait(`!!${q('.nm-link-actions button.primary')}`);
        const modulesBefore = assets.length;
        const css = q('#networkMapStyles');
        assert.equal(await browser.evaluate(`!Array.from(${css}.sheet?.cssRules ?? []).some(r => r.selectorText?.includes('.nmg-card'))`), true);
        await browser.evaluate(`${q('.nm-link-actions button.primary')}.click()`);
        await browser.wait(`${dialog}.open && !${q(apply)}.hidden`);
        await paint();
        assert.equal(await browser.evaluate(empty), true);
        assert.ok((await browser.evaluate(`${q('#rebuildPreviewDetails')}.textContent`)).includes(t('network.rebuildPreview.routing', 'en')));
        assert.equal(assets.length, modulesBefore);
        await close();
        const stylesAfterFailure = styleReads;
        const eventsAfterFailure = browser.events.length;
        assertBrokenPreviewStyleReads({ reads: styleRequests.slice(stylesBeforeFailure),
            events: browser.events.slice(eventsBeforeFailure, eventsAfterFailure),
            context: browser.context, navigation: result.navigation, pageUrl, stylesheetUrl });

        const retireHost = '#relayRetireGraph';
        const retireButton = `[data-retire-node="${relay}"]`;
        await setViewport(1440, 1000);
        // The failed CSS URL is embedded when the page is served, not when Retire opens.
        mode = 'retire-delete';
        await page('en', false);
        for (const retireMode of ['retire-delete', 'retire-force', 'retire-abandon']) {
            mode = retireMode;
            await browser.click(retireButton);
            const retireAction = '#deleteWindow [data-delete-action="retire"]';
            await browser.wait(`!!${q(retireAction)}`);
            assert.equal(retireReads.includes(retireMode), false, 'precheck is separate from confirmation');
            await browser.click(retireAction);
            await browser.wait(`!${q('[data-retire-confirm]')}.hidden && !${q('[data-retire-confirm]')}.disabled`);
            if (retireMode === 'retire-force') assert.equal(await browser.evaluate(`${q(retireHost)}.hidden`), true);
            else {
                await plannedUI('retire-node', 'en', retireHost, retireMode === 'retire-abandon');
                await screenshot(`${retireMode}-en`);
            }
            retireClose = { mode, step: 'click', point: null, pressRequested: false };
            await browser.click('[data-retire-close]');
            retireClose.step = 'wait';
            await browser.wait(`!${q('#relay-retire-dialog')}.open && ${q(retireHost)}.hidden && !${q(retireHost)}.childElementCount`);
            retireClose = undefined;
        }
        assert.deepEqual(retireReads, ['retire-delete', 'retire-force', 'retire-abandon']);
        assertNoEscapedBrokenPreviewStyleReads({ reads: styleRequests.slice(stylesAfterFailure),
            events: browser.events.slice(eventsAfterFailure), pageUrl });
        assert.deepEqual(mutations, []);
        assert.deepEqual(errors, []);
        const responses = browser.events.filter(evt => evt.method === 'network.responseCompleted');
        assert.ok(responses.some(evt => evt.params.request.url === `${origin}${graphModule}?v=${graphRev}`));
        const internetRequests = browser.events.filter(evt => evt.method === 'network.beforeRequestSent')
            .map(evt => evt.params.request.url).filter(url => /^https?:/.test(url));
        assert.ok(internetRequests.includes(`${origin}${graphModule}?v=${graphRev}`));
        assert.deepEqual(internetRequests.filter(url => !url.startsWith(`${origin}/`)), []);
    } catch (error) {
        failed = true;
        if (retireClose) {
            try { await recordRetireCloseFailure(); }
            catch (observerError) { diagnostic('Retire close failure observer', String(observerError)); }
        }
        throw error;
    } finally {
        let cleanupError;
        try {
            releaseAsset?.();
            if (browser.child?.exitCode === null && browser.socket?.readyState === 1) {
                await browser.send('browser.close').catch(() => {});
                if (browser.child.exitCode === null) await once(browser.child, 'exit', { signal: AbortSignal.timeout(5000) }).catch(() => {});
            }
            exit = await browser.close();
            if (process.env.C3_PREVIEW_GRAPH_SCREENSHOTS) writeFileSync(
                join(process.env.C3_PREVIEW_GRAPH_SCREENSHOTS, 'firefox.log'), browser.log || '', { flag: 'wx' });
        } catch (error) { cleanupError = error; }
        try {
            await new Promise(done => server.close(done));
            rmSync(scratch, { recursive: true, force: true });
        } catch (error) { cleanupError ??= error; }
        if (cleanupError) {
            if (!failed) throw cleanupError;
            diagnostic('Preview fixture cleanup failed', String(cleanupError));
        }
    }
    assert.ok(exit.pid && exit.exitCode === 0 && exit.signalCode === null && exit.profileRemoved, quote(exit));
    console.log(`PREVIEW_GRAPH_FIREFOX_PASS: ${previews.length} link/reserve Preview receipts, ${retireReads.length} Retire receipts, ${mutations.length} mutations, browser exit ${exit.exitCode}`);
});
