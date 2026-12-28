'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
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
const [portal, relay, bridge, head, tail, middleLink, relay2] = [...'1234567'].map(d => d.repeat(24));
const token = 'A'.repeat(43);
const wrap = JSON.stringify;
const q = sel => `document.querySelector(${wrap(sel)})`;
const graph = '#deleteWindowGraph';
const modal = q('#deleteWindow');
const chain = '[data-delete-action="chain"]';
const preview = '/api/cascade/rebuild/preview';
const previewId = id => ({ [tail]: 'a', [middleLink]: 'b', [head]: 'c' })[id].repeat(128);
const precheck = (kind, id) => `/panel/delete-precheck/${kind}/${id}`;
const removeLink = id => `/api/cascade/links/${id}`;
const retirePreview = `/panel/rebuild/relays/${relay}/retire/preview`;
const retireConfirm = `/panel/rebuild/relays/${relay}/retire/confirm`;
const journal = id => `/api/cascade/rebuild/operations/${id}/journal`;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const digest = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 16);
const published = new Set(['/js/network/dist/index.js', '/js/network/dist/preview-graph.js', '/js/delete-window.js', '/js/rebuild-preview.js', '/js/rebuild-relay-retire.js', '/js/rebuild-operation-progress.js']);
const names = {
    ru: ['Основной вход', 'Транзитный релей', 'Северный выход', 'Вход → релей', 'Релей → выход'],
    en: ['Primary ingress', 'Transit relay', 'North exit', 'Ingress to relay', 'Relay to exit'],
    'zh-CN': ['主入口', '华东区域中继节点', '国际网络出口', '入口到中继', '中继到出口'],
};
const freshHead = `${names.en[3]} (rechecked)`;
function data(lang, three = false) {
    const [first, middle, last, from, to] = names[lang];
    const nodes = [[portal, first, 'portal'], [relay, middle, 'relay'], [bridge, last, 'bridge']].map(([_id, name, cascadeRole]) =>
        ({ _id, name, type: 'xray', cascadeRole, active: true, groups: [] }));
    const links = [{ id: head, source: portal, target: relay, label: from }, { id: tail, source: relay, target: bridge, label: to }];
    if (three) {
        const [name, label] = { ru: ['Второй релей', 'Связь между релеями'], en: ['Second relay', 'Link between relays'],
            'zh-CN': ['第二中继', '中继间链路'] }[lang];
        nodes.push({ _id: relay2, name, type: 'xray', cascadeRole: 'relay', active: true, groups: [] });
        links[1].source = relay2;
        links.splice(1, 0, { id: middleLink, source: relay, target: relay2, label });
    }
    const topology = { positions: {}, nodes: nodes.map(node => ({ data: { ...node, id: node._id, label: node.name, status: 'online' } })),
        edges: links.map(link => ({ data: { ...link, id: `link-${link.id}`, linkId: link.id, name: link.label, mode: 'forward', status: 'deployed' } })) };
    return { nodes, links, topology };
}
function inventory(lang, kind, id, { partial = false, removed = new Set(), three = false, protectedExit = false } = {}) {
    const { nodes, links } = data(lang, three);
    const node = kind === 'node';
    let remaining = links.filter(row => !removed.has(row.id)).map(row =>
        lang === 'en' && removed.has(tail) && row.id === head ? { ...row, label: freshHead } : row);
    const component = new Set(node ? [id] : [remaining.find(row => row.id === id)?.source]);
    for (let i = 0; i < remaining.length; i++) for (const row of remaining) {
        if (component.has(row.source) || component.has(row.target)) { component.add(row.source); component.add(row.target); }
    }
    remaining = remaining.filter(row => component.has(row.source));
    protectedExit &&= !node;
    const steps = node ? remaining.filter(row => [row.source, row.target].includes(id)).map(row => row.id).reverse()
        : remaining.length > 1 ? remaining.filter(row => !protectedExit || row.id !== tail).map(row => row.id).reverse() : [];
    if (!node && removed.has(id)) return { version: 1, target: { kind, id, label: id, presence: 'absent' },
        coverage: 'partial', dependencies: [], blockers: ['target-absent'], hosts: [], links: [],
        chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
        actions: { standard: false, unreachable: false, retire: false, chain: false } };
    const label = node ? nodes.find(row => row._id === id).name : remaining.find(row => row.id === id).label;
    return { version: 1, target: { kind, id, label, presence: 'present' }, coverage: partial ? 'partial' : 'complete',
        dependencies: node ? remaining.filter(row => [row.source, row.target].includes(id))
            .map(row => ({ kind: 'incident-link', id: row.id, label: row.label })) : [],
        blockers: [...(node && steps.length ? ['bare-delete-dependencies'] : []), ...(partial ? ['inventory-incomplete'] : []),
            ...(protectedExit ? ['exit-in-use'] : [])],
        ...(protectedExit && { exitRefusals: [{ linkId: tail, portalNames: [nodes[0].name] }] }),
        hosts: nodes.filter(row => !removed.size || row._id === id || remaining.some(link => [link.source, link.target].includes(row._id)))
            .map((row, i) => ({ id: row._id, label: row.name, role: row.cascadeRole, flag: ['🇱🇻', '🇫🇮', '🇯🇵', '🇨🇳'][i],
                disposition: 'not-verified' })), links: remaining,
        chain: partial ? { state: 'ambiguous', steps: [] } : steps.length ? { state: 'ordered', steps } : { state: 'none', steps: [] },
        clientImpact: node ? { kind: 'assignments', assigned: 2 } : { kind: 'unknown' },
        actions: { standard: (node ? !steps.length : !protectedExit || id !== tail) && !partial,
            unreachable: !node && !partial && !protectedExit, retire: false, chain: !partial && !!steps.length } };
}

test('Firefox: delete precheck in three languages, narrow viewport, and wire-level no-write guarantee', { timeout: 110_000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'delete-window-'));
    const captures = process.env.C3_DELETE_SCREENSHOTS;
    const browser = new Firefox();
    const wire = [], errors = [], geometry = [], assets = new Set(), operations = [], journalReads = [], scenarios = [], terminalReads = [];
    const previewOperations = new Set();
    const removed = new Set();
    let visibleLocale = 'ru', availability = 'complete', mode = 'passive', exit, retirementReads = 0, retired = false, pages = 0;
    let three = false, holdDelete, holdInventory;
    const nextLink = () => (mode.startsWith('legacy-exit') ? [head] : three ? [tail, middleLink, head] : [tail, head])
        .find(id => !removed.has(id));
    const server = createServer(async (req, res) => {
        const { pathname, searchParams } = new URL(req.url, 'http://fixture.invalid');
        const send = (body, status = 200, mime = 'application/json') => {
            res.writeHead(status, { 'Content-Type': mime, 'Cache-Control': 'no-store' });
            res.end(mime === 'application/json' ? wrap(body) : body);
        };
        try {
            if (req.method !== 'GET' || pathname.startsWith('/panel/delete-precheck/')) wire.push([req.method, pathname]);
            if (req.method === 'POST' && pathname === preview) {
                let raw = '';
                for await (const chunk of req) raw += chunk;
                assert.equal(req.headers['x-csrf-token'], token);
                assert.notEqual(mode, 'passive');
                const operationId = req.headers['x-rebuild-operation-id'];
                assert.match(operationId, uuid);
                assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                assert.equal(previewOperations.has(operationId), false);
                previewOperations.add(operationId);
                const linkId = nextLink();
                assert.deepEqual(JSON.parse(raw), { linkId, remove: true });
                if (mode === 'preview-refused') {
                    const code = 'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED';
                    return send({ allowed: false, removal: true, removalRefusal: { code, nodeId: relay } });
                }
                const component = inventory(visibleLocale, 'link', linkId, { removed, three });
                const previewGraph = { version: 1, kind: 'remove-link', nodes: component.hosts.map(({ id, label }) => ({ id, label, state: 'retained' })),
                    edges: component.links.map(({ id, source, target }) => ({ id, source, target, state: id === linkId ? 'removed' : 'retained' })) };
                if (mode === 'legacy-exit-graph-change' || mode === 'preview-graph-change' && removed.has(tail)) {
                    const edge = previewGraph.edges.find(row => row.id === head);
                    [edge.source, edge.target] = [edge.target, edge.source];
                }
                return send({ allowed: true, removal: true, previewId: previewId(linkId), nodes: [{ nodeId: relay, role: 'relay',
                    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }],
                    ...(mode !== 'preview-graph-missing' && { previewGraph }) });
            }
            if (req.method === 'POST' && pathname === retirePreview) {
                assert.ok(['retirement-refused', 'retirement-confirmed'].includes(mode));
                assert.equal(req.headers['x-csrf-token'], token);
                let raw = '';
                for await (const chunk of req) raw += chunk;
                assert.deepEqual(JSON.parse(raw), {});
                return mode === 'retirement-refused' ? send({ error: { code: 'REBUILD_NEIGHBOR_UNAVAILABLE' } }, 409)
                    : send({ preview: { nodeId: relay, allowed: true, mode: 'online', activeClients: 0, accountCount: 0,
                        unavailableSince: null, ticket: 'e'.repeat(64) } });
            }
            if (req.method === 'POST' && pathname === retireConfirm) {
                assert.equal(mode, 'retirement-confirmed');
                assert.equal(retired, false);
                assert.equal(req.headers['x-csrf-token'], token);
                let raw = '';
                for await (const chunk of req) raw += chunk;
                assert.deepEqual(JSON.parse(raw), { ticket: 'e'.repeat(64), decision: 'delete' });
                retired = true;
                return send({ nodeId: relay, status: 'deleted' });
            }
            if (req.method === 'DELETE' && pathname === removeLink(nextLink())) {
                let raw = '';
                for await (const chunk of req) raw += chunk;
                assert.notEqual(mode, 'passive');
                assert.equal(req.headers['x-csrf-token'], token);
                const operationId = req.headers['x-rebuild-operation-id'];
                assert.match(operationId, uuid);
                assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                assert.equal(previewOperations.has(operationId), false);
                const linkId = nextLink();
                assert.deepEqual(JSON.parse(raw), { expectedPreview: previewId(linkId) });
                assert.equal(removed.has(linkId), false);
                assert.ok(!operations.includes(operationId));
                operations.push(operationId);
                if (mode === 'delete-refused') return send({ kind: 'delete', operationId, deleteOutcome: 'not-dispatched',
                    error: { code: 'REBUILD_PREVIEW_CHANGED' } }, 409);
                removed.add(linkId);
                if (holdDelete) await holdDelete.promise;
                // Both replies remove the row. Only the original bound reply can advance.
                return send({ allowed: true, removal: true, executionMode: 'rebuild', kind: 'delete',
                    operationId, deleted: linkId, deleteOutcome: 'applied', previewId: mode === 'journal-only' ? 'd'.repeat(128) : previewId(linkId) });
            }
            if (req.method !== 'GET') throw Error(`Unexpected ${req.method} ${pathname}`);
            if (pathname.startsWith('/panel/delete-precheck/')) {
                const [, , , kind, id] = pathname.split('/');
                if (availability === 'unavailable') return send({ error: { code: 'precheck-unavailable' } }, 503);
                if (mode.startsWith('retirement-') && kind === 'node' && id === relay) {
                    const value = inventory(visibleLocale, kind, id);
                    const label = ++retirementReads === 1 ? names.ru[1] : `${names.ru[1]} — обновлено`;
                    return send({ ...value, target: { ...value.target, label }, dependencies: [], links: [],
                        chain: { state: 'none', steps: [] }, blockers: ['retire-required'],
                        actions: { standard: false, unreachable: false, retire: true, chain: false } });
                }
                const value = inventory(visibleLocale, kind, id, { partial: availability === 'partial', removed, three,
                    protectedExit: mode.startsWith('legacy-exit') || mode === 'passive' && visibleLocale === 'zh-CN' });
                if (mode === 'graph-change' && removed.has(tail)) value.links.find(row => row.id === head).source = bridge;
                if (mode === 'session-change' && removed.has(tail)) await holdInventory.promise;
                return send(value);
            }
            if (pathname === '/panel/nodes') {
                pages++;
                const lang = searchParams.get('lang'), map = searchParams.has('map'), rebuild = !searchParams.has('frozen');
                const { nodes, links } = data(lang, three);
                const html = await ejs.renderFile(join(root, 'views/nodes.ejs'), { lang, t: key => t(key, lang), locales: getLocale(lang),
                    useModernMap: map, nodesMapQuery: map ? 'modern' : '', c3Rebuild: rebuild, c3RemoveUnreachable: rebuild, csrfToken: token,
                    nodes: nodes.filter(n => !retired || n._id !== relay), groups: [], linksCount: links.length,
                    ipProtocolCount: {}, loadBalancingEnabled: false });
                const layout = await ejs.renderFile(join(root, 'views/layout.ejs'), { lang, title: '', page: 'nodes', t: key => key,
                    content: '', classicNodesCss: !map });
                const styles = layout.match(/<link rel="stylesheet" href="\/css\/[^">]+">/g) || [];
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                const observe = `<script>window.fixtureClicks=[];document.addEventListener('click',e=>{
                    const b=e.target.closest('#rebuildPreviewApply,[data-delete-action]');
                    if(b) window.fixtureClicks.push([b.id||b.dataset.deleteAction,e.isTrusted]);
                },true);</script>`;
                return send(`<!doctype html><html lang="${lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${styles.join('')}${observe}${html}`, 200, 'text/html; charset=utf-8');
            }
            if (pathname === '/api/cascade/topology') {
                const topology = data(visibleLocale, three).topology;
                return send({ ...topology, edges: topology.edges.filter(({ data }) => !removed.has(data.linkId)) });
            }
            if (pathname === '/api/cascade/links') return send({ links: [], topologyRevision: 1 });
            if (/^\/api\/cascade\/rebuild\/operations\/[a-f0-9-]{36}\/delete$/.test(pathname)) {
                const operationId = operations.at(-1);
                assert.equal(pathname, `/api/cascade/rebuild/operations/${operationId}/delete`);
                terminalReads.push([req.method, pathname]);
                return send({ operationId, kind: 'delete', status: 'succeeded' });
            }
            if (/^\/api\/cascade\/rebuild\/operations\/[a-f0-9-]{36}\/journal$/.test(pathname)) {
                assert.notEqual(mode, 'passive', 'no journal before explicit stock Preview');
                journalReads.push([req.method, pathname]);
                const operationId = operations.at(-1);
                if (mode === 'journal-only' && pathname === journal(operationId)) return send({ operationId,
                    kind: 'delete', status: 'succeeded', percent: 100, total: 1, completed: 1, current: {}, events: [] });
                return send({}, 404);
            }
            if (/^\/(js|css|img|fonts|vendor)\//.test(pathname)) {
                try {
                    const bytes = readFileSync(join(root, 'public', pathname));
                    if (published.has(pathname)) { assert.equal(searchParams.get('v'), digest(bytes), pathname); assets.add(pathname); }
                    const mime = pathname.endsWith('.js') ? 'application/javascript' : pathname.endsWith('.css') ? 'text/css'
                        : pathname.endsWith('.svg') ? 'image/svg+xml' : 'application/octet-stream';
                    return send(bytes, 200, mime);
                } catch (e) { if (e.code !== 'ENOENT') throw e; }
            } else if (pathname.startsWith('/api/')) throw Error(`Unexpected GET ${pathname}`);
            return send('', 404, 'text/plain');
        } catch (e) { errors.push(e.message); return send({ error: 'fixture' }, 500); }
    });
    const noWrite = () => assert.deepEqual(wire.filter(([method]) => method !== 'GET'), []);
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        // Use a light system preference for the sole Firefox run so that the
        // assertion actually exercises the removed media rule.
        process.env.GTK_THEME = 'Adwaita';
        await browser.start(scratch, { headless: process.env.C3_DELETE_X11 !== '1' });
        await browser.send('session.subscribe', { events: ['network.beforeRequestSent'] });
        const origin = `http://127.0.0.1:${server.address().port}`;
        const last = '[data-delete-rebuild-node="' + bridge + '"]';
        const paint = () => browser.evaluate('document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true)))))');
        const screen = async (file, kind, lang) => {
            const copy = getLocale(lang).deleteWindow;
            assert.equal(await browser.evaluate(`${q('#deleteWindowTitle')}.textContent`), kind === 'node' ? copy.nodeTitle : copy.linkTitle);
            await browser.wait(`!${q(graph)}.hidden && !!${q(`${graph} path[d]`)}`);
            await paint();
            const view = await browser.evaluate(`(() => {
                const graph = ${q(graph)}, modal = ${modal}, rect = modal.getBoundingClientRect();
                const blocked = graph.querySelector('.preview-blocking');
                return { width: innerWidth, height: innerHeight, theme: getComputedStyle(modal).colorScheme,
                    systemLight: matchMedia('(prefers-color-scheme: light)').matches,
                    background: getComputedStyle(modal).backgroundColor, dialog: [rect.left,rect.right,rect.bottom], cards: graph.querySelectorAll('.nmg-card').length,
                    nodeCross: graph.querySelectorAll('.rebuild-graph-node-cross').length, linkCross: graph.querySelectorAll('.rebuild-graph-lines .rebuild-graph-cross.removed').length,
                    flags: [...graph.querySelectorAll('.flag')].map(x => x.textContent),
                    blocking: blocked ? getComputedStyle(blocked).stroke : '',
                    legend: graph.querySelector('.rebuild-graph-legend').textContent,
                    lead: ${q('#deleteWindowStatus')}.textContent,
                    graphAboveLists: !!(graph.compareDocumentPosition(${q('#deleteWindowBody')}) & Node.DOCUMENT_POSITION_FOLLOWING),
                    paths: [...graph.querySelectorAll('path[d]')].every(p => p.getTotalLength() > 0),
                    order: [...modal.querySelectorAll('#deleteWindowBody ol li')].map(x=>x.textContent),
                    footer: ${q('#deleteWindowFooter')}.getBoundingClientRect().bottom };
            })()`);
            assert.equal(view.cards, 3); assert.equal(view.paths, true);
            assert.equal(view.nodeCross, kind === 'node' ? 1 : 0); assert.equal(view.linkCross, kind === 'link' ? 1 : 0);
            assert.deepEqual(view.order, kind === 'node' ? [names[lang][4]] : lang === 'zh-CN' ? [names[lang][3]] : [names[lang][4], names[lang][3]]);
            assert.deepEqual(view.flags.sort(), ['🇫🇮', '🇯🇵', '🇱🇻']);
            assert.equal(view.theme, 'dark');
            assert.equal(view.background, 'rgb(17, 24, 39)');
            assert.equal(view.blocking, 'rgb(251, 191, 36)');
            assert.ok(view.legend.includes(copy.graphBlockingLink) && view.legend.includes(names[lang][4]));
            assert.equal(view.graphAboveLists, true);
            const selected = names[lang][kind === 'node' ? 2 : 3];
            assert.equal(view.lead, kind === 'link' && lang === 'zh-CN' ? copy.ready
                : copy.firstLink.replace('{target}', selected).replace('{link}', names[lang][4]));
            assert.ok(view.dialog[0] >= 0 && view.dialog[1] <= view.width && view.footer <= view.dialog[2]);
            geometry.push({ file, ...view });
            if (captures) {
                const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                writeFileSync(join(captures, `${file}.png`), Buffer.from(data, 'base64'), { flag: 'wx' });
                if (view.width === 390) {
                    await browser.evaluate(`(${q(graph)}.scrollIntoView({ block: 'end', behavior: 'instant' }), true)`);
                    await paint();
                    assert.equal(await browser.evaluate(`(() => {
                        const selected = ${q(`${graph} .rebuild-graph-node-cross`)};
                        const box = selected.getBoundingClientRect(), footer = ${q('#deleteWindowFooter')}.getBoundingClientRect();
                        return box.top >= ${q('#deleteWindowScroll')}.getBoundingClientRect().top && box.bottom <= footer.top;
                    })()`), true);
                    const scrolled = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                    writeFileSync(join(captures, `${file}-graph.png`), Buffer.from(scrolled.data, 'base64'), { flag: 'wx' });
                }
            }
        };
        const page = async (lang, map) => {
            visibleLocale = lang;
            await browser.navigate(`${origin}/panel/nodes?lang=${lang}${map ? '&map=modern' : ''}`);
            await browser.wait('!!window.C3DeleteWindow');
        };
        const chooseNode = async narrow => {
            await browser.click((narrow ? '.mobile-node-card ' : '#nodesTable ') + last);
            await browser.wait(`${modal}.open`);
        };
        const chooseLink = async (lang, id = head) => {
            const selected = `.nmc-pill[data-link="link-${id}"]`;
            await browser.wait(`!!${q(selected)}`); await browser.click(selected);
            await browser.wait(`(() => {
                const b = [...document.querySelectorAll('.nm-link-actions button')].find(e => e.textContent === ${wrap(t('network.map.linkActions.remove', lang))});
                if (b) b.id = 'fixture-remove'; return !!b;
            })()`);
            await browser.click('#fixture-remove');
            await browser.wait(`${modal}.open`);
        };
        const close = async () => {
            await browser.click('#deleteWindowClose'); await browser.wait(`!${modal}.open`); noWrite();
        };
        await browser.navigate(`${origin}/panel/nodes?lang=ru&frozen=1`);
        assert.equal(await browser.evaluate(`!${modal} && !window.C3DeleteWindow && !!document.querySelector('link[href="/css/network.min.css"]')`), true);
        assert.deepEqual(wire, []);
        await page('ru', false); await chooseNode(false); await screen('delete-ru', 'node', 'ru'); await close();
        await page('en', true); await chooseLink('en'); await screen('delete-en', 'link', 'en'); await close();
        assert.equal(geometry.at(-1).systemLight, true);
        await page('zh-CN', true); await chooseLink('zh-CN'); await screen('delete-zh-CN', 'link', 'zh-CN'); await close();
        await browser.send('browsingContext.setViewport', { context: browser.context, viewport: { width: 390, height: 820 }, devicePixelRatio: 1 });
        await page('zh-CN', false); await chooseNode(true); await screen('delete-zh-CN-narrow', 'node', 'zh-CN'); await close();
        availability = 'partial'; await chooseNode(true);
        await browser.wait(`${q('#deleteWindowStatus')}.textContent === ${wrap(getLocale('zh-CN').deleteWindow.truncated)}`);
        assert.equal(await browser.evaluate(`${q('#deleteWindowActions')}.childElementCount`), 0); await close();
        availability = 'unavailable'; await chooseNode(true);
        await browser.wait(`${q('#deleteWindowStatus')}.textContent === ${wrap(getLocale('zh-CN').deleteWindow.unavailable)}`);
        assert.equal(await browser.evaluate(`${q('#deleteWindowActions')}.childElementCount`), 0); await close();
        assert.equal(wire.length, 6);
        const passive = [...wire];
        availability = 'complete';
        const viewport = (width, height) => browser.send('browsingContext.setViewport', { context: browser.context,
            viewport: { width, height }, devicePixelRatio: 1 });
        const stock = q('#rebuildPreview'), apply = q('#rebuildPreviewApply'), again = '#rebuildPreviewFollowup';
        const standard = '[data-delete-action="standard"]';
        const retireNode = `#nodesTable [data-retire-node="${relay}"]`;
        const progress = q('#deleteWindowProgress'), status = q('#deleteWindowStatus');
        const en = getLocale('en').deleteWindow;
        const capture = async file => {
            await paint();
            const view = await browser.evaluate(`(() => {const d=${modal},r=d.getBoundingClientRect(),s=getComputedStyle(d);
                return {width:innerWidth,height:innerHeight,theme:s.colorScheme,background:s.backgroundColor,
                    dialog:[r.left,r.top,r.right,r.bottom], progress:${progress}.textContent};})()`);
            assert.ok(view.dialog[0] >= 0 && view.dialog[1] >= 0 && view.dialog[2] <= view.width && view.dialog[3] <= view.height);
            assert.equal(view.theme, 'dark');
            assert.equal(view.background, 'rgb(17, 24, 39)');
            geometry.push({ file, ...view });
            if (captures) {
                const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                writeFileSync(join(captures, `${file}.png`), Buffer.from(data, 'base64'), { flag: 'wx' });
            }
        };
        const expectStatus = async value => {
            try { await browser.wait(`${modal}.open && ${status}.textContent === ${wrap(value)}`); }
            catch (cause) {
                const observed = await browser.evaluate(`[${modal}.open, ${status}.textContent, ${stock}.open, ${q('#rebuildPreviewWarning')}.textContent]`);
                throw Error(`${cause.message}; observed ${wrap(observed)}; fixture errors ${wrap(errors)}`, { cause });
            }
        };
        const noAction = async () => assert.equal(await browser.evaluate(`${q('#deleteWindowActions')}.childElementCount`), 0);
        const stockClosed = () => browser.wait(`!${stock}.open`);
        const dismissStock = async () => { await browser.click('#rebuildPreviewCancel'); await stockClosed(); };
        const approve = () => browser.click('#rebuildPreviewApply');
        const open = async (variant, lang, id, node = false) => {
            mode = variant; removed.clear();
            const start = wire.length;
            // The four-card Chains lane can clip the last pill at 1440px.
            if (!node && three) await viewport(1720, 1000);
            await page(lang, !node);
            if (node) await browser.click(`#nodesTable [data-delete-rebuild-node="${id}"]`); else await chooseLink(lang, id);
            await browser.wait(`${modal}.open && !!${q(chain)}`);
            assert.deepEqual(wire.slice(start), [['GET', precheck(node ? 'node' : 'link', id)]]);
            return start;
        };
        const begin = async (selector = chain, refused = false) => {
            const before = wire.length;
            await browser.click(selector);
            await browser.wait(`${stock}.open && ${refused ? '' : '!'}${apply}.hidden`);
            assert.deepEqual(wire.slice(before), [['POST', preview]], 'Preview is not consent to DELETE');
        };
        const record = async (scenario, start, expectedClicks) => {
            const clicks = await browser.evaluate('window.fixtureClicks');
            assert.ok(clicks.every(([, trusted]) => trusted));
            if (expectedClicks) assert.deepEqual(clicks.map(([target]) => target), expectedClicks);
            scenarios.push({ scenario, wire: wire.slice(start), clicks });
        };

        three = true;
        for (const [selection, lang, width] of [[tail, 'en', 1440], [middleLink, 'zh-CN', 390]]) {
            const start = await open('acknowledged', lang, selection);
            await viewport(width, width === 390 ? 820 : 1000);
            const copy = getLocale(lang).deleteWindow;
            for (const [index, linkId] of [tail, middleLink, head].entries()) {
                const selector = index === 2 ? standard : chain;
                await browser.wait(`!!${q(selector)}`);
                assert.ok(await browser.evaluate(`${progress}.textContent.includes(${wrap(copy.chainCurrent.split('{')[0])})`));
                if (index === 1) {
                    assert.ok(await browser.evaluate(`${progress}.textContent.includes(${wrap(copy.chainRemoved)}) && ${progress}.textContent.includes(${wrap(copy.chainRemaining)})`));
                    await capture(`progress-${lang}-${width}`);
                }
                await begin(selector);
                await approve();
                await expectStatus(index === 2 ? copy.chainDone : copy.chainNext);
                assert.equal(removed.has(linkId), true);
                await stockClosed();
            }
            await noAction();
            assert.deepEqual(wire.slice(start), [['GET', precheck('link', selection)], ['POST', preview], ['DELETE', removeLink(tail)],
                ['GET', precheck('link', head)], ['POST', preview], ['DELETE', removeLink(middleLink)],
                ['GET', precheck('link', head)], ['POST', preview], ['DELETE', removeLink(head)]]);
            assert.deepEqual(await browser.evaluate('Object.keys(sessionStorage)'), []);
            await record(`three-links-${lang}`, start, ['chain', 'rebuildPreviewApply', 'chain', 'rebuildPreviewApply', 'standard', 'rebuildPreviewApply']);
        }
        await viewport(1440, 1000);
        for (const [variant, expected, followup] of [
            ['graph-change', en.chainChanged, true], ['preview-refused', en.chainRefused, false],
            ['delete-refused', en.chainRefused, false], ['journal-only', en.chainUnknown, false],
            ['session-change', en.chainSessionChanged, true], ['cancel', en.chainCancelled, false],
        ]) {
            const start = await open(variant, 'en', middleLink);
            if (variant === 'session-change') holdInventory = withResolversForTest();
            await begin(chain, variant === 'preview-refused');
            const write = !['preview-refused', 'cancel'].includes(variant);
            if (write) await approve();
            if (variant === 'preview-refused' || variant === 'delete-refused' || variant === 'journal-only') {
                await browser.wait(`${stock}.open && ${apply}.hidden`);
                if (variant === 'preview-refused') assert.match(await browser.evaluate(`${q('#rebuildPreviewWarning')}.textContent`), /MAIN/);
                if (variant === 'journal-only') assert.ok(journalReads.some(([, path]) => path === journal(operations.at(-1))));
                await dismissStock();
            } else if (variant === 'session-change') {
                await browser.wait(`${status}.textContent === ${wrap(en.loading)}`);
                await browser.evaluate(`(window._networkCsrfToken = ${wrap('B'.repeat(43))})`);
                holdInventory.resolve();
            } else if (variant === 'cancel') await dismissStock();
            await expectStatus(expected); await noAction();
            assert.deepEqual(wire.slice(start), [['GET', precheck('link', middleLink)], ['POST', preview],
                ...(write ? [['DELETE', removeLink(tail)]] : []), ...(followup ? [['GET', precheck('link', head)]] : [])]);
            await record(variant, start, write ? ['chain', 'rebuildPreviewApply'] : ['chain']);
        }

        const beforeMismatch = await open('preview-graph-change', 'en', middleLink);
        await begin(); await approve(); await expectStatus(en.chainNext);
        await browser.wait(`!!${q(chain)}`); await browser.click(chain);
        await expectStatus(en.chainChanged); await noAction(); await stockClosed();
        assert.deepEqual(wire.slice(beforeMismatch), [['GET', precheck('link', middleLink)], ['POST', preview],
            ['DELETE', removeLink(tail)], ['GET', precheck('link', head)], ['POST', preview]]);
        await record('changed-preview-graph-no-consent', beforeMismatch, ['chain', 'rebuildPreviewApply', 'chain']);

        const beforeMissing = await open('preview-graph-missing', 'en', middleLink);
        await begin(); await approve(); await expectStatus(en.chainPreviewMissing); await noAction();
        assert.deepEqual(wire.slice(beforeMissing), [['GET', precheck('link', middleLink)], ['POST', preview], ['DELETE', removeLink(tail)]]);
        assert.ok(await browser.evaluate(`${progress}.textContent.includes(${wrap(en.chainRemoved)})`));
        await record('missing-preview-graph-one-step', beforeMissing, ['chain', 'rebuildPreviewApply']);

        for (const variant of ['session-before-send', 'closed-before-send']) {
            const start = await open(variant, 'en', middleLink);
            const readsBefore = journalReads.length;
            await begin();
            await browser.evaluate(`(() => {
                const original = window.C3RebuildProgress;
                window.C3RebuildProgress = {...original, track(...args) {
                    window.fixturePending = sessionStorage.getItem('c3.rebuild.pendingDelete');
                    queueMicrotask(() => { ${variant === 'session-before-send'
                        ? `window._networkCsrfToken = ${wrap('B'.repeat(43))}` : `${modal}.close()`}; });
                    return original.track(...args);
                }};
            })()`);
            await approve();
            if (variant === 'session-before-send') { await expectStatus(en.chainSessionChanged); await noAction(); }
            else await browser.wait(`!${modal}.open`);
            await browser.wait(`!!window.fixturePending && !sessionStorage.getItem('c3.rebuild.pendingDelete')`);
            const cancelledId = await browser.evaluate('window.fixturePending');
            assert.match(cancelledId, uuid);
            assert.ok(!journalReads.slice(readsBefore).some(([, path]) => path === journal(cancelledId)));
            assert.deepEqual(wire.slice(start), [['GET', precheck('link', middleLink)], ['POST', preview]]);
            await record(variant, start, ['chain', 'rebuildPreviewApply']);
        }

        const beforeReload = await open('reload', 'en', middleLink);
        holdDelete = withResolversForTest();
        await begin(); await approve();
        await browser.wait(`!!sessionStorage.getItem('c3.rebuild.pendingDelete')`);
        // Wait for the original write at the server, not only the tab marker.
        for (let i = 0; !removed.has(tail) && i < 100; i++) await new Promise(r => setTimeout(r, 20));
        assert.ok(removed.has(tail));
        const pendingId = operations.at(-1);
        assert.deepEqual(await browser.evaluate('Object.entries(sessionStorage)'), [['c3.rebuild.pendingDelete', pendingId]]);
        const clicksBeforeReload = await browser.evaluate('window.fixtureClicks');
        assert.deepEqual(clicksBeforeReload, [['chain', true], ['rebuildPreviewApply', true]]);
        const pagesBeforeReload = pages;
        if (process.env.C3_DELETE_X11 === '1') execFileSync('/usr/bin/xdotool', ['key', '--clearmodifiers', 'F5']);
        else await browser.send('browsingContext.reload', { context: browser.context, wait: 'complete' });
        await browser.wait(`${stock}?.open && !${q('#rebuildPreviewLookup')}.hidden && !${modal}.open`);
        assert.equal(pages, pagesBeforeReload + 1);
        holdDelete.resolve(); holdDelete = undefined;
        await browser.click('#rebuildPreviewLookup');
        await browser.wait(`!sessionStorage.getItem('c3.rebuild.pendingDelete')`);
        await dismissStock();
        assert.deepEqual(terminalReads, [['GET', `/api/cascade/rebuild/operations/${pendingId}/delete`]]);
        assert.equal(await browser.evaluate(`${modal}.open`), false);
        assert.deepEqual(wire.slice(beforeReload), [['GET', precheck('link', middleLink)], ['POST', preview], ['DELETE', removeLink(tail)]]);
        scenarios.push({ scenario: process.env.C3_DELETE_X11 === '1' ? 'native-F5' : 'BiDi-reload', pendingId,
            wire: wire.slice(beforeReload), clicks: clicksBeforeReload });

        three = false;
        await viewport(1440, 1000);
        const beforeNode = await open('acknowledged', 'ru', bridge, true);
        await begin(); await approve(); await expectStatus(getLocale('ru').deleteWindow.chainNodeDone); await noAction();
        await capture('progress-ru-1440');
        assert.deepEqual(wire.slice(beforeNode), [['GET', precheck('node', bridge)], ['POST', preview], ['DELETE', removeLink(tail)],
            ['GET', precheck('node', bridge)]]);
        await record('node-finish-no-bare-delete', beforeNode, ['chain', 'rebuildPreviewApply']);

        const beforeLegacy = await open('legacy-exit', 'zh-CN', head);
        assert.equal(await browser.evaluate(`${progress}.textContent`), '');
        await begin(); await approve();
        await browser.wait(`${stock}.open && ${apply}.hidden && ${q(again)}.hidden && ${q('#rebuildPreviewDetails')}.textContent === ${wrap(t('deleteWindow.absent', 'zh-CN'))}`);
        await dismissStock();
        assert.equal(await browser.evaluate(`${modal}.open`), false);
        assert.deepEqual(wire.slice(beforeLegacy), [['GET', precheck('link', head)], ['POST', preview], ['DELETE', removeLink(head)]]);
        await record('exit-refusal-legacy-single-step', beforeLegacy, ['chain', 'rebuildPreviewApply']);

        const beforeLegacyMismatch = await open('legacy-exit-graph-change', 'en', head);
        assert.equal(await browser.evaluate(`${progress}.textContent`), '');
        await browser.click(chain); await expectStatus(en.chainChanged); await noAction(); await stockClosed();
        assert.deepEqual(wire.slice(beforeLegacyMismatch), [['GET', precheck('link', head)], ['POST', preview]]);
        await record('exit-refusal-preview-graph-mismatch', beforeLegacyMismatch, ['chain']);

        mode = 'retirement-refused';
        const beforeRetire = wire.length;
        const retire = q('#relay-retire-dialog'), retireAction = '[data-delete-action="retire"]';
        await page('ru', false);
        await browser.click(retireNode);
        await browser.wait(`${modal}.open && !!${q(retireAction)}`);
        await browser.click(retireAction);
        await browser.wait(`${retire}.open && ${q('[data-retire-status]')}.textContent === ${wrap(t('nodes.retireRelay.neighborUnavailable', 'ru'))}`);
        assert.equal(await browser.evaluate(`!${modal}.open && ${q('[data-retire-confirm]')}.hidden`), true);
        const retirementWire = [['GET', precheck('node', relay)], ['POST', retirePreview]];
        assert.deepEqual(wire.slice(beforeRetire), retirementWire);
        await browser.click('[data-retire-close]');
        await browser.wait(`!${retire}.open`);
        await paint();
        assert.equal(await browser.evaluate(`${modal}.open`), false);
        assert.deepEqual(wire.slice(beforeRetire), retirementWire);
        await browser.click(retireNode);
        await browser.wait(`${modal}.open && ${q('#deleteWindowTarget')}.textContent === ${wrap(`${names.ru[1]} — обновлено`)}`);
        assert.deepEqual(wire.slice(beforeRetire), [...retirementWire, ['GET', precheck('node', relay)]]);

        mode = 'retirement-confirmed';
        const beforeRetireConfirm = wire.length;
        await page('ru', false);
        const pagesBeforeRetire = pages;
        await browser.click(retireNode);
        await browser.wait(`${modal}.open && !!${q(retireAction)}`);
        await browser.click(retireAction);
        await browser.wait(`${retire}.open && !${q('[data-retire-confirm]')}.hidden`);
        await browser.click('[data-retire-confirm]');
        await browser.wait(`${retire}.open && ${q('[data-retire-status]')}.textContent === ${wrap(t('deleteWindow.absent', 'ru'))}`);
        assert.equal(pages, pagesBeforeRetire, 'the removed node is reported before the existing reload');
        assert.equal(await browser.evaluate(`${q(again)}.hidden && ${q('[data-retire-confirm]')}.hidden`), true);
        await browser.click('[data-retire-close]');
        await browser.wait(`!${q(retireNode)} && !!window.C3DeleteWindow && !${modal}.open`);
        assert.equal(pages, pagesBeforeRetire + 1);
        assert.deepEqual(wire.slice(beforeRetireConfirm), [...retirementWire, ['POST', retireConfirm]]);
        assert.deepEqual(errors, []); assert.equal(assets.size, published.size);
        const external = browser.events.filter(e => e.method === 'network.beforeRequestSent')
            .map(e => e.params.request.url).filter(url => /^https?:/.test(url) && !url.startsWith(origin + '/'));
        assert.deepEqual(external, []);
        if (captures) writeFileSync(join(captures, 'browser-wire.json'), JSON.stringify({ passive, wire, operations, journalReads, terminalReads, scenarios, geometry }, null, 2) + '\n');
    } finally {
        holdDelete?.resolve(); holdInventory?.resolve();
        if (browser.child?.exitCode === null && browser.socket?.readyState === 1) {
            await browser.send('browser.close').catch(() => {});
            if (browser.child.exitCode === null) await once(browser.child, 'exit', { signal: AbortSignal.timeout(5000) }).catch(() => {});
        }
        exit = await browser.close();
        if (captures) writeFileSync(join(captures, 'firefox.log'), browser.log || '', { flag: 'wx' });
        await new Promise(done => server.close(done)); rmSync(scratch, { recursive: true, force: true });
    }
    assert.ok(exit.pid && exit.exitCode === 0 && exit.signalCode === null && exit.profileRemoved, wrap(exit));
});