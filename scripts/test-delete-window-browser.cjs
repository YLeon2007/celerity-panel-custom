'use strict';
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
const [portal, relay, bridge, head, tail] = [...'12345'].map(d => d.repeat(24));
const token = 'A'.repeat(43);
const wrap = JSON.stringify;
const q = sel => `document.querySelector(${wrap(sel)})`;
const graph = '#deleteWindowGraph';
const modal = q('#deleteWindow');
const chain = '[data-delete-action="chain"]';
const preview = '/api/cascade/rebuild/preview';
const previewId = id => (id === tail ? 'a' : 'b').repeat(128);
const precheck = (kind, id) => `/panel/delete-precheck/${kind}/${id}`;
const removeLink = id => `/api/cascade/links/${id}`;
const retirePreview = `/panel/rebuild/relays/${relay}/retire/preview`;
const retireConfirm = `/panel/rebuild/relays/${relay}/retire/confirm`;
const journal = id => `/api/cascade/rebuild/operations/${id}/journal`;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const digest = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 16);
const published = new Set(['/js/network/dist/index.js', '/js/network/dist/preview-graph.js', '/js/delete-window.js', '/js/rebuild-preview.js', '/js/rebuild-relay-retire.js']);
const names = {
    ru: ['Основной вход', 'Транзитный релей', 'Северный выход', 'Вход → релей', 'Релей → выход'],
    en: ['Primary ingress', 'Transit relay', 'North exit', 'Ingress to relay', 'Relay to exit'],
    'zh-CN': ['主入口', '华东区域中继节点', '国际网络出口', '入口到中继', '中继到出口'],
};
const freshHead = `${names.en[3]} (rechecked)`;
function data(lang) {
    const [first, middle, last, from, to] = names[lang];
    const nodes = [[portal, first, 'portal'], [relay, middle, 'relay'], [bridge, last, 'bridge']].map(([_id, name, cascadeRole]) =>
        ({ _id, name, type: 'xray', cascadeRole, active: true, groups: [] }));
    const links = [{ id: head, source: portal, target: relay, label: from }, { id: tail, source: relay, target: bridge, label: to }];
    const topology = { positions: {}, nodes: nodes.map(node => ({ data: { ...node, id: node._id, label: node.name, status: 'online' } })),
        edges: links.map(link => ({ data: { ...link, id: `link-${link.id}`, linkId: link.id, name: link.label, mode: 'forward', status: 'deployed' } })) };
    return { nodes, links, topology };
}
function inventory(lang, kind, id, partial = false, removed = new Set()) {
    const { nodes, links } = data(lang);
    const node = kind === 'node';
    const remaining = links.filter(row => !removed.has(row.id)).map(row =>
        lang === 'en' && removed.has(tail) && row.id === head ? { ...row, label: freshHead } : row);
    const protectedExit = lang === 'zh-CN' && !node;
    const steps = node ? remaining.filter(row => [row.source, row.target].includes(id)).map(row => row.id).reverse()
        : remaining.length > 1 ? protectedExit ? [head] : [tail, head] : [];
    if (!node && removed.has(id)) return { version: 1, target: { kind, id, label: id, presence: 'absent' },
        coverage: 'partial', dependencies: [], blockers: ['target-absent'], hosts: [], links: [],
        chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
        actions: { standard: false, unreachable: false, retire: false, chain: false } };
    const label = node ? nodes.find(row => row._id === id).name : remaining.find(row => row.id === id).label;
    return { version: 1, target: { kind, id, label, presence: 'present' }, coverage: partial ? 'partial' : 'complete',
        dependencies: node ? remaining.filter(row => [row.source, row.target].includes(id))
            .map(row => ({ kind: 'incident-link', id: row.id, label: row.label })) : [],
        blockers: [...(node ? ['bare-delete-dependencies'] : []), ...(partial ? ['inventory-incomplete'] : []),
            ...(protectedExit ? ['exit-in-use'] : [])],
        ...(protectedExit && { exitRefusals: [{ linkId: tail, portalNames: [nodes[0].name] }] }),
        hosts: nodes.filter(row => !removed.size || row._id === id || remaining.some(link => [link.source, link.target].includes(row._id)))
            .map((row, i) => ({ id: row._id, label: row.name, role: row.cascadeRole, flag: ['🇱🇻', '🇫🇮', '🇯🇵'][i],
                disposition: 'not-verified' })), links: remaining,
        chain: partial ? { state: 'ambiguous', steps: [] } : steps.length ? { state: 'ordered', steps } : { state: 'none', steps: [] },
        clientImpact: node ? { kind: 'assignments', assigned: 2 } : { kind: 'unknown' },
        actions: { standard: !node && !partial, unreachable: !node && !partial, retire: false, chain: !partial && !!steps.length } };
}

test('Firefox: delete precheck in three languages, narrow viewport, and wire-level no-write guarantee', { timeout: 110_000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'delete-window-'));
    const captures = process.env.C3_DELETE_SCREENSHOTS;
    const browser = new Firefox();
    const wire = [], errors = [], geometry = [], assets = new Set(), operations = [], journalReads = [];
    const previewOperations = new Set();
    const removed = new Set();
    let visibleLocale = 'ru', availability = 'complete', mode = 'passive', exit, retirementReads = 0, retired = false, pages = 0;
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
                const linkId = removed.has(tail) ? head : tail;
                assert.deepEqual(JSON.parse(raw), { linkId, remove: true });
                if (mode === 'preview-refused') {
                    const code = 'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED';
                    return send({ allowed: false, removal: true, removalRefusal: { code, nodeId: relay } });
                }
                return send({ allowed: true, removal: true, previewId: previewId(linkId), nodes: [{ nodeId: relay, role: 'relay',
                    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }] });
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
            if (req.method === 'DELETE' && pathname === removeLink(tail)) {
                let raw = '';
                for await (const chunk of req) raw += chunk;
                assert.notEqual(mode, 'passive');
                assert.equal(req.headers['x-csrf-token'], token);
                const operationId = req.headers['x-rebuild-operation-id'];
                assert.match(operationId, uuid);
                assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                assert.equal(previewOperations.has(operationId), false);
                assert.deepEqual(JSON.parse(raw), { expectedPreview: previewId(tail) });
                assert.equal(removed.has(tail), false);
                operations.push(operationId);
                removed.add(tail);
                // Both replies remove the row. Only the original bound reply
                // may offer the read-only check; journal recovery cannot.
                return send({ allowed: true, removal: true, executionMode: 'rebuild', kind: 'delete',
                    operationId, deleted: tail, deleteOutcome: 'applied', previewId: mode === 'acknowledged' ? previewId(tail) : previewId(head) });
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
                if (mode === 'journal-only' && removed.has(tail) && id === head) {
                    return send({ ...inventory(visibleLocale, 'link', head, false, removed), blockers: ['operation-unknown'],
                        actions: { standard: false, unreachable: false, retire: false, chain: false },
                        operation: { id: operations.at(-1), status: 'journal' } });
                }
                return send(inventory(visibleLocale, kind, id, availability === 'partial', removed));
            }
            if (pathname === '/panel/nodes') {
                pages++;
                const lang = searchParams.get('lang'), map = searchParams.has('map'), rebuild = !searchParams.has('frozen');
                const { nodes, links } = data(lang);
                const html = await ejs.renderFile(join(root, 'views/nodes.ejs'), { lang, t: key => t(key, lang), locales: getLocale(lang),
                    useModernMap: map, nodesMapQuery: map ? 'modern' : '', c3Rebuild: rebuild, c3RemoveUnreachable: rebuild, csrfToken: token,
                    nodes: nodes.filter(n => !retired || n._id !== relay), groups: [], linksCount: links.length,
                    ipProtocolCount: {}, loadBalancingEnabled: false });
                const layout = await ejs.renderFile(join(root, 'views/layout.ejs'), { lang, title: '', page: 'nodes', t: key => key,
                    content: '', classicNodesCss: !map });
                const styles = layout.match(/<link rel="stylesheet" href="\/css\/[^">]+">/g) || [];
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><html lang="${lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${styles.join('')}${html}`, 200, 'text/html; charset=utf-8');
            }
            if (pathname === '/api/cascade/topology') {
                const topology = data(visibleLocale).topology;
                return send({ ...topology, edges: topology.edges.filter(({ data }) => !removed.has(data.linkId)) });
            }
            if (pathname === '/api/cascade/links') return send({ links: [], topologyRevision: 1 });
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
        await once(server, 'listening'); await browser.start(scratch);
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
                return { width: innerWidth, dialog: [rect.left,rect.right,rect.bottom], cards: graph.querySelectorAll('.nmg-card').length,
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
        await browser.send('browsingContext.setViewport', { context: browser.context, viewport: { width: 1100, height: 840 }, devicePixelRatio: 1 });
        const beforeStock = [['GET', precheck('link', tail)], ['POST', preview]];
        const stock = q('#rebuildPreview'), apply = q('#rebuildPreviewApply'), again = '#rebuildPreviewFollowup';
        const { chainPreview, standardLink, reasons } = getLocale('en').deleteWindow;
        assert.ok(chainPreview?.includes('{link}') && standardLink && reasons['operation-unknown']);
        const stockResult = async lang => {
            await browser.wait(`${stock}.open && ${apply}.hidden && ${q('#rebuildPreviewWarning')}.textContent === ${wrap(t('network.map.rebuild.removed', lang))}`);
            assert.equal(await browser.evaluate(`${q('#rebuildPreviewTitle')}.textContent`), t('network.map.rebuild.removeResultTitle', lang));
            assert.equal(await browser.evaluate(`getComputedStyle(${q('#rebuildPreviewWarning')}).backgroundColor`),
                mode === 'acknowledged' ? 'rgb(20, 83, 45)' : 'rgb(127, 29, 29)');
        };
        const chainFor = label => browser.wait(`${modal}.open && ${q(chain)}?.textContent === ${wrap(chainPreview.replace('{link}', label))}`);
        mode = 'preview-refused';
        await page('en', true); await chooseLink('en', tail);
        await chainFor(names.en[4]); await browser.click(chain);
        await browser.wait(`${stock}.open && ${apply}.hidden`);
        const warning = await browser.evaluate(`${q('#rebuildPreviewWarning')}.textContent`);
        assert.match(warning, /MAIN/);
        assert.deepEqual(wire.slice(passive.length), beforeStock);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`${modal}.open && ${q('#deleteWindowStatus')}.textContent === ${wrap(warning)}`);
        assert.equal(await browser.evaluate(`${q('#deleteWindowActions')}.childElementCount`), 0);
        const refusedWire = [...beforeStock, ['GET', precheck('link', tail)]];
        assert.deepEqual(wire.slice(passive.length), refusedWire);
        await browser.click('#deleteWindowClose');
        const beforeSuccess = wire.length;
        const stocks = (kind, id) => [['GET', precheck(kind, id)], ['POST', preview], ['DELETE', removeLink(tail)]];
        const openFirst = async (start, lang, kind, id, select) => {
            await page(lang, kind === 'link');
            if (select) await browser.click(select); else await chooseLink(lang, id);
            const label = getLocale(lang).deleteWindow.chainPreview.replace('{link}', names[lang][4]);
            await browser.wait(`${modal}.open && ${q(chain)}?.textContent === ${wrap(label)}`);
            const expected = stocks(kind, id);
            assert.deepEqual(wire.slice(start), expected.slice(0, 1));
            await browser.click(chain);
            await browser.wait(`${stock}.open && !${apply}.hidden && !${apply}.disabled`);
            assert.deepEqual(wire.slice(start), expected.slice(0, 2));
            await browser.click('#rebuildPreviewApply');
            await stockResult(lang);
            assert.equal(await browser.evaluate(`${modal}.open`), false, 'stock owns the original result dialog');
            assert.deepEqual(wire.slice(start), expected);
        };
        const captureAgain = async lang => {
            const label = t('deleteWindow.checkAgain', lang);
            assert.equal(await browser.evaluate(`!${q(again)}.hidden && ${q(again)}.textContent === ${wrap(label)}`), true);
            await paint();
            if (captures) {
                const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                writeFileSync(join(captures, `check-again-${lang}.png`), Buffer.from(data, 'base64'), { flag: 'wx' });
            }
        };
        mode = 'acknowledged';
        await openFirst(beforeSuccess, 'en', 'link', head);
        await captureAgain('en');
        await browser.click(again);
        const standard = '[data-delete-action="standard"]';
        await browser.wait(`${modal}.open && ${q(standard)}?.textContent === ${wrap(standardLink)}`);
        assert.ok(await browser.evaluate(`${q('#deleteWindowTarget')}.textContent === ${wrap(freshHead)}`));
        assert.equal(await browser.evaluate(`!${q(chain)}`), true);
        const firstWire = stocks('link', head);
        const afterRecheck = [...firstWire, ['GET', precheck('link', head)]];
        assert.deepEqual(wire.slice(beforeSuccess), afterRecheck);
        await browser.click(standard);
        await browser.wait(`${stock}.open && !${apply}.hidden`);
        assert.deepEqual(wire.slice(beforeSuccess), [...afterRecheck, ['POST', preview]]);
        await browser.click('#rebuildPreviewCancel'); // never confirms the second DELETE
        await browser.wait(`!${stock}.open && !${modal}.open`);

        removed.clear();
        const beforeAbsent = wire.length;
        await openFirst(beforeAbsent, 'en', 'link', tail);
        assert.equal(await browser.evaluate(`${q(again)}.hidden && ${q('#rebuildPreviewDetails')}.textContent === ${wrap(t('deleteWindow.absent', 'en'))}`), true);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`!${stock}.open && !${modal}.open`);
        assert.deepEqual(wire.slice(beforeAbsent), stocks('link', tail));

        mode = 'journal-only'; removed.clear();
        const negative = wire.length;
        await openFirst(negative, 'en', 'link', head);
        assert.equal(await browser.evaluate(`${q(again)}.hidden`), true);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`!${stock}.open`);
        assert.equal(await browser.evaluate(`${modal}.open`), false);
        assert.deepEqual(wire.slice(negative), firstWire);
        const operationId = operations.at(-1);
        assert.ok(journalReads.some(([method, path]) => method === 'GET' && path === journal(operationId)), 'stock recovered its displayed result from this journal');
        await page('en', true); await chooseLink('en');
        await browser.wait(`${q('#deleteWindowStatus')}.textContent === ${wrap(reasons['operation-unknown'])}`);
        const statusLink = q('#deleteWindowBody a');
        assert.equal(await browser.evaluate(`${statusLink}.getAttribute('href')`), journal(operationId));
        assert.ok(await browser.evaluate(`${statusLink}.textContent.includes(${wrap(operationId)})`));
        assert.equal(await browser.evaluate(`${q('#deleteWindowActions')}.childElementCount`), 0);
        const beforeLookup = journalReads.length;
        assert.equal(await browser.evaluate(`fetch(${statusLink}.href).then(r => r.json()).then(row => row.operationId)`), operationId);
        assert.deepEqual(journalReads.slice(beforeLookup), [['GET', journal(operationId)]]);
        assert.deepEqual(wire.slice(negative), [...firstWire, ['GET', precheck('link', head)]]);
        assert.equal(operations.length, 3);
        assert.equal(new Set(operations).size, operations.length);

        const retireNode = `#nodesTable [data-retire-node="${relay}"]`;
        for (const [lang, id, selector] of [['ru', bridge, `#nodesTable ${last}`], ['zh-CN', relay, retireNode]]) {
            mode = 'acknowledged'; removed.clear();
            const start = wire.length;
            await openFirst(start, lang, 'node', id, selector);
            await captureAgain(lang);
            if (lang === 'ru') {
                await browser.click('#rebuildPreviewCancel');
                await browser.wait(`!${stock}.open && ${q(again)}.hidden`);
                await paint();
                assert.equal(await browser.evaluate(`${modal}.open`), false);
                assert.deepEqual(wire.slice(start), stocks('node', id));
            } else {
                await browser.click(again);
                await browser.wait(`${modal}.open && ${q(chain)}?.textContent.includes(${wrap(names[lang][3])})`);
                assert.deepEqual(wire.slice(start), [...stocks('node', id), ['GET', precheck('node', id)]]);
            }
        }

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
        if (captures) writeFileSync(join(captures, 'browser-wire.json'), JSON.stringify({ passive, wire, operations, journalReads, geometry }, null, 2) + '\n');
    } finally {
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