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
const csrf = 'A'.repeat(43), token = 'f'.repeat(64), ordinaryToken = 'a'.repeat(128);
const marker = '<img data-fixture-injected src="/unexpected">';
const reachableName = 'Portal $& <b data-fixture-injected>Y</b>';
const base = `/api/cascade/rebuild/links/${linkId}/remove-unreachable`;
const nodePage = `/panel/nodes/${source}`;
const normalPreview = '/api/cascade/rebuild/preview', normalDelete = `/api/cascade/links/${linkId}`;
const nodeDeploy = '/api/cascade/topology/deploy';
const incident = id => `/panel/nodes/${id}/incident-links`;
const precheckLink = `/panel/delete-precheck/link/${linkId}`;
const precheckNode = `/panel/delete-precheck/node/${source}`;
const sourceNode = { _id: source, name: 'Portal', type: 'xray', cascadeRole: 'portal', active: true, groups: [] };
const targetNode = { ...sourceNode, _id: target, name: 'Relay', cascadeRole: 'relay' };
const graph = {
    nodes: [sourceNode, targetNode].map(n => ({ data: { ...n, id: n._id, label: n.name, status: 'online' } })),
    edges: [{ data: { id: `link-${linkId}`, linkId, source, target, mode: 'forward', status: 'deployed' } }],
};
const modal = 'document.getElementById("rebuildPreview")';
const advisory = 'document.getElementById("deleteWindow")';
const choice = action => `[data-delete-action="${action}"]`;
const apply = '#rebuildPreviewApply', close = '#rebuildPreviewCancel';
const followup = '#rebuildPreviewFollowup';
const visibleDialog = `${modal}.open`;
const warning = 'document.getElementById("rebuildPreviewWarning").textContent';
const details = 'document.getElementById("rebuildPreviewDetails").textContent';
const card = `#nodesTable [data-remove-unreachable-node="${source}"]`;
const cardLink = `${card} [data-remove-unreachable-link]`;
const nodeDelete = `#nodesTable [data-delete-rebuild-node="${source}"]`;
const mapLink = '.nm-insp [data-remove-unreachable-link]';
const mapEdge = `.nmc-pill[data-link="link-${linkId}"]`;
const mapEdgeTitle = `${sourceNode.name} → ${targetNode.name}`;
const mapInspectorTitle = `.nm-insp.open .nm-insp-head:has(.nm-avatar.edge) .nm-insp-title h3[title="${mapEdgeTitle}"]`;
const previewBody = (mode, applyNodeId = source) => ({ linkId, mode, ...(mode === 'ordinary' ? {} : { token }),
    skipped: mode === 'ordinary' ? [] : mode === 'one-side' ? [applyNodeId === source ? target : source] : [
        { nodeId: target, side: 'target', name: marker }, { nodeId: source, side: 'source', name: 'Portal' },
    ],
    ...(mode === 'one-side' && { skippedEndpoints: [{ nodeId: applyNodeId === source ? target : source, name: marker }],
        applyNodeId, applyNodeName: reachableName }),
    changes: [],
    dependencies: [],
});
const ordinaryReport = previewId => ({ allowed: true, previewId,
    nodes: [source, target].map(nodeId => ({ nodeId, profiles: [{ profile: 'main', change: 'replace',
        protectedChanged: false, sections: ['routing'] }] })) });

test('rendered node cards and shipped map share one unreachable-link workflow', { timeout: 150000 }, async tcase => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.TMPDIR);
    const scratch = mkdtempSync(path.join(process.env.TMPDIR, 'unreachable-browser-'));
    const browser = new Firefox();
    const requests = [], errors = [];
    const readbacks = [];
    let scenario, present, reads, pageReads, holdRead, waiting, reply, nodePresent, releaseConfirm, applied;
    const nodeReads = [], linkReads = [], prechecks = [];
    const reset = (mode, response) => {
        scenario = mode; present = true; reads = 0; pageReads = 0; holdRead = false; waiting = releaseConfirm = null; reply = response;
        nodePresent = true; applied = false;
        requests.length = errors.length = nodeReads.length = readbacks.length = linkReads.length = prechecks.length = 0;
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
            if (req.method === 'GET' && route === `${nodePage}/setup-identity`) {
                return send({ code: 'SETUP_IDENTITY_UNAVAILABLE', error: 'The Auto Setup identity could not be verified.' }, 503);
            }
            if (req.method === 'GET' && route.startsWith('/api/cascade/rebuild/operations/')) return send({}, 404);
            if (req.method === 'GET' && route === '/favicon.ico') return send('', 404, 'text/plain');
            if (req.method === 'GET' && [precheckLink, precheckNode].includes(route)) {
                assert.equal(req.headers.accept, 'application/json');
                const isLink = route === precheckLink;
                const status = reply?.failFreshPrecheck && prechecks.length === 1 ? 503 : 200;
                prechecks.push(['GET', route, status]);
                if (status === 503) return send({ error: { code: 'precheck-unavailable' } }, status);
                // These controls model an actionable precheck, not authority. The writer can
                // still refuse a dependency, and the stale-card control deliberately reoffers it.
                return send({ version: 1, target: { kind: isLink ? 'link' : 'node', id: isLink ? linkId : source,
                    label: isLink ? `Stored link${prechecks.length > 1 ? ' (fresh read)' : ''}` : sourceNode.name, presence: 'present' },
                    coverage: 'complete', dependencies: [], blockers: [], hosts: [], links: [],
                    chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
                    actions: { standard: true, unreachable: isLink, retire: false, chain: false } });
            }
            if (req.method === 'GET' && route === normalDelete) {
                const status = present ? 200 : 404;
                linkReads.push(status);
                return present ? send({ _id: linkId, status: 'deployed' })
                    : send({ error: { code: 'CASCADE_LINK_NOT_FOUND' } }, status);
            }
            if (route === '/api/cascade/topology' && req.method === 'GET') {
                reads++;
                if (applied) readbacks.push(route);
                return send({ ...graph, edges: present && !reply?.inactive ? graph.edges : [] });
            }
            if ([incident(source), incident(target)].includes(route) && req.method === 'GET') {
                reads++;
                if (applied) readbacks.push(route);
                if (holdRead) await new Promise(resolve => { waiting = resolve; });
                const links = present || reply?.staleIncident ? [{ id: linkId, source, target, name: 'Stored inactive link', active: false }] : [];
                if (reply?.reference && present) links.push({ id: '4'.repeat(24), source: target, target: '5'.repeat(24),
                    name: 'Stored listener reference', active: true });
                return send({ nodeId: route.split('/')[3], links, truncated: false });
            }
            if (route === `/api/nodes/${source}/status` && req.method === 'GET') {
                nodeReads.push(route);
                if (reply?.holdNodeRead) await new Promise(resolve => { waiting = resolve; });
                return nodePresent ? send({ status: 'online' }) : send({ error: 'Node not found' }, 404);
            }
            if (req.method === 'GET' && /^\/(js|css|img)\//.test(route)) {
                try {
                    return send(readFileSync(path.join(root, 'public', route)), 200,
                        route.endsWith('.js') ? 'text/javascript' : route.endsWith('.css') ? 'text/css' : 'image/svg+xml');
                } catch (_) { return send('', 404, 'text/plain'); }
            }
            if (route === `/api/nodes/${source}` && req.method === 'DELETE') {
                requests.push(['DELETE', route]);
                // Keep the loss-injection seam aligned with the real session route.
                if (reply?.nodeHandback) {
                    assert.equal(req.headers['x-csrf-token'], csrf);
                    assert.match(req.headers.origin, /^http:\/\/127\.0\.0\.1:/);
                    nodePresent = false;
                    return send({ success: true, warning: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', retryAllowed: false, message: marker });
                }
                if (reply?.nodeUnknown) {
                    if (reply.committedWithoutReply) nodePresent = false;
                    return send({ code: 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN', retryAllowed: false }, 409);
                }
                if (reply?.nodeDeleted) return send({ success: true });
                return send({ code: 'REBUILD_NODE_DEPENDENCIES_IN_USE', error: marker, dependencies: [
                    { kind: 'incident-link', id: linkId }, { kind: 'account-desired-exit', id: target },
                    { kind: marker, id: marker },
                ] }, 409);
            }
            assert.equal(req.headers['x-csrf-token'], csrf);
            assert.match(req.headers.origin, /^http:\/\/127\.0\.0\.1:/);
            const parts = [];
            for await (const part of req) parts.push(part);
            const body = JSON.parse(Buffer.concat(parts).toString());
            requests.push([req.method, route, body]);
            if (route === `${base}/preview`) {
                if (reply?.unreadablePreview) return send(marker, 502, 'text/html');
                return reply?.preview ? send(reply.preview.data, reply.preview.status) : send(previewBody(scenario, reply?.applyNodeId));
            }
            if (route === `${base}/confirm`) {
                if (reply?.holdConfirm) await new Promise(resolve => { releaseConfirm = resolve; });
                if (reply?.drop) {
                    // Lose the result after response headers, not before the
                    // browser's HTTP stack knows the request got a response.
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                    return res.write('{', () => res.destroy());
                }
                if (reply?.confirm) return send(reply.confirm.data, reply.confirm.status);
                present = false;
                return send({ outcome: 'panel-only', deleted: linkId,
                    ...(scenario === 'one-side' && { applyNodeId: reply?.applyNodeId ?? source }) });
            }
            if (route === normalPreview && Object.hasOwn(body, 'nodeId')) {
                if (reply?.nodePreview) return send(reply.nodePreview.data, reply.nodePreview.status);
                const report = ordinaryReport(ordinaryToken);
                if (!reply?.component) report.nodes = report.nodes.filter(n => n.nodeId === body.nodeId);
                return send(report);
            }
            if (route === nodeDeploy) {
                assert.equal(req.method, 'POST');
                assert.equal(present, false);
                if (reply?.dropDeploy) {
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                    return res.write('{', () => res.destroy());
                }
                if (reply?.nodeDeploy) return send(reply.nodeDeploy.data, reply.nodeDeploy.status);
                applied = true;
                return send({ executionMode: 'rebuild', status: 'succeeded', allowed: true, previewId: ordinaryToken,
                    operationId: req.headers['x-rebuild-operation-id'],
                    nodes: ordinaryReport(ordinaryToken).nodes.filter(n => n.nodeId === body.nodeId) });
            }
            if (route === normalPreview) return send({ allowed: true, removal: body.remove === true, previewId: ordinaryToken,
                nodes: [source, target].map(nodeId => ({ nodeId, profiles: ['main', 'bridge'].map(profile => ({
                    profile, change: 'replace', protectedChanged: false, sections: ['routing'],
                })) })) });
            if (route === normalDelete && req.method === 'DELETE') {
                const operationId = req.headers['x-rebuild-operation-id'];
                assert.match(operationId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
                assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                assert.deepEqual(body, { expectedPreview: ordinaryToken });
                if (reply?.ordinaryError) {
                    if (!reply.preDispatch) return send(reply.ordinaryError, 409);
                    return send({ ...reply.ordinaryError, operationId, kind: 'delete', deleteOutcome: 'not-dispatched' }, 409);
                }
                if (reply?.ordinaryHang) {
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                    return res.write('{');
                }
                present = false;
                return send({ executionMode: 'rebuild', allowed: true, previewId: ordinaryToken, deleted: linkId,
                    operationId, kind: 'delete', deleteOutcome: 'applied' });
            }
            throw Error(`unexpected route: ${req.method} ${route}`);
        } catch (err) { errors.push(err.message); send({}, 500); }
    });
    server.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        await browser.start(scratch);
        let pageLang = 'en';
        const open = async ({ map = false, lang = 'en', classic = false, enabled = true, edit = false } = {}) => {
            pageLang = lang;
            // Each scenario simulates a new operator tab. Within a scenario
            // retain the real pending ID, including on stale-card reentry.
            await browser.evaluate(`location.origin === 'http://127.0.0.1:${server.address().port}' && (sessionStorage.clear(), true)`);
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
        const openMapEdge = async ({ expectUnreachable = true } = {}) => {
            await browser.wait(`!!document.querySelector(${JSON.stringify(mapEdge)})`);
            const point = await browser.evaluate(`new Promise((resolve, reject) => {
                const selector = ${JSON.stringify(mapEdge)};
                document.querySelector(selector)?.scrollIntoView({block:'center', behavior:'instant'});
                let frame, last, stable = 0;
                const deadline = setTimeout(() => {
                    cancelAnimationFrame(frame);
                    reject(Error('Map pill did not settle: ' + selector));
                }, 3000);
                const sample = () => {
                    const el = document.querySelector(selector);
                    const r = el?.getBoundingClientRect();
                    if (r?.width && r.height && el.style.left && el.style.top) {
                        const x = Math.round(r.x + r.width / 2), y = Math.round(r.y + r.height / 2);
                        const hit = el.contains(document.elementFromPoint(x, y));
                        const rect = [r.x, r.y, r.width, r.height].join(',');
                        stable = hit ? last?.el === el && last.rect === rect ? stable + 1 : 1 : 0;
                        last = { el, rect };
                        if (stable === 4) { clearTimeout(deadline); resolve({ x, y }); return; }
                    } else { stable = 0; last = null; }
                    frame = requestAnimationFrame(sample);
                };
                frame = requestAnimationFrame(sample);
            })`);
            await browser.pointer(point.x, point.y);
            await browser.wait(`!!document.querySelector(${JSON.stringify(mapInspectorTitle)}) &&
                !!document.querySelector(${JSON.stringify(`${mapEdge}.sel`)})`);
            if (expectUnreachable) {
                assert.equal(await browser.evaluate(`!!document.querySelector(${JSON.stringify(mapLink)})`), false,
                    'the inspector exposes unreachable removal through the deletion window');
                await markOrdinaryRemove();
            }
        };
        const postPreview = ['POST', `${base}/preview`, {}];
        const confirm = (body = { token }) => ['POST', `${base}/confirm`, body];
        const openAdvisory = async (trigger, action) => {
            await browser.click(trigger);
            await browser.wait(`${advisory}.open && !!document.querySelector(${JSON.stringify(choice(action))})`);
        };
        const handoff = async (trigger, action) => {
            await openAdvisory(trigger, action);
            await browser.click(choice(action));
        };
        const clickUnreachable = async map => {
            if (map) await markOrdinaryRemove();
            await handoff(map ? ordinaryRemove : cardLink, 'unreachable');
        };
        const waitForResult = text => browser.wait(`${visibleDialog} && ${warning}.includes(${JSON.stringify(text)})`);
        const followupVisible = `!!document.querySelector('${followup}:not([hidden])')`;
        const finish = async () => {
            await browser.click(close);
            await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
        };
        const oneSideWarning = `Сервер ${marker} недоступен. Связь будет удалена из панели. На доступном сервере ${reachableName} её настройки останутся до следующего применения конфигурации ${reachableName}.`;
        const oneSideDeleted = `Связь удалена только из панели. Ни один узел не изменён. На сервере ${reachableName} настройки связи останутся до следующего применения конфигурации ${reachableName}.`;

        const markOrdinaryRemove = async () => {
            await browser.wait(`(() => {
                const inspector = document.querySelector(${JSON.stringify(mapInspectorTitle)})?.closest('.nm-insp');
                if (!inspector) return false;
                const btn = Array.from(inspector.querySelectorAll('.nm-link-actions button'))
                    .find(b => b.textContent === ${JSON.stringify(t('network.map.linkActions.remove', pageLang))});
                if (!btn) return false;
                btn.id = 'fixture-ordinary-remove'; return true;
            })()`);
            return true;
        };
        const ordinaryRemove = '#fixture-ordinary-remove';

        reset('ordinary');
        await open({ map: true, enabled: false }); await openMapEdge({ expectUnreachable: false });
        assert.equal(await browser.evaluate(`!!document.querySelector(${JSON.stringify(mapLink)})`), false);
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node], [data-delete-rebuild-node]")'), false);
        assert.equal(await markOrdinaryRemove(), true, 'ordinary Remove is still available');
        await openAdvisory(ordinaryRemove, 'standard');
        assert.deepEqual(prechecks, [['GET', precheckLink, 200]]);
        assert.deepEqual(requests, []);
        await browser.click(choice('standard')); await browser.wait(visibleDialog);
        assert.deepEqual(requests, [['POST', normalPreview, { linkId, remove: true }]]);
        await browser.click(apply); await browser.wait('!document.querySelector(".nmc-pill[data-link]")');
        assert.deepEqual(requests, [['POST', normalPreview, { linkId, remove: true }], ['DELETE', normalDelete, { expectedPreview: ordinaryToken }]]);
        assert.deepEqual(prechecks, [['GET', precheckLink, 200]]);
        await open({ edit: true, enabled: false });
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node]")'), false);

        reset('one-side', { inactive: true, reference: true });
        await open({ lang: 'ru' }); await openCard(); await verifyAsset('rebuild-preview.js'); await verifyAsset('delete-window.js');
        assert.equal(reads, 1, 'closed map is not the card source');
        assert.ok(await browser.evaluate(`document.querySelector(${JSON.stringify(cardLink)}).textContent.includes('Stored inactive link')`));
        assert.ok(await browser.evaluate(`document.querySelector(${JSON.stringify(card)}).innerText.includes(${JSON.stringify(words('ru').referenceOnly)})`));
        assert.equal(await browser.evaluate(`document.querySelectorAll(${JSON.stringify(cardLink)}).length`), 1);
        await clickUnreachable(false); await browser.wait(visibleDialog);
        assert.equal(await browser.evaluate(warning), oneSideWarning);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').textContent`), words('ru').confirmPanelOnly);
        assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
        await browser.click(close);
        await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
        assert.deepEqual(requests, [postPreview]);
        assert.deepEqual(prechecks, [['GET', precheckLink, 200]], 'Cancel does not reopen the deletion window');
        await clickUnreachable(false); await browser.wait(visibleDialog);
        const priorReads = reads;
        holdRead = true;
        await browser.click(apply);
        await waitForResult(oneSideDeleted);
        assert.deepEqual(requests, [postPreview, postPreview, confirm()]);
        for (let i = 0; i < 30 && !waiting; i++) await new Promise(resolve => setTimeout(resolve, 50));
        assert.ok(waiting, 'card readback began before the result');
        holdRead = false; waiting();
        await browser.wait(`document.querySelector(${JSON.stringify(card)}).innerText.includes(${JSON.stringify(words('ru').noLinks)})`);
        assert.ok(reads > priorReads); assert.equal(pageReads, 1);
        await finish();
        assert.equal(await browser.evaluate(`${advisory}.open`), false);
        assert.deepEqual(prechecks, [['GET', precheckLink, 200], ['GET', precheckLink, 200]]);
        assert.deepEqual(requests, [postPreview, postPreview, confirm()]);

        reset('one-side', { holdConfirm: true, applyNodeId: target });
        await open({ map: true, lang: 'ru' }); await openMapEdge();
        await clickUnreachable(true); await waitForResult(oneSideWarning);
        await browser.click(apply);
        for (let i = 0; i < 30 && !releaseConfirm; i++) await new Promise(resolve => setTimeout(resolve, 50));
        assert.ok(releaseConfirm, 'panel settlement was requested');
        assert.deepEqual(requests, [postPreview, confirm()]);
        assert.equal(await browser.evaluate(`${visibleDialog} || !document.querySelector('.nmc-pill[data-link]')`), false,
            'while settlement is pending, no success dialog or optimistic row removal');
        releaseConfirm();
        await waitForResult(oneSideDeleted);
        assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
        await browser.wait('!document.querySelector(".nmc-pill[data-link]")');
        await browser.click(close); await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
        assert.deepEqual(requests, [postPreview, confirm()], 'closing the optional prompt sends no node request');
        assert.equal(pageReads, 1);
        assert.deepEqual(errors, []);

        const relayName = `Relay $& ${marker}`;
        for (const [map, lang, mode, kind, expected] of [
            [true, 'ru', 'one-side', 'relay-exit-retained', `L2TP-релей ${relayName}: после применения учётки пойдут по оставшемуся маршруту релея.`],
            [false, 'ru', 'one-side', 'relay-exit-lost', `L2TP-релей ${relayName}: после применения учётки останутся без выхода в интернет, пока не будет добавлена новая связь.`],
            [false, 'ru', 'panel-only', 'relay-draft-unchanged', `L2TP-релей ${relayName}: применение этой связи не записано в панели. Удаление черновика не изменит настройки на узлах.`],
            [true, 'zh-CN', 'panel-only', 'relay-draft-unchanged', `L2TP 中继 ${relayName}：面板没有此链路的应用记录。删除草稿不会更改节点上的配置。`],
            [false, 'en', 'one-side', 'relay-exit-retained', `L2TP relay ${relayName}: after the configuration is applied, accounts will use the relay’s remaining route.`],
            [true, 'en', 'one-side', 'relay-exit-partial', `L2TP relay ${relayName}: after the configuration is applied, accounts will reach only destinations with a remaining route. Other traffic will be blocked.`],
            [false, 'zh-CN', 'one-side', 'relay-exit-uncertain', `L2TP 中继 ${relayName}：由于存在未应用的修改，无法确定账号能否继续访问互联网。请在应用配置前检查中继路由。`],
        ]) {
            await tcase.test(`L2TP warning ${kind} before ${mode} confirmation (${map ? 'map' : 'card'}, ${lang})`, async () => {
                const warnings = [
                    { kind, nodeId: target, nodeName: `  Relay\n$& \u202e${marker}  ` },
                    { kind: 'constructor', nodeId: target, nodeName: 'inherited kind' },
                    { kind: 'panelOnlyWarning', nodeId: target, nodeName: 'unrelated copy key' },
                    null,
                ];
                reset(mode, { inactive: !map, preview: { status: 200, data: { ...previewBody(mode), warnings } } });
                await open({ map, lang });
                if (map) await openMapEdge(); else await openCard();
                const beforeConsent = mode === 'ordinary' ? [postPreview, ['POST', normalPreview, { linkId, remove: true }]] : [postPreview];
                const checkPreview = async () => {
                    await clickUnreachable(map); await browser.wait(visibleDialog);
                    const notice = mode === 'one-side' ? words(lang).oneSideWarning
                        .replaceAll('{offline}', () => marker).replaceAll('{reachable}', () => reachableName) : words(lang).panelOnlyWarning;
                    assert.equal(await browser.evaluate(warning), [notice, expected].filter(Boolean).join('\n\n'));
                    assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
                    assert.equal(await browser.evaluate(followupVisible), false);
                    assert.equal(await browser.evaluate(`document.querySelector('${apply}:not([hidden])')?.textContent`),
                        mode === 'ordinary' ? t('network.rebuildPreview.remove', lang) : words(lang).confirmPanelOnly);
                    if (mode !== 'ordinary') assert.ok((await browser.evaluate(details)).includes(`${words(lang).dependencies}\n${words(lang).none}`));
                };
                await checkPreview();
                assert.deepEqual(requests, beforeConsent);
                if (map && mode === 'one-side') {
                    await finish();
                    assert.deepEqual(requests, beforeConsent, 'Cancel sends no mutation');
                    await checkPreview();
                }
                const beforeReads = reads;
                await browser.click(apply);
                await browser.wait(map ? '!document.querySelector(".nmc-pill[data-link]")' : `!document.querySelector(${JSON.stringify(cardLink)})`);
                assert.ok(reads > beforeReads, 'link disappears after readback');
                assert.equal(pageReads, 1, 'readback does not reload the page');
                const result = mode === 'one-side' ? words(lang).oneSideDeleted.replaceAll('{reachable}', () => reachableName)
                    : words(lang).panelOnlyDeleted;
                await waitForResult(result);
                assert.equal(await browser.evaluate(warning), result, 'result does not retain Preview warnings');
                await finish();
                const mutation = mode === 'ordinary' ? ['DELETE', normalDelete, { expectedPreview: ordinaryToken }] :
                    mode === 'one-side' ? confirm() : confirm({ token, panelOnly: true });
                assert.deepEqual(requests, [...(map && mode === 'one-side' ? [postPreview] : []), ...beforeConsent, mutation],
                    'exactly one removal; closing the result does not apply configuration');
                assert.deepEqual(errors, []);
            });
        }

        const startFollowup = async (map, lang, options = {}) => {
            reset('one-side', { ...options, applyNodeId: target });
            await open({ map, lang });
            if (map) await openMapEdge(); else await openCard();
            await clickUnreachable(map); await browser.wait(visibleDialog);
            assert.equal(await browser.evaluate(followupVisible), false, 'not offered before removal ACK');
            await browser.click(apply);
            await waitForResult(words(lang).oneSideDeleted.replaceAll('{reachable}', () => reachableName));
            assert.deepEqual(requests, [postPreview, confirm()], 'the ACK itself sends neither node Preview nor Deploy');
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            assert.equal(await browser.evaluate(followupVisible), true, 'dedicated follow-up offered after the exact ACK');
            assert.equal(await browser.evaluate(`document.querySelector('${followup}').textContent`),
                ({ en: 'Apply ', ru: 'Применить ', 'zh-CN': '应用 ' })[lang] + reachableName);
            if (lang === 'ru') assert.equal(await browser.evaluate(details), `Применить ${reachableName} сейчас?`);
            assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
        };
        const nodePreview = ['POST', normalPreview, { nodeId: target }];
        const deploy = ['POST', nodeDeploy, { nodeId: target, expectedPreview: ordinaryToken }];
        const stockPreview = async lang => {
            await browser.click(followup);
            await browser.wait(`${visibleDialog} && document.querySelector('${apply}').textContent === ${JSON.stringify(t('network.rebuildPreview.apply', lang))}`);
            assert.equal(await browser.evaluate(followupVisible), false);
            assert.deepEqual(requests, [postPreview, confirm(), nodePreview], 'only the stock report can authorize Deploy');
        };
        for (const [map, lang] of [[true, 'en'], [false, 'ru']]) {
            await tcase.test(`explicit scoped Apply success and readback (${map ? 'map' : 'card'})`, async () => {
                await startFollowup(map, lang, { component: map });
                await stockPreview(lang);
                await browser.click(apply);
                await waitForResult(words(lang).followupApplied.replace('{reachable}', () => reachableName));
                await finish();
                assert.deepEqual(requests, [postPreview, confirm(), nodePreview, deploy]);
                assert.ok(readbacks.includes(map ? '/api/cascade/topology' : incident(source)), 'fresh GET after successful Deploy');
                assert.equal(await browser.evaluate(map ? '!document.querySelector(".nmc-pill[data-link]")' :
                    `!document.querySelector(${JSON.stringify(cardLink)})`), true);
                assert.equal(pageReads, 1);
                assert.deepEqual(errors, []);
            });
        }
        await tcase.test('dismiss optional prompt or stock confirmation without dispatch', async () => {
            await startFollowup(false, 'zh-CN');
            await finish();
            assert.deepEqual(requests, [postPreview, confirm()]);
            await startFollowup(true, 'en');
            await stockPreview('en');
            await finish();
            assert.deepEqual(requests, [postPreview, confirm(), nodePreview]);
        });
        await tcase.test('stock report refuses protected changes even when the report says allowed', async () => {
            const data = ordinaryReport(ordinaryToken);
            data.nodes[1].profiles[0].protectedChanged = true;
            await startFollowup(false, 'en', { nodePreview: { status: 200, data } });
            await stockPreview('en');
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            await browser.click(close);
            await waitForResult(words('en').followupUnconfirmed.replace('{reachable}', () => reachableName));
            await finish();
            assert.deepEqual(requests, [postPreview, confirm(), nodePreview]);
        });
        for (const [map, lang, refusal] of [
            [true, 'ru', `Панель не смогла подключиться по SSH к серверу «${marker}». Он участвует в других связях компонента, поэтому применить конфигурацию нельзя. Настройки серверов не менялись.`],
            [false, 'en', `The panel could not connect to server “${marker}” over SSH. The server is part of other links in this component, so the configuration cannot be applied. No server settings were changed.`],
            [false, 'zh-CN', `面板无法通过 SSH 连接到服务器“${marker}”。该服务器仍参与此组件的其他链路，无法应用配置。未更改任何服务器设置。`],
        ]) {
            await tcase.test(`follow-up identifies the unreachable component peer (${lang})`, async () => {
                await startFollowup(map, lang, { nodePreview: { status: 409,
                    data: { error: { code: 'REBUILD_COMPONENT_SSH_UNAVAILABLE', nodeId: source, message: 'RAW_SSH_DETAIL' } } } });
                await browser.click(followup);
                await waitForResult(`${words(lang).followupLinkDeleted} ${refusal}`);
                assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
                assert.equal(await browser.evaluate('!!document.querySelector("[data-fixture-injected]")'), false);
                assert.equal(await browser.evaluate(`${warning}.includes('RAW_SSH_DETAIL')`), false);
                await finish();
                assert.deepEqual(requests, [postPreview, confirm(), nodePreview]);
            });
        }
        for (const [name, options, before, after] of [
            ['wrong unavailable peer', { nodePreview: { status: 409, data: { error: { code: 'REBUILD_COMPONENT_SSH_UNAVAILABLE', nodeId: target } } } }],
            ['wrong node', { nodePreview: { status: 200, data: { ...ordinaryReport(ordinaryToken), nodes: ordinaryReport(ordinaryToken).nodes.slice(0, 1) } } }],
            ['malformed report', { nodePreview: { status: 200, data: { allowed: true, previewId: ordinaryToken, nodes: [{ nodeId: target }] } } }],
            ['session changed before Preview', {}, true],
            ['session changed during stock consent', {}, false, true],
            ['stale Deploy', { staleIncident: true, nodeDeploy: { status: 409,
                data: { error: { code: 'REBUILD_PREVIEW_CHANGED', message: marker }, preview: ordinaryReport('b'.repeat(128)) } } }],
            ['server rejected CSRF', { nodeDeploy: { status: 403, data: { error: 'CSRF validation failed', code: 'CSRF_TOKEN_INVALID' } } }],
            ['lost Deploy acknowledgement', { dropDeploy: true }],
        ]) {
            await tcase.test(`separate Apply failure: ${name}`, async () => {
                await startFollowup(false, 'en', options);
                const rotate = () => browser.evaluate('window._networkCsrfToken = "B".repeat(43)');
                const dispatched = [postPreview, confirm()];
                if (!before) dispatched.push(nodePreview);
                if (before) await rotate();
                if (after || options.nodeDeploy || options.dropDeploy) {
                    await stockPreview('en');
                    if (after) await rotate(); else dispatched.push(deploy);
                    await browser.click(apply);
                } else await browser.click(followup);
                const sessionChanged = before || after || options.nodeDeploy?.status === 403;
                const advisory = words('en')[sessionChanged ? 'followupSessionChanged' : 'followupUnconfirmed'].replace('{reachable}', () => reachableName);
                await waitForResult(advisory);
                assert.match(await browser.evaluate(warning), /^Link removed from the panel\./);
                assert.equal(await browser.evaluate(followupVisible), false);
                assert.equal(await browser.evaluate(`${warning}.includes(${JSON.stringify(marker)})`), false);
                await finish();
                if (options.staleIncident) {
                    await clickUnreachable(false);
                    await waitForResult(advisory);
                    assert.equal(await browser.evaluate(followupVisible), false, 'a stale row cannot reopen the follow-up');
                    await finish();
                }
                assert.deepEqual(requests, dispatched, 'failed Apply never repeats unlink, Preview or Deploy');
                assert.deepEqual(errors, []);
            });
        }

        reset('panel-only');
        await open({ map: true, lang: 'zh-CN' }); await verifyAsset('network/dist/index.js'); await openMapEdge();
        await clickUnreachable(true); await browser.wait(visibleDialog);
        assert.equal(await browser.evaluate(warning), words('zh-CN').panelOnlyWarning);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').textContent`), words('zh-CN').confirmPanelOnly);
        await browser.click(apply); await waitForResult(words('zh-CN').panelOnlyDeleted);
        assert.equal(await browser.evaluate(followupVisible), false);
        assert.deepEqual(requests, [postPreview, confirm({ token, panelOnly: true })]);
        await browser.wait('!document.querySelector(".nmc-pill[data-link]")');
        assert.equal(pageReads, 1);

        for (const [reply, key, surface] of [
            [{ confirm: { status: 409, data: { error: { code: 'REBUILD_UNREACHABLE_APPLY_UNKNOWN', message: marker } } } }, 'applyUnknown', 'map'],
            [{ confirm: { status: 409, data: { error: { code: 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN', message: marker } } } }, 'settlementUnknown', 'card'],
            [{ drop: true }, 'confirmUnknown', 'card'],
            [{ confirm: { status: 200, data: { outcome: 'panel-only', deleted: linkId, applyNodeId: target } } }, 'confirmUnknown', 'map'],
            [{ confirm: { status: 200, data: { outcome: 'panel-only', deleted: target, applyNodeId: source } } }, 'confirmUnknown', 'card'],
        ]) {
            reset('one-side', reply);
            await open({ map: surface === 'map' });
            if (surface === 'map') await openMapEdge(); else await openCard();
            await clickUnreachable(surface === 'map'); await browser.wait(visibleDialog);
            const before = reads;
            await browser.evaluate(`(() => { const b = document.querySelector('${apply}'); b.click(); b.click(); return true; })()`);
            await waitForResult(words('en')[key]);
            assert.equal(await browser.evaluate(followupVisible), false, 'unconfirmed removal never offers Apply');
            assert.equal(await browser.evaluate(`${warning}.includes(${JSON.stringify(marker)})`), false);
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            assert.deepEqual(requests, [postPreview, confirm()]);
            assert.ok(reads > before); assert.equal(pageReads, 1);
            await browser.click(close); await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
            await clickUnreachable(surface === 'map'); await waitForResult(words('en')[key]);
            assert.deepEqual(requests, [postPreview, confirm()], 'no repeat after an unknown result');
        }

        for (const [code, reason, failFreshPrecheck] of [
            ['REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED', 'Could not verify authority to change MAIN on the reachable node.', true],
            ['PRIVATE_UNKNOWN_REFUSAL', '', false],
            [null, '', true], // Unreadable replies reach the stock catch, not the typed refusal branch.
        ]) {
            const preview = code === null ? { unreadablePreview: true }
                : { preview: { status: 409, data: { error: { code, message: marker } } } };
            reset('one-side', { ...preview, failFreshPrecheck });
            await open(); await openCard(); await openAdvisory(cardLink, 'unreachable');
            const initial = ['GET', precheckLink, 200];
            assert.deepEqual(prechecks, [initial]);
            assert.deepEqual(requests, []);
            await browser.click(choice('unreachable')); await waitForResult(words('en').refused);
            const expected = [words('en').refused, reason].filter(Boolean).join(' ');
            assert.equal(await browser.evaluate(warning), expected);
            assert.deepEqual(requests, [postPreview]);
            assert.deepEqual(prechecks, [initial]);
            assert.equal(await browser.evaluate(`!${advisory}.open && document.querySelector('${apply}').hidden`), true);
            await finish();
            const displayed = `document.getElementById('deleteWindowStatus').textContent === ${JSON.stringify(expected)}`;
            const failedRead = `document.getElementById('deleteWindowBody').textContent === ${JSON.stringify(getLocale('en').deleteWindow.refreshUnavailable)}`;
            const freshLabel = `document.getElementById('deleteWindowTarget').textContent === 'Stored link (fresh read)'`;
            await browser.wait(`${advisory}.open && ${displayed} && ${failFreshPrecheck ? failedRead : freshLabel}`);
            assert.equal(await browser.evaluate("document.getElementById('deleteWindowActions').childElementCount"), 0);
            const afterRefusal = [initial, ['GET', precheckLink, failFreshPrecheck ? 503 : 200]];
            assert.deepEqual(prechecks, afterRefusal);
            assert.deepEqual(requests, [postPreview]);
            await browser.click('#deleteWindowClose');
            await browser.wait(`!${advisory}.open`);
            await openAdvisory(cardLink, 'unreachable');
            assert.equal(await browser.evaluate(`${freshLabel} && !(${displayed})`), true);
            assert.deepEqual(prechecks, [...afterRefusal, initial]);
            assert.deepEqual(requests, [postPreview]);
            assert.deepEqual(errors, []);
        }

        const hiddenDependencyMessage = 'private-dependency-fixture';
        const blocked = { ...previewBody('one-side'),
            warnings: [{ kind: 'relay-exit-lost', nodeId: target, nodeName: relayName }],
            dependencies: [{ kind: 'route-group', id: target, message: hiddenDependencyMessage }] };
        delete blocked.token;
        reset('one-side', { preview: { status: 200, data: blocked } });
        await open({ map: true }); await openMapEdge(); await clickUnreachable(true); await waitForResult(words('en').refused);
        assert.equal(await browser.evaluate(warning), `${words('en').refused} ${words('en').reasons.REBUILD_UNREACHABLE_IN_USE}`);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
        assert.ok(await browser.evaluate(`${details}.includes('Route group · ${target}') && !${details}.includes(${JSON.stringify(hiddenDependencyMessage)})`));
        assert.deepEqual(requests, [postPreview]);

        for (const token of [undefined, 'opaque.fixture-token', 'A'.repeat(64), `${'a'.repeat(64)}\n`]) {
            reset('panel-only', { preview: { status: 200, data: { ...previewBody('panel-only'), token } } });
            await open(); await openCard(); await clickUnreachable(false); await waitForResult(words('en').refused);
            assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
            assert.deepEqual(requests, [postPreview]);
        }

        reset('one-side', { confirm: { status: 409, data: { error: { code: 'REBUILD_PREVIEW_CHANGED' } } } });
        await open(); await openCard(); await clickUnreachable(false); await browser.wait(visibleDialog);
        await browser.click(apply); await waitForResult(words('en').confirmRefused);
        assert.deepEqual(requests, [postPreview, confirm()]);

        for (const map of [true, false]) {
            reset('ordinary'); await open({ map });
            if (map) await openMapEdge(); else await openCard();
            await clickUnreachable(map);
            await browser.wait(`${visibleDialog} && document.querySelector('${apply}').textContent === ${JSON.stringify(t('network.rebuildPreview.remove', 'en'))}`);
            assert.deepEqual(requests, [postPreview, ['POST', normalPreview, { linkId, remove: true }]]);
            await browser.click(apply);
            await browser.wait(map ? '!document.querySelector(".nmc-pill[data-link]")' : `!document.querySelector(${JSON.stringify(cardLink)})`);
            assert.deepEqual(requests, [postPreview, ['POST', normalPreview, { linkId, remove: true }], ['DELETE', normalDelete, { expectedPreview: ordinaryToken }]]);
            assert.equal(pageReads, 1);
        }

        for (const [map, frame, expected] of [
            [false, { preDispatch: true, ordinaryError: { error: { code: 'REBUILD_PREVIEW_CHANGED' }, preview: ordinaryReport('b'.repeat(128)) } }, 'ordinaryStale'],
            [true, { ordinaryError: { error: { code: 'REBUILD_PREVIEW_CHANGED' } } }, 'confirmUnknown'],
            [false, { ordinaryHang: true }, 'confirmUnknown'],
        ]) {
            reset('ordinary', frame); await open({ map });
            // Shorten only the confirm timer against a real stalled response body.
            if (frame.ordinaryHang) await browser.evaluate(`(() => {
                const timeout = AbortSignal.timeout;
                AbortSignal.timeout = ms => timeout(ms === 120000 ? 500 : ms);
            })()`);
            if (map) { await openMapEdge({ expectUnreachable: false }); assert.equal(await markOrdinaryRemove(), true); } else await openCard();
            const openRemoval = () => map ? handoff(ordinaryRemove, 'standard') : clickUnreachable(false);
            await openRemoval(); await browser.wait(visibleDialog);
            await browser.click(apply); await waitForResult(words('en')[expected]);
            const once = [...(map ? [] : [postPreview]), ['POST', normalPreview, { linkId, remove: true }],
                ['DELETE', normalDelete, { expectedPreview: ordinaryToken }]];
            assert.deepEqual(requests, once);
            await browser.click(close); await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
            if (map) { await openMapEdge({ expectUnreachable: false }); assert.equal(await markOrdinaryRemove(), true); }
            await openRemoval();
            if (expected === 'confirmUnknown') {
                await waitForResult(words('en').confirmUnknown);
                assert.deepEqual(requests, once);
            } else {
                await browser.wait(`${visibleDialog} && !document.querySelector('${apply}').hidden`);
                assert.deepEqual(requests, [...once, postPreview, ['POST', normalPreview, { linkId, remove: true }]]);
            }
        }

        for (const nodeUnknown of [false, true]) {
            reset('one-side', { nodeUnknown }); await open();
            await handoff(nodeDelete, 'standard'); await browser.wait(visibleDialog);
            await browser.click(apply);
            await waitForResult(nodeUnknown ? words('en').nodeUnknown : t('nodes.rebuildNodeDependenciesInUse', 'en'));
            const once = [['DELETE', `/api/nodes/${source}`]];
            assert.deepEqual(requests, once);
            if (!nodeUnknown) {
                assert.ok(await browser.evaluate(`${details}.includes('Incident link · ${linkId}') && ${details}.includes('Configured account exit · ${target}')`));
                assert.equal(await browser.evaluate(`${details}.includes(${JSON.stringify(marker)})`), false);
            }
            await browser.click(close); await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
            await browser.wait(`!!document.querySelector(${JSON.stringify(cardLink)})`);
            if (nodeUnknown) await handoff(nodeDelete, 'standard'); else await clickUnreachable(false);
            if (nodeUnknown) await waitForResult(words('en').nodeUnknown); else await browser.wait(visibleDialog);
            assert.deepEqual(requests, nodeUnknown ? once : [...once, postPreview]);
            assert.equal(pageReads, 1);
        }

        reset('ordinary', { nodeDeleted: true });
        present = false;
        await open(); await handoff(nodeDelete, 'standard'); await browser.wait(visibleDialog);
        await browser.click(apply); await waitForResult(words('en').nodeDeleted);
        assert.equal(await browser.evaluate(`!document.querySelector(${JSON.stringify(nodeDelete)})`), true);
        assert.deepEqual(requests, [['DELETE', `/api/nodes/${source}`]]);
        assert.equal(pageReads, 1);

        reset('ordinary', { nodeHandback: true, holdNodeRead: true });
        await open({ lang: 'ru' }); await handoff(nodeDelete, 'standard'); await browser.wait(visibleDialog);
        await browser.click(apply);
        const handbackCopy = 'Узел удалён из панели. Освобождение блокировки не подтверждено. Не повторяйте удаление; обратитесь к администратору.';
        await waitForResult(handbackCopy);
        const nodeRows = id => `:is(.node-row, .mobile-node-card)[data-id="${id}"]`;
        await browser.wait(`!document.querySelector('${nodeRows(source)}')`);
        assert.equal(await browser.evaluate(`document.querySelectorAll('${nodeRows(target)}').length`), 2);
        assert.equal(await browser.evaluate(`${warning}.includes(${JSON.stringify(marker)})`), false);
        assert.equal(await browser.evaluate(`document.querySelector('${apply}').hidden`), true);
        assert.deepEqual(nodeReads, [`/api/nodes/${source}/status`]);
        waiting();
        await browser.click(close); await browser.wait(`!${visibleDialog} && !C3RebuildPreview.isRemovingUnreachable()`);
        assert.deepEqual(requests, [['DELETE', `/api/nodes/${source}`]]);
        assert.equal(pageReads, 1);

        reset('ordinary', { nodeUnknown: true, committedWithoutReply: true, holdNodeRead: true });
        present = false;
        await open(); await handoff(nodeDelete, 'standard'); await browser.wait(visibleDialog);
        await browser.click(apply); await waitForResult(words('en').nodeUnknown);
        await browser.wait(`!!document.querySelector('${nodeRows(source)}')`);
        assert.deepEqual(nodeReads, [`/api/nodes/${source}/status`]);
        waiting();
        await browser.wait(`!document.querySelector('${nodeRows(source)}')`);
        assert.equal(await browser.evaluate(`document.querySelectorAll('${nodeRows(target)}').length`), 2);
        await waitForResult(words('en').nodeUnknown);
        assert.deepEqual(requests, [['DELETE', `/api/nodes/${source}`]]);
        assert.equal(pageReads, 1);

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
        await handoff(editLink, 'unreachable');
        try { await browser.wait(visibleDialog); }
        catch (error) {
            const state = await browser.evaluate(`(() => {
                const button = document.querySelector(${JSON.stringify(editLink)});
                return { control: !!button, pending: C3RebuildPreview.isRemovingUnreachable(),
                    open: ${visibleDialog} };
            })()`);
            throw Error(`Node detail Preview did not open: ${JSON.stringify({ state, dispatches: requests.length, errors: errors.length })}`, { cause: error });
        }
        await browser.click(apply); await waitForResult(words('en').oneSideDeleted.replace('{reachable}', () => reachableName));
        await browser.wait(`!document.querySelector('${editLink}, [data-node-cascade-link]')`);
        assert.deepEqual(requests, [postPreview, confirm()]);
        assert.deepEqual(linkReads, [404], 'stock link readback confirms why the detail action disappeared');
        assert.equal(pageReads, 1);

        await open({ classic: true });
        assert.equal(await browser.evaluate('!!document.querySelector("[data-remove-unreachable-node]")'), false);
        assert.equal(await browser.evaluate(`!${advisory} && !window.C3DeleteWindow`), true);
        assert.deepEqual(errors, []);
    } finally {
        waiting?.();
        releaseConfirm?.();
        await browser.close();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    }
});
