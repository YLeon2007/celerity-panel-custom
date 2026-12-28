'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

// Run in a private loopback-only netns with Node 22, EJS and Firefox ESR.
// Native clicks, real rendered node cards and dialog/observer assets. HTTP
// models the writer/receipt; rebuildOperationMounted.test.js covers Express.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { resolve, join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t, getLocale } = require('../src/middleware/i18n');
const { steps, resolveSteps } = require('../src/services/rebuildOperationProgress');

const root = resolve(__dirname, '..');
const nodeId = '1'.repeat(24), linkId = '2'.repeat(24), token = 'a'.repeat(128), csrf = 'A'.repeat(43);
const node = { _id: nodeId, name: 'Fixture portal', type: 'xray', active: true, groups: [], cascadeRole: 'portal' };
const report = { allowed: true, previewId: token, nodes: [{ nodeId, profiles: ['main','bridge'].map(profile => ({
    profile, change: 'replace', protectedChanged: false, sections: ['routing'],
})) }] };
const api = '/api/cascade', preview = api + '/rebuild/preview', deploy = api + '/topology/deploy', deletePath = api + `/links/${linkId}`;
const linkDeploy = deletePath + '/deploy', chainDeploy = api + '/chain/deploy';
const base = api + '/rebuild/operations/';
const apply = '#nodesTable [data-apply-node-settings]', approve = '#rebuildPreviewApply';
const resolveApply = '#rebuildPreviewResolve';
const meter = '#rebuildOperationProgress', journal = '#rebuildOperationJournal';
const operationIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const at = '2026-12-01T12:00:00.000Z';
const marker = '40df2cda-4420-4cdb-9ea0-f9ec0f223a9e';
const writeShape = (kind, route) => ({ expectedPreview: token,
    ...(kind === 'apply' && (!route ? { nodeId } : route === chainDeploy ? { linkId } : {})) });

for (const lang of ['en', 'ru', 'zh-CN']) test(`complete explicit journal locale: ${lang}`, async () => {
    const { rebuildProgress: dict, rebuildPreview } = require(`../src/locales/${lang}.json`).network;
    // The browser and server ship together; allow this UI slice to be tested on its pinned base too.
    assert.deepEqual(Object.keys(dict.stage).sort(), [...new Set([...steps, ...resolveSteps, 'identity'])].sort());
    assert.ok(dict.stage.identity?.trim());
    assert.ok(dict.status['rolled-back']);
    assert.deepEqual(dict.position.match(/\{\w+\}/g).sort(), ['{count}', '{index}']);
    for (const key of ['resolveApply', 'resolveMismatch', 'resolveEvidenceMissing', 'resolveUnconfirmed', 'resolveBusy']) {
        assert.ok(typeof rebuildPreview[key] === 'string' && rebuildPreview[key].trim(), `${lang}: ${key}`);
    }
    const html = await ejs.renderFile(join(root, 'views/partials/rebuild-preview.ejs'), { lang, t: key => t(key, lang) });
    for (const asset of ['css/rebuild-progress.css', 'js/rebuild-operation-progress.js', 'js/rebuild-preview.js']) {
        const hash = createHash('sha256').update(readFileSync(join(root, 'public', asset))).digest('hex').slice(0,16);
        assert.ok(html.includes(`/${asset}?v=${hash}`));
    }
});

test('Firefox: node and map Apply, Resolve and ordinary DELETE progress', { timeout: 95000 }, async suite => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.TMPDIR);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'progress-firefox-'));
    const browser = new Firefox(), errors = [];
    let state;
    const server = createServer(async (req, res) => {
        const url = new URL(req.url, 'http://fixture.invalid'), path = url.pathname;
        const send = (data, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(data) : data);
        };
        try {
            if (path === '/panel/nodes') {
                const lang = state.lang ?? 'en';
                state.pageLoads++;
                const html = await ejs.renderFile(join(root, 'views/nodes.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), c3Rebuild: true, c3RemoveUnreachable: true,
                    csrfToken: csrf, useModernMap: false, nodes: [node], groups: [], linksCount: 1,
                    ipProtocolCount: {}, loadBalancingEnabled: false,
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}
                    <button id="fixtureDelete" onclick="C3RebuildPreview.removeUnreachable({linkId:'${linkId}',ordinaryOnly:true})">Remove link</button>
                    <button id="fixtureMapAction" type="button" disabled>Apply map selection</button>
                    <script type="module">
                    import { createActions } from '/js/network/src/core/actions.js';
                    const edge = 'link-${linkId}';
                    const actions = createActions({ index: { links: new Map([[edge, {}]]), nodes: new Map() },
                        refreshAfterWrite: () => { window.fixtureGraphReads = (window.fixtureGraphReads || 0) + 1; } });
                    const control = document.querySelector('#fixtureMapAction');
                    control.onclick = () => actions[${JSON.stringify(state.route === chainDeploy ? 'deployChain' : 'deploy')}](edge);
                    control.disabled = false;
                    </script>`,
                    200, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && path.startsWith(base)) {
                const previewId = path.slice(base.length, -'/journal'.length);
                if (path.endsWith('/journal') && state.previewIds.has(previewId)) {
                    return send({ operationId: previewId, kind: 'preview', status: 'succeeded', completed: 2, total: 2,
                        percent: 100, current: { step: 'finish', index: 1, count: 1 }, events: [] });
                }
                if (path.endsWith('/journal') && !state.id) return send({}, 404);
                if (!state.id) return send({}, 404);
                const detail = path.endsWith('/journal');
                const suffix = detail ? '/journal' : state.kind === 'delete' ? '/delete' : '';
                assert.equal(path, base + state.id + suffix);
                state.polls.push(detail ? 'journal' : state.kind === 'delete' ? 'delete-receipt' : 'receipt');
                if (!detail && state.asyncResolve && state.resolutions.length) {
                    const operationId = state.id;
                    if (state.slowResolvePoll) {
                        state.slowResolvePoll = false;
                        state.slowResolveReads++;
                        await sleep(4300);
                        return send({}, 503);
                    }
                    if (state.recoveryStatus === 'rolled-back') return send({ operationId, kind: 'apply', recovery: 'main-cutover',
                        status: 'rolled-back', applyOutcome: 'rolled-back', profiles: [{ nodeId, label: 'main' }] });
                    return send({ operationId, kind: 'apply', recovery: 'resolve', status: 'running',
                        current: { step: state.recoveryStatus, index: 2, count: 3 } });
                }
                if (!detail) {
                    if (state.kind === 'delete') return state.phase === 'succeeded' && !state.mismatch
                        ? send({ operationId: state.id, kind: 'delete', status: 'succeeded' }) : send({}, 404);
                    if (state.resolved && !state.mismatch) return send({ operationId: state.id, kind: 'apply',
                        recovery: 'resolve', status: 'succeeded', applyOutcome: 'applied' });
                    return send({ operationId: state.id,
                        status: state.phase === 'succeeded' && !state.noReceipt ? 'succeeded' : 'unknown' });
                }
                const status = state.resolved ? 'succeeded' : state.phase, done = status === 'succeeded';
                const current = { step: done ? 'finish' : 'publish', nodeName: done ? null : node.name, index: 1, count: 2 };
                return send({ operationId: state.mismatch ? marker : state.id, kind: state.kind, percent: done ? 100 : 40,
                    ...(state.resolved && { applyOutcome: 'applied' }),
                    ...(state.weighted && { work: { stepNumber: done ? 6 : 3, stepCount: 6, percent: done ? 100 : 55,
                        startedAt: new Date(Date.now() - 7000).toISOString() } }),
                    total: 10, completed: done ? 10 : 4, status, current, events: [{ at, ...current,
                        result: status === 'unknown' ? 'unknown' : done ? 'succeeded' : 'started', error: marker, rawConfig: marker }] });
            }
            if (req.method === 'GET' && path === `/api/nodes/${nodeId}/status`) {
                state.readbacks++;
                return send({ status: 'online' });
            }
            if (req.method === 'GET' && /^\/(css|js|img)\//.test(path)) {
                try {
                    let body = readFileSync(join(root, 'public', path));
                    // Adapt only the CommonJS file boundaries for direct
                    // Firefox source coverage; the parent owns the map build.
                    if (path === '/js/network/src/core/model.js') body =
                        `import portalExit from './portal-exit.js';\nimport linkState from '/js/network-link-state.js';\nconst module = {};\n${String(body)
                            .replace("const portalExit = require('./portal-exit');", '')
                            .replace("const linkState = require('../../../network-link-state');", '')}\nexport default module.exports;`;
                    if (path === '/js/network/src/core/portal-exit.js' || (path === '/js/network-link-state.js' && !url.search)) {
                        body = `const module = {exports: {}};\n${body}\nexport default module.exports;`;
                    }
                    return send(body, 200,
                    path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'image/svg+xml'); }
                catch (_) { return send('', 404, 'text/plain'); }
            }
            if (req.method === 'GET') return send({}, 404);
            assert.equal(req.headers['x-csrf-token'], csrf);
            const parts = [];
            for await (const part of req) parts.push(part);
            const body = JSON.parse(Buffer.concat(parts));
            if (path === `${base}${state.id}/resolve`) {
                assert.equal(req.method, 'POST');
                assert.equal(req.headers['content-type'], 'application/json');
                assert.equal(req.headers['x-rebuild-operation-id'], undefined);
                assert.deepEqual(body, {});
                const check = state.resolutions.push(state.id);
                if (state.asyncResolve) {
                    state.recoveryStatus = 'resolve-observe';
                    if (state.loseResolveAck) {
                        res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                        res.write('{');
                        await sleep(100);
                        return res.destroy();
                    }
                    return send({ operationId: state.id, status: 'running' }, 202);
                }
                if (check === 1 && state.resolutionGate) {
                    await state.resolutionGate.promise;
                    return send({ operationId: state.id, status: 'unknown', applyOutcome: 'unknown', reason: 'mismatch', profiles:['bridge','agent'] });
                }
                if (state.oldBackend) return send({}, 404);
                if (state.loseResolveAck) {
                    state.resolved = true;
                    return send('{', 200, 'text/plain');
                }
                return send({ operationId: state.id, status: 'succeeded', applyOutcome: 'applied' });
            }
            if (path === preview) {
                assert.deepEqual(body, state.kind === 'delete' ? { linkId, remove: true } : state.route ? { linkId } : { nodeId });
                const optIn = req.headers['x-rebuild-operation-journal'];
                const id = req.headers['x-rebuild-operation-id'];
                assert.equal(optIn, '1');
                assert.match(id, operationIdPattern);
                assert.ok(!state.previewIds.has(id));
                state.previewIds.add(id);
                return send(state.kind === 'delete' ? { ...report, removal: true } : report);
            }
            assert.equal(path, state.route ?? (state.kind === 'apply' ? deploy : deletePath));
            assert.equal(req.method, state.kind === 'apply' ? 'POST' : 'DELETE');
            assert.deepEqual(body, writeShape(state.kind, state.route));
            assert.equal(req.headers['x-rebuild-operation-journal'], '1');
            const id = req.headers['x-rebuild-operation-id'];
            assert.match(id, operationIdPattern);
            assert.ok(!state.previewIds.has(id));
            state.mutations.push(id);
            state.id = id;
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
            res.write('{'); // Lose the body, not the pre-response transport.
            await state.gate.promise;
            res.destroy();
        } catch (error) { errors.push(error); send({}, 500); }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const page = `http://127.0.0.1:${server.address().port}/panel/nodes`;
    async function open(kind, options) {
        state = { kind, ...options, phase: 'running', gate: withResolversForTest(), polls: [], mutations: [], resolutions: [],
            previewIds: new Set(),
            readbacks: 0, pageLoads: 0 };
        await browser.navigate(page);
        await browser.evaluate('void sessionStorage.clear()');
        await browser.navigate(page);
        if (state.route) await browser.wait('!document.querySelector("#fixtureMapAction").disabled');
        await browser.click(state.route ? '#fixtureMapAction' : kind === 'apply' ? apply : '#fixtureDelete');
        await browser.wait('document.querySelector("#rebuildPreview").open');
        await browser.click(approve);
    }
    const indicator = `document.querySelector('${meter}')`;
    const boxIs = status => `${indicator}.dataset.status === '${status}'`;
    const visible = selector => `document.querySelector(${JSON.stringify(selector)})?.offsetWidth > 0`;
    async function openUnknown(options) {
        await open('apply', { lang: 'ru', ...options });
        await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('40%')`);
        state.phase = 'unknown';
        state.gate.resolve();
        await browser.wait(visible('#rebuildPreviewLookup'));
        assert.equal(await browser.evaluate(`document.querySelector('${resolveApply}')?.innerText`), 'Проверить и завершить');
    }
    async function reopenApply() {
        await browser.evaluate(`(() => {
            const dialog = document.querySelector('#rebuildPreview');
            window.fixtureClosed = false;
            dialog.addEventListener('close', () => { window.fixtureClosed = true; }, { once: true });
        })()`);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`window.fixtureClosed && !document.querySelector('${apply}').disabled`);
        await browser.click(apply);
        await browser.wait(visible(resolveApply));
    }
    try {
        await browser.start(scratch);
        await suite.test('watch live percentage and node, recover on original exact Apply receipt', async () => {
            await open('apply', { weighted: true });
            await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('55%')`);
            const heading = `${indicator}.querySelector('[data-progress-text]').innerText`;
            assert.equal(await browser.evaluate(heading), `Step 3 of 6 · ${t('network.rebuildProgress.stage.publish', 'en')} · Fixture portal`);
            assert.match(await browser.evaluate(`${indicator}.querySelector('[data-progress-wait]').innerText`), /^waiting \d+ s$/);
            assert.equal(await browser.evaluate(`${indicator}.querySelector('progress').value`), 55);
            await browser.click(`${meter} button`);
            assert.equal(await browser.evaluate(`document.querySelector('${journal}').open`), true);
            assert.equal(await browser.evaluate(`document.querySelector('${journal} tbody tr').cells.length`), 5);
            await browser.click(`${journal} form button`);
            state.phase = 'succeeded'; state.gate.resolve();
            await browser.wait(boxIs('succeeded'));
            await browser.wait('document.querySelector("#nodesTable [data-node-settings-status]").textContent.includes("Online")');
            assert.deepEqual(state.mutations, [state.id]);
            assert(state.polls.includes('receipt'));
            assert.equal(state.readbacks, 1);
        });
        await suite.test('journal success does not override an unknown Apply receipt', async () => {
            await open('apply', { noReceipt: true, oldBackend: true });
            await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('40%')`);
            state.phase = 'succeeded'; state.gate.resolve();
            await browser.wait(`${boxIs('unknown')} && document.querySelector('#rebuildPreviewLookup').offsetWidth > 0`);
            assert.equal(await browser.evaluate(`document.querySelector('#rebuildPreviewTitle').textContent`), t('network.rebuildPreview.applyUnknownTitle','en'));
            assert.equal(await browser.evaluate(`getComputedStyle(${indicator}).backgroundColor`), 'rgb(127, 29, 29)');
            const lookups = state.polls.length;
            await browser.click('#rebuildPreviewLookup');
            await browser.wait(`${boxIs('unknown')} && !document.querySelector('#rebuildPreviewLookup').disabled`);
            assert.deepEqual(state.polls.slice(lookups), ['receipt'], 'no journal fallback for an unknown receipt');
            await browser.click(resolveApply);
            const unconfirmed = t('network.rebuildPreview.resolveUnconfirmed', 'en');
            await browser.wait(`document.querySelector('#rebuildPreviewResolution').textContent === ${JSON.stringify(unconfirmed)}`);
            await reopenApply();
            assert.deepEqual(state.mutations, [state.id]);
            assert.deepEqual(state.resolutions, [state.id]);
            assert.equal(state.readbacks, 0);
        });
        await suite.test('Resolve retains mismatch on re-entry and refreshes a confirmed node in place', async () => {
            await openUnknown({ resolutionGate: withResolversForTest() });
            const loads = state.pageLoads;
            await browser.click(resolveApply);
            await browser.wait(`document.querySelector('${resolveApply}').disabled`);
            await browser.evaluate(`document.querySelector('${resolveApply}').click()`);
            state.resolutionGate.resolve();
            await browser.wait(`!document.querySelector('${resolveApply}').disabled`);
            const mismatch = `${t('network.rebuildPreview.resolveMismatch', 'ru')} (BRIDGE, cc-agent)`;
            await browser.wait(`document.querySelector('#rebuildPreview').innerText.includes(${JSON.stringify(mismatch)})`);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), state.id);
            assert.equal(state.readbacks, 0);
            assert.deepEqual(state.resolutions, [state.id]);
            await reopenApply();
            assert.equal(await browser.evaluate(`document.querySelector('#rebuildPreview').innerText.includes(${JSON.stringify(mismatch)})`), true);
            assert.deepEqual(state.resolutions, [state.id]);
            await browser.click(resolveApply);
            await browser.wait(`${boxIs('succeeded')} && !(${visible(resolveApply)})`);
            const online = t('nodes.statusOnline', 'ru');
            await browser.wait(`document.querySelector('#nodesTable [data-node-settings-status]').textContent.includes(${JSON.stringify(online)})`);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), null);
            assert.equal(state.pageLoads, loads);
            assert.equal(state.readbacks, 1);
            assert.deepEqual(state.mutations, [state.id]);
            assert.deepEqual(state.resolutions, [state.id, state.id]);
        });
        await suite.test('Lost Resolve acknowledgement reads the exact terminal status without replay', async () => {
            await openUnknown({ loseResolveAck: true });
            const loads = state.pageLoads;
            state.mismatch = true;
            await browser.click(resolveApply);
            const unconfirmed = t('network.rebuildPreview.resolveUnconfirmed', 'ru');
            await browser.wait(`document.querySelector('#rebuildPreviewResolution').textContent === ${JSON.stringify(unconfirmed)}`);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), state.id);
            assert.equal(state.readbacks, 0);
            state.mismatch = false;
            await reopenApply();
            await browser.click('#rebuildPreviewLookup');
            await browser.wait(`${boxIs('succeeded')} && !(${visible(resolveApply)})`);
            assert.equal(await browser.evaluate(`document.querySelector('#rebuildPreviewTitle').textContent`),
                t('network.rebuildPreview.applyConfirmed', 'ru'));
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), null);
            assert.equal(state.pageLoads, loads);
            assert.deepEqual(state.mutations, [state.id]);
            assert.deepEqual(state.resolutions, [state.id]);
        });
        for (const loseResolveAck of [false, true]) await suite.test(`async MAIN Resolve renders and settles after ${loseResolveAck ? 'lost' : 'received'} 202`, async () => {
            await openUnknown({ asyncResolve: true, loseResolveAck, route: linkDeploy });
            const loads = state.pageLoads;
            const initialGraphReads = await browser.evaluate('window.fixtureGraphReads');
            assert.equal(initialGraphReads, 1);
            const resolutionText = `document.querySelector('#rebuildPreviewResolution').innerText`;
            const stage = key => JSON.stringify(t(`network.rebuildProgress.stage.${key}`, 'ru'));
            await browser.click(resolveApply);
            await browser.wait(`${resolutionText}.includes(${stage('resolve-observe')})`);
            await browser.evaluate(`document.querySelector('${resolveApply}').click()`);
            state.slowResolveReads = 0;
            state.slowResolvePoll = !loseResolveAck;
            state.recoveryStatus = 'resolve-rollback';
            await browser.wait(`${resolutionText}.includes(${stage('resolve-rollback')}) && ${resolutionText}.includes('2')`, 12_000);
            assert.equal(state.slowResolveReads, loseResolveAck ? 0 : 1);
            state.recoveryStatus = 'resolve-final';
            await browser.wait(`${resolutionText}.includes(${stage('resolve-final')})`);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), state.id);
            state.recoveryStatus = 'rolled-back';
            await browser.wait(`${boxIs('rolled-back')} && !(${visible(resolveApply)})`);
            assert.equal(await browser.evaluate("document.querySelector('#rebuildPreviewTitle').textContent"),
                t('network.rebuildProgress.status.rolled-back', 'ru'));
            await browser.wait(`window.fixtureGraphReads === ${initialGraphReads + 1}`);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('c3.rebuild.pendingApply')`), null);
            assert.equal(state.pageLoads, loads);
            assert.deepEqual(state.mutations, [state.id]);
            assert.deepEqual(state.resolutions, [state.id]);
        });
        for (const route of [linkDeploy, chainDeploy]) await suite.test(`modern source: ${route} recovers the original Apply`, async () => {
            await open('apply', { route });
            await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('40%')`);
            state.phase = 'succeeded'; state.gate.resolve();
            await browser.wait(`${boxIs('succeeded')} && window.fixtureGraphReads === 1`);
            assert.deepEqual(state.mutations, [state.id]);
            assert(state.polls.includes('receipt'));
        });
        await suite.test('ordinary DELETE polls the original ID and renders a red unknown result', async () => {
            await open('delete');
            await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('40%')`);
            state.phase = 'unknown'; state.gate.resolve();
            await browser.wait(`${boxIs('unknown')} && document.querySelector('#rebuildPreviewLookup').offsetWidth > 0`);
            assert.equal(await browser.evaluate(visible(resolveApply)), false);
            assert.equal(await browser.evaluate(`!!document.querySelector('${journal} tbody tr[data-error]')`), true);
            assert.equal(await browser.evaluate(`document.querySelector('${journal}').textContent.includes('${marker}')`), false);
            assert.deepEqual(state.mutations, [state.id]);
        });
        await suite.test('ordinary DELETE ignores another ID and can reconcile its original ID after reload', async () => {
            await open('delete');
            await browser.wait(`${boxIs('running')} && ${indicator}.innerText.includes('40%')`);
            state.phase = 'succeeded'; state.mismatch = true; state.gate.resolve();
            await browser.wait(`${boxIs('unknown')} && document.querySelector('#rebuildPreviewLookup').offsetWidth > 0`);
            await browser.navigate(page);
            await browser.wait(`document.querySelector('#rebuildPreview').open && document.querySelector('#rebuildPreviewLookup').offsetWidth > 0`);
            state.mismatch = false;
            await browser.click('#rebuildPreviewLookup');
            await browser.wait(`${boxIs('succeeded')} && !document.querySelector('#rebuildPreviewLookup').offsetWidth`);
            assert.deepEqual(state.mutations, [state.id]);
            assert(state.polls.includes('delete-receipt'));
            assert(!state.polls.includes('receipt'));
        });
        assert.deepEqual(errors, []);
    } finally {
        state?.gate.resolve();
        state?.resolutionGate?.resolve();
        if (browser.socket?.readyState === 1) {
            await browser.send('browser.close').catch(() => {});
            browser.socket.close();
            await Promise.race([browser.child.exitCode === null ? once(browser.child, 'exit') : Promise.resolve(), sleep(3500)]);
        }
        const ended = await browser.close();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
        assert.deepEqual([ended.exitCode, ended.signalCode, ended.profileRemoved], [0, null, true]);
    }
});
