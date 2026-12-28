'use strict';

// Run with Xvfb in a loopback-only network namespace. Real Firefox/HTTP/EJS/assets;
// task/session/card persistence and installation are modeled below the HTTP boundary.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { renderFile } = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t } = require('../src/middleware/i18n');

const root = join(__dirname, '..');
const base = '/panel/wizard/self-host';
const id = '2ed74f17-6a2c-49ba-924e-8a9bbe1dda18';
const task = `/panel/wizard/progress/${id}`;
const hy = 'a'.repeat(24), xray = 'b'.repeat(24), linkId = 'c'.repeat(24);
const hyName = '<b>Hysteria fixture</b>', linkName = '<img src=x onerror=window.fixtureInjected=1>';
const firstTag = `"${'a'.repeat(64)}"`, freshTag = `"${'b'.repeat(64)}"`;
const fingerprint = `SHA256:${'B'.repeat(42)}E`;
const csrf = 'fixture-csrf';
const url = 'https://subscription.fixture.invalid/sub/fixture-token';
const at = '2026-12-20T12:00:00.000Z', hiddenLine = '<raw fixture setup output>';
const $ = value => `document.querySelector(${JSON.stringify(value)})`;
const row = key => `[data-node-id="${key}"]`;
const start = key => `${row(key)} [data-wizard-start]`;
const dialog = $('#setupIdentityDialog'), approve = '#setupIdentityStart', tofu = '#setupIdentityTofu';
const meter = $('#rebuildOperationProgress'), sub = $('[data-subscription]');
const log = $('[data-setup-live-log]'), logItems = $('[data-setup-live-log] ol');
const nodeLog = id => `${row(id)} [data-wizard-node-log]`;
const nodeItems = id => $(`${nodeLog(id)} ol`);
const fresh = lang => ({ lang, ledger: [], intents: [], writes: 0, form: [], tag: firstTag, port: 22,
    state: 'awaiting', progressState: 'running', stage: 'prepare-access', mode: 'lost',
    nodes: [{ id: hy, name: hyName, type: 'hysteria', state: 'awaiting' },
        { id: xray, name: 'Xray fixture', type: 'xray', state: 'awaiting' }] });
const staticFiles = new Set(['/css/style.min.css', '/css/rebuild-progress.css', '/js/rebuild-operation-progress.js',
    '/js/maintenance-progress.js', '/js/node-setup-identity.js', '/js/wizard-setup.js']);

async function body(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8');
}

test('Firefox wizard: trusted consent, native F5, one POST after dropped body, scoped terminal readback', { timeout: 75000 }, async suite => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(process.env.DISPLAY && process.env.TMPDIR, 'requires Xvfb and private TMPDIR');
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'wizard-browser-'));
    const browser = new Firefox(), errors = [];
    let state = fresh('en');
    const server = createServer(async (req, res) => {
        const { pathname, search } = new URL(req.url, 'http://wizard.fixture.invalid');
        const reply = (status, payload, type = 'application/json', headers) => {
            res.writeHead(status, { 'Cache-Control': 'no-store', 'Content-Type': type, ...headers });
            res.end(type === 'application/json' ? JSON.stringify(payload) : payload);
        };
        try {
            if (req.method === 'GET' && pathname === '/fixture/other-session') {
                return reply(303, {}, 'application/json', { Location: task, 'Set-Cookie': 'fixture=other; Path=/; HttpOnly' });
            }
            if (req.method === 'GET' && pathname === '/fixture/owner-session') {
                return reply(303, {}, 'application/json', { Location: task, 'Set-Cookie': 'fixture=owner; Path=/; HttpOnly' });
            }
            if (req.method === 'GET' && pathname === '/fixture/observer') {
                return reply(200, '<!doctype html><title>Observer fixture</title>', 'text/html');
            }
            if (req.method === 'GET' && staticFiles.has(pathname)) {
                const bytes = readFileSync(join(root, 'public', pathname));
                if (!pathname.endsWith('/style.min.css')) {
                    const version = createHash('sha256').update(bytes).digest('hex').slice(0, 16);
                    assert.equal(search, `?v=${version}`);
                }
                return reply(200, bytes, pathname.endsWith('.css') ? 'text/css' : 'application/javascript');
            }
            if (pathname.startsWith('/panel/')) state.ledger.push([req.method, pathname]);
            const exactOwner = !req.headers.cookie?.includes('fixture=other');
            if (req.method === 'GET' && (pathname === base || pathname === task)) {
                if (!exactOwner) return reply(404, {});
                const lang = state.lang, panelDomain = 'panel.fixture.invalid';
                return reply(200, await renderFile(join(root, 'views/wizard.ejs'), {
                    step: pathname === base ? 'self-host' : 'progress', taskId: id, panelDomain, lang, canPrepareCards: true,
                    csrfToken: csrf, t: key => t(key, lang), defaults: { hyPort: 443, hyDomain: panelDomain, xrayPort: 8443 },
                }), 'text/html');
            }
            if (req.method === 'POST' && pathname === base) {
                assert.ok(exactOwner);
                assert.match(req.headers['content-type'], /^application\/x-www-form-urlencoded/);
                const form = new URLSearchParams(await body(req));
                assert.equal(form.get('_csrf'), csrf);
                assert.equal(form.get('ssh.ip'), 'panel.fixture.invalid');
                assert.equal(form.get('installHysteria'), 'on');
                assert.ok(['setup', 'save-cards'].includes(form.get('selfHostAction')));
                assert.deepEqual(form.getAll('selfHostAction'), [form.get('selfHostAction')]);
                state.form.push(form.get('selfHostAction'));
                return reply(303, {}, 'application/json', { Location: form.get('selfHostAction') === 'setup' ? task : '/panel/nodes' });
            }
            if (pathname === '/panel/nodes' && req.method === 'GET') return reply(200, 'saved', 'text/plain');
            if (req.method === 'GET' && pathname === `${task}/events`) {
                if (!exactOwner) return reply(404, {});
                assert.equal(req.headers.accept, 'text/event-stream');
                if (!state.live) return reply(503, {});
                res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
                const frame = { operationId: id, kind: 'onboarding-wizard', status: 'running',
                    current: { step: 'setup-hysteria', index: 1, count: 2 }, work: { percent: 66 }, events: [],
                    setupLog: [{ at, code: 'core-hysteria-install', stdout: hiddenLine }, { at, code: hiddenLine }],
                    setupNode: { id: hy, setupStage: { step: 'core-install', index: 3, count: 4 },
                        setupLog: [{ at, code: 'core-hysteria-install', stdout: hiddenLine }, { at, code: hiddenLine }] },
                };
                const push = detail => res.write(`event: setup-progress\ndata: ${JSON.stringify(detail)}\n\n`);
                state.pushTerminal = () => push({ ...frame, status: 'succeeded', work: { percent: 100 }, subscription: { url } });
                push(frame);
                return;
            }
            if (req.method === 'GET' && pathname === `${task}/status`) {
                if (!exactOwner) return reply(404, {});
                if (state.statusOffline) return reply(503, {});
                const current = { step: state.stale ? 'prepare-access' : state.stage, index: 1, count: 2, nodeName: hyName };
                const nodes = state.stale ? fresh(state.lang).nodes : state.nodes;
                return reply(200, { taskId: id, state: state.stale ? 'awaiting' : state.state, nodes, progress: {
                    operationId: id, kind: 'onboarding-wizard', status: state.progressState, current,
                    work: { percent: state.state === 'succeeded' ? 100 : 40 },
                    events: [{ ...current, at: '2026-12-20T12:00:00Z', result: 'started' }],
                    setupLog: [{ at, code: 'node-config-ready' }],
                }, subscription: { userId: 'fixture-user', url: state.subscription ?? url } });
            }
            const action = /^\/nodes\/([a-f\d]{24})\/(identity|setup)$/.exec(pathname.slice(task.length));
            if (pathname.startsWith(`${task}/nodes/`) && action) {
                const [, node, operation] = action;
                if (!exactOwner || !state.nodes.some(item => item.id === node)) return reply(404, {});
                if (req.method === 'GET' && operation === 'identity') return reply(200, { status: 'unbound',
                    endpoint: { host: 'node.fixture.invalid', port: state.port, username: 'fixture-admin' }, cardTag: state.tag });
                assert.deepEqual([req.method, operation], ['POST', 'setup']);
                assert.equal(req.headers['x-csrf-token'], csrf);
                assert.equal(req.headers['if-match'], state.tag);
                assert.equal(req.headers['content-type'], 'application/json');
                state.intents.push([node, req.headers['if-match'], JSON.parse(await body(req))]);
                if (state.mode === 'direct-refusal') return reply(409, { code: 'SETUP_IDENTITY_CLASSIC_LINKED',
                    error: 'raw internal message must not be used' });
                if (state.mode === 'async-refusal') {
                    Object.assign(state.nodes[0], { state: 'failed', code: 'SETUP_IDENTITY_LINKED',
                        links: [{ id: linkId, name: linkName }, { id: xray, name: '' }] });
                    return reply(202, { taskId: id });
                }
                state.writes++;
                state.state = 'running';
                Object.assign(state.nodes.find(item => item.id === node), { state: 'running',
                    setupStage: { step: 'core-install', index: 3, count: 4 },
                    setupLog: [{ at, code: node === hy ? 'core-hysteria-install' : 'core-xray-fetch-installer', stdout: hiddenLine },
                        { at, code: hiddenLine }, { at: 'invalid', code: 'agent-start-ready' }],
                });
                state.stage = node === hy ? 'setup-hysteria' : 'setup-xray';
                if (state.mode === 'lost') {
                    // Headers prove delivery started; an incomplete body is not an acknowledgement.
                    res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': 100, 'Cache-Control': 'no-store' });
                    res.write('{');
                    state.cut = () => res.destroy();
                    return;
                }
                return reply(202, { taskId: id });
            }
            if (pathname.startsWith('/panel/')) assert.fail(`unexpected panel request: ${req.method} ${pathname}`);
            return reply(404, {});
        } catch (e) { errors.push(e.message); if (!res.headersSent) reply(500, {}); else res.destroy(); }
    });

    const postCount = () => state.ledger.filter(([method, path]) => method === 'POST' && path.endsWith('/setup')).length;
    const setupReads = () => state.ledger.filter(([method, path]) => method === 'GET' && path.endsWith('/identity')).map(([,path]) => path);
    const countScreens = () => state.ledger.filter(([method, path]) => method === 'GET' && path === task).length;
    const waitStage = (step, status = 'running') => browser.wait(`!${meter}.hidden && ${meter}.dataset.status === ${JSON.stringify(status)} &&
        ${meter}.innerText.includes(${JSON.stringify(t('network.maintenanceProgress.' + step, state.lang))})`, 5000);
    const open = async key => {
        await browser.click(start(key));
        await browser.wait(`${dialog}.open && ${dialog}.dataset.status === 'unbound'`, 4000);
    };
    const reload = async () => {
        const before = countScreens();
        await browser.evaluate('void (window.fixtureBeforeF5 = true)');
        execFileSync('xdotool', ['search', '--sync', '--onlyvisible', '--pid', String(browser.child.pid), '--limit', '1',
            '--class', 'firefox', 'windowfocus', '--sync', 'key', 'F5'], { timeout: 3000 });
        await browser.wait(`!window.fixtureBeforeF5 && document.readyState === 'complete' &&
            performance.getEntriesByType('navigation')[0].type === 'reload'`, 5000);
        assert.equal(countScreens(), before + 1);
    };
    const countClick = selector => browser.evaluate(`(window.fixtureClick = window.fixtureClick || [],
        ${$(selector)}.addEventListener('click', event => window.fixtureClick.push(event.isTrusted), {once:true}), true)`);

    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        const origin = `http://127.0.0.1:${server.address().port}`;
        await browser.start(scratch, { headless: false });
        await suite.test('default native form, fresh consent across F5, lost reply and sequential terminal link', async () => {
            await browser.navigate(origin + base);
            assert.equal(await browser.evaluate(`${$('#wizard-setup-btn')}?.value`), 'setup', 'Rebuild must render the default Setup submitter');
            await browser.click('#chk-xray');
            assert.deepEqual(state.form, []);
            // Enter on a native text control selects the first submitter.
            await browser.evaluate(`(${$('input[name="ssh.ip"]')}.focus(), true)`);
            await browser.send('input.performActions', { context: browser.context, actions: [{ type: 'key', id: 'keyboard',
                actions: [{ type: 'keyDown', value: '\uE007' }, { type: 'keyUp', value: '\uE007' }] }] });
            await browser.wait(`location.pathname === ${JSON.stringify(task)} && Boolean(${$(start(hy))})`, 5000);
            assert.deepEqual(state.form, ['setup']);
            assert.deepEqual(setupReads(), []);
            assert.equal(postCount(), 0);
            assert.equal(await browser.evaluate(`${sub}.hasAttribute('href')`), false, 'no result before completion');
            assert.equal(await browser.evaluate(`Boolean(${$(start(xray))})`), false);
            await open(hy);
            assert.equal(await browser.evaluate(`${dialog}.querySelector('[data-port]').textContent`), '22');
            assert.ok((await browser.evaluate(`${dialog}.innerText`)).includes(hyName));
            assert.equal(await browser.evaluate(`${dialog}.querySelector('h3 b') === null`), true);
            assert.equal(await browser.evaluate(`${$(approve)}.disabled`), true);
            await browser.click(tofu);
            await browser.click('#setupIdentityCancel');
            await browser.wait(`!${dialog}.open`);
            assert.equal(postCount(), 0);
            await open(hy);
            await browser.click(tofu);
            state.port = 2022;
            state.tag = freshTag;
            await reload();
            assert.equal(postCount(), 0);
            assert.deepEqual(setupReads(), [`${task}/nodes/${hy}/identity`, `${task}/nodes/${hy}/identity`]);
            await open(hy);
            assert.equal(await browser.evaluate(`${$(tofu)}.checked || !${$(approve)}.disabled`), false);
            assert.equal(await browser.evaluate(`${dialog}.querySelector('[data-port]').textContent`), '2022');
            await browser.click(tofu);
            await countClick(approve);
            state.live = true;
            state.statusOffline = true;
            await browser.click(approve);
            await waitStage('setup-hysteria');
            assert.equal(await browser.evaluate(`${meter}.innerText.includes('66%')`), true);
            assert.equal(await browser.evaluate(`${log}.open`), false);
            await browser.click('[data-setup-live-log] summary');
            await browser.wait(`${log}.open && ${logItems}.innerText.includes(${JSON.stringify(t('nodes.setupLiveLog.core-hysteria-install', 'en'))})`);
            assert.equal(await browser.evaluate(`${logItems}.childElementCount`), 1);
            assert.equal(await browser.evaluate(`${log}.textContent.includes(${JSON.stringify(hiddenLine)})`), false);
            await browser.wait(`${nodeItems(hy)}?.textContent.includes(${JSON.stringify(t('nodes.setupLiveLog.core-hysteria-install', 'en'))})`, 3000);
            assert.deepEqual(await browser.evaluate(`[${nodeItems(hy)}.childElementCount, ${nodeItems(xray)}.childElementCount]`), [1, 0]);
            state.pushTerminal();
            await sleep(200);
            assert.equal(await browser.evaluate(`${meter}.innerText.includes('66%') && !${sub}.hasAttribute('href')`), true);
            assert.equal(postCount(), 1);
            assert.deepEqual(await browser.evaluate('window.fixtureClick'), [true]);
            assert.deepEqual(state.intents, [[hy, freshTag, { identity: { trustOnFirstUse: true } }]]);
            state.live = false;
            state.cut();
            state.stale = true; // A read that cannot yet see admission must not reopen the original action.
            state.statusOffline = false;
            await reload();
            await waitStage('prepare-access');
            await browser.wait(`${logItems}.textContent.includes(${JSON.stringify(t('nodes.setupLiveLog.node-config-ready', 'en'))})`);
            assert.equal(await browser.evaluate(`${log}.open`), false);
            assert.equal(postCount(), 1);
            assert.equal(await browser.evaluate(`Boolean(${$('[data-wizard-start]')})`), false);
            state.stale = false;
            await waitStage('setup-hysteria');
            assert.equal(postCount(), 1);
            await browser.wait(`${nodeItems(hy)}?.textContent.includes(${JSON.stringify(t('nodes.setupLiveLog.core-hysteria-install', 'en'))})`, 3000);
            assert.equal(await browser.evaluate(`${$(`${row(hy)} [data-wizard-node-stage]`)}.textContent`),
                'Step 3 of 4 · Install core');
            assert.deepEqual(await browser.evaluate(`[${nodeItems(hy)}.childElementCount, ${nodeItems(xray)}.childElementCount]`), [1, 0]);
            assert.equal(await browser.evaluate(`${$(nodeLog(hy))}.textContent.includes(${JSON.stringify(hiddenLine)})`), false);
            assert.equal(await browser.evaluate(`${$(nodeLog(hy))}.open`), false);
            await browser.click(`${nodeLog(hy)} summary`);
            await browser.wait(`${$(nodeLog(hy))}.open`);
            await browser.evaluate(`void (window.fixtureOpenLog = ${$(nodeLog(hy))})`);
            state.nodes[0].setupLog.push({ at, code: 'node-config-ready' }, { at, code: 'agent-transfer', fileBytes: 12_345_678 });
            await browser.wait(`${nodeItems(hy)}.innerText.includes(${JSON.stringify(t('nodes.setupLiveLog.node-config-ready', 'en'))})`, 3000);
            assert.equal(await browser.evaluate(`${$(nodeLog(hy))} === window.fixtureOpenLog && window.fixtureOpenLog.open && !${$(nodeLog(xray))}.open`), true);
            assert.equal(await browser.evaluate(`Boolean(${$('[data-wizard-start]')})`), false);
            const fileSize = 'File size: 12,345,678\u00a0bytes';
            await browser.wait(`${nodeItems(hy)}.innerText.includes(${JSON.stringify(fileSize)})`);
            for (const width of [390, 1440]) {
                await browser.send('browsingContext.setViewport', { context: browser.context,
                    viewport: { width, height: width === 390 ? 820 : 1000 }, devicePixelRatio: 1 });
                assert.equal(await browser.evaluate(`(() => {
                    const item = ${nodeItems(hy)}.lastElementChild;
                    item.scrollIntoView({ block: 'center', behavior: 'instant' });
                    const rect = item.getBoundingClientRect();
                    return item.checkVisibility() && rect.left >= 0 && rect.right <= innerWidth;
                })()`), true);
                if (process.env.C3_OPERATOR_WINDOW_SCREENSHOTS) {
                    const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                    writeFileSync(join(process.env.C3_OPERATOR_WINDOW_SCREENSHOTS, `wizard-agent-size-en-dark-${width}.png`),
                        Buffer.from(data, 'base64'), { flag: 'wx' });
                }
            }
            const marker = await browser.evaluate('JSON.stringify(sessionStorage)');
            for (const forbidden of [url, freshTag.slice(1, -1), 'trustOnFirstUse', csrf]) assert.ok(!marker.includes(forbidden));
            state.nodes[0].state = 'succeeded';
            state.state = 'awaiting';
            await browser.wait(`Boolean(${$(start(xray))})`, 5000);
            assert.equal(await browser.evaluate(`Boolean(${$(start(hy))})`), false);
            await open(xray);
            await browser.fill('#setupIdentityFingerprint', fingerprint);
            state.mode = 'accepted';
            await browser.click(approve);
            await waitStage('setup-xray');
            assert.deepEqual(state.intents[1], [xray, freshTag, { identity: { fingerprint } }]);
            state.nodes[1].state = 'succeeded';
            state.state = state.progressState = 'succeeded';
            state.stage = 'complete-onboarding';
            await waitStage('complete-onboarding', 'succeeded');
            assert.equal(await browser.evaluate(`${sub}.checkVisibility()`), true);
            assert.deepEqual(await browser.evaluate(`[${sub}.textContent, ${sub}.href]`), [url, url]);
            await reload();
            await waitStage('complete-onboarding', 'succeeded');
            assert.deepEqual(await browser.evaluate(`[${sub}.textContent, ${sub}.href, sessionStorage.length]`), [url, url, 0]);
            await browser.wait(`${nodeItems(hy)}.textContent.includes(${JSON.stringify(t('nodes.setupLiveLog.node-config-ready', 'en'))}) &&
                ${nodeItems(xray)}.textContent.includes(${JSON.stringify(t('nodes.setupLiveLog.core-xray-fetch-installer', 'en'))})`);
            assert.deepEqual(await browser.evaluate(`[${nodeItems(hy)}.childElementCount, ${nodeItems(xray)}.childElementCount]`), [3, 1]);
            assert.ok(await browser.evaluate(`${nodeItems(hy)}.textContent.includes(${JSON.stringify(fileSize)})`));
            const terminalReads = state.ledger.length;
            await sleep(1700);
            assert.equal(state.ledger.length, terminalReads, 'terminal status stops the polling loop');
            assert.deepEqual([postCount(), state.writes], [2, 2]);
            assert.deepEqual(setupReads(), [hy, hy, hy, xray].map(node => `${task}/nodes/${node}/identity`));
            state.subscription = 'javascript:window.fixtureInjected=1';
            await reload();
            await waitStage('complete-onboarding', 'succeeded');
            assert.equal(await browser.evaluate(`${sub}.hasAttribute('href') || ${sub}.checkVisibility()`), false);
            try {
                await browser.navigate(origin + '/fixture/other-session');
                await reload();
                assert.equal(await browser.evaluate(`Boolean(${sub})`), false);
                // Firefox's privileged JSON viewer is not a same-origin document.
                // Keep the foreign session cookie and probe from a normal page.
                await browser.navigate(origin + '/fixture/observer');
                assert.equal(await browser.evaluate(`(await fetch(${JSON.stringify(`${task}/events`)}, {headers: {Accept: 'text/event-stream'}})).status`), 404);
            } finally {
                await browser.navigate(origin + '/fixture/owner-session');
            }
            assert.deepEqual(errors, []);
            console.log(JSON.stringify({ phase: 'lost-then-terminal', reload: 'native-F5', setupPosts: postCount(), modeledWrites: state.writes,
                statusReads: state.ledger.filter(([, path]) => path === `${task}/status`).length,
                streamReads: state.ledger.filter(([method, path]) => method === 'GET' && path === `${task}/events`).length,
                scopedIdentityReads: setupReads().length }));
        });
        await suite.test('secondary native form saves without sending Setup', async () => {
            state = fresh('ru');
            await browser.navigate(origin + base);
            await browser.click('#save-cards-btn');
            await browser.wait("location.pathname === '/panel/nodes'", 5000);
            assert.deepEqual(state.form, ['save-cards']);
            assert.deepEqual([postCount(), setupReads().length, state.writes], [0, 0, 0]);
        });
        for (const lang of ['ru', 'en', 'zh-CN']) await suite.test(`localized cascade refusal, no install (${lang})`, async () => {
            state = fresh(lang);
            await browser.navigate(origin + task);
            await browser.wait(`Boolean(${$(start(hy))})`, 5000);
            state.mode = 'direct-refusal';
            await open(hy);
            await browser.click(tofu);
            await browser.click(approve);
            const failure = $(`${row(hy)} .alert-error`);
            const generic = t('errors.SETUP_IDENTITY_CLASSIC_LINKED', lang);
            await browser.wait(`${failure}?.textContent === ${JSON.stringify(generic)} && Boolean(${$(start(hy))})`, 5000);
            assert.deepEqual([postCount(), state.writes], [1, 0]);
            state.mode = 'async-refusal';
            await open(hy);
            assert.equal(await browser.evaluate(`${$(tofu)}.checked`), false);
            await browser.click(tofu);
            await browser.click(approve);
            const named = `${t('errors.SETUP_IDENTITY_LINKED', lang)} ${t('nodes.setupIdentity.dependentLinks', lang)} ${linkName}, ${xray}`;
            await browser.wait(`${failure}?.textContent === ${JSON.stringify(named)}`, 5000);
            assert.equal(await browser.evaluate(`${failure}.querySelector('img') === null && !window.fixtureInjected`), true);
            assert.equal(await browser.evaluate(`${$('[data-wizard-fallback]')}.checkVisibility()`), true);
            await reload();
            await browser.wait(`${failure}?.textContent === ${JSON.stringify(named)}`, 5000);
            assert.deepEqual([postCount(), state.writes], [2, 0]);
            assert.deepEqual(errors, []);
        });
    } finally {
        if (browser.socket?.readyState === 1) {
            await browser.send('browser.close').catch(() => {});
            browser.socket.close();
            if (browser.child.exitCode === null && browser.child.signalCode === null) {
                await Promise.race([once(browser.child, 'exit'), sleep(3500)]);
            }
        }
        const ending = await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
        assert.deepEqual([ending.exitCode, ending.signalCode, ending.profileRemoved], [0, null, true]);
        console.log(JSON.stringify({ phase: 'closed', exitCode: ending.exitCode, profileRemoved: ending.profileRemoved }));
    }
});
