'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

// Private loopback only; actual node form, CSS and asset bytes in stock Firefox.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, createHmac, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t, getLocale } = require('../src/middleware/i18n');

const root = join(__dirname, '..');
const nodeId = '1'.repeat(24), peer = '2'.repeat(24), csrf = 'A'.repeat(43);
const pathFor = id => `/panel/nodes/${id}`, base = `${pathFor(nodeId)}/setup/`;
const eventsFor = id => `${pathFor(nodeId)}/setup/${id}/events`;
const at = '2026-12-01T12:00:00.000Z', hiddenLine = '<b>private Setup fixture output</b>';
const transfer = { at, code: 'agent-transfer', fileBytes: 12_345_678 };
const fileSizeLabel = lang => t('nodes.setupFileSize', lang).replace('{bytes}', new Intl.NumberFormat(lang).format(transfer.fileBytes));
const secret = 'fixture-session-signing-key';
const tabScope = who => createHmac('sha256', secret)
    .update(JSON.stringify(['node-setup-tab-v1', who, 'fixture-admin'])).digest('hex');
const ownerKey = `c3.rebuild.pendingSetup:${tabScope('owner')}:${nodeId}`;
const asset = '/js/rebuild-operation-progress.js', code = readFileSync(join(root, 'public', asset));
const version = createHash('sha256').update(code).digest('hex').slice(0, 16);
const identityAsset = '/js/node-setup-identity.js';
const identityCode = readFileSync(join(root, 'public', identityAsset));
const identityVersion = createHash('sha256').update(identityCode).digest('hex').slice(0, 16);
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const $ = s => `document.querySelector(${JSON.stringify(s)})`;
const meter = $('#rebuildOperationProgress'), button = $('#btnSetup');
const notice = $('[data-setup-observation]');
const ipv6Path = '/fixture-ipv6', savedV6 = '2001:db8::9', detectedV6 = '2001:db8::1234:5678:abcd:edff:1234';
const log = $('[data-setup-live-log]'), logItems = $('[data-setup-live-log] ol');
const visible = status => `!${meter}.hidden && ${meter}.dataset.status === '${status}'`;
const setupDialog = $('#setupIdentityDialog'), submit = '#setupIdentityStart', cancel = '#setupIdentityCancel';
const consent = '#setupIdentityTofu', fingerprint = '#setupIdentityFingerprint';
const pinnedFingerprint = 'SHA256:' + 'A'.repeat(43);
const expectedFingerprint = 'SHA256:' + 'B'.repeat(42) + 'E';
const cardTag = '"' + 'a'.repeat(64) + '"', newTag = '"' + 'b'.repeat(64) + '"';
const endpoint = { host: '2001:db8::9', port: 2222, username: 'fixtureadmin' };
const cardStatus = status => `${$('#setupIdentityCard')}?.dataset.status === '${status}'`;

test('Firefox: Auto Setup binds SSH consent to the saved card and never replays on reload', { timeout: 95000 }, async suite => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'setup-browser-'));
    const browser = new Firefox(), errors = [];
    let state;
    const makeServer = () => createServer(async (req, res) => {
        const { pathname, search } = new URL(req.url, 'http://fixture.invalid');
        const who = /(?:^|; )fixture=foreign(?:;|$)/.test(req.headers.cookie ?? '') ? 'foreign' : 'owner';
        const send = (status, body, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' && typeof body !== 'string' ? JSON.stringify(body) : body);
        };
        try {
            if (req.method === 'GET' && pathname === ipv6Path) {
                const { lang } = state;
                const card = await ejs.renderFile(join(root, 'views/partials/node-form/basic.ejs'), {
                    t: key => t(key, lang), groups: [], node: { _id: nodeId, type: 'xray', ipv6: savedV6 },
                    c3Rebuild: true, csrfToken: csrf,
                });
                return send(200, `<!doctype html><html lang="${lang}"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/css/style.min.css"><main>${card}</main>`, 'text/html; charset=utf-8');
            }
            if (req.method === 'POST' && pathname === `${pathFor(nodeId)}/detect-ipv6`) {
                assert.equal(who, 'owner');
                assert.equal(req.headers['x-csrf-token'], csrf);
                const chunks = [];
                for await (const chunk of req) chunks.push(chunk);
                assert.equal(Buffer.concat(chunks).toString(), '{}');
                state.detects.push(state.detection);
                if (state.detection === 'error') return send(502, { success: false });
                return send(200, { success: true, toolMissing: false, addresses: state.detection === 'empty' ? [] : [savedV6, detectedV6] });
            }
            if (req.method === 'GET' && [pathFor(nodeId), pathFor(peer)].includes(pathname)) {
                const selected = pathname.slice(-24), { lang } = state;
                const html = await ejs.renderFile(join(root, 'views/node-form.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), csrfToken: csrf, setupTabScope: tabScope(who),
                    node: { _id: selected, name: 'Fixture portal', type: 'xray', active: true, groups: [],
                        cascadeRole: 'portal', ssh: { password: 'fixture-placeholder' } },
                    groups: [], cascadeLinks: [], candidateNodes: [], error: null, panelDomain: '', panelAcmeEmail: '', lastInitScript: '', baseUrl: '',
                });
                assert.ok(html.includes(`${asset}?v=${version}"`));
                assert.ok(html.includes(`${identityAsset}?v=${identityVersion}"`));
                state.pages.push([who, selected]);
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(200, `<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}`, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && pathname === asset) {
                assert.equal(search, `?v=${version}`);
                return send(200, code, 'text/javascript');
            }
            if (req.method === 'GET' && pathname === identityAsset) {
                assert.equal(search, `?v=${identityVersion}`);
                return send(200, identityCode, 'text/javascript');
            }
            if (req.method === 'GET' && [pathFor(nodeId), pathFor(peer)].some(path => pathname === `${path}/setup-identity`)) {
                const { identity, identityGate } = state;
                state.identityReads.push(pathname);
                if (identityGate) await identityGate.promise;
                if (identity === 'unavailable') return send(503, {});
                if (identity === 'invalid-endpoint') return send(409, { code: 'SETUP_IDENTITY_REVIEW' });
                if (identity === 'malformed') return send(200, '{');
                if (identity === 'pinned') return send(200, { status: identity, endpoint, cardTag: newTag,
                    pinnedFingerprint, trustSource: state.laterFailed ? 'fingerprint' : 'tofu' });
                if (identity === 'bad-pin') return send(200, { status: 'pinned', endpoint, cardTag: newTag });
                if (identity === 'bad-tag') return send(200, { status: 'unbound', endpoint, cardTag: cardTag.slice(1) });
                if (identity === 'bad-port') return send(200, { status: 'unbound', endpoint: { ...endpoint, port: '2222' }, cardTag });
                if (identity === 'changed') return send(200, { status: 'unbound', endpoint: { ...endpoint, port: 2022 }, cardTag: newTag });
                return send(200, { status: identity, endpoint, cardTag });
            }
            if (req.method === 'GET' && /^\/(css|js|img)\//.test(pathname)) {
                const type = pathname.endsWith('.js') ? 'text/javascript' : pathname.endsWith('.css') ? 'text/css' : 'image/svg+xml';
                try { return send(200, readFileSync(join(root, 'public', pathname)), type); } catch { return send(404, {}); }
            }
            if (req.method === 'POST') {
                assert.equal(pathname, `${pathFor(nodeId)}/setup`);
                assert.equal(who, 'owner');
                assert.equal(req.headers['x-csrf-token'], csrf);
                assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                assert.match(req.headers['x-rebuild-operation-id'], uuid);
                const chunks = [];
                for await (const chunk of req) chunks.push(chunk);
                const raw = Buffer.concat(chunks).toString('utf8');
                state.id = req.headers['x-rebuild-operation-id'];
                state.posts.push(state.id);
                state.intents.push([req.headers['if-match'], raw && JSON.parse(raw)]);
                if (state.identity === 'pinned') return send(200, { success: true, message: hiddenLine, logs: [hiddenLine] });
                assert.equal(req.headers['content-type'], 'application/json');
                if (state.refuse) return send(state.refuseLinks ? 409 : 412, { success: false, code: state.refuse,
                    error: 'raw secret <b>ignored</b>', links: state.refuseLinks });
                if (state.uncertainIdentity) {
                    state.identity = 'unavailable';
                    return send(503, { success: false, code: 'SETUP_IDENTITY_OUTCOME_UNKNOWN',
                        identity: { status: 'pinned', pinnedFingerprint } });
                }
                if (state.laterFailed) {
                    state.identity = 'pinned';
                    return send(502, { success: false, error: '<b>Setup failed after enrollment</b>', identity: { status: 'pinned', pinnedFingerprint } });
                }
                res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 100 });
                res.write('{');
                await state.gate.promise;
                return res.destroy();
            }
            if (req.method === 'GET' && /^\/panel\/nodes\/[^/]+\/setup\/[^/]+\/events$/.test(pathname)) {
                state.eventReads.push([who, pathname]);
                if (pathname !== eventsFor(state.id) || who !== 'owner') return send(404, {});
                assert.equal(req.headers.accept, 'text/event-stream');
                if (!state.live) return send(503, {});
                const reconnect = state.eventReads.length === 2;
                assert.equal(req.headers['last-event-id'], reconnect ? state.firstEventId : undefined);
                if (reconnect) await state.reconnect.promise;
                if (res.destroyed) return;
                state.reply = 'missing'; // The 45% stage and first log cannot come from the JSON journal.
                res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
                if (reconnect) {
                    // Stock SSE suppresses an unchanged Last-Event-ID snapshot and sends a heartbeat instead.
                    res.write(': heartbeat\n\n');
                    await state.reconnectFrame.promise;
                    if (res.destroyed) return;
                }
                const code = reconnect ? 'core-xray-prepare' : 'ssh-ready';
                const snapshot = JSON.stringify({ operationId: state.id, nodeId, kind: 'node-setup',
                    status: 'running', percent: reconnect ? 46 : 45, completed: 2, total: 5,
                    current: { step: 'core-install', index: 1, count: 1 }, events: [],
                    setupLog: [...(reconnect ? [{ at, code: 'ssh-ready' }] : []), { at, code, stdout: hiddenLine }, ...(reconnect ? [transfer] : []), { at, code: hiddenLine }],
                });
                const eventId = createHash('sha256').update(snapshot).digest('hex');
                res.write(`retry: 150\nid: ${eventId}\nevent: setup-progress\ndata: ${snapshot}\n\n`);
                if (!reconnect) {
                    state.firstEventId = eventId;
                    state.dropEvents = () => res.end();
                }
                return; // Keep this response open until the test cuts it or F5 closes it.
            }
            if (req.method === 'GET' && pathname.startsWith(base)) {
                const mode = state.reply, id = pathname.slice(base.length, -'/journal'.length);
                assert.equal(pathname, base + id + '/journal');
                assert.match(id, uuid);
                state.reads.push([who, id, mode]);
                if (id !== state.id || who !== 'owner' || mode === 'missing') return send(404, {});
                if (mode === 'unavailable') return send(503, {});
                if (mode === 'malformed') return send(200, '{');
                const done = ['wrong-id', 'wrong-node', 'wrong-kind', 'success'].includes(mode);
                const current = { step: done ? 'finish' : mode === 'refused' ? 'snapshot' : 'identity', index: 1, count: 1, nodeName: '<script>unsafe name</script>' };
                return send(200, { operationId: mode === 'wrong-id' ? randomUUID() : id,
                    nodeId: mode === 'wrong-node' ? peer : nodeId, kind: mode === 'wrong-kind' ? 'apply' : 'node-setup',
                    status: done ? 'succeeded' : mode === 'refused' ? 'failed' : mode === 'unknown' ? 'unknown' : 'running',
                    ...(mode === 'refused' && { error: 'refused' }),
                    completed: done ? 5 : 2, percent: done ? 100 : 40, total: 5,
                    current, events: [{ at: '2026-12-01T12:00:00Z', ...current, result: done ? 'succeeded' : 'started' }],
                    setupLog: [{ at, code: 'node-config-ready' }, transfer,
                        { ...transfer, fileBytes: '12345678' }, { ...transfer, code: 'agent-fetch' }],
                });
            }
            return send(404, {});
        } catch (err) { errors.push(err.message); if (!res.headersSent) send(500, {}); else res.destroy(); }
    });
    let server = makeServer();
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address();
    const origin = `http://127.0.0.1:${port}`;
    const page = origin + pathFor(nodeId);
    const fresh = (lang, identity = 'unbound') => ({ lang, identity, reply: 'running', gate: withResolversForTest(),
        reconnect: withResolversForTest(), reconnectFrame: withResolversForTest(),
        posts: [], intents: [], reads: [], eventReads: [], identityReads: [], pages: [], detects: [] });
    const setViewport = (width, height) => browser.send('browsingContext.setViewport', {
        context: browser.context, viewport: { width, height }, devicePixelRatio: 1,
    });
    const variants = async (kind, lang, selector) => {
        for (const width of [390, 1440]) {
            await setViewport(width, width === 390 ? 820 : 1000);
            const info = await browser.evaluate(`(() => {
                const item = document.querySelector(${JSON.stringify(selector)});
                item.scrollIntoView({ block: 'center', behavior: 'instant' });
                const rect = item.getBoundingClientRect();
                return { width: innerWidth, background: getComputedStyle(document.body).backgroundColor,
                    visible: item.checkVisibility() && rect.left >= 0 && rect.right <= innerWidth && item.scrollWidth <= item.clientWidth };
            })()`);
            assert.deepEqual(info, { width, background: 'rgb(10, 10, 11)', visible: true }, `${kind} ${lang} ${width} dark`);
            if (width === 390 && kind.endsWith('-size')) {
                const number = new Intl.NumberFormat(lang).format(transfer.fileBytes);
                const unit = { en: 'bytes', ru: 'Б', 'zh-CN': '字节' }[lang];
                const size = `${number}\u00a0${unit}`;
                const layout = await browser.evaluate(`(() => {
                    const size = ${JSON.stringify(size)};
                    for (const row of document.querySelector(${JSON.stringify(selector)}).children) {
                        const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
                        for (let text; (text = walker.nextNode());) {
                            const start = text.data.indexOf(size);
                            if (start < 0) continue;
                            const range = new Range();
                            range.setStart(text, start);
                            range.setEnd(text, start + size.length);
                            const rects = [...range.getClientRects()].filter(rect => rect.width > 0);
                            return { lines: new Set(rects.map(rect => rect.top)).size, width: innerWidth };
                        }
                    }
                    return null;
                })()`);
                assert.deepEqual(layout, { lines: 1, width }, `${kind} ${lang}: size must use NBSP and fit on one line`);
            }
            const output = process.env.C3_OPERATOR_WINDOW_SCREENSHOTS;
            if (output) {
                const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
                writeFileSync(join(output, `${kind}-${lang}-dark-${width}.png`), Buffer.from(data, 'base64'), { flag: 'wx' });
            }
        }
    };
    const openSetup = async status => {
        await browser.click('#btnSetup');
        await browser.wait(`${setupDialog}?.open && ${setupDialog}.dataset.status === '${status}'`, 4000);
    };
    const dismiss = async () => {
        await browser.click(cancel);
        await browser.wait(`!${setupDialog}.open`);
    };
    const blocked = async id => {
        assert.equal(await browser.evaluate(`${button}.disabled`), true);
        await browser.evaluate('void setupNode()');
        assert.deepEqual(state.posts, [id]);
    };
    const waitRead = async (mode, after = 0) => {
        for (let i = 0; i < 90; i++) {
            if (state.reads.slice(after).some(([who, id, value]) => who === 'owner' && id === state.id && value === mode)) return;
            await sleep(25);
        }
        assert.fail(`No Setup journal GET for ${mode}: ${JSON.stringify(state.reads)}`);
    };
    // BiDi key actions target the page and do not trigger Firefox chrome F5.
    // CI can use the native reload command; xvfb-run exercises the real key.
    const useF5 = Boolean(process.env.DISPLAY);
    const reload = async () => {
        const count = state.pages.length;
        await browser.evaluate('void (window.fixtureBeforeReload = true)');
        if (useF5) {
            execFileSync('xdotool', ['search', '--sync', '--onlyvisible', '--pid', String(browser.child.pid),
                '--limit', '1', '--class', 'firefox', 'windowfocus', '--sync', 'key', 'F5'], { timeout: 3000 });
        } else {
            await browser.send('browsingContext.reload', { context: browser.context, wait: 'complete' });
        }
        await browser.wait(`!window.fixtureBeforeReload && document.readyState === 'complete' &&
            performance.getEntriesByType('navigation')[0].type === 'reload'`, 5000);
        assert.equal(state.pages.length, count + 1);
    };
    try {
        await browser.start(scratch, { headless: !useF5 });
        for (const lang of ['en', 'ru', 'zh-CN']) await suite.test(lang, async () => {
            // Dispose the previous document before swapping the fixture journal.
            // Its second Setup may still have a scheduled status read.
            await browser.navigate('about:blank');
            state = fresh(lang);
            try {
                await browser.navigate(origin + ipv6Path); // Same origin, no Setup watcher before clearing storage.
                await browser.evaluate(`(document.cookie = 'fixture=owner;path=/', sessionStorage.clear(), true)`);
                await browser.navigate(page);
                await browser.evaluate('(window.confirm = () => false, true)');
                await browser.wait(cardStatus('unbound'), 4000);
                assert.deepEqual(state.posts, []);
                await openSetup('unbound');
                for (const value of Object.values(endpoint)) assert.ok((await browser.evaluate(`${setupDialog}.innerText`)).includes(String(value)));
                assert.equal(await browser.evaluate(`${$(consent)}.checked`), false);
                assert.equal(await browser.evaluate(`${$(submit)}.disabled`), true);
                await browser.click(consent);
                await dismiss();
                assert.deepEqual(state.posts, []);
                assert.equal(await browser.evaluate(`sessionStorage.getItem(${JSON.stringify(ownerKey)})`), null);
                await openSetup('unbound');
                assert.equal(await browser.evaluate(`${$(consent)}.checked`), false);
                await browser.click(consent);
                state.live = true;
                await browser.click(submit);
                await browser.wait(`${visible('running')} && ${meter}.innerText.includes('45%')`, 5000);
                const id = state.id, oldReads = state.reads.length;
                assert.deepEqual(state.posts, [id]);
                assert.deepEqual(state.eventReads, [['owner', eventsFor(id)]]);
                assert.deepEqual(state.intents, [[cardTag, { identity: { trustOnFirstUse: true } }]]);
                assert.equal(await browser.evaluate(cardStatus('pinned')), false);
                assert.equal(await browser.evaluate(`${log}.open`), false);
                await browser.click('[data-setup-live-log] summary');
                const liveLabel = t('nodes.setupLiveLog.ssh-ready', lang);
                await browser.wait(`${log}.open && ${logItems}.innerText.includes(${JSON.stringify(liveLabel)})`);
                assert.equal(await browser.evaluate(`${logItems}.childElementCount`), 1);
                assert.equal(await browser.evaluate(`${log}.textContent.includes(${JSON.stringify(hiddenLine)})`), false);
                state.dropEvents();
                const interrupted = JSON.stringify(t('network.rebuildProgress.observationInterrupted', lang));
                await browser.wait(`${notice}.textContent.includes(${interrupted}) && ${meter}.innerText.includes('45%')`);
                assert.ok(await browser.evaluate(`/\\d/u.test(${notice}.textContent)`));
                await blocked(id);
                await variants('setup', lang, '#rebuildOperationProgress');
                await setViewport(1440, 1000);
                state.reconnect.resolve();
                await browser.wait(`${notice}.textContent === '' && ${meter}.innerText.includes('45%')`);
                await waitRead('missing', state.reads.length);
                assert.equal(await browser.evaluate(`${notice}.textContent`), '');
                assert.equal(await browser.evaluate(`${logItems}.childElementCount`), 1);
                await blocked(id);
                state.reconnectFrame.resolve();
                await browser.wait(`${meter}.innerText.includes('46%') && ${logItems}.innerText.includes(${JSON.stringify(t('nodes.setupLiveLog.core-xray-prepare', lang))})`, 6500);
                await waitRead('missing', state.reads.length);
                assert.equal(await browser.evaluate(`${notice}.textContent`), '');
                assert.equal(await browser.evaluate(`${logItems}.childElementCount`), 3);
                await browser.wait(`${logItems}.innerText.includes(${JSON.stringify(fileSizeLabel(lang))})`);
                await variants('setup-reconnected-size', lang, '[data-setup-live-log] ol');
                await browser.click('[data-setup-live-log] summary');
                await browser.wait(`!${log}.open`);
                state.live = false;
                state.reply = 'unavailable';
                const closing = new Promise(resolve => server.close(resolve));
                server.closeAllConnections();
                await closing;
                server = makeServer(); // New HTTP instance, original operation journal retained by the fixture.
                server.listen(port, '127.0.0.1');
                await once(server, 'listening');
                if (lang === 'ru') await setViewport(390, 820);
                await reload();
                state.gate.resolve();
                await browser.wait(`${notice}.textContent.includes(${interrupted}) && ${notice}.textContent.includes(${JSON.stringify(t('network.rebuildProgress.observationNotSeen', lang))})`);
                await blocked(id);
                const firstTab = browser.context;
                const { context: secondTab } = await browser.send('browsingContext.create', { type: 'tab', background: true });
                try {
                    browser.context = secondTab;
                    await browser.navigate(page);
                    assert.equal(await browser.evaluate(`sessionStorage.getItem(${JSON.stringify(ownerKey)})`), null);
                    assert.equal(await browser.evaluate(`${meter}.hidden`), true);
                    assert.deepEqual(state.posts, [id]);
                } finally {
                    browser.context = firstTab;
                    await browser.send('browsingContext.close', { context: secondTab });
                    await browser.send('browsingContext.activate', { context: firstTab });
                }
                state.reply = 'running';
                const stage = t('network.rebuildProgress.stage.identity', lang);
                assert.notEqual(stage, 'network.rebuildProgress.stage.identity');
                await browser.wait(`${visible('running')} && ${meter}.innerText.includes('40%') && ${meter}.innerText.includes(${JSON.stringify(stage)})`, 4000);
                await browser.wait(`${logItems}.textContent.includes(${JSON.stringify(fileSizeLabel(lang))})`);
                const [sized, plain, curl] = await browser.evaluate(`[...${logItems}.children].slice(1).map(item => item.textContent)`);
                assert.ok(sized.endsWith(fileSizeLabel(lang)));
                assert.ok(plain.endsWith(t('nodes.setupLiveLog.agent-transfer', lang)));
                assert.ok(curl.endsWith(t('nodes.setupLiveLog.agent-fetch', lang)));
                await browser.click('[data-setup-live-log] summary');
                await variants('setup-f5-size', lang, '[data-setup-live-log] ol');
                for (let i = 0; i < 90 && state.eventReads.length < 3; i++) await sleep(25);
                assert.deepEqual(state.eventReads, Array.from({ length: 3 }, () => ['owner', eventsFor(id)]));
                assert.ok(!(await browser.evaluate(`${meter}.innerText`)).includes('unsafe name'));
                assert.equal(await browser.evaluate(`sessionStorage.getItem(${JSON.stringify(ownerKey)})`), id);
                assert.ok(state.reads.length > oldReads);
                await blocked(id);
                for (const mode of ['missing', 'unavailable', 'malformed', 'wrong-id', 'wrong-node', 'wrong-kind']) {
                    const after = state.reads.length;
                    state.reply = mode;
                    await waitRead(mode, after);
                    await browser.wait(`${visible('running')} && ${meter}.innerText.includes('40%')`);
                    await blocked(id);
                }
                state.reply = 'unknown';
                state.identity = 'unavailable';
                await browser.wait(visible('unknown'));
                await blocked(id);
                assert.equal(await browser.evaluate(cardStatus('pinned')), false);
                state.reply = 'unavailable';
                await browser.wait(`${notice}.textContent.includes(${interrupted})`);
                await blocked(id);
                state.reply = 'success';
                await browser.wait(`${visible('succeeded')} && !${button}.disabled`);
                assert.equal(await browser.evaluate(`${notice}.textContent`), '');
                assert.equal(await browser.evaluate(`sessionStorage.getItem(${JSON.stringify(ownerKey)})`), null);
                assert.deepEqual([...new Set(state.reads.map(([who, got]) => `${who}:${got}`))], [`owner:${id}`]);
                console.log(JSON.stringify({ lang, operationId: id, initialPosts: state.posts.length,
                    readModes: state.reads.map(([, , mode]) => mode), reload: useF5 ? 'F5' : 'BiDi', assetVersion: version }));

                state.identity = 'pinned'; // Only the canonical GET may publish the pin.
                await reload();
                assert.equal(await browser.evaluate(`${meter}.hidden && !${button}.disabled`), true);
                await browser.wait(cardStatus('pinned'));
                await openSetup('pinned');
                assert.ok((await browser.evaluate(`${setupDialog}.innerText`)).includes(pinnedFingerprint));
                assert.equal(await browser.evaluate(`${$(consent)}.checkVisibility()`), false);
                assert.equal(await browser.evaluate(`${$(fingerprint)}.checkVisibility()`), false);
                await browser.click(submit);
                await browser.wait(`${$('#setupResult')}.textContent === ${JSON.stringify(t('nodes.setupComplete', lang))}`);
                assert.equal(await browser.evaluate(`${$('#logsOutput')}.textContent.includes(${JSON.stringify(hiddenLine)})`), false);
                const secondId = state.posts[1];
                assert.match(secondId, uuid);
                assert.notEqual(secondId, id);
                assert.deepEqual(state.posts, [id, secondId]);
                assert.deepEqual(state.intents[1], [newTag, '']);

                state.id = id; // Leave the original successful receipt available to its owner.
                const reads = state.reads.length, eventReads = state.eventReads.length;
                await browser.evaluate(`void sessionStorage.setItem(${JSON.stringify(ownerKey)}, ${JSON.stringify(id)})`);
                await browser.navigate(origin + pathFor(peer));
                assert.equal(await browser.evaluate(`${meter}.hidden && !${button}.disabled`), true);
                await browser.evaluate(`void (document.cookie = 'fixture=foreign;path=/')`);
                await browser.navigate(page);
                assert.equal(await browser.evaluate(`${meter}.hidden && !${button}.disabled`), true);
                assert.equal(state.reads.length, reads);
                assert.equal(state.eventReads.length, eventReads);
                assert.equal(await browser.evaluate(`(await fetch(${JSON.stringify(base + id + '/journal')})).status`), 404);
                assert.equal(await browser.evaluate(`(await fetch(${JSON.stringify(eventsFor(id))}, {headers: {Accept: 'text/event-stream'}})).status`), 404);
                assert.deepEqual(state.posts, [id, secondId]);
                await browser.evaluate(`(document.cookie = 'fixture=owner;path=/', sessionStorage.clear(), true)`);
                await browser.navigate(origin + ipv6Path);
                const status = $('#nodeIpv6 [role=status]'), source = $('#nodeIpv6 [data-detect-source]');
                for (const [result, key] of [['found', 'Choose'], ['empty', 'None'], ['error', 'DetectFailed']]) {
                    state.detection = result;
                    await browser.click('#nodeIpv6 [data-detect]');
                    await browser.wait(`${status}.textContent === ${JSON.stringify(t(`nodes.rebuildIpv6${key}`, lang))}`);
                    assert.equal(await browser.evaluate(`${$('#nodeIpv6Address')}.value`), savedV6);
                    assert.equal(await browser.evaluate(`${$('[data-saved-address]')}.textContent`), savedV6);
                    if (result === 'found') {
                        assert.equal(await browser.evaluate(`${source}.textContent`), t('nodes.rebuildIpv6Source', lang));
                        const choices = await browser.evaluate(`Array.from(document.querySelectorAll('#nodeIpv6 [data-choices] button'), el => el.textContent)`);
                        assert.deepEqual(choices, [`${savedV6} · ${t('nodes.rebuildIpv6DetectedMatch', lang)}`, detectedV6]);
                        await variants('detect-ipv6', lang, '#nodeIpv6');
                        await setViewport(1440, 1000);
                    } else {
                        assert.equal(await browser.evaluate(`${source}.hidden`), true);
                        assert.equal(await browser.evaluate(`${$('[data-choices]')}.childElementCount`), 0);
                    }
                }
                assert.deepEqual(state.detects, ['found', 'empty', 'error']);
                assert.deepEqual(errors, []);
                console.log(JSON.stringify({ lang, finalPosts: state.posts.length, foreignSessionStatus: 404,
                    otherCardReads: 0, staleStatusOnReopen: false }));
            } finally { state.gate.resolve(); state.reconnect.resolve(); }
        });
        await suite.test('stale consent and independent fingerprint', async () => {
            state = fresh('en');
            await browser.navigate(page);
            await browser.evaluate(`(document.cookie = 'fixture=owner;path=/', sessionStorage.clear(), true)`);
            await browser.navigate(page);
            await openSetup('unbound');
            await browser.click(consent);
            for (const invalid of [`${expectedFingerprint}=`, `${expectedFingerprint.slice(0, -1)}F`]) {
                await browser.fill(fingerprint, invalid);
                assert.equal(await browser.evaluate(`${$(submit)}.disabled`), true);
                assert.equal(await browser.evaluate(`${$(consent)}.checked`), false);
            }
            await browser.fill(fingerprint, expectedFingerprint);
            state.refuse = 'SETUP_IDENTITY_STALE';
            state.reply = 'refused';
            state.identity = 'changed'; // The saved card changed after the dialog read it.
            await browser.click(submit);
            await browser.wait(`${visible('failed')} && !${button}.disabled`);
            const stale = t('errors.SETUP_IDENTITY_STALE', 'en');
            assert.notEqual(stale, 'errors.SETUP_IDENTITY_STALE');
            assert.equal(await browser.evaluate(`${$('#setupResult')}.textContent`), stale);
            assert.equal(state.posts.length, 1);
            assert.deepEqual(state.intents, [[cardTag, { identity: { fingerprint: expectedFingerprint } }]]);
            assert.equal(await browser.evaluate(cardStatus('pinned')), false);
            await reload();
            assert.equal(state.posts.length, 1);
            await openSetup('unbound');
            assert.equal(await browser.evaluate(`${setupDialog}.querySelector('[data-port]').textContent`), '2022');
            assert.equal(await browser.evaluate(`${$(fingerprint)}.value`), '');
            assert.equal(await browser.evaluate(`${$(submit)}.disabled`), true);
            await dismiss();
            assert.equal(state.posts.length, 1);
        });
        await suite.test('show typed cascade names as text on the existing node card', async () => {
            state = fresh('en');
            state.reply = 'refused';
            state.refuse = 'SETUP_IDENTITY_LINKED';
            const name = '<img src=x onerror=window.fixtureInjected=1>';
            state.refuseLinks = [{ id: peer, name }];
            await browser.navigate(page);
            await openSetup('unbound');
            await browser.click(consent);
            await browser.click(submit);
            const expected = `${t('errors.SETUP_IDENTITY_LINKED', 'en')} ${t('nodes.setupIdentity.dependentLinks', 'en')} ${name}`;
            await browser.wait(`${$('#setupResult')}.textContent === ${JSON.stringify(expected)}`);
            assert.equal(await browser.evaluate(`${$('#setupResult')}.querySelector('img') === null && !window.fixtureInjected`), true);
            assert.equal(state.posts.length, 1);
            await browser.wait(`${visible('failed')} && !${button}.disabled`);
        });
        await suite.test('review and invalid or unavailable identity cannot submit', async () => {
            for (const [status, shown] of [['review', 'review'], ['invalid-endpoint', 'review'], ['bad-pin', 'unavailable'],
                ['bad-tag', 'unavailable'], ['bad-port', 'unavailable'], ['new-unknown-value', 'unavailable'],
                ['malformed', 'unavailable'], ['unavailable', 'unavailable']]) {
                state = fresh('en', status);
                await browser.navigate(page);
                await openSetup(shown);
                assert.equal(await browser.evaluate(`${$(submit)}.disabled`), true);
                await dismiss();
                assert.deepEqual(state.posts, []);
                assert.equal(await browser.evaluate(cardStatus('pinned')), false);
            }
        });
        await suite.test('an unknown result never publishes a pin from the POST or replays on reload', async () => {
            state = fresh('en');
            state.reply = 'unknown';
            state.uncertainIdentity = true;
            await browser.navigate(page);
            await openSetup('unbound');
            await browser.click(consent);
            state.identityGate = withResolversForTest();
            const warning = t('errors.SETUP_IDENTITY_OUTCOME_UNKNOWN', 'en');
            try {
                await browser.click(submit);
                await browser.wait(`${$('#setupResult')}.textContent === ${JSON.stringify(warning)}`);
                assert.equal(await browser.evaluate(cardStatus('pinned')), false);
            } finally { state.identityGate.resolve(); state.identityGate = undefined; }
            await browser.wait(`${visible('unknown')} && ${cardStatus('unavailable')}`);
            const id = state.id;
            await blocked(id);
            await reload();
            await browser.wait(`${visible('unknown')} && ${cardStatus('unavailable')}`);
            await blocked(id);
            assert.ok(state.reads.every(([, got]) => got === id));
            await browser.evaluate('sessionStorage.clear()'); // Isolate the following independent browser case.
        });
        await suite.test('switch card during read and show actual pin after later Setup failure', async () => {
            state = fresh('en');
            await browser.navigate(page);
            await browser.wait(cardStatus('unbound'), 4000);
            state.identityGate = withResolversForTest();
            try {
                await openSetup('loading');
                await browser.navigate(origin + pathFor(peer));
                state.identityGate.resolve();
                await browser.wait(cardStatus('unbound'));
                assert.equal(await browser.evaluate(`${setupDialog}.open`), false);
                assert.deepEqual(state.posts, []);
            } finally { state.identityGate.resolve(); state.identityGate = undefined; }
            await browser.navigate(page);
            await openSetup('unbound');
            await browser.fill(fingerprint, expectedFingerprint);
            state.laterFailed = true;
            await browser.click(submit);
            await browser.wait(cardStatus('pinned'));
            assert.deepEqual(state.intents, [[cardTag, { identity: { fingerprint: expectedFingerprint } }]]);
            const pinnedCard = await browser.evaluate(`${$('#setupIdentityCard')}.innerText`);
            assert.ok(pinnedCard.includes(pinnedFingerprint));
            assert.ok(pinnedCard.includes(t('nodes.setupIdentity.fingerprint', 'en')));
            assert.equal(await browser.evaluate(`Boolean(${$('#setupResult')}.querySelector('b'))`), false);
            assert.deepEqual(errors, []);
        });
    } finally {
        if (browser.socket?.readyState === 1) {
            await browser.send('browser.close').catch(() => {});
            browser.socket.close();
            if (browser.child.exitCode === null) await Promise.race([once(browser.child, 'exit'), sleep(3500)]);
        }
        const ended = await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
        assert.deepEqual([ended.exitCode, ended.signalCode, ended.profileRemoved], [0, null, true]);
    }
});
