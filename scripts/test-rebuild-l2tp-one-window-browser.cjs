'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

// Explicit gate: use run-rebuild-l2tp-one-window-browser.sh, not the default unit suite.
// The stock page, styles, locale catalogue, JS, CSRF and observation codec are real.
// The HTTP fixture models the route replies/effects; it never loads Mongo, SSH or the panel entrypoint.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync, readlinkSync, statSync, writeFileSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const express = require('express');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t } = require('../src/middleware/i18n');
const { issuePanelCsrfToken, requirePanelCsrf } = require('../src/routes/panel/csrf');
const { installCheckIds } = require('../src/services/rebuildRelayInstallDiagnostics');
const { observe, readObservation, header, rebuildL2tpScriptVersion } = require('../src/routes/panel/rebuildL2tpObservation');

const root = resolve(__dirname, '..');
const page = '/panel/l2tp', reset = '/__fixture/reset';
const nodeId = 'a'.repeat(24), name = 'Fixture relay <literal> & $&';
const base = `/panel/rebuild/relays/${nodeId}/l2tp`;
const previewPath = '/api/cascade/rebuild/preview', blockedLinkId = 'd'.repeat(24);
const linkPreviewBody = { nodeId, linkId: blockedLinkId, intent: 'l2tp-install-link-observation' };
const topologyRefusal = { error: { code: 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', check: 'REBUILD_LINKS_NOT_APPLIED',
    outcome: 'refused', linkId: blockedLinkId } };
const linkPreviewReport = { allowed: true, nodes: [
    { nodeId, role: 'relay', profiles: [
        { profile: 'main', change: 'replace', protectedChanged: false, sections: ['outbounds', 'routing'] },
    ] },
    { nodeId: 'e'.repeat(24), role: 'bridge', profiles: [
        { profile: 'bridge', change: 'create', protectedChanged: false, sections: ['inbounds'] },
    ] },
] };
const pathFor = stage => `${base}/${stage === 'install' ? stage : `admission/${stage}`}`;
const journalPath = id => `/api/cascade/rebuild/operations/${id}/journal`;
const stages = ['probe', 'verify', 'confirm', 'install'];
const kind = stage => stage === 'install' ? 'l2tp-install' : 'l2tp-admission';
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const markerKey = 'c3:rebuild:l2tp:install-window';
const continuationHeader = 'x-rebuild-l2tp-install-continuation';
const identity = { nodeId, host: '192.0.2.10', port: 2222, username: 'fixture-user', sshHostKeySha256: '1'.repeat(64) };
const machineId = '2'.repeat(32), continuationTicket = '3'.repeat(64), cleanupToken = '6'.repeat(64);
const probe = { ...identity, sshHostKeyType: 'ssh-ed25519', challenge: '4'.repeat(64) };
const verify = { ...probe, machineId, challenge: '5'.repeat(64) };
const grant = { ...identity, machineId, continuationTicket };
const installed = { nodeId, status: 'installed', executionMode: 'rebuild' };
const wrongGrant = { ...grant, machineId: '9'.repeat(32) };
const foreign = { error: { code: 'REBUILD_L2TP_FOREIGN_CONFIG', outcome: 'refused', check: 'L2TP_FOREIGN_CONFIG',
    keys: ['OPTIONS_PRESENT'], cleanable: ['OPTIONS_PRESENT'], manual: [], cleanupToken } };
const installBody = { continuationTicket };
const cleanupBody = { foreignCleanup: { token: cleanupToken, fixXrayUnitMode: false } };
const roster = [
    ['probe', {}, probe], ['verify', { challenge: probe.challenge }, verify],
    ['confirm', { challenge: verify.challenge }, grant], ['install', installBody, installed],
];
const localized = {
    ru: ['Установить L2TP', 'L2TP установлен.', 'Клиентское подключение: не проверено', 'Допуск выдан. Установка не запускалась.'],
    en: ['Install L2TP', 'L2TP was installed.', 'Client connection: not checked', 'Grant issued. Installation was not started.'],
    'zh-CN': ['安装 L2TP', 'L2TP 已安装。', '客户端连接：未检查', '已授权，尚未启动安装。'],
};
const assetPaths = ['/css/style.min.css', '/css/rebuild-progress.css', '/js/rebuild-operation-progress.js',
    '/js/rebuild-l2tp-install-progress.js', '/js/rebuild-l2tp.js', '/js/rebuild-preview.js'];
const documentAssetPaths = [...assetPaths, '/css/network-map.css'];
const assets = new Map(documentAssetPaths.map(path => {
    const bytes = readFileSync(join(root, 'public', path));
    return [path, { bytes, sha: createHash('sha256').update(bytes).digest('hex') }];
}));
// This shared asset has an existing 17-digit marker, the others use 16.
const assetUrl = path => `${path}?v=${assets.get(path).sha.slice(0, path === '/js/rebuild-l2tp-install-progress.js' ? 17 : 16)}`;
const shippedStyle = readFileSync(join(root, 'views/layout.ejs'), 'utf8').match(/href="(\/css\/style\.min\.css\?v=[^"]+)"/)?.[1];
const words = locale => require(`../src/locales/${locale}.json`).rebuildL2tp;
const $ = selector => `document.querySelector(${JSON.stringify(selector)})`;
const label = selector => `${$(selector)}?.textContent.trim()`;
const visible = selector => `${$(selector)}?.checkVisibility({checkVisibilityCSS:true}) === true`;
const row = `#relay-${nodeId}`;
const action = `${row} [data-install-with-admission]`, stock = `${row} [data-install-url]`;
const modal = '[data-admission-dialog]', foreignModal = '[data-foreign-cleanup-dialog]';
const field = value => `[data-admission-${value}]`;
const approve = stage => field(`approve="${stage}"`);
const closeDialog = field('cancel'), checkResult = field('check-result'), manualInstall = field('manual-install');
const ppp = field('install-ppp'), status = field('status');

async function render(locale, csrfToken, { bound = false, done = false } = {}) {
    const tr = key => t(key, locale);
    const content = await ejs.renderFile(join(root, 'views/rebuild-l2tp.ejs'), {
        t: tr, lang: locale, csrfToken, rebuildL2tpScriptVersion: rebuildL2tpScriptVersion(),
        installChecks: Object.fromEntries(installCheckIds.map(key => [key, tr(`rebuildL2tp.installChecks.${key}`)])),
        relays: [{ id: nodeId, name, ip: identity.host, bound, status: done ? 'installed' : 'not_installed',
            grantSource: bound ? 'db' : null, canGrant: !bound, canInstall: bound && !done }],
        accounts: [], canManageAccounts: false,
    });
    // A local-only shell around the exact stock view. The global CSS href comes
    // from the shipping layout; its CDN fonts and unrelated scripts are not loaded.
    return `<!doctype html><html lang="${locale}"><meta charset="utf-8"><title>L2TP fixture</title>
<link rel="icon" href="data:,"><link rel="stylesheet" href="${shippedStyle}"><main>${content}</main></html>`;
}

function expectAssets(html) {
    const urls = Array.from(html.matchAll(/(?:src|href)="(\/(?:js|css)\/[^"\s]+)"/g), match => match[1]);
    assert.deepEqual(urls.sort(), documentAssetPaths.map(assetUrl).sort(), 'all emitted asset URLs, including the complete ?v= value');
}

async function preflight() {
    for (const [locale, expected] of Object.entries(localized)) {
        const w = words(locale);
        assert.deepEqual([w.oneWindow.label, w.messages.installed, w.oneWindow.pppNotChecked, w.oneWindow.grantNotStarted], expected);
        expectAssets(await render(locale, 'asset-preflight'));
    }
    return Object.fromEntries(Array.from(assets, ([path, { sha }]) => [assetUrl(path), sha]));
}

// Flush real HTTP response headers and part of the body before breaking it.
// Closing the socket before headers can cause a Firefox-owned POST replay.
function loseBody(res) {
    res.status(200).type('json').set('Content-Length', '100');
    res.flushHeaders();
    res.write('{"incomplete":');
    const timer = setTimeout(() => res.destroy(), 80);
    res.once('close', () => clearTimeout(timer));
}

function createFixture(origin) {
    const app = express();
    let state;
    const failures = [];
    const all = [];
    const activate = (locale, label, recipe, { bound = false, linkPreview = false } = {}) => {
        const session = { authenticated: true };
        state = { locale, label, session, sessionID: `l2tp-one-window-${all.length}`,
            csrf: issuePanelCsrfToken({ session }), recipe, bound, done: false, linkPreview,
            requests: [], posts: [], journals: new Map(), evidence: [], statusProof: null };
        all.push(state);
        return state;
    };
    app.use((req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.set('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src data:");
        if (req.path !== reset && state) {
            const receipt = { method: req.method, path: req.path, url: req.originalUrl,
                document: req.get('sec-fetch-dest') === 'document', nonce: req.get(header) ?? null };
            state.requests.push(receipt);
            req.fixtureReceipt = receipt;
            req.fixtureState = state;
            req.session = state.session;
            req.sessionID = state.sessionID;
            res.on('finish', () => { receipt.status = res.statusCode; });
        }
        next();
    });
    app.get(reset, (_req, res) => res.type('html').send('<!doctype html><title>Fixture reset</title><link rel="icon" href="data:,">'));
    app.get(assetPaths, (req, res) => {
        assert.equal(req.originalUrl, assetUrl(req.path), 'Firefox must fetch the pinned URL, not an unversioned alias');
        res.type(req.path.endsWith('.js') ? 'text/javascript' : 'text/css').send(assets.get(req.path).bytes);
    });
    app.get(page, async (req, res, next) => {
        try {
            const fixture = req.fixtureState;
            assert.equal(req.originalUrl, page);
            if (req.fixtureReceipt.nonce) {
                assert.ok(fixture.posts.some(p => p.nonce === req.fixtureReceipt.nonce), 'lookup nonce must belong to a posted stage');
                const outcome = readObservation(req);
                if (outcome && fixture.statusProof === outcome) res.set(header, `${req.fixtureReceipt.nonce}:${outcome}`);
                req.fixtureReceipt.proof = res.get(header) ?? null;
            }
            const html = await render(fixture.locale, fixture.csrf, fixture);
            expectAssets(html);
            const inlineLabels = html.match(/<script>(\s*window\._networkRebuildPreviewI18n = [\s\S]*?)<\/script>/)?.[1];
            assert.ok(inlineLabels);
            const scriptHash = createHash('sha256').update(inlineLabels).digest('base64');
            res.set('Content-Security-Policy', res.get('Content-Security-Policy').replace("script-src 'self'", `script-src 'self' 'sha256-${scriptHash}'`));
            res.type('html').send(html);
        } catch (error) { next(error); }
    });
    app.get('/api/cascade/rebuild/operations/:id/journal', (req, res) => {
        const { id } = req.params;
        assert.match(id, uuid);
        assert.equal(req.originalUrl, journalPath(id));
        const item = req.fixtureState.journals.get(id);
        // The first status read can beat POST receipt on a separate connection.
        if (!item) return res.sendStatus(404);
        const { stage, terminal } = item;
        return res.json({ operationId: id, nodeId, kind: kind(stage), status: terminal ?? 'running',
            percent: terminal ? 100 : 42, total: 2, completed: terminal ? 2 : 1,
            current: { step: kind(stage), index: 1, count: 2 }, events: [] });
    });
    app.post(stages.map(pathFor), express.json({ limit: '2kb' }), requirePanelCsrf, async (req, res, next) => {
        try {
            const fixture = req.fixtureState;
            const post = { path: req.path, body: req.body, id: req.get('x-rebuild-operation-id'),
                nonce: req.get(header) ?? null, optIn: req.get(continuationHeader) ?? null };
            const expected = fixture.recipe[fixture.posts.length];
            fixture.posts.push(post);
            assert.ok(expected, `unexpected POST to ${req.path}`);
            const [stage, body, reply, options = {}] = expected;
            assert.equal(req.originalUrl, pathFor(stage));
            assert.equal(req.get('origin'), origin());
            assert.equal(req.get('sec-fetch-site'), 'same-origin');
            assert.equal(req.get('x-csrf-token'), fixture.csrf);
            assert.deepEqual(post.body, body);
            assert.match(post.id, uuid);
            assert.equal(req.get('x-rebuild-operation-journal'), '1');
            assert.ok(!fixture.journals.has(post.id), 'unique operation ID per POST');
            assert.equal(post.optIn, stage === 'confirm' ? '1' : null);
            assert.equal(post.nonce, ['confirm', 'install'].includes(stage) ? post.id.replaceAll('-', '') : null);
            const journal = { stage };
            fixture.journals.set(post.id, journal);
            const witness = observe(req);
            if (options.hold) await options.hold.promise;
            if (stage === 'confirm') { fixture.bound = true; witness('granted'); }
            if (stage === 'install' && reply === installed) { fixture.done = true; witness('installed'); }
            journal.terminal = options.terminal ?? (options.status === 409 ? 'failed' : 'succeeded');
            if (options.loss) {
                req.fixtureReceipt.wire = 'http-200-truncated-body';
                return loseBody(res);
            }
            return res.status(options.status ?? 200).json(reply);
        } catch (error) { next(error); }
    });
    app.post(previewPath, express.json({ limit: '2kb' }), requirePanelCsrf, (req, res) => {
        const fixture = req.fixtureState;
        assert.ok(fixture.linkPreview && !fixture.previewSeen);
        fixture.previewSeen = true;
        assert.equal(req.originalUrl, previewPath);
        assert.equal(req.get('origin'), origin());
        assert.equal(req.get('x-csrf-token'), fixture.csrf);
        assert.equal(req.get('x-rebuild-operation-id'), undefined);
        assert.deepEqual(req.body, linkPreviewBody);
        res.json(linkPreviewReport);
    });
    app.use((req, res) => {
        failures.push(`unexpected ${req.method} ${req.originalUrl}`);
        res.sendStatus(404);
    });
    app.use((error, _req, res, _next) => {
        failures.push(error.stack);
        if (res.headersSent) res.destroy();
        else res.sendStatus(500);
    });
    return { app, activate, failures, all };
}

async function closeFirefox(ff) {
    let shutdownError;
    try {
        if (ff.socket?.readyState === 1) {
            const exit = ff.child.exitCode === null && ff.child.signalCode === null ? once(ff.child, 'exit') : null;
            await ff.send('browser.close');
            if (exit) {
                let timer;
                try { await Promise.race([exit, new Promise((_, reject) => {
                    timer = setTimeout(() => reject(Error('Firefox did not exit naturally')), 7500);
                })]); } finally { clearTimeout(timer); }
            }
        }
    } catch (error) { shutdownError = error; }
    return { ...await ff.close(), ...(shutdownError && { shutdownError: shutdownError.message }) };
}

if (process.argv.includes('--assets-only')) {
    preflight().then(result => console.log(JSON.stringify({ mode: 'SSR/assets only; no browser or HTTP', assets: result }, null, 2)))
        .catch(error => { console.error(error); process.exitCode = 1; });
} else test('Native Firefox: one-window L2TP RU/EN/zh-CN and read-only recovery', { timeout: 170_000 }, async suite => {
    const { C3_BROWSER_HOST_NETNS, C3_BROWSER_EVIDENCE, C3_BROWSER_CHECKOUT, C3_TEST_FIREFOX, TMPDIR, DISPLAY } = process.env;
    assert.ok(C3_BROWSER_HOST_NETNS && C3_BROWSER_EVIDENCE && C3_BROWSER_CHECKOUT && C3_TEST_FIREFOX && TMPDIR,
        'requires the isolated launcher');
    assert.notEqual(readlinkSync('/proc/self/ns/net'), C3_BROWSER_HOST_NETNS);
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    for (const family of ['-4', '-6']) assert.equal(execFileSync('ip', [family, 'route', 'show'], { encoding: 'utf8' }), '');
    assert.match(readFileSync('/proc/self/mountinfo', 'utf8'), /^\S+ \S+ \S+ \S+ \/source ro(?:,| )/m, 'source must be read-only');
    assert.equal(statSync(C3_BROWSER_EVIDENCE).mode & 0o077, 0, 'evidence root must be private');
    const f5 = process.env.C3_BROWSER_RELOAD === 'f5';
    const grantReadbackOnly = process.env.C3_BROWSER_SCENARIOS === 'grant-readback';
    const linkPreviewOnly = process.env.C3_BROWSER_SCENARIOS === 'link-preview';
    assert.ok(grantReadbackOnly || linkPreviewOnly || !process.env.C3_BROWSER_SCENARIOS, 'unknown Firefox scenario selection');
    assert.ok(f5 ? DISPLAY : (!DISPLAY && process.env.C3_BROWSER_RELOAD === 'bidi'), 'only explicit F5/X11 or BiDi reload mode');
    const mode = linkPreviewOnly ? 'no reload (link Preview only)' : f5 ? 'X11 literal F5' : 'BiDi reload (not F5)';
    const report = { checkout: C3_BROWSER_CHECKOUT, browserExecutable: C3_TEST_FIREFOX, reload: mode,
        boundary: 'Real Firefox, stock EJS/CSS/JS/CSRF/observation; HTTP outcomes modeled, no Mongo/SSH/relay/PPP',
        assets: await preflight(), browser: null, cases: [], screenshots: [], verdict: 'incomplete' };
    const save = (name, data) => writeFileSync(join(C3_BROWSER_EVIDENCE, name), data, { flag: 'wx', mode: 0o600 });
    const ff = new Firefox();
    let server, origin, failure, pending;
    const fixture = createFixture(() => origin);
    const runCase = (title, body) => suite.test(title, async () => {
        await body();
        fixture.all.at(-1).passed = true;
    });
    const waitServer = async (predicate, message) => {
        for (let i = 0; i < 200 && !predicate() && !fixture.failures.length; ++i) await sleep(35);
        assert.deepEqual(fixture.failures, []);
        assert.ok(predicate(), message);
    };
    const model = (recipe = roster) => recipe.map(entry => [...entry]);
    const marker = () => ff.evaluate(`JSON.parse(sessionStorage.getItem(${JSON.stringify(markerKey)}))`);
    const expectMarker = async (stage, post) => assert.deepEqual(await marker(), { stage, id: post.id, nodeId });
    const isOpen = selector => `${$(selector)}?.matches(':modal') === true`;
    const ready = selector => `(${visible(selector)} && ${$(selector)}.disabled === false)`;
    const textIs = (selector, copy) => {
        assert.ok(copy && typeof copy === 'string');
        return `(${visible(selector)} && ${label(selector)} === ${JSON.stringify(copy)})`;
    };
    const expectText = async (selector, copy) => ff.wait(textIs(selector, copy), 6500);
    const snap = async (state, step, width = 1440) => {
        await ff.evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');
        const { data } = await ff.send('browsingContext.captureScreenshot', { context: ff.context });
        const png = Buffer.from(data, 'base64');
        assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
        assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [width, width === 390 ? 820 : 1000]);
        const filename = `${state.locale}-${state.label}-${step}.png`;
        save(filename, png);
        report.screenshots.push(filename);
    };
    const viewport = width => ff.send('browsingContext.setViewport', {
        context: ff.context, viewport: { width, height: width === 390 ? 820 : 1000 }, devicePixelRatio: 1,
    });
    const checkAssetGets = requests => {
        for (const path of assetPaths) assert.ok(requests.some(r => r.method === 'GET' && r.url === assetUrl(path) && r.status === 200), path);
    };
    const start = async (locale, label, recipe, options) => {
        await ff.navigate(origin + reset);
        await ff.evaluate('(sessionStorage.clear(), true)');
        const state = fixture.activate(locale, label, recipe, options);
        await ff.navigate(origin + page);
        assert.equal(await ff.evaluate('document.documentElement.lang'), locale);
        checkAssetGets(state.requests);
        return state;
    };
    const step = async (state, stage) => {
        const controller = stage === 'probe' ? action : approve(stage);
        await ff.wait(ready(controller), 6500);
        const next = state.posts.length;
        await ff.click(controller);
        // An acknowledged confirm can already be followed by Install when the click returns.
        await waitServer(() => state.posts.length > next, `missing ${stage}`);
        assert.equal(state.posts[next].path, pathFor(stage));
    };
    const phase = async (w, stage, percent) => {
        await ff.wait(`${isOpen(modal)} && ${textIs(field('install-phase'), w.oneWindow[stage])} &&
            ${textIs(field('install-percent'), `${percent}%`)} && ${$(`${field('install-progress')} progress`)}.value === ${percent}`, 6500);
    };
    const reachConfirm = async (state, w) => {
        await expectText(action, w.oneWindow.label);
        await step(state, 'probe');
        await phase(w, 'verify', 25);
        await expectText(field('name'), name);
        await expectText(field('key'), identity.sshHostKeySha256);
        await expectText(field('endpoint'), `${identity.host}:${identity.port}`);
        assert.equal(state.posts.length, 1, 'no verify before its own click');
        await step(state, 'verify');
        await phase(w, 'confirm', 50);
        await expectText(field('machine'), machineId);
        await expectText(field('install-consequences'), w.oneWindow.consequences);
        await expectText(field('install-effects'), w.oneWindow.installEffects);
        await expectText(approve('confirm'), w.oneWindow.grantAndInstall);
        assert.equal(state.posts.length, 2, 'no confirm or Install before explicit consent');
    };
    const doubleConfirm = async () => {
        const selector = approve('confirm');
        const point = await ff.evaluate(`(() => {
            const e = ${$(selector)};
            e.scrollIntoView({block:'center',behavior:'instant'});
            document.addEventListener('click', event => {
                if (event.target.closest(${JSON.stringify(selector)})) window.fixtureTrustedConfirm = event.isTrusted;
            }, { capture:true });
            const r = e.getBoundingClientRect();
            return [Math.round(r.x+r.width/2), Math.round(r.y+r.height/2)];
        })()`);
        const [x,y] = point;
        await ff.wait(`!${$(selector)}.disabled && ${$(selector)}.contains(document.elementFromPoint(${x}, ${y}))`);
        await ff.send('input.performActions', { context: ff.context, actions: [{ type: 'pointer', id: 'mouse', parameters: { pointerType: 'mouse' }, actions: [
            { type: 'pointerMove', origin: 'viewport', x, y, duration: 30 },
            { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }, { type: 'pause', duration: 60 },
            { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 },
        ] }] });
        assert.equal(await ff.evaluate('window.fixtureTrustedConfirm'), true);
    };
    const expectInstalled = async (w, locale) => {
        await phase(w, 'finished', 100);
        await expectText(status, localized[locale][1]);
        await expectText(field('service-installed'), w.oneWindow.serviceInstalled);
        await expectText(field('client-status'), localized[locale][2]);
        assert.notEqual(localized[locale][1], localized[locale][2]);
        assert.equal(await marker(), null);
    };
    const checkRoster = (state, recipe, observations = []) => {
        assert.deepEqual(state.posts.map(p => [p.path, p.body, p.optIn]), recipe.map(([stage, body]) =>
            [pathFor(stage), body, stage === 'confirm' ? '1' : null]));
        assert.equal(new Set(state.posts.map(post => post.id)).size, state.posts.length);
        assert.deepEqual(state.requests.filter(r => r.method === 'POST').map(r => r.path), [...state.posts.map(p => p.path), ...observations]);
        for (const req of state.requests.filter(r => r.path.endsWith('/journal'))) {
            assert.ok(state.posts.some(p => journalPath(p.id) === req.path), `unbound journal GET ${req.path}`);
        }
    };
    const reload = async state => {
        const offset = state.requests.length;
        await ff.evaluate('(window.fixtureBeforeReload = true)');
        if (f5) {
            const run = args => execFileSync('/usr/bin/xdotool', args, { timeout: 5000, encoding: 'utf8' }).trim();
            const windows = run(['search', '--sync', '--all', '--onlyvisible', '--pid', String(ff.child.pid), '--class', 'firefox']).split(/\s+/);
            assert.equal(windows.length, 1, 'target the sole visible window of this Firefox child');
            run(['windowfocus', '--sync', windows[0]]);
            assert.equal(run(['getwindowfocus']), windows[0]);
            run(['key', '--clearmodifiers', 'F5']);
        } else await ff.send('browsingContext.reload', { context: ff.context, wait: 'complete' });
        await ff.wait(`!window.fixtureBeforeReload && document.readyState === 'complete' &&
            performance.getEntriesByType('navigation')[0]?.type === 'reload'`, 6500);
        const reads = state.requests.slice(offset);
        assert.equal(reads.filter(r => r.path === page && r.document).length, 1, 'one real document reload');
        checkAssetGets(reads);
        return offset;
    };
    const getOnly = (state, offset, post) => {
        const requests = state.requests.slice(offset);
        assert.ok(requests.some(r => r.path === journalPath(post.id) && r.status === 200), 'GET the original journal ID');
        for (const item of requests) {
            assert.equal(item.method, 'GET', 'no mutation during loss recovery');
            assert.ok(item.path === page || assets.has(item.path) || item.path === journalPath(post.id), item.path);
            assert.equal(item.nonce, item.path === page && !item.document ? post.nonce : null);
        }
        return requests;
    };
    const readbackProof = (state, offset, post, outcome) => assert.ok(state.requests.slice(offset).some(r =>
        r.method === 'GET' && !r.document && r.path === page && r.status === 200 && r.proof === `${post.nonce}:${outcome}`),
    `missing validated ${outcome} echo on the original nonce`);

    try {
        server = fixture.app.listen(0, '127.0.0.1');
        await once(server, 'listening');
        origin = `http://127.0.0.1:${server.address().port}`;
        await ff.start(TMPDIR, { headless: !f5 });
        const { browserName, browserVersion } = ff.session.capabilities;
        assert.equal(browserName, 'firefox');
        report.browser = { name: browserName, version: browserVersion };
        for (const locale of (grantReadbackOnly ? [] : Object.keys(localized))) await runCase(`${locale}: one read-only link Preview from the blocked Install`, async () => {
            const w = words(locale), recipe = model().slice(0, 3);
            recipe.push(['install', installBody, topologyRefusal, { status: 409 }]);
            const state = await start(locale, 'blocked-link', recipe, { linkPreview: true });
            await reachConfirm(state, w);
            await step(state, 'confirm');
            const guide = `${modal} [data-l2tp-link-preview]`;
            await expectText(guide, w.oneWindow.openLinkPreview);
            await expectText(field('install-guide'), w.oneWindow.openNetwork);
            const progressStatus = '#rebuildOperationProgress [data-operation-status]';
            assert.equal(await ff.evaluate(`${$(progressStatus)}.textContent`),
                t('network.rebuildProgress.status.refused', locale));
            assert.equal(await ff.evaluate(`${$('#rebuildOperationProgress [data-progress-percent]')}.textContent`), '');
            assert.equal(await ff.evaluate(`(() => {
                const button = ${$('#rebuildOperationProgress .rebuild-progress-heading button')};
                const range = document.createRange();
                range.selectNodeContents(button);
                return getComputedStyle(button).whiteSpace === 'nowrap' && range.getClientRects().length === 1;
            })()`), true, 'Journal button label fits on one line');
            assert.equal(state.requests.filter(r => r.path === previewPath).length, 0);
            await snap(state, 'refusal');
            await ff.click(guide);
            const title = t('network.rebuildPreview.previewGuidance.linkPreviewTitle', locale);
            await ff.wait(`${isOpen('#rebuildPreview')} && ${textIs('#rebuildPreviewTitle', title)}`);
            assert.equal(await ff.evaluate(`${$('#rebuildPreviewApply')}.hidden`), true);
            const details = await ff.evaluate(`${$('#rebuildPreviewDetails')}.textContent`);
            const unknownNode = t('network.rebuildPreview.unknownNode', locale);
            for (const [index, role] of [[1, 'relay'], [2, 'bridge']]) {
                assert.ok(details.includes(`${unknownNode.replace('{number}', index)} — ${t(`network.rebuildPreview.${role}`, locale)}`));
            }
            await snap(state, 'preview');
            await ff.click('#rebuildPreviewCancel');
            await ff.wait(`${isOpen(modal)} && !${$('#rebuildPreview')}.open && !${visible(guide)}`);
            assert.deepEqual(state.requests.filter(r => r.method !== 'GET').map(r => r.path), [...stages.map(pathFor), previewPath]);
            assert.ok(state.previewSeen);
            checkRoster(state, recipe, [previewPath]);
            state.evidence.push('one paired Preview after the click; no Apply or repeated Install; original refusal remains');
        });
        for (const locale of (grantReadbackOnly || linkPreviewOnly ? [] : Object.keys(localized))) await runCase(`${locale}: explicit consent, exact ticket, double click, positive close`, async () => {
            const w = words(locale), recipe = model();
            const heldConfirm = withResolversForTest(), heldInstall = withResolversForTest();
            recipe[2].push({ hold: heldConfirm });
            recipe[3].push({ hold: heldInstall });
            pending = () => { heldConfirm.resolve(); heldInstall.resolve(); };
            const state = await start(locale, 'positive', recipe);
            try {
                await reachConfirm(state, w);
                await snap(state, 'consent');
                await doubleConfirm();
                await waitServer(() => state.posts.length === 3, 'one confirm while reply is held');
                await expectMarker('confirm', state.posts[2]);
                assert.equal(await ff.evaluate(`${$(approve('confirm'))}.disabled`), true);
                heldConfirm.resolve();
                await waitServer(() => state.posts.length === 4, 'acknowledged confirm automatically continues');
                await expectMarker('install', state.posts[3]);
                await phase(w, 'install', 75);
                await snap(state, 'installing');
                assert.equal(await ff.evaluate(visible(ppp)), false);
                heldInstall.resolve();
                await expectInstalled(w, locale);
                await expectText(`${row} .badge-success`, w.oneWindow.serviceInstalled);
                await expectText(`${row} [data-relay-client-status]`, localized[locale][2]);
                await snap(state, 'installed');
                await viewport(390);
                await expectText(field('service-installed'), w.oneWindow.serviceInstalled);
                await expectText(field('client-status'), localized[locale][2]);
                await snap(state, 'installed-390', 390);
                await viewport(1440);
                await ff.wait(ready(closeDialog));
                await ff.evaluate(`(${$(modal)}.addEventListener('close', () => { window.fixtureClosed = true; }, { once:true }), true)`);
                await ff.click(closeDialog);
                await ff.wait(`window.fixtureClosed && !${$(modal)}.open && ${$(stock)} === null`);
                await expectText(`${row} [data-relay-action-status]`, localized[locale][1]);
                await viewport(390);
                await reload(state);
                await expectText(`${row} .badge-success`, w.oneWindow.serviceInstalled);
                await expectText(`${row} [data-relay-client-status]`, localized[locale][2]);
                await ff.evaluate(`(${$(`${row} [data-relay-client-status]`)}.scrollIntoView({ block: 'center' }), true)`);
                await snap(state, 'card-after-reload-390', 390);
                await viewport(1440);
                checkRoster(state, roster);
                state.evidence.push('stock modal closed; row acknowledged; install and PPP-not-checked are separate');
            } finally { pending(); pending = null; }
        });
        for (const locale of (linkPreviewOnly ? [] : Object.keys(localized))) for (const stage of (grantReadbackOnly ? ['confirm'] : stages)) await runCase(`${locale}: lost ${stage}, ${mode}, original GET only until explicit action`, async () => {
            const w = words(locale), recipe = model().slice(0, stages.indexOf(stage) + 1);
            recipe.at(-1).push({ loss: true, terminal: ['probe', 'verify'].includes(stage) ? 'unknown' : 'succeeded' });
            const state = await start(locale, `lost-${stage}`, recipe);
            const offset = state.requests.length;
            if (stage === 'install' || stage === 'confirm') {
                await reachConfirm(state, w);
                await step(state, 'confirm');
            } else {
                await step(state, 'probe');
                if (stage === 'verify') await step(state, 'verify');
            }
            await waitServer(() => state.posts.length === recipe.length, 'all calls through the lost step');
            const post = state.posts.at(-1);
            await expectText(status, w.messages.uncertain);
            await ff.wait(ready(checkResult));
            await expectMarker(stage, post);
            const lastPost = state.requests.findLastIndex(r => r.method === 'POST');
            assert.equal(state.requests[lastPost].wire, 'http-200-truncated-body');
            assert.ok(lastPost >= offset);
            const fromReload = await reload(state);
            await expectText(status, w.messages.uncertain);
            await ff.wait(ready(checkResult));
            await expectMarker(stage, post);
            await waitServer(() => state.requests.slice(fromReload).some(r => r.path === journalPath(post.id) && r.status === 200), 'same original status GET after reload');
            if (stage === 'confirm' || stage === 'install') {
                // Give the terminal advisory's one follow-up GET time to finish
                // before changing the fixture to expose the exact nonce proof.
                await waitServer(() => state.requests.slice(fromReload).filter(r =>
                    r.path === page && r.nonce === post.nonce && r.status === 200).length === 2, 'two unproved overview GETs after the terminal advisory');
                await ff.wait(ready(checkResult));
            }
            const reads = getOnly(state, fromReload, post);
            assert.equal(await ff.evaluate(`(${visible(manualInstall)} || ${visible(ppp)})`), false);
            assert.equal(await ff.evaluate(`${$(stock)}?.disabled ?? ${$(action)}?.disabled ?? true`), true);
            assert.ok(reads.every(r => !r.proof), 'no exact proof in the first recovery read');
            if (stage === 'confirm' || stage === 'install') {
                await snap(state, 'unknown-after-reload');
                // Only the proven same-operation observation may settle the modal;
                // even an advisory succeeded journal alone did not do so.
                const proof = stage === 'confirm' ? 'granted' : 'installed';
                const proofOffset = state.requests.length;
                state.statusProof = proof;
                await ff.click(checkResult);
                if (stage === 'confirm') {
                    await phase(w, 'granted', 75);
                    await expectText(status, localized[locale][3]);
                    await ff.wait(ready(manualInstall));
                    await expectMarker(stage, post);
                    assert.equal(await ff.evaluate(visible(ppp)), false);
                    assert.equal(await ff.evaluate(visible(checkResult)), false);
                    const [gap, topDelta, heightDelta] = await ff.evaluate(`(() => {
                        const a = ${$(manualInstall)}.getBoundingClientRect(), b = ${$(closeDialog)}.getBoundingClientRect();
                        return [a.top - ${$(status)}.getBoundingClientRect().bottom, Math.abs(a.top-b.top), Math.abs(a.height-b.height)];
                    })()`);
                    assert.ok(gap >= 8 && topDelta <= 1 && heightDelta <= 1, `action layout: ${gap}, ${topDelta}, ${heightDelta}`);
                } else await expectInstalled(w, locale);
                readbackProof(state, proofOffset, post, proof);
                await snap(state, 'proved-by-get');
                state.evidence.push(`same-operation ${proof} from overview GET; no automatic Install/retry`);
            }
            getOnly(state, fromReload, post);
            assert.ok(state.requests.slice(lastPost + 1).every(r => r.method === 'GET'));
            checkRoster(state, recipe);
            state.evidence.push(`${mode}; same journal UUID; no replay`);
            if (stage === 'confirm') {
                const hold = withResolversForTest();
                recipe.push(['install', {}, installed, { hold }]);
                try {
                    await ff.click(manualInstall);
                    await waitServer(() => state.posts.length === 4, 'explicit manual install');
                    await phase(w, 'install', 75);
                } finally { hold.resolve(); }
                await expectInstalled(w, locale);
                checkRoster(state, recipe);
                state.evidence.push('only the explicit click starts stage 4; Install body is unchanged and ticketless');
            }
        });
        if (!grantReadbackOnly && !linkPreviewOnly) await runCase('EN: foreign config requires a separate explicit approval with no reused ticket', async () => {
            const w = words('en'), recipe = model().slice(0, 3);
            recipe.push(['install', installBody, foreign, { status: 409 }], ['install', cleanupBody, installed]);
            const state = await start('en', 'foreign', recipe);
            await reachConfirm(state, w);
            await step(state, 'confirm');
            const cleanup = '[data-foreign-cleanup-confirm]';
            await ff.wait(`${isOpen(foreignModal)} && ${ready(cleanup)}`);
            await expectText('[data-foreign-cleanup-title]', w.foreignCleanup.title.replace('{name}', () => name));
            await expectText(cleanup, w.foreignCleanup.confirm);
            await expectText('[data-foreign-cleanup-cancel]', w.foreignCleanup.cancel);
            await snap(state, 'separate-consent');
            checkRoster(state, recipe.slice(0, 4));
            await ff.click(cleanup);
            await expectInstalled(w, 'en');
            assert.equal(await ff.evaluate(`${$(foreignModal)}.open`), false);
            checkRoster(state, recipe);
            state.evidence.push('foreign cleanup POST follows separate approval and carries only the cleanup token');
        });
        if (!grantReadbackOnly && !linkPreviewOnly) await runCase('EN: wrong identity in otherwise successful confirm is not Install authority', async () => {
            const w = words('en'), recipe = model().slice(0, 3);
            recipe[2][2] = wrongGrant;
            const state = await start('en', 'mismatched-confirm', recipe);
            state.statusProof = 'granted';
            await reachConfirm(state, w);
            await step(state, 'confirm');
            await expectText(status, w.messages.uncertain);
            await ff.wait(ready(checkResult));
            assert.equal(await ff.evaluate(visible(manualInstall)), false);
            await expectMarker('confirm-invalid', state.posts[2]);
            checkRoster(state, recipe);
        });
        assert.deepEqual(fixture.failures, []);
        assert.deepEqual(ff.events.filter(e => e.method === 'log.entryAdded' && e.params.type === 'javascript'), []);
        assert.deepEqual(ff.events.filter(e => e.method === 'network.responseCompleted').map(e => e.params.request.url)
            .filter(url => /^https?:/.test(url) && new URL(url).origin !== origin), []);
        assert.equal(fixture.all.length, grantReadbackOnly || linkPreviewOnly ? 3 : 20);
        assert.ok(fixture.all.every(state => state.passed && state.posts.length === state.recipe.length));
        assert.equal(report.screenshots.length, grantReadbackOnly || linkPreviewOnly ? 6 : 34);
    } catch (error) {
        failure = error;
        report.failure = error.message;
        throw error;
    } finally {
        pending?.();
        try {
            report.shutdown = await closeFirefox(ff);
            if (!failure) {
                assert.equal(report.shutdown.profileRemoved, true);
                assert.deepEqual([report.shutdown.exitCode, report.shutdown.signalCode, report.shutdown.shutdownError], [0, null, undefined]);
            }
        } catch (error) {
            failure ??= error;
            report.failure ??= error.message;
            throw error;
        } finally {
            if (server?.listening) {
                server.closeAllConnections();
                await new Promise((done, reject) => server.close(error => error ? reject(error) : done()));
            }
            save('firefox.log', ff.log ?? '');
            report.cases = fixture.all.map(({ locale, label, passed, requests, posts, evidence }) => ({ locale, label, passed: Boolean(passed), requests,
                posts: posts.map(({ body, ...post }) => ({ ...post, bodyKeys: Object.keys(body || {}) })), evidence }));
            report.fixtureErrors = fixture.failures;
            report.verdict = failure ? 'failed' : linkPreviewOnly ? 'passed-link-preview' : f5 ? 'passed-x11-f5' : 'passed-bidi-reload-only';
            save('receipt.json', JSON.stringify(report, null, 2) + '\n');
        }
    }
    // The node:test exit status is authoritative for any failing subtest.
    suite.diagnostic(`Firefox ${report.browser.version}; ${mode}; ${report.screenshots.length} PNGs; HTTP modeled; PPP not checked`);
});
