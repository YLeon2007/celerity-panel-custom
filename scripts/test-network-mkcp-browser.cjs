'use strict';

// Offline only: run in a private loopback-only network namespace. Set
// CYTOSCAPE_JS to the local Cytoscape distribution for the legacy renderer.
// FIXTURE_TREE allows the identical checks against an unedited stock checkout.
// EVIDENCE_FILE optionally writes a redacted BiDi/server ledger, not a HAR.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const express = require('express');
const ejs = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');

const root = path.resolve(process.env.FIXTURE_TREE || path.join(__dirname, '..'));
const load = file => require(path.join(root, file));
const preview = '/api/cascade/rebuild/preview';
const save = '/api/cascade/links';
const [source, target, linkId] = ['1', '2', '3'].map(x => x.repeat(24));
const expectedPreview = 'a'.repeat(128);
const directDenied = 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED';
const read = file => readFileSync(path.join(root, file));
const digest = file => createHash('sha256').update(read(file)).digest('hex');
const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
    lean: async () => structuredClone(rows) });
const inventory = ['relay', 'bridge'].map((cascadeRole, i) => ({ _id: [source, target][i],
    name: i ? 'Fixture Bridge' : 'Fixture Relay', cascadeRole, role: cascadeRole, groups: [], type: 'xray',
    ip: `192.0.2.${i + 1}`, active: true, xrayVersion: '26.6.1' }));
const effectsForbidden = () => assert.fail('Physical I/O is forbidden in this fixture');
const appEnv = { C3_REBUILD_ENABLED: 'true' };
const writesOnly = requests => requests.filter(row => row.method !== 'GET');
const routeAllowed = pathname => pathname === '/api/nodes' || /^\/api\/cascade\/(?:links(?:\/[a-f0-9]{24}(?:\/deploy)?)?|topology(?:\/deploy|\/activation-policy)?|chain\/deploy|rebuild\/(?:preview|mode|lock|csrf-token|operations\/[0-9a-f-]{36}))$/.test(pathname);
const safeRoute = p => p.replace(/[a-f0-9]{24}|[a-f0-9-]{36,}/g, ':id');

function fixture() {
    const { t, getLocale } = load('src/middleware/i18n');
    const auth = load('src/middleware/auth');
    const { issuePanelCsrfToken } = load('src/routes/panel/csrf');
    const { routerForRebuild } = load('src/routes/cascadeRebuild');
    const { createRebuildService } = load('src/services/rebuildService');
    const CascadeLink = load('src/models/cascadeLinkModel');
    const app = express();
    const session = { authenticated: true, adminUsername: 'isolated-fixture' };
    const csrfToken = issuePanelCsrfToken({ session });
    const Node = { find: filter => query(filter.type === 'hysteria' ? [] : inventory) };
    let state;
    function Link(data) {
        const doc = new CascadeLink({ ...data, _id: linkId });
        doc.save = async () => { await doc.validate(); state.saved = doc.toObject(); };
        return doc;
    }
    const real = createRebuildService({ Link, Node, State: { find: () => query(state.direct ? [{ node: source,
        status: 'installed', desiredState: 'installed', rebuildMachineId: 'fixture-only' }] : []) },
    env: appEnv, locks: { run: async fn => fn(async () => true, effectsForbidden), inspect: async () => null },
    cache: {}, sync: {}, L2tpUser: {}, assertNoRelayAccountIntent: async () => {}, connect: effectsForbidden });
    const service = { ...real, async verifyDraftKcp(row, nodes, verify) {
        state.admission.push({ mode: row.mode, security: row.tunnelSecurity });
        return real.verifyDraftKcp(row, nodes, verify);
    }, async execute(request) {
        assert.equal(request.linkId, linkId);
        assert.ok(state.saved);
        state.dispatch.push(request.preview ? 'preview' : 'apply');
        if (!request.preview) assert.ok(request.expectedPreview === expectedPreview, 'Apply must bind the displayed fixture Preview');
        // Synthetic downstream replies. Router, auth, CSRF, draft validation
        // and verifyDraftKcp run untouched; execution/host I/O do not run.
        return { allowed: true, previewId: expectedPreview, nodes: inventory.map(node => ({ nodeId: node._id,
            profiles: ['main', 'bridge'].map(profile => ({ profile, change: 'replace', protectedChanged: false, sections: ['routing'] })),
        })) };
    } };
    // Only prevent topology-cache work after fake persistence. Never import a
    // panel entry point or start DB, Redis, background services or SSH.
    const cacheFile = require.resolve(path.join(root, 'src/services/cascadeService'));
    require.cache[cacheFile] = { exports: { _invalidateTopologyCache() {} } };
    const operations = { async admit() { return { disposition: 'admitted', observer: { async finish() {} } }; },
        async read() { return null; } };
    const router = routerForRebuild({ service, Node, Link, env: appEnv, operations, operationSessionSecret: 'fixture-only' });
    const cy = process.env.CYTOSCAPE_JS || path.join(path.dirname(require.resolve('cytoscape')), 'cytoscape.min.js');
    app.use(express.json(), (req, res, next) => {
        req.session = session;
        req.sessionID = 'isolated-fixture';
        res.locals.lang = state.lang;
        if (routeAllowed(req.path)) {
            const row = { method: req.method, path: safeRoute(req.path) };
            state.server.push(row);
            res.once('finish', () => { row.status = res.statusCode; });
            const json = res.json.bind(res);
            res.json = value => {
                if (/^[A-Z][A-Z0-9_]+$/.test(value?.error?.code)) row.code = value.error.code;
                return json(value);
            };
        }
        next();
    });
    app.get('/fixture-cytoscape.js', (_, res) => res.type('js').send(readFileSync(cy)));
    app.get('/panel/nodes', async (req, res, next) => {
        try {
            const locals = { lang: state.lang, t: key => t(key, state.lang), locales: getLocale(state.lang),
                c3Rebuild: true, csrfToken, useModernMap: state.ui === 'modern', nodesMapQuery: state.ui,
                nodes: inventory, groups: [], nodesCount: inventory.length, linksCount: 0, ipProtocolCount: {},
                loadBalancingEnabled: false, title: 'Fixture', page: 'nodes' };
            const content = await ejs.renderFile(path.join(root, 'views/nodes.ejs'), locals);
            const html = await ejs.renderFile(path.join(root, 'views/layout.ejs'), { ...locals, content });
            res.set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
            // No CDN in the private netns. Supply the local compatible renderer,
            // but use the production EJS loader, listeners, CSS and forms.
            res.send(state.ui === 'legacy' ? html.replace('<head>', '<head><script src="/fixture-cytoscape.js"></script>') : html);
        } catch (err) { next(err); }
    });
    app.use(express.static(path.join(root, 'public')));
    app.use('/api/cascade', auth, router);
    const row = () => state.saved && { _id: linkId, name: state.saved.name, portalNode: inventory[0], bridgeNode: inventory[1],
        mode: state.saved.mode, tunnelTransport: 'kcp', status: 'pending', active: true };
    app.get(save, (_, res) => res.json({ links: row() ? [row()] : [], topologyRevision: 1, deployedRevision: 0 }));
    app.get('/api/cascade/topology', (_, res) => res.json({
        nodes: inventory.map((n, i) => ({ data: { ...n, id: n._id, label: n.name, status: 'online' }, position: { x: 140 + i * 360, y: 150 } })),
        edges: row() ? [{ data: { id: `link-${linkId}`, linkId, label: row().name, source, target, ...row() } }] : [],
    }));
    app.get('/api/cascade/topology/activation-policy', (_, res) => res.json({ blocked: false }));
    app.get('/api/nodes', (_, res) => res.json(inventory));
    return { app, init(opts) { return state = { ...opts, server: [], dispatch: [], admission: [] }; }, t };
}

// Redacted BiDi projection, not a HAR. Never emit headers, request/response
// bodies, query strings, cookies, authorization, or unfiltered console payloads.
function capture(events) {
    const result = { network: [], console: [] };
    for (const { method, params: p } of events) {
        if (method?.startsWith('network.') && p.request?.url) {
            const url = new URL(p.request.url);
            if (!routeAllowed(url.pathname) || url.hostname !== '127.0.0.1') continue;
            result.network.push({ event: method.slice(8), method: p.request.method, path: safeRoute(url.pathname),
                ...(p.response && { status: p.response.status }) });
        }
        if (method === 'log.entryAdded') {
            const text = p.text || '';
            result.console.push({ level: p.level, kind: p.type, category: /CSP|Content-Security-Policy/.test(text) ? 'offline-cdn-csp'
                : /invalid form control|not focusable/i.test(text) ? 'native-invalid-control' : 'other',
                ...(/^[\w-]*Error: [\w. ]+ is (?:not defined|not a function)$/.test(text) && { text }) });
        }
    }
    return result;
}

const visible = (selector, text) => `(() => {
    const e = document.querySelector(${JSON.stringify(selector)});
    if (!e || !e.checkVisibility({ opacityProperty: true, visibilityProperty: true }) ||
        (${JSON.stringify(text ?? '')} && !e.innerText.includes(${JSON.stringify(text ?? '')}))) return false;
    const r = e.getBoundingClientRect(), hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    return hit === e || e.contains(hit);
})()`;

test('Firefox mKCP: real legacy/modern forms and mounted Rebuild HTTP', { timeout: 120000 }, async () => {
    assert.equal(execFileSync('ip', ['-o', 'link', 'show'], { encoding: 'utf8' }).trim().split('\n').length, 1);
    assert.match(execFileSync('ip', ['-o', 'link', 'show', 'lo'], { encoding: 'utf8' }), /<[^>]*\bUP\b/);
    for (const family of ['-4', '-6']) assert.equal(execFileSync('ip', [family, 'route', 'show', 'default'], { encoding: 'utf8' }).trim(), '');
    const scratch = mkdtempSync(path.join(tmpdir(), 'mkcp-firefox-'));
    const browser = new Firefox(), stand = fixture();
    const server = stand.app.listen(0, '127.0.0.1');
    const observations = [];
    const evidence = { revision: execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
        assets: Object.fromEntries(['public/js/network.js', 'public/js/network/dist/index.js', 'public/js/rebuild-preview.js']
            .map(file => [file, digest(file)])), observations };
    try {
        await once(server, 'listening');
        await browser.start(scratch);
        evidence.firefox = await browser.evaluate('navigator.userAgent');
        await browser.send('session.subscribe', { events: ['network.beforeRequestSent', 'network.fetchError'] });
        for (const lang of ['en', 'ru', 'zh-CN']) for (const ui of ['legacy', 'modern']) for (const mode of ['reverse', 'forward']) {
            if (lang !== 'en' && mode === 'forward') continue;
            const state = stand.init({ ui, mode, lang, direct: true });
            const offset = browser.events.length;
            const report = { ui, mode, lang }; observations.push(report);
            try {
                await browser.navigate(`http://127.0.0.1:${server.address().port}/panel/nodes`);
                const modern = ui === 'modern';
                const form = modern ? 'form[data-nm-create]' : '#addLinkForm';
                const input = name => `${form} [name="${name}"]`;
                const submit = `${form} button[type="submit"]`;
                await browser.wait('!!document.querySelector("#btnAddLink:not(:disabled)") && typeof window.showToast === "function"');
                const asset = modern ? 'js/network/dist/index.js' : 'js/network.js';
                await browser.wait(`!!document.querySelector('script[src="/${asset}?v=${digest(`public/${asset}`).slice(0, 16)}"]')`);
                for (let i = 0; i < 40 && !state.server.some(row => row.path === '/api/cascade/topology' && row.status === 200); i++) await sleep(50);
                assert.ok(state.server.some(row => row.path === '/api/cascade/topology' && row.status === 200));
                await browser.click('#btnAddLink');
                await browser.wait(`!!document.querySelector(${JSON.stringify(input('portalNodeId') + ' option[value="' + source + '"]')})`);
                await browser.fill(input('portalNodeId'), source);
                await browser.fill(input('bridgeNodeId'), target);
                await browser.fill(input('name'), 'Fixture mKCP');
                await sleep(300); // inspector opening transition can move a native click target
                const modeValue = `document.querySelector(${JSON.stringify(input('mode'))}).value`;
                if (await browser.evaluate(modeValue) !== mode) await browser.click(`${form} [data-mode="${mode}"]`);
                assert.equal(await browser.evaluate(modeValue), mode);
                if (modern) await browser.click(`${form} details > summary`);
                await browser.evaluate(`document.querySelector(${JSON.stringify(input('tunnelTransport'))}).scrollIntoView({block:'center',behavior:'instant'})`);
                const preSelection = state.server.length;
                await browser.fill(input('tunnelTransport'), 'kcp');
                report.security = await browser.evaluate(`(() => {const el = document.querySelector(${JSON.stringify(input('tunnelSecurity'))});
                    return { selected: el.value, realityDisabled: el.querySelector('option[value="reality"]').disabled };})()`);
                assert.deepEqual(report.security, { selected: 'none', realityDisabled: true });
                await browser.evaluate(`document.querySelector(${JSON.stringify(input('tunnelSecurity'))}).scrollIntoView({block:'center',behavior:'instant'})`);
                report.realityHint = await browser.evaluate(visible(`${form} [data-kcp-reality-hint]`, stand.t('network.kcpRealityUnavailable', state.lang)));
                assert.deepEqual(writesOnly(state.server.slice(preSelection)), []);
                {
                    const before = state.server.length, event = browser.events.length;
                    await browser.evaluate(`(() => { window.validation = []; const el = document.querySelector(${JSON.stringify(form)});
                        for (const event of ['invalid','submit','click']) el.addEventListener(event, e => {
                            if (event !== 'click' || e.target.closest('[type=submit]')) window.validation.push([event,e.isTrusted,e.target.name || '']);
                        }, true); })()`);
                    await browser.fill(input('kcpMtu'), '575');
                    if (modern) await browser.click(`${form} details > summary`); // invalid input inside a closed disclosure
                    await browser.click(submit);
                    await sleep(350);
                    report.invalid = { ...capture(browser.events.slice(event)), server: writesOnly(state.server.slice(before)),
                        dom: await browser.evaluate('window.validation'),
                        focus: await browser.evaluate('document.activeElement?.name || document.activeElement?.tagName'),
                        hint: await browser.evaluate(visible(`${form} [role="alert"]`, stand.t(modern ? 'network.map.create.badKcp' : 'network.kcpInvalidLink', state.lang))) };
                    assert.deepEqual(report.invalid.server, []);
                    assert.deepEqual(writesOnly(report.invalid.network), []);
                    assert.deepEqual(report.invalid.dom, [['click', true, ''], ['invalid', true, 'kcpMtu']]);
                    if (modern && !(await browser.evaluate(`document.querySelector('${form} details').open`))) await browser.click(`${form} details > summary`);
                    await browser.fill(input('kcpMtu'), '1350');
                }
                assert.equal(await browser.evaluate(modeValue), mode);
                await browser.click(submit);
                if (mode === 'reverse') {
                    const expected = stand.t('network.rebuildKcpL2tpListenerUnsupported', state.lang).replace('{nodeName}', inventory[0].name);
                    await browser.wait(`document.querySelector('#toast')?.classList.contains('show') || document.querySelector('#rebuildPreview')?.open || ${visible(`${form} [role="alert"]`)}`);
                    await sleep(450); // let the toast animation finish before hit-testing
                    report.refusal = { toast: await browser.evaluate(visible('#toast', expected)),
                        toastVisible: await browser.evaluate(visible('#toast')),
                        inline: await browser.evaluate(visible(`${form} [role="alert"]`, expected)),
                        dialog: await browser.evaluate(visible('#rebuildPreviewWarning', expected)),
                        draftSaved: Boolean(state.saved) };
                    assert.deepEqual(writesOnly(state.server), [{ method: 'POST', path: save, status: 409, code: directDenied }]);
                    assert.equal(state.saved, undefined);
                    assert.deepEqual(state.dispatch, []);
                } else {
                    await browser.wait('document.querySelector("#rebuildPreview")?.open && !document.querySelector("#rebuildPreviewApply")?.hidden');
                    assert.equal(state.saved.mode, mode);
                    assert.deepEqual(state.dispatch, ['preview']);
                    const beforeApply = modern ? [save, preview] : [save];
                    assert.deepEqual(writesOnly(state.server).map(r => r.path), beforeApply);
                    await browser.click('#rebuildPreviewApply');
                    await browser.wait('!document.querySelector("#rebuildPreview")?.open');
                    for (let i = 0; i < 30 && state.dispatch.length < 2; i++) await sleep(50);
                    assert.deepEqual(state.dispatch, ['preview', 'apply']);
                    assert.deepEqual(writesOnly(state.server).map(r => r.path),
                        [...beforeApply, modern ? `${save}/:id/deploy` : '/api/cascade/topology/deploy']);
                }
                assert.deepEqual(state.admission, [{ mode, security: 'none' }]);
                await sleep(350);
                const net = writesOnly(capture(browser.events.slice(offset)).network);
                const receipts = writesOnly(state.server);
                assert.deepEqual(net.filter(r => r.event === 'beforeRequestSent').map(({ method, path }) => ({ method, path })),
                    receipts.map(({ method, path }) => ({ method, path })));
                assert.equal(net.some(r => r.event === 'fetchError'), false);
                assert.deepEqual(net.filter(r => r.event === 'responseCompleted').map(({ event, ...r }) => r),
                    receipts.map(({ code, ...r }) => r));
            } finally {
                Object.assign(report, capture(browser.events.slice(offset)), { server: state.server, dispatch: state.dispatch, admission: state.admission });
                console.log(JSON.stringify({ ui, mode, lang, realityHint: report.realityHint, invalid: report.invalid?.dom,
                    focus: report.invalid?.focus, invalidHint: report.invalid?.hint, refusal: report.refusal, writes: writesOnly(report.server) }));
            }
        }
        const failures = observations.flatMap(({ ui, mode, lang, invalid, refusal, realityHint }) => [
            !realityHint && 'disabled REALITY has no visible explanation',
            invalid && !invalid.hint && 'invalid mKCP Save has no persistent explanation',
            refusal && !(refusal.inline || refusal.dialog || refusal.toast) && 'localized DIRECT refusal not visible',
        ].filter(Boolean).map(failure => `${lang} ${ui} ${mode}: ${failure}`));
        assert.equal(failures.join('\n'), '');
    } finally {
        if (process.env.EVIDENCE_FILE) writeFileSync(process.env.EVIDENCE_FILE, JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
        await browser.close();
        server.closeAllConnections();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    }
});
