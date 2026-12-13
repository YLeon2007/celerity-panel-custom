'use strict';

// Run with Node 22+, Firefox ESR and installed dependencies in a loopback-only namespace.
// Supply synthetic config only (PANEL_DOMAIN, ACME_EMAIL, ENCRYPTION_KEY of at least
// 32 characters, SESSION_SECRET), not a real panel's .env file.
// unshare -Urn -- sh -c 'ip link set lo up && node --test scripts/test-extra-inbound-consent-browser.cjs'
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces, tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { getLocale, t } = require('../src/middleware/i18n');
const { mount, oldSni, newSni, extra } = require('../src/routes/tests/helpers/rebuildClientConsentFixture');

test.after(() => require.cache[require.resolve('../src/services/sshPoolService')]?.exports.closeAll());

const root = join(__dirname, '..');
const nodeId = '1'.repeat(24), csrf = 'A'.repeat(43);
const card = `/panel/nodes/${nodeId}`;
const preview = '/api/cascade/rebuild/preview', deploy = '/api/cascade/topology/deploy';
const status = `/api/nodes/${nodeId}/status`, operations = '/api/cascade/rebuild/operations/';
const action = `[data-apply-node-settings="${nodeId}"]`;
const parts = suffix => '#rebuildPreview' + suffix;
const q = selector => `document.querySelector(${JSON.stringify(selector)})`;
const copy = (lang, key) => t(`network.rebuildPreview.${key}`, lang);
const publicTag = 'extra <em data-fixture-tag>$&</em>';
const privateValue = 'fixture-private-value';
const added = { tag: publicTag.replace(' <', '\n\u202e<'), port: 65535, changes: [{ field: 'added' }] };
const removed = { tag: 'extra-old', port: 1, changes: [{ field: 'removed' }] };
const sni = { tag: 'vless-main', port: 443, changes: [{ field: 'sni', before: ['old.example'], after: ['new.example'] }] };
const gold = {
    en: ['Apply node settings', `New inbound: port 65535 · ${publicTag}`, 'Removing inbound: extra-old · port 1',
        'Inbound vless-main · port 443', '  • Server names (SNI): old.example → new.example'],
    ru: ['Применить настройки узла', `Новый вход: порт 65535 · ${publicTag}`, 'Удаляется вход: extra-old · порт 1',
        'Вход vless-main · порт 443', '  • Имена сервера (SNI): old.example → new.example'],
    'zh-CN': ['应用节点设置', `新增入站：端口 65535 · ${publicTag}`, '将移除入站：extra-old · 端口 1',
        '入站 vless-main · 端口 443', '  • 服务器名称（SNI）: old.example → new.example'],
};
const node = { _id: nodeId, name: 'Fixture relay', type: 'xray', cascadeRole: 'relay', active: true, groups: [], port: 443 };
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const bound = number => ({ expectedPreview: number.toString(16).padStart(128, 'a'),
    acceptClientChanges: number.toString(16).padStart(64, 'b') });

function report(inbounds, approval, confirmable) {
    return {
        allowed: false, previewId: approval.expectedPreview,
        ...(confirmable && { clientChangesConfirmable: true, acceptClientChanges: approval.acceptClientChanges }),
        clientChanges: [{ nodeId, nodeName: node.name, inbounds }],
        nodes: [{ nodeId, role: 'relay', profiles: [{ profile: 'main', change: 'replace',
            sections: ['inbounds'], protectedChanged: true }] }],
    };
}

test('shipped node Preview in offline Firefox', { timeout: 75_000 }, async context => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo'], 'run in an isolated loopback-only namespace');
    const scratch = mkdtempSync(join(tmpdir(), 'extra-inbound-consent-'));
    const browser = new Firefox();
    const assets = new Map([
        '/css/style.min.css', '/css/rebuild-progress.css', '/js/app.js', '/js/rebuild-preview.js',
        '/js/rebuild-operation-progress.js', '/js/portal-publication.js', '/img/xray.svg', '/img/hysteria.svg',
    ].map(path => [path, readFileSync(join(root, 'public', path))]));
    const revision = createHash('sha256').update(assets.get('/js/rebuild-preview.js')).digest('hex').slice(0, 16);
    const scriptUrl = `/js/rebuild-preview.js?v=${revision}`;
    const failures = [];
    let origin, lang, inbounds, confirmable, outcome, classic, mounted, scopedRefusal, approval, operationId, serial = 0, posts, reads;
    const server = createServer(async (req, res) => {
        const path = new URL(req.url, origin).pathname;
        const send = (body, code = 200, type = 'application/json') => {
            res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(body) : body);
        };
        try {
            if (req.method === 'GET' && path === card) {
                const body = await ejs.renderFile(join(root, 'views/node-form.ejs'), {
                    t: key => t(key, lang), lang, locales: getLocale(lang), node: mounted?.cards[0] ?? node, c3Rebuild: !classic,
                    csrfToken: mounted?.csrf ?? csrf, cascadeLinks: [], groups: [], error: null, panelDomain: '', panelAcmeEmail: '',
                    lastInitScript: '', candidateNodes: [], baseUrl: '',
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><html lang="${lang}"><link rel="stylesheet" href="/css/style.min.css">
                    ${body}<script defer src="/js/app.js"></script></html>`, 200, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && assets.has(path)) {
                if (path === '/js/rebuild-preview.js') assert.equal(req.url, scriptUrl);
                if (path === '/js/portal-publication.js') {
                    const hash = createHash('sha256').update(assets.get(path)).digest('hex').slice(0, 16);
                    assert.equal(req.url, `${path}?v=${hash}`);
                }
                const type = path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'image/svg+xml';
                return send(assets.get(path), 200, type);
            }
            if (req.method === 'GET' && path === '/favicon.ico') return send({}, 404);
            if (mounted && path.startsWith('/api/cascade/')) return mounted.app(req, res);
            if (req.method === 'GET' && path.startsWith('/api/')) {
                reads.push(path);
                if (path === status) return send({ status: 'online' });
                if (path.startsWith(operations) && path.endsWith('/journal')) return send({}, 404);
                if (path === operations + operationId) return send({ operationId, status: 'unknown' });
            }
            if (req.method === 'POST') {
                const chunks = [];
                for await (const chunk of req) chunks.push(chunk);
                const body = JSON.parse(Buffer.concat(chunks));
                posts.push([path, body]);
                assert.equal(req.headers['content-type'], 'application/json');
                assert.equal(req.headers['x-csrf-token'], csrf);
                assert.equal(req.headers.origin, origin);
                if (path === preview) {
                    assert.deepEqual(body, { nodeId });
                    approval = bound(++serial);
                    return send({ ...report(inbounds, approval, confirmable), ...(scopedRefusal && {
                        transitBlocked: true, transitRefusal: 'portal-scoped-lifecycle-unavailable',
                    }) });
                }
                if (path === deploy) {
                    assert.equal(confirmable, true);
                    assert.deepEqual(body, { nodeId, ...approval });
                    approval = null; // the fixture accepts only the latest Preview, once
                    operationId = req.headers['x-rebuild-operation-id'];
                    assert.match(operationId, uuid);
                    assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                    if (outcome === 'unknown') return send({ operationId, applyOutcome: 'unknown',
                        error: { code: 'REBUILD_PREVIEW_CHANGED', message: privateValue } }, 409);
                    return send({ ...report([], { expectedPreview: body.expectedPreview }, false),
                        allowed: true, operationId, executionMode: 'rebuild', status: 'succeeded' });
                }
            }
            assert.fail(`unexpected fixture request ${req.method} ${path}`);
        } catch (error) { failures.push(error); return send({}, 500); }
    });
    async function open(language, rows, options = {}) {
        lang = language; inbounds = rows; confirmable = options.confirmable ?? true;
        outcome = options.outcome; classic = options.classic; scopedRefusal = options.scopedRefusal;
        approval = operationId = null;
        posts = []; reads = [];
        await browser.navigate(origin + card);
        assert.deepEqual(posts, []);
        if (classic) return;
        assert.equal(await browser.evaluate(q(`script[src="${scriptUrl}"]`) + ' !== null'), true);
        assert.equal(await browser.evaluate(`${q(action)}.textContent.trim()`), gold[lang][0]);
        await browser.evaluate(`(() => {
            window.fixtureClicks = [];
            document.addEventListener('click', e => {
                if (e.target.matches(${JSON.stringify(action + ', ' + parts('Apply'))})) {
                    window.fixtureClicks.push([e.target.id || 'node', e.target.textContent.trim(), e.isTrusted]);
                }
            }, true);
        })()`);
    }
    const readDialog = () => browser.evaluate(`(() => {
        const dialog = ${q(parts(''))}, details = ${q(parts('Details'))}, r = details.getBoundingClientRect();
        return { title: ${q(parts('Title'))}.textContent, warning: ${q(parts('Warning'))}.textContent,
            visible: dialog.open && document.elementFromPoint(r.left + 8, r.top + 8) === details,
            lines: details.innerText.split('\\n').slice(2), children: details.childElementCount,
            hidden: ${q(parts('Apply'))}.hidden, apply: ${q(parts('Apply'))}.textContent,
            cancel: ${q(parts('Cancel'))}.textContent, focused: document.activeElement.id };
    })()`);
    const previewOnly = (count = 1) => assert.deepEqual(posts, Array.from({ length: count }, () => [preview, { nodeId }]));
    const ready = () => browser.wait(`!${q(parts(''))}.open && !${q(action)}.disabled`);
    const begin = async () => {
        // Opening is read-only. Activate the actual card button without depending
        // on pointer delivery after scrolling the long edit form. Confirm via BiDi.
        await browser.evaluate(`(() => {
            const button = ${q(action)};
            if (button.disabled || !button.getClientRects().length) throw Error('Node action unavailable');
            button.click();
        })()`);
        await browser.wait(`${q(parts(''))}.open`, 4000);
    };
    const review = async () => {
        await browser.click(parts('Apply'));
        await browser.wait(`${q(parts(''))}.open && ${q(parts('Title'))}.textContent === ${JSON.stringify(copy(lang, 'clientChanges.title'))}`);
    };
    const cancel = async () => { await browser.click(parts('Cancel')); await ready(); };
    function checkDisplay(dialog, expected) {
        assert.equal(dialog.visible, true);
        assert.equal(dialog.children, 0, 'tag must be literal text, never a DOM element');
        assert.deepEqual(dialog.lines, expected);
        assert.equal(dialog.warning, copy(lang, 'clientChanges.warning'));
    }
    function mountBrowser(t, extraInstalled = false) {
        const replies = [];
        const observe = (req, res, next) => {
            if (req.method === 'POST') {
                posts.push([req.originalUrl, req.body]);
                const send = res.send;
                // Observe the complete serialized JSON; do not replace the
                // reply, intercept fetch, or infer browser dispatch from Apply.
                res.send = function (json) {
                    replies.push({ status: res.statusCode, json });
                    return send.call(this, json);
                };
            }
            next();
        };
        // The advisory progress journal is not part of business admission.
        const f = mount(t, { extraInstalled, observe, operations: { track() {}, async get() { return null; } } });
        mounted = f;
        t.after(() => { mounted = undefined; });
        return Object.assign(f, { replies });
    }
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        origin = `http://127.0.0.1:${server.address().port}`;
        await browser.start(scratch);
        for (const [kind, line] of [['added', 'New inbound: port 45001 · managed-extra'],
            ['removed', 'Removing inbound: managed-extra · port 45001']]) {
            await context.test(`mounted ${kind}: real Preview renders but Firefox cannot Apply`, async t => {
                const f = mountBrowser(t, kind === 'removed');
                const original = structuredClone(f.profiles);
                f.cards[0].xray.extraInbounds = kind === 'added' ? [{ ...extra }] : [];
                await open('en', []);
                await begin(); previewOnly();
                const dialog = await readDialog();
                assert.equal(dialog.visible, true);
                assert.ok(dialog.lines.includes(line), `missing mounted lifecycle line: ${line}`);
                assert.equal(dialog.title, copy(lang, 'refused'));
                assert.equal(dialog.hidden, true);
                assert.equal(dialog.warning.split('\n\n')[0], copy(lang, 'clientChanges.warning'));
                assert.equal(f.replies.length, 1);
                assert.equal(f.replies[0].status, 200);
                const report = JSON.parse(f.replies[0].json);
                assert.equal(report.allowed, false);
                assert.equal(Object.hasOwn(report, 'clientChangesConfirmable'), false);
                assert.equal(Object.hasOwn(report, 'acceptClientChanges'), false);
                assert.deepEqual(report.clientChanges, [{ nodeId, nodeName: f.cards[0].name, inbounds: [
                    { tag: extra.inboundTag, port: extra.port, changes: [{ field: kind }] },
                ] }]);
                await cancel(); previewOnly();
                assert.deepEqual(f.hostEffects, []);
                assert.deepEqual(f.trace, []);
                assert.deepEqual(f.profiles, original);
                t.diagnostic(`Preview 200, exact ${kind} copy, Apply hidden, 0 deploy POSTs and 0 host effects`);
            });
        }
        await context.test('mounted same-tag SNI: cancel explicit consent, reopen, apply only the fresh pair', async t => {
            const f = mountBrowser(t);
            const original = structuredClone(f.profiles);
            const card = f.edit(nodeId);
            await open('en', []);
            const sniLines = ['Inbound clients · port 20001', `  • Server names (SNI): ${oldSni} → ${newSni}`];
            const pair = index => {
                assert.equal(f.replies[index].status, 200);
                const report = JSON.parse(f.replies[index].json);
                assert.equal(report.allowed, false);
                assert.equal(report.clientChangesConfirmable, true);
                assert.deepEqual(report.clientChanges, [{ nodeId, nodeName: card.name, inbounds: [
                    { tag: 'clients', port: 20001, changes: [{ field: 'sni', before: [oldSni], after: [newSni] }] },
                ] }]);
                assert.match(report.previewId, /^[a-f0-9]{128}$/);
                assert.match(report.acceptClientChanges, /^[a-f0-9]{64}$/);
                return { expectedPreview: report.previewId, acceptClientChanges: report.acceptClientChanges };
            };
            const checkStep = async (title, button) => {
                const dialog = await readDialog();
                assert.equal(dialog.visible, true);
                assert.deepEqual(dialog.lines.slice(0, 2), sniLines);
                assert.equal(dialog.title, copy(lang, title));
                assert.equal(dialog.hidden, false);
                assert.equal(dialog.apply, copy(lang, `clientChanges.${button}`));
                assert.equal(dialog.focused, 'rebuildPreviewCancel');
            };
            await begin(); previewOnly();
            await checkStep('deployTitle', 'review');
            const dismissed = pair(0);
            await review(); previewOnly();
            await checkStep('clientChanges.title', 'apply');
            await cancel(); previewOnly();
            assert.deepEqual(f.profiles, original);
            assert.deepEqual(f.hostEffects, []);
            // Preview IDs are deterministic for an unchanged snapshot. Change
            // only the bound display name, leaving this exact SNI edit intact.
            card.name = 'Renamed fixture portal';
            await begin(); previewOnly(2);
            await checkStep('deployTitle', 'review');
            const accepted = pair(1);
            assert.notEqual(accepted.expectedPreview, dismissed.expectedPreview);
            assert.notEqual(accepted.acceptClientChanges, dismissed.acceptClientChanges);
            await review(); previewOnly(2);
            await checkStep('clientChanges.title', 'apply');
            assert.deepEqual(f.hostEffects, []);
            await browser.click(parts('Apply'));
            await ready();
            assert.deepEqual(posts, [[preview, { nodeId }], [preview, { nodeId }], [deploy, { nodeId, ...accepted }]]);
            assert.deepEqual(await browser.evaluate('window.fixtureClicks.filter(([id]) => id === "rebuildPreviewApply")'), [
                ['rebuildPreviewApply', copy(lang, 'clientChanges.review'), true],
                ['rebuildPreviewApply', copy(lang, 'clientChanges.review'), true],
                ['rebuildPreviewApply', copy(lang, 'clientChanges.apply'), true],
            ]);
            assert.equal(f.replies.length, 3);
            assert.equal(f.replies[2].status, 200);
            const result = JSON.parse(f.replies[2].json);
            assert.deepEqual([result.executionMode, result.status, result.allowed, result.previewId],
                ['rebuild', 'succeeded', true, accepted.expectedPreview]);
            assert.match(result.operationId, uuid);
            assert.deepEqual(reads.filter(path => path === status), [status]);
            assert.deepEqual(f.profile(nodeId).inbounds.find(row => row.tag === 'clients').streamSettings.realitySettings.serverNames, [newSni]);
            assert.ok(f.trace.includes('commit'));
            t.diagnostic('2 real Preview token pairs, 0 deploys before final trusted click, 1 bound deploy, modeled MAIN readback');
        });
        for (const [language, [, addLine, removeLine, ...sniLines]] of Object.entries(gold)) {
            await context.test(`${language}: exact add/remove/SNI rows, Cancel and trusted bound Apply`, async () => {
                await open(language, [added, removed, sni]);
                await begin(); previewOnly();
                const first = await readDialog();
                checkDisplay(first, [addLine, removeLine, ...sniLines]);
                assert.equal(first.title, copy(lang, 'deployTitle'));
                assert.equal(first.hidden, false);
                assert.equal(first.apply, copy(lang, 'clientChanges.review'));
                assert.equal(first.focused, 'rebuildPreviewCancel');
                await review(); previewOnly();
                const second = await readDialog();
                checkDisplay(second, first.lines);
                assert.equal(second.apply, copy(lang, 'clientChanges.apply'));
                assert.equal(second.cancel, t('common.cancel', lang));
                assert.equal(second.focused, 'rebuildPreviewCancel');
                const dismissed = approval;
                await cancel(); previewOnly();
                // Also confirm a standalone removal, with a different fresh token.
                if (language === 'ru') inbounds = [removed];
                await begin(); previewOnly(2);
                await review(); previewOnly(2);
                checkDisplay(await readDialog(), language === 'ru' ? [removeLine] : first.lines);
                const accepted = approval;
                assert.notDeepEqual(accepted, dismissed);
                await browser.click(parts('Apply'));
                await ready();
                assert.deepEqual(posts, [[preview, { nodeId }], [preview, { nodeId }], [deploy, { nodeId, ...accepted }]]);
                assert.deepEqual(reads.filter(path => path === status), [status]);
                assert.deepEqual(await browser.evaluate('window.fixtureClicks'), [
                    ['node', gold[lang][0], false], ['rebuildPreviewApply', first.apply, true],
                    ['node', gold[lang][0], false], ['rebuildPreviewApply', first.apply, true],
                    ['rebuildPreviewApply', second.apply, true],
                ]);
            });
        }
        await context.test('refusal shows a valid removal without Apply; malformed lifecycle rows fail closed', async () => {
            await open('ru', [removed], { confirmable: false });
            await begin();
            const refusal = await readDialog();
            checkDisplay(refusal, [gold.ru[2]]);
            assert.equal(refusal.title, copy(lang, 'refused'));
            assert.equal(refusal.hidden, true);
            await cancel(); previewOnly();
            const malformed = [0, 65536, 1.5, '443', null].map(port => ({ ...added, port }));
            malformed.push({ ...removed, changes: [...removed.changes, ...sni.changes] });
            for (const row of malformed) {
                await open('ru', [sni, row]);
                await begin();
                const invalid = await readDialog();
                assert.equal(invalid.title, copy(lang, 'refused'));
                assert.equal(invalid.hidden, true);
                assert.deepEqual(invalid.lines, []);
                await cancel(); previewOnly();
            }
        });
        await context.test('scoped membership Preview shows localized instructions, never a consent button', async () => {
            for (const [language, message] of Object.entries({ ru: 'Сначала отключите развилку у портала',
                en: 'First disable split routing on the portal', 'zh-CN': '请先关闭入口节点的分流' })) {
                await open(language, [added], { scopedRefusal: true });
                await begin();
                const dialog = await readDialog();
                assert.equal(dialog.visible, true);
                assert.equal(dialog.title, copy(lang, 'refused'));
                assert.ok(dialog.warning.includes(message));
                assert.equal(dialog.hidden, true, 'even a report with consent fields cannot override the refusal');
                await cancel();
                previewOnly();
            }
        });
        await context.test('add-only ambiguous acknowledgement permits lookup, not replay', async () => {
            await open('en', [{ ...added, changes: [{ field: 'added', before: privateValue, after: { key: privateValue } }] }],
                { outcome: 'unknown' });
            await begin();
            checkDisplay(await readDialog(), [gold.en[1]]);
            await review();
            const accepted = approval;
            await browser.click(parts('Apply'));
            const unknownTitle = copy(lang, 'applyUnknownTitle');
            const unknown = `${q(parts(''))}.open && ${q(parts('Title'))}.textContent === ${JSON.stringify(unknownTitle)}`;
            await browser.wait(unknown);
            assert.equal((await readDialog()).hidden, true);
            await cancel();
            await begin();
            assert.equal((await readDialog()).title, unknownTitle);
            assert.ok(!(await readDialog()).warning.includes(privateValue));
            const before = reads.filter(path => path === operations + operationId).length;
            await browser.click(parts('Lookup'));
            await browser.wait(`!${q(parts('Lookup'))}.disabled`);
            assert.equal(reads.filter(path => path === operations + operationId).length, before + 1);
            await cancel();
            assert.deepEqual(posts, [[preview, { nodeId }], [deploy, { nodeId, ...accepted }]]);
            assert.ok(!reads.includes(status));
            await browser.evaluate('sessionStorage.clear()');
        });
        await context.test('Classic card does not mount the Rebuild action or shared dialog', async () => {
            await open('ru', [], { classic: true });
            assert.equal(await browser.evaluate(`Boolean(${q(action)} || ${q(parts(''))})`), false);
            assert.deepEqual(posts, []);
        });
        assert.deepEqual(failures, []);
    } finally {
        try {
            if (browser.socket?.readyState === 1 && browser.child.exitCode === null) {
                const exited = once(browser.child, 'exit', { signal: AbortSignal.timeout(6000) });
                // The shared helper escalates immediately; give native close time to finish first.
                await Promise.all([browser.send('browser.close'), exited]);
            }
        } finally {
            const closed = await browser.close();
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
            rmSync(scratch, { recursive: true, force: true });
            assert.equal(closed.exitCode, 0);
            assert.equal(closed.signalCode, null);
            assert.equal(closed.profileRemoved, true);
            context.diagnostic('Original Firefox exited naturally (0); disposable profile removed');
        }
    }
});
