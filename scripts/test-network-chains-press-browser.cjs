'use strict';

// Private loopback-only namespace and private Xvfb display for real focusout.
// Run the same assertions against either dist.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { t, getLocale } = require('../src/middleware/i18n');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');

const root = path.resolve(__dirname, '..');
const [portal, relay, link, solo] = ['1', '2', '3', '4'].map(n => n.repeat(24));
const linkKey = `link-${link}`;
const nodes = [[portal, 'Portal', 'portal'], [relay, 'Relay', 'relay'], [solo, 'Standalone', '']]
    .map(([_id, name, cascadeRole]) => ({ _id, name, cascadeRole, type: 'xray', active: true, groups: [] }));
const graph = revision => ({
    nodes: nodes.map(n => ({ data: { ...n, id: n._id, label: n._id === portal && revision ? `Portal ${revision}` : n.name, status: 'online' } })),
    edges: revision === 'removed' ? [] : [{ data: { id: linkKey, linkId: link, source: portal, target: relay,
        label: `Link ${revision}`, mode: 'forward', status: 'deployed' } }],
});
const pill = `.nmc-pill[data-link="${linkKey}"]`;
const card = `.nmc-card[data-node="${portal}"]`;
const row = `.nmc-srow[data-target="link:${linkKey}"]`;
const standalone = `.nmc-solo[data-node="${solo}"]`;
const inspector = '.nm-insp.open';
const q = JSON.stringify;

function trace() {
    window.pressTrace = [];
    window.gesture = [];
    for (const type of ['pointerdown', 'pointermove', 'pointerup', 'pointercancel', 'mouseup', 'click', 'focusout']) document.addEventListener(type, e => {
        if (!window.pressed) return;
        const same = window.pressed.contains(e.target);
        window.gesture.push({ type, same, id: e.pointerId, button: e.button, buttons: e.buttons, trusted: e.isTrusted, t: performance.now() });
        if (e.isTrusted && ['pointerdown', 'pointerup', 'click'].includes(type)) window.pressTrace.push([type, same, e.clientX, e.clientY]);
    }, true);
    new MutationObserver(() => {
        if (window.pressed && !window.pressed.isConnected) window.disconnectedAt ??= performance.now();
    }).observe(document.getElementById('networkRoot'), { childList: true, subtree: true });
}

// Installed before the app only in this browser. Bracket the actual callbacks;
// old-node removal inside the callback proves that a deferred render flushed.
function traceCancellationHandlers() {
    window.cancelHandlers = [];
    const add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (type, handler, options) {
        const matches = type === 'pointercancel' && this === window || type === 'focusout' && this.className === 'nmc';
        if (!matches || !options?.signal) return add.call(this, type, handler, options);
        return add.call(this, type, function (event) {
            const el = window.pressed;
            const connectedBefore = el?.isConnected;
            handler.call(this, event);
            if (el) window.cancelHandlers.push({ type, id: event.pointerId, same: el.contains(event.target),
                trusted: event.isTrusted, connectedBefore, connectedAfter: el.isConnected });
        }, options);
    };
}

test('Chains keeps a native down/up on the same control across topology refresh', { timeout: 100000 }, async tcase => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(path.join(process.env.TMPDIR, 'chains-press-'));
    const browser = new Firefox();
    let revision = '', reads = 0;
    const unexpected = [];
    const server = createServer(async (req, res) => {
        try {
            const { pathname } = new URL(req.url, 'http://fixture.invalid');
            assert.equal(req.method, 'GET');
            const send = (body, mime) => {
                res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'no-store' }); res.end(body);
            };
            if (pathname === '/api/cascade/topology') {
                reads++;
                return send(JSON.stringify(graph(revision)), 'application/json');
            }
            if (pathname === '/panel/nodes') {
                const html = await ejs.renderFile(path.join(root, 'views/nodes.ejs'), {
                    lang: 'en', t: key => t(key, 'en'), locales: getLocale('en'), nodes,
                    c3Rebuild: true, c3RemoveUnreachable: false, csrfToken: 'A'.repeat(43),
                    useModernMap: true, nodesMapQuery: 'modern', groups: [], linksCount: 1, ipProtocolCount: {}, loadBalancingEnabled: false,
                });
                return send(`<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}`, 'text/html');
            }
            if (/^\/(css|js|vendor|fonts|img)\//.test(pathname)) {
                const file = path.join(root, 'public', pathname);
                const ext = path.extname(file);
                return send(readFileSync(file), { '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml' }[ext] || 'application/octet-stream');
            }
            if (pathname !== '/favicon.ico') unexpected.push(pathname);
            res.writeHead(404).end();
        } catch (e) { if (e.code !== 'ENOENT') unexpected.push(e.message); res.writeHead(404).end(); }
    });
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        const headed = !!process.env.DISPLAY;
        await browser.start(scratch, { headless: !headed });
        if (headed) {
            const ids = execFileSync('xdotool', ['search', '--sync', '--onlyvisible', '--class', 'firefox'],
                { encoding: 'utf8', timeout: 5000 }).trim().split('\n');
            assert.equal(ids.length, 1, 'only the fixture Firefox window is visible');
            execFileSync('xdotool', ['windowfocus', '--sync', ids[0]], { timeout: 5000 });
        }
        await browser.send('script.addPreloadScript', { functionDeclaration: traceCancellationHandlers.toString() });
        const ev = s => browser.evaluate(s);
        const wait = (s, ms = 4500) => browser.wait(s, ms);
        const get = s => `document.querySelector(${q(s)})`;
        const outside = [5, 5];
        const native = actions => browser.send('input.performActions', { context: browser.context, actions: [
            { id: 'mouse', type: 'pointer', parameters: { pointerType: 'mouse' }, actions },
        ] });
        const move = ([x, y]) => ({ type: 'pointerMove', origin: 'viewport', duration: 0, x, y });
        const down = { type: 'pointerDown', button: 0 };
        const up = { type: 'pointerUp', button: 0 };
        const rightDown = { type: 'pointerDown', button: 2 };
        const rightUp = { type: 'pointerUp', button: 2 };
        const frame = () => ev('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))');
        const open = async () => {
            revision = '';
            await browser.navigate(`http://127.0.0.1:${server.address().port}/panel/nodes`);
            await wait(`!!${get(pill)}?.style.left`);
            await ev(`(${trace})()`);
            await ev("document.addEventListener('contextmenu', e => e.preventDefault())");
        };
        const start = async selector => {
            const point = await ev(`(async () => {
                const el = ${get(selector)};
                el.scrollIntoView({block:'center', behavior:'instant'});
                for (let i = 0, last = '', count = 0; i < 120; i++) {
                    await new Promise(requestAnimationFrame);
                    const r = el.getBoundingClientRect(), x = Math.round(r.x + r.width / 2), y = Math.round(r.y + r.height / 2);
                    const key = [x, y, r.width, r.height].join();
                    count = el.contains(document.elementFromPoint(x, y)) ? key === last ? count + 1 : 1 : 0;
                    if (count === 4) { window.pressed = el; return [x, y]; }
                    last = key;
                }
                throw Error('unstable test control');
            })()`);
            await native([move(point), down]);
            return point;
        };
        const refresh = async next => {
            const before = reads;
            revision = next;
            await ev(`${get('#btnNetworkRefresh')}.click()`);
            await wait(`!${get('#btnNetworkRefresh')}.disabled`);
            assert.equal(reads, before + 1, 'exactly one refresh completed');
        };
        const connected = () => ev('window.pressed.isConnected');
        const events = () => ev('window.gesture');
        const downEvent = async () => {
            const event = (await events()).find(e => e.type === 'pointerdown' && e.same && e.trusted);
            assert.ok(Number.isInteger(event?.id), 'trusted primary pointerdown on original element');
            return event;
        };
        const stillDeferred = async () => assert.equal(await connected(), true, 'original control retained while refresh is pending');
        const focusPage = async () => {
            // XSetInputFocus alone can focus the browser chrome. Give content
            // real X11 focus through an inert fixture-only target, not a map click.
            const [x, y] = await ev(`(() => {
                const probe = document.createElement('input');
                probe.id = 'fixture-content-focus';
                probe.type = 'button';
                probe.style.cssText = 'position:fixed;left:12px;top:12px;width:24px;height:24px;z-index:2147483647';
                probe.addEventListener('click', e => { window.fixtureFocusClick = e.isTrusted; });
                document.body.append(probe);
                return [Math.round(mozInnerScreenX + 24), Math.round(mozInnerScreenY + 24)];
            })()`);
            execFileSync('xdotool', ['mousemove', '--sync', String(x), String(y), 'click', '1'], { timeout: 5000 });
            await wait("window.fixtureFocusClick && document.hasFocus() && document.activeElement.id === 'fixture-content-focus'");
            await ev("document.getElementById('fixture-content-focus').remove()");
        };
        const label = suffix => wait(`${get(card)}?.textContent.includes(${q(`Portal ${suffix}`)})`);
        const noInspector = async () => { await frame(); assert.equal(await ev(`!!${get(inspector)}`), false); };
        for (const [name, selector, selected] of [
            ['link pill', pill, `${pill}.sel`], ['node card', card, `${card}.sel`],
            ['sidebar link', row, `${row}.active`], ['standalone card', standalone, `${standalone}.sel`],
        ]) await tcase.test(`replace-structural: ${name}`, async () => {
            await open();
            const [x, y] = await start(selector);
            await refresh('intermediate'); await refresh('latest');
            const held = await connected();
            await native([up]);
            const events = await ev('window.pressTrace');
            assert.deepEqual(events[0], ['pointerdown', true, x, y]);
            assert.equal(held, true, 'structural refresh disconnected the pressed control before release');
            assert.deepEqual(events, [['pointerdown', true, x, y], ['pointerup', true, x, y], ['click', true, x, y]]);
            await wait(`!!${get(inspector)} && !!${get(selected)}`);
            await label('latest');
            assert.equal(await connected(), false, 'redraw was not flushed after click');
        });
        await tcase.test('removed link is never selected by its retained click', async () => {
            await open();
            const [x, y] = await start(pill);
            await refresh('removed');
            const held = await connected();
            await native([up]);
            assert.equal(held, true);
            assert.deepEqual(await ev('window.pressTrace'), [['pointerdown', true, x, y], ['pointerup', true, x, y], ['click', true, x, y]]);
            await wait(`!${get(pill)}`);
            await noInspector();
        });
        for (const moveAfterLeftUp of [false, true]) {
            await tcase.test(moveAfterLeftUp ? 'mouse chord: early left release flushes before further motion' :
                'mouse chord: early left release flushes before final right release', async () => {
                await open();
                const [x, y] = await start(pill);
                const initial = await downEvent();
                let rightHeld = true;
                await native([rightDown]);
                try {
                    await refresh('chord');
                    await stillDeferred();
                    await native([up]);
                    const afterLeftUp = await events();
                    assert.ok(afterLeftUp.some(e => e.type === 'mouseup' && e.trusted && e.button === 0 && e.buttons === 2), 'left released with right still held');
                    assert.ok(!afterLeftUp.some(e => e.type === 'pointerup'), 'left release did not produce pointerup');
                    assert.ok(afterLeftUp.some(e => e.type === 'pointermove' && e.trusted && e.id === initial.id && e.button === 0 && e.buttons === 2 && e.same),
                        'left release produced a same-pointer move on the original pill');
                    tcase.diagnostic(`early left release: ${q({ moveAfterLeftUp,
                        trustedPrimaryClicks: afterLeftUp.filter(e => e.type === 'click' && e.trusted && e.button === 0).map(e => ({ same: e.same })) })}`);
                    assert.equal(await connected(), false, 'left release already flushed before any other pointer action');
                    await label('chord');
                    await ev(`window.chordRenderedPill = ${get(pill)}`);
                    await noInspector();
                    if (moveAfterLeftUp) {
                        const beforeMove = (await events()).length;
                        await native([move([x + 1, y])]);
                        assert.ok((await events()).slice(beforeMove).some(e => e.type === 'pointermove' && e.trusted && e.id === initial.id && e.buttons === 2),
                            'same pointer moved after redraw with only right held');
                    }
                    await native([rightUp]); rightHeld = false;
                    assert.ok((await events()).some(e => e.type === 'pointerup' && e.trusted && e.id === initial.id && e.button === 2 && e.buttons === 0),
                        'same pointer produced its last pointerup on right release');
                    await label('chord');
                    await noInspector();
                    assert.equal(await ev(`!!window.chordRenderedPill && ${get(pill)} === window.chordRenderedPill`), true,
                        'right release leaves the updated pill and inspector state alone');
                } finally {
                    if (rightHeld) await native([move(outside), rightUp]);
                }
            });
        }
        await tcase.test('mouse chord: right release first preserves the later primary click', async () => {
            await open();
            await start(pill);
            const initial = await downEvent();
            let leftHeld = true;
            try {
                await native([rightDown]);
                await refresh('primary-last');
                await stillDeferred();
                await native([rightUp]);
                const afterRightUp = await events();
                assert.ok(afterRightUp.some(e => e.type === 'mouseup' && e.trusted && e.button === 2 && e.buttons === 1),
                    'right released with left still held');
                assert.ok(!afterRightUp.some(e => e.type === 'pointerup'), 'right release did not end the primary gesture');
                await stillDeferred();
                await native([up]); leftHeld = false;
                assert.ok((await events()).some(e => e.type === 'pointerup' && e.trusted && e.id === initial.id && e.button === 0 && e.buttons === 0),
                    'last release is primary pointerup on the same pointer');
                await wait(`${get(inspector)}?.textContent.includes('Portal')`);
                assert.ok((await events()).some(e => e.type === 'click' && e.same && e.trusted), 'the native primary click reaches the retained pill');
                await wait('!window.pressed.isConnected', 1800);
                await label('primary-last');
            } finally {
                if (leftHeld) await native([move(outside), up]);
            }
        });
        await tcase.test('lost end events: watchdog flushes while the original pointer is still down', async () => {
            await open();
            await start(pill);
            const initial = await downEvent();
            try {
                await refresh('watchdog');
                await stillDeferred();
                await wait('window.disconnectedAt !== undefined', 6700);
                const elapsed = (await ev('window.disconnectedAt')) - initial.t;
                tcase.diagnostic(`watchdog redraw at ${elapsed.toFixed(1)} ms from trusted down`);
                assert.ok(elapsed >= 4900 && elapsed < 6500, `watchdog elapsed ${elapsed} ms`);
                assert.ok(!(await events()).some(e => e.trusted && e.same &&
                    ['pointerup', 'pointercancel', 'focusout', 'click'].includes(e.type) && e.t < initial.t + elapsed),
                    'no trusted end event on the pressed control before redraw');
                await label('watchdog');
            } finally { await native([move(outside), up]); }
            await noInspector();
        });
        for (const mode of ['pointercancel', 'blur', 'leave', 'focusout', 'filter', 'destroy']) {
            await tcase.test(`${mode} releases the pending refresh without selecting`, async () => {
                await open();
                if (mode === 'focusout' && headed) await focusPage();
                await start(pill);
                const initial = await downEvent();
                await refresh('cancelled');
                const held = await connected();
                try {
                    assert.equal(held, true, 'refresh did not defer before cancellation');
                    if (mode === 'pointercancel') {
                        await ev("window.pressed.dispatchEvent(new PointerEvent('pointercancel',{pointerId:1,bubbles:true}))");
                        if (initial.id !== 1) {
                            await stillDeferred();
                            assert.deepEqual((await ev('window.cancelHandlers')).at(-1),
                                { type: mode, id: 1, same: true, trusted: false, connectedBefore: true, connectedAfter: true });
                            await ev(`window.pressed.dispatchEvent(new PointerEvent('pointercancel',{pointerId:${initial.id},bubbles:true}))`);
                        }
                        tcase.diagnostic(`pointercancel: trusted down ID ${initial.id}; callbacks ${q((await ev('window.cancelHandlers')).filter(e => e.type === mode))}`);
                        assert.deepEqual((await ev('window.cancelHandlers')).at(-1),
                            { type: mode, id: initial.id, same: true, trusted: false, connectedBefore: true, connectedAfter: false });
                    }
                    if (mode === 'blur') await ev("window.dispatchEvent(new Event('blur'))");
                    if (mode === 'leave') await native([move(outside)]);
                    if (mode === 'focusout') {
                        const before = await ev('({ page: document.hasFocus(), pressed: document.activeElement === window.pressed })');
                        await ev('window.pressed.focus({preventScroll:true})');
                        const focused = await ev('({ page: document.hasFocus(), pressed: document.activeElement === window.pressed })');
                        await ev(`${get('#btnNetworkRefresh')}.focus()`);
                        const callback = (await ev('window.cancelHandlers')).find(e => e.type === mode && e.same);
                        tcase.diagnostic(`focusout: before ${q(before)}; focused ${q(focused)}; callback ${q(callback)}`);
                        assert.deepEqual(focused, { page: true, pressed: true }, 'real window and pressed-element focus');
                        assert.deepEqual(callback, { type: mode, same: true, trusted: true, connectedBefore: true, connectedAfter: false });
                    }
                    if (mode === 'filter') await browser.fill('.nm-bar input[type="search"]', 'not a matching node');
                    if (mode === 'destroy') await ev(`document.querySelector('[data-nm-view="graph"]').click()`);
                    await wait('!window.pressed.isConnected');
                    if (!['filter', 'destroy'].includes(mode)) await label('cancelled');
                } finally {
                    // Cancel the native gesture at a neutral point; never press again.
                    await native([move(outside), up]);
                }
                await noInspector();
                if (mode === 'destroy') {
                    await ev(`document.querySelector('[data-nm-view="chains"]').click()`);
                    await label('cancelled');
                }
            });
        }
        await tcase.test('keyboard selection remains independent of the pointer', async () => {
            await open();
            await ev(`${get(pill)}.focus()`);
            await browser.send('input.performActions', { context: browser.context, actions: [
                { id: 'keyboard', type: 'key', actions: [{ type: 'keyDown', value: '\uE007' }, { type: 'keyUp', value: '\uE007' }] },
            ] });
            await wait(`!!${get(inspector)} && !!${get(`${pill}.sel`)}`);
        });
        assert.deepEqual(unexpected, []);
    } finally {
        try { await browser.close(); } finally {
            server.closeAllConnections(); await new Promise(resolve => server.close(resolve));
            rmSync(scratch, { recursive: true, force: true });
        }
    }
});
