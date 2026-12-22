'use strict';

// Private loopback-only namespace. Run the same assertions against either dist.
const assert = require('node:assert/strict');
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
    for (const type of ['pointerdown', 'pointerup', 'click']) document.addEventListener(type, e => {
        if (e.isTrusted && window.pressed) window.pressTrace.push([type, window.pressed.contains(e.target), e.clientX, e.clientY]);
    }, true);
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
        await browser.start(scratch);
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
        const frame = () => ev('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))');
        const open = async () => {
            revision = '';
            await browser.navigate(`http://127.0.0.1:${server.address().port}/panel/nodes`);
            await wait(`!!${get(pill)}?.style.left`);
            await ev(`(${trace})()`);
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
        for (const mode of ['pointercancel', 'blur', 'leave', 'focusout', 'filter', 'destroy']) {
            await tcase.test(`${mode} releases the pending refresh without selecting`, async () => {
                await open();
                await start(pill);
                await refresh('cancelled');
                const held = await connected();
                if (mode === 'pointercancel') await ev("window.pressed.dispatchEvent(new PointerEvent('pointercancel',{pointerId:1,bubbles:true}))");
                if (mode === 'blur') await ev("window.dispatchEvent(new Event('blur'))");
                if (mode === 'leave') await native([move(outside)]);
                if (mode === 'focusout') await ev(`${get('#btnNetworkRefresh')}.focus()`);
                if (mode === 'filter') await browser.fill('.nm-bar input[type="search"]', 'not a matching node');
                if (mode === 'destroy') await ev(`document.querySelector('[data-nm-view="graph"]').click()`);
                try {
                    assert.equal(held, true, 'refresh did not defer before cancellation');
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
