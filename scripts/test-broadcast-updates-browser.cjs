'use strict';

// No app entrypoint, database, SSH or update service: only SSR/static bytes and an isolated HTTP contract fixture.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, readlinkSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { render, root, endpoint, nodeIds, operationId, otherId, csrf, dto } = require('./test-broadcast-updates-dom.cjs');

const page = '/panel/broadcast-terminal';
const source = '/js/broadcast-updates.js', stylesheet = '/css/rebuild-progress.css';
const version = file => createHash('sha256').update(readFileSync(join(root, 'public', file))).digest('hex').slice(0, 16);
const selector = id => `#broadcastUpdate${id}`;
const $ = id => `document.querySelector(${JSON.stringify(selector(id))})`;
const hostileNode = '<img id="bad-node" src="/unexpected">';
const hostileReason = 'private fixture log <img id="bad-reason">';
const nodes = nodeIds.map((_id, i) => ({ _id, name: i === 2 ? '</script><img id="bad-chip">' : `Node ${i + 1}` }));

async function close(browser) {
    const wait = browser.child && browser.child.exitCode === null && browser.child.signalCode === null
        ? once(browser.child, 'exit') : Promise.resolve();
    if (browser.socket?.readyState === 1) await browser.send('browser.close');
    await Promise.race([wait, sleep(4000)]);
    return browser.close();
}

test('Firefox renders managed updates and F5 resumes without submitting again', { timeout: 65_000 }, async suite => {
    assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_BROWSER_HOST_NETNS);
    assert.ok(process.env.C3_BROWSER_HOST_NETNS, 'run with the isolated browser launcher');
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    for (const family of ['-4', '-6']) assert.equal(execFileSync('ip', [family, 'route', 'show'], { encoding: 'utf8' }), '');
    const f5 = Boolean(process.env.DISPLAY);
    if (process.env.C3_REQUIRE_F5) assert.ok(f5, 'F5 probe requires an owned X11 display');
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'broadcast-browser-'));
    const browser = new Firefox();
    let fixture;
    const fixtureErrors = [];
    const server = createServer(async (req, res) => {
        const state = fixture;
        const { pathname, search } = new URL(req.url, 'http://fixture.invalid');
        const send = (status, body, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(body) : body);
        };
        try {
            if (req.method === 'GET' && pathname === page) {
                const html = await render(state.lang, nodes);
                for (const path of [source, stylesheet]) assert.ok(html.includes(`${path}?v=${version(path)}"`));
                state.pages++;
                res.setHeader('Set-Cookie', 'fixture=owner; HttpOnly; SameSite=Strict; Path=/panel');
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'");
                return send(200, html, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && [source, stylesheet, '/css/style.min.css', '/img/favicon.svg'].includes(pathname)) {
                if ([source, stylesheet].includes(pathname)) assert.equal(search, `?v=${version(pathname)}`);
                return send(200, readFileSync(join(root, 'public', pathname)),
                    pathname.endsWith('.js') ? 'text/javascript' : pathname.endsWith('.css') ? 'text/css' : 'image/svg+xml');
            }
            if (pathname === '/favicon.ico') return send(404, {});
            assert.equal(req.headers.cookie, 'fixture=owner');
            if (req.method === 'GET') {
                state.reads.push(pathname);
                if (pathname === `${endpoint}/current`) return send(200, { operation: state.operation });
                assert.equal(pathname, `${endpoint}/${operationId}`);
                return send(200, { operation: state.operation });
            }
            assert.equal(req.method, 'POST');
            assert.equal(pathname, endpoint);
            assert.equal(req.headers['x-csrf-token'], csrf);
            assert.equal(req.headers['content-type'], 'application/json');
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            const body = JSON.parse(Buffer.concat(chunks));
            state.posts.push(body);
            await state.releasePost.promise;
            const rows = [body.canaryId, ...body.nodeIds.filter(id => id !== body.canaryId)].map((nodeId, i) => ({ nodeId,
                nodeName: i ? 'Node 1' : hostileNode, currentVersion: '26.3.27', targetVersion: body.targetVersion ?? '26.11.9',
                status: i ? 'queued' : 'running', reason: null, debugLog: hostileReason }));
            state.operation = dto({ kind: body.kind, rows });
            return send(202, { operation: state.operation });
        } catch (error) {
            fixtureErrors.push({ method: req.method, at: error.stack?.split('\n').find(line => line.includes(__filename)) });
            if (!res.headersSent) send(500, {});
            else res.destroy();
        }
    });
    server.on('upgrade', (_req, socket) => socket.destroy()); // Deliberately no terminal transport.
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const url = `http://127.0.0.1:${server.address().port}${page}`;
    try {
        await browser.start(scratch, { headless: !f5 });
        const sections = [ ['en', 'xray', ''], ['ru', 'agent', '1.6.91'], ['zh-CN', 'xray', ''] ];
        for (const [lang, kind, target] of sections) await suite.test(`${lang}: ${kind}, native confirmation and ${f5 ? 'F5' : 'browser reload'}`, async () => {
            fixture = { lang, pages: 0, reads: [], posts: [], operation: null, releasePost: Promise.withResolvers() };
            const words = require(`../src/locales/${lang}.json`).broadcast.updates;
            const kindId = kind === 'xray' ? 'Xray' : 'Agent';
            await browser.navigate(url);
            await browser.evaluate('(sessionStorage.clear(), true)');
            await browser.navigate(url);
            await browser.wait(`!${$(kindId)}.disabled`);
            assert.equal(await browser.evaluate('document.documentElement.lang'), lang);
            assert.equal(await browser.evaluate(`${$(kindId)}.textContent`), words[kind]);
            assert.equal(await browser.evaluate('document.querySelector("#bad-chip")'), null);
            assert.equal(await browser.evaluate('document.querySelector("#btnExecute").disabled'), true);
            await browser.click('#chip-' + nodeIds[1]);
            await browser.click(selector(kindId));
            assert.equal(await browser.evaluate(`${$('Dialog')}.open`), true);
            assert.equal(await browser.evaluate(`${$('Version')}.placeholder`), words.stable);
            assert.deepEqual(await browser.evaluate(`Array.from(${$('Canary')}.options, o => o.value)`), ['', nodeIds[0], nodeIds[2]]);
            assert.equal(await browser.evaluate(`${$('Confirm')}.disabled`), true);
            await browser.click(selector('Cancel'));
            assert.equal(fixture.posts.length, 0);
            await browser.click(selector(kindId));
            assert.equal(await browser.evaluate(`${$('Canary')}.value`), '');
            assert.equal(await browser.evaluate(`${$('Wave')}.value`), '1');
            await browser.evaluate(`(${$('Canary')}.focus(), true)`);
            await browser.send('input.performActions', { context: browser.context, actions: [{ type: 'key', id: 'keys', actions: [
                { type: 'keyDown', value: '\uE010' }, { type: 'keyUp', value: '\uE010' }, // End: last visible option
            ] }] });
            assert.equal(await browser.evaluate(`${$('Canary')}.value`), nodeIds[2]);
            if (target) {
                await browser.fill(selector('Wave'), '2');
                await browser.fill(selector('Version'), target);
            }
            await browser.evaluate(`(document.addEventListener('click', e => {
                if (e.target.id === 'broadcastUpdateConfirm') window.fixtureTrusted = e.isTrusted;
            }), true)`);
            try {
                await browser.click(selector('Confirm'));
                await browser.wait(`${$('Message')}.textContent === ${JSON.stringify(words.starting)}`);
                assert.equal(await browser.evaluate('window.fixtureTrusted'), true);
                assert.equal(await browser.evaluate(`${$(kindId)}.disabled`), true);
                await browser.evaluate(`(${$(kindId)}.dispatchEvent(new Event('click')), true)`);
            } finally { fixture.releasePost.resolve(); }
            await browser.wait(`${$('Result')}.dataset.operationId === '${operationId}' && ${$('Result')}.querySelector('[data-progress-percent]').innerText === '36%'`);
            assert.deepEqual(fixture.posts, [{ kind, nodeIds: [nodeIds[0], nodeIds[2]], canaryId: nodeIds[2], waveSize: target ? 2 : 1,
                ...(target && { targetVersion: target }) }]);
            const table = await browser.evaluate(`Array.from(${$('Rows')}.rows, r => Array.from(r.cells, c => c.textContent))`);
            assert.deepEqual(table[0], [hostileNode, '26.3.27', target || '26.11.9', words.status.running, words.emptyValue]);
            assert.equal(await browser.evaluate('document.querySelector("#bad-node")'), null);
            assert.ok(!(await browser.evaluate(`${$('Result')}.innerText`)).includes(hostileReason));

            // Wrong operation for an exact GET: retain the last truthful progress and keep the action fenced.
            fixture.operation = { ...fixture.operation, operationId: otherId, status: 'succeeded', progress: 100 };
            await browser.wait(`${$('Message')}.textContent === ${JSON.stringify(words.unavailable)}`);
            assert.equal(await browser.evaluate(`${$('Result')}.dataset.operationId`), operationId);
            assert.equal(await browser.evaluate(`${$(kindId)}.disabled`), true);
            fixture.operation = { ...fixture.operation, operationId, status: 'running', progress: 52 };
            const readOffset = fixture.reads.length, pagesBefore = fixture.pages;
            await browser.evaluate('(window.fixtureBeforeReload = true)');
            if (f5) {
                execFileSync('xdotool', ['search', '--sync', '--onlyvisible', '--pid', String(browser.child.pid), '--limit', '1',
                    '--class', 'firefox', 'windowfocus', '--sync', 'key', 'F5'], { timeout: 5000 });
            } else await browser.send('browsingContext.reload', { context: browser.context, wait: 'complete' });
            await browser.wait(`!window.fixtureBeforeReload && performance.getEntriesByType('navigation')[0].type === 'reload' &&
                ${$('Result')}.dataset.operationId === '${operationId}' && ${$('Result')}.querySelector('[data-progress-percent]').innerText === '52%'`);
            assert.equal(fixture.pages, pagesBefore + 1);
            assert.ok(fixture.reads.length > readOffset);
            assert.ok(fixture.reads.slice(readOffset).every(path => path === `${endpoint}/${operationId}`));
            assert.equal(fixture.posts.length, 1);

            fixture.operation = { ...fixture.operation, progress: 82, status: 'failed', rows: fixture.operation.rows.map((row, i) => ({ ...row,
                status: i ? 'stopped' : kind === 'xray' ? 'succeeded' : 'rolled-back',
                reason: i ? hostileReason : kind === 'xray' ? 'SNAPSHOT_REVIEW_REQUIRED' : 'UPDATE_REVERTED' })) };
            await browser.wait(`${$('Result')}.dataset.status === 'failed' && !${$(kindId)}.disabled`);
            const text = await browser.evaluate(`${$('Result')}.innerText`);
            assert.ok(text.includes(words.reason[kind === 'xray' ? 'SNAPSHOT_REVIEW_REQUIRED' : 'UPDATE_REVERTED']));
            assert.ok(text.includes(words.status.stopped) && text.includes(words.otherReason));
            assert.ok(!text.includes(hostileReason));
            assert.deepEqual(fixtureErrors, []);
        });
        suite.diagnostic(`Firefox ${browser.session.capabilities.browserVersion}; ${f5 ? 'X11 F5' : 'BiDi reload'}; loopback only, no IPv4/IPv6 routes`);
    } finally {
        fixture?.releasePost.resolve();
        try {
            const result = await close(browser);
            assert.equal(result.exitCode, 0, 'original Firefox process exited naturally');
            assert.equal(result.profileRemoved, true);
        } finally {
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
            rmSync(scratch, { recursive: true, force: true });
        }
    }
});
