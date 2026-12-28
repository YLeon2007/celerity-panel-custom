'use strict';

// Explicit native Firefox scenario. Do not add to the default Node suites.
// This fixture runs the shipped view/JS with modeled HTTP reads, not SSH or a live panel.
const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const { readFileSync, readlinkSync, writeFileSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');
const express = require('express');
const ejs = require('ejs');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t } = require('../src/middleware/i18n');
const { requirePanelCsrf } = require('../src/routes/panel/csrf');
const { rebuildL2tpScriptVersion } = require('../src/routes/panel/rebuildL2tpObservation');

const root = resolve(__dirname, '..');
const locales = ['ru', 'en', 'zh-CN'];
const relay = 'a'.repeat(24), neighbor = 'b'.repeat(24);
const csrf = 'c'.repeat(43);
const path = `/panel/rebuild/relays/${relay}/l2tp/session-census`;
const control = `#relay-${relay} [data-check-relay-sessions]`;
const result = `#relay-${relay} [data-relay-client-status]`;
const otherResult = `#relay-${neighbor} [data-relay-client-status]`;
const css = readFileSync(join(root, 'views/layout.ejs'), 'utf8').match(/href="(\/css\/style\.min\.css\?v=[^"]+)"/)?.[1];
const q = selector => `document.querySelector(${JSON.stringify(selector)})`;
const text = selector => `${q(selector)}?.textContent.trim()`;
const exact = (selector, value) => `${text(selector)} === ${JSON.stringify(value)}`;

async function render(lang, tr) {
    const view = await ejs.renderFile(join(root, 'views/rebuild-l2tp.ejs'), {
        t: tr, lang, csrfToken: csrf, rebuildL2tpScriptVersion: rebuildL2tpScriptVersion(),
        relays: [relay, neighbor].map((id, index) => ({ id, ip: `192.0.2.${index + 1}`,
            name: `Fixture relay ${index + 1}`, status: 'installed', bound: true, canRemove: true })),
        accounts: [], canManageAccounts: false, canCheckRelaySessions: true,
    });
    return `<!doctype html><html lang="${lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,"><link rel="stylesheet" href="${css}"><main>${view}</main></html>`;
}

test('native Firefox: addressed L2TP PPP read renders three outcomes at 390 and wide', { timeout: 125_000 }, async () => {
    const evidence = process.env.C3_L2TP_BROWSER_EVIDENCE;
    const hostNetns = process.env.C3_BROWSER_HOST_NETNS;
    assert.ok(evidence && hostNetns && readlinkSync('/proc/self/ns/net') !== hostNetns, 'dedicated offline Firefox slot only');
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(css);
    const packet = process.env.C3_L2TP_LOCALE_PACKET && JSON.parse(readFileSync(process.env.C3_L2TP_LOCALE_PACKET, 'utf8'));
    const tr = (lang, key) => packet?.[lang]?.[key] ?? t(key, lang);
    const known = (lang, leaf) => {
        const key = `l2tp.sessionCensus.${leaf}`;
        const value = tr(lang, key);
        assert.notEqual(value, key);
        assert.ok(value);
        return value;
    };
    const app = express();
    const methods = [];
    const cases = [];
    const wire = new EventEmitter();
    let inFlight;
    app.use((req, res, next) => {
        if (!['GET', 'HEAD'].includes(req.method)) methods.push([req.method, req.path]);
        res.set('Cache-Control', 'no-store');
        next();
    });
    app.get('/panel/l2tp', async (req, res, next) => {
        if (!locales.includes(req.query.lang)) return res.sendStatus(404);
        const lang = req.query.lang;
        try { res.send(await render(lang, key => tr(lang, key))); } catch (err) { next(err); }
    });
    app.post(path, express.json({ limit: '1kb', inflate: false }), (req, res, next) => {
        req.session = { authenticated: true, panelCsrfToken: csrf };
        requirePanelCsrf(req, res, next);
    }, (req, res) => {
        if (!inFlight || inFlight.response || !req.body || Object.getPrototypeOf(req.body) !== Object.prototype
            || Object.keys(req.body).length || !req.is('application/json')
            || req.url !== path || req.get('x-rebuild-operation-id')) return res.sendStatus(400);
        inFlight.response = res;
        wire.emit('received');
    });
    app.use(express.static(join(root, 'public'), { index: false }));
    const server = app.listen(0, '127.0.0.1');
    const firefox = new Firefox();
    try {
        await once(server, 'listening');
        await firefox.start(evidence);
        const origin = `http://127.0.0.1:${server.address().port}`;
        for (const width of [390, 1440]) for (const lang of locales) {
            await firefox.send('browsingContext.setViewport', { context: firefox.context,
                viewport: { width, height: width === 390 ? 820 : 1000 }, devicePixelRatio: 1 });
            const loc = `${origin}/panel/l2tp?lang=${lang}`;
            const initial = tr(lang, 'rebuildL2tp.oneWindow.pppNotChecked');
            const before = methods.length;
            await firefox.navigate(loc);
            await firefox.wait(`${q(control)}?.disabled === false && ${exact(result, initial)}`);
            assert.equal(await firefox.evaluate('window.innerWidth'), width);
            assert.equal(methods.length, before, 'the rendered page never requests a census automatically');
            await firefox.evaluate(`(() => { window.fixtureTrusted = 0; ${q(control)}.addEventListener('click',
                event => { if (event.isTrusted) ++window.fixtureTrusted; }); return true; })()`);
            for (const [leaf, count] of [['zero', 0], ['active', 7], ['unknown', null]]) {
                const ledgerStart = methods.length;
                const expected = known(lang, leaf).replace('{count}', String(count));
                inFlight = { response: null };
                await Promise.all([once(wire, 'received', { signal: AbortSignal.timeout(6_000) }), firefox.click(control)]);
                await firefox.wait(exact(result, known(lang, 'checking')));
                assert.deepEqual(methods.slice(ledgerStart), [['POST', path]]);
                assert.ok(inFlight.response);
                inFlight.response.json({ nodeId: relay, activeSessions: count });
                inFlight = undefined;
                await firefox.wait(`${exact(result, expected)} && ${q(control)}?.disabled === false`);
                assert.equal(await firefox.evaluate(exact(otherResult, initial)), true);
                await firefox.evaluate(`(async () => { ${q(result)}.scrollIntoView({ block: 'center', inline: 'nearest' });
                    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))); return true; })()`);
                assert.equal(await firefox.evaluate(`(() => {
                    const el = ${q(result)}, r = el.getBoundingClientRect();
                    const hit = document.elementFromPoint(r.x + r.width/2, r.y + r.height/2);
                    return el.checkVisibility() && !!hit && el.contains(hit);
                })()`), true, 'status is painted and hittable inside the viewport');
                const shot = await firefox.send('browsingContext.captureScreenshot', { context: firefox.context });
                writeFileSync(join(evidence, `${lang}-${width}-${leaf}.png`), Buffer.from(shot.data, 'base64'), { flag: 'wx' });
            }
            assert.equal(await firefox.evaluate('window.fixtureTrusted'), 3);
            await firefox.navigate(loc);
            await firefox.wait(`${q(control)}?.disabled === false && ${exact(result, initial)}`);
            assert.deepEqual(methods.slice(before), Array.from({ length: 3 }, () => ['POST', path]));
            cases.push({ locale: lang, width, checks: 3, reloadReplayed: false });
        }
        assert.equal(cases.length, 6);
        assert.equal(methods.length, 18);
    } finally {
        inFlight?.response?.end();
        try {
            const closed = await firefox.close();
            assert.ok(closed.profileRemoved && (closed.exitCode !== null || closed.signalCode !== null));
        } finally {
            await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        }
    }
    writeFileSync(join(evidence, 'l2tp-firefox-result.json'), JSON.stringify({ browser: 'Firefox', cases }, null, 2), { flag: 'wx' });
});
