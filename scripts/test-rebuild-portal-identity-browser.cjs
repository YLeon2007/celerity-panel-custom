'use strict';

// NODE_ENV=test unshare -Urn sh -c 'ip link set lo up && exec node scripts/test-rebuild-portal-identity-browser.cjs [screenshot-directory]'
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const path = require('node:path');
const express = require('express');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { i18nMiddleware } = require('../src/middleware/i18n');
const { requirePanelCsrf } = require('../src/routes/panel/csrf');

const root = path.join(__dirname, '..');
const id = 'a'.repeat(24);
const page = `/panel/nodes/${id}`;
const identity = `${page}/portal-identity`;
const probe = `${identity}/probe`;
const csrf = 'offline-firefox-fixture-token';
const oldPin = `SHA256:${'A'.repeat(43)}`;
const newPin = `SHA256:${'B'.repeat(42)}E`;
const tag = key => `"${key.repeat(64)}"`;
const selectors = {
    status: '[data-identity-status]', form: '[data-identity-confirm]',
    enroll: '[data-identity-confirm] button[type="submit"]', probe: '[data-identity-probe]',
    recheck: '[data-identity-recheck] button', input: '#portal-identity-fingerprint',
    pinned: '[data-identity-pinned] code', observed: '[data-identity-observed] code',
    dialog: '[data-identity-rotation]', yes: '[data-identity-replace]', no: '[data-identity-cancel]',
    was: '[data-identity-was]', now: '[data-identity-now]',
};
const element = name => `document.querySelector(${JSON.stringify(selectors[name])})`;
const turn = () => {
    let release;
    const waiting = new Promise(resolve => { release = resolve; });
    return { release, waiting };
};

function makeApp(f) {
    const app = express();
    app.set('views', path.join(root, 'views'));
    app.set('view engine', 'ejs');
    app.use(express.json(), (req, res, next) => {
        req.session = { authenticated: true, panelCsrfToken: csrf };
        res.set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
        next();
    }, i18nMiddleware);
    app.use(express.static(path.join(root, 'public')));
    app.get(page, (_req, res, next) => {
        const view = { title: 'TEST Portal', page: 'nodes', error: null, c3Rebuild: true,
            csrfToken: csrf, portalIdentityEnabled: true, panelDomain: '', panelAcmeEmail: '', baseUrl: '',
            lastInitScript: '', groups: [], candidateNodes: [], cascadeLinks: [], nodeConfigPreview: '',
            node: { _id: id, name: 'TEST Portal', ip: '192.0.2.30', ssh: { port: 2222, username: 'ops' },
                type: 'xray', cascadeRole: 'portal', active: true } };
        res.render('node-form', view, (error, content) => {
            if (error) return next(error);
            res.render('layout', { ...view, content });
        });
    });
    app.get(identity, (_req, res) => {
        f.reads++;
        if (f.unavailable) return res.sendStatus(503);
        return res.json({ nodeId: id, endpoint: { host: '192.0.2.30', port: 2222, username: 'ops' },
            status: f.review ? 'review' : f.pin ? 'pinned' : 'unbound', endpointTag: f.tag,
            ...(f.pin && !f.review ? { pinnedFingerprint: f.pin } : {}) });
    });
    const refuse = (res, code, detail) => res.status(409).json({ error: { code, detail } });
    const changed = res => refuse(res, 'PORTAL_IDENTITY_KEY_CHANGED', {
        pinnedFingerprint: f.pin, observedFingerprint: f.observed,
    });
    const receive = (req, ledger) => {
        ledger.push({ body: req.body, tag: req.get('If-Match'), csrf: req.get('X-CSRF-Token') === csrf });
    };
    app.post(probe, requirePanelCsrf, async (req, res) => {
        receive(req, f.probes);
        await f.probeHold?.waiting;
        if (f.pin && f.pin !== f.observed && f.probeConflict) return changed(res);
        return res.json({ fingerprint: f.observed, endpointTag: f.tag, pinnedFingerprint: f.pin,
            changed: !!f.pin && f.pin !== f.observed });
    });
    app.post(identity, requirePanelCsrf, async (req, res) => {
        receive(req, f.enrolls);
        await f.enrollHold?.waiting;
        if (req.get('If-Match') !== f.tag) return refuse(res, 'PORTAL_IDENTITY_ENDPOINT_CHANGED');
        if (f.writeError) return refuse(res, f.writeError.code, f.writeError.detail);
        if (req.body.replace === true) {
            if (req.body.expectedPin !== f.pin || req.body.sshHostKeySha256 !== f.observed) return changed(res);
        } else if (f.pin) {
            return f.pin === f.observed ? refuse(res, 'PORTAL_IDENTITY_ALREADY_SET') : changed(res);
        }
        if (f.ambiguous) return res.status(503).json({ error: 'Internal Server Error' });
        f.pin = f.observed;
        f.writes++;
        return res.json({ nodeId: id, status: 'pinned' });
    });
    return app;
}

async function main() {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo'], 'requires a loopback-only network namespace');
    assert.equal(process.env.NODE_ENV, 'test');
    assert.ok(process.env.TMPDIR, 'use a disposable scratch directory');
    const scratch = mkdtempSync(path.join(process.env.TMPDIR, 'portal-identity-firefox-'));
    const f = {};
    const server = makeApp(f).listen(0, '127.0.0.1');
    const browser = new Firefox();
    let cases = 0;
    try {
        await once(server, 'listening');
        const origin = `http://127.0.0.1:${server.address().port}`;
        await browser.start(scratch);
        await browser.send('script.addPreloadScript', { functionDeclaration: `() => {
            window.identityClicks = [];
            document.addEventListener('click', event => {
                if (event.target.closest('[data-portal-identity]')) window.identityClicks.push(event.isTrusted);
            }, true);
        }` });
        const value = name => browser.evaluate(`${element(name)}?.textContent.trim()`);
        const status = async text => {
            assert.equal(typeof text, 'string');
            await browser.wait(`${element('status')}?.textContent.trim() === ${JSON.stringify(text)}`, 4000);
        };
        const controls = (enabled = true) => browser.wait(`['probe', 'enroll', 'input'].every((_, i) => {
            const control = [${element('probe')}, ${element('enroll')}, ${element('input')}][i];
            return control && control.disabled === ${!enabled};
        })`, 4000);
        const dialogOpen = (open = true) => browser.wait(`${element('dialog')}?.open === ${open}`, 4000);
        const assertRequests = (name, bodies) => assert.deepEqual(f[name], bodies.map(([body, endpointTag]) => ({
            body, tag: endpointTag, csrf: true,
        })));
        const capture = async name => {
            if (!process.argv[2]) return;
            mkdirSync(process.argv[2], { recursive: true });
            await browser.evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');
            const { data } = await browser.send('browsingContext.captureScreenshot', { context: browser.context });
            writeFileSync(path.join(process.argv[2], `${name}.png`), Buffer.from(data, 'base64'));
        };
        for (const lang of ['en', 'ru']) {
            const locale = require(`../src/locales/${lang}.json`);
            const msg = locale.nodes.portalIdentity;
            const navigate = async (overrides, expected, checkControls = true) => {
                Object.assign(f, { pin: null, observed: oldPin, tag: tag('a'), reads: 0, writes: 0, probes: [], enrolls: [],
                    review: false, unavailable: false, ambiguous: false, probeConflict: false,
                    probeHold: undefined, enrollHold: undefined, writeError: undefined }, overrides);
                const pageUrl = `${origin}${page}?lang=${lang}`;
                const response = await fetch(pageUrl);
                const html = await response.text();
                assert.equal(response.status, 200, html.replaceAll('<br>', '\n').slice(0, 3000));
                assert.match(html, /data-portal-identity/);
                await browser.navigate(pageUrl);
                try { await status(expected); }
                catch (error) {
                    throw new Error(`Card status was ${JSON.stringify(await value('status'))}; GET count ${f.reads}`, { cause: error });
                }
                if (checkControls) await controls();
                assert.equal(f.reads, 1);
                assertRequests('probes', []);
                assertRequests('enrolls', []);
                assert.equal(await browser.evaluate(`${element('form')}.id !== 'nodeForm' &&
                    !document.querySelector('#nodeForm').contains(${element('form')})`), true);
                assert.equal(await browser.evaluate(`document.documentElement.lang`), lang);
            };
            const checkDialog = async () => {
                await dialogOpen();
                await controls(false);
                const styles = await browser.evaluate(`(() => {
                    const dialog = ${element('dialog')};
                    const style = getComputedStyle(dialog);
                    return { fill: style.backgroundColor, backdrop: getComputedStyle(dialog, '::backdrop').backgroundColor,
                        keys: Array.from(dialog.querySelectorAll('code'), code => {
                            const s = getComputedStyle(code);
                            return [s.display, s.fontFamily, s.wordBreak];
                        }) };
                })()`);
                assert.match(styles.fill, /^rgb\(\d+, \d+, \d+\)$/);
                assert.equal(styles.backdrop, 'rgba(0, 0, 0, 0.8)');
                assert.equal(styles.keys.length, 2);
                for (const [display, font, wrap] of styles.keys) {
                    assert.equal(display, 'block');
                    assert.match(font, /monospace/);
                    assert.equal(wrap, 'break-all');
                }
                assert.equal(await value('was'), `${msg.previousFingerprint} ${oldPin}`);
                assert.equal(await value('now'), `${msg.currentFingerprint} ${newPin}`);
                assert.equal(await value('yes'), locale.common.yes);
                assert.equal(await value('no'), locale.common.no);
            };
            const passed = async name => {
                const clicks = await browser.evaluate('window.identityClicks');
                if (name !== 'review and unavailable cards expose no mutation') assert.ok(clicks.length);
                assert.ok(clicks.every(Boolean));
                cases++;
                console.log(`${lang} ${name}`);
            };

            await navigate({}, msg.unbound);
            f.probeHold = turn();
            await browser.click(selectors.probe);
            await controls(false);
            f.probeHold.release();
            await status(msg.probeObserved);
            await controls();
            assert.equal(await value('observed'), oldPin);
            assert.equal(await browser.evaluate(`${element('input')}.value`), oldPin);
            assertRequests('probes', [[{}, undefined]]);
            assertRequests('enrolls', []);
            assert.equal(f.writes, 0);
            if (lang === 'ru') await capture('identity-first-use-ru');
            await browser.fill(selectors.input, '');
            f.enrollHold = turn();
            await browser.click(selectors.enroll);
            await controls(false);
            await dialogOpen(false);
            assert.equal(f.writes, 0);
            f.enrollHold.release();
            await status(msg.pinned);
            await controls();
            assert.equal(await value('pinned'), oldPin);
            assertRequests('enrolls', [[{}, tag('a')]]);
            assert.equal(f.writes, 1);
            await passed('read-only discovery, disabled controls and explicit auto enrollment');

            await navigate({}, msg.unbound);
            await browser.fill(selectors.input, oldPin);
            await browser.click(selectors.enroll);
            await status(msg.pinned);
            await dialogOpen(false);
            assertRequests('probes', []);
            assertRequests('enrolls', [[{ sshHostKeySha256: oldPin }, tag('a')]]);
            assert.equal(f.writes, 1);
            await passed('manual first enrollment');

            await navigate({ pin: oldPin }, msg.pinned);
            await browser.click(selectors.probe);
            await status(msg.probeMatches);
            await controls();
            await dialogOpen(false);
            assertRequests('probes', [[{}, undefined]]);
            assertRequests('enrolls', []);
            assert.equal(f.writes, 0);
            await passed('read-only pinned match');

            await navigate({ pin: oldPin, observed: newPin, probeConflict: true }, msg.pinned);
            await browser.click(selectors.probe);
            await checkDialog();
            assertRequests('enrolls', []);
            await browser.click(selectors.no);
            await status(msg.rotationCancelled);
            await controls();
            await dialogOpen(false);
            assert.equal(f.pin, oldPin);
            assert.equal(f.writes, 0);
            assertRequests('probes', [[{}, undefined]]);
            assertRequests('enrolls', []);
            await passed('probe conflict dismissed with No');

            await navigate({ pin: oldPin, observed: newPin }, msg.pinned);
            await browser.click(selectors.probe);
            await checkDialog();
            assertRequests('enrolls', []);
            await browser.click(selectors.yes);
            await status(msg.pinned);
            await controls();
            assert.equal(await value('pinned'), newPin);
            assertRequests('enrolls', [[{ replace: true, expectedPin: oldPin, sshHostKeySha256: newPin }, tag('a')]]);
            assert.equal(f.writes, 1);
            await passed('probe observation approved with Yes');

            await navigate({ pin: oldPin, observed: newPin }, msg.pinned);
            await browser.fill(selectors.input, newPin);
            await browser.click(selectors.enroll);
            await checkDialog();
            assertRequests('enrolls', [[{ sshHostKeySha256: newPin }, tag('a')]]);
            assert.equal(f.writes, 0);
            await capture(`identity-replace-${lang}`);
            await browser.click(selectors.yes);
            await status(msg.pinned);
            await controls();
            assert.equal(await value('pinned'), newPin);
            assertRequests('enrolls', [[{ sshHostKeySha256: newPin }, tag('a')],
                [{ replace: true, expectedPin: oldPin, sshHostKeySha256: newPin }, tag('a')]]);
            assert.equal(f.writes, 1);
            await passed('enroll conflict approved with Yes');

            await navigate({ pin: oldPin, observed: newPin }, msg.pinned);
            await browser.click(selectors.enroll);
            await checkDialog();
            await browser.click(selectors.no);
            await status(msg.rotationCancelled);
            await controls();
            assertRequests('enrolls', [[{}, tag('a')]]);
            assert.equal(f.pin, oldPin);
            assert.equal(f.writes, 0);
            await passed('enroll conflict dismissed with No');

            await navigate({ pin: oldPin, observed: newPin }, msg.pinned);
            f.tag = tag('b');
            await browser.click(selectors.probe);
            await status(msg.changed);
            await dialogOpen(false);
            assert.equal(f.writes, 0);
            assertRequests('enrolls', []);
            await browser.click(selectors.recheck);
            await status(msg.pinned);
            await controls();
            await browser.click(selectors.probe);
            await checkDialog();
            f.tag = tag('c');
            await browser.click(selectors.yes);
            await status(msg.changed);
            await dialogOpen(false);
            assertRequests('enrolls', []);
            assert.equal(f.writes, 0);
            await passed('endpoint changes before or during consent require fresh read');

            await navigate({ ambiguous: true }, msg.unbound);
            await browser.click(selectors.enroll);
            await status(msg.uncertain);
            await browser.click(selectors.recheck);
            await status(msg.unbound);
            await controls();
            assertRequests('enrolls', [[{}, tag('a')]]);
            assert.equal(f.reads, 3);
            assert.equal(f.writes, 0);
            await passed('ambiguous enrollment reconciles with GET only');

            await navigate({ pin: oldPin, observed: newPin, ambiguous: true }, msg.pinned);
            await browser.click(selectors.probe);
            await checkDialog();
            await browser.click(selectors.yes);
            await status(msg.uncertain);
            await browser.click(selectors.recheck);
            await status(msg.pinned);
            await controls();
            assertRequests('enrolls', [[{ replace: true, expectedPin: oldPin, sshHostKeySha256: newPin }, tag('a')]]);
            assert.equal(f.pin, oldPin);
            assert.equal(f.writes, 0);
            await passed('ambiguous replacement reconciles with GET only');

            await navigate({ pin: oldPin, observed: newPin }, msg.pinned);
            await browser.click(selectors.probe);
            await checkDialog();
            f.writeError = { code: 'PORTAL_IDENTITY_MACHINE_MISMATCH' };
            await browser.click(selectors.yes);
            await status(msg.machineMismatch);
            await dialogOpen(false);
            assertRequests('enrolls', [[{ replace: true, expectedPin: oldPin, sshHostKeySha256: newPin }, tag('a')]]);
            assert.equal(f.pin, oldPin);
            assert.equal(f.writes, 0);
            await passed('localized machine mismatch after explicit rotation consent');

            // The server sends sorted codes; the card lists them in display order.
            const bindings = ['relay-grant', 'topology-owner', 'cascade-link'];
            const refusals = [
                ['BUSY', msg.busy],
                ['KEY_MISMATCH', msg.mismatch],
                ['ALREADY_SET', msg.alreadySet],
                ['ENDPOINT_CHANGED', msg.changed],
                ['IN_USE', `${msg.inUse} ${msg.bindingIdentifier.replace('{id}', bindings.map(type => msg.bindingTypes[type]).join(', '))}`, { bindings: [...bindings].sort() }],
                ['IN_USE', msg.inUse, { bindings: ['unknown-type'] }],
            ];
            for (const [code, text, detail] of refusals) {
                await navigate({ pin: oldPin, observed: newPin, writeError: { code: `PORTAL_IDENTITY_${code}`, detail } }, msg.pinned);
                await browser.click(selectors.enroll);
                await status(text);
                await dialogOpen(false);
                assertRequests('enrolls', [[{}, tag('a')]]);
                assert.equal(f.writes, 0);
                await passed(`localized ${code}${detail ? ' with bounded identifier' : ''}`);
            }

            for (const [fixture, text] of [[{ review: true }, msg.review], [{ unavailable: true }, msg.unavailable]]) {
                await navigate(fixture, text, false);
                assert.equal(await browser.evaluate(`${element('form')}.hidden && !${element('dialog')}.open`), true);
                assert.equal(f.writes, 0);
            }
            await passed('review and unavailable cards expose no mutation');
        }
    } finally {
        try {
            if (browser.socket?.readyState === 1) await browser.send('browser.close');
            if (browser.child?.exitCode === null && browser.child.signalCode === null) {
                await Promise.race([once(browser.child, 'exit'), sleep(3000)]);
            }
        } finally {
            try {
                const exit = await browser.close();
                if (browser.session) assert.deepEqual([exit.exitCode, exit.signalCode, exit.profileRemoved], [0, null, true]);
            } finally {
                f.probeHold?.release();
                f.enrollHold?.release();
                server.closeAllConnections();
                await new Promise(resolve => server.close(resolve));
                rmSync(scratch, { recursive: true, force: true });
            }
        }
    }
    console.log(`PORTAL_IDENTITY_FIREFOX_PASS ${cases} cases`);
}

main().catch(error => { console.error(error); process.exitCode = 1; });
