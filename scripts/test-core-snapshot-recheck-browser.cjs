'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { writeFile } = require('node:fs/promises');
const { resolve } = require('node:path');
const { test } = require('node:test');
const express = require('express');
const ejs = require('ejs');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { i18nMiddleware, t: translate } = require('../src/middleware/i18n');
const { issuePanelCsrfToken } = require('../src/routes/panel/csrf');
const { mountCoreSnapshotRecheck, takeCoreSnapshotRecheckResult } = require('../src/routes/panel/rebuildCoreSnapshotRecheck');
const { CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNREACHABLE, CORE_SNAPSHOT_UNKNOWN, coreMismatchOnNode } =
    require('../src/services/rebuildCoreSnapshotStatus');

const nodeId = '000000000000000000000011';
const nodePath = `/panel/nodes/${nodeId}`;
const actionPath = `${nodePath}/recheck-core-snapshot`;
const button = '[data-core-snapshot-recheck] button';
const notice = '#fixture-card [role="status"]';
const root = resolve(__dirname, '..');
const peerName = 'Fixture <Bridge> & $&';
const copy = {
    ru: ['Проверить снимок снова', 'Проверьте связь и повторите проверку.', `Конфигурация узла «${peerName}» отличается от снимка. Снимок не обновлён.`],
    en: ['Recheck snapshot', 'Check connectivity and try again.', `The configuration on ${peerName} differs from the snapshot. The snapshot was not updated.`],
    'zh-CN': ['重新检查快照', '请检查连接后重试。', `节点「${peerName}」的配置与快照不一致。快照未更新。`],
};

test('Firefox renders and submits the localized snapshot card', { timeout: 115_000 }, async t => {
    assert.ok(process.env.C3_TEST_FIREFOX, 'run in a private Firefox test scope');
    const app = express(), panel = express.Router();
    const session = { authenticated: true, adminUsername: 'isolated-browser-fixture' };
    const token = issuePanelCsrfToken({ session });
    const posts = [], reads = [], effects = [];
    let state, outcome;
    app.get('/css/style.min.css', (_req, res) => res.sendFile(resolve(root, 'public/css/style.min.css')));
    app.use(express.urlencoded({ extended: true }), (req, res, next) => {
        req.session = session;
        req.sessionID = 'isolated-browser-session';
        app.locals.loopback = `http://127.0.0.1:${server.address().port}`;
        if (req.method === 'POST') {
            assert.equal(req.path, actionPath);
            assert.equal(req.get('Origin'), app.locals.loopback);
            assert.deepEqual(req.body, { _csrf: token });
            res.on('finish', () => posts.push([res.statusCode, res.get('Location')]));
        }
        next();
    }, i18nMiddleware);
    mountCoreSnapshotRecheck(panel, { enabled: () => true, recheck: async input => {
        effects.push(input);
        if (outcome === CORE_SNAPSHOT_UNREACHABLE) throw Object.assign(new Error('internal diagnostic'), { code: outcome });
        if (outcome === CORE_SNAPSHOT_MISMATCH) throw coreMismatchOnNode(peerName);
        assert.equal(outcome, 'reattested');
        state = undefined;
        return { status: 'reattested' };
    } });
    panel.get('/nodes/:id', async (req, res) => {
        reads.push([req.path, res.locals.lang]);
        const html = await ejs.renderFile(resolve(root, 'views/partials/core-snapshot-status.ejs'), {
            t: res.locals.t, c3Rebuild: true, node: { _id: req.params.id }, csrfToken: token,
            coreSnapshotReason: state, coreSnapshotCanRecheck: state === CORE_SNAPSHOT_MISMATCH,
            coreSnapshotRecheckResult: takeCoreSnapshotRecheckResult(req, req.params.id),
        });
        res.set('Cache-Control', 'no-store');
        res.send(`<!doctype html><html lang="${res.locals.lang}"><head><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css"></head>
            <body><main id="fixture-card">${html}</main><script>
                document.addEventListener('submit', event => sessionStorage.setItem('trusted-card-submit', String(event.isTrusted)));
            </script></body></html>`);
    });
    app.use('/panel', panel);
    const server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const ff = new Firefox();
    let failure;
    try {
        await ff.start(process.env.TMPDIR);
        const status = () => ff.evaluate(`document.querySelector(${JSON.stringify(notice)})?.textContent.trim() ?? null`);
        const control = () => ff.evaluate(`document.querySelector(${JSON.stringify(button)})?.textContent.trim() ?? null`);
        const click = async (text, exact) => {
            const count = posts.length;
            const gets = reads.length;
            await ff.evaluate(`sessionStorage.removeItem('trusted-card-submit')`);
            // Activate the real rendered submit control in Firefox. The
            // browser performs native validation, POST and redirect; this
            // is DOM activation, not a test of X11 pointer delivery.
            const activated = await ff.evaluate(`(() => {
                const control = document.querySelector(${JSON.stringify(button)});
                if (!control?.form || control.disabled || !control.checkVisibility()) return false;
                setTimeout(() => control.click(), 0);
                return true;
            })()`);
            assert.equal(activated, true);
            const expr = `document.querySelector(${JSON.stringify(notice)})?.textContent.trim()`;
            try { await ff.wait(exact ? `${expr} === ${JSON.stringify(text)}` : `${expr}?.includes(${JSON.stringify(text)})`, 5000); }
            catch (error) {
                throw Error(`${error.message}; posts=${JSON.stringify(posts.slice(count))}; status=${JSON.stringify(await status())}; submit=${await ff.evaluate(`sessionStorage.getItem('trusted-card-submit')`)}`);
            }
            assert.deepEqual(posts.slice(count), [[303, nodePath]]);
            assert.equal(reads.length, gets + 1, 'native redirect produced one card GET');
            assert.equal(await ff.evaluate('location.pathname'), nodePath);
            assert.equal(await ff.evaluate(`sessionStorage.getItem('trusted-card-submit')`), 'true');
            assert.equal(await ff.evaluate(`document.querySelector(${JSON.stringify(notice)}).checkVisibility()`), true);
        };
        for (const [locale, [label, ssh, mismatch]] of Object.entries(copy)) await t.test(locale, async () => {
            const opening = posts.length;
            outcome = CORE_SNAPSHOT_UNREACHABLE;
            state = CORE_SNAPSHOT_MISMATCH;
            await ff.navigate(`${base}${nodePath}?lang=${locale}`);
            assert.equal(await ff.evaluate('document.documentElement.lang'), locale);
            assert.equal(await control(), label);
            await click(ssh);
            assert.equal(await control(), label);
            assert.ok(!(await status()).includes(peerName));

            outcome = CORE_SNAPSHOT_MISMATCH;
            await click(mismatch, true);
            assert.ok(!(await status()).includes(ssh));
            assert.equal(await ff.evaluate(`document.querySelector(${JSON.stringify(notice)}).children.length`), 0);
            assert.equal(await control(), label);

            outcome = 'reattested';
            const success = translate('nodes.coreSnapshotRecheck.success', locale);
            assert.notEqual(success, 'nodes.coreSnapshotRecheck.success');
            await click(success, true);
            assert.equal(await control(), null);
            await ff.navigate(`${base}${nodePath}`);
            assert.equal(await status(), null, 'success flash is consumed');
            state = CORE_SNAPSHOT_UNKNOWN;
            await ff.navigate(`${base}${nodePath}`);
            assert.equal(await control(), null);
            assert.equal(await status(), translate(`network.rebuildPreview.operationErrors.${CORE_SNAPSHOT_UNKNOWN}`, locale));
            assert.equal(posts.length, opening + 3, 'reload and UNKNOWN never submit');
            assert.equal(reads.at(-1)[1], locale);
        });
        assert.deepEqual(effects, Array.from({ length: 9 }, () => ({ nodeId })));
    } catch (error) {
        failure = error;
        throw error;
    } finally {
        try {
            if (ff.socket?.readyState === 1) {
                const exited = ff.child.exitCode === null && ff.child.signalCode === null ? once(ff.child, 'exit') : null;
                await ff.send('browser.close');
                if (exited) {
                    let timer;
                    try { await Promise.race([exited, new Promise((_, reject) => { timer = setTimeout(() => reject(Error('Firefox did not exit naturally')), 7000); })]); }
                    finally { clearTimeout(timer); }
                }
            }
        } catch (error) {
            if (!failure) throw error;
        } finally {
            const receipt = await ff.close();
            await writeFile(resolve(process.env.C3_LOCAL_OUT || process.env.TMPDIR, 'firefox.log'), ff.log, { flag: 'wx', mode: 0o600 });
            await new Promise((done, reject) => server.close(error => error ? reject(error) : done()));
            assert.equal(receipt.profileRemoved, true);
            if (!failure) assert.deepEqual([receipt.exitCode, receipt.signalCode], [0, null]);
        }
    }
});
