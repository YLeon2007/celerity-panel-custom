'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { mkdtemp, rm } = require('node:fs/promises');
const { request } = require('node:http');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const test = require('node:test');
const express = require('express');
const ejs = require('ejs');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { mountCoreSnapshotRecheck, takeCoreSnapshotRecheckResult } = require('../panel/rebuildCoreSnapshotRecheck');
const { t: translate } = require('../../middleware/i18n');
const { CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNKNOWN, CORE_SNAPSHOT_UNREACHABLE } = require('../../services/rebuildCoreSnapshotStatus');

const nodeId = '000000000000000000000011', otherId = '000000000000000000000022';
const partial = resolve(__dirname, '../../../views/partials/core-snapshot-status.ejs');
const action = `/panel/nodes/${nodeId}/recheck-core-snapshot`;
const reasonKey = code => `network.rebuildPreview.operationErrors.${code}`;
const card = (lang, locals = {}) => ejs.renderFile(partial, { t: key => translate(key, lang), node: { _id: nodeId },
    c3Rebuild: true, csrfToken: 'fixture', coreSnapshotCanRecheck: true, coreSnapshotReason: CORE_SNAPSHOT_MISMATCH, ...locals });

test('recheck has localized SSH and mismatch results and no submit control for UNKNOWN', async () => {
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const name = 'Fixture <bridge> & $&';
        const unreachable = await card(lang, { coreSnapshotRecheckResult: { status: CORE_SNAPSHOT_UNREACHABLE } });
        const mismatch = await card(lang, { coreSnapshotRecheckResult: { status: CORE_SNAPSHOT_MISMATCH, mismatchName: name } });
        const unbound = await card(lang, { coreSnapshotRecheckResult: { status: CORE_SNAPSHOT_MISMATCH } });
        const unknown = await card(lang, { coreSnapshotReason: CORE_SNAPSHOT_UNKNOWN, coreSnapshotRecheckResult: { status: CORE_SNAPSHOT_UNKNOWN },
            coreSnapshotCanRecheck: false });
        const ok = await card(lang, { coreSnapshotReason: undefined, coreSnapshotCanRecheck: false, coreSnapshotRecheckResult: { status: 'reattested' } });
        const recoveryMessage = translate('nodes.coreSnapshotRecheck.unreachable', lang);
        assert.notEqual(recoveryMessage, 'nodes.coreSnapshotRecheck.unreachable');
        assert.ok(unreachable.includes(recoveryMessage));
        const actionLabel = translate('nodes.coreSnapshotRecheck.action', lang);
        assert.notEqual(actionLabel, 'nodes.coreSnapshotRecheck.action');
        assert.ok(unreachable.includes(actionLabel));
        assert.ok(unreachable.includes(`action="${action}"`));
        const configuration = translate('nodes.coreSnapshotRecheck.mismatch', lang);
        assert.match(configuration, /\{node\}/);
        assert.ok(mismatch.includes(configuration.replace('{node}', () => 'Fixture &lt;bridge&gt; &amp; $&amp;')));
        assert.ok(!mismatch.includes(name));
        assert.ok(unbound.includes(translate(reasonKey(CORE_SNAPSHOT_MISMATCH), lang)));
        assert.ok(!mismatch.includes(recoveryMessage));
        assert.ok(unknown.includes(translate(reasonKey(CORE_SNAPSHOT_UNKNOWN), lang)));
        assert.doesNotMatch(unknown, /data-core-snapshot-recheck/);
        assert.doesNotMatch(ok, /data-core-snapshot-recheck/);
        assert.ok(ok.includes(translate('nodes.coreSnapshotRecheck.success', lang)));
        assert.doesNotMatch(await card(lang, { csrfToken: undefined }), /data-core-snapshot-recheck/);
    }
});

test('stock Express/CSRF accepts only a signed-in card form and returns a node-bound result once', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'c3-core-card-'));
    const socketPath = join(dir, 'sock');
    const app = express(), router = express.Router();
    const session = { authenticated: true, adminUsername: 'offline-fixture' };
    const csrf = issuePanelCsrfToken({ session });
    const calls = [];
    let enabled = true, result;
    app.use(express.urlencoded({ extended: true }), (req, _res, next) => {
        req.session = req.get('X-Fixture-Guest') ? {} : session;
        req.sessionID = 'fixture-session';
        next();
    });
    mountCoreSnapshotRecheck(router, { enabled: () => enabled, recheck: async input => {
        calls.push(input);
        if (result) throw Object.assign(new Error('private diagnostic'), { code: result });
        return { status: 'reattested' };
    } });
    router.get('/nodes/:id', async (req, res, next) => {
        try {
            res.send(await card('en', { coreSnapshotRecheckResult: takeCoreSnapshotRecheckResult(req, req.params.id) }));
        } catch (error) { next(error); }
    });
    app.use('/panel', router);
    const server = app.listen(socketPath);
    t.after(async () => {
        try { await new Promise((done, reject) => server.close(error => error ? reject(error) : done())); }
        finally { await rm(dir, { recursive: true, force: true }); }
    });
    await once(server, 'listening');
    const send = (method, path, body, headers = {}) => new Promise((done, reject) => {
        const post = body !== undefined;
        const req = request({ socketPath, agent: false, method, path, headers: { Host: 'fixture.invalid', Origin: 'http://fixture.invalid',
            ...(post && { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }), ...headers } }, res => {
            let text = '';
            res.setEncoding('utf8').on('data', chunk => { text += chunk; }).on('error', reject)
                .on('end', () => done({ status: res.statusCode, headers: res.headers, text }));
        });
        req.on('error', reject).end(body);
    });
    const valid = `_csrf=${csrf}`;
    assert.equal((await send('GET', action)).status, 404);
    assert.equal((await send('POST', action, valid, { 'X-Fixture-Guest': '1' })).status, 403);
    assert.equal((await send('POST', action, valid, { 'X-API-Key': 'fixture' })).status, 403);
    assert.equal((await send('POST', action, valid, { Origin: 'http://foreign.invalid' })).status, 403);
    assert.equal((await send('POST', action, '_csrf=wrong')).status, 403);
    assert.equal((await send('POST', action, `${valid}&nodeId=${otherId}`)).status, 400);
    assert.equal((await send('POST', `${action}?extra=1`, valid)).status, 400);
    enabled = false;
    assert.equal((await send('POST', action, valid)).status, 404);
    enabled = true;
    assert.deepEqual(calls, []);
    result = CORE_SNAPSHOT_UNREACHABLE;
    const post = await send('POST', action, valid);
    assert.equal(post.status, 303);
    assert.equal(post.headers.location, `/panel/nodes/${nodeId}`);
    assert.equal(post.headers['cache-control'], 'no-store');
    const message = translate('nodes.coreSnapshotRecheck.unreachable', 'en');
    assert.ok(!(await send('GET', `/panel/nodes/${otherId}`)).text.includes(message));
    const readback = await send('GET', post.headers.location);
    assert.equal(readback.status, 200);
    assert.ok(readback.text.includes(message));
    assert.ok(!readback.text.includes('private diagnostic'));
    assert.ok(!(await send('GET', post.headers.location)).text.includes(message));
    assert.deepEqual(calls, [{ nodeId }]);
});
