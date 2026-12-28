'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { request } = require('node:http');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const express = require('express');
const { sign } = require('cookie-signature');
const { wizardIpv6Path, noStore, createWizardIpv6Ingress } = require('../rebuildWizardIpv6');
const selection = { sourceId: '1'.repeat(24), targetId: '2'.repeat(24), mode: 'forward' };

async function fixture(t, { enabled = true } = {}) {
    const sid = 'synthetic-only', secret = 'fixture-only', csrf = 'a'.repeat(43);
    const cookie = 'connect.sid=' + encodeURIComponent('s:' + sign(sid, secret));
    const session = { authenticated: true, adminId: '3'.repeat(24), adminUsername: 'fixture', authVersion: 0,
        panelCsrfToken: csrf, cookie: { expires: new Date(Date.now() + 120000).toISOString() } };
    const state = { stored: session, admin: true, observations: 0, reads: 0, ready: true };
    const store = Object.freeze({ get: (id, callback) => {
        assert.equal(id, sid);
        state.reads++;
        callback(null, structuredClone(state.stored));
    },
        set: () => assert.fail('set'), touch: () => assert.fail('touch'), destroy: () => assert.fail('destroy') });
    // Only persistence is modeled: execute the stock admin version/lease code.
    const sessionsFile = require.resolve('../../services/panelAdminSessions');
    const modelFile = require.resolve('../../models/adminModel');
    const loggerFile = require.resolve('../../utils/logger');
    const ids = [sessionsFile, modelFile, loggerFile];
    const loaded = ids.map(id => require.cache[id]);
    let sessions;
    try {
        delete require.cache[sessionsFile];
        require.cache[modelFile] = { exports: { findById(id) {
            assert.equal(id, session.adminId);
            return { read(pref) { assert.equal(pref, 'primary'); return this; },
                readConcern(level) { assert.equal(level, 'majority'); return this; },
                setOptions(options) { assert.equal(options.timeoutMS, 4000); return this; },
                lean() { return this; },
                async exec() { return { _id: id, username: session.adminUsername, authVersion: state.admin ? 0 : 1 }; } };
        } } };
        require.cache[loggerFile] = { exports: {} };
        sessions = require(sessionsFile);
    } finally {
        ids.forEach((id, i) => { if (loaded[i]) require.cache[id] = loaded[i]; else delete require.cache[id]; });
    }
    const ingress = createWizardIpv6Ingress({ store, secret, redisReady: () => state.ready, sessions, async probe(input, authority) {
        assert.deepEqual(input, selection);
        if (!await authority.verify()) return 'not-checked';
        state.observations++;
        await state.during?.();
        return 'address-reachable';
    } });
    const app = express();
    app.use((req, res, next) => { res.set('Access-Control-Allow-Origin', 'https://fixture.invalid'); next(); });
    // Execute the exact index.js mount without importing live application state.
    const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
    const first = entry.indexOf('if (rebuildEnabled) app.use((req, res, next) => {\n    if (req.path !== wizardIpv6Path)');
    assert.ok(first >= 0);
    new Function('app', 'rebuildEnabled', 'wizardIpv6Path', 'rebuildWizardIpv6Ingress', 'wizardIpv6NoStore',
        entry.slice(first, entry.indexOf('\n\n', first)))(app, enabled, wizardIpv6Path, ingress, noStore);
    const dir = mkdtempSync(join(tmpdir(), 'v6http-'));
    const socketPath = join(dir, 's');
    const server = await new Promise(resolve => { const instance = app.listen(socketPath, () => resolve(instance)); });
    t.after(async () => { await new Promise(resolve => server.close(resolve)); rmSync(dir, { recursive: true }); });
    return { state, revoke: () => sessions.revokeSid(session.adminId, sid), send: ({ body = selection, headers, method = 'POST', path = wizardIpv6Path } = {}) =>
        new Promise((resolve, reject) => {
            const bytes = JSON.stringify(body);
            const req = request({ socketPath, agent: false, method, path, headers: { Host: 'fixture.invalid', Origin: 'http://fixture.invalid',
                Cookie: cookie, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(bytes),
                'X-CSRF-Token': csrf, 'Sec-Fetch-Site': 'same-origin', ...headers } }, res => {
                let data = '';
                res.setEncoding('utf8').on('data', chunk => { data += chunk; }).on('end', () => resolve([res.statusCode, res.headers, data]));
            });
            req.on('error', reject).end(bytes);
        }) };
}

test('exact mounted POST demands a current signed session and CSRF; denies before probe and forbids host or port', async t => {
    const f = await fixture(t);
    for (const [input, status] of [
        [{ method: 'OPTIONS' }, 404], [{ path: wizardIpv6Path + '?port=22' }, 404],
        [{ headers: { Cookie: '' } }, 401], [{ headers: { Cookie: 'connect.sid=unsigned' } }, 401],
        [{ headers: { 'X-API-Key': 'fixture' } }, 403], [{ headers: { Authorization: 'Bearer fixture' } }, 403],
        [{ headers: { Origin: 'http://other.invalid' } }, 403], [{ headers: { Origin: 'null' } }, 403],
        [{ headers: { 'Sec-Fetch-Site': 'same-site' } }, 403],
        [{ headers: { 'X-CSRF-Token': 'b'.repeat(43) } }, 403], [{ body: { ...selection, port: 22 } }, 400],
        [{ body: { ...selection, host: '::1' } }, 400], [{ body: { ...selection, extra: 'x'.repeat(256) } }, 400],
    ]) {
        const [actual, headers] = await f.send(input);
        assert.equal(actual, status);
        assert.equal(headers['cache-control'], 'no-store');
        assert.equal(headers['access-control-allow-origin'], undefined);
        assert.equal(headers['set-cookie'], undefined);
    }
    assert.equal(f.state.observations, 0);
    const [status, headers, raw] = await f.send();
    assert.equal(status, 200);
    assert.equal(headers['set-cookie'], undefined);
    assert.deepEqual(JSON.parse(raw), { ...selection, state: 'address-reachable' });
});

test('revocation, session deletion, Redis loss, admin version drift and CSRF rotation suppress late success', async t => {
    for (const change of [f => f.revoke(), f => { f.state.stored = null; },
        f => { f.state.ready = false; }, f => { f.state.admin = false; },
        f => { f.state.stored = { ...f.state.stored, panelCsrfToken: 'b'.repeat(43) }; }]) {
        const f = await fixture(t);
        f.state.during = () => change(f);
        const [status, , raw] = await f.send();
        assert.equal(status, 200);
        assert.equal(f.state.observations, 1);
        assert.deepEqual(JSON.parse(raw), { ...selection, state: 'not-checked' });
    }
});

test('the exact route does not mount outside Rebuild', async t => {
    const f = await fixture(t, { enabled: false });
    assert.equal((await f.send())[0], 404);
    assert.equal(f.state.reads, 0);
});
