'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const Module = require('node:module');
const express = require('express');
const { createAdminAdmission } = require('../../services/panelAdminAdmission');
const { checkAccountPorts, portRefusalForError } = require('../../services/rebuildAccountPortPreview');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const path = '/api/cascade/rebuild/chain-ports/check';
const [P, R, G, M] = ['1', '2', '3', '4'].map(id => id.repeat(24));
const secret = 'synthetic-auth-only';
const pin = 'a'.repeat(64);
const tcp = 'tcp LISTEN 0 32 [::]:10086 [::]:*\n';
const udp = 'udp UNCONN 0 0 0.0.0.0:10087 0.0.0.0:*\n';
const complete = { code: 0, stderr: '', stdout: tcp + udp };
const scoped = { ...complete, stdout: complete.stdout + [
    'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n',
    'tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n',
    'udp UNCONN 0 0 [fe80::a]%eth0:546 [::]:*\n',
    'tcp LISTEN 0 32 [fe80::b%abcdefghijklmno]:544 [::]:*\n',
].join('') };
const body = { sourceId: P, targetId: G, mode: 'reverse', tunnelTransport: 'tcp', tunnelPort: 10086, candidates: [10087, 10088] };

function fixture(t, { reply = complete, enabled = true, revoked = false } = {}) {
    const calls = [], reads = [], authorizations = [];
    const records = new Map([[P, 'portal'], [R, 'relay'], [G, 'bridge']].map(([_id, cascadeRole], i) => [_id, {
        _id, active: true, type: 'xray', role: cascadeRole, cascadeRole, ip: `192.0.2.${i + 1}`,
        sshHostKeySha256: pin, ssh: { port: 22, username: 'fixture', password: secret },
    }]));
    const Node = { collection: { async findOne({ _id }, { projection }) {
        const id = String(_id);
        reads.push({ id, projection });
        const row = records.get(id);
        if (!row) return null;
        return Object.fromEntries(Object.keys(projection).filter(key => Object.hasOwn(row, key)).map(key => [key, row[key]]));
    } } };
    const configPath = require.resolve('../../../config');
    const loggerPath = require.resolve('../../utils/logger');
    const sshPath = require.resolve('../../services/nodeSSH');
    const original = Module._load;
    t.mock.method(Module, '_load', function (name, parent, isMain) {
        const absolute = name.startsWith('.') ? Module._resolveFilename(name, parent, isMain) : '';
        if (absolute === configPath) return { SESSION_SECRET: 'fixture-only', MONGODB_URI: 'mongodb://127.0.0.1:1/unused' };
        if (absolute === loggerPath) return { info() {}, warn() {}, error() {}, debug() {} };
        if (absolute === sshPath) return class SyntheticSsh {
            constructor(node, options) { this.id = String(node._id); this.options = options; }
            async execObserverOnce(command, limits) {
                calls.push({ id: this.id, options: this.options, command, limits });
                if (reply instanceof Error) throw reply;
                return reply;
            }
        };
        return original.call(this, name, parent, isMain);
    });
    const { routerForRebuild } = require('../cascadeRebuild');
    const session = { authenticated: true, adminUsername: 'fixture', adminId: M, authVersion: 0 };
    const token = issuePanelCsrfToken({ session });
    const { startPanelOperation } = createAdminAdmission({ readAdmin: async () => revoked ? null : { _id: M, username: 'fixture' } });
    const app = express();
    app.use((req, res, next) => {
        if (req.get('X-Fixture-Key')) req.apiKey = { scopes: ['nodes:write'] };
        res.set('Access-Control-Allow-Origin', 'https://unrelated.invalid');
        next();
    });
    app.use('/api/cascade', routerForRebuild({ env: { C3_REBUILD_ENABLED: String(enabled) }, service: {}, Node,
        State: {}, Link: {}, operations: {}, admitPanel: async (...args) => {
            authorizations.push('start');
            const { finish } = await startPanelOperation(...args);
            return { finish() { authorizations.push('finish'); finish(); } };
        } }));
    return { calls, reads, records, authorizations, send: (value = body, { headers, session: user = session, id = 'fixture-session' } = {}) =>
        request(app, path, { session: user, sessionID: id, body: value,
            headers: { 'content-type': 'application/json', 'content-length': '1', 'x-csrf-token': token,
                origin: 'http://panel.fixture.invalid', 'sec-fetch-site': 'same-origin', ...headers } }) };
}

const verdict = (listenerId, protocol, tunnelPort, state, suggestedPort = null) => ({ listenerId, protocol, tunnelPort, state, suggestedPort });

test('chain port check uses the real guarded POST and exactly one saved listener with the stock ss command', async t => {
    const f = fixture(t);
    const response = await f.send();
    assert.equal(response.status, 200);
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(response.headers['access-control-allow-origin'], undefined);
    assert.deepEqual(JSON.parse(response.body), verdict(P, 'tcp', 10086, 'occupied', 10087));
    assert.deepEqual(f.calls, [{ id: P, options: { expectedHostKeySha256: pin,
        expectedEndpoint: { ip: '192.0.2.1', port: 22, username: 'fixture' } },
        command: '/usr/bin/ss -Hltnu', limits: { timeout: 5000, maxOutputBytes: 1024 * 1024 } }]);
    assert.deepEqual(f.reads.filter(row => row.projection.ssh).map(row => row.id), [P], 'credentials only for selected listener');
    assert.deepEqual(f.authorizations, ['start', 'finish']);
    const forward = await f.send({ ...body, sourceId: R, mode: 'forward', tunnelTransport: 'kcp', tunnelPort: 10087,
        candidates: [10086, 10088] });
    assert.deepEqual(JSON.parse(forward.body), verdict(G, 'udp', 10087, 'occupied', 10086));
    assert.deepEqual(f.calls.map(call => call.id), [P, G]);
    const free = await f.send({ ...body, tunnelTransport: 'grpc', tunnelPort: 10089 });
    assert.deepEqual(JSON.parse(free.body), verdict(P, 'tcp', 10089, 'free'));
    const exhausted = await f.send({ ...body, candidates: [] });
    assert.deepEqual(JSON.parse(exhausted.body), verdict(P, 'tcp', 10086, 'occupied'));
});

test('rejects invalid draft selectors and missing or mismatched saved roles before any SSH', async t => {
    const f = fixture(t);
    const malformed = [
        { sourceId: [P] }, { targetId: `${G}\n` }, { targetId: P }, { mode: 'legacy' }, { tunnelTransport: 'udp' },
        { tunnelPort: '10086' }, { tunnelPort: 65536 }, { candidates: [10087, 10087] }, { candidates: [10086] },
        { candidates: Array.from({ length: 13 }, (_, i) => 11000 + i) },
        { host: 'fixture.invalid' }, { command: 'fixture-only' }, { listenerId: G },
    ];
    for (const patch of malformed) assert.equal((await f.send({ ...body, ...patch })).status, 400);
    assert.deepEqual(f.reads, []);
    assert.deepEqual(f.authorizations, []);
    assert.equal((await f.send({ ...body, targetId: M })).status, 400);
    assert.equal((await f.send({ ...body, sourceId: G, targetId: P })).status, 400);
    f.records.get(G).role = 'relay';
    assert.equal((await f.send({ ...body, mode: 'forward' })).status, 400);
    f.records.get(G).role = 'bridge';
    f.records.get(G).active = false;
    assert.equal((await f.send({ ...body, mode: 'forward' })).status, 400);
    f.records.get(G).active = true;
    f.records.get(G).useCustomConfig = true;
    assert.equal((await f.send({ ...body, mode: 'forward' })).status, 400);
    assert.deepEqual(f.calls, []);
    assert.deepEqual(f.reads.filter(row => row.projection.ssh), []);
});

test('same-origin session and CSRF are required before reading any cards', async t => {
    const f = fixture(t);
    for (const opts of [ { session: {} }, { id: '' }, { headers: { 'x-fixture-key': '1' } },
        { session: {}, headers: { 'x-fixture-key': '1' } }, { headers: { 'x-csrf-token': 'wrong' } },
        { headers: { origin: 'http://other.fixture.invalid' } }, { headers: { 'sec-fetch-site': 'same-site' } },
    ]) assert.equal((await f.send(body, opts)).status, 403);
    assert.deepEqual(f.reads, []);
    assert.deepEqual(f.calls, []);
    assert.deepEqual(f.authorizations, []);
});

test('a revoked admin cannot dispatch a check', async t => {
    const f = fixture(t, { revoked: true });
    assert.equal((await f.send()).status, 401);
    assert.deepEqual(f.calls, []);
    assert.deepEqual(f.reads, []);
});

test('the port check is not mounted outside Rebuild', async t => {
    const f = fixture(t, { enabled: false });
    assert.equal((await f.send()).status, 404);
    assert.deepEqual(f.reads, []);
    assert.deepEqual(f.authorizations, []);
});

test('legacy or contradictory host identity leaves the port unchecked, without attempting SSH', async t => {
    const f = fixture(t);
    const expected = verdict(P, 'tcp', 10086, 'not-checked');
    delete f.records.get(P).sshHostKeySha256;
    assert.deepEqual(JSON.parse((await f.send()).body), expected);
    f.records.get(P).sshHostKeySha256 = pin;
    f.records.get(P).ssh.hostKeySha256 = 'b'.repeat(64);
    assert.deepEqual(JSON.parse((await f.send()).body), expected);
    assert.deepEqual(f.calls, []);
});

for (const [label, reply] of [
    ['missing reply', undefined], ['SSH refusal', new Error(secret)], ['failed exit', { ...complete, code: 1 }],
    ['stderr', { ...complete, stderr: secret }], ['truncation', { ...complete, stdout: tcp.trimEnd() }],
    ['unparseable unrelated row', { ...complete, stdout: tcp + 'unknown row\n' }],
    ['oversized output', { ...complete, stdout: 'x'.repeat(1024 * 1024 + 1) }],
]) test(`no occupancy or suggestion on ${label}`, async t => {
    const f = fixture(t, { reply: reply === undefined ? null : reply });
    const response = await f.send();
    assert.equal(response.status, 200);
    assert.deepEqual(JSON.parse(response.body), verdict(P, 'tcp', 10086, 'not-checked'));
    assert.equal(f.calls.length, 1);
});

test('successful empty inventory is distinct from missing output', async t => {
    const f = fixture(t, { reply: { code: 0, stdout: '', stderr: '' } });
    assert.deepEqual(JSON.parse((await f.send()).body), verdict(P, 'tcp', 10086, 'free'));
});

test('an alternate is withheld when every requested candidate is occupied on the same protocol', async t => {
    const f = fixture(t, { reply: { ...complete, stdout: complete.stdout + udp.replace('10087', '10088') } });
    const request = { ...body, tunnelTransport: 'kcp', tunnelPort: 10087, candidates: [10088] };
    const occupied = await f.send(request);
    assert.deepEqual(JSON.parse(occupied.body), verdict(P, 'udp', 10087, 'occupied'));
    const alternate = await f.send({ ...request, candidates: [10088, 10089] });
    assert.deepEqual(JSON.parse(alternate.body), verdict(P, 'udp', 10087, 'occupied', 10089));
});

test('complete scoped IPv4 and both bracketed IPv6 inventories count the port regardless of device', async t => {
    const f = fixture(t, { reply: scoped });
    for (const [tunnelTransport, protocol, tunnelPort, state] of [
        ['tcp', 'tcp', 53, 'occupied'], ['kcp', 'udp', 53, 'occupied'],
        ['kcp', 'udp', 546, 'occupied'], ['tcp', 'tcp', 544, 'occupied'],
        ['tcp', 'tcp', 546, 'free'],
    ]) {
        const response = await f.send({ ...body, tunnelTransport, tunnelPort, candidates: [] });
        assert.equal(response.status, 200);
        assert.deepEqual(JSON.parse(response.body), verdict(P, protocol, tunnelPort, state));
    }
});

test('a malformed interface on an unrelated socket still invalidates the whole listener inventory', async t => {
    for (const address of ['127.0.0.53%', '[fe80::a%]', '[fe80::a]%', '[fe80::a]%abcdefghijklmnop',
        '[fe80::a%abcdefghijklmnop]', 'fe80::a%abcdefghijklmnop', '%lo', '[]%lo', '*%lo',
        '127.0.0.53%bad/name', '127.0.0.53%bad name', '[fe80::a%lo]%eth0']) {
        await t.test(address, async sub => {
            const f = fixture(sub, { reply: { ...complete, stdout: complete.stdout + `udp UNCONN 0 0 ${address}:53 0.0.0.0:*\n` } });
            assert.deepEqual(JSON.parse((await f.send()).body), verdict(P, 'tcp', 10086, 'not-checked'));
        });
    }
});

test('L2TP account port check keeps the existing collision guard with scoped listeners', async () => {
    const transport = { async observeAccountPorts() { return scoped; } };
    await checkAccountPorts([{ port: 10090 }], transport);
    for (const [protocol, port] of [['tcp', 53], ['udp', 546], ['tcp', 544]]) {
        await assert.rejects(checkAccountPorts([{ port }], transport), error => {
            assert.deepEqual(portRefusalForError(error), { code: 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION', protocol, port });
            return true;
        });
    }
});
