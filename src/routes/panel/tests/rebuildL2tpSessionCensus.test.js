'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const express = require('express');
const session = require('express-session');
const { panelAdminFixture } = require('../../../services/tests/helpers/panelAdminFixture');

const id = 'abcdef0123456789abcdef01', other = 'abcdef0123456789abcdef02';
const censusPath = (nodeId = id) => `/panel/rebuild/relays/${nodeId}/l2tp/session-census`;
const marker = 'PRIVATE_FIXTURE_DIAGNOSTIC';
const pin = 'b'.repeat(64), machineId = 'a'.repeat(32), backupId = 'c'.repeat(32);
const digest = 'd'.repeat(64);

async function mount(t) {
    const admin = panelAdminFixture('census-fixture-admin');
    const Admin = require('../../../models/adminModel');
    const Settings = require('../../../models/settingsModel');
    const Node = require('../../../models/hyNodeModel');
    const State = require('../../../modules/relay-l2tp/models/relayL2tpStateModel');
    const User = require('../../../modules/relay-l2tp/models/l2tpUserModel');
    const Link = require('../../../models/cascadeLinkModel');
    const config = require('../../../../config');
    t.mock.method(require('../../../utils/logger'), 'warn', () => {});
    assert.equal(config.PANEL_IP_WHITELIST, '127.0.0.1');
    const f = { onboarded: true, actions: [], writes: [], reads: [],
        node: { _id: id, active: true, type: 'xray', cascadeRole: 'relay', ip: '192.0.2.20',
            ssh: { port: 22, username: 'root', password: marker } },
        state: { _id: id, node: id, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1,
            secretRevision: 1, backupId, rebuildMachineId: machineId, rebuildInstallToken: 'afa50b4f-cec6-4ac1-bae1-080196c0d537',
            installedAt: new Date(), clientCidr: '10.255.1.0/24', localAddress: '10.255.1.1', poolStart: '10.255.1.2',
            poolEnd: '10.255.1.254', pskEncrypted: marker, tproxyPort: 12345, fwmark: 77, routeTable: 177 },
        reply: { activeSessions: 0, activeIpsec: 1, census: digest } };
    const { encrypt } = require('../../../modules/relay-l2tp/services/secretBoxService');
    const user = { _id: other, relayNode: id, login: 'fixture-private-account', ip: '10.255.1.2', enabled: true,
        syncStatus: 'synced', desiredRevision: 1, appliedRevision: 1, passwordEncrypted: encrypt(marker, process.env.ENCRYPTION_KEY) };
    f.users = [user];
    t.mock.method(Admin, 'findById', selected => {
        const q = admin.findById(selected);
        return { ...q, async exec() { return f.adminRevoked ? null : q.exec(); } };
    });
    const query = read => ({ select() { return this; }, limit() { return this; }, sort() { return this; },
        read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; }, setOptions() { return this; },
        async lean() { return structuredClone(read()); } });
    t.mock.method(Settings, 'findById', () => query(() => ({ deployment: { completed: f.onboarded } })));
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed: f.onboarded } }));
    t.mock.method(Node, 'findById', (key) => query(() => { f.reads.push('node'); return key === id ? f.node : null; }));
    t.mock.method(State, 'find', ({ node }) => query(() => { f.reads.push('state'); return node === id ? [f.state] : []; }));
    t.mock.method(User, 'find', ({ relayNode }) => query(() => { f.reads.push('selected accounts'); return relayNode === id ? f.users : []; }));
    t.mock.method(Link, 'find', () => query(() => []));
    const registry = require('../../../services/rebuildRelayGrantStore');
    t.mock.method(registry, 'createRelayGrantStore', () => ({ async snapshot() {
        f.reads.push('grant');
        const grants = f.listMode ? [{ nodeId: id, host: '192.0.2.20', port: 22, username: 'root', machineId,
            sshHostKeySha256: pin }] : [];
        return { env: { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true',
            ...(f.listMode ? { C3_REBUILD_L2TP_RELAYS_JSON: JSON.stringify(grants) }
                : { C3_REBUILD_L2TP_RELAY_ID: id, C3_REBUILD_L2TP_RELAY_MACHINE_ID: machineId, C3_REBUILD_L2TP_SSH_SHA256: pin }) },
        sourceFor: key => key === id && !f.revoked ? (f.listMode ? 'db' : 'env') : null,
        grants: grants.map(entry => ({ ...entry, generation: f.generation ?? 'initial' })) };
    } }));
    t.mock.method(Node.db, 'collection', name => ({ async findOne() {
        f.reads.push(name);
        if (name === 'c3_rebuild_locks' && f.windowBusy) return { _id: 'apply' };
        if (name === 'c3_rebuild_relay_accounts' && f.accountsPending) return { _id: 'pending' };
        return null;
    }, insertOne: forbidden, updateOne: forbidden, deleteOne: forbidden }));
    function forbidden() { f.writes.push('database'); throw new Error(marker); }
    for (const model of [Node, State, User, Link]) for (const name of ['updateOne', 'updateMany', 'create', 'deleteOne']) {
        t.mock.method(model, name, forbidden);
    }
    const direct = require('../../../services/rebuildRelayDirect');
    const realDirect = direct.createRelayDirect;
    const { unframeDirectStdin } = require('../../../services/tests/helpers/unframeDirectStdin');
    class SSH {
        constructor(_node, opts) { assert.equal(opts.expectedHostKeySha256, pin); }
        async connectDirectOnce() {
            f.actions.push('connect');
            if (f.refuseSsh) throw new Error(marker);
            return async (command, options, beforeStdin) => {
                if (options.stdin === undefined) {
                    f.actions.push('attest');
                    await f.duringAttest?.();
                    return { code: 0, stdout: `${machineId}\n`, stderr: '' };
                }
                await beforeStdin();
                const input = JSON.parse(unframeDirectStdin(command, options.stdin));
                f.actions.push(input.action);
                assert.equal(input.nodeId, id);
                assert.equal(input.backupId, backupId);
                if (f.listMode) {
                    assert.ok(input.currentUsers?.length === 1 && input.currentUsers[0].login === user.login
                        && input.currentUsers[0].ipAddress === user.ip && input.currentUsers[0].password === marker,
                        'only the private pinned reader sees the proved CHAP projection');
                } else assert.ok(!Object.hasOwn(input, 'currentUsers'));
                assert.equal(input.action, 'session-count', 'never reattest or invoke Remove');
                await f.duringCensus?.();
                if (f.reattest) return { code: 70, stdout: '', stderr: 'DIRECT_RUNTIME_REATTEST_REQUIRED\n' };
                return { code: 0, stdout: `${JSON.stringify(f.reply)}\n`, stderr: '' };
            };
        }
        disconnect() { f.actions.push('disconnect'); f.onDisconnect?.(); }
    }
    t.mock.method(direct, 'createRelayDirect', options => realDirect({ ...options, SSH }));

    const store = new session.MemoryStore();
    for (const name of ['set', 'touch', 'destroy']) {
        const original = store[name];
        t.mock.method(store, name, function (...args) { f.writes.push(`session:${name}`); return original.apply(this, args); });
    }
    const app = express();
    app.set('view engine', 'ejs');
    app.set('views', path.resolve(__dirname, '../../../../views'));
    const { rebuildL2tpIngress, rebuildL2tpSessionCensus } = require('../rebuildL2tp');
    app.use(rebuildL2tpIngress, require('cors')({ origin: 'http://fixture.invalid', credentials: true }), express.json());
    app.use(session({ store, secret: 'isolated-l2tp-census-only', resave: false, saveUninitialized: false }));
    app.get('/fixture/session', (req, res) => {
        Object.assign(req.session, admin.session);
        const csrf = require('../csrf').issuePanelCsrfToken(req);
        res.json({ csrf, sid: req.sessionID });
    });
    app.use(rebuildL2tpSessionCensus);
    app.use(require('../../../services/panelAdminSessions').validatePanelSession);
    app.use(require('../../../middleware/i18n').i18nMiddleware);
    const { createPanelRouter } = require('..');
    app.use('/panel', createPanelRouter({ rebuildL2tpOverview: { async overview() {
        return { relays: [{ id, name: 'Fixture relay', ip: f.node?.ip, status: 'installed', bound: true, canRemove: true }],
            accounts: [], canManageAccounts: false };
    } } }));
    // A short AF_UNIX pathname through an owned directory FD; no IP networking.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'l2tp-census-'));
    const fd = fs.openSync(dir, 'r');
    const socketPath = `/proc/self/fd/${fd}/http.sock`;
    const server = app.listen(socketPath);
    t.after(async () => {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        fs.closeSync(fd);
        fs.rmSync(dir, { recursive: true });
    });
    await once(server, 'listening');
    async function send(url, { method = 'GET', cookie, csrf, body = undefined, origin = 'http://fixture.invalid', ip = '127.0.0.1',
        contentType = 'application/json', signal } = {}) {
        return new Promise((resolve, reject) => {
            const req = http.request({ socketPath, agent: false, path: url, method, signal,
                headers: { host: 'fixture.invalid', origin, 'x-forwarded-for': ip, ...(cookie && { cookie }),
                    ...(csrf && { 'x-csrf-token': csrf }), ...(body !== undefined && {
                        'content-type': contentType, 'content-length': Buffer.byteLength(body),
                    }) } }, res => {
                let text = ''; res.setEncoding('utf8'); res.on('data', part => { text += part; });
                res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
            });
            req.on('error', reject); req.end(body);
        });
    }
    const login = await send('/fixture/session');
    const { sid, csrf } = JSON.parse(login.text);
    const cookie = login.headers['set-cookie'][0].split(';')[0];
    f.writes.length = 0;
    f.send = send;
    f.page = (query = '') => send(`/panel/l2tp${query}`, { cookie });
    f.probe = (options = {}, url = censusPath()) => send(url, { method: 'POST', body: '{}', csrf, cookie, ...options });
    const editSession = update => {
        const saved = JSON.parse(store.sessions[sid]);
        update(saved);
        store.sessions[sid] = JSON.stringify(saved);
    };
    f.expire = () => editSession(saved => { saved.cookie.expires = new Date(0).toISOString(); });
    f.rotateCsrf = () => editSession(saved => { saved.panelCsrfToken = 'b'.repeat(43); });
    f.restoreCsrf = () => editSession(saved => { saved.panelCsrfToken = csrf; });
    f.legacySession = () => editSession(saved => { delete saved.adminId; delete saved.authVersion; });
    f.dropSession = () => { delete store.sessions[sid]; };
    return f;
}

test.after(() => require('../../../services/sshPoolService').closeAll());

test('mounted L2TP census distinguishes observed zero from unavailable without writes or private fields', async t => {
    const f = await mount(t);
    const ppp = (activeSessions, activeIpsec = 1) => ({ activeSessions, activeIpsec,
        census: activeSessions === null || activeIpsec === null ? null : digest });
    for (const [wire, expected] of [[ppp(0), 0], [ppp(3), 3], [ppp(2, null), 2], [ppp(null, 0), null],
        [{ ...ppp(1), diagnostic: marker }, null], [ppp('0'), null], [ppp(-1), null]]) {
        f.actions.length = 0;
        f.reply = wire;
        assertCensus(await f.probe(), expected);
        assert.deepEqual(f.actions, ['connect', 'attest', 'session-count', 'disconnect']);
        assert.deepEqual(f.writes, []);
    }
    f.refuseSsh = true;
    assertCensus(await f.probe(), null);
    f.refuseSsh = false;
    f.reattest = true;
    f.actions.length = 0;
    assertCensus(await f.probe(), null);
    assert.deepEqual(f.actions, ['connect', 'attest', 'session-count', 'disconnect'], 'runtime refusal never sends repair');
    assert.deepEqual(f.writes, []);
});

function assertCensus(response, activeSessions, nodeId = id) {
    assert.equal(response.status, 200);
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(response.headers['set-cookie'], undefined);
    assert.equal(response.headers['access-control-allow-origin'], undefined);
    assert.deepEqual(JSON.parse(response.text), { nodeId, activeSessions });
}

test('mounted L2TP census rejects cross-origin, unauthenticated and malformed requests before inventory; no writes', async t => {
    const f = await mount(t);
    for (const [options, url, expected] of [
        [{ method: 'GET', body: undefined }, censusPath(), 405],
        [{ method: 'HEAD', body: undefined }, censusPath(), 405],
        [{ method: 'OPTIONS', body: undefined }, censusPath(), 405],
        [{ cookie: undefined }, censusPath(), 403],
        [{ csrf: undefined }, censusPath(), 403],
        [{ csrf: 'x'.repeat(43) }, censusPath(), 403],
        [{ origin: 'http://elsewhere.invalid' }, censusPath(), 403],
        [{ ip: '192.0.2.88' }, censusPath(), 403],
        [{ contentType: 'text/plain' }, censusPath(), 400],
        [{ body: undefined }, censusPath(), 400],
        [{ body: '{bad json' }, censusPath(), 400],
        [{ body: `{"target":"${marker}"}` }, censusPath(), 400],
        [{ body: ' '.repeat(1024) + '{}' }, censusPath(), 400],
        [{}, `${censusPath()}?target=${marker}`, 400],
        [{}, censusPath(`%61${id.slice(1)}`), 400],
    ]) {
        const reply = await f.probe(options, url);
        assert.equal(reply.status, expected, `${options.method ?? 'POST'} ${url}`);
        assert.equal(reply.headers['cache-control'], 'no-store');
        assert.equal(reply.headers['set-cookie'], undefined);
        assert.ok(!reply.text.includes(marker));
    }
    f.onboarded = false;
    assert.equal((await f.probe()).status, 403);
    f.onboarded = true;
    f.legacySession();
    assert.equal((await f.probe()).status, 403, 'never adopts an older administrator session');
    assert.deepEqual(f.reads, []);
    assert.deepEqual(f.actions, []);
    assert.deepEqual(f.writes, []);
});

test('mounted L2TP census requires current relay, grant, idle window and original installation', async t => {
    const f = await mount(t);
    const page = await f.page();
    assert.equal(page.status, 200);
    assert.match(page.text, /data-check-relay-sessions/);
    assert.doesNotMatch((await f.page('?view=only')).text, /data-check-relay-sessions/);
    assert.deepEqual(f.actions, [], 'SSR never opens the relay reader');
    f.writes.length = 0; // Normal /panel/l2tp SSR may touch the panel session; probe may not.
    assertCensus(await f.probe({}, censusPath(other)), null, other);
    for (const [object, field, replacement] of [[f, 'revoked', true], [f, 'windowBusy', true], [f, 'accountsPending', true],
        [f.node, 'cascadeRole', 'portal'], [f.node, 'active', false], [f.state, 'status', 'removing'],
        [f.state, 'pppDriftQueueFence', 1], [f.state, 'operationId', 'pending'], [f.state, 'rebuildMachineId', 'e'.repeat(32)]]) {
        const original = object[field];
        object[field] = replacement;
        assertCensus(await f.probe(), null);
        object[field] = original;
        assert.deepEqual(f.actions, []);
    }
    assert.deepEqual(f.writes, []);
});

test('mounted L2TP list enrollment proves its current synced CHAP roster without exposing it', async t => {
    const f = await mount(t);
    f.listMode = true;
    f.reply = { activeSessions: 2, activeIpsec: 3, census: digest };
    assertCensus(await f.probe(), 2);
    assert.deepEqual(f.actions, ['connect', 'attest', 'session-count', 'disconnect']);
    f.duringCensus = () => { f.generation = 'successor'; };
    assertCensus(await f.probe(), null);
    f.duringCensus = () => { f.users[0].desiredRevision = 2; };
    assertCensus(await f.probe(), null);
    f.actions.length = 0;
    assertCensus(await f.probe(), null);
    assert.deepEqual(f.actions, [], 'unproved CHAP preimage stays unknown without old-block fallback');
    assert.deepEqual(f.writes, []);
});

test('mounted L2TP census drops a held positive sample on session, grant, window or inventory drift', async t => {
    const f = await mount(t);
    f.reply = { activeSessions: 4, activeIpsec: 5, census: digest };
    for (const [stage, drift, restore, actions] of [
        ['duringAttest', () => { f.revoked = true; }, () => { f.revoked = false; }, ['connect', 'attest', 'disconnect']],
        ['duringAttest', () => { f.adminRevoked = true; }, () => { f.adminRevoked = false; }, ['connect', 'attest', 'disconnect']],
        ['duringAttest', f.rotateCsrf, f.restoreCsrf, ['connect', 'attest', 'disconnect']],
        ['duringCensus', () => { f.windowBusy = true; }, () => { f.windowBusy = false; }, ['connect', 'attest', 'session-count', 'disconnect']],
        ['duringCensus', () => { f.state.backupId = 'e'.repeat(32); }, () => { f.state.backupId = backupId; }, ['connect', 'attest', 'session-count', 'disconnect']],
        ['duringCensus', () => { f.adminRevoked = true; }, () => { f.adminRevoked = false; }, ['connect', 'attest', 'session-count', 'disconnect']],
        ['duringCensus', () => { f.onboarded = false; }, () => { f.onboarded = true; }, ['connect', 'attest', 'session-count', 'disconnect']],
        ['duringCensus', f.expire, () => {}, ['connect', 'attest', 'session-count', 'disconnect']],
    ]) {
        f.actions.length = 0;
        f[stage] = drift;
        assertCensus(await f.probe(), null);
        assert.deepEqual(f.actions, actions);
        f[stage] = undefined;
        restore();
    }
    f.actions.length = 0;
    assert.equal((await f.probe()).status, 403);
    assert.deepEqual(f.actions, []);
    assert.deepEqual(f.writes, []);
});

test('mounted L2TP census allows one in-flight probe per session and stops a closed response', { timeout: 3000 }, async t => {
    const f = await mount(t);
    const entered = deferred();
    const release = deferred();
    const disconnected = deferred();
    const canceled = new AbortController();
    f.duringAttest = async () => { entered.resolve(); await release.promise; };
    f.onDisconnect = disconnected.resolve;
    const probe = f.probe({ signal: canceled.signal });
    try {
        await entered.promise;
        assertCensus(await f.probe(), null);
        assert.deepEqual(f.actions, ['connect', 'attest']);
        const rejected = assert.rejects(probe, { name: 'AbortError' });
        canceled.abort();
        await rejected;
        // The reader must disconnect before the blocked transport yields.
        await disconnected.promise;
        assert.deepEqual(f.actions, ['connect', 'attest', 'disconnect']);
    } finally { release.resolve(); }
    assert.deepEqual(f.writes, []);
});

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}
