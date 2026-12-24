'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const { mkdtemp, readFile, readlink, rm } = require('node:fs/promises');
const http = require('node:http');
const { createRequire } = require('node:module');
const net = require('node:net');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');

const root = resolve(__dirname, '../../../../..');
const names = Object.freeze({ grants: 'c3_rebuild_l2tp_relay_grants', audit: 'c3_rebuild_l2tp_relay_grant_audit',
    states: 'relayl2tpstates', users: 'l2tpusers', locks: 'c3_rebuild_locks', directory: 'c3_rebuild_relay_accounts',
    consents: 'rebuild_l2tp_cleanup_consents_v1' });
const nodeId = 'a'.repeat(24), machineId = 'b'.repeat(32), host = '192.0.2.4';
const actor = 'fixture-admin', loginPassword = 'private-fixture-admin-only', sshPassword = 'private-fixture-ssh-only';
const keyType = 'ssh-ed25519';
const hostKey = text => Buffer.concat([Buffer.from([0, 0, 0, keyType.length]), Buffer.from(keyType), Buffer.from(text)]);
const initialKey = hostKey('synthetic wire key A');
const hash = value => createHash('sha256').update(value).digest('hex');
const binding = Object.freeze({ nodeId, host, port: 22, username: 'root', machineId, sshHostKeySha256: hash(initialKey) });
const majority = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 3000 };
const write = { writeConcern: { w: 'majority' }, timeoutMS: 3000 };
const observationHeader = 'x-rebuild-l2tp-observation';
const overview = '/panel/l2tp';
const base = `/panel/rebuild/relays/${nodeId}/l2tp`;
const install = `${base}/install`;

async function listen(server) {
    await once(server.listen(0, '127.0.0.1'), 'listening');
    return server.address().port;
}
const close = server => new Promise((done, reject) => server.close(error => error ? reject(error) : done()));
async function privatePort() {
    const reservation = net.createServer();
    const port = await listen(reservation);
    await close(reservation);
    return port;
}

function launch(t, binary, args, env = {}) {
    const process = spawn(binary, args, { env, stdio: ['ignore', 'ignore', 'inherit'] });
    const exit = once(process, 'exit');
    exit.catch(() => {});
    t.after(async () => {
        if (process.exitCode === null && process.signalCode === null) process.kill('SIGTERM');
        const stop = setTimeout(() => process.kill('SIGKILL'), 5000);
        try { assert.deepEqual(await exit, [0, null], `${binary} did not stop cleanly`); }
        finally { clearTimeout(stop); }
    });
    return process;
}

async function ready(child, attempt) {
    const until = Date.now() + 12_000;
    let failure;
    while (child.exitCode === null && child.signalCode === null && Date.now() < until) {
        try { return await attempt(); } catch (error) { failure = error; await sleep(80); }
    }
    throw new Error(`Private fixture ${child.spawnfile} failed readiness (exit=${child.exitCode}, signal=${child.signalCode}): ${failure?.message}`);
}

async function readyPort(child, port) {
    return ready(child, async () => {
        const socket = net.createConnection({ host: '127.0.0.1', port, timeout: 500 });
        socket.on('timeout', () => socket.destroy(Error('fixture listen timeout')));
        try { await once(socket, 'connect'); }
        finally { socket.destroy(); }
    });
}

async function guard() {
    assert.equal(process.env.TMPDIR, '/mnt/proof/tmp');
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    assert.ok(networkInterfaces().lo.some(row => row.address === '127.0.0.1' && row.internal));
    for (const ns of ['net', 'pid', 'mnt']) {
        const parent = process.env[`C3_L2TP_MONGO_PARENT_${ns.toUpperCase()}`];
        assert.match(parent, new RegExp(`^${ns}:\\[\\d+\\]$`));
        assert.notEqual(await readlink(`/proc/self/ns/${ns}`), parent);
    }
    assert.equal(process.env.MONGO_URI, 'mongodb://127.0.0.1:1/forbidden');
    assert.equal(process.env.NODE_ENV, 'production');
    for (const name of ['C3_REBUILD_L2TP_RELAYS_JSON', 'C3_REBUILD_L2TP_RELAY_ID',
        'C3_REBUILD_L2TP_RELAY_MACHINE_ID', 'C3_REBUILD_L2TP_SSH_SHA256']) assert.equal(process.env[name], undefined);
    return mkdtemp(join(process.env.TMPDIR, 'l2tp-'));
}

async function infrastructure(t) {
    const dir = await guard();
    const mongoose = require('mongoose');
    const Redis = require('ioredis');
    const { MongoClient, BSON } = mongoose.mongo;
    const port = await privatePort();
    // Separate teardown hook: disconnect/stop before removing the data root.
    const children = [];
    const child = { after: fn => children.push(fn) };
    const resources = [];
    t.after(async () => {
        const errors = [];
        for (const dispose of [...resources.reverse(), ...children.reverse()]) {
            try { await dispose(); } catch (error) { errors.push(error); }
        }
        try { await rm(dir, { recursive: true }); } catch (error) { errors.push(error); }
        assert.deepEqual(errors, [], 'fixture teardown');
    });
    const mongod = launch(child, '/mnt/proof/mongod', ['--dbpath', dir, '--bind_ip', '127.0.0.1', '--port', String(port),
        '--nounixsocket', '--replSet', 'oneWindowFixture', '--wiredTigerCacheSizeGB', '0.25', '--oplogSize', '32',
        '--setParameter', 'enableTestCommands=1', '--logpath', join(dir, 'mongo.log')]);
    const endpoint = `mongodb://127.0.0.1:${port}`;
    const bootstrap = new MongoClient(`${endpoint}/?directConnection=true`, { serverSelectionTimeoutMS: 500 });
    resources.push(() => bootstrap.close());
    await readyPort(mongod, port);
    await bootstrap.connect();
    await bootstrap.db('admin').command({ replSetInitiate: { _id: 'oneWindowFixture', members: [{ _id: 0, host: `127.0.0.1:${port}` }] } });
    await ready(mongod, async () => assert.equal((await bootstrap.db('admin').command({ hello: 1 })).isWritablePrimary, true));
    const topology = `${endpoint}/?replicaSet=oneWindowFixture`;
    const observer = new MongoClient(topology, { serverSelectionTimeoutMS: 1000, retryWrites: false, appName: 'l2tp-proof-observer' });
    resources.push(() => observer.close());
    const admin = observer.db('admin');
    await observer.connect();
    const hello = await admin.command({ hello: 1 });
    assert.equal(hello.isWritablePrimary, true);
    assert.equal(hello.setName, 'oneWindowFixture');
    assert.deepEqual(hello.hosts, [`127.0.0.1:${port}`]);
    const { version } = await admin.command({ buildInfo: 1 });
    assert.match(version, /^7\./);
    mongoose.set('bufferCommands', false);
    mongoose.set('autoCreate', false);
    mongoose.set('autoIndex', false);
    const dbName = `one_window_${randomUUID().replaceAll('-', '')}`;
    await mongoose.connect(topology, { dbName, serverSelectionTimeoutMS: 2000, monitorCommands: true, appName: 'l2tp-proof-panel' });
    resources.push(() => mongoose.disconnect());
    const db = observer.db(dbName);
    const panelClient = mongoose.connection.getClient();
    const commands = [];
    const pendingCommands = new Map();
    panelClient.on('commandStarted', ({ commandName: name, databaseName, command, requestId }) => {
        if (databaseName !== dbName && !['commitTransaction', 'abortTransaction'].includes(name)) return;
        const entry = { name, coll: command[name], txn: command.autocommit === false
            ? BSON.EJSON.stringify([command.lsid, command.txnNumber]) : undefined,
        w: command.writeConcern?.w, rc: command.readConcern?.level, start: command.startTransaction === true };
        commands.push(entry);
        pendingCommands.set(requestId, entry);
    });
    panelClient.on('commandSucceeded', ({ requestId, reply }) => {
        const entry = pendingCommands.get(requestId);
        if (entry) entry.reply = reply.writeConcernError ? 'write-concern-error' : 'ok';
        pendingCommands.delete(requestId);
    });
    panelClient.on('commandFailed', ({ requestId }) => {
        const entry = pendingCommands.get(requestId);
        if (entry) entry.reply = 'failed';
        pendingCommands.delete(requestId);
    });
    // Redis really holds panel session cookies; no req.session or CSRF bypass.
    const redisPort = await privatePort();
    const redisChild = launch(child, '/mnt/proof/redis-server', ['--bind', '127.0.0.1', '--port', String(redisPort),
        '--save', '', '--appendonly', 'no', '--dir', dir, '--logfile', join(dir, 'redis.log')],
    { LD_LIBRARY_PATH: '/mnt/proof/redis-lib' });
    const redis = new Redis({ host: '127.0.0.1', port: redisPort, lazyConnect: true, connectTimeout: 500,
        enableOfflineQueue: false, retryStrategy: () => null });
    redis.on('error', () => {});
    resources.push(() => redis.disconnect());
    await readyPort(redisChild, redisPort);
    await redis.connect();
    assert.equal(await redis.ping(), 'PONG');
    t.diagnostic(`isolation=private-net,pid,mnt interfaces=lo mongodb=${version} replica=oneWindowFixture redis=PONG`);
    const panel = require('../../index');
    resources.push(() => require('../../../../services/sshPoolService').closeAll());
    const Admin = require('../../../../models/adminModel');
    await Admin.createAdmin(actor, loginPassword);
    await db.collection('settings').insertOne({ _id: 'settings', deployment: { completed: true } }, write);
    const { ObjectId } = mongoose.Types;
    const relay = { _id: new ObjectId(nodeId), name: 'Fixture relay', ip: host, type: 'xray', active: true,
        cascadeRole: 'relay', port: 21443, xray: { apiPort: 61001, security: 'none' }, ssh: { port: 22, username: 'root',
            password: require('../../../../services/cryptoService').encrypt(sshPassword) } };
    const bridge = { _id: new ObjectId('c'.repeat(24)), name: 'Fixture bridge', ip: '192.0.2.6', type: 'xray', active: true, cascadeRole: 'bridge' };
    const link = { _id: new ObjectId('d'.repeat(24)), portalNode: relay._id, bridgeNode: bridge._id, active: true, status: 'deployed',
        mode: 'forward', tunnelProtocol: 'vmess', tunnelPort: 20443, tunnelUuid: '7b159424-f38c-4869-bbf8-cb426fa00354' };
    const { composeRebuildProfiles } = require('../../../../modules/relay-l2tp/services/rebuildTopologyComposer');
    const profiles = composeRebuildProfiles({ nodes: [relay, bridge], links: [link], dialerVersions: new Map([[String(bridge._id), '26.3.27']]) });
    const main = JSON.stringify(profiles.find(profile => profile.nodeId === nodeId && profile.profile === 'main').config);
    Object.assign(link, { rebuildApplyEpoch: 'e'.repeat(32), rebuildAppliedMainSha256: hash(main),
        rebuildApplied: require('../../../../services/rebuildAppliedLink').appliedLink(link) });
    await db.collection('hynodes').insertMany([relay, bridge], write);
    await db.collection('cascadelinks').insertOne(link, write);
    return { mongoose, db, panel, redis, admin, main, commands, panelClient };
}

function ssh(t, { main, rows }) {
    // Only SSH peers are modeled. NodeSSH still selects/pins the endpoint and
    // submits the framed wire under the stock machine, topology and DB fences.
    const { Client } = require('ssh2');
    const { unframeDirectStdin } = require('../../../../services/tests/helpers/unframeDirectStdin');
    const remote = { key: initialKey, contacts: [], frames: [], effects: [] };
    const probeSockets = new Set(), peers = new WeakMap(), live = new Set(), faults = [];
    const connect = net.Socket.prototype.connect;
    t.mock.method(net.Socket.prototype, 'connect', function (options, ...args) {
        if (options?.host === host) {
            assert.equal(options.port, 22);
            probeSockets.add(this);
            return this;
        }
        // Only the private Mongo, Redis and HTTP clients may open IP sockets.
        let address = options;
        while (Array.isArray(address)) [address] = address;
        assert.equal(address?.host ?? address?.hostname, '127.0.0.1', 'unexpected socket target');
        return connect.call(this, options, ...args);
    });
    t.mock.method(Client.prototype, 'connect', function (options) {
        assert.equal(options.host, host); assert.equal(options.port, 22); assert.equal(options.username, 'root');
        const probe = !!options.sock;
        remote.contacts.push(probe ? 'probe-peer' : 'direct-peer');
        peers.set(this, { probe, attest: false });
        if (probe) {
            assert.ok(probeSockets.has(options.sock));
            assert.ok(!Object.hasOwn(options, 'password') && !Object.hasOwn(options, 'privateKey'));
            if (!options.hostVerifier(remote.key)) { assert.equal(options.authHandler(), false); return this; }
            this.emit('handshake');
            assert.equal(options.authHandler()?.password, sshPassword);
        } else {
            assert.equal(options.password, sshPassword);
            if (!options.hostVerifier(remote.key)) { queueMicrotask(() => this.emit('error', Error('fixture SSH pin mismatch'))); return this; }
            live.add(this);
        }
        queueMicrotask(() => this.emit('ready'));
        return this;
    });
    t.mock.method(Client.prototype, 'end', function () { live.delete(this); });
    t.mock.method(Client.prototype, 'exec', function (command, opened) {
        const peer = peers.get(this);
        const channel = new EventEmitter();
        const chunks = [];
        channel.stderr = new EventEmitter();
        channel.destroy = channel.stderr.destroy = () => {};
        channel.write = chunk => { chunks.push(Buffer.from(chunk)); return true; };
        const finish = (reply, status = 0, stderr = '') => {
            channel.emit('data', Buffer.from(reply));
            if (stderr) channel.stderr.emit('data', Buffer.from(stderr));
            channel.stderr.emit('end');
            channel.emit('close', status);
        };
        const ok = (body, stderr = '') => finish(`${JSON.stringify(body)}\n`, 0, stderr);
        if (command === '/usr/bin/head -c 34 /etc/machine-id') {
            const attest = () => queueMicrotask(() => {
                remote.contacts.push(peer.probe ? 'admission-machine' : 'direct-machine');
                peer.attest = true;
                finish(`${machineId}\n`);
            });
            channel.end = attest;
            opened(null, channel);
            if (!peer.probe) attest();
            return;
        }
        channel.end = done => {
            done();
            void (async () => {
                assert.ok(!peer.probe && peer.attest, 'DIRECT must use its same attested peer');
                peer.attest = false;
                const req = JSON.parse(unframeDirectStdin(command, Buffer.concat(chunks)));
                assert.equal(req.machineId, machineId);
                assert.ok(!command.includes(sshPassword));
                const [lock] = await rows('locks');
                assert.equal(lock?._id, 'apply');
                assert.equal(lock.allowStaleUnlock, false);
                remote.frames.push(req.action);
                const readiness = { machineId, ppp: true, masked: false, unitsLoaded: true };
                switch (req.action) {
                case 'prove-applied-main':
                    assert.equal(req.appliedMain, hash(main));
                    return ok({ applied: true });
                case 'preflight':
                    assert.equal(req.foreignCleanup, undefined, 'this fixture never admits destructive cleanup');
                    return remote.foreign ? finish('', 70, `DIRECT_L2TP_FOREIGN_CONFIG OPTIONS_PRESENT ${'e'.repeat(64)} OPTIONS_PRESENT\n`)
                        : ok({ ...readiness, pppPreparation: true });
                case 'prepare':
                    return ok({ ...readiness, main, mainSha256: hash(main), bridge: null, bridgeSha256: null, baseline: 'd'.repeat(64) });
                case 'check':
                    assert.deepEqual(await rows('states'), []);
                    assert.deepEqual(await rows('users'), []);
                    remote.planHash = hash(JSON.stringify({ ...req, action: 'install' }));
                    break;
                case 'install': {
                    const { progress, ...plan } = req;
                    assert.equal(progress, true);
                    assert.equal(hash(JSON.stringify(plan)), remote.planHash);
                    const [state] = await rows('states');
                    const [user] = await rows('users');
                    assert.deepEqual([state.status, state.backupId, user.login, user.syncStatus],
                        ['installing', req.backupId, 'relay-bootstrap', 'pending']);
                    assert.equal(lock.installRecovery.backupId, req.backupId);
                    assert.deepEqual(remote.effects, []);
                    remote.effects.push('install');
                    remote.backupId = req.backupId;
                    if (remote.loseSshInstall) return this.emit('close');
                    return ok({ ok: true, backupId: req.backupId }, 'DIRECT_PROGRESS restart\n');
                }
                case 'verify':
                    assert.equal(req.backupId, remote.backupId);
                    assert.equal((await rows('states'))[0]?.status, 'installing');
                    await remote.beforeVerifyReply?.();
                    break;
                default: assert.fail(`Unexpected remote action: ${req.action}`);
                }
                return ok({ ok: true, backupId: req.backupId });
            })().catch(error => { faults.push(error); channel.emit('error', error); });
        };
        opened(null, channel);
    });
    t.after(() => {
        assert.deepEqual(faults, [], 'all remote frames fulfilled their fixture assertions');
        assert.equal(live.size, 0, 'all DIRECT clients closed');
        assert.ok([...probeSockets].every(socket => socket.destroyed), 'all discovery sockets closed');
    });
    return remote;
}

async function mounted(t, env, { cascade = false, cascadeService } = {}) {
    const { db, panel, redis } = env;
    for (const coll of Object.values(names)) await db.collection(coll).deleteMany({}, write);
    panel.l2tpRateLimiter.resetKey('127.0.0.1');
    const rows = (name, filter = {}) => db.collection(names[name]).find(filter, { ...majority, sort: { _id: 1 } }).toArray();
    const remote = ssh(t, { main: env.main, rows });
    const express = require('express');
    const session = require('express-session');
    const RedisStore = require('connect-redis').default;
    const app = express();
    const seen = [], dropped = new Set();
    let lose = null;
    app.use((req, res, next) => {
        const item = { method: req.method, path: req.url };
        seen.push(item);
        // Lose only delivery, after the actual handler chose and serialized
        // its response. Send headers and a visibly incomplete JSON body.
        if (req.method === 'POST' && req.url === lose) {
            lose = null;
            const end = res.end, write = res.write;
            let flushed;
            // Install this before express-session: its normal async Redis
            // touch may use write() for the prefix and end() for the last byte.
            function prefix(body, encoding) {
                if (!flushed) {
                    const bytes = Buffer.from(body, encoding);
                    assert.ok(bytes.length > 1);
                    flushed = new Promise(done => write.call(res, bytes.subarray(0, 1), done));
                }
                return true;
            }
            res.write = function (body, encoding, callback) {
                if (res.statusCode !== 200) return write.call(this, body, encoding, callback);
                return prefix(body, encoding);
            };
            res.end = function (body, encoding, callback) {
                if (res.statusCode !== 200) return end.call(this, body, encoding, callback);
                if (!flushed) prefix(body, encoding);
                dropped.add(item.path);
                void flushed.then(() => this.socket?.destroy());
                return this;
            };
        }
        next();
    });
    app.set('views', join(root, 'views'));
    app.set('view engine', 'ejs');
    app.use(require('../../rebuildL2tp').rebuildL2tpIngress);
    app.use(express.json());
    app.use(express.urlencoded({ extended: true }));
    app.use(session({ store: new RedisStore({ client: redis, prefix: 'sess:' }), secret: process.env.SESSION_SECRET,
        resave: false, saveUninitialized: false, cookie: require('../../../../utils/sessionCookie').buildSessionCookieOptions() }));
    app.use(require('../../../../middleware/i18n').i18nMiddleware);
    // Mount the exact production sanitizer without starting unrelated ingress,
    // scheduled jobs or background workers from the application entrypoint.
    const entry = join(root, 'index.js');
    const source = await readFile(entry, 'utf8');
    const pre = '// Sanitize error details from 500 responses in production\n';
    const afterSanitizer = "\napp.set('view engine', 'ejs');";
    assert.equal(source.split(pre).length, 2);
    const after = source.split(pre)[1];
    assert.ok(after.startsWith('app.use(') && after.includes(afterSanitizer));
    new Function('app', 'require', after.slice(0, after.indexOf(afterSanitizer)))(app, createRequire(entry));
    app.use('/panel', panel.createPanelRouter());
    if (cascade) app.use('/api/cascade', require('../../../../middleware/auth'),
        require('../../../cascadeRebuild').routerForRebuild({ service: cascadeService }));
    const server = http.createServer(app);
    const port = await listen(server);
    t.after(() => close(server));

    function send(path, { method = 'GET', value, csrf, cookie, headers = {} } = {}) {
        return new Promise((resolve, reject) => {
            const bytes = value === undefined ? null : Buffer.from(typeof value === 'string' ? value : JSON.stringify(value));
            const req = http.request({ host: '127.0.0.1', port, path, method, agent: false, headers: {
                host: 'panel.fixture.invalid', ...(method === 'POST' && { origin: 'http://panel.fixture.invalid' }),
                ...(cookie && { cookie }), ...(csrf && { 'x-csrf-token': csrf }),
                ...(bytes && { 'content-type': 'application/json', 'content-length': bytes.length }), ...headers,
            } }, res => {
                const chunks = [];
                res.on('data', chunk => chunks.push(chunk));
                const result = () => resolve({ status: res.statusCode, headers: res.headers,
                    complete: res.complete, body: Buffer.concat(chunks).toString('utf8') });
                res.on('end', result).on('aborted', result).on('error', reject);
            });
            req.setTimeout(10_000, () => req.destroy(Error('fixture HTTP deadline')));
            req.on('error', reject);
            req.end(bytes);
        });
    }
    function json(reply, status) {
        assert.equal(reply.complete, true);
        const parsed = JSON.parse(reply.body);
        assert.equal(reply.status, status, `mounted response: ${parsed?.error?.code ?? parsed?.code ?? reply.status}`);
        assert.ok(!reply.body.includes(sshPassword) && !reply.body.includes(loginPassword));
        return parsed;
    }
    async function login() {
        const reply = await send('/panel/login', { method: 'POST', value: { username: actor, password: loginPassword } });
        assert.equal(reply.status, 302); assert.equal(reply.headers.location, '/panel');
        const cookie = reply.headers['set-cookie'][0].split(';', 1)[0];
        const page = await send(overview, { cookie });
        assert.equal(page.status, 200);
        const csrf = page.body.match(/id="rebuild-l2tp" data-csrf="([A-Za-z0-9_-]+)"/)?.[1];
        assert.ok(csrf, 'stock overview delivered the authenticated CSRF token');
        return { cookie, csrf };
    }
    env.sessions ??= [await login(), await login()];
    const [owner, peer] = env.sessions;
    assert.notEqual(owner.cookie, peer.cookie);
    const post = (path, value = {}, options = {}) => send(path, { method: 'POST', ...owner, value, ...options });
    const admission = (action, value, options) => post(`${base}/admission/${action}`, value, options);
    const freshChallenge = async () => {
        const { challenge } = json(await admission('probe'), 200);
        return json(await admission('verify', { challenge }), 200).challenge;
    };
    const confirm = async (options = {}) => {
        const challenge = await freshChallenge();
        return admission('confirm', { challenge }, { headers: { 'x-rebuild-l2tp-install-continuation': '1' }, ...options });
    };
    const ticket = async () => {
        const { continuationTicket, ...receipt } = json(await confirm(), 200);
        assert.deepEqual(receipt, binding);
        assert.match(continuationTicket, /^[a-f0-9]{64}$/);
        return continuationTicket;
    };
    const postCount = () => seen.filter(row => row.method === 'POST').length;
    const status = (nonce, sessionOwner = owner) => send(overview, { ...sessionOwner,
        headers: { [observationHeader]: nonce, 'sec-fetch-site': 'same-origin' } });
    const dropNext = path => { assert.equal(lose, null); lose = path; };
    return { ...env, rows, remote, seen, dropped, send, json, owner, peer, post, admission, freshChallenge, confirm, ticket, postCount, status, dropNext };
}

module.exports = { infrastructure, mounted, names, nodeId, machineId, binding, hostKey, base, install, overview, observationHeader, majority, write };
