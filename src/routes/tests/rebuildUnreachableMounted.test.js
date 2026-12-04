'use strict';

// Opt-in native fixture: the runner starts disposable Mongo in a separate
// loopback-only network namespace. No fixture URI or remote address is accepted.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readlinkSync, mkdtempSync, rmSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const { generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const { request } = require('node:http');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const express = require('express');
const mongoose = require('mongoose');
const { ObjectId } = mongoose.mongo;

const port = process.env.C3_UNREACHABLE_FIXTURE_PORT;
const parent = process.env.C3_UNREACHABLE_PARENT_NETNS;
const flag = 'C3_REBUILD_REMOVE_UNREACHABLE';
const id = char => new ObjectId(char.repeat(24));
const portal = id('1'), bridge = id('2'), link = id('3');
const token = 'x'.repeat(43), authority = 'panel.fixture';
const post = (socketPath, action, body, options = {}) => new Promise((resolve, reject) => {
    const bytes = JSON.stringify(body);
    const req = request({ socketPath, agent: false, method: 'POST',
        path: `/api/cascade/rebuild/links/${link}/remove-unreachable/${action}`,
        headers: { host: authority, origin: `http://${authority}`, 'x-csrf-token': token,
            'content-type': 'application/json', 'content-length': Buffer.byteLength(bytes), ...options } }, res => {
        const chunks = [];
        res.on('error', reject);
        res.on('data', value => chunks.push(value));
        res.on('end', () => {
            const text = Buffer.concat(chunks).toString();
            resolve({ status: res.statusCode, cache: res.headers['cache-control'], body: text.startsWith('{') ? JSON.parse(text) : text });
        });
    });
    req.on('error', reject);
    req.end(bytes);
});

test('mounted Preview/Confirm uses the real Mongo intent, audit, CAS and owner handback', { skip: !port, timeout: 25_000 }, async () => {
    assert.equal(port, '27349');
    assert.match(parent, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parent);
    const ip = (...args) => JSON.parse(execFileSync('/usr/sbin/ip', ['-j', ...args], { timeout: 1000 }));
    assert.deepEqual(ip('link', 'show').map(row => row.ifname), ['lo']);
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);
    process.env.C3_REBUILD_ENABLED = 'true';
    process.env.PANEL_DOMAIN = authority;
    process.env.ACME_EMAIL = 'fixture@example.invalid';
    process.env.ENCRYPTION_KEY = 'offline-fixture-key-not-a-credential';
    process.env.SESSION_SECRET = 'offline-fixture-session-secret';
    delete process.env[flag];
    const { routerForRebuild } = require('../cascadeRebuild');
    const { createRebuildService } = require('../../services/rebuildService');
    const requireAuth = require('../../middleware/auth');
    require('../../services/sshPoolService').cleanupTimer.unref();
    const Link = require('../../models/cascadeLinkModel');
    const Node = require('../../models/hyNodeModel');
    const dbName = 'unreachable_mounted_fixture';
    await mongoose.connect(`mongodb://127.0.0.1:${port}/${dbName}?directConnection=true`, {
        autoCreate: false, autoIndex: false, monitorCommands: true, serverSelectionTimeoutMS: 1000,
    });
    const client = mongoose.connection.getClient();
    const db = mongoose.connection.db;
    const links = db.collection(Link.collection.name), nodes = db.collection(Node.collection.name);
    const locks = db.collection('c3_rebuild_locks'), audits = db.collection('c3_rebuild_unreachable_removal_audit');
    // Avoid driver retry or a timeout falsely appearing to be a positive.
    const events = { commit: 0, audit: 0, delete: 0, phases: [] };
    client.on('commandStarted', ({ commandName, command }) => {
        if (commandName === 'commitTransaction') events.commit++;
        if (commandName === 'delete' && command.delete === links.collectionName) events.delete++;
        if (commandName === 'insert' && command.insert === audits.collectionName) events.audit++;
        if (commandName === 'update' && command.update === locks.collectionName) {
            for (const update of command.updates) {
                const phase = update.u?.$set?.removeUnreachable?.phase;
                if (phase) events.phases.push(phase);
            }
        }
    });
    const dir = mkdtempSync(join(tmpdir(), 'http-'));
    const socket = join(dir, 'p.sock');
    assert.ok(Buffer.byteLength(socket) < 104);
    const app = express();
    app.use(express.json());
    // Only the signed session's data source is modeled. Run the actual auth,
    // CSRF, router, service, transport classification, scanner and Mongo.
    app.use((req, _res, next) => {
        req.sessionID = req.headers['x-fixture-session'] || 'fixture-1';
        req.session = { authenticated: true, adminUsername: 'fixture-admin', panelCsrfToken: token };
        if (req.headers['x-fixture-api-key']) req.apiKey = { scopes: ['nodes:write'] };
        next();
    });
    let invalidations = 0;
    const service = createRebuildService({ cache: { async invalidateAllSubscriptions() { invalidations++; } } });
    app.use('/api/cascade', requireAuth, routerForRebuild({ service }));
    const server = app.listen(socket);
    try {
        await once(server, 'listening');
        // TEST-NET addresses have no route in this namespace. The real socket
        // generates typed ENETUNREACH; no external network can be reached.
        await nodes.insertMany([{ _id: portal, name: 'fixture-P', type: 'xray', cascadeRole: 'portal', active: true, ip: '192.0.2.1' },
            { _id: bridge, name: 'fixture-B', type: 'xray', cascadeRole: 'bridge', active: true, ip: '192.0.2.2' }]);
        const row = { _id: link, portalNode: portal, bridgeNode: bridge, name: 'fixture', mode: 'forward', active: true };
        await links.insertOne(row);
        try { await db.createCollection(audits.collectionName); } catch (err) { if (err.code !== 48) throw err; }
        const blocked = await post(socket, 'preview', {});
        assert.equal(blocked.status, 409);
        assert.equal(blocked.body.error.code, 'REBUILD_UNREACHABLE_DISABLED');
        process.env[flag] = '1';
        assert.equal((await post(socket, 'preview', {}, { 'x-csrf-token': 'bad' })).status, 403);
        assert.equal((await post(socket, 'preview', {}, { origin: 'http://other.fixture' })).status, 403);
        assert.equal((await post(socket, 'preview', {}, { 'x-fixture-api-key': '1' })).status, 403);
        assert.equal((await post(socket, 'preview', { panelOnly: true })).status, 400);

        // Real credential-free SSH classification, but no host execution:
        // the live relay's MAIN path lacks a safe native writer.
        const { Server } = require('ssh2');
        const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        let connections = 0, auth = 0;
        const ssh = new Server({ hostKeys: [privateKey.export({ format: 'pem', type: 'pkcs1' })] }, connection => {
            connections++;
            connection.on('error', () => {});
            connection.on('authentication', ctx => { auth++; ctx.reject(); });
        });
        ssh.listen(0, '127.0.0.1');
        const restoredIp = '192.0.2.243';
        let addressAdded = false;
        try {
            await once(ssh, 'listening');
            await nodes.updateOne({ _id: portal }, { $set: { ip: '127.0.0.1', ssh: { port: ssh.address().port }, cascadeRole: 'relay' } });
            const main = await post(socket, 'preview', {});
            assert.equal(main.status, 409);
            assert.equal(main.body.error.code, 'REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED');
            assert.equal(main.body.token, undefined);
            assert.equal(connections, 1);
            assert.equal(auth, 0);
            assert.equal(await links.countDocuments(), 1);
            assert.equal(await locks.countDocuments(), 0);
            await nodes.updateOne({ _id: portal }, { $set: { ip: '192.0.2.1', cascadeRole: 'portal' }, $unset: { ssh: '' } });
            await nodes.updateOne({ _id: bridge }, { $set: { ip: '127.0.0.1', ssh: { port: ssh.address().port } } });
            const reachableBridge = await post(socket, 'preview', {});
            assert.equal(reachableBridge.status, 409);
            assert.equal(reachableBridge.body.error.code, 'REBUILD_UNREACHABLE_HOST_UNSUPPORTED');
            assert.equal(reachableBridge.body.token, undefined);
            assert.equal(connections, 2);
            assert.equal(auth, 0);
            assert.equal(await links.countDocuments(), 1);
            assert.equal(await locks.countDocuments(), 0);

            // Keep the DB snapshot and Preview token intact. Only the
            // fixture's reachability changes: a loopback address and SSH
            // listener appear after the panel-only ticket was issued.
            const sshPort = ssh.address().port;
            await nodes.updateOne({ _id: bridge }, { $set: { ip: restoredIp } });
            const stale = await post(socket, 'preview', {});
            assert.equal(stale.status, 200);
            assert.equal(stale.body.mode, 'panel-only');
            assert.match(stale.body.token, /^[a-f0-9]{64}$/);
            await new Promise(resolve => ssh.close(resolve));
            execFileSync('/usr/sbin/ip', ['addr', 'add', `${restoredIp}/32`, 'dev', 'lo'], { timeout: 1000 });
            addressAdded = true;
            ssh.listen(sshPort, restoredIp);
            await once(ssh, 'listening');
            const refused = await post(socket, 'confirm', { token: stale.body.token, panelOnly: true });
            assert.equal(refused.status, 409);
            assert.equal(refused.body.error.code, 'REBUILD_PREVIEW_CHANGED');
            assert.equal(connections, 3);
            assert.equal(auth, 0);
            assert.equal(await links.countDocuments(), 1);
            assert.equal(await locks.countDocuments(), 0);
            assert.equal(await audits.countDocuments(), 0);
            assert.equal(events.commit, 0);
        } finally {
            try { await new Promise(resolve => ssh.close(resolve)); }
            finally {
                if (addressAdded) execFileSync('/usr/sbin/ip', ['addr', 'del', `${restoredIp}/32`, 'dev', 'lo'], { timeout: 1000 });
            }
            await nodes.updateOne({ _id: portal }, { $set: { ip: '192.0.2.1', cascadeRole: 'portal' }, $unset: { ssh: '' } });
            await nodes.updateOne({ _id: bridge }, { $set: { ip: '192.0.2.2' }, $unset: { ssh: '' } });
        }

        const preview = await post(socket, 'preview', {});
        assert.equal(preview.status, 200, JSON.stringify(preview.body));
        assert.equal(preview.cache, 'no-store');
        assert.equal(preview.body.mode, 'panel-only');
        assert.match(preview.body.token, /^[a-f0-9]{64}$/);
        assert.deepEqual(preview.body.skipped, [{ nodeId: String(portal), side: 'source', name: 'fixture-P' },
            { nodeId: String(bridge), side: 'target', name: 'fixture-B' }]);
        assert.deepEqual(preview.body.dependencies, []);
        assert.deepEqual(preview.body.changes, []);
        assert.equal(await locks.countDocuments(), 0);
        assert.equal(await audits.countDocuments(), 0);
        assert.equal(events.commit, 0);
        const confirm = { token: preview.body.token, panelOnly: true };
        assert.equal((await post(socket, 'confirm', confirm, { 'x-fixture-session': 'other' })).status, 409);
        assert.equal(await links.countDocuments(), 1);
        const result = await post(socket, 'confirm', confirm);
        assert.equal(result.status, 200, JSON.stringify(result.body));
        assert.deepEqual(result.body, { outcome: 'panel-only', deleted: String(link) });
        assert.equal(await links.countDocuments(), 0);
        assert.equal(await locks.countDocuments(), 0);
        assert.equal(await nodes.countDocuments(), 2);
        const [audit] = await audits.find({}).toArray();
        assert.deepEqual(audit.skipped, [String(portal), String(bridge)]);
        assert.deepEqual(audit.completed, []);
        assert.equal(audit.mode, 'panel-only');
        assert.equal(audit.operator, 'fixture-admin');
        assert.equal(audit.linkId, String(link));
        assert.equal((await post(socket, 'confirm', confirm)).status, 409);
        assert.equal((await post(socket, 'preview', {})).status, 404);
        assert.deepEqual(events, { commit: 1, audit: 1, delete: 1, phases: ['settlement-intent', 'settled'] });
        assert.equal(await audits.countDocuments(), 1);
        assert.equal(invalidations, 1);
    } finally {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true });
        await db.dropDatabase();
        await mongoose.disconnect();
    }
});
