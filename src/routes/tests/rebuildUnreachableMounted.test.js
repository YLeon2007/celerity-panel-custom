'use strict';

// Opt-in native fixture: the runner starts disposable Mongo in a separate
// loopback-only network namespace. No fixture URI or remote address is accepted.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readlinkSync, mkdtempSync, rmSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const { request } = require('node:http');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const express = require('express');
const mongoose = require('mongoose');
const { BSON, ObjectId } = mongoose.mongo;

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

test('mounted Preview/Confirm uses the real Mongo intent, audit, CAS and owner handback', { skip: !port, timeout: 25_000 }, async t => {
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
    const L2tpUser = require('../../modules/relay-l2tp/models/l2tpUserModel');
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
    const ledger = [], requests = new Map();
    let sequence = 0;
    client.on('commandStarted', ({ commandName, command, requestId }) => {
        let role;
        if (commandName === 'commitTransaction') { events.commit++; role = 'commit'; }
        if (command.autocommit === false && commandName === 'delete' && command.delete === links.collectionName) {
            events.delete++; role = 'link-delete';
        }
        if (command.autocommit === false && commandName === 'insert' && command.insert === audits.collectionName) {
            events.audit++; role = 'audit-insert';
        }
        if (commandName === 'update' && command.update === locks.collectionName) {
            role = 'lock-update';
            for (const update of command.updates) {
                const phase = update.u?.$set?.removeUnreachable?.phase;
                if (phase) events.phases.push(phase);
            }
        }
        if (commandName === 'insert' && command.insert === locks.collectionName) role = 'lock-insert';
        if (commandName === 'delete' && command.delete === locks.collectionName) role = 'lock-delete';
        if (role) {
            const entry = { role, started: ++sequence, command: BSON.deserialize(BSON.serialize(command)),
                lsid: command.lsid && BSON.EJSON.stringify(command.lsid), txnNumber: command.txnNumber?.toString() };
            ledger.push(entry);
            requests.set(requestId, entry);
        }
    });
    client.on('commandSucceeded', ({ requestId, reply }) => {
        const entry = requests.get(requestId);
        if (entry) {
            entry.acknowledged = ++sequence;
            entry.reply = { ok: reply.ok, n: reply.n, nModified: reply.nModified, writeConcernError: reply.writeConcernError,
                writeErrors: reply.writeErrors, errorLabels: reply.errorLabels };
        }
    });
    const exact = value => ({ _id: 'apply', token: value.token, $expr: { $eq: ['$$ROOT', { $literal: value }] } });
    const collation = { locale: 'simple' };
    const uuidV4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
    async function assertPanelProof(start, audit) {
        const effects = ledger.slice(start);
        assert.deepEqual(effects.map(entry => entry.role), ['lock-insert', 'link-delete', 'audit-insert', 'lock-update', 'commit', 'lock-delete']);
        const [acquire, remove, auditInsert, seal, commit, release] = effects;
        for (const entry of effects) {
            assert.equal(entry.reply?.ok, 1);
            assert.equal(entry.reply.writeConcernError, undefined);
            assert.equal(entry.reply.writeErrors, undefined);
            assert.equal(entry.reply.errorLabels, undefined);
            if (entry !== commit) assert.equal(entry.reply.n, 1);
        }
        assert.equal(seal.reply.nModified, 1);
        assert.ok(acquire.acknowledged < remove.started);
        assert.ok(seal.acknowledged < commit.started);
        assert.ok(commit.acknowledged < release.started);
        assert.ok(remove.lsid);
        assert.match(remove.txnNumber, /^\d+$/);
        for (const entry of [remove, auditInsert, seal, commit]) {
            assert.equal(entry.command.autocommit, false);
            assert.equal(entry.lsid, remove.lsid);
            assert.equal(entry.txnNumber, remove.txnNumber);
        }
        assert.deepEqual(commit.command.writeConcern, { w: 'majority', wtimeout: 5000 });
        for (const entry of [acquire, release]) {
            assert.equal(entry.command.autocommit, undefined);
            assert.equal(entry.txnNumber, undefined);
            assert.deepEqual(entry.command.writeConcern, { w: 'majority' });
        }
        assert.equal(acquire.command.documents.length, 1);
        const [owner] = acquire.command.documents;
        const pending = { version: 'mongo-only-v1', state: 'pending' };
        assert.deepEqual(owner, { _id: 'apply', token: owner.token, heartbeat: owner.heartbeat, allowStaleUnlock: false,
            heldOperation: { kind: 'remove-unreachable', operationId: owner.heldOperation.operationId }, mongoProof: pending });
        assert.match(owner.token, uuidV4);
        assert.match(owner.heldOperation.operationId, uuidV4);
        assert.notEqual(owner.token, owner.heldOperation.operationId);
        assert.ok(owner.heartbeat instanceof Date);
        assert.deepEqual(auditInsert.command.documents, [audit]);
        const bytes = await audits.findOne({ _id: audit._id }, { raw: true, readConcern: { level: 'majority' } });
        assert.ok(Buffer.isBuffer(bytes));
        const mongoProof = { ...pending, state: 'committed', audit: { id: audit._id, sha256: createHash('sha256').update(bytes).digest('hex') } };
        assert.equal(seal.command.updates.length, 1);
        const [update] = seal.command.updates;
        assert.deepEqual(update.q, exact(owner));
        assert.deepEqual(update.u, { $set: { mongoProof } });
        assert.deepEqual(update.collation, collation);
        assert.equal(update.multi, true);
        assert.deepEqual(release.command.deletes, [{ q: exact({ ...owner, mongoProof }), limit: 0, collation }]);
        return owner.heldOperation.operationId;
    }
    const dir = mkdtempSync(join(tmpdir(), 'http-'));
    const socket = join(dir, 'p.sock');
    assert.ok(Buffer.byteLength(socket) < 104);
    const app = express();
    app.use(express.json());
    const admin = require('../../services/tests/helpers/panelAdminFixture').panelAdminFixture('fixture-admin');
    admin.mockLookup(t);
    // Only the session and its admin authority are modeled. Run the actual auth,
    // CSRF, router, service, transport classification, scanner and Mongo.
    app.use((req, _res, next) => {
        req.sessionID = req.headers['x-fixture-session'] || 'fixture-1';
        req.session = { ...admin.session, panelCsrfToken: token };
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
        const row = { _id: link, portalNode: portal, bridgeNode: bridge, name: 'fixture', mode: 'forward', active: true, rebuildApplied: null };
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

        const expectDirectBlocker = async kind => {
            const before = await links.findOne({ _id: link }, { raw: true });
            const reply = await post(socket, 'preview', {});
            assert.equal(reply.status, 200, JSON.stringify(reply.body));
            assert.equal(reply.body.mode, 'panel-only');
            assert.deepEqual(reply.body.dependencies, [{ kind, id: String(portal) }]);
            assert.equal(reply.body.token, undefined);
            assert.deepEqual(await links.findOne({ _id: link }, { raw: true }), before);
            assert.equal(await locks.countDocuments(), 0);
            assert.equal(await audits.countDocuments(), 0);
            assert.equal(events.commit, 0);
        };
        const preSelection = await post(socket, 'preview', {});
        assert.match(preSelection.body.token, /^[a-f0-9]{64}$/);
        await nodes.updateOne({ _id: portal }, { $set: { 'xray.extraInbounds': [{ exitLinkId: link }] } });
        await expectDirectBlocker('portal-extra-inbound-exit');
        assert.equal((await post(socket, 'confirm', { token: preSelection.body.token, panelOnly: true })).status, 409);
        assert.equal(await links.countDocuments({ _id: link }), 1);
        assert.equal(await locks.countDocuments(), 0);
        assert.equal(await audits.countDocuments(), 0);
        await nodes.updateOne({ _id: portal }, { $unset: { xray: '' } });
        await links.updateOne({ _id: link }, { $unset: { rebuildApplied: '' } });
        await expectDirectBlocker('portal-extra-inbound-main-unproved');
        await links.updateOne({ _id: link }, { $set: { rebuildApplied: null } });

        // The SSH fixture supports credential-free liveness only. Neither
        // endpoint has Xray version metadata or a host writer.
        const { Server } = require('ssh2');
        const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        let connections = 0, auth = 0, sessions = 0;
        const ssh = new Server({ hostKeys: [privateKey.export({ format: 'pem', type: 'pkcs1' })] }, connection => {
            connections++;
            connection.on('error', () => {});
            connection.on('authentication', ctx => { auth++; ctx.reject(); });
            connection.on('session', accept => { sessions++; accept(); });
        });
        ssh.listen(0, '127.0.0.1');
        const restoredIp = '192.0.2.243';
        let addressAdded = false;
        try {
            await once(ssh, 'listening');
            for (const [online, offline, onlineName, offlineName, offlineIp] of [
                [portal, bridge, 'fixture-P', 'fixture-B', '192.0.2.1'],
                [bridge, portal, 'fixture-B', 'fixture-P', '192.0.2.2'],
            ]) {
                const connectsBefore = connections;
                await nodes.updateOne({ _id: online }, { $set: { ip: '127.0.0.1', ssh: { port: ssh.address().port } } });
                const single = await post(socket, 'preview', {});
                assert.equal(single.status, 200, JSON.stringify(single.body));
                assert.equal(single.cache, 'no-store');
                assert.match(single.body.token, /^[a-f0-9]{64}$/);
                assert.deepEqual(single.body, { mode: 'one-side', linkId: String(link), token: single.body.token,
                    skipped: [String(offline)], skippedEndpoints: [{ nodeId: String(offline), name: offlineName }],
                    applyNodeId: String(online), applyNodeName: onlineName, changes: [], dependencies: [] });
                assert.equal(connections, connectsBefore + 1);
                const before = await links.findOne({ _id: link }, { raw: true });
                const nodeBefore = await nodes.find({}).sort({ _id: 1 }).toArray();
                assert.equal(await locks.countDocuments(), 0);
                assert.equal((await post(socket, 'confirm', { token: single.body.token, panelOnly: true })).status, 409);
                assert.equal((await post(socket, 'confirm', { token: single.body.token, applyNodeId: String(offline) })).status, 400);
                assert.deepEqual(await links.findOne({ _id: link }, { raw: true }), before);
                const result = await post(socket, 'confirm', { token: single.body.token });
                assert.equal(result.status, 200, JSON.stringify(result.body));
                assert.deepEqual(result.body, { outcome: 'panel-only', deleted: String(link), applyNodeId: String(online) });
                assert.equal((await post(socket, 'confirm', { token: single.body.token })).status, 409);
                assert.equal(connections, connectsBefore + 2, 'only Preview and locked Confirm liveness');
                assert.equal(auth, 0);
                assert.equal(sessions, 0);
                assert.equal(await locks.countDocuments(), 0);
                assert.equal(await links.countDocuments(), 0);
                assert.deepEqual(await nodes.find({}).sort({ _id: 1 }).toArray(), nodeBefore);
                const [audit] = await audits.find({}).toArray();
                assert.equal(audit.mode, 'panel-only');
                assert.deepEqual(audit.skipped, [String(portal), String(bridge)]);
                assert.deepEqual(audit.completed, []);
                assert.equal(audit.linkId, String(link));
                assert.equal(audit.operator, 'fixture-admin');
                await audits.deleteOne({ _id: audit._id });
                await links.insertOne(row);
                await nodes.updateOne({ _id: online }, { $set: { ip: offlineIp }, $unset: { ssh: '' } });
            }

            // A b -> b6 transit leg is not removable while preserved ingress
            // depends on it. Explicit portal and disabled account exits also veto.
            const upstream = id('4'), ingress = id('5'), account = id('6');
            const accounts = db.collection(L2tpUser.collection.name);
            const sshPort = ssh.address().port;
            await nodes.updateOne({ _id: portal }, { $set: { ip: '127.0.0.1', ssh: { port: sshPort }, cascadeRole: 'relay' } });
            await nodes.insertOne({ _id: upstream, name: 'fixture-ingress', type: 'xray', cascadeRole: 'portal', active: true, ip: '192.0.2.3' });
            await links.insertOne({ _id: ingress, name: 'fixture-ingress-to-b', portalNode: upstream, bridgeNode: portal, active: true });
            const expectBlockers = async dependencies => {
                const preview = await post(socket, 'preview', {});
                assert.equal(preview.status, 200, JSON.stringify(preview.body));
                assert.equal(preview.body.mode, 'one-side');
                assert.deepEqual(preview.body.dependencies, dependencies);
                assert.equal(preview.body.token, undefined);
                assert.equal(await links.countDocuments({ _id: link }), 1);
            };
            await expectBlockers([{ kind: 'dependent-link', id: String(ingress) }]);
            const exit = { nodeId: bridge, relayGeo: false };
            await links.updateOne({ _id: ingress }, { $set: { rebuildExit: exit, rebuildAppliedExit: exit } });
            await accounts.insertOne({ _id: account, relayNode: portal, enabled: false, rebuildExit: exit });
            await expectBlockers([{ kind: 'account-desired-exit', id: String(account) },
                { kind: 'portal-applied-exit', id: String(ingress) }, { kind: 'portal-desired-exit', id: String(ingress) }]);
            await accounts.deleteOne({ _id: account });
            await links.deleteOne({ _id: ingress });
            await nodes.deleteOne({ _id: upstream });
            await nodes.updateOne({ _id: portal }, { $set: { ip: '192.0.2.1', cascadeRole: 'portal' }, $unset: { ssh: '' } });

            // Keep the DB snapshot and Preview token intact. Only the
            // fixture's reachability changes: a loopback address and SSH
            // listener appear after the panel-only ticket was issued.
            const connectsBefore = connections;
            await nodes.updateOne({ _id: bridge }, { $set: { ip: restoredIp, ssh: { port: sshPort } } });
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
            assert.equal(connections, connectsBefore + 1);
            assert.equal(auth, 0);
            assert.equal(sessions, 0);
            assert.equal(await links.countDocuments(), 1);
            assert.equal(await locks.countDocuments(), 0);
            assert.equal(await audits.countDocuments(), 0);
            assert.equal(events.commit, 2);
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
        assert.equal(events.commit, 2);
        const confirm = { token: preview.body.token, panelOnly: true };
        assert.equal((await post(socket, 'confirm', confirm, { 'x-fixture-session': 'other' })).status, 409);
        assert.equal(await links.countDocuments(), 1);
        assert.equal(ledger.filter(entry => entry.role === 'lock-update' && entry.command.updates.some(update => update.u?.$set?.mongoProof)).length, 0);
        const firstPanelStart = ledger.length;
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
        const firstPanelId = await assertPanelProof(firstPanelStart, audit);
        assert.equal((await post(socket, 'confirm', confirm)).status, 409);
        assert.equal((await post(socket, 'preview', {})).status, 404);
        assert.deepEqual(events, { commit: 3, audit: 3, delete: 3,
            phases: ['settlement-intent', 'settled', 'settlement-intent', 'settled'] });
        assert.equal(await audits.countDocuments(), 1);
        assert.equal(invalidations, 3);

        // Pin the real installed state and physical receipt. Only the panel
        // rows may change; no host has a configured/reachable writer here.
        const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
        const states = db.collection(State.collection.name);
        const relayState = { _id: id('7'), node: portal, status: 'installed', desiredState: 'installed',
            routingMode: 'follow-relay', routingVersion: 1, rebuildAppliedAccountMap: [] };
        await nodes.updateOne({ _id: portal }, { $set: { cascadeRole: 'relay' } });
        await states.insertOne(relayState);
        await links.insertOne({ ...row, status: 'pending', rebuildApplied: null });
        const draft = await post(socket, 'preview', {});
        assert.equal(draft.status, 200, JSON.stringify(draft.body));
        assert.deepEqual(draft.body.dependencies, []);
        assert.deepEqual(draft.body.warnings, [{ kind: 'relay-draft-unchanged', nodeId: String(portal), nodeName: 'fixture-P' }]);
        assert.match(draft.body.token, /^[a-f0-9]{64}$/);
        assert.equal((await post(socket, 'confirm', { token: draft.body.token, panelOnly: true, warnings: draft.body.warnings })).status, 400);
        // Change only advisory authority, not the link or card consent image.
        await states.updateOne({ _id: relayState._id }, { $set: { status: 'not_installed' } });
        const changed = await post(socket, 'confirm', { token: draft.body.token, panelOnly: true }, { 'accept-language': 'en' });
        const { operationErrorMessage } = require('../../services/rebuildOperationErrors');
        assert.equal(changed.status, 409);
        assert.deepEqual(changed.body, { error: { code: 'REBUILD_PREVIEW_CHANGED', message: operationErrorMessage('REBUILD_PREVIEW_CHANGED', 'en') } });
        assert.equal(await links.countDocuments(), 1);
        assert.equal(await locks.countDocuments(), 0);
        assert.equal(events.commit, 3);

        await states.updateOne({ _id: relayState._id }, { $set: { status: 'installed' } });
        const uuid = '87591698-e715-4343-b7b5-f47f33783a10';
        await links.updateOne({ _id: link }, { $set: { status: 'offline', tunnelUuid: uuid, tunnelPort: 20443,
            rebuildApplied: { listener: bridge, mode: 'forward', protocol: 'vless', port: 20443, uuid } } });
        const applied = await post(socket, 'preview', {});
        assert.equal(applied.status, 200, JSON.stringify(applied.body));
        assert.deepEqual(applied.body.dependencies, []);
        assert.deepEqual(applied.body.warnings, [{ kind: 'relay-exit-lost', nodeId: String(portal), nodeName: 'fixture-P' }]);
        const nodeBefore = await nodes.find({}).sort({ _id: 1 }).toArray();
        const secondPanelStart = ledger.length;
        assert.deepEqual((await post(socket, 'confirm', { token: applied.body.token, panelOnly: true })).body,
            { outcome: 'panel-only', deleted: String(link) });
        assert.equal(await links.countDocuments(), 0);
        assert.equal(await locks.countDocuments(), 0);
        assert.deepEqual(await states.findOne({ _id: relayState._id }), relayState);
        assert.deepEqual(await nodes.find({}).sort({ _id: 1 }).toArray(), nodeBefore);
        assert.equal(await audits.countDocuments(), 2);
        const appliedAudit = await audits.findOne({ _id: { $ne: audit._id } });
        assert.notEqual(await assertPanelProof(secondPanelStart, appliedAudit), firstPanelId);
        assert.deepEqual(events, { commit: 4, audit: 4, delete: 4,
            phases: ['settlement-intent', 'settled', 'settlement-intent', 'settled'] });
        assert.equal(invalidations, 4);
    } finally {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true });
        await db.dropDatabase();
        await mongoose.disconnect();
    }
});
