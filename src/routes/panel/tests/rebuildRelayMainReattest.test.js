'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { panelAdminFixture } = require('../../../services/tests/helpers/panelAdminFixture');
const { unframeDirectStdin } = require('../../../services/tests/helpers/unframeDirectStdin');
const { createHash } = require('node:crypto');
const { EventEmitter } = require('node:events');
const { Duplex } = require('node:stream');
const { IncomingMessage, ServerResponse } = require('node:http');
const express = require('express');
const { Types: { ObjectId } } = require('mongoose');
const { Client } = require('ssh2');
test.after(() => require('../../../services/sshPoolService').closeAll());
const { issuePanelCsrfToken } = require('../csrf');
const { makeLocks } = require('../../../services/rebuildLocks');
const serviceModule = require('../../../services/rebuildService');

const nodeId = 'a'.repeat(24), bridgeId = 'b'.repeat(24), machineId = 'c'.repeat(32), backupId = 'd'.repeat(32);
const url = `/panel/rebuild/relays/${nodeId}/l2tp/reattest-main`;
const network = { clientCidr: '10.91.0.0/24', tproxyPort: 10007, fwmark: 42, routeTable: 200 };
const oldBytes = Buffer.from('{"routing":{"rules":[]}}\n');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const appliedMain = digest(oldBytes);
const wireKey = Buffer.from('fixture host key');
const peerMachineId = '9'.repeat(32), peerWireKey = Buffer.from('fixture peer host key');
const ack = `${JSON.stringify({ ok: true, backupId })}\n`;
const unknown = 'REBUILD_L2TP_MAIN_REATTEST_OUTCOME_UNKNOWN';
const noWrite = 'DIRECT_MAIN_REATTEST_REFUSED\n';

function request(app, { path = url, method = 'POST', raw = '{"confirm":true}', session, headers } = {}) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        const socket = new Duplex({ read() {}, write(chunk, _, done) { chunks.push(chunk); done(); } });
        socket.remoteAddress = '192.0.2.10';
        const req = new IncomingMessage(socket);
        Object.assign(req, { method, url: path, session, sessionID: 'fixture-session', ...(session ? {} : { apiKey: { scopes: ['nodes:write'] } }), complete: true,
            headers: { host: 'fixture.invalid', ...headers,
                ...(method === 'POST' && { 'content-length': String(Buffer.byteLength(raw)) }) } });
        if (method === 'POST' && raw) req.push(Buffer.from(raw));
        req.push(null);
        const res = new ServerResponse(req);
        res.assignSocket(socket);
        res.once('error', reject);
        res.once('finish', () => {
            const body = Buffer.concat(chunks).toString().split('\r\n\r\n').slice(1).join('\r\n\r\n');
            resolve({ status: res.statusCode, headers: res.getHeaders(), json: body && res.getHeader('content-type')?.startsWith('application/json')
                ? JSON.parse(body) : undefined, body });
            socket.destroy();
        });
        app(req, res);
    });
}

function fixture(t) {
    const f = { onboarded: true, constructs: 0, connects: 0, probes: 0, opens: 0, frames: [], closes: 0, socketCloses: 0, deletes: 0,
        raw: false, bytes: Buffer.from(oldBytes), result: [0, ack, ''] };
    const relay = { _id: nodeId, active: true, type: 'xray', cascadeRole: 'relay', ip: '192.0.2.20',
        ssh: { username: 'root', port: 22, password: 'fixture-only' } };
    const bridge = { _id: bridgeId, active: true, type: 'xray', cascadeRole: 'bridge', ip: '192.0.2.21' };
    f.link = { _id: 'e'.repeat(24), portalNode: nodeId, bridgeNode: bridgeId, active: true, status: 'offline',
        mode: 'forward', tunnelProtocol: 'vmess', tunnelPort: 20443, tunnelUuid: 'fixture-uuid',
        rebuildApplyEpoch: '1'.repeat(32), rebuildAppliedMainSha256: appliedMain,
        rebuildApplied: { mode: 'forward', protocol: 'vmess', port: 20443, uuid: 'fixture-uuid', listener: bridgeId } };
    f.state = { _id: 'f'.repeat(24), node: nodeId, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1,
        rebuildInstallToken: 'a0000000-0000-4000-8000-000000000000', rebuildMachineId: machineId, backupId,
        secretRevision: 1, pskEncrypted: 'fixture-not-a-secret', ...network };
    f.nodes = [relay, bridge];
    f.links = [f.link];
    const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true' };
    f.grant = { nodeId, host: relay.ip, port: 22, username: 'root', machineId, sshHostKeySha256: digest(wireKey), generation: 'fixture-generation-1' };
    const snapshots = { snapshot: async () => {
        const { generation, ...grant } = f.grant;
        const grants = [grant, ...(f.peerGrant ? [{ ...grant, nodeId: bridgeId, host: bridge.ip,
            machineId: peerMachineId, sshHostKeySha256: digest(peerWireKey) }] : [])];
        return { env: { ...env, C3_REBUILD_L2TP_RELAYS_JSON: JSON.stringify(f.notEnrolled ? [] : grants) },
            grants: grants.map(grant => ({ ...grant, generation })), sourceFor: () => 'db' };
    } };
    const store = {
        async insertOne(row, options) {
            if (f.lock) throw Object.assign(new Error('duplicate'), { code: 11000 });
            assert.equal(row.allowStaleUnlock, false);
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            f.lock = row;
            return { acknowledged: true };
        },
        async findOne({ token }) { return token === undefined || f.lock?.token === token ? f.lock : null; },
        async deleteMany({ token }) {
            assert.equal(f.lock.token, token);
            assert.equal(f.socketCloses, f.connects, 'lock released before original connection disposal');
            f.deletes++;
            if (f.failDelete) throw Error('private delete failure');
            delete f.lock;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const query = (rows, one, options) => {
        let fields;
        return { select(value) {
            const paths = value.split(' ');
            if (paths.some(key => !key.startsWith('+'))) fields = new Set(paths.map(key => key.replace(/^\+/, '').split('.')[0]));
            return this;
        },
            read(mode) { assert.equal(mode, 'primary'); return this; }, readConcern(mode) { assert.equal(mode, 'majority'); return this; },
            async lean() {
                const projected = rows.map(row => Object.fromEntries(Object.entries(row).filter(([key]) =>
                    fields ? key === '_id' || fields.has(key) : options?.projection?.[key] !== 0)));
                return structuredClone(one ? projected[0] : projected);
            },
        };
    };
    const L2tpUser = {
        collection: { name: 'l2tpusers' },
        db: { collection(name) {
            assert.equal(name, 'l2tpusers');
            return { async findOne(filter, options) {
                assert.ok(f.lock && !f.lock.allowStaleUnlock);
                const relays = f.peerState ? [nodeId, bridgeId] : [nodeId];
                assert.deepEqual(filter, {
                    relayNode: { $in: relays.flatMap(id => [new ObjectId(id), id]) },
                    $expr: { $not: [{ $in: [{ $type: '$rebuildExit' }, ['missing', 'null']] }] },
                });
                assert.deepEqual(options, {
                    collation: { locale: 'simple' }, readPreference: 'primary', readConcern: { level: 'majority' },
                    maxTimeMS: 5000, timeoutMS: 5000, projection: { _id: 1 },
                });
                // These scenarios have no stored per-account exit override.
                return null;
            } };
        } },
    };
    const service = serviceModule.createRebuildService;
    t.mock.method(serviceModule, 'createRebuildService', () => {
        f.constructs++;
        const actual = service({ env, Link: { find: (filter, _, options) => query(f.links.filter(l =>
            filter._id ? filter._id.$in.includes(l._id) : l.active || l.rebuildDelete), false, options),
            updateOne: () => assert.fail('Preview must not publish') },
            Node: { findById: id => query(f.nodes.filter(n => n._id === id), true),
                findOne: ({ _id }) => query(f.nodes.filter(n => _id === n._id), true),
                find: ({ _id }) => query(f.nodes.filter(n => _id.$in.includes(n._id))) },
            State: { findOne: ({ node }) => query(f.state?.node === node ? [f.state] : [], true),
                find: ({ node }) => query([f.state, f.peerState].filter(s => s && node.$in.includes(s.node))) },
            L2tpUser, cache: {}, sync: { _getUsersForNode: async () => [] }, locks: makeLocks(store), relayGrantStore: snapshots,
            assertNoRelayAccountIntent: async () => { if (f.accountPending) throw Object.assign(Error('private'), { code: 'REBUILD_L2TP_ACCOUNTS_BLOCKED' }); },
            compose: input => {
                assert.ok(f.previewProfiles && f.lock);
                f.compositions = (f.compositions || 0) + 1;
                return input.nodes.flatMap(({ _id }) => ['main', 'bridge'].map(profile =>
                    ({ nodeId: _id, profile, config: f.previewProfiles(_id, profile) })));
            },
            connect: async node => observations(node), connectBoundRelay: (node, ...args) => {
                const model = observations(node);
                if (f.realPreviewCheck !== node._id) return model;
                const transport = require('../../../services/rebuildTransport').createBoundRelayTransport(node, ...args);
                return { ...transport, read: model.read, requireSupportedCore: model.requireSupportedCore };
            },
        });
        return { ...actual, async reattestRelayMain(...args) {
            if (f.serviceError) throw f.serviceError;
            try { return await actual.reattestRelayMain(...args); }
            catch (error) { if (f.previewProfiles) f.observedError = error; throw error; }
        } };
    });
    function observations(node) {
        assert.ok(f.previewProfiles && f.lock);
        return { async attest() {}, async requireSupportedCore() {}, async verifyIdentity() {}, async close() {},
            async read(profile) {
                const config = f.previewProfiles(node._id, profile);
                if (f.previewDrift && node._id === bridgeId && profile === 'bridge') return { ...config, routing: { rules: [] } };
                return config;
            },
            async checkActivation(options) {
                assert.deepEqual(options, { readOnly: true, reattestRuntime: false });
                (f.activationChecks ??= []).push(node._id);
            },
            async stagePair() { assert.fail('Preview must not stage'); },
            async putPair() { assert.fail('Preview must not restart'); },
        };
    }
    const config = require('../../../../config');
    const savedMode = process.env.C3_REBUILD_ENABLED, savedWhitelist = config.PANEL_IP_WHITELIST;
    process.env.C3_REBUILD_ENABLED = 'true';
    config.PANEL_IP_WHITELIST = '192.0.2.10';
    t.after(() => {
        if (savedMode === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = savedMode;
        config.PANEL_IP_WHITELIST = savedWhitelist;
    });
    t.mock.method(require('../../../models/settingsModel'), 'findById', () => ({ select: () => ({ async lean() {
        if (f.settingsFailed) throw Error('private settings failure');
        return { deployment: { completed: f.onboarded } };
    } }) }));
    t.mock.method(require('../../../services/cryptoService'), 'decryptSafe', value => value);
    // Actual NodeSSH and DIRECT driver; do not open IP sockets or execute the packed helper.
    t.mock.method(Client.prototype, 'connect', function (options) {
        f.connects++;
        assert.equal(options.host, f.realPreviewCheck === bridgeId && f.connects === 1 ? bridge.ip : relay.ip);
        this.fixturePeer = options.host === bridge.ip;
        const accepted = options.hostVerifier(this.fixturePeer ? peerWireKey : f.hostKey ?? wireKey);
        const socket = this._sock = new EventEmitter();
        socket.destroy = () => {
            if (socket.destroyed) return;
            socket.destroyed = true;
            f.socketCloses++;
            socket.emit('close', f.closeHadError === true);
        };
        queueMicrotask(() => accepted ? this.emit('ready') : this.emit('error', Error('fixture host key rejected')));
        return this;
    });
    t.mock.method(Client.prototype, 'end', function () {
        f.closes++;
        if (f.closeFailure) throw Error('private socket failure');
        queueMicrotask(() => { this.emit('end'); this._sock.destroy(); this.emit('close'); });
        return this;
    });
    t.mock.method(Client.prototype, 'exec', function (command, callback) {
        const machine = command === '/usr/bin/head -c 34 /etc/machine-id';
        if (machine) f.probes++;
        else f.opens++;
        if (!machine && f.undelivered) { queueMicrotask(() => callback(Error('no exec channel'))); return; }
        if (!machine && f.beforeStdin) f.beforeStdin();
        const channel = new EventEmitter();
        channel.stderr = new EventEmitter();
        const chunks = [];
        const finish = (code, stdout, stderr) => {
            if (stdout) channel.emit('data', Buffer.from(stdout));
            if (stderr) channel.stderr.emit('data', Buffer.from(stderr));
            channel.stderr.emit('end');
            channel.emit('close', code);
        };
        channel.write = chunk => {
            chunks.push(Buffer.from(chunk));
            if (f.failWrite) { f.raw = true; throw Object.assign(Error('private write failure'), { noHostChanges: true }); }
            return true;
        };
        channel.close = () => {};
        channel.end = done => {
            done();
            const frame = JSON.parse(unframeDirectStdin(command, Buffer.concat(chunks)));
            if (f.realPreviewCheck && frame.action === 'check-apply-network') {
                (f.checkFrames ??= []).push(frame);
                if (f.checkResult instanceof Error) return channel.emit('error', f.checkResult);
                return finish(...f.checkResult);
            }
            f.frames.push(frame);
            assert.ok(f.lock && !f.lock.allowStaleUnlock);
            f.afterStdin?.();
            f.result[0] === 0 && digest(f.bytes) !== frame.appliedMain ? finish(70, '', noWrite) : finish(...f.result);
        };
        callback(null, channel);
        if (machine) queueMicrotask(() => finish(0, `${this.fixturePeer ? peerMachineId : f.machine ?? machineId}\n`, ''));
    });
    const app = express();
    app.use(require('../rebuildL2tp').rebuildL2tpIngress);
    app.use(require('cors')({ origin: 'http://fixture.invalid', credentials: true }));
    app.use(express.json());
    app.use('/panel', require('../index').createPanelRouter({
        l2tpRateLimiter: (req, res, next) => f.rateLimited ? res.sendStatus(429) : next(),
    }));
    const admin = panelAdminFixture('fixture-admin');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const headers = { origin: 'http://fixture.invalid', 'content-type': 'application/json', 'x-csrf-token': issuePanelCsrfToken({ session }) };
    f.send = async options => {
        const response = await request(app, { session, headers, ...options });
        assert.equal(response.headers['cache-control'], 'no-store');
        assert.ok(!response.body.includes(appliedMain) && !response.body.includes(backupId));
        return response;
    };
    return Object.assign(f, { session, headers });
}

const code = response => response.json?.error?.code;
const clean = f => { assert.equal(f.lock, undefined); assert.equal(f.deletes, 1); };

const otherCandidate = digest(Buffer.from(oldBytes.toString().trim()));

function relayChain(t, { mixed = false } = {}) {
    const f = fixture(t);
    const portal = { _id: '2'.repeat(24), active: true, type: 'xray', cascadeRole: 'portal', ip: '192.0.2.22', xray: { security: 'none' } };
    const exit = { ...f.nodes[1], _id: '4'.repeat(24), ip: '2001:db8::6' };
    f.nodes[1].cascadeRole = 'relay';
    f.nodes.push(portal, exit);
    // Apply pins the source MAIN on each outgoing link, not the listener's MAIN.
    const leg = (id, source, target, port, sha) => {
        const uuid = `${id}0000000-0000-4000-8000-000000000000`;
        return { ...f.link, _id: id.repeat(24), portalNode: source, bridgeNode: target, tunnelPort: port, tunnelUuid: uuid,
            rebuildAppliedMainSha256: sha, rebuildApplied: { mode: 'forward', protocol: 'vmess', listener: target, port, uuid } };
    };
    f.link = leg('e', nodeId, bridgeId, 20443, mixed ? otherCandidate : appliedMain);
    f.links = [leg('3', portal._id, nodeId, 20444, digest(Buffer.from('p MAIN'))), f.link,
        leg('5', bridgeId, exit._id, 20445, digest(Buffer.from('b MAIN')))];
    if (mixed) f.links.push({ ...leg('6', nodeId, exit._id, 20446, appliedMain), priority: 200 });
    return f;
}

test('explicit POST submits just the restored source MAIN publication; unrelated incoming digest is not authority', async t => {
    const f = fixture(t);
    const portal = { _id: '2'.repeat(24), active: true, type: 'xray', cascadeRole: 'portal', ip: '192.0.2.22' };
    f.nodes.push(portal);
    f.links.push({ ...f.link, _id: '3'.repeat(24), portalNode: portal._id, bridgeNode: nodeId,
        rebuildApplied: { ...f.link.rebuildApplied, listener: nodeId }, rebuildAppliedMainSha256: '0'.repeat(64) });
    const before = structuredClone([f.state, f.links]);
    const response = await f.send();
    assert.equal(response.status, 200);
    assert.deepEqual(Object.keys(response.json).sort(), ['executionMode', 'message', 'status']);
    assert.equal(response.json.status, 'reattested');
    assert.match(response.json.message, /MAIN.*Apply/);
    assert.deepEqual(f.frames, [{ action: 'reattest-main', machineId, backupId, nodeId, network, appliedMain }]);
    assert.deepEqual([f.connects, f.probes, f.opens, f.closes], [1, 1, 1, 1]);
    assert.deepEqual([f.state, f.links], before);
    clean(f);
});

test('p/r/b/b6: reattest uses only r MAIN from the outgoing relay leg', async t => {
    const f = relayChain(t);
    const before = structuredClone([f.state, f.links]);
    const response = await f.send();
    assert.equal(response.status, 200, code(response));
    assert.equal(response.json.status, 'reattested');
    assert.deepEqual(f.frames, [{ action: 'reattest-main', machineId, backupId, nodeId, network, appliedMain }]);
    assert.deepEqual([f.connects, f.probes, f.opens, f.closes], [1, 1, 1, 1]);
    assert.deepEqual([f.state, f.links], before);
    clean(f);
});

test('p/r/b/b6: different published candidate SHA reaches only the exact no-write refusal', async t => {
    const f = relayChain(t);
    f.link.rebuildAppliedMainSha256 = otherCandidate;
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED');
    assert.equal(response.json.error.retryAllowed, false);
    assert.deepEqual(f.frames, [{ action: 'reattest-main', machineId, backupId, nodeId, network, appliedMain: otherCandidate }]);
    clean(f);
});

for (const alias of ['source', 'target']) test(`p/r/b/b6: conflicting stored ${alias} is refused before SSH`, async t => {
    const f = relayChain(t);
    const row = f.links.at(-1);
    row[alias] = nodeId;
    const before = structuredClone(f.links);
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
    assert.deepEqual([f.connects, f.probes, f.opens, f.frames.length], [0, 0, 0, 0]);
    assert.deepEqual(f.links, before);
    clean(f);
});

for (const kind of ['equivalent', 'stale MAIN pin', 'different MAIN publication', 'different host bytes', 'different BRIDGE', 'different selector', 'late row drift']) test(`edited chain: ${kind}`, async t => {
    const f = relayChain(t);
    const incoming = f.links[0];
    const tail = f.links.at(-1);
    f.links.push({ ...tail, _id: '8'.repeat(24), tunnelPort: 20446, tunnelUuid: '80000000-0000-4000-8000-000000000000',
        priority: 200, geoRouting: { enabled: true, geoip: ['ru'] },
        rebuildApplied: { ...tail.rebuildApplied, port: 20446, uuid: '80000000-0000-4000-8000-000000000000' } });
    incoming.rebuildDesiredEdited = true;
    incoming.rebuildExit = incoming.rebuildAppliedExit = { nodeId: f.nodes.at(-1)._id, relayGeo: false };
    if (kind === 'different selector') incoming.rebuildExit = null;
    else {
        const { compileRebuildGraph } = require('../../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
        const { buildTransitChannels } = require('../../../modules/relay-l2tp/services/rebuildTransitChannels');
        assert.ok(buildTransitChannels(compileRebuildGraph(f)).artifacts.length, 'fixture needs scoped transit');
    }
    f.previewDrift = kind === 'different BRIDGE';
    if (kind === 'late row drift') f.beforeStdin = () => { incoming.name = 'new draft name'; };
    f.previewProfiles = (id, profile) => ({ inbounds: id === nodeId && profile === 'main' ? [{
        tag: `relay-l2tp-${nodeId}`, port: network.tproxyPort, protocol: 'dokodemo-door',
        settings: { followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } },
    }] : [], ...(id === nodeId && profile === 'main' && {
        routing: { rules: [{ ruleTag: 'rebuild-policy-transit-d0000000-default' }] },
    }) });
    f.bytes = Buffer.from(JSON.stringify(f.previewProfiles(nodeId, 'main')));
    if (kind !== 'different MAIN publication') f.link.rebuildAppliedMainSha256 = digest(f.bytes);
    if (kind === 'different host bytes') f.bytes = Buffer.concat([f.bytes, Buffer.from('\n')]);
    if (kind === 'stale MAIN pin') {
        f.realPreviewCheck = nodeId;
        // Model a target activation refusal through the real transport; exact
        // generation and host sample predicates are tested in the Python suite.
        f.checkResult = [70, '', 'DIRECT_RUNTIME_UNPROVED\n'];
    }
    const before = structuredClone(f.links);
    const response = await f.send();
    if (response.status === 503) assert.fail(f.observedError?.stack ?? 'unexpected unavailable');
    if (kind === 'equivalent' || kind === 'stale MAIN pin') {
        assert.equal(response.status, 200, f.observedError?.stack ?? code(response));
        assert.equal(f.compositions, 1);
        assert.equal(f.frames.length, 1);
        assert.equal(f.checkFrames, undefined, 'the settled witness must not run target DIRECT check');
        assert.deepEqual(f.activationChecks?.sort(), f.nodes.map(n => n._id).filter(id => id !== nodeId).sort());
    } else if (kind === 'different host bytes') {
        assert.equal(response.status, 409);
        assert.equal(response.json.error.checkId, 'target-direct-reattest');
        assert.equal(f.frames.length, 1);
    } else {
        assert.equal(response.status, 409);
        assert.equal(code(response), 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
        assert.equal(f.compositions, kind === 'different selector' ? undefined : 1);
        assert.equal(f.frames.length, 0);
        assert.equal(f.connects, kind === 'late row drift' ? 1 : 0);
        if (kind === 'different selector') assert.equal(f.activationChecks, undefined);
    }
    if (kind === 'late row drift') before[0].name = 'new draft name';
    assert.deepEqual(f.links, before);
    clean(f);
});

for (const [name, mutate] of [
    ['inexact listener', f => { f.link.rebuildApplied.listener = nodeId; }],
    ['malformed epoch', f => { f.link.rebuildApplyEpoch = '1'.repeat(31); }],
    ['missing digest', f => { delete f.link.rebuildAppliedMainSha256; }],
]) test(`p/r/b/b6: rejects ${name} before connecting`, async t => {
    const f = relayChain(t);
    mutate(f);
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
    assert.equal(f.connects, 0);
    assert.deepEqual(f.frames, []);
    clean(f);
});

test('p/r/b/b6: rejects mixed relay/bridge digests before connecting even when the bridge pin matches', async t => {
    const f = relayChain(t, { mixed: true });
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
    assert.equal(f.connects, 0);
    assert.deepEqual(f.frames, []);
    clean(f);
});

test('p/r/b/b6: rechecks relay publication after receiver open and refuses changed SHA before stdin', async t => {
    const f = relayChain(t);
    f.beforeStdin = () => { f.link.rebuildAppliedMainSha256 = otherCandidate; };
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
    assert.equal(f.opens, 1);
    assert.deepEqual(f.frames, []);
    clean(f);
});

test('only authenticated, onboarded, CSRF-checked and rate-limited exact confirmations enter the service', async t => {
    const f = fixture(t);
    for (const raw of ['{}', '[]', '{"confirm":false}', '{"confirm":"true"}', '{"confirm":true,"confirm":true}',
        '{"confirm":true,"appliedMain":"override"}', '{"confirm":true,"bytes":"override"}', '{"confirm":true,"sha256":"override"}',
        '{"confirm":true,"_csrf":"x","_csrf":"y"}', '{"confirm":true,"network":{}}', '{"confirm":true,', '']) {
        assert.equal((await f.send({ raw })).status, 400, raw);
    }
    assert.equal((await f.send({ path: `${url}?` })).status, 400);
    assert.equal((await f.send({ method: 'GET' })).status, 405);
    assert.equal((await f.send({ method: 'OPTIONS' })).status, 204);
    assert.equal((await f.send({ session: undefined })).status, 302);
    assert.equal((await f.send({ headers: { ...f.headers, origin: 'http://other.invalid' } })).status, 403);
    const headers = { ...f.headers };
    delete headers['x-csrf-token'];
    assert.equal((await f.send({ headers })).status, 403);
    assert.equal((await f.send({ headers: { ...headers, 'x-csrf-token': 'é'.repeat(43) } })).status, 403);
    f.onboarded = false;
    assert.equal((await f.send()).headers.location, '/panel/wizard');
    f.onboarded = true;
    f.settingsFailed = true;
    assert.equal((await f.send()).status, 503);
    f.settingsFailed = false;
    f.rateLimited = true;
    const raw = JSON.stringify({ _csrf: f.headers['x-csrf-token'], confirm: true });
    assert.equal((await f.send({ headers, raw })).status, 429);
    assert.equal(f.constructs, 0);
    f.rateLimited = false;
    assert.equal((await f.send({ headers, raw })).status, 200);
    assert.equal(f.frames.length, 1);
});

test('a pending serial cutover blocks before any transport, despite installed state and restored-byte agreement', async t => {
    const f = fixture(t);
    f.lock = { _id: 'apply', token: 'existing-cutover', allowStaleUnlock: false, cutover: { status: 'pending' } };
    assert.equal(digest(f.bytes), f.link.rebuildAppliedMainSha256);
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_BUSY');
    assert.equal(response.json.error.retryAllowed, false);
    assert.equal(f.connects, 0);
    assert.equal(f.lock.token, 'existing-cutover');
});

for (const [name, mutate] of [
    ['not enrolled', f => { f.notEnrolled = true; }],
    ['wrong role', f => { f.nodes[0].cascadeRole = 'portal'; }],
    ['not installed', f => { f.state.status = 'installing'; }],
    ['no DIRECT owner', f => { delete f.state.rebuildInstallToken; }],
    ['wrong machine binding', f => { f.state.rebuildMachineId = '0'.repeat(32); }],
    ['pending replacement', f => { f.state.replacementFence = 1; }],
    ['malformed edit flag', f => { f.link.rebuildDesiredEdited = 'true'; }],
    ['missing source digest', f => { delete f.link.rebuildAppliedMainSha256; }],
    ['inexact applied descriptor', f => { f.link.rebuildApplied.port++; }],
    ['conflicting source digests', f => {
        const target = '4'.repeat(24);
        f.nodes.push({ ...f.nodes[1], _id: target, ip: '192.0.2.25' });
        f.links.push({ ...f.link, _id: '5'.repeat(24), bridgeNode: target, rebuildAppliedMainSha256: '9'.repeat(64),
            rebuildApplied: { ...f.link.rebuildApplied, listener: target } });
    }],
    ['no outgoing source stamp', f => { f.links = []; }],
]) test(`${name}: refuses before connecting`, async t => {
    const f = fixture(t);
    mutate(f);
    assert.equal((await f.send()).status, 409);
    assert.equal(f.connects, 0);
    clean(f);
});

for (const [name, mutate] of [
    ['topology epoch', f => { f.link.rebuildApplyEpoch = '2'.repeat(32); }],
    ['owner row', f => { f.state.backupId = '9'.repeat(32); }],
    ['grant generation', f => { f.grant.generation += '-changed'; }],
    ['pending account operation', f => { f.accountPending = true; }],
]) test(`${name} changed after receiver open: refuses before stdin`, async t => {
    const f = fixture(t);
    f.beforeStdin = () => mutate(f);
    assert.equal((await f.send()).status, 409);
    assert.equal(f.opens, 1);
    assert.deepEqual(f.frames, []);
    clean(f);
});

test('authenticated exact no-write refusal on byte mismatch releases the lock; no automatic apply or retry', async t => {
    const f = fixture(t);
    f.bytes = Buffer.from(oldBytes.toString().trim());
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.equal(code(response), 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED');
    assert.equal(response.json.error.retryAllowed, false);
    assert.equal(f.frames.length, 1);
    clean(f);
});

test('undelivered receiver exec may release the reservation', async t => {
    const f = fixture(t);
    f.undelivered = true;
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.notEqual(code(response), unknown);
    assert.deepEqual(f.frames, []);
    clean(f);
});

test('pinned host-key mismatch does not send any command, and machine mismatch sends only the read-only probe', async t => {
    const f = fixture(t);
    f.hostKey = Buffer.from('different peer');
    assert.equal((await f.send()).status, 409);
    assert.deepEqual([f.connects, f.probes, f.opens], [1, 0, 0]);
    delete f.hostKey;
    f.machine = '0'.repeat(32);
    assert.equal((await f.send()).status, 409);
    assert.deepEqual([f.connects, f.probes, f.opens], [2, 1, 0]);
    assert.deepEqual(f.frames, []);
    assert.equal(f.deletes, 2);
    assert.equal(f.lock, undefined);
});

for (const [name, cut] of [
    ['missing ACK', f => { f.result = [0, '', '']; }],
    ['noncanonical ACK', f => { f.result = [0, ack.trim(), '']; }],
    ['wrong backup ACK', f => { f.result = [0, ack.replace(backupId, '6'.repeat(32)), '']; }],
    ['tainted ACK', f => { f.result = [0, ack, 'private extra']; }],
    ['tainted no-write refusal', f => { f.result = [70, '', noWrite + '\n']; }],
    ['other rc70 refusal', f => { f.result = [70, '', 'DIRECT_IDENTITY\n']; }],
    ['post-write failure', f => { f.result = [75, '', noWrite]; }],
    ['first stdin write failed', f => { f.failWrite = true; }],
    ['post-dispatch grant changed', f => { f.afterStdin = () => { f.grant.generation += '-changed'; }; }],
    ['original transport disposal failed', f => { f.closeFailure = true; }],
    ['original socket closed with error', f => { f.closeHadError = true; }],
]) test(`${name}: unknown is durable, with no automatic or subsequent dispatch`, async t => {
    const f = fixture(t);
    cut(f);
    const response = await f.send();
    assert.equal(response.status, 503);
    assert.deepEqual(response.json.error, { code: unknown, retryAllowed: false });
    assert.match(response.json.message, /Не повторяйте/);
    assert.equal(f.lock.allowStaleUnlock, false);
    assert.equal(f.lock.heldOperation?.kind, 'main-reattest');
    assert.match(f.lock.heldOperation.operationId, /^[a-f0-9-]{36}$/);
    assert.notEqual(f.lock.heldOperation.operationId, f.lock.token);
    assert.equal(f.deletes, 0);
    assert.equal(f.frames.length, f.failWrite ? 0 : 1);
    assert.equal(f.raw, !!f.failWrite);
    assert.equal((await f.send()).status, 409);
    assert.equal(f.connects, 1);
    assert.equal(f.opens, 1);
});

test('an exact ACK followed by unconfirmed lock release is not a success or a replay invitation', async t => {
    const f = fixture(t);
    f.failDelete = true;
    const response = await f.send();
    assert.equal(response.status, 503);
    assert.deepEqual(response.json.error, { code: unknown, retryAllowed: false });
    assert.deepEqual([f.socketCloses, f.deletes, f.frames.length], [1, 1, 1]);
    assert.equal(code(await f.send()), 'REBUILD_BUSY');
    assert.equal(f.opens, 1);
});

test('the exact target refusal names the stage even with matching MAIN bytes', async t => {
    const f = fixture(t);
    f.result = [70, '', noWrite];
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.deepEqual(response.json.error, {
        code: 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED', retryAllowed: false, checkId: 'target-direct-reattest',
    });
    assert.match(response.json.message, /Реле.*без записи/);
    assert.ok(!response.json.message.includes(noWrite.trim()));
    assert.equal(f.frames.length, 1);
    clean(f);
});

test('an authenticated active BRIDGE refusal reports the specific check without a retry', async t => {
    const f = fixture(t);
    f.result = [70, '', 'DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\n'];
    const response = await f.send();
    assert.equal(response.status, 409);
    assert.deepEqual(response.json.error, {
        code: 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED', retryAllowed: false, checkId: 'target-direct-bridge-active',
    });
    assert.match(response.json.message, /BRIDGE активна/);
    assert.equal(f.frames.length, 1);
    clean(f);
});

test('a tainted active BRIDGE reply is unknown, not a no-write receipt', async t => {
    const f = fixture(t);
    f.result = [70, '', 'DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\nprivate fixture message'];
    const response = await f.send();
    assert.equal(response.status, 503);
    assert.deepEqual(response.json.error, { code: unknown, retryAllowed: false });
    assert.equal(f.deletes, 0);
    assert.equal(f.frames.length, 1);
});

for (const [kind, frame] of [['generic', noWrite], ['active BRIDGE', 'DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\n']])
for (const failure of ['channel disposal', 'lock release', 'authority changed']) test(`exact ${kind} refusal with ${failure} unconfirmed stays unknown`, async t => {
    const f = fixture(t);
    f.result = [70, '', frame];
    if (failure === 'channel disposal') f.closeFailure = true;
    if (failure === 'lock release') f.failDelete = true;
    if (failure === 'authority changed') f.afterStdin = () => { f.link.rebuildApplyEpoch = '2'.repeat(32); };
    const response = await f.send();
    assert.equal(response.status, 503);
    assert.deepEqual(response.json.error, { code: unknown, retryAllowed: false });
    assert.equal(f.lock.allowStaleUnlock, false);
    assert.equal(f.deletes, failure === 'lock release' ? 1 : 0);
    assert.equal(code(await f.send()), 'REBUILD_BUSY');
    assert.equal(f.frames.length, 1);
});

test('an untyped local error cannot supply the target check ID', async t => {
    const f = fixture(t);
    f.serviceError = Object.assign(Error('private fixture message'), {
        code: 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_REFUSED', checkId: 'target-direct-reattest',
    });
    const response = await f.send();
    assert.equal(response.status, 503);
    assert.ok(!response.body.includes('private fixture message'));
    assert.equal(response.json.error.checkId, undefined);
    assert.equal(f.connects, 0);
});

for (const [name, reply, definitive] of [
    ['generic runtime refusal', [70, '', 'DIRECT_RUNTIME_UNPROVED\n'], true],
    ['foreign runtime refusal', [70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'], true],
    ['network observation required', [70, '', 'DIRECT_NETWORK_OBSERVATION_REQUIRED\n'], true],
    ['runtime epoch refusal', [70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n'], true],
    ['host identity refusal', [70, '', 'DIRECT_IDENTITY\n'], true],
    ['other action refusal', [70, '', noWrite], false],
    ['tainted refusal', [70, '', 'DIRECT_RUNTIME_UNPROVED\nprivate fixture message'], false],
    ['extra stdout', [70, 'private fixture message', 'DIRECT_RUNTIME_UNPROVED\n'], false],
    ['exit 75', [75, '', 'DIRECT_RUNTIME_UNPROVED\n'], false],
    ['no reply', Error('private fixture message'), false],
]) test(`internal DIRECT Preview: ${name}`, async t => {
    const f = fixture(t);
    f.link.rebuildDesiredEdited = true;
    f.nodes[1].cascadeRole = 'relay';
    f.nodes[1].ssh = { ...f.nodes[0].ssh };
    f.peerGrant = true;
    f.realPreviewCheck = bridgeId;
    f.peerState = { ...f.state, node: bridgeId, rebuildMachineId: peerMachineId };
    f.checkResult = reply;
    f.previewProfiles = (id, profile) => ({
        inbounds: profile === 'main' ? [{
            tag: `relay-l2tp-${id}`, port: network.tproxyPort, protocol: 'dokodemo-door',
            settings: { followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } },
        }] : [], outbounds: [], routing: { rules: [] },
    });
    f.link.rebuildAppliedMainSha256 = digest(JSON.stringify(f.previewProfiles(nodeId, 'main')));
    const response = await f.send();
    assert.deepEqual(f.checkFrames, [{ action: 'check-apply-network', machineId: peerMachineId, backupId, network }], f.observedError?.stack);
    assert.deepEqual(f.frames, []);
    assert.equal(f.opens, 1);
    assert.equal(response.status, definitive ? 409 : 503);
    assert.deepEqual(response.json.error, definitive ? {
        code: 'REBUILD_L2TP_DIRECT_MAIN_REATTEST_CHECK_REFUSED', retryAllowed: false, checkId: 'neighbor-direct-check',
    } : { code: 'REBUILD_L2TP_MAIN_REATTEST_UNAVAILABLE', retryAllowed: false });
    assert.ok(!response.body.includes('private fixture message'));
    clean(f);
});
