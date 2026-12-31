'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

// Exercise shipped entrypoints with the real process-local queue and modeled
// collection, SSH, TCP readiness and agent HTTP boundaries. No network I/O.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { EventEmitter } = require('node:events');
const { randomUUID } = require('node:crypto');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Duplex } = require('node:stream');
const { readFileSync } = require('node:fs');
const { compileFunction } = require('node:vm');
const { setImmediate: tick } = require('node:timers/promises');
const mongoose = require('mongoose');
const locks = require('../rebuildLocks');
const { buildAgentConfig } = require('../buildAgentConfig');
const identity = require('./helpers/setupIdentityFixture');
const { withNodes, nodeLockVerifier } = locks;
const id = '507f1f77bcf86cd799439011';
const peer = '507f1f77bcf86cd799439012';
const unrelated = '507f1f77bcf86cd799439013';
const agentPath = '/etc/cc-agent/config.json';
const blocked = { code: 'REBUILD_AGENT_WRITER_BLOCKED' };
const main = { inbounds: [], outbounds: [], routing: { rules: [] } };
const unused = () => assert.fail('unmodeled effect');
const logger = { debug() {}, info() {}, error() {}, warn() {} };

function load(path, deps, real = [], PromiseImpl = Promise) {
    const filename = require.resolve(path);
    const mod = { exports: {} };
    const requireDep = name => {
        if (Object.hasOwn(deps, name)) return deps[name];
        if (real.includes(name)) return require(name.startsWith('./') ? name.replace('./', '../') : name);
        assert.fail(`Unexpected dependency ${name} from ${path}`);
    };
    compileFunction(readFileSync(filename, 'utf8'), ['require', 'module', 'Promise', '__dirname'], { filename })(
        requireDep, mod, PromiseImpl, require('node:path').dirname(filename));
    return mod.exports;
}

function fixture(t, { managed = false, loseCutoverDeleteAck = false, certMtime } = {}) {
    t.mock.method(require('../rebuildMode'), 'isRebuildEnabled', () => true);
    t.mock.method(require('../rebuildMode'), 'validateRebuildMode', () => true);
    const events = [];
    let row, retained = null, current, applyCard, uploadGate, socketGate, syncGate, kitFailure, statusAck = true;

    const blockedRead = withResolversForTest();
    const user = { userId: 'disabled', xrayUuid: 'fixture-uuid', enabled: true, subscriptionToken: 'fixture-only' };
    const runtime = new Set([user.userId]);
    const fixtureToken = 'fixture-agent-bearer';
    const node = { _id: id, type: 'xray', active: true, cascadeRole: managed ? 'relay' : 'standalone', ip: '192.0.2.1',
        name: 'fixture', ...identity.pair, ssh: { password: 'fixture-only' }, xray: { agentToken: fixtureToken, extraInbounds: [] } };
    if (certMtime !== undefined) Object.assign(node.xray, { security: 'tls', tlsSource: 'panel' });
    current = node;
    const event = label => {
        assert.ok(nodeLockVerifier(id)(), `missing node lock during ${label}`);
        events.push(label);
    };
    const store = {
        async insertOne(value) {
            if (row) throw Object.assign(new Error('fixture busy'), { code: 11000 });
            if (applyCard) current = applyCard;
            row = { ...value }; events.push('apply acquire'); return { acknowledged: true };
        },
        async findOne(query, options) {
            if (query.healthOnly === true) {
                assert.deepEqual(query, { _id: 'apply', healthOnly: true });
                assert.equal(options.readPreference, 'primary');
                assert.equal(options.readConcern.level, 'majority');
                return row?.healthOnly === true ? row : null;
            }
            if (query.$or?.some(term => term.cutover?.$exists === true)) {
                assert.deepEqual(query, { _id: 'apply', $or: [
                    { cutover: { $exists: true } }, { membershipOperation: { $exists: true } }, { binaryUpdate: { $exists: true } },
                    { onlineDelete: { $exists: true } },
                ] });
                assert.equal(options.readPreference, 'primary');
                assert.equal(options.readConcern.level, 'majority');
                assert.deepEqual(options.projection, { _id: 0, cutoverNodes: 1, membershipNodes: 1, binaryUpdate: 1, onlineDelete: 1 });
                const found = retained ?? (row?.cutover || row?.membershipOperation || Object.hasOwn(row ?? {}, "binaryUpdate") || Object.hasOwn(row ?? {}, "onlineDelete") ? row : null);
                if (found) blockedRead.resolve();
                return found;
            }
            if (query.$expr) assert.deepEqual(row, query.$expr.$eq[1].$literal);
            else assert.ok(row && row.token === query.token, 'must verify the original Apply generation');
            return row;
        },
        async updateMany(query, change) {
            assert.deepEqual(row, query.$expr.$eq[1].$literal);
            row = { ...row, ...change.$set };
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
        async deleteMany(query) {
            assert.ok(row && query.token === row.token, 'must release the original Apply generation');
            assert.equal(nodeLockVerifier(id)(), false, 'release the node before Apply');
            const lost = loseCutoverDeleteAck && row.cutover;
            row = undefined;
            events.push('apply release');
            if (lost) throw new Error('fixture lost delete acknowledgement');
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    t.mock.method(mongoose.connection, 'collection', name => {
        assert.equal(name, locks.REBUILD_LOCK_COLLECTION);
        return store;
    });
    const query = value => ({
        select() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; },
        then(success, failure) { return Promise.resolve(value).then(success, failure); },
        async lean() { return value; }, async populate() { return value; },
    });
    const Node = {
        db: mongoose.connection,
        findById(key) { assert.equal(String(key), id); if (nodeLockVerifier(id)()) event('fresh card'); return query(current); },
        find(filter) { return query(filter.type === 'xray' && filter.active ? [current] : []); },
        async updateOne() { event('sync admission'); return { acknowledged: statusAck, matchedCount: 1 }; },
        async findOneAndUpdate() { event('health publication'); return { status: 'online' }; },
    };
    const ssh = {
        async uploadContent(content, path) {
            if (path !== agentPath) { event('main upload'); return; }
            assert.ok(JSON.parse(content).token === fixtureToken, 'refresh must preserve the current bearer');
            event('agent upload');
            if (uploadGate) { uploadGate.entered.resolve(); await uploadGate.release.promise; }
        },
        async exec(command) {
            if (command.startsWith('chmod 600')) event('agent chmod');
            else if (command.startsWith('systemctl restart cc-agent')) event('agent restart');
            else event('main read');
            return { code: 0, stdout: JSON.stringify(main), stderr: '' };
        },
    };
    const setup = load('../nodeSetup', {
        ssh2: { Client: class { constructor() { unused(); } } }, '../utils/logger': logger,
        '../../config': {}, './cryptoService': {}, '../models/settingsModel': {}, './configGenerator': {},
        './nodeSetupIdentity': load('../nodeSetupIdentity', {
            ssh2: { Client: class { constructor() { unused(); } } },
            '../models/hyNodeModel': identity.cards(key => key === id ? current : null),
            '../models/cascadeLinkModel': { collection: { async findOne(_filter, options) {
                assert.ok(row, 'Setup dependency read must hold Apply');
                assert.equal(options.readPreference, 'primary');
                assert.equal(options.readConcern.level, 'majority');
                assert.deepEqual(options.projection, { _id: 1, name: 1 });
                event('setup dependency read');
                return null;
            } } },
            get './rebuildRelayRoleGuard'() { return guard; },
        }, ['node:async_hooks', 'node:crypto', 'node:util', './nodeSetupIdentityErrors', './rebuildRelayAuthorization',
            './rebuildPortalIdentityReferences', './rebuildMode', './mainDrift', './protectedMainMode']),
        './xraySetupRuntime': {}, './offlineAgentKit': { async loadSelectedKit() { event('install admission'); throw kitFailure; } },
        './accessLogs/provisionService': { async buildNodeAccessLogsConfig() { event('access logs read'); return { enabled: false }; } },
        net: { createConnection() {
            event('agent TCP probe');
            const socket = Object.assign(new EventEmitter(), { destroy() {} });
            if (socketGate) { socketGate.entered.resolve(); socketGate.release.promise.then(() => socket.emit('connect')); }
            else queueMicrotask(() => socket.emit('connect'));
            return socket;
        } },
    }, ['fs', 'path', './sshExecStdin', './sftpWrite', './buildAgentConfig', './rebuildLocks', './mainDrift', './protectedMainMode']);
    const inert = names => Object.fromEntries(names.map(name => [name, {}]));
    const guard = load('../rebuildRelayRoleGuard', { ...inert(['./rebuildRelayCounts', './rebuildAccountExitGuard',
        './rebuildRelayBackendStore', './rebuildExtraInboundExitStore']), '../middleware/i18n': { t: key => key }, '../models/hyNodeModel': Node,
        '../models/cascadeLinkModel': { find({ $or }) {
            assert.ok(row && nodeLockVerifier(id)(), 'reserve ownership must be read under both writer locks');
            assert.deepEqual($or, [
                { active: true }, { rebuildDelete: true }, { lifecycle: { $ne: null } },
                { rebuildRelayReserveFor: { $exists: true } }, { rebuildRelayReserve: { $ne: null } },
                { rebuildAppliedRelayReserve: { $ne: null } },
            ]);
            return query([]);
        } },
        './rebuildRelayAccountsStore': { async assertNoPendingRelayAccounts() { assert.ok(row); } },
        '../modules/relay-l2tp/models/relayL2tpStateModel': { findOne: () => query(null) },
        './rebuildClientConfigOwnership': {},
        './rebuildNodeDeleteGuard': { describeStockNodeDeleteError() {} },
        './rebuildExit': { exitRefusalForError() {} },
    }, ['node:crypto', 'node:util', './rebuildMode', './rebuildLocks', './rebuildRelayReserveAdmission', './protectedMainMode']);
    const sync = load('../syncService', {
        '../models/hyNodeModel': Node, '../models/hyUserModel': {
            find(filter) {
                event('user snapshot');
                const assigned = filter.nodes || (filter.userId === user.userId && Array.isArray(filter.$or));
                return query(user.enabled && user.assigned !== false && assigned ? [user] : []);
            },
            async updateOne(filter, change) {
                assert.equal(filter.enabled, true);
                assert.equal(change.$set.enabled, false);
                user.enabled = false;
                return { modifiedCount: 1 };
            },
        },
        '../models/settingsModel': {}, '../models/cascadeLinkModel': { find: () => query([]), exists: async () => false },
        '../modules/relay-l2tp/models/relayL2tpStateModel': { exists: async () => false },
        '../modules/relay-l2tp/domain/l2tpXrayConfigMerge': {}, './topologyConfigOwnership': {},
        './classicNodeConfigWrite': {}, './classicL2tpConfigComposition': {}, './classicAppliedConfig': {
            MAIN: 'main', BRIDGE: 'bridge', readClassicProfile: async transport => JSON.parse((await transport.exec('read')).stdout),
            selectClassicMain: () => ({ compose: v => v, forward: [] }),
        },
        './cascadeService': { async _applyClassicL2tpPathIngress() {} },
        // This fixture checks the existing writer with unavailable metadata.
        './classicCardMainOwnership': { prepareCardMain: async () => null },
        '../modules/relay-l2tp/domain/l2tpExecutionAuthorization': {},
        './nodeSSH': class {
            async connect() { event('SSH connect'); }
            disconnect() { event('SSH close'); }
            exec(...args) { return ssh.exec(...args); }
            uploadContent(...args) { return ssh.uploadContent(...args); }
        },
        './configGenerator': { generateXrayConfigWithApi: () => JSON.stringify(main) },
        '../utils/vlessEncryption': { versionError: () => null }, './vlessServerConfig': { loadVlessServerKeys: v => v },
        './cacheService': {}, '../utils/helpers': { async invalidateNodesCache() {}, async invalidateUserCache() {} }, '../utils/logger': logger,
        '../../config': certMtime === undefined ? {} : { PANEL_DOMAIN: 'fixture.invalid' },
        fs: { statSync: () => ({ mtimeMs: certMtime }) }, path: require('node:path'),
        './webhookService': { emit() {}, EVENTS: {} }, './nodeSetup': setup, '../utils/agentOnlineState': {}, '../utils/xrayClientConnections': {},
        './rebuildRelayRoleGuard': guard, './rebuildClientConfigOwnership': { rebuildManagesClientConfig: async n => n.cascadeRole !== 'standalone' },
        axios: async ({ method, url, headers, data }) => {
            const path = new URL(url).pathname;
            assert.ok(headers.Authorization === `Bearer ${fixtureToken}`, 'dispatch must preserve the current bearer');
            if (method !== 'GET') event(path);
            if (path === '/sync') {
                if (syncGate) { syncGate.entered.resolve(); await syncGate.release.promise; }
                runtime.clear();
                for (const entry of data.users) runtime.add(entry.email);
            }
            if (method === 'POST' && path === '/users') runtime.add(data.email);
            if (method === 'DELETE') runtime.delete(decodeURIComponent(path.split('/').at(-1)));
            return { status: 200, data: path === '/xray-health' ? { xray_status: 'online' } : {} };
        },
    }, ['https', 'node:perf_hooks', './rebuildLocks', './rebuildMode', './agentPollTransport', './mainDrift']);
    const gate = () => ({ entered: withResolversForTest(), release: withResolversForTest() });
    return { node, ssh, setup, sync, guard, events, fixtureToken, user, runtime, blockedRead,
        setRetained(value) { retained = value; }, setCurrent(value) { current = value; },
        setApplyCard(value) { applyCard = value; },
        setCertMtime(value) { certMtime = value; },
        pauseUpload() { return uploadGate = gate(); }, pauseSocket() { return socketGate = gate(); },
        pauseSync() { return syncGate = gate(); }, unackStatus() { statusAck = false; },
        failKit(error) { kitFailure = error; },
        mountSync(PromiseImpl) {
            const express = require('express');
            const auth = load('../../middleware/auth', { '../utils/logger': logger, '../services/cacheService': {} });
            const router = load('../../routes/nodes', { ...inert(['../models/realityGuardPolicy', '../models/hyUserModel',
                '../models/serverGroupModel', '../services/cryptoService', '../utils/helpers', '../utils/vlessEncryption',
                '../services/rebuildClientConfigOwnership', './panel/helpers', '../services/xrayNodeAutoSetup',
                '../services/rebuildNodeDeleteGuard', '../services/rebuildExtraInboundExitStore',
                '../services/rebuildExtraInboundPublication', '../services/rebuildExtraInboundExits']),
                '../services/panelOperationObserver': { observePanelOperation: () => undefined },
                '../services/panelAdminAdmission': require('../panelAdminAdmission'),
                '../services/rebuildNodeIpv6': { hasIpv6Edit: () => false, describeNodeIpv6Error: () => null },
                '../services/rebuildSubscriberFingerprint': require('../rebuildSubscriberFingerprint'),
                '../services/rebuildPathStatus': require('../rebuildPathStatus'),
                '../middleware/i18n': require('../../middleware/i18n'),
                '../services/rebuildOperationErrors': require('../rebuildOperationErrors'),
                express, '../models/hyNodeModel': Node, '../utils/logger': logger, '../middleware/auth': auth,
                '../services/nodeSetup': setup, '../services/syncService': sync, '../services/rebuildRelayRoleGuard': guard,
                '../services/rebuildMode': require('../rebuildMode'), './panel/csrf': { requirePanelCsrf: unused },
            }, ['node:util'], PromiseImpl);
            const app = express();
            app.use('/api/nodes', (req, _res, next) => { req.apiKey = { scopes: ['nodes:write'] }; next(); }, router);
            return () => new Promise((resolve, reject) => {
                let wire = '';
                const socket = new Duplex({ read() {}, write(chunk, _encoding, done) { wire += chunk; done(); } });
                const req = new IncomingMessage(socket);
                Object.assign(req, { method: 'POST', url: `/api/nodes/${id}/sync`, complete: true });
                req.push(null);
                const res = new ServerResponse(req);
                res.assignSocket(socket);
                res.on('error', reject);
                res.on('finish', () => {
                    try { resolve({ status: res.statusCode, body: JSON.parse(wire.split('\r\n\r\n')[1]) }); }
                    catch (err) { reject(err); }
                });
                app(req, res);
            });
        },
    };
}

const bounded = { timeout: 3000 };

test('standalone and same-context detached refresh wait for serial ownership; explicit join is node- and generation-bound', bounded, async t => {
    const f = fixture(t);
    const refresh = (node = f.node, token) => (f.setup.refreshAgentConfig || f.setup.reloadCcAgent)(node, f.ssh, token);
    const entered = withResolversForTest();
    const release = withResolversForTest();
    const uploads = f.pauseUpload();
    let detached, stale;
    const apply = withNodes([peer, id], async nodeLockFor => {
        detached = refresh();
        stale = nodeLockFor?.(id);
        entered.resolve();
        await release.promise;
    });
    await entered.promise;
    try {
        await tick();
        assert.deepEqual(f.events, [], 'detached refresh must not dispatch inside Apply');
        await assert.rejects(withNodes([unrelated], nodeLockFor => refresh(f.node, nodeLockFor(unrelated))), blocked);
    } finally {
        release.resolve();
        uploads.release.resolve();
        await Promise.allSettled([apply, detached]);
    }
    await detached;
    await withNodes([id], async nodeLockFor => {
        await assert.rejects(refresh(f.node, stale), blocked);
        await refresh(f.node, nodeLockFor(id));
    });
    assert.deepEqual(f.events, Array(2).fill(['access logs read', 'agent upload', 'agent chmod', 'agent restart', 'agent TCP probe']).flat());
    assert.equal(f.setup.buildAgentConfig, buildAgentConfig);
    assert.equal(f.setup.refreshAgentConfig, f.setup.reloadCcAgent);
});

test('standalone full Sync takes Apply before its writer and holds through reload, TCP readiness, user sync and health', bounded, async t => {
    const f = fixture(t);
    const gate = f.pauseSocket();
    const sync = f.sync.updateNodeConfig(f.node);
    await Promise.race([gate.entered.promise, sync]);
    let contenderRan = false;
    const next = withNodes([peer, id], async () => { contenderRan = true; f.events.push('next serial owner'); });
    try {
        await tick();
        assert.equal(contenderRan, false);
        assert.deepEqual(f.events, ['fresh card', 'apply acquire', 'fresh card', 'sync admission', 'user snapshot',
            'SSH connect', 'main read', 'main upload', 'access logs read', 'agent upload', 'agent chmod', 'agent restart', 'agent TCP probe']);
    } finally { gate.release.resolve(); await Promise.allSettled([sync, next]); }
    assert.equal(await sync, true);
    assert.deepEqual(f.events.slice(13, 17), ['SSH close', '/restart', '/sync', 'health publication']);
    assert.deepEqual(f.events.slice(17).sort(), ['apply release', 'next serial owner']);
});

test('guarded Restart/Enable Sync explicitly joins instead of reacquiring Apply; queued managed Sync re-reads its card', bounded, async t => {
    const f = fixture(t);
    assert.equal(await f.guard.withNodeWrite(id, (_, node, _verify, nodeLock) => f.sync.updateNodeConfig(node, { nodeLock })), true);
    assert.equal(f.events.filter(x => x === 'apply acquire').length, 1);
    f.events.length = 0;
    let sync;
    await withNodes([id], async () => {
        sync = f.sync.updateNodeConfig(f.node);
        await tick();
        assert.deepEqual(f.events, [], 'same-context Sync without lease must queue');
        f.setCurrent({ ...f.node, cascadeRole: 'relay' });
    });
    assert.equal(await sync, true);
    assert.deepEqual(f.events, ['fresh card', 'sync admission', 'user snapshot', '/sync', 'health publication']);
});

for (const [change, update] of [
    ['inactive', node => ({ ...node, active: false })],
    ['bridge', node => ({ ...node, cascadeRole: 'bridge' })],
    ['missing access', node => ({ ...node, ssh: {}, xray: {} })],
    ['still eligible', node => node],
]) test(`AutoPush checks ${change} on the current card after cutover handback`, bounded, async t => {
    const f = fixture(t, { managed: true });
    const finalCheck = withResolversForTest();
    const entered = withResolversForTest();
    const held = withResolversForTest();
    const queued = withResolversForTest();
    const owner = locks.makeLocks().run((_verify, retain) => withNodes([id, peer], async () => {
        const reservation = await locks.cutoverOwner(retain).promote({
            scope: 'fixture', operationId: randomUUID(), fenceId: randomUUID(), planDigest: 'a'.repeat(64),
        }, [id, peer]);
        held.resolve();
        await queued.promise;
        f.setCurrent(update(f.node));
        f.user.enabled = false;
        await reservation.settle(async () => true, () => {
            entered.resolve();
            return finalCheck.promise;
        });
        return { status: 'applied' };
    }), { allowStaleUnlock: false });
    let behindPush;
    try {
        await Promise.race([held.promise, owner]);
        f.sync.schedulePush(id);
        await tick(); // Real setImmediate push has read the original eligible card.
        assert.deepEqual(f.events, ['apply acquire']);
        queued.resolve();
        await Promise.race([entered.promise, owner]);
        behindPush = withNodes([id], async () => {});
        await tick();
        assert.deepEqual(f.events, ['apply acquire']);
        assert.ok(f.runtime.has(f.user.userId));
    } finally {
        queued.resolve();
        finalCheck.resolve(true);
        await Promise.allSettled([owner, behindPush]);
    }
    assert.deepEqual(await owner, { status: 'applied' });
    await behindPush;
    const synced = change === 'still eligible';
    assert.deepEqual(f.events, ['apply acquire', 'apply release', 'fresh card',
        ...(synced ? ['sync admission', 'user snapshot', '/sync', 'health publication'] : [])]);
    assert.equal(f.runtime.has(f.user.userId), !synced);
});

test('CertWatch drops an obsolete TLS push and can push a later rotation when eligible again', bounded, async t => {
    const f = fixture(t, { managed: true, certMtime: 1 });
    const messages = t.mock.method(logger, 'info');
    await f.sync.checkPanelCertRotation(); // Seed the watcher without a push.
    f.setCertMtime(2);
    let watch;
    await withNodes([id], async () => {
        watch = f.sync.checkPanelCertRotation();
        await tick();
        assert.deepEqual(f.events, []);
        f.setCurrent({ ...f.node, xray: { ...f.node.xray, tlsSource: 'manual' } });
    });
    await watch;
    assert.deepEqual(f.events, ['fresh card']);
    assert.equal(messages.mock.calls.some(({ arguments: [line] }) => line.startsWith('[CertWatch] Pushed renewed cert')), false);
    f.setCurrent(f.node);
    await f.sync.checkPanelCertRotation();
    assert.deepEqual(f.events, ['fresh card']);
    f.setCertMtime(3);
    await f.sync.checkPanelCertRotation();
    assert.deepEqual(f.events.slice(1), ['fresh card', 'sync admission', 'user snapshot', '/sync', 'health publication']);
});

test('AutoPush rechecks eligibility again when standalone Sync acquires Apply', bounded, async t => {
    const f = fixture(t);
    f.setApplyCard({ ...f.node, cascadeRole: 'bridge' });
    f.sync.schedulePush(id);
    await tick();
    assert.deepEqual(f.events, ['fresh card', 'apply acquire', 'fresh card', 'apply release']);
});

test('CertWatch retries a retained-writer refusal on a later tick', bounded, async t => {
    const f = fixture(t, { managed: true, certMtime: 1 });
    const warnings = t.mock.method(logger, 'warn');
    await f.sync.checkPanelCertRotation();
    f.setCertMtime(2);
    f.setRetained({ cutoverNodes: [id] });
    await f.sync.checkPanelCertRotation();
    assert.deepEqual(f.events, []);
    assert.ok(warnings.mock.calls.some(({ arguments: [line] }) => line.includes('REBUILD_AGENT_WRITER_BLOCKED')));
    f.setRetained(null);
    await tick();
    assert.deepEqual(f.events, []);
    await f.sync.checkPanelCertRotation();
    assert.deepEqual(f.events, ['fresh card', 'sync admission', 'user snapshot', '/sync', 'health publication']);
});

test('retained cutover blocks setup, refresh, and both Sync branches before effects', bounded, async t => {
    const f = fixture(t);
    f.setRetained({ cutoverNodes: [id] });
    await assert.rejects(f.setup.reloadCcAgent(f.node, f.ssh), blocked);
    await assert.rejects(f.setup.setupXrayNodeWithAgent(f.node), blocked);
    await assert.rejects(f.setup.installCCAgent(f.node, f.fixtureToken, '', false, unused), blocked);
    await assert.rejects(f.sync.updateNodeConfig(f.node), blocked);
    f.setCurrent({ ...f.node, cascadeRole: 'relay' });
    await assert.rejects(f.sync.updateNodeConfig(f.node), blocked);
    assert.deepEqual(f.events, []);
    f.setRetained(null);
    const kitError = new Error('fixture kit refused');
    f.failKit(kitError);
    f.setCurrent(f.node);
    await locks.makeLocks().run(() => withNodes([id], async nodeLockFor => {
        assert.deepEqual(await f.setup.setupXrayNodeWithAgent(f.node, { nodeLock: nodeLockFor(id) }), {
            success: false, error: kitError.message, logs: [kitError.message],
        });
    }));
    assert.deepEqual(f.events, ['apply acquire', 'setup dependency read', 'install admission', 'apply release']);
});

test('retained cutover drops stock disable fanout; clearance alone does not reconcile', bounded, async t => {
    const f = fixture(t, { managed: true });
    t.mock.method(f.sync, 'kickUser', async () => {});
    f.setRetained({ cutoverNodes: [id, peer] });
    const deletion = t.mock.method(f.sync, 'removeXrayUser');
    assert.equal(await f.sync.disableUser(f.user, 'traffic'), true);
    assert.equal(await deletion.mock.calls[0].result, false);
    assert.equal(f.user.enabled, false);
    assert.equal(f.runtime.has(f.user.userId), true);
    assert.deepEqual(f.events, []);
    f.setRetained(null); // Modeled, independently verified clearance; not an unlock action.
    await tick();
    assert.equal(f.runtime.has(f.user.userId), true, 'no deferred delta');
    assert.equal(await f.sync.updateNodeConfig(f.node), true);
    assert.equal(f.runtime.has(f.user.userId), false);
    assert.deepEqual(f.events, ['fresh card', 'sync admission', 'user snapshot', '/sync', 'health publication']);
});

test('queued user removal waits for the original cutover handback acknowledgement', bounded, async t => {
    const f = fixture(t, { managed: true });
    // Only the settlement proofs are modeled. Keep the actual Apply -> nodes
    // nesting and its exact outer lock handback.
    const finalCheck = withResolversForTest();
    const entered = withResolversForTest();
    let delta;
    const owner = locks.makeLocks().run((_verify, retain) => withNodes([peer, id], async () => {
        const reservation = await locks.cutoverOwner(retain).promote({
            scope: 'fixture', operationId: randomUUID(), fenceId: randomUUID(), planDigest: 'a'.repeat(64),
        }, [id, peer]);
        await reservation.settle(async () => true, () => {
            entered.resolve();
            return finalCheck.promise;
        });
        f.user.enabled = false;
        delta = f.sync.removeXrayUser(f.node, f.user);
        return { status: 'applied' };
    }), { allowStaleUnlock: false });
    try {
        await Promise.race([entered.promise, owner]);
        await tick();
        assert.equal(await Promise.race([delta, Promise.resolve('waiting')]), 'waiting');
        assert.equal(f.runtime.has(f.user.userId), true);
    } finally { finalCheck.resolve(true); await owner; }
    assert.equal(await delta, true);
    assert.deepEqual(f.events, ['apply acquire', 'apply release', 'fresh card', 'user snapshot', '/users/disabled']);
    assert.equal(f.runtime.has(f.user.userId), false);
});

for (const scenario of ['unchanged grant', 'unassigned grant', 'changed UUID', 'restored assignment']) test(`queued ${scenario} is checked against current assignment after cutover`, bounded, async t => {
    const f = fixture(t, { managed: true });
    let delta;
    await locks.makeLocks().run((_verify, retain) => withNodes([id, peer], async () => {
        if (scenario === 'restored assignment') {
            f.user.enabled = false;
            delta = f.sync.removeXrayUser(f.node, f.user);
        } else {
            f.runtime.delete(f.user.userId);
            delta = f.sync.addXrayUser(f.node, f.user);
        }
        const reservation = await locks.cutoverOwner(retain).promote({
            scope: 'fixture', operationId: randomUUID(), fenceId: randomUUID(), planDigest: 'a'.repeat(64),
        }, [id, peer]);
        if (scenario === 'unassigned grant') f.user.assigned = false;
        if (scenario === 'changed UUID') f.user.xrayUuid = randomUUID();
        if (scenario === 'restored assignment') f.user.enabled = true;
        await reservation.settle(async () => true, async () => true);
        return { status: 'applied' };
    }), { allowStaleUnlock: false });
    const valid = scenario === 'unchanged grant';
    assert.equal(await delta, valid);
    assert.equal(f.runtime.has(f.user.userId), valid || scenario === 'restored assignment');
    assert.deepEqual(f.events, ['apply acquire', 'apply release', 'fresh card', 'user snapshot', ...(valid ? ['/users'] : [])]);
});

test('lost cutover delete acknowledgement does not admit any already queued classic writers', bounded, async t => {
    const f = fixture(t, { managed: true, loseCutoverDeleteAck: true });
    const deltas = [];
    const owner = locks.makeLocks().run((_verify, retain) => withNodes([id, peer], async () => {
        // Both requests are waiting before promotion, not resubmitted after it.
        deltas.push(f.sync.removeXrayUser(f.node, f.user), f.sync.removeXrayUser(f.node, f.user));
        const reservation = await locks.cutoverOwner(retain).promote({
            scope: 'fixture', operationId: randomUUID(), fenceId: randomUUID(), planDigest: 'a'.repeat(64),
        }, [id, peer]);
        await reservation.settle(async () => true, async () => true);
        f.user.enabled = false;
        return { status: 'applied' };
    }), { allowStaleUnlock: false });
    await assert.rejects(owner, { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED' });
    const newWriter = f.sync.removeXrayUser(f.node, f.user);
    assert.deepEqual(await Promise.all(deltas), [false, false]);
    assert.equal(await newWriter,true);
    assert.deepEqual(f.events, ['apply acquire', 'apply release', '/users/disabled']);
    assert.equal(f.runtime.has(f.user.userId), false);
});

for (const reason of ['REBUILD_AGENT_WRITER_BLOCKED', 'REBUILD_BUSY']) {
    test(`REST forced Sync reports pre-admission ${reason} rather than started`, bounded, async t => {
        const f = fixture(t);
        const request = f.mountSync();
        if (reason === 'REBUILD_AGENT_WRITER_BLOCKED') f.setRetained({ cutoverNodes: [id, peer] });
        const invoke = async () => {
            const response = await request();
            assert.equal(response.status, 409);
            assert.equal(response.body.code, reason);
            assert.notEqual(response.body.success, true);
            assert.ok(!f.events.includes('sync admission'));
            assert.ok(!f.events.includes('/sync'));
        };
        if (reason === 'REBUILD_BUSY') await locks.makeLocks().run(invoke);
        else await invoke();
    });
}

test('REST forced Sync waits for the existing lease but acknowledges before remote completion', bounded, async t => {
    const f = fixture(t, { managed: true });
    const gate = f.pauseSync();
    const request = f.mountSync();
    let response, replied = false;
    try {
        await withNodes([id], async () => {
            response = request().then(value => { replied = true; return value; });
            await tick();
            assert.equal(replied, false);
            assert.ok(!f.events.includes('sync admission'));
        });
        await gate.entered.promise;
        assert.equal((await response).status, 200);
        assert.ok(f.events.includes('sync admission'));
        assert.ok(!f.events.includes('health publication'));
    } finally {
        gate.release.resolve();
        await withNodes([id], async () => {});
        await response;
    }
    assert.equal(f.events.filter(x => x === '/sync').length, 1);
    assert.ok(f.events.includes('health publication'));
});

test('REST forced Sync does not report started or send when syncing status is unacknowledged', bounded, async t => {
    const f = fixture(t, { managed: true });
    f.unackStatus();
    assert.deepEqual(await f.mountSync()(), { status: 409, body: {
        code: 'REBUILD_NODE_SYNC_NOT_STARTED', error: 'Node sync was not started',
    } });
    assert.deepEqual(f.events, ['fresh card', 'sync admission']);
});

test('REST forced Sync works without Promise.withResolvers in the runtime', bounded, async t => {
    class RuntimePromise extends Promise { static withResolvers = undefined; }
    const f = fixture(t, { managed: true });
    const response = await f.mountSync(RuntimePromise)();
    assert.equal(response.status, 200);
    await withNodes([id], async () => {});
    assert.equal(f.events.filter(x => x === '/sync').length, 1);
});
