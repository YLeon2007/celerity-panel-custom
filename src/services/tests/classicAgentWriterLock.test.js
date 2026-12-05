'use strict';

// Exercise shipped entrypoints with the real process-local queue and modeled
// collection, SSH, TCP readiness and agent HTTP boundaries. No network I/O.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { EventEmitter } = require('node:events');
const { readFileSync } = require('node:fs');
const { compileFunction } = require('node:vm');
const { setImmediate: tick } = require('node:timers/promises');
const mongoose = require('mongoose');
const locks = require('../rebuildLocks');
const { buildAgentConfig } = require('../buildAgentConfig');
const { withNodes, nodeLockVerifier } = locks;
const id = '507f1f77bcf86cd799439011';
const peer = '507f1f77bcf86cd799439012';
const unrelated = '507f1f77bcf86cd799439013';
const agentPath = '/etc/cc-agent/config.json';
const blocked = { code: 'REBUILD_AGENT_WRITER_BLOCKED' };
const main = { inbounds: [], outbounds: [], routing: { rules: [] } };
const unused = () => assert.fail('unmodeled effect');
const logger = { debug() {}, info() {}, error() {}, warn() {} };

function load(path, deps, real = []) {
    const filename = require.resolve(path);
    const mod = { exports: {} };
    const requireDep = name => {
        if (Object.hasOwn(deps, name)) return deps[name];
        if (real.includes(name)) return require(name.startsWith('./') ? name.replace('./', '../') : name);
        assert.fail(`Unexpected dependency ${name} from ${path}`);
    };
    compileFunction(readFileSync(filename, 'utf8'), ['require', 'module'], { filename })(requireDep, mod);
    return mod.exports;
}

function fixture(t, { managed = false } = {}) {
    t.mock.method(require('../rebuildMode'), 'isRebuildEnabled', () => true);
    const events = [];
    let row, retained = null, current, uploadGate, socketGate, kitFailure;
    const fixtureToken = 'fixture-agent-bearer';
    const node = { _id: id, type: 'xray', cascadeRole: managed ? 'relay' : 'standalone', ip: '192.0.2.1',
        name: 'fixture', ssh: { password: 'fixture-only' }, xray: { agentToken: fixtureToken, extraInbounds: [] } };
    current = node;
    const event = label => {
        assert.ok(nodeLockVerifier(id)(), `missing node lock during ${label}`);
        events.push(label);
    };
    const store = {
        async insertOne(value) { assert.equal(row, undefined); row = value; events.push('apply acquire'); return { acknowledged: true }; },
        async findOne(query) {
            if (query.cutover) return retained;
            assert.ok(row && row.token === query.token, 'must verify the original Apply generation');
            return row;
        },
        async deleteMany(query) {
            assert.ok(row && query.token === row.token, 'must release the original Apply generation');
            assert.equal(nodeLockVerifier(id)(), false, 'release the node before Apply');
            row = undefined;
            events.push('apply release');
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
        findById(key) { assert.equal(String(key), id); event('fresh card'); return query(current); },
        find() { return query([]); },
        async updateOne() { event('sync admission'); },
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
        './xraySetupRuntime': {}, './offlineAgentKit': { async loadSelectedKit() { event('install admission'); throw kitFailure; } },
        './accessLogs/provisionService': { async buildNodeAccessLogsConfig() { event('access logs read'); return { enabled: false }; } },
        net: { createConnection() {
            event('agent TCP probe');
            const socket = Object.assign(new EventEmitter(), { destroy() {} });
            if (socketGate) { socketGate.entered.resolve(); socketGate.release.promise.then(() => socket.emit('connect')); }
            else queueMicrotask(() => socket.emit('connect'));
            return socket;
        } },
    }, ['fs', 'path', './sshExecStdin', './buildAgentConfig', './rebuildLocks']);
    const inert = Object.fromEntries(['./rebuildRelayCounts', './rebuildNodeDeleteGuard', './rebuildAccountExitGuard',
        './rebuildRelayBackendStore', './rebuildExit', './rebuildExtraInboundExitStore'].map(name => [name, {}]));
    const guard = load('../rebuildRelayRoleGuard', { ...inert, '../middleware/i18n': {}, '../models/hyNodeModel': Node,
        './rebuildRelayAccountsStore': { async assertNoPendingRelayAccounts() { assert.ok(row); } },
        '../modules/relay-l2tp/models/relayL2tpStateModel': { findOne: () => query(null) },
        './rebuildClientConfigOwnership': {},
    }, ['./rebuildMode', './rebuildLocks']);
    const sync = load('../syncService', {
        '../models/hyNodeModel': Node, '../models/hyUserModel': { find() { event('user snapshot'); return query([]); } },
        '../models/settingsModel': {}, '../models/cascadeLinkModel': { find: () => query([]), exists: async () => false },
        '../modules/relay-l2tp/models/relayL2tpStateModel': { exists: async () => false },
        '../modules/relay-l2tp/domain/l2tpXrayConfigMerge': {}, './topologyConfigOwnership': {},
        './classicNodeConfigWrite': {}, './classicL2tpConfigComposition': {}, './classicAppliedConfig': {
            MAIN: 'main', BRIDGE: 'bridge', readClassicProfile: async transport => JSON.parse((await transport.exec('read')).stdout),
            selectClassicMain: () => ({ compose: v => v, forward: [] }),
        },
        './cascadeService': { async _applyClassicL2tpPathIngress() {} },
        '../modules/relay-l2tp/domain/l2tpExecutionAuthorization': {},
        './nodeSSH': class {
            async connect() { event('SSH connect'); }
            disconnect() { event('SSH close'); }
            exec(...args) { return ssh.exec(...args); }
            uploadContent(...args) { return ssh.uploadContent(...args); }
        },
        './configGenerator': { generateXrayConfigWithApi: () => JSON.stringify(main) },
        '../utils/vlessEncryption': { versionError: () => null }, './vlessServerConfig': { loadVlessServerKeys: v => v },
        './cacheService': {}, '../utils/helpers': { async invalidateNodesCache() {} }, '../utils/logger': logger,
        '../../config': {}, './webhookService': {}, './nodeSetup': setup, '../utils/agentOnlineState': {}, '../utils/xrayClientConnections': {},
        './rebuildRelayRoleGuard': guard, './rebuildClientConfigOwnership': { rebuildManagesClientConfig: async n => n.cascadeRole === 'relay' },
        axios: async ({ method, url, headers }) => {
            const path = new URL(url).pathname;
            assert.ok(headers.Authorization === `Bearer ${fixtureToken}`, 'dispatch must preserve the current bearer');
            if (method !== 'GET') event(path);
            return { status: 200, data: path === '/xray-health' ? { xray_status: 'online' } : {} };
        },
    }, ['https', 'node:perf_hooks', './rebuildLocks', './rebuildMode']);
    const gate = () => ({ entered: Promise.withResolvers(), release: Promise.withResolvers() });
    return { node, ssh, setup, sync, guard, events, fixtureToken,
        setRetained(value) { retained = value; }, setCurrent(value) { current = value; },
        pauseUpload() { return uploadGate = gate(); }, pauseSocket() { return socketGate = gate(); },
        failKit() { kitFailure = new Error('fixture kit refused'); },
    };
}

const bounded = { timeout: 3000 };

test('standalone and same-context detached refresh wait for serial ownership; explicit join is node- and generation-bound', bounded, async t => {
    const f = fixture(t);
    const refresh = (node = f.node, token) => (f.setup.refreshAgentConfig || f.setup.reloadCcAgent)(node, f.ssh, token);
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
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
        assert.deepEqual(f.events, ['fresh card', 'apply acquire', 'fresh card', 'sync admission', 'user snapshot', 'user snapshot',
            'SSH connect', 'main read', 'main upload', 'access logs read', 'agent upload', 'agent chmod', 'agent restart', 'agent TCP probe']);
    } finally { gate.release.resolve(); await Promise.allSettled([sync, next]); }
    assert.equal(await sync, true);
    assert.deepEqual(f.events.slice(14, 18), ['SSH close', '/restart', '/sync', 'health publication']);
    assert.deepEqual(f.events.slice(18).sort(), ['apply release', 'next serial owner']);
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
    assert.deepEqual(f.events, ['fresh card', 'sync admission', 'user snapshot', 'user snapshot', '/sync', 'health publication']);
});

test('retained cutover blocks setup, refresh, and both Sync branches before effects', bounded, async t => {
    const f = fixture(t);
    f.setRetained({ cutoverNodes: [id] });
    await assert.rejects(f.setup.reloadCcAgent(f.node, f.ssh), blocked);
    await assert.rejects(f.setup.setupXrayNodeWithAgent(f.node), blocked);
    await assert.rejects(f.setup.installCCAgent({}, f.node, f.fixtureToken, '', false, unused), blocked);
    await assert.rejects(f.sync.updateNodeConfig(f.node), blocked);
    f.setCurrent({ ...f.node, cascadeRole: 'relay' });
    await assert.rejects(f.sync.updateNodeConfig(f.node), blocked);
    assert.deepEqual(f.events, []);
    f.setRetained(null);
    f.failKit();
    await withNodes([id], async nodeLockFor => {
        assert.equal((await f.setup.setupXrayNodeWithAgent(f.node, { nodeLock: nodeLockFor(id) })).success, false);
    });
    assert.deepEqual(f.events, ['install admission']);
});
