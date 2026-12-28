'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const entry = path.resolve(__dirname, '../../../index.js');

const probe = `
const assert = require('node:assert/strict');
const withResolversForTest = require(${JSON.stringify(require.resolve('../../../scripts/test-helpers/with-resolvers.cjs'))});
const Module = require('node:module');
const noIO = name => () => assert.fail('unexpected ' + name);
const net = require('node:net');
net.Socket.prototype.connect = noIO('network connect');
net.Server.prototype.listen = noIO('network listen');
const http = require('node:http');
const { EventEmitter } = require('node:events');
const admin = { _id: 'b'.repeat(24), username: 'startup-fixture', authVersion: 3 };
const adminSession = { authenticated: true, adminId: admin._id, adminUsername: admin.username, authVersion: admin.authVersion };
const requests = (app, method, url, headers = {}, body, session = adminSession) => new Promise(resolve => {
    const req = new http.IncomingMessage(new net.Socket());
    Object.assign(req, { url, method, headers, sessionID: 'startup-fixture',
        session: { ...session } });
    if (body) req.push(body);
    req.push(null);
    const res = new http.ServerResponse(req);
    res.end = bytes => resolve({ status: res.statusCode, body: String(res.getHeader('content-type')).startsWith('application/json')
        ? JSON.parse(String(bytes)) : String(bytes), cacheControl: res.getHeader('cache-control') });
    app(req, res);
});
const load = Module._load;
const ddl = { collections: [], indexes: [] };
const cron = new Map();
const startup = [];
let connect;
let overviewLoads = 0;
let secretReads = 0;
const relay = 'a'.repeat(24);
Module._load = function(id, parent) {
    if (id === 'dotenv') return { config() {
        if (process.env.DUMMY_DOTENV_CONFLICT) process.env.L2TP_MIGRATIONS_ENABLED = 'true';
    } };
    if (process.env.DUMMY_CONFLICT && (id === 'mongoose' || id === './src/utils/logger')) {
        assert.fail('application imported before validation: ' + id);
    }
    if (/l2tpModelIndexReadiness|l2tpMigrationBootstrap|createL2tpStartupLifecycle|productionPhysicalAuthority|createTopologyOperationRuntime|createL2tpPanelHost|topologyTestActivation|topologyTransferDrafts/.test(id)) {
        assert.fail('strict runtime imported: ' + id);
    }
    if (id === 'node-cron' && parent?.filename === process.argv[1]) return { schedule(expr, callback) {
        if (expr === '15,45 * * * * *') {
            const task = load.call(Module, id, parent).createTask(expr, callback);
            cron.set(expr, () => task.execute());
            return task;
        }
        cron.set(expr, callback);
        return { stop() {} };
    } };
    if (id === 'http' && parent?.filename === process.argv[1]) {
        return { createServer(app) {
            const server = new EventEmitter();
            server.listen = (...args) => {
                startup.push('listen');
                args.at(-1)();
                setImmediate(() => verify(app).catch(error => { console.error(error); process.exit(1); }));
            };
            return server;
        } };
    }
    if (id === './src/services/accessLogs/processService') return { start() { startup.push('access-logs'); } };
    if (id === '../../services/rebuildL2tpOverview') {
        overviewLoads++;
        return { createRebuildL2tpOverview: () => ({
            overview: async () => ({
                relays: [{ id: relay, name: 'Fixture relay', ip: '192.0.2.27', status: 'installed', bound: true, canRemove: true, canRevealPsk: true }],
                accounts: [{ login: 'fixture.user', enabled: true, consistent: true, canRevealPassword: true, addresses: [{ id: relay, ip: '10.66.0.8' }] }],
                canManageAccounts: true,
            }),
            revealPassword: () => { secretReads++; return 'reveal-fixture-only'; },
            revealPsk: () => { secretReads++; return 'reveal-fixture-only'; },
        }) };
    }
    if (id === '../../models/settingsModel' && parent?.filename.endsWith('/routes/panel/rebuildL2tp.js')) {
        return { findById: () => ({ select: () => ({ lean: async () => ({ deployment: { completed: true } }) }) }) };
    }
    if (id === '../models/adminModel' && parent?.filename.endsWith('/services/panelAdminSessions.js')) {
        // Keep real session validation and the ordinary Admin schema/DDL; only
        // its authority read in the session service is modeled.
        return { findById(id) {
            assert.equal(id, admin._id);
            return {
                read(pref) { assert.equal(pref, 'primary'); return this; },
                readConcern(level) { assert.equal(level, 'majority'); return this; },
                setOptions(options) { assert.deepEqual(options, { timeoutMS: 4000 }); return this; },
                lean() { return this; },
                async exec() { return { ...admin }; },
            };
        } };
    }
    const value = load.apply(this, arguments);
    if (id.endsWith('/modules/relay-l2tp')) return {
        ...value,
        registerModels: noIO('strict model catalog registration'),
        registerRoutes: noIO('L2TP route registration'),
        createTopologyDeploymentService: noIO('strict deployment coordinator'),
    };
    if (id === 'mongoose' && !connect) {
        const pending = withResolversForTest();
        value.connection._waitForConnect = () => pending.promise;
        value.Model.createCollection = async function() { ddl.collections.push(this.modelName); };
        value.Model.ensureIndexes = async function() { ddl.indexes.push(this.modelName); };
        connect = value.connect = async (uri, options) => {
            Object.assign(value.connection.config, options);
            value.connection.collection = () => ({ async indexes() { return []; }, async dropIndex() {} });
            value.connection.db = { databaseName: 'rebuild_startup_fixture', collection(name) {
                assert.equal(name, 'c3maindrift');
                return {
                    updateMany: noIO('reset of a retained Rebuild baseline'),
                    find({ _id: { $in } }, { readConcern, readPreference }) {
                        assert.deepEqual($in, [relay]);
                        assert.equal(readConcern.level, 'majority');
                        assert.equal(readPreference, 'primary');
                        return { toArray: async () => [{ _id: relay, status: 'matched' }] };
                    },
                };
            } };
            pending.resolve();
        };
    }
    if (id === './src/services/cacheService' && parent?.filename === process.argv[1]) {
        value.connect = async () => {
            const ordinary = ['Admin','ApiKey','CascadeLink','HyNode','HyUser','RebuildOperation','ServerGroup','Settings','StatsSnapshot','UaSnapshot','UserDevice'];
            assert.deepEqual(ddl.collections.sort(), ordinary);
            assert.deepEqual(ddl.indexes.sort(), ordinary);
            startup.push('cache');
            value.redis = { status: 'ready' };
        };
        value.getStats = async () => ({});
    }
    if (id === './src/models/hyUserModel') {
        value.find = () => ({ select: async () => [] });
        value.updateMany = async () => ({});
    }
    if (id === './src/models/hyNodeModel') value.updateMany = async () => ({});
    if (id === './src/models/settingsModel') value.get = async () => ({ deployment: { completed: true } });
    if (id === './src/services/homepageService') value.init = async () => { startup.push('homepage'); };
    if (id === './src/services/expireScheduler') value.init = async () => { startup.push('expiry'); };
    if (id === './src/services/syncService') {
        value.collectXrayAgentOnlineStates = async () => { startup.push('agent-poll'); };
    }
    if (id === '../services/cascadeService') value.getTopology = async () => ({ nodes: [], edges: [] });
    if (id === './src/services/cascadeService' && parent?.filename === process.argv[1]) {
        value.healthCheckRebuildReverse = async () => { startup.push('reverse-poll'); };
    }
    return value;
};
async function verify(app) {
    assert.deepEqual(startup, ['cache', 'homepage', 'expiry', 'listen', 'access-logs']);
    const drift = require(require('node:path').join(process.argv[1], '../src/services/mainDrift'));
    assert.deepEqual(await drift.listMainDrift([relay]), [{ nodeId: relay, status: 'matched' }]);
    await cron.get('*/5 * * * * *')();
    assert.equal(startup.at(-1), 'agent-poll');
    await cron.get('15,45 * * * * *')();
    assert.equal(startup.at(-1), 'reverse-poll');
    // No real sockets: use the application's mounted Express stack.
    const assertBlocked = async (method, url) => {
        const result = await requests(app, method, url);
        assert.equal(result.status, 409, url + ': ' + JSON.stringify(result));
        assert.equal(result.body.error.code, 'REBUILD_STRICT_DISABLED');
    };
    for (const [method, suffix] of [
        ['POST', 'topology/replace'], ['GET', 'topology/operations/dummy'],
        ['GET', 'topology/activation-policy'], ['POST', 'topology-test/resume-bindings'],
        ['POST', 'topology-transfer-drafts/import'], ['GET', 'links/auto-deploy-jobs/dummy'],
        ['POST', 'links/auto-deploy-jobs/dummy/settle-unadmitted-preparation'], ['GET', 'links/port-check'],
        ['POST', 'links/dummy/undeploy'],
        ['POST', 'route-groups'],
    ]) await assertBlocked(method, '/api/cascade/' + suffix);
    // Dedicated rebuild mutations are mounted before the old routes. A session
    // without a CSRF token reaches neither strict admission nor a DB writer.
    for (const [method, suffix] of [['POST','topology/deploy'],['POST','links'],['PUT','links/dummy'],['DELETE','links/dummy']]) {
        const result = await requests(app, method, '/api/cascade/' + suffix);
        assert.equal(result.status, 403); assert.equal(result.body.code, 'CSRF_TOKEN_INVALID');
    }
    assert.deepEqual((await requests(app,'GET','/api/cascade/rebuild/mode')).body,{mode:'rebuild'});
    const journalPath = '/api/cascade/rebuild/operations/11111111-1111-4111-8111-111111111111/journal';
    const actorless = { authenticated: true };
    // The entrypoint now rejects actorless sessions before mounting. Keep the
    // original 403/no-store assertion at the journal's own mounted boundary.
    assert.equal((await requests(app, 'GET', journalPath, {}, undefined, actorless)).status, 401);
    const fromRoot = Module.createRequire(process.argv[1]);
    const journalMount = fromRoot('express')();
    journalMount.use('/api/cascade', fromRoot('./src/middleware/auth'),
        fromRoot('./src/routes/cascadeRebuild').routerForRebuild({ service: {},
            operations: { get: noIO('actorless journal lookup') } }));
    const withoutActor = await requests(journalMount, 'GET', journalPath, {}, undefined, actorless);
    assert.equal(withoutActor.cacheControl, 'no-store');
    assert.equal(withoutActor.status, 403);
    const journal = await requests(app, 'GET', journalPath,
        { 'sec-fetch-site': 'cross-site' });
    assert.equal(journal.cacheControl, 'no-store');
    assert.equal(journal.status, 403); // authenticated, but outside the journal's session read scope
    assert.equal(overviewLoads, 0, 'overview service must not load at startup');
    await assertBlocked('GET', '/panel/l2tp/simple/overview');
    await assertBlocked('GET', '/panel/l2tp/');
    await assertBlocked('POST', '/panel/l2tp');
    await assertBlocked('GET', '/panel/nodes/dummy/l2tp/status');
    await assertBlocked('POST', '/panel/nodes/dummy/l2tp/install');
    assert.equal(overviewLoads, 0, 'stock requests must not load the rebuild overview');
    const secretUrl = '/panel/rebuild/relays/l2tp/accounts/reveal';
    const malformed = '{"login":';
    const rejected = await requests(app, 'POST', secretUrl, { 'content-type': 'application/json', 'content-length': String(malformed.length) }, malformed);
    assert.equal(rejected.status, 400);
    assert.equal(rejected.cacheControl, 'no-store');
    assert.equal(rejected.body.error.code, 'REBUILD_L2TP_REVEAL_INVALID_REQUEST');
    const preflight = await requests(app, 'OPTIONS', secretUrl, { origin: 'https://unit.example.invalid', 'access-control-request-method': 'POST' });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.cacheControl, 'no-store');
    const overview = await requests(app, 'GET', '/panel/l2tp', { 'accept-language': 'ru' });
    assert.equal(overview.status, 200);
    assert.equal(overview.cacheControl, 'no-store');
    assert.ok(overview.body.includes('id="rebuild-l2tp"'));
    const assetPath = require('node:path').resolve(process.argv[1], '../public/js/rebuild-l2tp.js');
    const assetVersion = require('node:crypto').createHash('sha256')
        .update(require('node:fs').readFileSync(assetPath)).digest('hex').slice(0, 16);
    assert.ok(overview.body.includes('<script src="/js/rebuild-l2tp.js?v=' + assetVersion + '" defer></script>'));
    assert.ok(overview.body.includes('/panel/nodes/' + relay + '#rebuild-l2tp-remove'));
    assert.ok(overview.body.includes('fixture.user') && overview.body.includes('10.66.0.8'));
    assert.ok(!overview.body.includes('reveal-fixture-only'));
    assert.equal(secretReads, 0);
    assert.equal(overviewLoads, 1);
    assert.equal((await requests(app, 'GET', '/health')).status, 200);
    assert.deepEqual(await requests(app, 'GET', '/api/cascade/topology'), {
        status: 200, body: { nodes: [], edges: [] }, cacheControl: 'no-store',
    });
    const { manageCascade } = require(require('node:path').join(process.argv[1], '../src/mcp/tools/cascade'));
    await assert.rejects(manageCascade({ action: 'delete' }), { code: 'REBUILD_STRICT_DISABLED' });
    console.log('REBUILD_CLASSIC_STARTUP_REACHED');
    process.exit(0);
}
require(process.argv[1]);
`;

function run(env = {}) {
    return spawnSync(process.execPath, ['-e', probe, entry], {
        env: {
            PATH: process.env.PATH, NODE_PATH: process.env.NODE_PATH,
            PANEL_DOMAIN: 'unit.example.invalid', ACME_EMAIL: 'unit@example.invalid',
            ENCRYPTION_KEY: 'x'.repeat(32), SESSION_SECRET: 'dummy',
            C3_REBUILD_ENABLED: 'true', USE_CADDY: 'true',
            ...env,
        }, encoding: 'utf8', timeout: 15000,
    });
}

test('rebuild rejects conflicts before application imports, including dotenv opt-ins', () => {
    for (const [key, value] of Object.entries({
        L2TP_EXECUTION_ENABLED: 'true', L2TP_MIGRATIONS_ENABLED: 'true',
        L2TP_PRODUCTION_EXECUTION_ENABLED: 'true', TOPOLOGY_TEST_EXECUTION_ENABLED: 'true',
        TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'true', TOPOLOGY_TEST_STARTUP_MODE: 'dedicated-runtime-v1',
        CLASSIC_TOPOLOGY_PRODUCTION_EXECUTION_ENABLED: 'true', CLASSIC_TOPOLOGY_LIFECYCLE_ENABLED: 'true',
        C3_REBUILD_ENABLED: '1', C3_SETTINGS: '/unused-mode-conflict.json', DUMMY_DOTENV_CONFLICT: '1',
    })) {
        const result = run({ DUMMY_CONFLICT: '1', [key]: value });
        assert.equal(result.status, 1, result.stderr);
        assert.match(result.stderr, /C3_REBUILD_ENABLED.*(?:exactly|conflicts with)/, key + ': ' + result.stderr);
        assert.doesNotMatch(result.stderr, /application imported before validation/);
    }
});

test('rebuild runs classic startup and agent poll with strict routes refused and only ordinary plus journal automatic DDL', () => {
    const result = run();
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /REBUILD_CLASSIC_STARTUP_REACHED/);
});

test('rebuild root skips migration, schema verification, runtime and owner enrollment', async () => {
    const { createL2tpRootLifecycle, createL2tpRuntimeLifecycleHook } = require('../l2tpRuntimeLifecycleHook');
    const forbidden = () => assert.fail('strict dependency entered');
    const env = { C3_REBUILD_ENABLED: 'true' };
    const root = createL2tpRootLifecycle({ env,
        createMigrationBootstrap: forbidden, ensureModelIndexes: forbidden,
        createRuntimeLifecycleHook: forbidden, createTopologyExecutionAuthority: forbidden });
    await assert.rejects(root.enrollTestOwnersAfterDatabase(), { code: 'REBUILD_STRICT_DISABLED' });
    await root.startAfterDatabase();
    await root.stop();
    assert.throws(() => createL2tpRuntimeLifecycleHook({ env, createStartupLifecycle: forbidden }), { code: 'REBUILD_STRICT_DISABLED' });
});

test('rebuild cannot enter the dormant classic config-writer bypass', async () => {
    const { withClassicNodeConfigWrite } = require('../../services/classicNodeConfigWrite');
    const options = { nodeId: 'dummy', kind: 'sync-xray' };
    await assert.rejects(withClassicNodeConfigWrite({ ...options, env: { C3_REBUILD_ENABLED: 'true' } },
        () => assert.fail('unfenced writer entered')), { code: 'REBUILD_WRITER_UNAVAILABLE' });
    assert.equal(await withClassicNodeConfigWrite({ ...options, env: {} }, () => 'existing classic'), 'existing classic');
});
