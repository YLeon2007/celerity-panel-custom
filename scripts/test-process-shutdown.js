'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { createRequire } = require('node:module');
const { validateRebuildMode } = require('../src/services/rebuildMode');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'index.js'), 'utf8');
const flush = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };
function deferred() { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; }
function harness({ httpPending = false, httpError = null, realPool = false, env = {} } = {}) {
    const drain = deferred();
    const calls = [];
    const timers = new Set();
    let now = 0;
    const timer = {
        setTimeout(fn, delay) { const handle = { fn, at: now + delay, unref() { this.unreferenced = true; return this; } }; timers.add(handle); return handle; },
        clearTimeout(handle) { timers.delete(handle); },
    };
    const process = new EventEmitter();
    process.env = { ...env };
    process.exit = code => calls.push(`exit:${code}`);
    const server = { close(done) { calls.push('http-close'); if (!httpPending) done(httpError); }, closeAllConnections() { calls.push('http-force'); } };
    const poolModule = { exports: {} };
    if (realPool) {
        // Import the actual singleton BEFORE the root signal handlers, exactly
        // as index -> syncService -> NodeSSH -> sshPoolService does in production.
        vm.runInNewContext(fs.readFileSync(path.join(root, 'src/services/sshPoolService.js'), 'utf8'), {
            module: poolModule, process,
            require(name) {
                if (name === 'ssh2') return { Client: class {} };
                if (name === '../utils/logger') return { info() {}, debug() {} };
                if (name === './cryptoService') return {};
                return createRequire(path.join(root, 'src/services/sshPoolService.js'))(name);
            },
            setInterval() { return {}; }, clearInterval() {},
            setTimeout: timer.setTimeout, clearTimeout: timer.clearTimeout,
        });
    } else poolModule.exports = { beginDrain() {}, closeAll() { calls.push('pool-close'); } };
    const context = {
        sshPool: poolModule.exports,
        require: createRequire(path.join(root, 'index.js')),
        process, setTimeout: timer.setTimeout, clearTimeout: timer.clearTimeout,
        logger: { info() {}, debug() {}, error(...args) { calls.push(`error:${args.join(' ')}`); }, warn(...args) { calls.push(`warn:${args.join(' ')}`); } },
        l2tpRootLifecycle: { stop() { calls.push('worker-stop'); return drain.promise; } },
        backupService: { async stopRestoreWrites() {} },
        cacheService: { isConnected: () => true, redis: { async quit() { calls.push('redis-quit'); } } },
        mongoose: { models: {}, async disconnect() { calls.push('mongo-disconnect'); } },
        startServer() {}, databaseReady: null, bootstrapSignal: undefined,
        rebuildEnabled: validateRebuildMode(process.env),
        bootstrapSignalHandlers: new Map(),
    };
    vm.createContext(context);
    const shutdownStart = source.indexOf('// Graceful shutdown');
    const shutdownEnd = source.indexOf('// End graceful shutdown registration;');
    assert.ok(shutdownStart >= 0 && shutdownEnd > shutdownStart, 'exact synchronous shutdown section must exist');
    vm.runInContext(source.slice(shutdownStart, shutdownEnd).replace('const activeServers = [];', 'const activeServers = [server];'), Object.assign(context, { server }));
    return { calls, drain, process, timers, context, start() {
        vm.runInContext(source.slice(source.indexOf('async function startServer()'), source.indexOf('function setupWebSocketServer(')), context);
        return context.startServer();
    }, async advance(ms) {
        now += ms;
        for (const handle of [...timers]) if (handle.at <= now) { timers.delete(handle); handle.fn(); }
        await flush();
    } };
}
function setupClassicJobs(h, services = {}) {
    const jobs = [];
    h.context.cron = { schedule(expression, work) {
        const job = { expression, work, stop() { h.calls.push('cron-stop'); } };
        jobs.push(job); return job;
    } };
    h.context.syncService = services.syncService || {};
    h.context.statsService = services.statsService || {};
    h.context.rebuildEnabled = false;
    vm.runInContext(source.slice(source.indexOf('function setupCronJobs()'), source.indexOf('/**\n * Clean logs older')), h.context);
    h.context.setupCronJobs();
    return jobs;
}

test('SIGTERM does not force exit at the old 10-second deadline while worker drain is pending', async () => {
    const h = harness(); h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.filter(c => c === 'worker-stop').length, 1);
    await h.advance(10001);
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false, h.calls.join(','));
    assert.equal(h.calls.includes('mongo-disconnect'), false);
    h.drain.resolve(); await flush();
    assert.deepEqual(h.calls.filter(c => !c.startsWith('error:')), ['http-close', 'worker-stop', 'pool-close', 'redis-quit', 'mongo-disconnect', 'exit:0']);
    assert.equal(h.timers.size, 0, 'success must clear every shutdown deadline');
});
test('HTTP close failure cannot abandon the worker drain', async () => {
    const h = harness({ httpError: new Error('HTTP close failed') });
    h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false, h.calls.join(','));
    h.drain.resolve(); await flush();
    assert.equal(h.calls.at(-1), 'exit:1');
});
test('shutdown during database connect does not start runtime or HTTP preparation later', async () => {
    const h = harness(); const connected = deferred();
    h.context.connectMongo = () => connected.promise;
    h.context.l2tpRootLifecycle.startAfterDatabase = async () => h.calls.push('runtime-start');
    h.context.cacheService.connect = async () => { h.calls.push('http-prepare'); throw new Error('must not accept'); };
    const start = h.start(); h.process.emit('SIGTERM'); await flush();
    connected.resolve(); await start;
    assert.equal(h.calls.includes('runtime-start'), false, h.calls.join(','));
    assert.equal(h.calls.includes('http-prepare'), false);
    h.drain.resolve(); await flush();
});
test('no secondary MAIN flag can bypass the majority reset when Rebuild is disabled', async () => {
    const h = harness({ env: { C3_REBUILD_ENABLED: 'false', C3_MAIN_DRIFT: '1' } }); const reset = deferred();
    const drift = require('../src/services/mainDrift');
    h.context.connectMongo = async () => h.calls.push('connect');
    h.context.mongoose.connection = { db: { collection(name) {
        assert.equal(name, 'c3maindrift');
        return { updateMany(filter, update, options) {
            assert.deepEqual(filter, {});
            assert.equal(options.writeConcern.w, 'majority');
            assert.equal(update.$set.source, 'mode-disabled');
            h.calls.push('reset');
            return reset.promise;
        } };
    } } };
    h.context.l2tpRootLifecycle.startAfterDatabase = async () => {
        assert.equal(await drift.beginMainWrite(['node']), null);
        h.calls.push('runtime-start');
        throw new Error('end offline startup probe');
    };
    const start = h.start();
    await flush();
    try { assert.deepEqual(h.calls, ['connect', 'reset']); }
    finally {
        reset.resolve({ acknowledged: true, matchedCount: 1, modifiedCount: 1, upsertedCount: 0, upsertedId: null });
        h.drain.resolve(); await start;
    }
    assert.ok(h.calls.includes('runtime-start'));
});

function serveMode(db, { enabled = false, reset } = {}) {
    const h = harness({ env: { C3_REBUILD_ENABLED: String(enabled), USE_CADDY: 'true' } });
    const originalRequire = h.context.require;
    const listener = { listen(_port, ...args) { h.calls.push('http-listen'); args.at(-1)(); }, close(done) { done(); } };
    const modules = {
        http: { createServer(app) { assert.equal(app, h.context.app); return listener; } },
        './src/models/settingsModel': { get: async () => ({ deployment: { completed: true } }) },
        './src/models/userDeviceModel': {},
        './src/services/accessLogs/processService': { start() {} },
        './src/services/accessLogs/clickhouseService': { isConfigured: async () => false },
    };
    Object.assign(h.context, {
        app: {}, config: {}, classicSettings: enabled ? undefined : { listenAddress: '127.0.0.1' },
        classicStartupComplete: false, setupWebSocketServer(server) { assert.equal(server, listener); },
        require(name) { return Object.hasOwn(modules, name) ? modules[name] : originalRequire(name); },
        setupCronJobs() {}, initSessionMiddleware() {}, async reloadSettings() {},
        homepageService: { async init() {} }, expireScheduler: { async init() {} },
        HyUser: { find: () => ({ select: async () => [] }), updateMany: async () => ({ modifiedCount: 0 }) },
        HyNode: { updateMany: async () => ({ modifiedCount: 0 }) },
    });
    h.context.connectMongo = async () => {};
    h.context.mongoose.connection = { db: { collection(name) {
        const rows = db.collection(name);
        return { ...rows, updateMany(filter, update, options) {
            const apply = () => rows.updateMany(filter, update, options);
            if (Object.keys(filter).length !== 0) return apply();
            assert.equal(update.$set.source, 'mode-disabled');
            assert.equal(options.timeoutMS, 2000);
            assert.equal(options.writeConcern.w, 'majority');
            h.calls.push('reset');
            return reset ? reset(apply) : apply();
        } };
    } }, collection: () => ({ async dropIndex() {}, indexes: async () => [] }) };
    h.context.l2tpRootLifecycle.startAfterDatabase = async () => h.calls.push('runtime-start');
    h.context.cacheService.connect = async () => {};
    return h;
}
const modeFixture = t => require('../src/services/tests/helpers/mainDriftWriterFixture').mainDriftWriterFixture(t);
const modeRoute = tag => ({ routing: { rules: [{ type: 'field', outboundTag: tag }] } });
async function seedModeBaseline(drift, id = 'node') {
    const image = modeRoute('original');
    const ticket = await drift.beginMainWrite([id], { operationId: 'mode-test-publish' });
    assert.ok(ticket);
    await drift.confirmMainWrite(ticket, id, image);
    return image;
}
const modeWarnings = h => h.calls.filter(call => call.startsWith('warn:') && call.includes('C3_MAIN_DRIFT_MARK_UNCONFIRMED'));
const modeAttempts = h => h.calls.filter(call => call === 'reset').length;
const retryTimers = h => [...h.timers].filter(timer => timer.unreferenced);
async function stopMode(h) { h.process.emit('SIGTERM'); h.drain.resolve(); await flush(); }

test('failed disabled-mode reset warns and admits HTTP and a Classic writer without waiting for the retry', async t => {
    const { db, drift, events } = modeFixture(t);
    const pending = deferred();
    let attempts = 0;
    const h = serveMode(db, { reset() {
        if (++attempts === 1) throw new Error('private-mongo-fixture-detail');
        return pending.promise;
    } });
    try {
        h.drain.resolve();
        await h.start();
        assert.equal(modeWarnings(h).length, 1);
        assert.equal(h.calls.some(call => call.includes('private-mongo-fixture-detail')), false);
        assert.deepEqual(h.calls.filter(call => !call.startsWith('warn:')), ['reset', 'runtime-start', 'http-listen']);
        assert.equal(h.context.classicStartupComplete, true);
        assert.equal(retryTimers(h).length, 1);
        await h.advance(retryTimers(h)[0].at);
        assert.equal(modeAttempts(h), 2);
        assert.equal(retryTimers(h).length, 0, 'do not schedule another retry until the in-flight one settles');
        const { fixture, MAIN } = require('../src/services/tests/cascadeLegacyWriterFixture');
        const f = fixture(), node = f.nodes[0];
        const key = f.key(node._id, MAIN), prior = f.files.get(key);
        assert.equal(await f.sync.updateXrayNodeConfig(node), true);
        assert.notEqual(f.files.get(key), prior);
        assert.ok(f.events.some(event => event.kind === 'upload' && event.file === MAIN));
        assert.equal(f.locks.size, 0);
        assert.equal(drift.isMainDriftEnabled(), false);
        assert.deepEqual(events, []);
    } finally { pending.resolve({ acknowledged: false }); await stopMode(h); }
});

test('lost disabled-mode reset ACK retries once after the pause and stops after a confirmed reset', async t => {
    const { db, drift, rows } = modeFixture(t);
    await seedModeBaseline(drift);
    let attempts = 0;
    const h = serveMode(db, { async reset(apply) {
        const ack = await apply();
        if (++attempts === 1) throw new Error('fixture ACK lost after application');
        return ack;
    } });
    h.drain.resolve();
    await h.start();
    try {
        assert.equal(modeWarnings(h).length, 1);
        assert.equal(rows.get('node').status, 'unknown');
        assert.equal(Object.hasOwn(rows.get('node'), 'expected'), false);
        const first = rows.get('node').revision;
        const [timer] = retryTimers(h);
        assert.ok(timer.at > 0);
        await h.advance(timer.at - 1);
        assert.equal(modeAttempts(h), 1);
        await h.advance(1);
        assert.equal(modeAttempts(h), 2);
        assert.notEqual(rows.get('node').revision, first);
        assert.equal(rows.get('node').status, 'unknown');
        assert.equal(modeWarnings(h).length, 1);
        assert.deepEqual(retryTimers(h), []);
        await h.advance(10 * timer.at);
        assert.equal(modeAttempts(h), 2);
    } finally { await stopMode(h); }
});

for (const during of ['pause', 'retry']) test(`shutdown during disabled-mode reset ${during} stops admission and drains only running work`, async t => {
    const { db } = modeFixture(t), retry = deferred();
    let attempts = 0;
    const h = serveMode(db, { reset() { return ++attempts === 1 ? { acknowledged: false } : retry.promise; } });
    h.drain.resolve();
    await h.start();
    const [timer] = retryTimers(h);
    if (during === 'retry') await h.advance(timer.at);
    try {
        await stopMode(h);
        assert.equal(h.timers.has(timer), false);
        if (during === 'pause') {
            timer.fn(); // Simulate a callback already dequeued when the signal arrived.
            assert.equal(h.calls.at(-1), 'exit:0');
        } else {
            assert.equal(h.calls.includes('mongo-disconnect'), false);
            assert.equal(h.calls.some(call => call.startsWith('exit:')), false);
        }
    } finally { retry.resolve({ acknowledged: false }); await flush(); }
    await h.advance(2 * timer.at);
    assert.equal(modeAttempts(h), during === 'retry' ? 2 : 1);
    assert.deepEqual(retryTimers(h), []);
    assert.deepEqual(h.calls.slice(-2), ['mongo-disconnect', 'exit:0']);
});

for (const viaOff of [false, true]) test(`MAIN baseline ${viaOff ? 'is invalidated across ON → OFF → ON' : 'survives ON restart and detects an external route change'}`, async t => {
    const { db, drift, rows } = modeFixture(t);
    const old = serveMode(db, { enabled: true });
    old.drain.resolve();
    await old.start();
    const original = await seedModeBaseline(drift);
    const published = structuredClone(rows.get('node'));
    await stopMode(old);
    assert.equal(modeAttempts(old), 0);
    if (viaOff) {
        const off = serveMode(db);
        off.drain.resolve();
        await off.start();
        assert.equal(modeAttempts(off), 1);
        assert.equal(drift.isMainDriftEnabled(), false);
        assert.equal(rows.get('node').status, 'unknown');
        assert.equal(Object.hasOwn(rows.get('node'), 'expected'), false);
        await stopMode(off);
    }
    drift.configureMainDrift(undefined, { enabled: false }); // Drop only process-local state.
    const on = serveMode(db, { enabled: true });
    on.drain.resolve();
    try {
        await on.start();
        assert.equal(modeAttempts(on), 0);
        if (!viaOff) {
            assert.deepEqual(rows.get('node'), published);
            await drift.readMainForDrift('node', async () => original);
            assert.equal((await drift.listMainDrift(['node']))[0].status, 'matched');
        }
        const changed = modeRoute('changed-off-panel');
        assert.equal(await drift.readMainForDrift('node', async () => changed), changed);
        assert.equal((await drift.listMainDrift(['node']))[0].status, viaOff ? 'unknown' : 'drift');
    } finally { await stopMode(on); }
});

test('the validated stock Rebuild flag preserves the prior MAIN baseline on restart', async () => {
    const h = harness({ env: { C3_REBUILD_ENABLED: 'true' } });
    const drift = require('../src/services/mainDrift');
    h.context.connectMongo = async () => {
        h.calls.push('connect');
        // The startup barrier consumes the value selected during assembly.
        delete h.process.env.C3_REBUILD_ENABLED;
    };
    h.context.mongoose.connection = { db: { collection(name) {
        assert.equal(name, 'c3maindrift');
        return { find() { return { toArray: async () => [{ _id: 'node', status: 'matched' }] }; } };
    } } };
    h.context.l2tpRootLifecycle.startAfterDatabase = async () => {
        h.calls.push((await drift.listMainDrift(['node']))[0].status);
        throw new Error('end offline startup probe');
    };
    h.drain.resolve();
    try { await h.start(); }
    finally { drift.configureMainDrift(undefined, { enabled: false }); }
    assert.deepEqual(h.calls.slice(0, 2), ['connect', 'matched']);
});

test('shutdown during an admitted disabled-mode reset waits before disconnecting Mongo', async () => {
    const h = harness(); const reset = deferred();
    h.context.connectMongo = async () => {};
    h.context.mongoose.connection = { db: { collection() { return { updateMany() {
        h.calls.push('reset');
        return reset.promise;
    } }; } } };
    h.context.l2tpRootLifecycle.startAfterDatabase = async () => h.calls.push('runtime-start');
    const start = h.start();
    await flush();
    assert.deepEqual(h.calls, ['reset']);
    try {
        h.process.emit('SIGTERM'); h.drain.resolve(); await flush();
        assert.equal(h.calls.includes('mongo-disconnect'), false);
        assert.equal(h.calls.some(call => call.startsWith('exit:')), false);
    } finally {
        reset.resolve({ acknowledged: true, matchedCount: 0, modifiedCount: 0, upsertedCount: 0, upsertedId: null });
        await start; await flush();
    }
    assert.equal(h.calls.includes('runtime-start'), false);
    assert.deepEqual(h.calls.slice(-2), ['mongo-disconnect', 'exit:0']);
});

test('the hard deadline exits nonzero without disconnecting stores or authorizing lock cleanup', async () => {
    const h = harness(); h.process.emit('SIGTERM'); await flush();
    await h.advance(30 * 60 * 1000);
    assert.equal(h.calls.at(-1), 'exit:1');
    assert.equal(h.calls.some(c => c.includes('remote completion is uncertain')), true);
    assert.equal(h.calls.includes('redis-quit'), false);
    assert.equal(h.calls.includes('mongo-disconnect'), false);
    h.drain.resolve(); await flush();
    assert.equal(h.calls.filter(c => c.startsWith('exit:')).length, 1);
});
test('HTTP grace expiry still joins worker completion and reports an unclean shutdown', async () => {
    const h = harness({ httpPending: true }); h.process.emit('SIGTERM'); await flush();
    await h.advance(10001);
    assert.equal(h.calls.includes('worker-stop'), true);
    assert.equal(h.calls.includes('http-force'), true);
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    h.drain.resolve(); await flush();
    assert.equal(h.calls.at(-1), 'exit:1');
    assert.equal(h.timers.size, 0);
});
test('HTTP grace expiry cannot bypass the restore writer drain', async () => {
    const h = harness({ httpPending: true });
    const restore = deferred();
    h.context.backupService.stopRestoreWrites = () => { h.calls.push('restore-stop'); return restore.promise; };
    h.process.emit('SIGTERM'); await flush();
    assert.ok(h.calls.includes('restore-stop'));
    h.drain.resolve();
    await h.advance(10001);
    assert.ok(h.calls.includes('http-force'));
    assert.ok(!h.calls.includes('mongo-disconnect') && !h.calls.some(c => c.startsWith('exit:')));
    restore.resolve(); await flush();
    assert.deepEqual(h.calls.slice(-2), ['mongo-disconnect', 'exit:1']);
});
test('repeated signals and fatal exception join one drain and retain nonzero fatal status', async () => {
    const h = harness();
    h.process.emit('SIGTERM'); h.process.emit('SIGINT'); h.process.emit('SIGTERM');
    h.process.emit('uncaughtException', new Error('fatal')); await flush();
    assert.equal(h.calls.filter(c => c === 'worker-stop').length, 1);
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    h.drain.resolve(); await flush();
    assert.equal(h.calls.at(-1), 'exit:1');
});
test('a rejected supervised drain fails closed and does not disconnect its persistence', async () => {
    const h = harness(); h.process.emit('SIGTERM'); await flush();
    h.drain.reject(new Error('drain failed')); await flush();
    assert.equal(h.calls.at(-1), 'exit:1');
    assert.equal(h.calls.includes('mongo-disconnect'), false);
    assert.equal(h.timers.size, 0);
});
test('a fulfilled drain with unresolved ownership exits nonzero without releasing fences', async () => {
    const h = harness();
    h.process.emit('SIGTERM'); await flush();
    h.drain.resolve({ drainUncertain: true }); await flush();
    assert.equal(h.calls.at(-1), 'exit:1', h.calls.join(','));
    assert.equal(h.calls.some(c => c.includes('retain durable admissions/locks')), true);
});

test('worker drain preserves unresolved ownership evidence after a later idle tick', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness(); let tick; let runs = 0;
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true,
        worker: { async runOnce() { return ++runs === 1
            ? { claimed: true, status: 'failed', stopped: true, errorCode: 'REMOTE_COMMAND_OUTCOME_UNCERTAIN' }
            : { claimed: false }; } },
        timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() {} },
    });
    lifecycle.start(); await tick(); await tick();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.at(-1), 'exit:1', h.calls.join(','));
});

test('worker retained rollback ownership is not hidden by a terminal failed status', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness(); let tick;
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true,
        worker: { async runOnce() { return { claimed: true, status: 'failed', drainUncertain: true }; } },
        timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() {} },
    });
    lifecycle.start(); await tick();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.at(-1), 'exit:1', h.calls.join(','));
});

test('ordinary settled worker failure and refused execution do not make a clean shutdown fail', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    for (const result of [{ claimed: true, status: 'failed' }, { claimed: false, stopped: true, unavailable: true }]) {
        const h = harness(); let tick;
        const lifecycle = createL2tpWorkerLifecycle({ enabled: true, worker: { async runOnce() { return result; } },
            timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() {} } });
        lifecycle.start(); await tick();
        h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
        h.process.emit('SIGTERM'); await flush();
        assert.equal(h.calls.at(-1), 'exit:0', h.calls.join(','));
    }
});

test('a supervised worker rejection cannot be swallowed into a successful drain', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness(); let tick;
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true,
        worker: { async runOnce() { throw new Error('remote invocation or persistence failed'); } },
        timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() {} } });
    lifecycle.start(); await tick();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.at(-1), 'exit:1', h.calls.join(','));
});

test('actual worker lifecycle remains joined across the process-level HTTP grace window', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness(); let tick; let schedules = 0; let cleared = 0;
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true, intervalMs: 1000,
        worker: { runOnce: () => h.drain.promise }, logger: { error() {} },
        timer: { setInterval(callback) { schedules++; tick = callback; return {}; }, clearInterval() { cleared++; } },
    });
    lifecycle.start(); const inFlight = tick(); await flush();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); await flush(); await h.advance(10001);
    assert.equal(cleared, 1); assert.equal(schedules, 1);
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    assert.equal(h.calls.includes('mongo-disconnect'), false);
    h.drain.resolve(); await inFlight; await flush();
    assert.equal(h.calls.at(-1), 'exit:0');
});

test('actual import-order SIGTERM preserves pooled SSH until the worker joins its remote invocation', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness({ realPool: true });
    const pool = h.context.sshPool;
    pool.settingsLoaded = true;
    const stream = new EventEmitter(); stream.stderr = new EventEmitter();
    const client = { _sock: { writable: true },
        exec(command, done) { h.calls.push('remote-exec'); done(null, stream); },
        end() { h.calls.push('client-end'); stream.emit('error', new Error('transport closed; remote outcome unknown')); },
    };
    pool.connections.set('node-1', { client, lastUsed: 0, useCount: 0 });
    let tick;
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true,
        worker: { async runOnce() {
            await pool.exec({ id: 'node-1' }, 'local-test-only');
            h.calls.push('remote-outcome-known');
            await h.drain.promise;
            h.calls.push('worker-joined');
            return { claimed: true, status: 'succeeded' };
        } },
        timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() { h.calls.push('admission-closed'); } },
    });
    lifecycle.start(); const pending = tick(); await flush();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); h.process.emit('SIGINT'); await flush();
    // A long invocation looks idle by lastUsed even though it is still active.
    // An already-queued cleanup callback must not defeat the signal drain.
    pool.config.maxIdleTime = 1;
    pool.connections.get('node-1').lastUsed = 0;
    pool.cleanup(); await flush();
    assert.equal(h.calls.includes('admission-closed'), true, h.calls.join(','));
    assert.equal(h.calls.includes('client-end'), false, h.calls.join(','));
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false, h.calls.join(','));
    stream.emit('close', 0); await flush();
    assert.equal(h.calls.includes('client-end'), false, 'worker still persisting outcome');
    h.drain.resolve(); await pending; await flush();
    assert.deepEqual(h.calls.filter(c => !c.startsWith('error:')), [
        'remote-exec', 'http-close', 'admission-closed', 'remote-outcome-known',
        'worker-joined', 'client-end', 'redis-quit', 'mongo-disconnect', 'exit:0',
    ]);
});

test('actual pooled exec timeout stays uncertain after the local drain joins and exits nonzero', async () => {
    const { createL2tpWorkerLifecycle } = require('../src/modules/relay-l2tp/runtime/createL2tpWorkerLifecycle');
    const h = harness({ realPool: true });
    const pool = h.context.sshPool; pool.settingsLoaded = true;
    let tick;
    // Local transport simulator: ending SSH is NOT an attestation that the
    // remote writer stopped. No network/process execution occurs in this probe.
    const client = { _sock: { writable: true },
        exec(command, done) {
            h.calls.push('remote-exec');
            const stream = new EventEmitter(); stream.stderr = new EventEmitter();
            done(null, stream);
        },
        end() { h.calls.push('client-end'); },
    };
    pool.connections.set('node-1', { client, lastUsed: 0, useCount: 0 });
    const lifecycle = createL2tpWorkerLifecycle({ enabled: true,
        worker: { runOnce: () => pool.exec({ id: 'node-1' }, 'local-test-only', { timeout: 20000 }) },
        timer: { setInterval(fn) { tick = fn; return {}; }, clearInterval() { h.calls.push('admission-closed'); } },
    });
    lifecycle.start(); const pending = tick(); await flush();
    h.context.l2tpRootLifecycle.stop = () => lifecycle.stop();
    h.process.emit('SIGTERM'); await flush();
    assert.equal(h.calls.includes('client-end'), false, h.calls.join(','));
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    await h.advance(20000); await pending; await flush();
    assert.equal(h.calls.at(-1), 'exit:1', h.calls.join(','));
    assert.equal(h.calls.filter(c => c === 'client-end').length, 1);
    assert.equal(h.calls.some(c => c.includes('retain durable admissions/locks')), true);
});

test('shutdown after route assembly joins admitted init siblings even when the runtime never started', async () => {
    const h = harness(); const init = deferred();
    h.context.mongoose.models = {
        FirstRejected: { $init: Promise.reject(new Error('first auto-init failed')) },
        Pending: { $init: init.promise, init() { assert.fail('must not admit fresh DDL'); } },
        Dormant: { init() { assert.fail('must not initialize dormant production models'); } },
    };
    // Model.init observes its own automatic rejection before root cleanup.
    h.context.mongoose.models.FirstRejected.$init.catch(() => {});
    h.process.emit('SIGTERM'); h.drain.resolve(); await flush();
    try {
        assert.equal(h.calls.includes('mongo-disconnect'), false, h.calls.join(','));
        assert.equal(h.calls.some(call => call.startsWith('exit:')), false);
    } finally { init.resolve(); await flush(); }
    assert.equal(h.calls.at(-1), 'exit:1');
    assert.equal(h.calls.includes('mongo-disconnect'), true);
    assert.equal(h.timers.size, 0);
});

test('startup failure joins the supervised shutdown instead of bypassing a pending drain', async () => {
    const h = harness();
    h.context.connectMongo = async () => { throw new Error('startup failed'); };
    const start = h.start(); await flush();
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false, h.calls.join(','));
    assert.equal(h.calls.includes('worker-stop'), true);
    h.drain.resolve(); await start; await flush();
    assert.equal(h.calls.at(-1), 'exit:1');
});

test('both actual telemetry cron callbacks remain admitted through their final cache writes', async () => {
    const h = harness(); const online = deferred(), stats = deferred();
    const jobs = setupClassicJobs(h, { syncService: {
        async collectXrayAgentOnlineStates() { h.calls.push('online-poll'); await online.promise; h.calls.push('online-cache-write'); },
        async collectAllStats() { h.calls.push('stats-poll'); await stats.promise; h.calls.push('stats-cache-write'); },
    } });
    const onlineJob = jobs.find(job => job.expression === '*/5 * * * * *');
    const statsJob = jobs.find(job => job.expression === '*/30 * * * * *');
    const runs = [onlineJob.work(), statsJob.work()]; await flush();
    h.process.emit('SIGTERM'); h.process.emit('SIGINT'); h.drain.resolve(); await flush();
    assert.equal(h.calls.filter(c => c === 'cron-stop').length, jobs.length);
    assert.equal(h.calls.includes('pool-close'), false);
    assert.equal(h.calls.includes('redis-quit'), false);
    await onlineJob.work(); h.context.setupCronJobs(); await flush();
    assert.equal(h.calls.filter(c => c === 'online-poll').length, 1, 'queued tick must not pass the admission fence');
    online.resolve(); await flush();
    assert.equal(h.calls.includes('redis-quit'), false, 'second admitted callback still owns Redis');
    stats.resolve(); await Promise.all(runs); await flush();
    assert.ok(h.calls.indexOf('online-cache-write') < h.calls.indexOf('redis-quit'));
    assert.ok(h.calls.indexOf('stats-cache-write') < h.calls.indexOf('pool-close'));
    assert.equal(h.calls.at(-1), 'exit:0'); assert.equal(h.timers.size, 0);
});

test('a classic scheduler stop error still drains admitted work and stops sibling schedules before exit1', async () => {
    const h = harness(); const pending = deferred();
    const jobs = setupClassicJobs(h, { syncService: { collectXrayAgentOnlineStates: () => pending.promise } });
    const onlineJob = jobs.find(job => job.expression === '*/5 * * * * *');
    onlineJob.stop = () => { h.calls.push('cron-stop'); throw Error('scheduler stop failed'); };
    const run = onlineJob.work(); await flush();
    h.process.emit('SIGTERM'); h.drain.resolve(); await flush();
    assert.equal(h.calls.filter(c => c === 'cron-stop').length, jobs.length);
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    pending.resolve(); await run; await flush();
    assert.equal(h.calls.at(-1), 'exit:1'); assert.equal(h.calls.includes('redis-quit'), false);
});

test('a rejected admitted cron callback cannot abandon a pending sibling or become exit0', async () => {
    const h = harness(); const first = deferred(), second = deferred();
    h.context.first = () => first.promise; h.context.second = () => second.promise;
    vm.runInContext('runCronJob(first); runCronJob(second);', h.context); await flush();
    h.process.emit('SIGTERM'); h.drain.resolve(); first.reject(Error('admitted callback failed')); await flush();
    assert.equal(h.calls.some(c => c.startsWith('exit:')), false);
    second.resolve(); await flush();
    assert.equal(h.calls.at(-1), 'exit:1'); assert.equal(h.calls.includes('redis-quit'), false);
});

test('a stuck classic callback retains the unchanged nonzero hard deadline and dependency ordering', async () => {
    const h = harness(); const pending = deferred(); h.context.pending = () => pending.promise;
    vm.runInContext('runCronJob(pending);', h.context); await flush();
    h.process.emit('SIGTERM'); h.drain.resolve(); await flush(); await h.advance(30 * 60 * 1000);
    assert.equal(h.calls.at(-1), 'exit:1'); assert.equal(h.calls.includes('redis-quit'), false);
    assert.equal(h.calls.includes('pool-close'), false);
    pending.resolve(); await flush();
    assert.equal(h.calls.filter(c => c.startsWith('exit:')).length, 1);
});

test('initial delayed classic check is cancelled before starting and joined if already admitted', async () => {
    for (const started of [false, true]) {
        const h = harness(); const pending = deferred();
        setupClassicJobs(h, { syncService: { async healthCheck() { h.calls.push('initial-check'); await pending.promise; } },
            statsService: { async saveHourlySnapshot() { h.calls.push('initial-snapshot'); } } });
        if (started) await h.advance(5000);
        h.process.emit('SIGTERM'); h.drain.resolve(); await flush();
        if (started) {
            assert.equal(h.calls.includes('redis-quit'), false); pending.resolve(); await flush();
            assert.ok(h.calls.indexOf('initial-snapshot') < h.calls.indexOf('redis-quit'));
        } else {
            await h.advance(5000); assert.equal(h.calls.includes('initial-check'), false);
        }
        assert.equal(h.calls.at(-1), 'exit:0'); assert.equal(h.timers.size, 0);
    }
});

test('an independent Redis QUIT failure is still exit1, never globally masked by the cron repair', async () => {
    const h = harness();
    h.context.cacheService.redis.quit = async () => { throw Error('independent Redis close failure'); };
    h.process.emit('SIGTERM'); h.drain.resolve(); await flush();
    assert.equal(h.calls.at(-1), 'exit:1'); assert.equal(h.calls.includes('mongo-disconnect'), false);
});
