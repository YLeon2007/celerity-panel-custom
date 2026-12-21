'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const { createRequire, wrap } = require('node:module');
const path = require('node:path');
const { Writable } = require('node:stream');
const test = require('node:test');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const id = 'a'.repeat(24);
const operationId = '708b7bd9-57c1-4588-9095-4a1ca0bb0e37';
const secret = 'fixture-private-host-data';
const runtime = require('../xraySetupRuntime');

function fixture({ surface = 'panel', type = 'xray', role = 'portal', fail, missing = false } = {}) {
    const node = { _id: id, type, cascadeRole: role, name: 'Fixture Node', ip: '192.0.2.12',
        ssh: { password: secret }, xray: { agentToken: secret, agentTls: false, security: 'tls', tlsSource: 'self-signed' } };
    const events = [], published = [];
    let plan, terminal, opened = 'snapshot';
    const progress = {
        plan(steps) { assert.equal(plan, undefined); assert.equal(steps[0], opened); plan = steps; events.push(['plan', steps]); },
        advance(step, nodeName) {
            assert.equal(step, plan[plan.indexOf(opened) + 1]);
            opened = step;
            events.push(['stage', step, nodeName]);
        },
        finish(outcome) {
            assert.equal(terminal, undefined);
            assert.ok(published.length, 'do not settle before the business response');
            if (outcome === 'succeeded') assert.equal(opened, 'finish');
            terminal = [outcome, opened];
            return new Promise(() => {}); // advisory storage is never awaited
        },
    };
    const mark = command => events.push(['effect', command]);
    const known = new Map([[runtime.seedBridgeMainCommand, 'bridge-seed'], [runtime.restartCommand, 'xray-start-and-check'],
        [runtime.verifyCommand, 'xray-post-agent-check']]);
    function classify(command) {
        if (known.has(command)) return known.get(command);
        if (command.includes('Installing Xray-core')) return 'xray-core';
        if (command.includes('ensure_drop_in()')) return 'xray-access';
        if (command.includes('systemctl restart hysteria-server')) return 'hysteria-start-and-status';
        if (command.includes('=== [0/5] System diagnostics')) return 'hysteria-core';
        if (command.includes('.config.setup.')) return 'xray-config';
        if (command.includes('openssl req')) return 'tls';
        if (command.includes('Opening firewall ports')) return 'firewall';
        if (command.includes('chown -h --from=root hysteria')) return 'hysteria-access';
        if (command.includes('cc-agent.new')) return 'agent-binary';
        if (command.includes('mkdir -p /etc/cc-agent') || command.includes('chmod 600 /etc/cc-agent')) return 'agent-files';
        if (command.includes('systemctl restart cc-agent')) return 'agent-start';
        assert.fail('unexpected SSH command');
    }
    let fixtureError;
    class Client extends EventEmitter {
        connect() { mark('ssh'); queueMicrotask(() => this.emit(fail === 'ssh' ? 'error' : 'ready', new Error(secret))); }
        end() { mark('ssh-end'); }
        exec(command, callback) {
            let kind;
            try { kind = classify(command); }
            catch (error) { fixtureError = error; return callback(error); }
            mark(kind);
            const stream = new EventEmitter();
            stream.stderr = new EventEmitter();
            const complete = () => queueMicrotask(() => {
                const output = kind === 'xray-access' && role !== 'bridge' ? 'XRAY_GID=401\n'
                    : kind === 'agent-start' ? 'OK: cc-agent running\n' : secret;
                stream.emit('data', output);
                stream.emit('close', fail === kind ? 1 : 0);
            });
            stream.write = () => true;
            stream.end = done => { if (done) done(); complete(); };
            callback(null, stream);
            if (kind !== 'xray-config') complete();
        }
        sftp(callback) {
            callback(null, {
                lstat(_name, done) { done({ code: 2 }); },
                chmod(_name, _mode, done) { done(); },
                createWriteStream(name) {
                    mark(`upload:${name}`);
                    return new Writable({ write(_chunk, _encoding, done) { done(); } });
                },
            });
        }
    }

    const router = {};
    const url = surface === 'panel' ? '/nodes/:id/setup' : '/:id/setup';
    let handlers;
    for (const method of ['get', 'post', 'put', 'patch', 'delete', 'all']) {
        router[method] = (route, ...callbacks) => { if (method === 'post' && route === url) handlers = callbacks; };
    }
    const model = {
        async findById() { mark('load-node'); return missing ? null : node; },
        async findByIdAndUpdate() { mark('node-publication'); },
        async updateOne() { mark('agent-publication'); },
    };
    const logger = { info() {}, warn() {}, error() {}, debug() {} };
    const sync = {
        async _getUsersForNode() { mark('config-users'); return []; },
        async finishXraySetup(_node, logs) {
            mark('agent-health');
            return { success: fail !== 'agent-health', logs, xray_status: fail === 'agent-health' ? 'offline' : 'online' };
        },
    };
    const modules = new Map();
    function load(file) {
        if (modules.has(file)) return modules.get(file).exports;
        const filename = path.join(root, file);
        const nativeRequire = createRequire(filename);
        const module = { exports: {} };
        modules.set(file, module);
        function requireFixture(spec) {
            const leaf = spec.split('/').at(-1);
            if (spec === 'express') return { Router: () => router };
            if (spec === 'ssh2') return { Client };
            if (leaf === 'auth' && file === 'src/routes/nodes.js') return load('src/middleware/auth.js');
            if (leaf === 'logger') return logger;
            if (leaf === 'hyNodeModel') return model;
            if (leaf === 'settingsModel') return { get: async () => ({}), update: async () => {} };
            if (leaf === 'configGenerator') return {
                generateXrayConfigWithApi: () => JSON.stringify({ fixture: secret }), generateXraySystemdService: () => 'fixture unit',
                generateNodeConfig: () => secret,
            };
            if (leaf === 'cryptoService') return { decryptSafe: value => value };
            if (leaf === 'syncService') return sync;
            if (leaf === 'vlessServerConfig') return { loadVlessServerKeys: value => value };
            if (leaf === 'offlineAgentKit') return { loadSelectedKit: async () => undefined };
            if (leaf === 'buildAgentConfig') return { buildAgentConfig: () => ({ token: secret }) };
            if (leaf === 'rebuildLocks') return { withClassicAgentWriter: (_id, call) => call() };
            if (leaf === 'rebuildRelayRoleGuard') return {
                withNodeWrite: (_id, call) => call({}, undefined, async () => {}, undefined), nodeWriteVerifier: () => undefined,
            };
            if (leaf === 'panelOperationObserver') return {
                observePanelOperation(req, kind, options) {
                    assert.equal(kind, 'node-setup');
                    assert.deepEqual(options, { firstStep: 'snapshot' });
                    if (req.session?.authenticated && !req.apiKey && req.headers['x-rebuild-operation-id'] === operationId) return progress;
                },
            };
            if (spec.endsWith('/utils/helpers')) return { invalidateNodesCache: async () => mark('cache') };
            if (leaf === 'cascadeLinkModel') return { countDocuments: async () => 0 };
            if (['nodeSetup', 'xrayNodeAutoSetup'].includes(leaf)) return load(`src/services/${leaf}.js`);
            if (['xraySetupRuntime', 'sshExecStdin', 'sftpWrite'].includes(leaf) || !spec.startsWith('.')) return nativeRequire(spec);
            return {}; // Other route imports are unused by this handler.
        }
        vm.runInThisContext(wrap(fs.readFileSync(filename, 'utf8')), { filename })(module.exports, requireFixture,
            module, filename, path.dirname(filename));
        return module.exports;
    }
    load(surface === 'panel' ? 'src/routes/panel/nodes.js' : 'src/routes/nodes.js');
    async function run({ enabled = true, body = {}, apiKey } = {}) {
        const req = { params: { id }, body, headers: enabled ? { 'x-rebuild-operation-id': operationId } : {},
            session: apiKey ? undefined : { authenticated: true }, apiKey };
        const res = { locals: {}, status(status) { this.statusCode = status; return this; },
            json(data) { published.push([this.statusCode, JSON.stringify(data)]); return this; } };
        const runHandler = (index = 0) => handlers[index](req, res, () => runHandler(index + 1));
        await runHandler();
        if (fixtureError) throw fixtureError;
        assert.equal(published.length, 1);
        return { response: published[0], terminal, plan, events,
            stages: events.filter(([kind]) => kind === 'stage').map(([, stage]) => stage),
            effects: events.filter(([kind]) => kind === 'effect').map(([, effect]) => effect) };
    }
    return { run };
}

for (const surface of ['panel', 'api']) {
    test(`${surface}: Xray setup progress brackets real work and preserves POST bytes`, async t => {
        t.mock.timers.enable({ apis: ['Date'], now: 0 });
        const bare = await fixture({ surface }).run({ enabled: false });
        const observed = await fixture({ surface }).run();
        assert.deepEqual(observed.response, bare.response);
        assert.deepEqual(observed.effects, bare.effects);
        assert.deepEqual(observed.plan, ['snapshot', 'ssh-connect', 'core-install', 'node-config', 'service-start', 'agent-install', 'verify', 'finish']);
        assert.deepEqual(observed.stages, observed.plan.slice(1));
        assert.deepEqual(observed.terminal, ['succeeded', 'finish']);
        assert.equal(bare.terminal, undefined);
        assert.equal(observed.response[0], 200);
        const active = new Map();
        let stage = 'snapshot';
        for (const [kind, value, label] of observed.events) {
            if (kind === 'stage') { stage = value; assert.equal(label, 'Fixture Node'); }
            if (kind === 'effect') active.set(value, [...active.get(value) ?? [], stage]);
        }
        for (const [phase, command] of [['core-install', 'xray-core'], ['node-config', 'xray-config'], ['node-config', 'tls'],
            ['node-config', 'firewall'], ['service-start', 'xray-start-and-check'], ['agent-install', 'agent-start'],
            ['verify', 'xray-post-agent-check'], ['verify', 'agent-health'], ['finish', 'cache']]) {
            assert.deepEqual(active.get(command), [phase], command);
        }
        assert.deepEqual(active.get('ssh'), ['ssh-connect', 'agent-install']);
    });
}

test('Bridge seeds an idle profile and prepares access, without explicit MAIN restart, overwrite or agent', async () => {
    const result = await fixture({ role: 'bridge' }).run();
    assert.deepEqual(result.plan, ['snapshot', 'ssh-connect', 'core-install', 'node-config', 'finish']);
    assert.deepEqual(result.stages, result.plan.slice(1));
    assert.deepEqual(result.terminal, ['succeeded', 'finish']);
    assert.deepEqual(result.effects, ['load-node', 'ssh', 'bridge-seed', 'xray-core', 'xray-access', 'ssh-end', 'node-publication', 'cache']);
});

test('Hysteria includes real install, TLS/config/firewall and start steps; REST omits disabled stages', async () => {
    const full = await fixture({ type: 'hysteria' }).run();
    assert.deepEqual(full.plan, ['snapshot', 'ssh-connect', 'core-install', 'node-config', 'service-start', 'finish']);
    assert.deepEqual(full.stages, full.plan.slice(1));
    assert.deepEqual(full.terminal, ['succeeded', 'finish']);
    assert.deepEqual(full.effects, ['load-node', 'ssh', 'hysteria-core', 'tls', 'upload:/etc/hysteria/config.yaml', 'hysteria-access',
        'firewall', 'hysteria-start-and-status', 'ssh-end', 'node-publication', 'cache']);
    const limited = await fixture({ type: 'hysteria', surface: 'api' }).run({ body: { installHysteria: false, restartService: false } });
    assert.deepEqual(limited.plan, ['snapshot', 'ssh-connect', 'node-config', 'finish']);
    assert.deepEqual(limited.stages, limited.plan.slice(1));
    assert.ok(!limited.effects.some(value => ['hysteria-core', 'hysteria-start-and-status'].includes(value)));
});

test('Xray without requested restart still installs the agent and performs the existing health check', async () => {
    const result = await fixture({ surface: 'api' }).run({ body: { restartService: false } });
    assert.deepEqual(result.plan, ['snapshot', 'ssh-connect', 'core-install', 'node-config', 'agent-install', 'verify', 'finish']);
    assert.deepEqual(result.stages, result.plan.slice(1));
    assert.ok(result.effects.includes('agent-health'));
    assert.ok(!result.effects.some(value => ['xray-start-and-check', 'xray-post-agent-check'].includes(value)));
});

test('preflight refusal and incomplete setup do not claim success or manufacture later stages', async () => {
    const refused = await fixture({ missing: true }).run();
    assert.equal(refused.response[0], 404);
    assert.deepEqual(refused.terminal, ['refused', 'snapshot']);
    assert.deepEqual(refused.effects, ['load-node']);
    for (const [fail, stage, status] of [['ssh', 'ssh-connect', 500], ['xray-config', 'node-config', 500], ['agent-health', 'verify', 502]]) {
        const result = await fixture({ fail }).run();
        assert.equal(result.response[0], status);
        assert.deepEqual(result.terminal, ['unknown', stage]);
        assert.ok(!result.stages.includes('finish'));
    }
});

test('REST setup keeps API-key scope and does not attach a session journal to authorized API keys', async () => {
    const denied = await fixture({ surface: 'api' }).run({ apiKey: { scopes: [] } });
    assert.equal(denied.response[0], 403);
    assert.deepEqual(denied.events, []);
    const allowed = await fixture({ surface: 'api' }).run({ apiKey: { scopes: ['nodes:write'] } });
    assert.equal(allowed.response[0], 200);
    assert.equal(allowed.plan, undefined);
    assert.equal(allowed.terminal, undefined);
});

function browser({ track = true, data, networkError, storageError } = {}) {
    const partial = fs.readFileSync(path.join(root, 'views/partials/node-form/scripts.ejs'), 'utf8');
    const source = partial.slice(partial.indexOf('const setupButton ='), partial.indexOf('async function getNodeLogs()'))
        .replaceAll('<%= node._id %>', id);
    const scope = 'a'.repeat(64), storage = new Map(), key = `c3.rebuild.pendingSetup:${scope}:${id}`;
    const btn = { disabled: false, dataset: { setupNode: id, setupScope: scope } }, result = {};
    const posts = [], observations = [], logs = [];
    const window = track ? { C3RebuildProgress: {
        newId: () => operationId,
        headers(value) { return value === operationId ? { 'X-Rebuild-Operation-Id': value, 'X-Rebuild-Operation-Journal': '1' } : {}; },
        watchSetup(operation, node, onTerminal) {
            observations.push([operation, node]);
            return () => { observations.at(-1).push('succeeded'); onTerminal('succeeded'); };
        },
    } } : {};
    const context = vm.createContext({
        nodeType: 'xray', i18n: { setupObservationUnavailable: 'Cannot store Setup ID' }, window, confirm: () => true,
        document: { getElementById: id => ({ btnSetup: btn, setupResult: result })[id] },
        sessionStorage: { getItem: key => storage.get(key), removeItem: key => storage.delete(key), setItem(key, value) {
            if (storageError) throw new Error('Storage unavailable');
            storage.set(key, value);
        } },
        showLogs: value => logs.push(value),
        async fetch(url, options) {
            assert.deepEqual([...storage], [[key, operationId]], 'persist the exact UUID before the sole POST');
            posts.push([url, JSON.parse(JSON.stringify(options))]);
            if (networkError) throw networkError;
            return { ok: true, json: async () => data };
        },
    });
    vm.runInContext(source, context);
    return { run: () => vm.runInContext('setupNode()', context), posts, observations, logs, btn, result, storage };
}

test('Setup click attaches one POST and acknowledges body success, not merely HTTP 2xx', async () => {
    for (const success of [false, true]) {
        const data = { success, error: 'ordinary setup error', message: 'ordinary setup message', logs: [secret] };
        const page = browser({ data });
        await page.run();
        assert.deepEqual(page.posts, [[`/panel/nodes/${id}/setup`, { method: 'POST', headers: {
            'X-Rebuild-Operation-Id': operationId, 'X-Rebuild-Operation-Journal': '1',
        } }]]);
        assert.deepEqual(page.observations, [[operationId, id, ...(success ? ['succeeded'] : [])]]);
        assert.deepEqual(page.logs, [data.logs]);
        assert.equal(page.btn.disabled, !success);
        assert.equal(page.storage.size, success ? 0 : 1);
        assert.match(page.result.innerHTML, success ? /ordinary setup message/ : /ordinary setup error/);
    }
});

test('Setup preserves the original error and cannot send twice after transport loss', async () => {
    const failed = browser({ networkError: new Error('lost setup response') });
    await failed.run();
    await failed.run();
    assert.deepEqual(failed.observations, [[operationId, id]]);
    assert.equal(failed.posts.length, 1);
    assert.equal(failed.btn.disabled, true);
    assert.match(failed.result.innerHTML, /lost setup response/);
});

test('Setup refuses to dispatch when it cannot persist and observe the original ID', async () => {
    for (const unavailable of [{ track: false }, { storageError: true }]) {
        const page = browser(unavailable);
        await page.run();
        assert.deepEqual(page.posts, []);
        assert.deepEqual(page.observations, []);
        assert.equal(page.result.textContent, 'Cannot store Setup ID');
        assert.equal(page.btn.disabled, false);
    }
});
