'use strict';

const assert = require('node:assert/strict');
const { panelAdminFixture } = require('./helpers/panelAdminFixture');
const { EventEmitter } = require('node:events');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { createRequire, wrap } = require('node:module');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../../..');
const id = 'a'.repeat(24);
const operationId = '708b7bd9-57c1-4588-9095-4a1ca0bb0e37';
const secret = 'fixture-private-host-data';
const runtime = require('../xraySetupRuntime');
const { codes: setupLogCodes, createSetupLog, projectSetupLog } = require('../setupOperationLog');
const identity = require('./helpers/setupIdentityFixture');
const { classicWriterFixture } = require('./helpers/setupClassicFixture');
const csrf = 'a'.repeat(43);
const marker = code => `::celerity-setup:${code}::`;
const fetchInstaller = 'core-xray-fetch-installer';
const runInstaller = 'core-xray-run-installer';
const existingXray = 'core-xray-already-installed';
const sshStages = ['ssh-opening', 'ssh-ready', 'identity-begin', 'identity-ready'];

test.beforeEach(t => {
    const panelIp = process.env.PANEL_IP;
    delete process.env.PANEL_IP;
    t.after(() => { if (panelIp !== undefined) process.env.PANEL_IP = panelIp; });
});

function fixture({ locks, surface = 'panel', type = 'xray', role = 'portal', fail, missing = false, nodeId = id,
    installer, observer, offline = false, weakSuccess, agentTls = false, panelSource = false, priorAgent, trace }) {
    const node = { _id: nodeId, type, cascadeRole: role, name: 'Fixture Node', ip: '127.0.0.2',
        ...identity.pair, ...(priorAgent && { agentVersion: priorAgent }), ...(fail === 'identity' && { machineId: 'cd'.repeat(16) }),
        ssh: { password: secret }, xray: { agentToken: secret, agentTls, security: 'tls', tlsSource: 'self-signed' } };
    const events = [], published = [];
    let plan, terminal, generation, opened = 'snapshot';
    const progress = {
        log(...args) { events.push(['live', ...args]); return observer?.(); },
        plan(steps) { assert.equal(plan, undefined); assert.equal(steps[0], opened); plan = steps; events.push(['plan', steps]); },
        advance(step, nodeName) {
            assert.equal(step, plan[plan.indexOf(opened) + 1]);
            opened = step;
            events.push(['stage', step, nodeName]);
        },
        finish(outcome) {
            assert.equal(terminal, undefined);
            assert.equal(published.length, surface === 'panel' ? 0 : 1,
                'panel publishes the disposition before sending; REST keeps its existing response ordering');
            if (outcome === 'succeeded') assert.equal(opened, 'finish');
            terminal = [outcome, opened];
            return new Promise(() => {}); // advisory storage is never awaited
        },
    };
    if (observer === null) delete progress.log;
    const mark = command => events.push(['effect', command]);
    let fixtureError;
    // Setup translates transport failures into HTTP responses. Keep failed
    // fixture assertions distinct from the remote failures injected below.
    function check(assertions) {
        try { return assertions(); }
        catch (error) { fixtureError ??= error; throw error; }
    }
    function heldLock() {
        return check(() => {
            const row = locks.get(nodeId);
            assert.equal(row?.owner, 'classic-portal-bridge');
            assert.equal(row.remoteUncertain, true);
            assert.match(row.operationId, /^classic:setup:/);
            assert.ok(row.generation);
            if (generation !== undefined) assert.equal(row.generation, generation);
            return row.generation;
        });
    }
    const configContent = JSON.stringify({ fixture: secret });
    const known = new Map([[runtime.seedBridgeMainCommand, 'bridge-seed'], [runtime.restartCommand, 'xray-start-and-check'],
        [runtime.verifyCommand, 'xray-post-agent-check']]);
    function classify(command) {
        if (known.has(command)) return known.get(command);
        if (command.includes('Installing Xray-core')) return 'xray-core';
        if (command.includes('ensure_drop_in()')) return 'xray-access';
        if (command.includes('systemctl restart hysteria-server')) return 'hysteria-start-and-status';
        if (command.includes('=== [0/5] System diagnostics')) return 'hysteria-core';
        if (command.includes('.config.setup.')) return 'xray-config';
        if (command.includes('openssl req')) return command.includes('/etc/cc-agent/') ? 'agent-tls' : 'tls';
        if (command.includes('Opening firewall ports')) return 'firewall';
        if (command.includes('chown -h --from=root hysteria')) return 'hysteria-access';
        if (command.includes('cc-agent.new')) return 'agent-binary';
        if (offline && command === 'uname -m') return 'agent-architecture';
        if (offline && command === 'native-agent-fixture') return 'agent-transfer';
        if (command.includes('mkdir -p /etc/cc-agent') || command.includes('chmod 600 /etc/cc-agent')) return 'agent-files';
        if (command.includes('systemctl restart cc-agent')) return 'agent-start';
        assert.fail('unexpected SSH command');
    }
    class Client extends EventEmitter {
        constructor() {
            super();
            const channels = new Map();
            let next = 0;
            this._chanMgr = {
                add(opened) { channels.set(++next, opened); return next; },
                remove(id) { channels.delete(id); },
            };
            this._protocol = {
                _kexinit: undefined, _queue: undefined,
                session(id) {
                    const opened = channels.get(id);
                    const stream = new EventEmitter();
                    stream.stderr = new EventEmitter();
                    stream.outgoing = { id, state: 'open', window: 65536, packetSize: 32768 };
                    stream._callbacks = [];
                    stream.input = [];
                    stream.close = () => { stream.outgoing.state = 'closed'; };
                    channels.set(id, stream);
                    queueMicrotask(() => opened(null, stream));
                },
                exec: (id, command) => this.runCommand(command, channels.get(id)),
                channelData(id, bytes) {
                    const stream = channels.get(id);
                    check(() => assert.equal(stream.outgoing.state, 'open'));
                    stream.input.push(Buffer.from(bytes));
                },
            };
        }
        connect(options) {
            generation = heldLock();
            check(() => assert.equal(options.host, node.ip));
            mark('ssh');
            queueMicrotask(() => fail === 'ssh' ? this.emit('error', new Error(secret)) : identity.authenticate(this, options));
        }
        end() { mark('ssh-end'); this.emit('close'); }
        destroy() { this.end(); }
        exec(command, callback) {
            assert.ok(identity.readMachine(command, callback), 'Setup EXEC must use the split channel fixture');
            events.push(['wire', 'machine-id-requested']);
        }
        runCommand(command, stream) {
            let kind;
            try { heldLock(); kind = check(() => classify(command)); }
            catch { return stream._callbacks.shift()(true); }
            mark(kind);
            trace?.push(['exec', kind, command]);
            const complete = () => queueMicrotask(() => {
                if (kind === 'xray-core') {
                    if (/::celerity-setup:core-xray-fetch-installer::[^\n]*\n +curl -L /.test(command) &&
                        /::celerity-setup:core-xray-run-installer::[^\n]*\n +bash \/tmp\/xray-install\.sh install /.test(command)) {
                        events.push(['script-markers']);
                    }
                    for (const chunk of installer ?? []) stream.emit('data', Buffer.from(chunk));
                    stream.stderr.emit('data', Buffer.from(`${marker(fetchInstaller)}\n${marker(runInstaller)}\n`));
                    events.push(['wire', 'xray-installer-before-close']);
                } else if (kind === 'tls') {
                    // Unarmed channels cannot publish an Xray installer event.
                    stream.emit('data', `${marker(fetchInstaller)}\n${marker(runInstaller)}\n`);
                }
                for (const code of ({ 'agent-start': ['agent-firewall-attempt', 'agent-firewall-skipped', 'agent-start-begin',
                    ...(fail === kind || weakSuccess === kind ? [] : ['agent-start-ready'])],
                    'agent-tls': weakSuccess === kind ? [] : ['agent-tls-ready'],
                    'agent-binary': ['agent-fetch', 'agent-binary-install', ...(weakSuccess === kind ? [] : ['agent-binary-ready'])],
                    'hysteria-core': ['core-hysteria-install'],
                    'hysteria-start-and-status': weakSuccess === kind ? [] : ['service-start-ready'] }[kind] ?? [])) {
                    if (command.includes(marker(code))) stream.emit('data', `${marker(code)}\n`);
                }
                const output = kind === 'xray-access' && role !== 'bridge' ? 'XRAY_GID=401\n'
                    : kind === 'agent-start' && fail !== kind ? `OK: cc-agent running\n${priorAgent && !offline ? 'cc-agent: v1.6.2\n' : ''}` : secret;
                stream.emit('data', output);
                stream.stderr.emit('end');
                stream.emit('close', fail === kind ? 1 : 0);
            });
            stream.eof = () => {
                trace?.push(['stdin', kind, Buffer.concat(stream.input).toString('hex')]);
                check(() => {
                    assert.ok(kind === 'xray-config' || kind === 'agent-transfer');
                    assert.deepEqual(Buffer.concat(stream.input), Buffer.from(kind === 'xray-config' ? configContent : 'kit-fixture'));
                });
                stream.outgoing.state = 'eof';
                complete();
            };
            stream._callbacks.shift()(false);
            if (kind !== 'xray-config' && kind !== 'agent-transfer') complete();
        }
        sftp(callback) {
            heldLock();
            callback(null, Object.assign(new EventEmitter(), {
                _buffer: [], _version: 3, _maxWriteLen: 32768,
                outgoing: { state: 'open', window: 65536, packetSize: 32768 },
                lstat(_name, done) { done({ code: 2 }); },
                chmod(_name, _mode, done) { done(); },
                open(name, flags, { mode }, done) {
                    assert.equal(flags, 'w');
                    assert.equal(mode, name.endsWith('.service') ? 0o644 : 0o600);
                    mark(`upload:${name}`);
                    trace?.push(['open', name, flags, mode]);
                    done(null, Buffer.from('handle'));
                },
                fchmod(_handle, _mode, done) { done(); },
                write(_handle, _data, start, length, position, done) {
                    assert.equal(start, position);
                    trace?.push(['write', position, Buffer.from(_data).subarray(start, start + length).toString('hex')]);
                    done(null, start + length);
                },
                close(_handle, done) { done(); },
                end() { this.outgoing.state = 'closed'; },
            }));
        }
    }

    const admin = panelAdminFixture('fixture');
    const admission = require('../panelAdminAdmission');
    const operationAdmission = admission.createAdminAdmission({ readAdmin: admin.readAdmin });
    const router = {};
    const url = surface === 'panel' ? '/nodes/:id/setup' : '/:id/setup';
    let handlers;
    for (const method of ['get', 'post', 'put', 'patch', 'delete', 'all']) {
        router[method] = (route, ...callbacks) => { if (method === 'post' && route === url) handlers = callbacks; };
    }
    const model = identity.cards(selected => selected === nodeId && !missing ? node : null, {
        async findById() { mark('load-node'); return missing ? null : node; },
        async findByIdAndUpdate(...args) { mark('node-publication'); trace?.push(['node-publication', ...args]); },
        async updateOne(...args) { mark('agent-publication'); trace?.push(['agent-publication', ...args]); },
    });
    const links = { collection: { async findOne(filter, options) {
        check(() => {
            assert.equal(String(filter.$or[0].portalNode.$in[0]), nodeId);
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(options.readConcern, { level: 'majority' });
        });
        return null;
    } } };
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
            if (file === 'src/services/classicCardMainOwnership.js' && spec === 'mongoose') return { connection: {} };
            if (leaf === 'hyNodeModel') return model;
            if (leaf === 'settingsModel') return { get: async () => ({}), update: async () => {} };
            if (leaf === 'config') return { SESSION_SECRET: 'fixture', PANEL_DOMAIN: 'fixture.invalid',
                BASE_URL: panelSource ? 'https://fixture.invalid' : '' };
            if (leaf === 'configGenerator') return {
                generateXrayConfigWithApi: () => configContent, generateXraySystemdService: () => 'fixture unit',
                generateNodeConfig: () => secret,
            };
            if (leaf === 'cryptoService') return { decryptSafe: value => value };
            if (leaf === 'syncService') return sync;
            if (leaf === 'vlessServerConfig') return { loadVlessServerKeys: value => value };
            if (leaf === 'offlineAgentKit') return {
                loadSelectedKit: async () => offline ? new Map() : undefined,
                VERSION: '1.5.1',
                async installSelectedKit(_kit, exec) {
                    await exec('uname -m');
                    return exec('native-agent-fixture', { stdin: Buffer.from('kit-fixture') });
                },
            };
            if (leaf === 'buildAgentConfig') return { buildAgentConfig: () => ({ token: secret }) };
            if (leaf === 'panelOperationObserver') return {
                observePanelOperation(req, kind, options) {
                    assert.equal(kind, 'node-setup');
                    assert.deepEqual(options, { firstStep: 'snapshot' });
                    if (req.session?.authenticated && !req.apiKey && req.headers['x-rebuild-operation-id'] === operationId) return progress;
                },
            };
            if (spec.endsWith('/utils/helpers')) return { invalidateNodesCache: async () => mark('cache') };
            if (leaf === 'cascadeLinkModel') return links;
            if (leaf === 'executeNodeSetup') return load('src/routes/panel/executeNodeSetup.js');
            if (leaf === 'panelAdminAdmission') return { ...admission, ...operationAdmission };
            if (leaf === 'nodeBinaryUpdates') return { mountNodeBinaryUpdates(target) { assert.equal(target, router); } };
            if (leaf === 'rebuildCoreSnapshotRecheck') return { mountCoreSnapshotRecheck(target) { assert.equal(target, router); } };
            // Load the real Classic writer; unused Rebuild dependencies must
            // not pull an application logger/config into this fixture.
            if (['nodeSetup', 'xrayNodeAutoSetup', 'nodeSetupIdentity', 'rebuildRelayRoleGuard', 'classicCardMainOwnership'].includes(leaf)) {
                return load(`src/services/${leaf}.js`);
            }
            if (['xraySetupRuntime', 'protectedMainMode', 'protectedXrayRoster', 'mainDrift', 'sshExecStdin', 'sftpWrite', 'nodeSetupIdentityErrors', 'rebuildRelayAuthorization', 'rebuildMode',
                'rebuildLocks', 'rebuildPortalIdentityReferences', 'classicPortalBridgeAdmission', 'l2tpExecutionAuthorization',
                'topologyConfigOwnership', 'rebuildNodeDeleteGuard', 'rebuildExit', 'rebuildAccountExitGuard', 'rebuildClientConfigOwnership',
                'rebuildExtraInboundExitStore', 'i18n', 'csrf'].includes(leaf) || !spec.startsWith('.')) return nativeRequire(spec);
            return {}; // Other route/Rebuild imports are unused by this Classic handler.
        }
        vm.runInThisContext(wrap(fs.readFileSync(filename, 'utf8')), { filename })(module.exports, requireFixture,
            module, filename, path.dirname(filename));
        return module.exports;
    }
    load(surface === 'panel' ? 'src/routes/panel/nodes.js' : 'src/routes/nodes.js');
    async function run({ enabled = true, journal = false, body = {}, apiKey } = {}) {
        const confirmed = surface === 'panel' && !missing && await load('src/services/nodeSetupIdentity.js').readSetupIdentity(nodeId);
        const req = { method: 'POST', params: { id: nodeId }, body, headers: { 'x-csrf-token': csrf,
            ...(confirmed && { 'if-match': confirmed.cardTag }),
            ...(journal && { 'x-rebuild-operation-journal': '1' }),
            ...(enabled && { 'x-rebuild-operation-id': operationId }) },
            get(name) { return this.headers[name.toLowerCase()]; }, is: () => 'application/json', sessionID: 'fixture',
            session: apiKey ? undefined : { ...admin.session, panelCsrfToken: csrf }, apiKey };
        const res = { locals: {}, set() { return this; }, status(status) { this.statusCode = status; return this; },
            json(data) { published.push([this.statusCode, JSON.stringify(data)]); return this; } };
        async function runHandler(index = 0) {
            let child;
            await handlers[index](req, res, () => { child = runHandler(index + 1); });
            await child;
        }
        await runHandler();
        if (fixtureError) throw fixtureError;
        assert.equal(published.length, 1);
        if (['xray-core', 'xray-config', 'agent-binary', 'agent-start', 'agent-transfer', 'agent-health'].includes(fail)
            || (journal && weakSuccess === 'hysteria-start-and-status')) {
            assert.ok(generation, 'failed after entering the locked Setup session');
            heldLock();
        } else {
            assert.equal(locks.has(nodeId), false, 'verified completion or pre-dispatch refusal must release the lock');
        }
        return { response: published[0], terminal, plan, events,
            stages: events.filter(([kind]) => kind === 'stage').map(([, stage]) => stage),
            live: events.filter(([kind]) => kind === 'live').map(([, ...args]) => { assert.ok(args.length === 1 || (args.length === 2 && args[0] === 'agent-transfer')); return args[0]; }),
            effects: events.filter(([kind]) => kind === 'effect').map(([, effect]) => effect) };
    }
    return { run };
}

for (const [name, role, priorAgent, offline, fail] of [
    ['main-current-151', 'portal', '1.5.1', false],
    ['main-current-161', 'portal', '1.6.1', false],
    ['main-offline-kit', 'portal', '1.6.1', true],
    ['bridge-current-151', 'bridge', '1.5.1', false],
    ['bridge-current-161', 'bridge', '1.6.1', false],
    ['main-post-agent-refused', 'portal', '1.6.1', false, 'agent-health'],
]) {
    test(`OFF setup parity: ${name}`, async t => {
        const locks = classicWriterFixture(t);
        t.mock.timers.enable({ apis: ['Date'], now: 0 });
        const trace = [];
        const result = await fixture({ locks, role, priorAgent, offline, fail, trace }).run();
        const commands = trace.filter(([kind]) => kind === 'exec');
        assert.ok(commands.length > 0);
        assert.ok(commands.every(([, , cmd]) => !/systemctl\s+stop\s+.*cc-agent|writer-capabilities|celerity-setup-main\.service/.test(cmd)));
        assert.equal(commands.filter(([, , cmd]) => cmd.includes('/releases/latest/download')).length, role === 'portal' && !offline ? 1 : 0);
        assert.equal(result.terminal[0], fail ? 'unknown' : 'succeeded');
        t.diagnostic(`OFF_SETUP_TRACE ${name} ${createHash('sha256').update(JSON.stringify({ trace, result })).digest('hex')}`);
    });
}

test('only bounded integral file sizes on agent-transfer survive append and readback', () => {
    const at = '2026-12-28T00:00:00.000Z', cap = 32 * 1024 * 1024;
    const invalid = [undefined, null, {}, '123', 0, -1, 1.5, NaN, Infinity, cap + 1];
    const input = [1, cap, ...invalid].map(fileBytes => ({ at, code: 'agent-transfer', fileBytes }));
    input.push({ at, code: 'agent-fetch', fileBytes: 1 });
    const log = createSetupLog(() => new Date(at));
    for (const { code, fileBytes } of input) assert.equal(log.append(code, fileBytes), true);
    const expected = [input[0], input[1], ...invalid.map(() => ({ at, code: 'agent-transfer' })), { at, code: 'agent-fetch' }];
    assert.deepEqual(log.snapshot(), expected);
    assert.deepEqual(projectSetupLog(input), expected);
    assert.deepEqual(createSetupLog(() => new Date(at), expected).snapshot(), expected);
});

test('every closed Setup log code has explicit copy in all three locales', () => {
    for (const locale of ['en', 'ru', 'zh-CN']) {
        const { title, empty, ...words } = require(`../../locales/${locale}.json`).nodes.setupLiveLog;
        assert.deepEqual(Object.keys(words).sort(), [...setupLogCodes].sort(), locale);
        assert.ok(Object.values(words).every(value => typeof value === 'string' && value.trim().length > 0), locale);
    }
});

test('Xray publishes exact ordered installer sentinels before the exec closes, never remote text', async t => {
    const locks = classicWriterFixture(t);
    const first = marker(fetchInstaller), second = marker(runInstaller);
    const result = await fixture({ locks, installer: [
        `${second}\n${marker('verify-ready')}\n${secret}\n ${first}\n${first}\r\n${first}\0\n`,
        `x${'x'.repeat(64 * 1024)}`, `${first}\n`, // not a fresh line across chunks
        first.slice(0, 10), first.slice(10), `\n${first}\n${second.slice(0, 29)}`, second.slice(29), '\n',
        `${second}\n${first}\n${marker(existingXray)}\n${marker('unknown')}\n`,
    ] }).run();
    assert.equal(result.response[0], 200);
    assert.deepEqual(result.live, [
        ...sshStages, 'core-xray-prepare', fetchInstaller, runInstaller, 'core-xray-ready',
        'node-config-begin', 'node-tls-begin', 'node-tls-ready', 'node-config-ready', 'node-firewall-attempt',
        'service-start-begin', 'service-start-ready', 'agent-ssh-opening', 'agent-ssh-ready', 'agent-fetch',
        'agent-binary-install', 'agent-binary-ready', 'agent-config-begin', 'agent-config-ready', 'agent-unit-ready',
        'agent-firewall-skipped', 'agent-start-begin', 'agent-start-ready', 'verify-begin', 'verify-ready',
    ]);
    assert.ok(result.events.some(([kind]) => kind === 'script-markers'));
    const at = (kind, value) => result.events.findIndex(([k, v]) => k === kind && v === value);
    assert.ok(at('live', 'identity-begin') < at('wire', 'machine-id-requested'));
    assert.ok(at('wire', 'machine-id-requested') < at('live', 'identity-ready'));
    assert.ok(at('live', 'node-tls-begin') < at('effect', 'tls'));
    assert.ok(at('effect', 'tls') < at('live', 'node-tls-ready'));
    assert.ok(at('live', 'node-firewall-attempt') < at('effect', 'firewall'));
    assert.ok(at('effect', 'agent-start') < at('live', 'agent-firewall-skipped'));
    assert.ok(at('live', 'core-xray-prepare') < at('effect', 'xray-core'));
    assert.ok(at('effect', 'xray-core') < at('live', fetchInstaller));
    assert.ok(at('live', runInstaller) < at('wire', 'xray-installer-before-close'));
    assert.ok(at('wire', 'xray-installer-before-close') < at('live', 'core-xray-ready'));
    assert.ok(at('live', 'verify-begin') < at('effect', 'xray-post-agent-check'));
    assert.ok(at('live', 'verify-ready') < at('effect', 'agent-publication'));
});

test('an installer refusal does not publish core ready or fabricate subsequent effects', async t => {
    const locks = classicWriterFixture(t);
    const result = await fixture({ locks, fail: 'xray-core', installer: [`${marker(fetchInstaller)}\n`, marker(runInstaller)] }).run();
    assert.equal(result.response[0], 500);
    assert.deepEqual(result.live, [...sshStages, 'core-xray-prepare', fetchInstaller]);
});

test('SSH authentication is not identity verification: a mismatched machine stops before the installer', async t => {
    const result = await fixture({ locks: classicWriterFixture(t), fail: 'identity' }).run();
    assert.equal(result.response[0], 409);
    assert.deepEqual(result.live, sshStages.slice(0, -1));
    assert.deepEqual(result.terminal, ['refused', 'identity']);
    assert.ok(!result.effects.includes('xray-core'));
});

test('failed agent TLS and best-effort firewall never report successful configuration', async t => {
    const result = await fixture({ locks: classicWriterFixture(t), agentTls: true, panelSource: true, weakSuccess: 'agent-tls' }).run();
    assert.equal(result.response[0], 200, 'the legacy best-effort commands do not change the POST contract');
    assert.deepEqual(result.live.slice(result.live.indexOf('agent-tls-begin'), result.live.indexOf('verify-begin')), [
        'agent-tls-begin', 'agent-unit-ready', 'agent-firewall-attempt', 'agent-start-begin', 'agent-start-ready',
    ]);
    assert.ok(!result.live.includes('agent-tls-ready'));
    assert.ok(!result.live.some(code => /firewall-.*(?:ready|configured)/.test(code)));
});

test('offline agent progress starts transfer at native stdin dispatch and stops on failed acknowledgement', async t => {
    const locks = classicWriterFixture(t);
    const result = await fixture({ locks, offline: true, fail: 'agent-transfer' }).run();
    assert.equal(result.response[0], 500);
    assert.deepEqual(result.live.slice(-3), ['agent-ssh-opening', 'agent-ssh-ready', 'agent-transfer']);
    assert.deepEqual(result.events.filter(([kind, code]) => kind === 'live' && code === 'agent-transfer'),
        [['live', 'agent-transfer', Buffer.byteLength('kit-fixture')]]);
    assert.ok(!result.live.some(code => [fetchInstaller, runInstaller, 'agent-fetch', 'agent-binary-ready', 'agent-config-begin'].includes(code)));
    const at = (kind, value) => result.events.findIndex(([k, v]) => k === kind && v === value);
    assert.ok(at('effect', 'agent-architecture') < at('live', 'agent-transfer'));
    assert.ok(at('live', 'agent-transfer') < at('effect', 'agent-transfer'));
    const good = await fixture({ locks, offline: true, nodeId: 'b'.repeat(24) }).run();
    assert.equal(good.response[0], 200);
    assert.ok(!good.live.includes('agent-fetch'));
    assert.deepEqual(good.events.filter(([kind, code]) => kind === 'live' && code === 'agent-transfer'),
        [['live', 'agent-transfer', Buffer.byteLength('kit-fixture')]]);
    assert.deepEqual(good.live.slice(good.live.indexOf('agent-transfer'), good.live.indexOf('agent-config-begin')),
        ['agent-transfer', 'agent-binary-ready']);
});

test('legacy success does not confirm Hysteria status, online agent replacement, or a failed agent restart', async t => {
    const locks = classicWriterFixture(t);
    const hysteria = await fixture({ locks, type: 'hysteria', weakSuccess: 'hysteria-start-and-status' }).run();
    assert.equal(hysteria.response[0], 200, 'do not change the legacy restart result');
    assert.equal(hysteria.live.at(-1), 'service-start-begin');
    const agent = await fixture({ locks, weakSuccess: 'agent-binary' }).run();
    assert.equal(agent.response[0], 200, 'do not change legacy downloader success semantics');
    assert.ok(agent.live.includes('agent-fetch'));
    assert.ok(!agent.live.includes('agent-binary-ready'));
    const running = await fixture({ locks, weakSuccess: 'agent-start' }).run();
    assert.equal(running.response[0], 200, 'is-active could still report the old process running');
    assert.ok(running.live.includes('agent-start-begin'));
    assert.ok(!running.live.includes('agent-start-ready'));
});

test('the Hysteria card does not acknowledge Setup before a confirmed restart', async t => {
    const locks = classicWriterFixture(t);
    const unverified = await fixture({ locks, type: 'hysteria', weakSuccess: 'hysteria-start-and-status' }).run({ journal: true });
    assert.equal(unverified.response[0], 200, 'preserve the Setup route status');
    assert.equal(JSON.parse(unverified.response[1]).success, false);
    assert.deepEqual(unverified.terminal, ['unknown', 'service-start']);
    assert.ok(!unverified.effects.includes('node-publication'));
    const verified = await fixture({ locks, type: 'hysteria', nodeId: 'b'.repeat(24) }).run({ journal: true });
    assert.equal(JSON.parse(verified.response[1]).success, true);
    assert.deepEqual(verified.terminal, ['succeeded', 'finish']);
});

test('throwing and rejected live observers cannot change setup effects or response', async t => {
    const locks = classicWriterFixture(t);
    t.mock.timers.enable({ apis: ['Date'], now: 0 });
    const bare = await fixture({ locks }).run({ enabled: false });
    const stagesOnly = await fixture({ locks, observer: null }).run();
    assert.deepEqual(stagesOnly.live, []);
    assert.deepEqual(stagesOnly.response, bare.response);
    assert.deepEqual(stagesOnly.effects, bare.effects);
    for (const observer of [() => { throw Error(secret); }, async () => { throw Error(secret); }, () => new Promise(() => {})]) {
        const observed = await fixture({ locks, observer }).run();
        assert.deepEqual(observed.response, bare.response);
        assert.deepEqual(observed.effects, bare.effects);
        assert.equal(observed.live[0], 'ssh-opening');
        assert.equal(observed.live.at(-1), 'verify-ready');
    }
});

for (const surface of ['panel', 'api']) {
    test(`${surface}: Xray setup progress brackets real work and preserves POST bytes`, async t => {
        const locks = classicWriterFixture(t);
        t.mock.timers.enable({ apis: ['Date'], now: 0 });
        const bare = await fixture({ locks, surface }).run({ enabled: false });
        const observed = await fixture({ locks, surface }).run();
        assert.deepEqual(observed.response, bare.response);
        assert.deepEqual(observed.effects, bare.effects);
        assert.deepEqual(observed.plan, ['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'service-start', 'agent-install', 'verify', 'finish']);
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
        assert.deepEqual(active.get('ssh'), ['ssh-connect']);
    });
}

test('Bridge seeds an idle profile and prepares access, without explicit MAIN restart, overwrite or agent', async t => {
    const locks = classicWriterFixture(t);
    const result = await fixture({ locks, role: 'bridge' }).run();
    assert.deepEqual(result.plan, ['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'finish']);
    assert.deepEqual(result.stages, result.plan.slice(1));
    assert.deepEqual(result.terminal, ['succeeded', 'finish']);
    assert.deepEqual(result.effects, ['load-node', 'ssh', 'bridge-seed', 'xray-core', 'xray-access', 'node-publication', 'cache', 'ssh-end']);
    assert.deepEqual(result.live, [...sshStages, 'core-xray-prepare', 'core-xray-ready', 'node-config-begin', 'node-config-ready']);
});

test('Hysteria includes real install, TLS/config/firewall and start steps; REST omits disabled stages', async t => {
    const locks = classicWriterFixture(t);
    const full = await fixture({ locks, type: 'hysteria' }).run();
    assert.deepEqual(full.plan, ['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'service-start', 'finish']);
    assert.deepEqual(full.stages, full.plan.slice(1));
    assert.deepEqual(full.terminal, ['succeeded', 'finish']);
    assert.deepEqual(full.effects, ['load-node', 'ssh', 'hysteria-core', 'tls', 'upload:/etc/hysteria/config.yaml', 'hysteria-access',
        'firewall', 'hysteria-start-and-status', 'node-publication', 'cache', 'ssh-end']);
    assert.deepEqual(full.live, [...sshStages, 'core-hysteria-install', 'core-hysteria-ready', 'node-config-begin',
        'node-tls-begin', 'node-tls-ready', 'node-config-ready', 'node-firewall-attempt', 'service-start-begin', 'service-start-ready']);
    const limited = await fixture({ locks, type: 'hysteria', surface: 'api' }).run({ body: { installHysteria: false, restartService: false } });
    assert.deepEqual(limited.plan, ['snapshot', 'ssh-connect', 'identity', 'node-config', 'finish']);
    assert.deepEqual(limited.stages, limited.plan.slice(1));
    assert.ok(!limited.effects.some(value => ['hysteria-core', 'hysteria-start-and-status'].includes(value)));
    assert.deepEqual(limited.live, [...sshStages, 'node-config-begin', 'node-tls-begin', 'node-tls-ready',
        'node-config-ready', 'node-firewall-attempt']);
});

test('Xray without requested restart still installs the agent and performs the existing health check', async t => {
    const locks = classicWriterFixture(t);
    const result = await fixture({ locks, surface: 'api' }).run({ body: { restartService: false } });
    assert.deepEqual(result.plan, ['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'agent-install', 'verify', 'finish']);
    assert.deepEqual(result.stages, result.plan.slice(1));
    assert.ok(result.effects.includes('agent-health'));
    assert.ok(!result.effects.some(value => ['xray-start-and-check', 'xray-post-agent-check'].includes(value)));
    assert.ok(!result.live.some(code => code.startsWith('service-start-') || code.startsWith('verify-')));
});

test('preflight refusal and incomplete setup do not claim success or manufacture later stages', async t => {
    const locks = classicWriterFixture(t);
    const refused = await fixture({ locks, missing: true }).run();
    assert.equal(refused.response[0], 404);
    assert.deepEqual(refused.terminal, ['refused', 'snapshot']);
    assert.deepEqual(refused.effects, ['load-node']);
    for (const [fail, stage, status] of [['ssh', 'ssh-connect', 503], ['xray-config', 'node-config', 500], ['agent-health', 'verify', 502]]) {
        // An unknown config write leaves its generation in place. The next
        // failure must exercise a different card, not clear the first lock.
        const result = await fixture({ locks, fail, nodeId: fail === 'agent-health' ? 'b'.repeat(24) : id }).run();
        assert.equal(result.response[0], status);
        assert.deepEqual(result.terminal, [fail === 'ssh' ? 'refused' : 'unknown', stage]);
        assert.ok(!result.stages.includes('finish'));
    }
});

test('REST setup keeps API-key scope and does not attach a session journal to authorized API keys', async t => {
    const locks = classicWriterFixture(t);
    const denied = await fixture({ locks, surface: 'api' }).run({ apiKey: { scopes: [] } });
    assert.equal(denied.response[0], 403);
    assert.deepEqual(denied.events, []);
    const allowed = await fixture({ locks, surface: 'api' }).run({ apiKey: { scopes: ['nodes:write'] } });
    assert.equal(allowed.response[0], 200);
    assert.equal(allowed.plan, undefined);
    assert.equal(allowed.terminal, undefined);
});

const cardTag = `"${'b'.repeat(64)}"`;

function browser({ track = true, data, networkError, storageError } = {}) {
    const partial = fs.readFileSync(path.join(root, 'views/partials/node-form/scripts.ejs'), 'utf8');
    const source = partial.slice(partial.indexOf('const setupButton ='), partial.indexOf('async function getNodeLogs()'))
        .replaceAll('<%= node._id %>', id);
    const scope = 'a'.repeat(64), storage = new Map(), key = `c3.rebuild.pendingSetup:${scope}:${id}`;
    const btn = { disabled: false, dataset: { setupNode: id, setupScope: scope }, lastElementChild: {} };
    const result = { replaceChildren(alert) { this.textContent = alert.textContent; } };
    const posts = [], observations = [], logs = [];
    const window = { C3SetupIdentity: {
        async confirm(node) { assert.equal(node, id); return { cardTag }; },
        async refresh(node) { assert.equal(node, id); },
    }, ...(track && { C3RebuildProgress: {
        newId: () => operationId,
        headers(value) { return value === operationId ? { 'X-Rebuild-Operation-Id': value, 'X-Rebuild-Operation-Journal': '1' } : {}; },
        watchSetup(operation, node, onTerminal) {
            observations.push([operation, node]);
            return () => { observations.at(-1).push('succeeded'); onTerminal('succeeded'); };
        },
    } }) };
    const context = vm.createContext({
        i18n: { setupObservationUnavailable: 'Cannot store Setup ID', setupOutcomeUnconfirmed: 'Setup outcome unconfirmed',
            setupComplete: 'Setup confirmed' }, window,
        document: { getElementById: id => ({ btnSetup: btn, setupResult: result })[id],
            querySelector: selector => selector === '#nodeForm input[name="_csrf"]' ? { value: csrf } : null,
            createElement: () => ({}) },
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
        assert.deepEqual(page.posts, [[`/panel/nodes/${id}/setup`, {
            method: 'POST', credentials: 'same-origin', mode: 'same-origin', redirect: 'error', headers: {
                'X-Rebuild-Operation-Id': operationId, 'X-Rebuild-Operation-Journal': '1',
                'X-CSRF-Token': csrf, 'If-Match': cardTag, Accept: 'application/json',
            },
        }]]);
        assert.deepEqual(page.observations, [[operationId, id, ...(success ? ['succeeded'] : [])]]);
        assert.deepEqual(page.logs, [], 'the Setup screen never renders legacy raw log strings');
        assert.equal(page.btn.disabled, !success);
        assert.equal(page.storage.size, success ? 0 : 1);
        assert.equal(page.result.textContent, success ? 'Setup confirmed' : 'Setup outcome unconfirmed');
    }
});

test('Setup reports an unconfirmed outcome and cannot send twice after transport loss', async () => {
    const failed = browser({ networkError: new Error('lost setup response') });
    await failed.run();
    await failed.run();
    assert.deepEqual(failed.observations, [[operationId, id]]);
    assert.equal(failed.posts.length, 1);
    assert.equal(failed.btn.disabled, true);
    assert.equal(failed.result.textContent, 'Setup outcome unconfirmed');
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
