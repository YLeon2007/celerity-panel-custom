'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const express = require('express');
const { escapeXML } = require('ejs');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { i18nMiddleware } = require('../../middleware/i18n');
const { cards, pair } = require('../../services/tests/helpers/setupIdentityFixture');
const { identityError } = require('../../services/nodeSetupIdentityErrors');

async function mount(t, { rebuild, modeledInstaller = false, mongo, userModel, checkSingleton = false }) {
    const id = 'a'.repeat(24);
    const hyId = 'b'.repeat(24);
    const setTimeout = global.setTimeout;
    t.mock.method(global, 'setTimeout', (fn, ms, ...args) => {
        const timer = setTimeout(fn, ms, ...args);
        return ms === 600000 ? timer.unref() : timer;
    });
    const state = { rows: new Map(), deployment: { completed: false }, reads: [], missingReadback: false, ssh: 0, installs: [], agent: [], activeWrites: 0, cardReads: 0, user: null, group: null };
    const users = new Map();
    Object.defineProperty(state, 'user', {
        get: () => users.get('admin') ?? null,
        set: row => { if (row) users.set('admin', { ...row, userId: 'admin' }); else users.delete('admin'); },
    });
    state.users = users;
    const silent = { info() {}, warn() {}, error() {}, debug() {} };
    let underFence = false;
    const query = (read, concern = 'majority') => ({
        read(pref) { assert.equal(pref, 'primary'); return this; },
        readConcern(level) { assert.ok([concern].flat().includes(level)); return this; },
        maxTimeMS(ms) { assert.equal(ms, 5000); return this; },
        select() { return this; }, populate() { return this; }, sort() { return this; }, lean() { return this; },
        then(resolve, reject) { return Promise.resolve().then(read).then(resolve, reject); },
    });
    const remote = () => { state.ssh++; throw new Error('unexpected Setup or SSH'); };
    const Node = mongo?.models.HyNode ?? class {
        constructor(row) { Object.assign(this, row, { _id: row.type === 'hysteria' ? hyId : id }); }
        async save(options) {
            assert.equal(underFence, true);
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            state.rows.set(this._id, { ...this, updatedAt: new Date() });
            return this;
        }
        static findOne({ ip, type }) {
            return query(() => [...state.rows.values()].find(card => card.ip === ip && card.type === type));
        }
        static findById(id) {
            return query(() => { state.reads.push(id); return !state.missingReadback && state.rows.get(id); });
        }
        static async findByIdAndUpdate(id, { $set }) { Object.assign(state.rows.get(id), $set); }
        static async updateMany(filter, update, options) {
            assert.ok(underFence);
            assert.equal(options.writeConcern.w, 'majority');
            if (update.$set?.active) {
                state.activeWrites++;
                if (state.failPublish-- > 0) throw new Error('fixture publication failure');
            }
            for (const node of state.rows.values()) {
                if (!filter._id.$in.includes(node._id) || node.active !== filter.active) continue;
                if (update.$addToSet) node.groups = [...new Set([...(node.groups ?? []), update.$addToSet.groups])];
                if (update.$set) Object.assign(node, update.$set);
            }
            return { acknowledged: true };
        }
        static find() { return query(() => [...state.rows.values()]); }
        static create() { assert.fail('unfenced card creation'); }
    };
    if (!mongo) Object.assign(Node, cards(id => { state.cardReads++; return state.rows.get(id); }));
    const User = userModel ?? class {
        constructor(doc) { Object.assign(this, doc, { _id: 'd'.repeat(24) }); }
        async save() { assert.ok(underFence); users.set(this.userId, { ...this }); return this; }
        static findOne({ userId }) { return query(() => users.get(userId), ['local', 'majority']); }
        static find() { return query(() => [...users.values()], 'local'); }
        static async updateOne(filter, update) {
            const row = [...users.values()].find(user => filter._id === user._id && filter.updatedAt === user.updatedAt);
            if (!row) return { acknowledged: true, matchedCount: 0 };
            Object.assign(row, update.$set);
            row.groups = [...new Set([...row.groups, update.$addToSet.groups])];
            return { acknowledged: true, matchedCount: 1 };
        }
    };
    const Group = {
        findOne: () => query(() => state.group),
        async findOneAndUpdate(_filter, { $setOnInsert, $set }) {
            assert.ok(underFence);
            state.group ??= { ...$setOnInsert, _id: 'e'.repeat(24) };
            Object.assign(state.group, $set);
            return state.group;
        },
    };
    async function install(node, { progress, confirmServiceStart }) {
        assert.ok(underFence);
        state.installs.push(node._id);
        state.ssh++;
        progress.plan(['snapshot', 'ssh-connect', 'core-install', 'finish']);
        progress.advance('core-install', node.name);
        progress.log?.(node.type === 'hysteria' ? 'core-hysteria-install' : 'core-xray-fetch-installer');
        for (const code of state.extraLog?.[node._id] ?? []) {
            if (Array.isArray(code)) progress.log?.(...code);
            else progress.log?.(code);
        }
        progress.log?.('fixture-private installer output');
        await state.installGate;
        return state.failInstall ? { success: false, error: 'fixture-private' } : { success: true, useTlsFiles: true,
            ...(confirmServiceStart && { serviceStartConfirmed: !state.unconfirmedHysteria }), logs: ['fixture-private'] };
    }
    const finished = async node => {
        state.rows.get(node._id).status = 'online';
        return { success: true, xray_status: 'online', xray_verification: 'available' };
    };
    const agent = async (node, method, endpoint, body, nodeLock) => {
        assert.ok(underFence);
        assert.equal(nodeLock, node._id);
        assert.equal(method, 'POST');
        state.agent.push({ id: node._id, endpoint, body });
        if (endpoint === '/users') {
            assert.equal(body.email, 'admin');
            assert.equal(body.id, state.user.xrayUuid);
            if (state.agentAcceptsDelta) return { status: 200, data: { status: 'ok' } };
            throw Object.assign(new Error('first boot'), { code: 'AGENT_HTTP_ERROR', httpStatus: 503 });
        }
        assert.equal(endpoint, '/sync');
        assert.deepEqual(body.users.map(u => [u.email, u.id]), [['admin', state.user.xrayUuid]]);
        return { status: 200, data: { errors: 0 } };
    };
    let authRequest;
    let singleton;
    const locks = checkSingleton && require('../../services/rebuildLocks').makeLocks({
        async insertOne(row, options) {
            assert.equal(singleton, undefined);
            assert.equal(options.writeConcern.w, 'majority');
            singleton = structuredClone(row);
            (state.singletonInserts ??= []).push(singleton);
            return { acknowledged: true };
        },
        async findOne({ _id, token }) { return singleton?._id === _id && singleton.token === token ? singleton : null; },
        async deleteMany({ _id, token }) {
            assert.equal(singleton._id, _id);
            assert.equal(singleton.token, token);
            singleton = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    });
    const lease = async (fn, options) => {
        if (underFence) throw Object.assign(new Error('fixture busy'), { code: 'REBUILD_BUSY' });
        underFence = true;
        const writes = rebuild ? { writeConcern: { w: 'majority' } } : {};
        try {
            if (locks && options?.allowStaleUnlock === false) return await locks.run(verify => fn(writes, verify), options);
            return await fn(writes, async () => {});
        }
        finally { underFence = false; }
    };
    const Settings = mongo ? require('../../models/settingsModel') : {
        get: async () => ({ deployment: state.deployment }),
        findById: () => query(() => ({ deployment: state.deployment })),
        async update(update) {
            for (const [key, value] of Object.entries(update)) state.deployment[key.slice('deployment.'.length)] = value;
        },
        async updateOne(filter, { $set }, options) {
            assert.equal(filter._id, 'settings');
            assert.deepEqual(filter['deployment.completed'], { $ne: true });
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            await state.beforeSettingsWrite?.($set);
            const root = { deployment: state.deployment };
            for (const [key, expected] of Object.entries(filter)) {
                if (key === '_id') continue;
                const actual = key.split('.').reduce((doc, field) => doc?.[field], root);
                const equal = expected?.$exists === false ? actual === undefined : expected?.$ne === true ? actual !== true : actual === expected;
                if (!equal) return { acknowledged: true, matchedCount: 0 };
            }
            for (const [key, value] of Object.entries($set)) state.deployment[key.slice('deployment.'.length)] = value;
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    };
    const route = require.resolve('../panel/wizard');
    const helpersPath = require.resolve('../panel/helpers');
    const nodesPath = require.resolve('../panel/nodes');
    const taskPath = require.resolve('../panel/onboardingSetupTask');
    const setupRoutesPath = require.resolve('../panel/onboardingSetupRoutes');
    const eventsPath = require.resolve('../panel/setupOperationEvents');
    const adminSessionsPath = require.resolve('../../services/panelAdminSessions');
    const accessPath = require.resolve('../panel/onboardingStarterAccess');
    const authPath = require.resolve('../auth');
    const usersPath = require.resolve('../panel/users');
    const identityPath = require.resolve('../../services/nodeSetupIdentity');
    const previous = new Map([route, helpersPath, nodesPath, taskPath, setupRoutesPath, eventsPath, adminSessionsPath,
        accessPath, authPath, identityPath, usersPath].map(key => [key, require.cache[key]]));
    for (const key of previous.keys()) delete require.cache[key];
    t.after(() => { for (const [key, prior] of previous) { delete require.cache[key]; if (prior) require.cache[key] = prior; } });
    const original = Module._load;
    const admin = { _id: 'f'.repeat(24), username: 'fixture', authVersion: 3 };
    const fixtures = {
        config: { BASE_URL: 'http://panel.local', SESSION_SECRET: 'fixture-only', ENCRYPTION_KEY: 'local-test-only' },
        mode: { isRebuildEnabled: () => rebuild, isRelayReserveEnabled: () => false },
        crypto: { encrypt: () => 'fixture-encrypted', generateNodeSecret: () => 'fixture', generateX25519KeysLocal: () => ({}) },
        setup: { generateAgentToken: () => 'fixture', setupNode: modeledInstaller ? install : remote,
            async execSSH(_conn, command) {
                if (!modeledInstaller) return remote();
                assert.ok(underFence);
                assert.match(command, /inbounduser .* -tag=vless-in -email=admin/);
                return { success: true, output: JSON.stringify({ users: [{ email: 'admin', account: {
                    id: state.badRuntime ? 'wrong-xray-id' : state.user.xrayUuid, flow: 'xtls-rprx-vision', _TypedMessage_: 'xray.proxy.vless.Account',
                } }] }) };
            }, isSameVpsAsPanel: () => false },
    };
    t.mock.method(Module, '_load', function (name, parent, ...args) {
        if (name === 'ssh2') return { Client: remote };
        if (name.endsWith('/config')) return fixtures.config;
        if (name.endsWith('/logger')) return silent;
        // Run the actual SSE lease and stored-session checks, without letting
        // Admin.findOne on an unversioned session buffer against disconnected Mongo.
        if (name === '../models/adminModel' && parent?.filename === adminSessionsPath) {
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
        if (modeledInstaller && name.endsWith('/nodeSetupIdentity') && [nodesPath, accessPath].includes(parent?.filename)) {
            const identity = original.call(this, name, parent, ...args);
            return { ...identity, async withSetupIdentity(node, work, approval) {
                if (!approval && !node.sshHostKeySha256) throw identityError('APPROVAL_REQUIRED');
                if (approval) {
                    if (!approval.approval) throw identityError('APPROVAL_REQUIRED');
                    if (state.guardError) throw state.guardError;
                    Object.assign(state.rows.get(node._id), pair);
                    approval.onVerified({ status: 'pinned' });
                }
                return work();
            }, connectSetupSSH: async () => ({}), verifySetupIdentity: async () => {} };
        }
        const deps = parent?.filename === usersPath ? {
            '../../models/hyUserModel': User, '../../models/hyNodeModel': Node, '../../models/serverGroupModel': Group,
            '../../models/userDeviceModel': {}, '../../services/syncService': { addUserToAllXrayNodes: remote },
            '../../services/expireScheduler': {}, '../../services/hwidDeviceService': {}, '../../services/cacheService': {},
            '../../services/webhookService': { EVENTS: { USER_CREATED: 'created' }, emit() {} },
            '../../utils/helpers': { getSettings: async () => ({}), invalidateUserCache: async () => {} },
        } : [route, nodesPath, taskPath, setupRoutesPath, accessPath].includes(parent?.filename) ? {
            '../../models/hyNodeModel': Node, '../../models/hyUserModel': User, '../../models/serverGroupModel': Group,
            '../../models/cascadeLinkModel': { find: () => query(() => []), countDocuments: async () => 0 },
            '../../models/settingsModel': Settings, '../../services/rebuildMode': fixtures.mode,
            '../../services/cryptoService': parent?.filename === accessPath
                ? original.call(this, name, parent, ...args) : fixtures.crypto,
            '../../services/syncService': {
                finishXraySetup: modeledInstaller ? finished : remote, _agentRequest: agent,
                scheduleUserAssignmentChange() {},
                _getUsersForNode: () => User.find(),
                async syncNodeAssignments(id, { nodeLock, isCurrent, verify }) {
                    assert.ok(underFence);
                    assert.equal(nodeLock, id);
                    const node = state.rows.get(id);
                    if (!node.active) return;
                    const flow = require('../../services/buildAgentConfig').buildAgentConfig(node).inbounds[0].flow;
                    const users = (await User.find()).filter(row => row.enabled && row.groups?.some(group => node.groups?.includes(group)))
                        .map(row => ({ id: row.xrayUuid, email: row.userId, flow }));
                    if (isCurrent?.(users)) return;
                    await verify();
                    await agent(node, 'POST', '/sync', { users }, nodeLock);
                },
            },
            '../../services/sshKeyService': {}, '../../services/nodeSetup': fixtures.setup,
            '../../services/xrayNodeAutoSetup': { setupXrayForRole: modeledInstaller ? install : remote, isXrayBridge: () => false },
            '../../services/nodeSSH': remote,
            '../../services/rebuildRelayRoleGuard': { withNodeWriterFence(fn, opts) {
                    state.finishLockMetadata = opts?.heldOperation;
                    return lease(fn, opts);
                }, assertRelaySetupAllowed: async () => {}, describeRoleError: () => null,
                withNodeWrite: (id, fn, mode) => {
                    assert.equal(mode.fullSetup, true);
                    state.setupLockMetadata = mode.heldOperation;
                    return lease((opts, verify) => fn(opts, state.rows.get(id), verify, id),
                        { allowStaleUnlock: false, heldOperation: mode.heldOperation });
                } },
            '../../services/rebuildLocks': { withNodes: (_ids, fn) => fn(String) },
            '../../utils/helpers': { getActiveGroups: async () => [], invalidateNodesCache: async () => {},
                invalidateGroupsCache: async () => {}, invalidateUserCache: async () => {} },
            axios: { async post(url, body, options) {
                assert.equal(url, 'http://panel.local/api/auth');
                assert.equal(options.maxRedirects, 0);
                const result = await authRequest('/api/auth', body, { json: true });
                state.auth = JSON.parse(result.text);
                return { status: result.status, data: state.auth };
            } },
        } : parent?.filename === helpersPath ? {
            multer: () => ({}), '../../models/settingsModel': Settings,
            '../../services/cryptoService': {}, '../../services/totpService': {}, '../../classicSettings': { stateDirectory: __dirname },
            '../../utils/helpers': {}, '../../services/rebuildMode': fixtures.mode,
        } : parent?.filename === identityPath ? { '../models/hyNodeModel': Node } : parent?.filename === authPath ? {
            '../models/hyUserModel': User,
            '../services/cacheService': { getUser: async () => null, setUser: async () => {} }, '../utils/helpers': { getSettings: async () => ({}) },
        } : {};
        return Object.hasOwn(deps, name) ? deps[name] : original.call(this, name, parent, ...args);
    });
    const router = require(route);
    const nodes = require(nodesPath);
    const { requireAuth, requireOnboarding } = require(helpersPath);
    const session = { authenticated: true, adminId: admin._id, adminUsername: admin.username, authVersion: admin.authVersion };
    const csrf = issuePanelCsrfToken({ session });
    const storedSessions = new Map(['fixture', 'replacement', 'third'].map(sid => [sid, { ...session }]));
    const app = express();
    app.set('views', path.resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');

    app.use(express.json(), express.urlencoded({ extended: false }), (req, res, next) => {
        Object.defineProperty(req, 'ip', { value: '192.0.2.10' });
        if (req.get('X-Fixture-Session')) {
            req.session = { ...session, adminUsername: req.get('X-Fixture-Actor') || session.adminUsername };
            req.sessionID = req.get('X-Fixture-Session');
            req.sessionStore = { get(sid, callback) {
                const stored = storedSessions.get(sid);
                callback(null, stored ? { ...stored } : null);
            } };
            res.locals.csrfToken = csrf;
        }
        res.locals.c3Rebuild = rebuild;
        next();
    });
    app.use(i18nMiddleware);
    const setupEvents = express.Router();
    require(setupRoutesPath).mountEvents(setupEvents);
    app.use('/panel', setupEvents);
    app.use('/panel', requireAuth, router);
    if (userModel) app.use('/panel', requireAuth, require(usersPath));
    app.use('/api/auth', require(authPath));
    app.use('/panel', requireAuth, requireOnboarding, nodes);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wizard-'));
    const socketPath = path.join(dir, 's');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => { await new Promise(resolve => server.close(resolve)); fs.rmSync(dir, { recursive: true }); });
    const request = (uri, body, { authenticated = true, origin = 'http://panel.local', lang = 'en', sid = 'fixture', actor, json = false,
        token, tag, method, lastEventId, firstEvent, onFrame, apiKey } = {}) => new Promise((resolve, reject) => {
        const headers = { host: 'panel.local', origin, 'accept-language': lang };
        if (authenticated) headers['X-Fixture-Session'] = sid;
        if (actor) headers['X-Fixture-Actor'] = actor;
        if (token) headers['X-CSRF-Token'] = token;
        if (apiKey) headers['X-API-Key'] = apiKey;
        if (tag) headers['If-Match'] = tag;
        if (lastEventId) headers['Last-Event-ID'] = lastEventId;
        const data = body && (json ? JSON.stringify(body) : new URLSearchParams(body).toString());
        if (body) {
            headers['content-type'] = json ? 'application/json' : 'application/x-www-form-urlencoded';
            headers['content-length'] = Buffer.byteLength(data);
        }
        const req = http.request({ socketPath, path: uri, method: method ?? (body ? 'POST' : 'GET'), headers, agent: false }, res => {
            let text = '', framed = false;
            res.setEncoding('utf8');
            const done = () => resolve({ text, location: res.headers.location, status: res.statusCode, headers: res.headers });
            res.on('data', chunk => {
                text += chunk;
                if (!framed && text.includes('\n\n') && res.headers['content-type']?.startsWith('text/event-stream')) {
                    framed = true;
                    onFrame?.();
                }
                if (firstEvent && text.includes('\n\n') && res.headers['content-type']?.startsWith('text/event-stream')) {
                    done();
                    res.destroy();
                }
            });
            res.on('end', done);
        });
        req.setTimeout(mongo ? 12_000 : 3000, () => req.destroy(new Error('wizard fixture timed out')));
        req.on('error', reject);
        req.end(data);
    });
    authRequest = request;
    return { id, hyId, state, csrf, request };
}

const wizard = '/panel/wizard/self-host';
const submission = { installXray: 'on', 'ssh.ip': 'node.fixture.invalid', 'ssh.password': 'synthetic' };

test('default self-host submission stages an inactive card and re-entry only reads the owned task', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    const staged = await request(wizard, { ...submission, _csrf: csrf });
    assert.equal(staged.status, 303);
    assert.match(staged.location, /^\/panel\/wizard\/progress\/[a-f0-9-]{36}$/);
    assert.equal(state.rows.get(id).active, false);
    assert.equal(state.deployment.completed, false);
    assert.equal((await request(wizard)).location, staged.location);
    assert.equal((await request('/panel/wizard')).location, staged.location);
    const status = await request(`${staged.location}/status`);
    assert.equal(status.status, 200);
    assert.equal(status.headers['cache-control'], 'no-store');
    assert.doesNotMatch(status.text, /fixture-encrypted|node\.fixture\.invalid|password|owner/);
    assert.deepEqual(JSON.parse(status.text).nodes, [{ id, name: 'Local Xray', type: 'xray', state: 'awaiting' }]);
    assert.equal(state.ssh, 0);
});

async function settled(request, progress, state) {
    for (let i = 0; i < 70; i++) {
        const response = await request(`${progress}/status`);
        assert.equal(response.status, 200);
        const view = JSON.parse(response.text);
        if (view.state === state) return view;
        await new Promise(resolve => setTimeout(resolve, 4));
    }
    assert.fail(`wizard outcome ${state} was not observed`);
}

async function approval(request, progress, id, csrf) {
    const response = await request(`${progress}/nodes/${id}/identity`);
    assert.equal(response.status, 200);
    const readback = JSON.parse(response.text);
    return { route: `${progress}/nodes/${id}/setup`, options: { json: true, token: csrf, tag: readback.cardTag } };
}

test('only exact session, actor and task member reach the canonical read or guarded Setup; no consent means zero SSH', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    const { location } = await request(wizard, { ...submission, selfHostAction: 'setup', _csrf: csrf });
    assert.equal((await request(location)).status, 200);
    const count = state.cardReads;
    for (const options of [{ sid: 'foreign' }, { actor: 'foreign' }]) {
        assert.equal((await request(`${location}/status`, null, options)).status, 404);
        assert.equal((await request(`${location}/nodes/${id}/identity`, null, options)).status, 404);
        assert.equal((await request(`${location}/nodes/${id}/setup`, {}, { ...options, json: true, token: csrf })).status, 404);
    }
    const unknownMember = `${location}/nodes/${'f'.repeat(24)}`;
    assert.equal((await request(`${unknownMember}/identity`)).status, 404);
    assert.equal((await request(`${unknownMember}/setup`, {}, { json: true, token: csrf })).status, 404);
    assert.equal(state.cardReads, count);
    const { route, options } = await approval(request, location, id, csrf);
    assert.equal((await request(route, {}, { ...options, token: undefined })).status, 403);
    const blocked = await request(route, {}, options);
    assert.equal(blocked.status, 409);
    assert.equal(JSON.parse(blocked.text).code, 'SETUP_IDENTITY_APPROVAL_REQUIRED');
    const view = await settled(request, location, 'awaiting');
    assert.equal(view.nodes[0].code, 'SETUP_IDENTITY_APPROVAL_REQUIRED');
    assert.equal(view.nodes[0].state, 'failed');
    assert.equal(state.ssh, 0);
    const skipPath = '/panel/wizard/skip';
    assert.notEqual((await request(skipPath, { _csrf: csrf }, { sid: 'foreign' })).location, '/panel/nodes');
    assert.equal((await request(skipPath, { _csrf: csrf })).location, '/panel/nodes');
    assert.equal(state.rows.get(id).active, false);
    assert.equal(state.deployment.setupTask.phase, 'abandoned');
    assert.equal((await request(`${location}/status`)).status, 404);
    assert.equal(state.ssh, 0);
});

const handoffPath = '/panel/wizard/handoff';
const fresh = { sid: 'replacement' };
const handoff = (request, csrf, task, options = {}) => request(handoffPath,
    { taskId: task.id, rev: task.rev, _csrf: csrf }, { ...fresh, ...options });

for (const phase of ['staging', 'awaiting', 'failed', 'unknown']) {
    test(`wizard handoff preserves ${phase} and only the new session can continue`, async t => {
        const { request, state, id, csrf } = await mount(t, { rebuild: true });
        const { location } = await request(wizard, { ...submission, _csrf: csrf });
        const task = state.deployment.setupTask;
        if (phase === 'staging') Object.assign(task, { phase: 'staging', nodes: [] });
        if (phase === 'unknown') task.phase = 'unknown';
        if (phase === 'failed') Object.assign(task.nodes[0], { state: 'failed', code: 'WIZARD_SETUP_REFUSED' });
        const before = structuredClone(task);
        for (const lang of ['ru', 'en', 'zh-CN']) {
            const view = await request('/panel/wizard', null, { ...fresh, lang });
            assert.equal(view.status, 200);
            assert.match(view.text, /action="\/panel\/wizard\/handoff"/);
            const labels = require(`../../locales/${lang}.json`).wizard;
            assert.ok(labels.handoffHint && view.text.includes(labels.handoffHint));
            assert.ok(labels.handoffContinue && view.text.includes(labels.handoffContinue));
            assert.match(view.text, new RegExp(`name="taskId" value="${before.id}"`));
            assert.match(view.text, new RegExp(`name="rev" value="${before.rev}"`));
            assert.equal(view.text.includes(before.owner), false);
        }
        for (const options of [{ authenticated: false }, { ...fresh, apiKey: 'fixture-only' }]) {
            const page = await request('/panel/wizard', null, options);
            assert.equal(page.text.includes(before.id) || page.text.includes(before.rev), false);
        }
        assert.equal((await handoff(request, 'incorrect-token', before)).status, 403);
        assert.equal((await handoff(request, csrf, before, { apiKey: 'fixture-only' })).status, 403);
        const response = await handoff(request, csrf, before);
        assert.equal(response.status, 303);
        assert.equal(response.location, phase === 'staging' ? '/panel/wizard/self-host' : location);
        const { owner, rev } = state.deployment.setupTask;
        assert.notEqual(owner, before.owner);
        assert.notEqual(rev, before.rev);
        assert.deepEqual(state.deployment.setupTask, { ...before, owner, rev });
        assert.equal((await request(`${location}/status`)).status, 404);
        assert.equal((await request(`${location}/events`)).status, 404);
        assert.equal((await handoff(request, csrf, before, { sid: 'third' })).status, 409);
        if (phase !== 'staging') {
            assert.equal((await request(`${location}/status`, null, fresh)).status, 200);
            assert.equal((await request(`${location}/nodes/${id}/identity`, null, fresh)).status, phase === 'unknown' ? 409 : 200);
        }
        const skip = await request('/panel/wizard/skip', { _csrf: csrf }, fresh);
        assert.equal(skip.location, phase === 'unknown' ? location : '/panel/nodes');
        assert.equal(state.deployment.setupTask.phase, phase === 'unknown' ? 'unknown' : 'abandoned');
        if (phase !== 'unknown') assert.equal((await handoff(request, csrf, state.deployment.setupTask)).status, 404);
        assert.equal(state.ssh, 0);
        assert.deepEqual(state.agent, []);
    });
}

test('wizard handoff allows one CAS winner and closes an existing SSE stream of the former owner', async t => {
    const { request, state, csrf } = await mount(t, { rebuild: true });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const before = structuredClone(state.deployment.setupTask);
    const gotFrame = withResolversForTest();
    const stream = request(`${location}/events`, null, { onFrame: gotFrame.resolve });
    void stream.catch(gotFrame.reject);
    await gotFrame.promise;
    const responses = await Promise.all([handoff(request, csrf, before), handoff(request, csrf, before, { sid: 'third' })]);
    assert.deepEqual(responses.map(r => r.status).sort(), [303, 409]);
    assert.equal(JSON.parse(responses.find(r => r.status === 409).text).code, 'WIZARD_SETUP_BUSY');
    assert.match((await stream).text, /^id: [a-f0-9]+\nevent: setup-progress\ndata: .+\n\n$/);
    assert.equal((await request(`${location}/status`)).status, 404);
    assert.equal(state.ssh, 0);
    assert.deepEqual(state.agent, []);
});

test('wizard handoff refuses while Setup is active', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    const gate = withResolversForTest();
    state.installGate = gate.promise;
    t.after(gate.resolve);
    assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
    try {
        const before = structuredClone(state.deployment.setupTask);
        const response = await handoff(request, csrf, before);
        assert.equal(response.status, 409);
        assert.equal(JSON.parse(response.text).code, 'WIZARD_SETUP_BUSY');
        assert.deepEqual(state.deployment.setupTask, before);
    } finally { gate.resolve(); }
    await settled(request, location, 'succeeded');
});

for (const phase of ['ready', 'publishing']) {
    test(`wizard handoff permits explicit finish in ${phase} without reinstalling`, async t => {
        const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
        if (phase === 'ready') state.users.set('Admin', { _id: 'c'.repeat(24), userId: 'Admin' });
        else state.failPublish = 3;
        const { location } = await request(wizard, { ...submission, _csrf: csrf });
        const { route, options } = await approval(request, location, id, csrf);
        assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
        const failed = await settled(request, location, 'failed');
        assert.equal(failed.nodes[0].state, 'succeeded');
        const before = structuredClone(state.deployment.setupTask);
        assert.equal(before.phase, phase);
        const effects = [state.ssh, state.agent.length, state.activeWrites];
        assert.equal((await handoff(request, csrf, before)).status, 303);
        assert.deepEqual([state.ssh, state.agent.length, state.activeWrites], effects);
        const { owner, rev } = state.deployment.setupTask;
        assert.deepEqual(state.deployment.setupTask, { ...before, owner, rev });
        if (phase === 'ready') state.users.delete('Admin');
        const finish = opts => request(`${location}/finish`, {}, { json: true, token: csrf, ...opts });
        assert.equal((await finish()).status, 404);
        assert.equal((await finish(fresh)).status, 202);
        await settled(path => request(path, null, fresh), location, 'succeeded');
        assert.deepEqual(state.installs, [id]);
        assert.equal((await handoff(request, csrf, state.deployment.setupTask, { sid: 'third' })).status, 404);
    });
}

test('wizard handoff loses its original CAS when explicit finish resumes publishing', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    state.failPublish = 3;
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
    await settled(request, location, 'failed');
    const before = structuredClone(state.deployment.setupTask);
    assert.equal(before.phase, 'publishing');
    const entered = withResolversForTest(), releaseHandoff = withResolversForTest();
    const publishing = withResolversForTest(), releasePublication = withResolversForTest();
    state.beforeSettingsWrite = async ({ 'deployment.setupTask': next }) => {
        if (next.owner !== before.owner) {
            entered.resolve();
            await releaseHandoff.promise;
        } else if (next.phase === 'succeeded') {
            publishing.resolve();
            await releasePublication.promise;
        }
    };
    const take = handoff(request, csrf, before);
    void take.then(() => entered.reject(Error('handoff did not reach CAS')), entered.reject);
    try {
        await entered.promise;
        assert.equal((await request(`${location}/finish`, {}, { json: true, token: csrf })).status, 202);
        await publishing.promise;
        assert.notEqual(state.deployment.setupTask.rev, before.rev);
        releaseHandoff.resolve();
        const denied = await take;
        assert.equal(denied.status, 409);
        assert.equal(JSON.parse(denied.text).code, 'WIZARD_SETUP_BUSY');
        assert.equal(state.deployment.setupTask.owner, before.owner);
    } finally { releaseHandoff.resolve(); releasePublication.resolve(); }
    await settled(request, location, 'succeeded');
    assert.deepEqual(state.installs, [id]);
});

test('a typed dependency refusal after explicit consent does not open SSH or call Setup', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    state.guardError = identityError('LINKED');
    const response = await request(route, { identity: { trustOnFirstUse: true } }, options);
    assert.equal(response.status, 202);
    const outcome = await settled(request, location, 'awaiting');
    assert.equal(outcome.nodes[0].code, 'SETUP_IDENTITY_LINKED');
    assert.equal(outcome.nodes[0].state, 'failed');
    assert.equal(state.ssh, 0);
    assert.deepEqual(state.installs, []);
});

test('an ordinary Xray agent accepts the scoped starter delta, proves runtime and syncs after publication', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true, checkSingleton: true });
    state.agentAcceptsDelta = true;
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
    const outcome = await settled(request, location, 'succeeded');
    assert.equal(outcome.subscription.userId, 'admin');
    assert.deepEqual(state.finishLockMetadata, state.setupLockMetadata);
    assert.deepEqual(state.finishLockMetadata, { kind: 'wizard', operationId: state.deployment.setupTask.id });
    assert.deepEqual(state.singletonInserts.map(({ heldOperation }) => heldOperation),
        [undefined, state.setupLockMetadata, state.finishLockMetadata]);
    assert.ok(state.singletonInserts.every(({ token, heldOperation }) => token !== heldOperation?.operationId));
    assert.deepEqual(state.agent.map(row => [row.id, row.endpoint]), [[id, '/users'], [id, '/sync']]);
});

test('existing active cards are not staged by Setup (explicit save-only remains non-destructive)', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    const row = { _id: id, type: 'xray', active: true, ip: submission['ssh.ip'], ssh: { password: 'existing' }, updatedAt: new Date() };
    state.rows.set(id, row);
    const before = structuredClone(row);
    const refused = await request(wizard, { ...submission, _csrf: csrf });
    assert.match(decodeURIComponent(refused.location), /active card already uses this address/);
    assert.deepEqual(state.rows.get(id), before);
    assert.equal(state.deployment.setupTask, undefined);
    const manual = await request(wizard, { ...submission, _csrf: csrf, selfHostAction: 'save-cards' });
    assert.equal(manual.location, `/panel/nodes/${id}`);
    assert.deepEqual(state.rows.get(id), before);
    assert.equal(state.ssh, 0);
});

test('starter user conflict is session-bound after auto-finish and rejects explicit finish before assignments', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const legacy = { _id: 'c'.repeat(24), userId: 'Admin', password: 'fixture-legacy-not-for-status' };
    state.users.set('Admin', legacy);
    state.agentAcceptsDelta = true;
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
    const view = await (async () => {
        for (let i = 0; i < 70; i++) {
            const status = JSON.parse((await request(`${location}/status`)).text);
            if (['failed', 'succeeded', 'unknown'].includes(status.state)) return status;
            await new Promise(resolve => setTimeout(resolve, 4));
        }
        assert.fail('no terminal finish status');
    })();
    assert.equal(view.state, 'failed', 'a case-equivalent legacy ID must refuse starter creation');
    assert.equal(view.finishCode, 'USER_ID_CASE_CONFLICT');
    assert.equal(view.finishRetryAllowed, true);
    assert.equal(view.subscription, undefined);
    assert.equal(state.deployment.setupTask.phase, 'ready');
    assert.equal((await request(`${location}/status`, null, { sid: 'foreign' })).status, 404);
    const finish = opts => request(`${location}/finish`, {}, { json: true, token: csrf, ...opts });
    const response = await finish({ lang: 'zh-CN' });
    assert.equal(response.status, 409);
    assert.deepEqual(JSON.parse(response.text), { code: 'USER_ID_CASE_CONFLICT', error: '此用户 ID 已存在（不区分大小写）。请选择其他 ID。' });
    assert.deepEqual([...state.users.values()], [legacy]);
    assert.equal(state.group, null);
    assert.equal((state.rows.get(id).groups ?? []).length, 0);
    assert.deepEqual(state.agent, []);
    assert.equal(state.activeWrites, 0);
    // An existing exact admin may resume, even beside the old Admin. No reinstall.
    state.user = { _id: 'd'.repeat(24), username: 'existing exact', password: 'exact-pass', groups: [], enabled: false };
    assert.equal((await finish()).status, 202);
    const recovered = await settled(request, location, 'succeeded');
    assert.equal(recovered.finishCode, undefined);
    assert.equal(recovered.subscription.userId, 'admin');
    assert.deepEqual(state.users.get('Admin'), legacy);
    assert.equal(state.user.password, 'exact-pass');
    assert.deepEqual(state.installs, [id]);
});

test('starter creation waits for a competing panel insert in real Mongo', {
    skip: !process.env.C3_MONGOD && 'requires a disposable Mongo replica set', timeout: 50_000,
}, async t => {
    const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const User = require('../../models/hyUserModel');
    await User.init();
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true, userModel: User });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    const entered = withResolversForTest(), release = withResolversForTest();
    const insert = User.collection.insertOne;
    t.mock.method(User.collection, 'insertOne', async function (doc, ...args) {
        if (doc.userId === 'Admin') { entered.resolve(); await release.promise; }
        return insert.call(this, doc, ...args);
    });
    const winner = request('/panel/users', { userId: 'Admin', _csrf: csrf });
    try {
        await Promise.race([entered.promise, winner.then(wire => assert.fail(`form missed insert (${wire.status})`))]);
        const before = mongo.commands.length;
        assert.equal((await request(route, { identity: { trustOnFirstUse: true } }, options)).status, 202);
        for (let i = 0; i < 70 && state.deployment.setupTask.phase !== 'finalizing'; i++) {
            await new Promise(resolve => setTimeout(resolve, 4));
        }
        await new Promise(resolve => setTimeout(resolve, 50));
        assert.deepEqual(mongo.commands.slice(before).filter(c => c.collection === User.collection.name), [],
            'wizard must not query or insert HyUser before the form insert is acknowledged');
        assert.equal(state.deployment.setupTask.phase, 'finalizing');
        assert.equal(state.group, null);
    } finally { release.resolve(); await winner; }
    assert.equal((await winner).status, 302);
    assert.equal((await settled(request, location, 'failed')).finishCode, 'USER_ID_CASE_CONFLICT');
    assert.deepEqual(await User.collection.distinct('userId'), ['Admin']);
    assert.deepEqual(state.agent, []);
    assert.equal(state.activeWrites, 0);
});

test('dual-protocol Setup is sequential, verifies starter credentials and retries publication without reinstalling', async t => {
    const { request, state, id, hyId, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, installHysteria: 'on', _csrf: csrf });
    assert.equal((await request(wizard, { ...submission, _csrf: csrf }, { sid: 'foreign' })).location.includes('/progress/'), false);
    const hy = await approval(request, location, hyId, csrf);
    const xr = await approval(request, location, id, csrf);
    const consent = { identity: { trustOnFirstUse: true } };
    state.extraLog = { [hyId]: [['agent-transfer', 12_345_678], ['agent-transfer', Infinity]] };
    assert.equal((await request(xr.route, consent, xr.options)).status, 409);
    let releaseInstall;
    state.installGate = new Promise(resolve => { releaseInstall = resolve; });
    t.after(releaseInstall);
    assert.equal((await request(hy.route, consent, hy.options)).status, 202);
    assert.equal((await request(hy.route, consent, hy.options)).status, 409);
    assert.equal((await request('/panel/wizard/skip', { _csrf: csrf })).location, location);
    assert.equal((await settled(request, location, 'running')).nodes[0].state, 'running');
    assert.equal(state.deployment.completed, false);
    const events = `${location}/events`;
    for (const options of [{ sid: 'foreign' }, { actor: 'other' }, { origin: 'http://other.invalid' }]) {
        const denied = await request(events, null, options);
        assert.equal(denied.status, 404);
        assert.doesNotMatch(denied.headers['content-type'] ?? '', /event-stream/);
    }
    const head = await request(events, null, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(head.text, '');
    assert.doesNotMatch(head.headers['content-type'] ?? '', /event-stream/);
    const initial = await request(events, null, { firstEvent: true });
    assert.match(initial.headers['content-type'], /^text\/event-stream\b/);
    assert.doesNotMatch(initial.text, /fixture-private/);
    const event = /^id: [a-f0-9]+\nevent: setup-progress\ndata: (.+)\n\n$/.exec(initial.text);
    assert.ok(event);
    assert.deepEqual(JSON.parse(event[1]), (await settled(request, location, 'running')).progress);
    const log = JSON.parse(event[1]).setupLog;
    assert.deepEqual(log.map(entry => entry.code), ['core-hysteria-install', 'agent-transfer', 'agent-transfer']);
    assert.deepEqual(log.map(entry => entry.fileBytes), [undefined, 12_345_678, undefined]);
    assert.deepEqual(JSON.parse(event[1]).setupNode, { id: hyId,
        setupStage: { step: 'core-install', index: 3, count: 4 }, setupLog: JSON.parse(event[1]).setupLog });
    releaseInstall();
    const first = await settled(request, location, 'awaiting');
    assert.deepEqual(first.nodes.map(row => row.state), ['succeeded', 'awaiting']);
    assert.equal(first.subscription, undefined);

    state.failPublish = 3;
    assert.equal((await request(xr.route, consent, xr.options)).status, 202);
    const failed = await settled(request, location, 'failed');
    assert.equal(failed.finishRetryAllowed, true);
    assert.deepEqual(failed.nodes.map(row => row.state), ['succeeded', 'succeeded']);
    assert.equal(failed.subscription, undefined);
    assert.deepEqual(state.auth, { ok: true, id: 'admin' });
    assert.deepEqual(state.agent.map(row => [row.id, row.endpoint]), [[id, '/users'], [id, '/sync']]);
    assert.equal(state.activeWrites, 3);
    assert.equal((await request(xr.route, consent, xr.options)).status, 409);
    assert.equal((await request(`${location}/finish`, {}, { json: true, token: csrf })).status, 202);
    const final = await settled(request, location, 'succeeded');
    assert.deepEqual(state.installs, [hyId, id]);
    assert.equal(state.agent.length, 2);
    assert.equal(state.deployment.completed, true);
    assert.ok([...state.rows.values()].every(node => node.active && node.groups.includes(state.group._id)));
    assert.equal(final.subscription.userId, 'admin');
    assert.equal(final.subscription.url, `http://panel.local/api/files/${state.user.subscriptionToken}`);
    assert.deepEqual(final.progress.setupLog.map(entry => entry.code),
        ['core-hysteria-install', 'agent-transfer', 'agent-transfer', 'core-xray-fetch-installer']);
    assert.deepEqual(final.nodes[0].setupLog, log);
    const terminal = await request(events);
    const terminalEvent = /^id: ([a-f0-9]+)\nevent: setup-progress\ndata: (.+)\n\n$/.exec(terminal.text);
    assert.ok(terminalEvent);
    assert.deepEqual(JSON.parse(terminalEvent[2]), final.progress);
    assert.doesNotMatch(terminalEvent[2], /subscription|fixture-private|\"nodes\"/);
    assert.equal((await request(events, null, { lastEventId: terminalEvent[1] })).text, '');
    assert.equal(state.group.name, 'Celerity Primary Access');
    assert.equal((await request(`${location}/status`, null, { sid: 'foreign' })).status, 404);
});

test('same-task wizard GET keeps bounded independent setup journals through sequential setup and completion', async t => {
    const { request, state, id, hyId, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, installHysteria: 'on', _csrf: csrf });
    const taskId = location.split('/').at(-1);
    const consent = { identity: { trustOnFirstUse: true } };
    const post = async node => {
        const { route, options } = await approval(request, location, node, csrf);
        assert.equal((await request(route, consent, options)).status, 202);
    };
    const codes = row => row.setupLog?.map(entry => entry.code);
    state.extraLog = { [hyId]: Array(68).fill('core-hysteria-ready'), [id]: Array(69).fill('core-xray-ready') };

    const hyGate = withResolversForTest();
    t.after(hyGate.resolve);
    state.installGate = hyGate.promise;
    await post(hyId);
    const duringHy = await settled(request, location, 'running');
    assert.equal(duringHy.taskId, taskId);
    assert.deepEqual(duringHy.nodes[0].setupStage, { step: 'core-install', index: 3, count: 4 });
    assert.deepEqual(codes(duringHy.nodes[0]), Array(64).fill('core-hysteria-ready'));
    assert.equal(duringHy.nodes[1].setupLog, undefined);
    assert.deepEqual(duringHy.progress.setupLog, duringHy.nodes[0].setupLog);
    assert.match((await request(location)).text, new RegExp(`data-task-id="${taskId}"`));
    assert.deepEqual((await settled(request, location, 'running')).nodes, duringHy.nodes);
    assert.deepEqual(state.installs, [hyId]);
    hyGate.resolve();
    const afterHy = await settled(request, location, 'awaiting');
    assert.deepEqual(afterHy.nodes[0].setupLog, duringHy.nodes[0].setupLog);
    assert.equal(afterHy.nodes[0].setupStage, undefined);

    const xrGate = withResolversForTest();
    t.after(xrGate.resolve);
    state.installGate = xrGate.promise;
    await post(id);
    const duringXr = await settled(request, location, 'running');
    assert.deepEqual(duringXr.nodes[0].setupLog, afterHy.nodes[0].setupLog);
    assert.deepEqual(codes(duringXr.nodes[1]), Array(64).fill('core-xray-ready'));
    assert.deepEqual(duringXr.progress.setupLog, duringXr.nodes[1].setupLog);
    xrGate.resolve();
    const final = await settled(request, location, 'succeeded');
    assert.deepEqual(final.nodes.map(row => row.setupLog), duringXr.nodes.map(row => row.setupLog));
    assert.deepEqual(final.progress.setupLog, duringXr.progress.setupLog);
    assert.deepEqual(state.installs, [hyId, id]);

    const [saved] = state.deployment.setupTask.nodes;
    const { at, code } = saved.setupLog[0];
    saved.setupLog = [{ at, code, stdout: 'fixture-private' }, { at, code: 'fixture-private' }, { at: 'invalid', code }];
    const reloaded = await request(`${location}/status`);
    assert.equal(reloaded.status, 200);
    assert.doesNotMatch(reloaded.text, /fixture-private|stdout/);
    assert.deepEqual(JSON.parse(reloaded.text).nodes[0].setupLog, [{ at, code }]);
});

test('an unconfirmed Hysteria restart cannot finish Setup or publish wizard access', async t => {
    const { request, state, hyId, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, installHysteria: 'on', _csrf: csrf });
    const { route, options } = await approval(request, location, hyId, csrf);
    state.unconfirmedHysteria = true;
    const consent = { identity: { trustOnFirstUse: true } };
    assert.equal((await request(route, consent, options)).status, 202);
    const view = await settled(request, location, 'unknown');
    assert.equal(view.nodes[0].state, 'unknown');
    assert.equal(view.progress.status, 'unknown');
    assert.equal(view.progress.work.percent, null);
    assert.equal(view.subscription, undefined);
    assert.equal(state.deployment.completed, false);
    assert.equal((await request(route, consent, options)).status, 409);
    assert.deepEqual(state.installs, [hyId]);
});

test('contradictory post-install user proof never yields another installer attempt or URL', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    state.badRuntime = true;
    const consent = { identity: { trustOnFirstUse: true } };
    assert.equal((await request(route, consent, options)).status, 202);
    const view = await settled(request, location, 'unknown');
    assert.equal(view.subscription, undefined);
    assert.equal(view.progress.current.step, 'verify-access');
    assert.equal(view.progress.events.at(-1).result, 'unknown');
    assert.equal(state.rows.get(id).active, false);
    assert.equal(state.deployment.completed, false);
    assert.equal((await request(route, consent, options)).status, 409);
    assert.equal((await request(`${location}/finish`, {}, { json: true, token: csrf })).status, 409);
    assert.deepEqual(state.installs, [id]);
    assert.equal(state.agent.length, 2);
});

test('lost staged-card readback can only retry the same selected endpoint and never dispatches an installer', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    state.missingReadback = true;
    const body = { ...submission, _csrf: csrf };
    assert.match((await request(wizard, body)).location, /\?error=/);
    const taskId = state.deployment.setupTask.id;
    const staged = structuredClone(state.rows.get(id));
    assert.equal(staged.active, false);
    state.missingReadback = false;
    const wrong = await request(wizard, { ...body, 'ssh.ip': 'different.fixture.invalid' });
    assert.doesNotMatch(wrong.location, /\/progress\//);
    assert.deepEqual(state.rows.get(id), staged);
    assert.equal((await request(wizard, body)).location, `/panel/wizard/progress/${taskId}`);
    assert.equal(state.deployment.completed, false);
    assert.equal(state.ssh, 0);
});

test('an installer error after verified dispatch remains unknown across read-only reentry', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true, modeledInstaller: true });
    const { location } = await request(wizard, { ...submission, _csrf: csrf });
    const { route, options } = await approval(request, location, id, csrf);
    state.failInstall = true;
    const consent = { identity: { trustOnFirstUse: true } };
    assert.equal((await request(route, consent, options)).status, 202);
    const view = await settled(request, location, 'unknown');
    assert.equal(view.nodes[0].state, 'unknown');
    assert.equal(view.subscription, undefined);
    assert.deepEqual(state.setupLockMetadata, { kind: 'wizard', operationId: state.deployment.setupTask.id });
    assert.equal((await request('/panel/wizard')).location, location);
    assert.equal((await request(route, consent, options)).status, 409);
    assert.equal((await request('/panel/wizard/skip', { _csrf: csrf })).location, location);
    assert.equal(state.deployment.completed, false);
    assert.deepEqual(state.installs, [id]);
    assert.equal(state.agent.length, 0);
});

test('Rebuild saves inactive unpinned cards and finishes onboarding without Setup', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    const card = `/panel/nodes/${id}`;
    assert.equal((await request(card)).location, '/panel/wizard');
    const form = await request(wizard);
    assert.equal(form.status, 200);
    assert.match(form.text, /Save cards without installing/);
    assert.match(form.text, /name="selfHostAction" value="save-cards"/);
    assert.ok(form.text.includes(`name="_csrf" value="${csrf}"`));
    assert.doesNotMatch(form.text, /Install &amp; Continue/);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { wizard: strings } = require(`../../locales/${lang}.json`);
        const translated = await request(wizard, null, { lang });
        assert.equal(translated.status, 200);
        assert.ok(translated.text.includes(escapeXML(strings.prepareCardsHint)), lang);
    }
    const body = { ...submission, selfHostAction: 'save-cards', trustOnFirstUse: 'true' };
    assert.equal((await request(wizard, body, { authenticated: false })).location, '/panel/login');
    assert.equal((await request(wizard, body)).status, 403);
    body._csrf = csrf;
    assert.equal((await request(wizard, body, { origin: 'http://other.invalid' })).status, 403);
    const retired = await request(wizard, { ...body, selfHostAction: 'setup-pinned' });
    assert.match(decodeURIComponent(retired.location), /This wizard action is unavailable/);
    assert.equal(state.rows.size, 0);
    const saved = await request(wizard, body);
    assert.equal(saved.location, card);
    assert.deepEqual(state.reads, [id]);
    assert.deepEqual([state.deployment.completed, state.deployment.profile], [true, 'self-host']);
    assert.equal(state.setupLockMetadata, undefined);
    assert.equal(state.finishLockMetadata, undefined);
    assert.equal(state.rows.get(id).active, false);
    for (const key of ['machineId', 'sshHostKeySha256', 'setupIdentityTrustSource']) assert.equal(state.rows.get(id)[key], undefined);
    const opened = await request(saved.location);
    assert.equal(opened.status, 200, opened.status === 500 ? opened.text.slice(0, 180) : 'open saved card');
    const setup = opened.text.match(/<button[^>]*\bid="btnSetup"[^>]*>/)?.[0] ?? '';
    assert.ok(setup.includes(`data-setup-node="${id}"`));
    assert.doesNotMatch(setup, /\bdisabled\b/);
    assert.match(opened.text, /id="setupIdentityDialog"/);
    assert.doesNotMatch(opened.text, /fixture-encrypted/);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { errors } = require(`../../locales/${lang}.json`);
        const translated = await request(card, null, { lang });
        assert.equal(translated.status, 200);
        for (const code of ['SETUP_IDENTITY_LOCK_REQUIRED', 'SETUP_IDENTITY_LINKED', 'SETUP_IDENTITY_CLASSIC_LINKED']) {
            assert.ok(errors[code], `${lang}: explicit locale entry for ${code}`);
            assert.ok(translated.text.includes(escapeXML(JSON.stringify(code) + ':' + JSON.stringify(errors[code]))), `${lang}: ${code}`);
        }
    }
    const setupState = await request(`${card}/setup-identity`);
    assert.equal(setupState.status, 200);
    const current = JSON.parse(setupState.text);
    assert.equal(current.status, 'unbound');
    assert.deepEqual(current.endpoint, { host: submission['ssh.ip'], port: 22, username: 'root' });
    assert.match(current.cardTag, /^"[a-f0-9]{64}"$/);
    assert.equal(state.ssh, 0);
});

test('Rebuild saves both cards at the selected endpoint and redirects to the node list', async t => {
    const { request, state, id, hyId, csrf } = await mount(t, { rebuild: true });
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf, installHysteria: 'on',
        'ssh.port': '2222', 'ssh.username': 'fixture-admin' });
    assert.equal(result.status, 303);
    assert.equal(result.location, '/panel/nodes');
    assert.deepEqual(state.reads, [hyId, id]);
    assert.deepEqual([...state.rows.values()].map(card => [card.type, card.active, card.ip, card.ssh.port, card.ssh.username]), [
        ['hysteria', false, submission['ssh.ip'], 2222, 'fixture-admin'],
        ['xray', false, submission['ssh.ip'], 2222, 'fixture-admin'],
    ]);
    assert.equal(state.deployment.completed, true);
    assert.equal(state.ssh, 0);
});

test('unconfirmed card readback leaves the wizard closed to normal cards', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    state.missingReadback = true;
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf });
    assert.match(result.location, /^\/panel\/wizard\/self-host\?error=/);
    assert.equal(state.rows.size, 1);
    assert.equal(state.deployment.completed, false);
    assert.equal((await request(`/panel/nodes/${id}`)).location, '/panel/wizard');
    assert.equal(state.ssh, 0);
});

test('an existing card without saved SSH credentials is not presented as ready for Setup', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    state.rows.set(id, { _id: id, type: 'xray', ip: submission['ssh.ip'], ssh: { port: 22, username: 'root' } });
    const existing = structuredClone(state.rows.get(id));
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf });
    assert.match(decodeURIComponent(result.location), /An existing card has no saved SSH credentials/);
    assert.deepEqual(state.rows.get(id), existing);
    assert.equal(state.deployment.completed, false);
    assert.equal(state.ssh, 0);
});

test('Classic offers self-host save-only and keeps the manual handoff', async t => {
    const { request, state, csrf } = await mount(t, { rebuild: false });
    const scenario = '/panel/wizard/scenario';
    assert.equal((await request(scenario, { scenario: 'self-host', _csrf: csrf })).location, wizard);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { wizard: strings } = require(`../../locales/${lang}.json`);
        const start = await request('/panel/wizard', null, { lang });
        assert.equal(start.status, 200);
        assert.match(start.text, /name="scenario" value="self-host"/);
        assert.ok(start.text.includes(escapeXML(strings.classicManualHint)), lang);
        const form = await request(wizard, null, { lang });
        assert.equal(form.status, 200);
        assert.ok(strings.classicSaveOnlyHint && form.text.includes(escapeXML(strings.classicSaveOnlyHint)), lang);
        assert.ok(form.text.includes(escapeXML(strings.saveCards)), lang);
        assert.deepEqual([...form.text.matchAll(/name="selfHostAction" value="([^"]+)"/g)].map(match => match[1]), ['save-cards']);
    }
    assert.equal((await request(scenario, { scenario: 'remote' })).status, 403);
    const continued = await request(scenario, { _csrf: csrf, scenario: 'remote' });
    assert.equal(continued.status, 303);
    assert.equal(continued.location, '/panel/nodes/add');
    assert.equal(state.deployment.completed, true);
    assert.equal((await request(continued.location)).status, 200);
    assert.equal(state.rows.size, 0);
    assert.equal(state.ssh, 0);
});

test('Classic refuses Setup and omitted or malformed actions without starting anything', async t => {
    const { request, state, csrf } = await mount(t, { rebuild: false });
    const body = { ...submission, _csrf: csrf, trustOnFirstUse: 'true' };
    for (const action of [undefined, 'setup', 'setup-pinned', '', ['save-cards', 'setup']]) {
        const result = await request(wizard, { ...body, selfHostAction: action }, { json: true });
        assert.match(result.location, /^\/panel\/wizard\/self-host\?error=/);
    }
    assert.equal(state.rows.size, 0);
    assert.deepEqual(state.deployment, { completed: false });
    assert.deepEqual([state.ssh, state.installs.length, state.agent.length, state.activeWrites, state.user, state.group], [0, 0, 0, 0, null, null]);
});

test('Classic commits the inactive pair once, with no Setup effects', {
    skip: !process.env.C3_MONGOD && 'requires a disposable Mongo replica set', timeout: 60_000,
}, async t => {
    const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { HyNode: Node } = mongo.models;
    const Settings = require('../../models/settingsModel');
    await Settings.init();
    await Settings.get();
    const { request, state, csrf } = await mount(t, { rebuild: false, mongo });
    const body = { ...submission, installHysteria: 'on', 'ssh.port': '2222', 'ssh.username': 'fixture-admin',
        _csrf: csrf, selfHostAction: 'save-cards', active: true, trustOnFirstUse: 'true' };
    const majority = { readConcern: { level: 'majority' }, readPreference: 'primary' };
    const snapshot = () => Node.collection.find({}, majority).sort({ type: 1 }).toArray();
    const deployment = async () => (await Settings.collection.findOne({ _id: 'settings' }, majority)).deployment;
    const post = (fields = {}, opts) => request(wizard, { ...body, ...fields }, opts);
    assert.equal((await post({ _csrf: '' })).status, 403);
    assert.equal((await post({}, { origin: 'http://other.invalid' })).status, 403);
    await Node.collection.dropIndex('ip_1_type_1');
    const withoutIndex = mongo.commands.length;
    assert.match((await post()).location, /^\/panel\/wizard\/self-host\?error=/);
    assert.deepEqual(await snapshot(), []);
    assert.equal((await deployment()).completed, false);
    assert.equal(mongo.commands.slice(withoutIndex).filter(command => command.name === 'commitTransaction').length, 0);
    await Node.createIndexes();

    const reserved = { phase: 'staging' };
    await Settings.collection.updateOne({ _id: 'settings' }, { $set: { 'deployment.setupTask': reserved } });
    assert.match((await post()).location, /^\/panel\/wizard\/self-host\?error=/);
    assert.deepEqual(await snapshot(), []);
    assert.deepEqual((await deployment()).setupTask, reserved);
    await Settings.collection.updateOne({ _id: 'settings' }, { $unset: { 'deployment.setupTask': '' } });

    const node = await new Node({ name: 'Existing', type: 'xray', ip: submission['ssh.ip'], active: true }).save();
    const existing = await snapshot();
    const collision = await post();
    assert.match(decodeURIComponent(collision.location), /A card conflicts with this selection/);
    assert.deepEqual(await snapshot(), existing);
    assert.equal((await deployment()).completed, false);
    await Node.collection.deleteOne({ _id: node._id });

    // Pause the first HTTP request after the real Settings CAS, so the
    // second reaches Mongo while the first transaction is still open.
    const updated = withResolversForTest(), end = withResolversForTest();
    const updateOne = Settings.updateOne;
    let attempts = 0;
    const gate = t.mock.method(Settings, 'updateOne', async function (...args) {
        if (!args[2]?.session || ++attempts !== 1) return updateOne.apply(this, args);
        const ack = await updateOne.apply(this, args);
        updated.resolve();
        await end.promise;
        return ack;
    });
    const secondHost = 'other.fixture.invalid';
    const start = mongo.commands.length;
    const first = post();
    try {
        await Promise.race([updated.promise, first.then(() => assert.fail('first save did not reach the CAS'))]);
        assert.match((await post({ 'ssh.ip': secondHost })).location, /^\/panel\/wizard\/self-host\?error=/);
        assert.equal(attempts, 2);
    } finally {
        end.resolve();
        await first;
        gate.mock.restore();
    }
    assert.equal((await first).location, '/panel/nodes');
    const saved = await snapshot();
    assert.deepEqual(saved.map(card => [card.type, card.active, card.ssh.port, card.ssh.username]), [
        ['hysteria', false, 2222, 'fixture-admin'], ['xray', false, 2222, 'fixture-admin'],
    ]);
    assert.ok(saved.every(card => card.ip === submission['ssh.ip'] && !card.machineId
        && !card.sshHostKeySha256 && !card.groups.length && !card.xray?.agentToken));
    const completed = await deployment();
    assert.equal(completed.completed, true);
    assert.equal(completed.profile, 'self-host');
    assert.equal(completed.setupTask, undefined);
    const commands = mongo.commands.slice(start);
    const commits = commands.filter(command => command.name === 'commitTransaction');
    assert.equal(commits.length, 1);
    const [commit] = commits;
    assert.equal(commit.writeConcern.w, 'majority');
    const joined = commands.filter(command => ['insert', 'update'].includes(command.name)
        && command.lsid === commit.lsid && command.txnNumber === commit.txnNumber && command.autocommit === false);
    assert.equal(joined.filter(command => command.name === 'insert' && command.collection === Node.collection.name).length, 2);
    assert.equal(joined.filter(command => command.name === 'update' && command.collection === Settings.collection.name).length, 1);

    const replayAt = mongo.commands.length;
    assert.equal((await post()).location, '/panel');
    assert.equal((await request(`/panel/nodes/${saved[1]._id}/setup-identity`)).status, 200);
    assert.deepEqual(await snapshot(), saved);
    assert.deepEqual(await deployment(), completed);
    assert.equal(mongo.commands.slice(replayAt).filter(command => ['insert', 'update', 'delete', 'commitTransaction'].includes(command.name)).length, 0);
    assert.deepEqual([state.ssh, state.installs.length, state.agent.length, state.activeWrites, state.user, state.group], [0, 0, 0, 0, null, null]);
});

test('Classic does not retry a majority-committed Save when delivery of COMMIT is lost', {
    skip: !process.env.C3_MONGOD && 'requires a disposable Mongo replica set', timeout: 60_000,
}, async t => {
    const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { HyNode: Node } = mongo.models;
    const Settings = require('../../models/settingsModel');
    await Settings.init();
    await Settings.get();
    const { request, state, csrf, id } = await mount(t, { rebuild: false, mongo });
    assert.equal((await request(`/panel/nodes/${id}/setup-identity`)).location, '/panel/wizard');

    const client = mongo.connection.getClient(), getDb = client.db;
    const admin = getDb.call(client, 'admin'), command = admin.command;
    let commitDelivered = 0;
    const wire = t.mock.method(client, 'db', function (name, ...args) {
        return name === 'admin' ? admin : getDb.call(this, name, ...args);
    });
    const lost = t.mock.method(admin, 'command', async function (payload, ...args) {
        const reply = await command.call(this, payload, ...args);
        if (payload.commitTransaction === 1 && reply.ok === 1 && !reply.writeConcernError) {
            commitDelivered++;
            throw new Error('modeled acknowledgement loss');
        }
        return reply;
    });
    const body = { ...submission, _csrf: csrf, selfHostAction: 'save-cards' };
    let refused;
    try { refused = await request(wizard, body); }
    finally { lost.mock.restore(); wire.mock.restore(); }
    assert.match(decodeURIComponent(refused.location), /The wizard could not confirm the result/);
    assert.equal(commitDelivered, 1);
    assert.deepEqual(mongo.commands.filter(c => c.name === 'commitTransaction').map(c => c.writeConcern.w), ['majority']);
    assert.equal(mongo.commands.some(c => c.name === 'abortTransaction'), false);

    const majority = { readConcern: { level: 'majority' }, readPreference: 'primary' };
    const card = await Node.collection.findOne({ ip: submission['ssh.ip'] }, majority);
    assert.equal(card.active, false);
    const saved = await Settings.collection.findOne({ _id: 'settings' }, majority);
    assert.equal(saved.deployment.completed, true);
    assert.equal(saved.deployment.setupTask, undefined);
    assert.equal((await request('/panel/wizard')).location, '/panel');
    assert.equal((await request(`/panel/nodes/${card._id}/setup-identity`)).status, 200);
    const replayAt = mongo.commands.length;
    assert.equal((await request(wizard, body)).location, '/panel');
    assert.equal(mongo.commands.slice(replayAt).some(c => ['commitTransaction', 'insert', 'update', 'delete'].includes(c.name)), false);
    assert.deepEqual([state.ssh, state.installs.length, state.agent.length, state.activeWrites, state.user, state.group], [0, 0, 0, 0, null, null]);
});