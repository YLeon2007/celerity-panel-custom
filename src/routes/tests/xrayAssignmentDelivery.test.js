'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { before, after, test } = require('node:test');
const express = require('express');
const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();

const id = n => n.toString(16).padStart(24, '0');
const [A, B, C, NA, NB, N0, NX] = [1, 2, 3, 11, 12, 13, 14].map(id);
const uuid = n => `10000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const calls = [], warnings = [];
let Node, User, Group, locks, sync, startGate, server, manageUser, manageGroup, manageNode, onSend;

before(async () => {
    process.env.C3_REBUILD_ENABLED = 'true';
    const cache = require('../../services/cacheService');
    for (const key of ['del', 'delPattern', 'invalidatePattern', 'invalidateAllSubscriptions']) {
        if (typeof cache[key] === 'function') cache[key] = async () => {};
    }
    const helper = require('../../utils/helpers');
    for (const key of ['invalidateNodesCache', 'invalidateUserCache', 'invalidateUsersBulkCache', 'invalidateGroupsCache']) helper[key] = async () => {};
    const logger = require('../../utils/logger');
    logger.warn = (...msg) => warnings.push(msg.join(' '));
    logger.error = logger.warn;
    require('../../services/webhookService').emit = () => {};
    require('../../services/expireScheduler').notify = () => {};
    await mongo.start();
    Node = mongo.models.HyNode;
    User = require('../../models/hyUserModel');
    Group = require('../../models/serverGroupModel');
    await User.init(); await Group.init();
    locks = require('../../services/rebuildLocks');
    sync = require('../../services/syncService');
    sync._sendAgentRequest = async (node, method, path, body) => {
        const nodeId = String(node._id);
        if (method === 'GET') return { status: 200, data: {} };
        calls.push({ nodeId, method, path, body, held: locks.nodeLockVerifier(nodeId)() });
        if (path === '/sync' && startGate) {
            const gate = startGate; startGate = undefined;
            gate.entered.resolve(); await gate.resume.promise;
        }
        await onSend?.(nodeId, method, path, body);
        return { status: 200, data: { status: 'ok', errors: 0 } };
    };
    sync.checkXrayAgentHealth = async () => ({ online: true });
    manageUser = require('../../mcp/tools/users').manageUser;
    manageGroup = require('../../mcp/tools/groups').manageGroup;
    manageNode = require('../../mcp/tools/nodes').manageNode;
    const app = express();
    app.use(express.json(), express.urlencoded({ extended: false }));
    app.use((req, res, next) => {
        req.session = { authenticated: true, adminUsername: 'fixture' };
        res.locals.t = value => value;
        next();
    });
    app.use('/api/users', require('../users'));
    app.use('/api/nodes', require('../nodes'));
    app.use('/api/groups', require('../groups'));
    app.use('/panel', require('../panel/users'));
    app.use('/panel', require('../panel/nodes'));
    server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
});

after(async () => {
    if (server) await new Promise(resolve => server.close(resolve));
    if (mongo.connection) await mongo.stop();
});

async function request(method, path, data) {
    const form = data instanceof URLSearchParams;
    return fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, redirect: 'manual', signal: AbortSignal.timeout(4000),
        ...(data && { body: form ? data : JSON.stringify(data), headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' } }) });
}
async function ok(method, path, data, status = 200) {
    const response = await request(method, path, data);
    assert.equal(response.status, status, `${method} ${path}: ${await response.text()}`);
    return response.headers.get('location');
}
const names = call => call.body?.users?.map(x => x.email).sort();
const effects = () => calls.map(x => `${x.nodeId}:${x.method}:${x.path}`).sort();
const agentDelta = (node, add, user = 'alice') => `${node}:${add ? 'POST:/users' : `DELETE:/users/${user}`}`;
const agentSync = node => `${node}:POST:/sync`;
async function observed(expected) {
    for (let i = 0; i < 25 && calls.length < expected.length; ++i) await delay(20);
    // Join already queued work, then check that unrelated nodes were not contacted.
    await Promise.all([NA, NB, N0, NX].map(node => locks.withNode(node, () => {})));
    assert.deepEqual(effects(), expected.sort());
    assert.ok(calls.every(call => call.held), 'all roster dispatches must own the stock node lease');
}
async function seed({ active = true, groups = [A], nodes = [], enabled = true, nodeRole = 'standalone', others = [] } = {}) {
    await Promise.all([Node.deleteMany({}), User.deleteMany({}), Group.deleteMany({})]);
    await Group.insertMany([{ _id: A, name: 'a' }, { _id: B, name: 'b' }, { _id: C, name: 'c' }]);
    await Node.collection.insertMany([[NA, [A]], [NB, [B]], [N0, []], [NX, [C]]].map(([id, groups], i) =>
        new Node({ _id: id, name: `Fixture ${i}`, ip: `192.0.2.${i + 1}`, type: 'xray', port: 443,
            active: id !== NA || active, status: 'online', groups, cascadeRole: id === NA ? nodeRole : 'standalone',
            xray: { security: 'none', transport: 'tcp', agentToken: 'fixture', agentTls: false } }).toObject()));
    await User.create([{ userId: 'alice', password: 'fixture', enabled, groups, nodes, xrayUuid: uuid(1) },
        ...others.map((row, i) => ({ password: 'fixture', enabled: true, xrayUuid: uuid(i + 2), ...row }))]);
    calls.length = 0; warnings.length = 0; startGate = undefined; onSend = undefined;
}

const panelUser = groups => new URLSearchParams([['enabled', 'on'], ...groups.map(g => ['groups', g])]);
const panelNode = groups => new URLSearchParams([['active', 'on'], ['type', 'xray'], ['name', 'Fixture 0'],
    ['ip', '192.0.2.1'], ['port', '443'], ['xray.security', 'none'], ['xray.transport', 'tcp'],
    ...groups.map(g => ['groups', g])]);

for (const [label, mutate] of [
    ['REST PUT', () => ok('PUT', '/api/users/alice', { groups: [B] })],
    ['import', () => ok('POST', '/api/users/sync-from-main', { users: [{ userId: 'alice', groups: [B] }] })],
    ['panel form', () => ok('POST', '/panel/users/alice', panelUser([B]), 302)],
    ['MCP', async () => assert.equal((await manageUser({ action: 'update', userId: 'alice', data: { groups: [B] } })).success, true)],
]) test(`single-user group move through ${label}`, async () => {
    await seed(); await mutate();
    assert.deepEqual((await User.findOne({ userId: 'alice' })).groups.map(String), [B]);
    await observed([agentDelta(NA, false), agentDelta(NB, true)]);
    assert.deepEqual(calls.find(x => x.nodeId === NB).body, { email: 'alice', id: uuid(1), flow: '' });
});

test('REST add first group and delete last group toggle implicit access, no-op posts are silent', async () => {
    await seed({ groups: [] });
    await ok('POST', '/api/users/alice/groups', { groups: [A] });
    await observed([agentDelta(N0, false), agentDelta(NA, true)]);
    calls.length = 0;
    await ok('POST', '/api/users/alice/groups', { groups: [A] });
    await ok('DELETE', `/api/users/alice/groups/${B}`);
    await delay(75); await observed([]);
    await ok('DELETE', `/api/users/alice/groups/${A}`);
    await observed([agentDelta(NA, false), agentDelta(N0, true)]);
});

test('enabled and groups in the same write affect only the actually lost or gained assignments', async () => {
    await seed();
    await ok('PUT', '/api/users/alice', { enabled: false, groups: [B] });
    await observed([agentDelta(NA, false)]);
    calls.length = 0;
    await ok('PUT', '/api/users/alice', { enabled: true, groups: [A] });
    await observed([agentDelta(NA, true)]);
});

test('explicit user nodes take precedence over group changes (no public nodes writer)', async () => {
    await seed({ nodes: [NX] });
    await ok('PUT', '/api/users/alice', { groups: [B], nodes: [NB] });
    assert.deepEqual((await User.findOne({ userId: 'alice' })).nodes.map(String), [NX]);
    await delay(75); await observed([]);
});

for (const [label, mutate] of [
    ['REST PUT', () => ok('PUT', `/api/nodes/${NA}`, { groups: [B] })],
    ['panel form', () => ok('POST', `/panel/nodes/${NA}`, panelNode([B]), 302)],
    ['MCP', async () => assert.equal((await manageNode({ action: 'update', id: NA, data: { groups: [B] } })).success, true)],
]) test(`node group move through ${label} sends only one roster`, async () => {
    await seed({ others: [{ userId: 'bob', groups: [B] }] }); await mutate();
    assert.deepEqual((await Node.findById(NA)).groups.map(String), [B]);
    await observed([agentSync(NA)]);
    assert.deepEqual(names(calls[0]), ['bob']);
});

test('REST node group add/remove and duplicate add', async () => {
    await seed({ others: [{ userId: 'bob', groups: [B] }] });
    await ok('POST', `/api/nodes/${NA}/groups`, { groups: [B] });
    await observed([agentSync(NA)]); assert.deepEqual(names(calls[0]), ['alice', 'bob']);
    calls.length = 0;
    await ok('POST', `/api/nodes/${NA}/groups`, { groups: [B] });
    await delay(75); await observed([]);
    await ok('DELETE', `/api/nodes/${NA}/groups/${A}`);
    await observed([agentSync(NA)]); assert.deepEqual(names(calls[0]), ['bob']);
});

for (const [label, mutate] of [
    ['REST', () => ok('DELETE', `/api/groups/${A}`)],
    ['panel', () => ok('POST', `/panel/groups/${A}/delete`, undefined, 302)],
    ['MCP', async () => assert.equal((await manageGroup({ action: 'delete', id: A })).success, true)],
]) test(`group deletion through ${label} syncs orphan users onto existing group-less nodes`, async () => {
    await seed({ others: [{ userId: 'bob', groups: [A, B] }, { userId: 'carol', groups: [A], nodes: [NX] }] });
    await mutate();
    assert.equal(await Group.exists({ _id: A }), null);
    await observed([agentSync(NA), agentSync(N0)]);
    assert.deepEqual(names(calls.find(x => x.nodeId === N0)), ['alice']);
    assert.deepEqual(names(calls.find(x => x.nodeId === NA)), ['alice']);
});

test('Enable publishes active, then rereads under the held lease and syncs the late roster', async () => {
    await seed({ active: false, nodeRole: 'portal' });
    const gate = { entered: withResolversForTest(), resume: withResolversForTest() };
    startGate = gate;
    const activeAtDispatch = [];
    onSend = async () => activeAtDispatch.push((await Node.findById(NA)).active);
    const enable = ok('POST', `/api/nodes/${NA}/enable`);
    try {
        await Promise.race([gate.entered.promise, enable.then(() => assert.fail('Enable did not reach agent'))]);
        assert.equal((await Node.findById(NA)).active, false);
        await ok('PUT', '/api/users/alice', { enabled: false });
        assert.deepEqual(effects(), [agentSync(NA)]);
    } finally { gate.resume.resolve(); await enable; }
    await observed([agentSync(NA), agentSync(NA)]);
    assert.deepEqual(calls.map(names), [['alice'], []]);
    assert.deepEqual(activeAtDispatch, [false, true]);
});

test('Enable does not wait for the corrective reply, and a later change queues behind it', async () => {
    await seed({ active: false, nodeRole: 'portal' });
    const first = { entered: withResolversForTest(), resume: withResolversForTest() };
    const correction = { entered: withResolversForTest(), resume: withResolversForTest() };
    startGate = first;
    const enable = ok('POST', `/api/nodes/${NA}/enable`);
    try {
        await Promise.race([first.entered.promise, enable.then(() => assert.fail('Enable did not reach agent'))]);
        await ok('PUT', '/api/users/alice', { enabled: false });
        startGate = correction;
        first.resume.resolve();
        await enable;
        const sawCorrection = await Promise.race([correction.entered.promise.then(() => true), delay(1000, false, { ref: false })]);
        assert.equal(sawCorrection, true, 'expected a corrective sync under the existing lease');
        await ok('PUT', '/api/users/alice', { enabled: true });
        assert.deepEqual(calls.map(x => x.path), ['/sync', '/sync']);
    } finally {
        first.resume.resolve(); correction.resume.resolve(); await enable;
    }
    await observed([agentSync(NA), agentSync(NA), agentDelta(NA, true)]);
    assert.deepEqual(calls.filter(x => x.path === '/sync').map(names), [['alice'], []]);
    assert.equal(calls.at(-1).body.email, 'alice');
});

test('Classic Enable uses the local queue and does not repeat an unchanged roster', async t => {
    process.env.C3_REBUILD_ENABLED = 'false';
    t.mock.method(sync, '_topologyManagesNode', async () => true);
    try {
        await seed({ active: false });
        await ok('POST', `/api/nodes/${NA}/enable`);
        assert.equal((await Node.findById(NA)).active, true);
        await observed([agentSync(NA)]);
        assert.deepEqual(names(calls[0]), ['alice']);
    } finally { process.env.C3_REBUILD_ENABLED = 'true'; }
});

for (const [label, activate] of [
    ['REST PUT', () => ok('PUT', `/api/nodes/${NA}`, { active: true })],
    ['panel form', () => ok('POST', `/panel/nodes/${NA}`, panelNode([A]), 302)],
    ['MCP', async () => assert.equal((await manageNode({ action: 'update', id: NA, data: { active: true } })).success, true)],
]) test(`${label} publishes an active node with its current roster`, async () => {
    await seed({ active: false, nodeRole: 'portal' });
    const activeAtDispatch = [];
    onSend = async () => activeAtDispatch.push((await Node.findById(NA)).active);
    await activate();
    assert.equal((await Node.findById(NA)).active, true);
    await observed([agentSync(NA)]);
    assert.deepEqual(names(calls[0]), ['alice']);
    assert.deepEqual(activeAtDispatch, [true]);
});

test('Onboarding activation picks up a user changed after the starter roster was sent', async t => {
    await seed({ active: false, others: [{ userId: 'admin', groups: [], nodes: [NX] }] });
    await Group.create({ _id: id(4), name: 'Celerity Primary Access' });
    await Node.updateOne({ _id: NA }, { $addToSet: { groups: id(4) } });
    const identity = require('../../services/nodeSetupIdentity');
    t.mock.method(identity, 'readSetupIdentity', async () => ({ status: 'pinned', pinnedFingerprint: 'fixture' }));
    t.mock.method(identity, 'withSetupIdentity', async (_node, work) => work());
    t.mock.method(identity, 'connectSetupSSH', async () => ({}));
    t.mock.method(identity, 'verifySetupIdentity', async () => {});
    t.mock.method(require('../../services/nodeSetup'), 'execSSH', async () => {
        const admin = await User.findOne({ userId: 'admin' });
        return { success: true, output: JSON.stringify({ users: [{ email: 'admin', account: {
            id: admin.xrayUuid, flow: '', _TypedMessage_: 'xray.proxy.vless.Account',
        } }] }) };
    });
    const tasks = require('../panel/onboardingSetupTask');
    const onboarding = require('../panel/onboardingStarterAccess');
    const Settings = require('../../models/settingsModel');
    await Settings.get();
    const task = await tasks.replace(null, { ...tasks.newTask('fixture', 'fixture'), phase: 'ready', nodes: [{
        id: NA, type: 'xray', state: 'succeeded', receipt: await onboarding.readInstalledCard(NA),
    }] });
    const activeAtDispatch = [];
    onSend = async (_nodeId, _method, path) => {
        activeAtDispatch.push((await Node.findById(NA)).active);
        if (path === '/users') throw Object.assign(new Error('fixture first boot'), { code: 'AGENT_HTTP_ERROR', httpStatus: 503 });
        if (activeAtDispatch.length === 2) await ok('PUT', '/api/users/alice', { enabled: false });
    };
    try {
        await onboarding.finish(task);
        assert.equal((await tasks.readDeployment()).completed, true);
        assert.deepEqual((await User.findOne({ userId: 'admin' })).nodes.map(String), [NX, NA]);
        await observed([agentDelta(NA, true), agentSync(NA), agentSync(NA)]);
        assert.deepEqual(calls.filter(x => x.path === '/sync').map(names), [['admin', 'alice'], ['admin']]);
        assert.deepEqual(activeAtDispatch, [false, false, true]);
    } finally {
        await Settings.updateOne({ _id: 'settings' }, { $set: { 'deployment.completed': false }, $unset: { 'deployment.setupTask': '' } });
    }
});

test('queued delta rereads latest credentials only after admission, without delaying PUT', async () => {
    await seed({ groups: [C] });
    const held = withResolversForTest(); const release = withResolversForTest();
    const blocker = locks.withNode(NB, async () => { held.resolve(); await release.promise; });
    await held.promise;
    try {
        await ok('PUT', '/api/users/alice', { groups: [B] });
        assert.equal(calls.some(x => x.nodeId === NB), false);
        await User.updateOne({ userId: 'alice' }, { $set: { xrayUuid: uuid(3) } });
    } finally { release.resolve(); await blocker; }
    await observed([agentDelta(NX, false), agentDelta(NB, true)]);
    assert.equal(calls.find(x => x.nodeId === NB).body.id, uuid(3));
});

test('HOLD: Classic stock disable cannot overtake a held users-only roster', async () => {
    process.env.C3_REBUILD_ENABLED = 'false';
    await seed({ others: [{ userId: 'bob', groups: [B] }] });
    const syncGate = { entered: withResolversForTest(), resume: withResolversForTest() };
    const otherDelete = withResolversForTest();
    startGate = syncGate;
    onSend = async (node, method) => { if (node === NB && method === 'DELETE') otherDelete.resolve(); };
    let roster;
    try {
        await Node.updateOne({ _id: NA }, { $set: { groups: [A, B] } });
        roster = sync.syncNodeAssignments(NA);
        await syncGate.entered.promise;
        await ok('POST', '/api/users/alice/disable');
        await Promise.race([otherDelete.promise, delay(1000, false, { ref: false }).then(() => assert.fail('stock fanout did not visit NB'))]);
    } finally {
        syncGate.resume.resolve(); await roster;
        await Promise.all([NA, NB, N0, NX].map(node => locks.withNode(node, () => {})));
        process.env.C3_REBUILD_ENABLED = 'true';
    }
    assert.deepEqual(names(calls.find(call => call.path === '/sync')), ['alice', 'bob']);
    assert.deepEqual(calls.filter(call => call.nodeId === NA).map(call => [call.path, call.held]),
        [['/sync', true], ['/users/alice', true]]);
    assert.deepEqual(effects(), [agentSync(NA), ...[NA, NB, N0, NX].map(node => agentDelta(node, false))].sort());
});

test('HOLD: queued Classic full Sync uses the post-admission card and roster', async t => {
    process.env.C3_REBUILD_ENABLED = 'false';
    await seed({ others: [{ userId: 'bob', groups: [B] }] });
    const occupied = withResolversForTest(), release = withResolversForTest();
    const blocker = locks.withNode(NA, async () => { occupied.resolve(); await release.promise; });
    const entered = withResolversForTest(), proceed = withResolversForTest();
    let preAdmission = false;
    t.mock.method(sync, '_topologyManagesNode', async () => {
        preAdmission = !locks.nodeLockVerifier(NA)();
        entered.resolve(); await proceed.promise; return true;
    });
    let started, next;
    try {
        const old = await Node.findById(NA);
        await occupied.promise;
        started = sync.updateXrayNodeConfig(old);
        await new Promise(resolve => setImmediate(resolve));
        await Node.updateOne({ _id: NA }, { $set: { groups: [B] } });
        next = sync.syncNodeAssignments(NA);
        release.resolve();
        await entered.promise;
        if (preAdmission) await next; // Force the old implementation behind the competing roster.
    } finally {
        release.resolve(); proceed.resolve(); await Promise.all([blocker, started, next]);
        process.env.C3_REBUILD_ENABLED = 'true';
    }
    assert.equal(await started, true);
    await observed([agentSync(NA), agentSync(NA)]);
    assert.deepEqual(calls.map(names), [['bob'], ['bob']]);
});

for (const [kind, replacementUuid] of [['enable', 9], ['disable', 1], ['disable', 9]]) test(`HOLD: Classic ${kind} fanout rereads the assigned identity (${replacementUuid}) after admission`, async t => {
    process.env.C3_REBUILD_ENABLED = 'false';
    await seed({ enabled: kind === 'disable' });
    const live = new Map(kind === 'disable' ? [['alice', uuid(1)]] : []);
    onSend = async (node, method, route, body) => {
        if (node !== NA) return;
        if (method === 'DELETE') live.delete(decodeURIComponent(route.slice('/users/'.length)));
        if (method === 'POST' && route === '/users' && !live.has(body.email)) live.set(body.email, body.id);
    };
    const occupied = withResolversForTest(), release = withResolversForTest();
    const blocker = locks.withNode(NA, async () => { occupied.resolve(); await release.promise; });
    const method = kind === 'enable' ? 'addUserToAllXrayNodes' : 'removeUserFromAllXrayNodes';
    const fanout = sync[method], selected = withResolversForTest();
    t.mock.method(sync, method, async user => {
        try { return await fanout.call(sync, user); }
        finally { selected.resolve(); }
    });
    try {
        await occupied.promise;
        await ok('POST', `/api/users/alice/${kind}`);
        await selected.promise;
        if (kind === 'enable') {
            await User.updateOne({ userId: 'alice' }, { $set: { xrayUuid: uuid(9) } });
        } else {
            const old = await User.findOneAndDelete({ userId: 'alice' });
            const replacement = await User.create({ userId: 'alice', password: 'fixture', enabled: true, groups: [A], xrayUuid: uuid(replacementUuid) });
            assert.notEqual(String(replacement._id), String(old._id));
        }
    } finally {
        release.resolve(); await blocker;
        await Promise.all([NA, NB, N0, NX].map(node => locks.withNode(node, () => {})));
        process.env.C3_REBUILD_ENABLED = 'true';
    }
    if (kind === 'enable') {
        await observed([agentDelta(NA, true)]);
        assert.equal(calls[0].body.id, uuid(9));
    } else {
        const otherCalls = [NB, N0, NX].map(node => agentDelta(node, false));
        await observed(replacementUuid === 1 ? otherCalls : [...otherCalls, agentDelta(NA, false), agentDelta(NA, true)]);
        assert.deepEqual(calls.filter(call => call.nodeId === NA).map(call => call.method), replacementUuid === 1 ? [] : ['DELETE', 'POST']);
    }
    assert.equal(live.get('alice'), uuid(replacementUuid));
});

test('HOLD: removing a duplicated last group adds only inherited users to group-less nodes', async () => {
    await seed({ groups: [A, A], others: [{ userId: 'bob', groups: [A, A], nodes: [NX] },
        { userId: 'carol', groups: [A, A, B] }] });
    await Node.updateOne({ _id: NA }, { $set: { groups: [A, B] } });
    await ok('DELETE', `/api/groups/${A}`);
    assert.deepEqual((await User.findOne({ userId: 'alice' })).groups, []);
    await observed([agentSync(NA), agentSync(N0)]);
    assert.deepEqual(names(calls.find(call => call.nodeId === NA)), ['carol']);
    assert.deepEqual(names(calls.find(call => call.nodeId === N0)), ['alice']);
});

for (const mode of ['enable before pull', 'UUID before pull', 'explicit becomes inherited before pull', 'enable after detach']) {
    test(`FIX2 group detach: ${mode}`, { timeout: 10000 }, async t => {
        const after = mode === 'enable after detach';
        const enabling = after || mode === 'enable before pull';
        await seed({ enabled: !enabling, groups: [A, A], nodes: mode.startsWith('explicit') ? [NX] : [], others: [
            { userId: 'disabled', enabled: false, groups: [A, A] },
            { userId: 'explicit', groups: [A, A], nodes: [NX] },
            { userId: 'missing', groups: [A, A] },
            { userId: 'multigroup', groups: [A, B] },
        ] });
        const unset = mode === 'UUID before pull' ? ['alice', 'missing'] : ['missing'];
        await User.collection.updateMany({ userId: { $in: unset } }, { $unset: { xrayUuid: '' } });
        await Node.updateOne({ _id: NA }, { $set: { groups: [A, A, B] } });
        const reached = withResolversForTest(), release = withResolversForTest();
        const userPull = User.updateMany, nodePull = Node.updateMany;
        t.mock.method(User, 'updateMany', async function (...args) {
            if (args[1]?.$pull?.groups) { reached.resolve(); await release.promise; }
            return userPull.apply(this, args);
        });
        t.mock.method(Node, 'updateMany', async function (...args) {
            if (args[1]?.$pull?.groups) await release.promise;
            return nodePull.apply(this, args);
        });

        const deletion = manageGroup({ action: 'delete', id: A });
        const before = mode === 'enable before pull' ? [agentDelta(NA, true)] : [];
        try {
            await Promise.race([reached.promise, deletion.then(() => assert.fail('did not reach group pull'))]);
            if (mode === 'enable before pull') {
                await ok('POST', '/api/users/alice/enable');
                await observed([...before]);
            } else if (mode === 'UUID before pull') {
                await User.updateOne({ userId: 'alice' }, { $set: { xrayUuid: uuid(1) } });
            } else if (mode.startsWith('explicit')) {
                await User.updateOne({ userId: 'alice' }, { $set: { nodes: [] } });
            }
        } finally { release.resolve(); }
        assert.equal((await deletion).success, true);
        assert.deepEqual((await User.findOne({ userId: 'alice' }).lean()).groups, []);
        assert.deepEqual((await User.findOne({ userId: 'explicit' }).lean()).nodes.map(String), [NX]);
        await observed([...before, agentSync(NA), ...(!after ? [agentSync(N0)] : [])]);
        assert.deepEqual(names(calls.find(call => call.path === '/sync' && call.nodeId === NA)), ['multigroup']);
        if (!after) {
            assert.deepEqual(calls.find(call => call.nodeId === N0).body.users, [{ email: 'alice', id: uuid(1), flow: '' }]);
        } else {
            await ok('POST', '/api/users/alice/enable');
            await observed([agentSync(NA), agentDelta(N0, true)]);
        }
    });
}

test('HOLD: failed Classic Enable of an active node records inactive, not only offline', async t => {
    process.env.C3_REBUILD_ENABLED = 'false';
    t.mock.method(sync, '_topologyManagesNode', async () => true);
    try {
        await seed();
        onSend = () => { throw Object.assign(new Error('fixture Sync failure'), { code: 'AGENT_HTTP_ERROR' }); };
        await ok('POST', `/api/nodes/${NA}/enable`, undefined, 500);
        const card = await Node.findById(NA);
        assert.equal(card.status, 'offline');
        assert.equal(card.active, false);
        await observed([agentSync(NA)]);
    } finally { process.env.C3_REBUILD_ENABLED = 'true'; }
});

test('queued node roster sync reads roster under lease and logs one lost reply without retry', async () => {
    await seed({ others: [{ userId: 'bob', groups: [B] }] });
    onSend = () => { throw new Error('synthetic lost reply'); };
    const held = withResolversForTest(); const release = withResolversForTest();
    const blocker = locks.withNode(NA, async () => { held.resolve(); await release.promise; });
    try {
        await held.promise;
        await ok('POST', `/api/nodes/${NA}/groups`, { groups: [B] });
        assert.deepEqual(effects(), []);
        await User.updateOne({ userId: 'bob' }, { $set: { enabled: false } });
    } finally { release.resolve(); await blocker; }
    await observed([agentSync(NA)]);
    assert.deepEqual(names(calls[0]), ['alice']);
    assert.equal(warnings.filter(message => message.includes('synthetic lost reply')).length, 1);
});
