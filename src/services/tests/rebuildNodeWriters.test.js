'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { Duplex } = require('node:stream');
const { IncomingMessage, ServerResponse } = require('node:http');
const test = require('node:test');
const express = require('express');
const mongoose = require('mongoose');
const id = 'a'.repeat(24), relayId = 'b'.repeat(24);
const ip = '192.0.2.10';
const admin = { _id: new mongoose.Types.ObjectId('c'.repeat(24)), username: 'fixture-operator', authVersion: 1 };
const session = { authenticated: true, adminId: String(admin._id), adminUsername: admin.username, authVersion: admin.authVersion };

function request(app, method, url, body = {}, language, authenticated = true) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        const socket = new Duplex({ read() {}, write(chunk, _, done) { chunks.push(chunk.toString()); done(); } });
        socket.remoteAddress = '192.0.2.1';
        const req = new IncomingMessage(socket);
        const headers = { host: 'fixture.invalid' };
        if (language) headers['accept-language'] = language;
        if (/^\/(panel|api)\/nodes\/[a-f0-9]{24}\/setup$/.test(url)) {
            headers['x-csrf-token'] = require('../../routes/panel/csrf').issuePanelCsrfToken({ session });
        }
        Object.assign(req, { method, url, headers, body, session: authenticated ? session : undefined, sessionID: 'fixture' });
        req.push(null);
        const res = new ServerResponse(req);
        res.assignSocket(socket);
        res.once('error', reject);
        res.once('finish', () => {
            const body = chunks.join('').split('\r\n\r\n')[1];
            resolve({ status: res.statusCode, location: res.getHeader('location'), body: body && res.getHeader('content-type')?.includes('json') ? JSON.parse(body) : body });
            socket.destroy();
        });
        app(req, res);
    });
}

test('mounted rebuild node writers cooperate with the real Apply lock and pending-account fence', { timeout: 10000 }, async t => {
    const prev = process.env.C3_REBUILD_ENABLED;
    t.after(() => { if (prev === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = prev; });
    process.env.C3_REBUILD_ENABLED = 'true';
    const Node = require('../../models/hyNodeModel');
    const User = require('../../models/hyUserModel');
    const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
    const Account = require('../../modules/relay-l2tp/models/l2tpUserModel');
    const setup = require('../nodeSetup');
    const cache = require('../cacheService');
    const sync = require('../syncService');
    const { makeLocks } = require('../rebuildLocks');
    const { PIN_FIELD } = require('../rebuildExtraInboundExitStore');
    const panelHelpers = require('../../routes/panel/helpers');
    const { invalidateOnboardingCache } = panelHelpers;
    const { manageNode } = require('../../mcp/tools/nodes');
    invalidateOnboardingCache();
    t.after(invalidateOnboardingCache);
    t.after(() => require('../sshPoolService').closeAll());
    let onboarded = true;
    const Settings = require('../../models/settingsModel');
    t.mock.method(Settings, 'get', async () => ({ deployment: { completed: onboarded } }));
    const readWizardSettings = t.mock.method(Settings, 'findById', () => assert.fail('blocked Save must not read settings under the writer'));
    for (const method of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) t.mock.method(cache, method, async () => {});

    const rows = [
        { id, name: 'Sibling', type: 'hysteria', cascadeRole: 'standalone' },
        { id: relayId, name: 'Relay', type: 'xray', cascadeRole: 'relay', xray: { agentToken: 'fixture' } },
    ].map(({ id, ...row }) => ({ ...row, _id: new mongoose.Types.ObjectId(id), ip, active: true,
        machineId: 'a'.repeat(32), sshHostKeySha256: 'b'.repeat(64), ssh: { port: 22, username: 'root', password: 'fixture' } }));
    let held, pending = true, inRebuild = true, expectUserSync = false, relayState = 'installed';
    let incident, grant, replica, selectedExit, portalIngress;
    const effects = [];
    const lockStore = {
        async insertOne(row) {
            if (held) throw Object.assign(new Error('busy'), { code: 11000 });
            held = row;
            return { acknowledged: true, insertedId: row._id };
        },
        async findOne({ _id, token }) { return held?._id === _id && held.token === token ? held : null; },
        async deleteMany(filter) { assert.deepEqual(filter, { _id: 'apply', token: held.token }); held = null; return { acknowledged: true, deletedCount: 1 }; },
    };
    const collection = mongoose.connection.collection.bind(mongoose.connection);
    t.mock.method(mongoose.connection, 'collection', (name, ...options) => {
        if (name === 'c3_rebuild_locks') return lockStore;
        if (name === 'c3_rebuild_l2tp_retired_relays') return { async findOne({ _id }) {
            assert.ok(held);
            assert.equal(_id, relayId);
            return null;
        } };
        if (name === 'c3_rebuild_l2tp_relay_grants') return { async findOne({ nodeId }) {
            assert.ok(held);
            return nodeId === relayId && grant ? { nodeId } : null;
        } };
        if (name !== 'c3_rebuild_relay_accounts') return collection(name, ...options);
        return { async findOne(filter, options) {
            assert.ok(held, 'pending read must hold Apply');
            assert.deepEqual(filter, { _id: 'pending' });
            assert.equal(options.readPreference, 'primary');
            assert.equal(options.readConcern.level, 'majority');
            if (pending instanceof Error) throw pending;
            return pending ? filter : null;
        } };
    });
    const observe = (name, options) => {
        effects.push(name);
        assert.equal(!!held, inRebuild && !expectUserSync, `${name} used the wrong lock scope`);
        if (options && inRebuild && !expectUserSync) assert.equal(options.writeConcern?.w, 'majority');
    };
    const matching = ({ _id, ip, type, cascadeRole }) => rows.filter(row => (
        (!_id || (_id.$in ? _id.$in.some(id => String(row._id) === String(id))
            : _id.$ne ? String(row._id) !== String(_id.$ne) : String(row._id) === String(_id)))
        && (!ip || row.ip === ip) && (!type || row.type === type) && (!cascadeRole || row.cascadeRole === cascadeRole)
    ));
    function fixture(model, collection) {
        const { buffer, collection: prior } = model.collection;
        model.collection.buffer = false;
        model.collection.collection = collection;
        t.after(() => { model.collection.buffer = buffer; model.collection.collection = prior; });
    }
    fixture(require('../../models/adminModel'), {
        async findOne(filter, options) {
            assert.deepEqual(Object.keys(filter), ['_id']);
            assert.equal(options.readPreference.mode, 'primary');
            assert.equal(options.readConcern.level, 'majority');
            return admin._id.equals(filter._id) ? { ...admin } : null;
        },
    });
    const copy = row => row && { ...row, ssh: { ...row.ssh }, ...(row.xray && { xray: { ...row.xray } }) };
    fixture(Node, {
        async distinct(key, filter, options) {
            assert.equal(key, '_id');
            assert.equal(!!held, inRebuild);
            assert.equal(options.readConcern.level, 'majority');
            return matching(filter.$or.find(part => Object.hasOwn(part, 'ip'))).map(row => row._id);
        },
        async findOne(filter, options) {
            if (!filter.$or) return copy(matching(filter)[0]) ?? null;
            assert.ok(held, 'extra inbound dependency read must hold Apply');
            assert.equal(options.readConcern.level, 'majority');
            assert.equal(options.readPreference.mode, 'primary');
            const [direct, pinned] = filter.$or;
            const directIds = direct['xray.extraInbounds.exitLinkId'].$in.map(String);
            const pinnedIds = pinned[PIN_FIELD].$in.map(String);
            const row = rows.find(node => node.xray?.extraInbounds?.some(extra => directIds.includes(String(extra.exitLinkId)))
                || node[PIN_FIELD]?.some(pin => pinnedIds.includes(String(pin))));
            return row ? { _id: row._id } : null;
        },
        find(filter) { return { toArray: async () => matching(filter).map(copy) }; },
        async findOneAndUpdate(filter, _, options) { observe('edit', options); return copy(matching(filter)[0]); },
        async updateOne(_, __, options) { observe('edit', options); return { acknowledged: true, matchedCount: 1 }; },
        async updateMany(_, __, options) { observe('siblings', options); return { acknowledged: true, matchedCount: 1 }; },
        async findOneAndDelete(filter, options) { observe('delete', options); return copy(matching(filter)[0]); },
    });
    fixture(User, { async updateMany(_, __, options) { observe('user unlink', options); return { acknowledged: true }; } });
    const relayRefs = { $in: [rows[1]._id, relayId] };
    function assertRawExitRead(options) {
        assert.ok(held, 'raw exit dependency reads must hold Apply');
        assert.deepEqual(options, { maxTimeMS: 5000, readPreference: 'primary', readConcern: { level: 'majority' },
            collation: { locale: 'simple' }, projection: { _id: 1 } });
    }
    fixture(State, { async findOne(filter, options) {
        // No applied account-exit map in this fixture; this raw existence
        // check is separate from the Mongoose ownership read below.
        if (Object.hasOwn(filter, '$expr')) {
            assertRawExitRead(options);
            assert.deepEqual(filter, { node: relayRefs, rebuildAppliedAccountMap: { $exists: true },
                $expr: { $ne: ['$rebuildAppliedAccountMap', []] } });
            return null;
        }
        const { node } = filter;
        assert.ok(held, 'ownership read must hold Apply');
        assert.equal(options.readConcern.level, 'majority');
        assert.equal(options.readPreference.mode, 'primary');
        if (relayState instanceof Error) throw relayState;
        return String(node) === relayId && relayState ? { status: relayState, desiredState: 'installed' } : null;
    } });
    fixture(Account, { async countDocuments() { return 2; }, async findOne(filter, options) {
        assert.ok(held);
        if (Object.hasOwn(filter, '$expr')) {
            assertRawExitRead(options);
            assert.deepEqual(filter, { relayNode: relayRefs,
                $expr: { $not: [{ $in: [{ $type: '$rebuildExit' }, ['missing', 'null']] }] } });
            return null; // A replica, when present, inherits its exit.
        }
        assert.deepEqual(filter, { relayNode: relayRefs });
        return replica ? { _id: rows[1]._id } : null;
    } });
    for (const method of ['setupXrayNode', 'setupXrayNodeWithAgent', 'setupNode', 'startNodeRuntime', 'stopNodeRuntime', 'connectSSH']) {
        t.mock.method(setup, method, async () => { observe(method); return { success: true }; });
    }
    t.mock.method(sync, 'schedulePush', () => { effects.push('schedule push'); });
    t.mock.method(sync, 'probeXrayHealth', async () => ({ online: true, xrayStatus: 'online', agentStatus: 'online', info: {}, lastError: '' }));
    const syncStub = t.mock.method(sync, 'updateNodeConfig', async () => { observe('sync'); return true; });
    t.mock.method(panelHelpers, 'connectNodeSSH', async () => { effects.push('connectNodeSSH'); assert.fail('no SSH key transport'); });
    t.mock.method(require('../nodeSSH').prototype, 'connect', async () => { effects.push('NodeSSH.connect'); assert.fail('no config transport'); });
    fixture(require('../../models/serverGroupModel'), {
        async findOneAndUpdate() { effects.push('starter group'); assert.fail('no starter bundle after refusal'); },
    });
    fixture(require('../../models/cascadeLinkModel'), {
        find(filter, options) {
            assert.ok(held, 'exit dependency reads must hold Apply');
            assert.equal(options.readConcern.level, 'majority');
            const matches = (row, query) => Object.entries(query).every(([key, want]) => {
                if (key === '$or') return want.some(branch => matches(row, branch));
                const actual = key.split('.').reduce((value, part) => value?.[part], row);
                if (want?.$in) return want.$in.some(value => String(actual) === String(value));
                return want instanceof mongoose.Types.ObjectId ? want.equals(actual) : actual === want;
            });
            return { toArray: async () => [selectedExit, portalIngress].filter(row => row && matches(row, filter)) };
        },
        async findOne(filter, options) {
            if (filter.$nor) {
                assert.ok(held, 'Setup cascade census holds Apply');
                assert.equal(options.readConcern.level, 'majority');
                assert.equal(filter.$or.length, 7);
                return incident ?? null;
            }
            if (!incident) return null;
            assert.ok(held, 'incident check holds the same lock as deletion');
            assert.equal(options.readConcern.level, 'majority');
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(filter, { $or: ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener',
                'rebuildRelayReserve.nodeId', 'rebuildAppliedRelayReserve.nodeId'].map(field => ({
                [field]: { $in: [rows[1]._id, relayId] },
            })) });
            return incident;
        },
    });
    const { createPanelRouter } = require('../../routes/panel');
    const { i18nMiddleware, t: translate } = require('../../middleware/i18n');

    const app = express();
    app.use(i18nMiddleware);
    app.use('/api/nodes', require('../../middleware/auth'), require('../../routes/nodes'));
    app.use('/api/mcp', require('../../middleware/auth'), require('../../routes/mcp'));
    app.use('/panel', createPanelRouter());
    const api = (method, n, suffix = '', body) => request(app, method, `/api/nodes/${n}${suffix}`, body);
    const panel = (n, suffix = '', body) => request(app, 'POST', `/panel/nodes/${n}${suffix}`, body);
    const mcp = (action, n, data) => manageNode({ action, id: n, data }, () => {});
    const panelEdit = { name: 'Relay', type: 'xray', ip, active: 'on' };
    const http = (send, code = 409) => async reason => {
        const res = await send();
        assert.equal(res.status, code);
        if (code !== 302) {
            assert.equal(res.body.code, reason);
            if (reason === 'REBUILD_L2TP_ACCOUNTS_BLOCKED') assert.equal(res.body.retryAllowed, false);
        }
        else assert.match(res.location, /\?error=/);
    };
    const tool = send => async reason => { const res = await send(); assert.equal(res.code, 409); assert.equal(res.reason, reason); };
    const writers = {
        'REST PUT without role': http(() => api('PUT', relayId, '', { active: false })),
        'REST PUT relay SSH': http(() => api('PUT', relayId, '', { ssh: { username: 'wrong' } })),
        'REST PUT sibling SSH': http(() => api('PUT', id, '', { ssh: { port: 2222 } })),
        'panel save without role': http(() => panel(relayId, '', { ...panelEdit, ip: '192.0.2.99' }), 302),
        'REST delete': http(() => api('DELETE', relayId)),
        'MCP delete': tool(() => mcp('delete', relayId)),
        'REST setup': http(() => api('POST', relayId, '/setup')),
        'panel setup': http(() => panel(relayId, '/setup')),
        'MCP setup': async reason => {
            const reply = await mcp('setup', relayId);
            if (reason.startsWith('SETUP_IDENTITY_')) {
                assert.equal(reply.code, reason);
                assert.equal(reply.status, 409);
            } else {
                assert.equal(reply.code, 409);
                assert.equal(reply.reason, reason);
            }
        },
        'MCP SSH replacement': tool(() => mcp('update', relayId, { ssh: { port: 22, username: 'root' } })),
        'MCP update': tool(() => mcp('update', relayId, { type: 'hysteria' })),
        'REST disable': http(() => api('POST', relayId, '/disable')),
        'REST enable': http(() => api('POST', relayId, '/enable')),
        'panel SSH key': http(() => panel(relayId, '/generate-ssh-key')),
    };
    await t.test('wizard save-only refuses a pending operation without attempting to reuse the card', async () => {
        const _csrf = require('../../routes/panel/csrf').issuePanelCsrfToken({ session });
        onboarded = false;
        try {
            const res = await request(app, 'POST', '/panel/wizard/self-host', { selfHostAction: 'save-cards', _csrf,
                installXray: 'on', 'ssh.ip': ip, 'ssh.password': 'synthetic' });
            assert.equal(res.status, 302);
            assert.match(res.location, /^\/panel\/wizard\/self-host\?error=/);
            assert.equal(readWizardSettings.mock.callCount(), 0);
            assert.deepEqual(effects, []);
            assert.equal(held, null);
        } finally { onboarded = true; }
    });
    for (const [name, refuse] of Object.entries(writers)) await t.test(`pending: ${name}`, async () => {
        effects.length = 0;
        await refuse('REBUILD_L2TP_ACCOUNTS_BLOCKED');
        assert.deepEqual(effects, []);
        assert.equal(held, null);
    });
    effects.length = 0;
    await http(() => panel(relayId, '/restart'))('REBUILD_L2TP_ACCOUNTS_BLOCKED');
    assert.deepEqual(effects, []);
    pending = false;
    for (const [name, refuse] of Object.entries(writers)) await t.test(`installed: ${name}`, async () => {
        effects.length = 0;
        await refuse('REBUILD_L2TP_NODE_WRITE_BLOCKED');
        assert.deepEqual(effects, []);
        assert.equal(held, null);
    });
    for (const state of ['installing', 'removing', 'error', 'not_installed']) {
        relayState = state; // `not_installed` paired with install intent still blocks.
        await writers['REST delete']('REBUILD_L2TP_NODE_WRITE_BLOCKED');
    }
    relayState = new Error('fixture ownership unavailable');
    await http(() => api('DELETE', relayId), 503)('REBUILD_L2TP_ROLE_STATE_UNAVAILABLE');
    relayState = 'installed';
    rows[0].ssh.port = 2222;
    await writers['REST PUT sibling SSH']('REBUILD_L2TP_NODE_WRITE_BLOCKED');
    rows[0].ssh.port = 22;
    pending = new Error('fixture intent read unavailable');
    await http(() => api('PUT', id, '', { ssh: { port: 2222 } }))('REBUILD_L2TP_ACCOUNTS_PERSISTENCE_UNAVAILABLE');
    pending = false;
    assert.deepEqual(effects, []);
    effects.length = 0;
    assert.equal((await api('PUT', relayId, '', { name: 'Rename' })).status, 200);
    assert.equal((await panel(relayId, '', { ...panelEdit, 'ssh.port': '22', 'ssh.username': 'root' })).location, '/panel/nodes');
    assert.ok(effects.includes('edit'));
    await makeLocks(lockStore).run(() => writers['REST setup']('REBUILD_BUSY'));

    relayState = null;
    effects.length = 0;
    assert.equal((await api('PUT', id, '', { ssh: { port: 2222 } })).status, 200);
    assert.deepEqual(effects, ['edit', 'siblings', 'schedule push']);
    effects.length = 0;
    assert.equal((await api('POST', relayId, '/setup')).status, 200);
    assert.deepEqual(effects, ['setupXrayNodeWithAgent', 'edit']);
    effects.length = 0;
    assert.equal((await panel(relayId, '/setup')).status, 200);
    assert.equal((await mcp('setup', relayId)).success, true);
    assert.deepEqual(effects, ['setupXrayNodeWithAgent', 'edit', 'setupXrayNodeWithAgent', 'edit']);
    effects.length = 0;
    await t.test('mounted Setup projects an unacknowledged MAIN mark and keeps OFF Setup unchanged', async t => {
        const drift = require('../mainDrift');
        const code = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
        const lang = 'zh-CN';
        const error = translate(`network.rebuildPreview.operationErrors.${code}`, lang);
        let markReads = 0, markWrites = 0;
        const db = { collection(name) {
            assert.equal(name, 'c3maindrift');
            return {
                async findOne(filter) { markReads++; assert.deepEqual(filter, { _id: relayId }); return null; },
                async updateMany() { markWrites++; throw new Error('private-marker-write-detail'); },
            };
        } };
        drift.configureMainDrift(db, { enabled: true });
        t.after(() => { drift.configureMainDrift(null, { enabled: false }); effects.length = 0; });
        t.mock.method(setup, 'setupXrayNodeWithAgent', async node => {
            await drift.beginMainWrite([node._id], { source: 'setup' });
            observe('setup after mark');
            return { success: true, logs: [] };
        });
        const restSetup = () => request(app, 'POST', `/api/nodes/${relayId}/setup`, {}, lang);
        const mcpSetup = async () => {
            const res = await request(app, 'POST', '/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call',
                params: { name: 'manage_node', arguments: { action: 'setup', id: relayId } } }, lang);
            assert.equal(res.status, 200);
            const reply = Array.from(res.body.matchAll(/^data: (\{.*\})$/gm), match => JSON.parse(match[1]))
                .find(event => event.id === 1);
            assert.ok(reply?.result, res.body);
            return reply.result;
        };

        const rest = await restSetup();
        assert.equal(rest.status, 409);
        assert.deepEqual(rest.body, { success: false, error, code, logs: [] });
        const mcpReply = await mcpSetup();
        assert.equal(mcpReply.isError, true);
        assert.deepEqual(JSON.parse(mcpReply.content[0].text), { success: false, error, code, status: 409 });
        assert.deepEqual(effects, []);
        assert.equal(held, null);
        assert.deepEqual([markReads, markWrites], [2, 2]);

        drift.configureMainDrift(db, { enabled: false });
        assert.equal((await restSetup()).status, 200);
        const mcpOff = await mcpSetup();
        assert.equal(mcpOff.isError, undefined);
        assert.equal(JSON.parse(mcpOff.content[0].text).success, true);
        assert.deepEqual(effects, ['setup after mark', 'edit', 'setup after mark', 'edit']);
        assert.deepEqual([markReads, markWrites], [2, 2]);
        assert.equal(held, null);
    });
    incident = { _id: rows[0]._id, active: false, rebuildDelete: true };
    await writers['REST setup']('SETUP_IDENTITY_LINKED');
    await writers['panel setup']('SETUP_IDENTITY_LINKED');
    await writers['MCP setup']('SETUP_IDENTITY_LINKED');
    await writers['REST delete']('REBUILD_NODE_HAS_LINKS');
    await writers['MCP delete']('REBUILD_NODE_HAS_LINKS');
    assert.deepEqual(effects, []);
    assert.equal((await api('PUT', relayId, '', { name: 'still editable' })).status, 200);
    effects.length = 0;
    incident = null;
    await t.test('dedicated disable and generic edits cannot invalidate a selected exit', async () => {
        const bridge = new mongoose.Types.ObjectId();
        selectedExit = { _id: new mongoose.Types.ObjectId(), portalNode: rows[1]._id, bridgeNode: bridge, active: true };
        portalIngress = { _id: new mongoose.Types.ObjectId(), portalNode: rows[0]._id, bridgeNode: rows[1]._id,
            active: true, rebuildExit: { nodeId: bridge } };
        rows[0].name = 'Portal<\u202e> name';
        for (const writer of ['REST disable', 'REST PUT without role', 'MCP update']) {
            await writers[writer]('REBUILD_EXIT_IN_USE');
            assert.deepEqual(effects, []);
            assert.equal(held, null);
        }
        const reply = await api('POST', relayId, '/disable');
        assert.deepEqual(reply.body.portalNames, ['Portal name']);
        selectedExit = portalIngress = undefined;
    });
    await t.test('portal source role and disable preserve desired and still-applied pins', async () => {
        Object.assign(rows[0], { type: 'xray', cascadeRole: 'portal' });
        portalIngress = { _id: new mongoose.Types.ObjectId(), portalNode: rows[0]._id, bridgeNode: rows[1]._id,
            active: true, rebuildExit: { nodeId: new mongoose.Types.ObjectId() } };
        try {
            await http(() => api('PUT', id, '', { cascadeRole: 'bridge' }))('REBUILD_EXIT_IN_USE');
            portalIngress.rebuildApplied = { listener: rows[0]._id, mode: 'reverse', protocol: 'vless', port: 42009, uuid: 'fixture' };
            portalIngress.rebuildAppliedExit = portalIngress.rebuildExit;
            portalIngress.rebuildExit = null;
            await http(() => api('POST', id, '/disable'))('REBUILD_EXIT_IN_USE');
            await tool(() => mcp('update', id, { active: false }))('REBUILD_EXIT_IN_USE');
            assert.deepEqual(effects, []);
            assert.equal(held, null);
        } finally {
            Object.assign(rows[0], { type: 'hysteria', cascadeRole: 'standalone' });
            portalIngress = undefined;
        }
    });
    await t.test('pending reserve withdrawal protects the card while allowing display edits', async () => {
        const reserveLeg = new mongoose.Types.ObjectId();
        const marker = { nodeId: rows[1]._id, inboundLinkId: reserveLeg, outboundLinkId: new mongoose.Types.ObjectId() };
        portalIngress = { _id: new mongoose.Types.ObjectId(), portalNode: rows[0]._id, bridgeNode: new mongoose.Types.ObjectId(),
            active: true, rebuildRelayReserve: null, rebuildAppliedRelayReserve: marker };
        try {
            for (const writer of ['REST disable', 'REST enable', 'REST setup', 'REST PUT without role', 'MCP update']) {
                await writers[writer]('REBUILD_NODE_HAS_LINKS');
            }
            assert.deepEqual(effects, []);
            assert.equal(held, null);
            assert.equal((await api('PUT', relayId, '', { name: 'Reserved relay' })).status, 200);
            assert.ok(effects.includes('edit'));
            effects.length = 0;
        } finally {
            portalIngress = undefined;
        }
    });
    grant = true;
    await writers['REST delete']('REBUILD_NODE_RETIRE_REQUIRED');
    await writers['MCP delete']('REBUILD_NODE_RETIRE_REQUIRED');
    grant = false;
    const keys = ['C3_REBUILD_L2TP_RELAY_ID', 'C3_REBUILD_L2TP_RELAY_MACHINE_ID', 'C3_REBUILD_L2TP_RELAYS_JSON'];
    const previous = keys.map(key => process.env[key]);
    process.env[keys[0]] = relayId;
    process.env[keys[1]] = 'b'.repeat(32);
    delete process.env[keys[2]];
    try { await writers['REST delete']('REBUILD_NODE_RETIRE_REQUIRED'); }
    finally { keys.forEach((key, i) => { if (previous[i] === undefined) delete process.env[key]; else process.env[key] = previous[i]; }); }
    replica = true;
    await writers['REST delete']('REBUILD_NODE_RETIRE_REQUIRED');
    replica = false;
    assert.deepEqual(effects, []);
    assert.equal((await mcp('delete', relayId)).success, true);
    assert.deepEqual(effects, ['delete', 'user unlink']);

    await t.test('full config sync is fenced; stale standalone snapshots only sync users on a relay', async () => {
        syncStub.mock.restore();
        const row = rows[1];
        t.mock.method(sync, '_getUsersForNode', async node => {
            assert.equal(node.cascadeRole, 'relay');
            return [];
        });
        t.mock.method(sync, '_agentRequest', async (_node, method, path) => {
            assert.equal(method, 'POST');
            effects.push(path);
        });
        pending = true;
        effects.length = 0;
        row.cascadeRole = 'standalone';
        await http(() => api('POST', relayId, '/update-config'))('REBUILD_L2TP_ACCOUNTS_BLOCKED');
        await tool(() => mcp('update_config', relayId))('REBUILD_L2TP_ACCOUNTS_BLOCKED');
        assert.deepEqual(effects, []);
        const stale = Node.hydrate(copy(row));
        row.cascadeRole = 'relay';
        expectUserSync = true;
        assert.equal(await sync.updateXrayNodeConfig(stale), true);
        assert.deepEqual(effects, ['edit', '/sync', 'edit']);
        expectUserSync = false;
        pending = false;
    });

    await t.test('standalone full Sync refuses a lost MAIN mark ACK without remote mutation', async t => {
        const prior = rows[0];
        rows[0] = { ...prior, type: 'xray', xray: { security: 'none', transport: 'tcp', port: 443, agentToken: 'fixture' } };
        t.after(() => { rows[0] = prior; effects.length = 0; });
        const { generateXrayConfigWithApi } = require('../configGenerator');
        const generatorBytes = generateXrayConfigWithApi(Node.hydrate(copy(rows[0])), []);
        const SSH = require('../nodeSSH');
        let uploads = 0;
        const commands = [];
        t.mock.method(SSH.prototype, 'connect', async () => { assert.equal(!!held, inRebuild); });
        t.mock.method(SSH.prototype, 'disconnect', () => {});
        t.mock.method(SSH.prototype, 'exec', async command => {
            commands.push(command);
            assert.match(command, /^if test -f \/usr\/local\/etc\/xray\/config\.json;/);
            return { code: 0, stdout: generatorBytes, stderr: '' };
        });
        t.mock.method(SSH.prototype, 'uploadContent', async () => { uploads++; });
        t.mock.method(sync, '_getUsersForNode', async () => []);
        t.mock.method(sync, '_agentRequest', async (_node, _method, path) => { effects.push(path); });
        t.mock.method(Node.collection.collection, 'updateOne', async (filter, update) => {
            assert.equal(String(filter._id), id);
            assert.equal(update.$set.status, 'syncing');
            observe('edit');
            return { acknowledged: true, matchedCount: 1 };
        });
        const linkCollection = require('../../models/cascadeLinkModel').collection.collection;
        const reserveRead = linkCollection.find.bind(linkCollection);
        t.mock.method(linkCollection, 'find', (filter, options) => {
            if (filter.active !== true) return reserveRead(filter, options);
            assert.equal(!!held, inRebuild);
            return { toArray: async () => [] };
        });
        const stateRead = State.collection.collection.findOne.bind(State.collection.collection);
        t.mock.method(State.collection.collection, 'findOne', (filter, options) => {
            if (filter.desiredState !== 'installed') return stateRead(filter, options);
            assert.equal(!!held, inRebuild);
            return null;
        });
        const code = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
        const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');
        const marks = mainDriftWriterFixture(t, { loseMarkAck: true, beforeMark(nodeId) {
            assert.equal(nodeId, id);
            assert.ok(held, 'the original mark is attempted under Apply');
            assert.equal(uploads, 0);
        } });
        effects.length = 0;
        // Check the mounted, authorized synchronous route first, before the
        // service rejection and effect-count assertions on the same path.
        const url = `/api/nodes/${id}/update-config`;
        assert.equal((await request(app, 'POST', url, {}, 'zh-CN', false)).status, 401);
        assert.deepEqual(marks.events, []);
        const response = await request(app, 'POST', url, {}, 'zh-CN');
        assert.equal(marks.events.filter(event => event.kind === 'mark').length, 1, 'fixture must reach the actual Mongo mark');
        assert.equal(response.status, 409, JSON.stringify(response.body));
        assert.deepEqual(response.body, { success: false, code, error: translate(`network.rebuildPreview.operationErrors.${code}`, 'zh-CN') });
        await assert.rejects(sync.updateNodeConfig(Node.hydrate(copy(rows[0]))), { code });
        assert.equal(held, null);
        assert.equal(marks.rows.get(id).status, 'unknown');
        assert.equal(marks.events.filter(event => event.kind === 'mark').length, 2);
        assert.equal(commands.length, 2);
        assert.equal(uploads, 0);
        assert.deepEqual(effects, ['edit', 'edit'], 'only local syncing status was written');

        await t.test('a borrowed writer keeps its boolean outcome', async () => {
            const { withNodeWrite } = require('../rebuildRelayRoleGuard');
            const result = await withNodeWrite(id, (_options, current, _verify, nodeLock) => sync.updateNodeConfig(current, { nodeLock }));
            assert.equal(result, false);
            assert.equal(marks.events.filter(event => event.kind === 'mark').length, 3);
            assert.equal(uploads, 0);
            assert.equal(held, null);
            assert.deepEqual(effects, ['edit', 'edit', 'edit']);
        });

        await t.test('sync fanout catches the rejection and REST Sync refuses before acknowledging start', async t => {
            const node = Node.hydrate(copy(rows[0]));
            const find = Node.find.bind(Node);
            t.mock.method(Node, 'find', (query, ...args) => (query.active === true && Object.keys(query).length === 1) ? [node] : find(query, ...args));
            const completed = t.mock.method(require('../webhookService'), 'emit', () => {});
            await sync.syncAllNodes();
            assert.equal(sync.isSyncing, false);
            assert.equal(completed.mock.callCount(), 1);

            const update = sync.updateNodeConfig.bind(sync);
            let work;
            t.mock.method(sync, 'updateNodeConfig', (...args) => { work = update(...args); return work; });
            const start = await request(app, 'POST', `/api/nodes/${id}/sync`, {}, 'zh-CN');
            await assert.rejects(work, { code });
            assert.equal(start.status, 409);
            assert.deepEqual(start.body, { success: false, code, error: translate(`network.rebuildPreview.operationErrors.${code}`, 'zh-CN') });
            assert.equal(held, null);
            assert.equal(marks.events.filter(event => event.kind === 'mark').length, 5);
            assert.equal(uploads, 0);
            assert.deepEqual(effects, ['edit', 'edit', 'edit', 'edit', 'edit']);
        });

        await t.test('an upload failure with the same code is not a no-dispatch refusal', async t => {
            effects.length = 0;
            const acknowledged = mainDriftWriterFixture(t);
            t.mock.method(SSH.prototype, 'uploadContent', async () => {
                uploads++;
                throw Object.assign(new Error('fixture lost upload completion'), { code });
            });
            const failed = await request(app, 'POST', url, {}, 'zh-CN');
            assert.deepEqual({ status: failed.status, body: failed.body }, { status: 500, body: { error: 'Не удалось обновить конфиг' } });
            assert.equal(uploads, 1);
            assert.deepEqual(acknowledged.events.map(event => event.kind), ['observe', 'mark']);
            assert.deepEqual(effects, ['edit']);
            assert.equal(held, null);
        });

        await t.test('MCP config update localizes only its own pre-dispatch MAIN mark failure', async t => {
            effects.length = 0;
            const lost = mainDriftWriterFixture(t, { loseMarkAck: true });
            const args = { action: 'update_config', id };
            const lang = 'ru', key = `network.rebuildPreview.operationErrors.${code}`;
            const uploadCount = uploads;
            assert.deepEqual(await manageNode(args, () => {}, messageKey => translate(messageKey, lang)), {
                success: false, code, status: 409, error: translate(key, lang),
            });
            assert.deepEqual(lost.events.map(event => event.kind), ['observe', 'mark']);
            assert.deepEqual(effects, ['edit']);
            assert.equal(uploads, uploadCount);
            assert.equal(held, null);

            const acknowledged = mainDriftWriterFixture(t);
            const upload = t.mock.method(SSH.prototype, 'uploadContent', async () => {
                throw Object.assign(new Error('fixture lost upload completion'), { code });
            });
            assert.deepEqual(await manageNode(args, () => {}, messageKey => translate(messageKey, lang)), {
                success: false, error: 'Failed to update config',
            });
            assert.equal(upload.mock.callCount(), 1);
            assert.deepEqual(acknowledged.events.map(event => event.kind), ['observe', 'mark']);
        });

        await t.test('REST Sync waits for the majority mark but not for MAIN publication', async t => {
            effects.length = 0;
            const markEntered = withResolversForTest(), markAck = withResolversForTest();
            const uploadEntered = withResolversForTest(), uploadAck = withResolversForTest();
            const marked = mainDriftWriterFixture(t, { async beforeMark() {
                markEntered.resolve();
                await markAck.promise;
            } });
            t.mock.method(sync, 'checkXrayAgentHealth', async () => ({ online: true }));
            t.mock.method(setup, 'reloadCcAgent', async () => { effects.push('agent reload'); });
            t.mock.method(Node.collection.collection, 'updateOne', async (_filter, update) => {
                observe(update.$set.status);
                return { acknowledged: true, matchedCount: 1 };
            });
            t.mock.method(SSH.prototype, 'uploadContent', async () => {
                assert.deepEqual(marked.events.map(event => event.kind), ['observe', 'mark']);
                effects.push('upload');
                uploadEntered.resolve();
                await uploadAck.promise;
            });
            const update = sync.updateNodeConfig.bind(sync);
            let work;
            t.mock.method(sync, 'updateNodeConfig', (node, { onStarted }) => {
                work = update(node, { onStarted() {
                    effects.push('started');
                    onStarted();
                } });
                return work;
            });
            let responded = false;
            const response = request(app, 'POST', `/api/nodes/${id}/sync`, {}, 'en').then(reply => {
                responded = true;
                return reply;
            });
            try {
                await markEntered.promise;
                await new Promise(resolve => setImmediate(resolve));
                assert.equal(responded, false);
                assert.deepEqual(effects, ['syncing']);
                markAck.resolve();
                await uploadEntered.promise;
                assert.equal((await response).body.success, true);
                assert.equal(marked.rows.get(id).status, 'unknown');
                assert.deepEqual(effects, ['syncing', 'started', 'upload']);
            } finally {
                markAck.resolve();
                uploadAck.resolve();
                await response;
                await work;
            }
            assert.equal(await work, true);
            assert.deepEqual(marked.events.map(event => event.kind), ['observe', 'mark', 'confirm']);
        });

        for (const mode of ['managed users-only', 'no MAIN writer', 'MAIN drift OFF']) await t.test(`REST Sync preserves early admission for ${mode}`, async t => {
            effects.length = 0;
            const priorSsh = rows[0].ssh;
            const writesMain = mode === 'MAIN drift OFF';
            const managed = mode === 'managed users-only';
            expectUserSync = managed;
            const marked = mainDriftWriterFixture(t, { loseMarkAck: true });
            if (writesMain) marked.drift.configureMainDrift({ collection() { assert.fail('OFF must not read diagnostics'); } }, { enabled: false });
            else if (!managed) rows[0].ssh = { port: priorSsh.port, username: priorSsh.username };
            t.after(() => { rows[0].ssh = priorSsh; expectUserSync = false; });

            const entered = withResolversForTest(), resume = withResolversForTest();
            t.mock.method(sync, '_getUsersForNode', async () => { entered.resolve(); await resume.promise; return []; });
            t.mock.method(sync, 'checkXrayAgentHealth', async () => ({ online: true }));
            t.mock.method(setup, 'reloadCcAgent', async () => { effects.push('agent reload'); });
            t.mock.method(Node.collection.collection, 'updateOne', async (_filter, update) => {
                observe(update.$set.status);
                return { acknowledged: true, matchedCount: 1 };
            });
            const upload = t.mock.method(SSH.prototype, 'uploadContent', async () => {});
            const update = sync.updateNodeConfig.bind(sync);
            let work;
            t.mock.method(sync, 'updateNodeConfig', (...args) => { work = update(...args); return work; });
            const response = request(app, 'POST', `/api/nodes/${managed ? relayId : id}/sync`, {}, 'en');
            try {
                await entered.promise;
                assert.equal((await response).body.success, true);
                assert.deepEqual(effects, ['syncing']);
            } finally {
                resume.resolve();
                await work;
            }
            assert.equal(await work, managed || writesMain);
            assert.equal(upload.mock.callCount(), writesMain ? 1 : 0);
            assert.deepEqual(marked.events, []);
            assert.equal(held, null);
        });

        await t.test('OFF keeps ordinary config update without diagnostic I/O', async t => {
            effects.length = 0;
            inRebuild = false;
            process.env.C3_REBUILD_ENABLED = 'false';
            t.after(() => { inRebuild = true; process.env.C3_REBUILD_ENABLED = 'true'; });
            const db = { collection() { assert.fail('OFF must not touch diagnostic storage'); } };
            marks.drift.configureMainDrift(db, { enabled: false });
            t.mock.method(sync, '_topologyManagesNode', async () => false);
            t.mock.method(sync, 'checkXrayAgentHealth', async () => ({ online: true }));
            t.mock.method(setup, 'reloadCcAgent', async () => { effects.push('agent reload'); });
            t.mock.method(SSH.prototype, 'uploadContent', async () => { effects.push('upload'); });
            const updated = await request(app, 'POST', url, {}, 'zh-CN');
            assert.equal(updated.status, 200, JSON.stringify(updated.body));
            assert.equal(updated.body.success, true);
            assert.deepEqual(effects, ['edit', 'upload', 'agent reload', '/restart', '/sync']);
            assert.equal(marks.events.filter(event => event.kind === 'mark').length, 5);
        });
    });

    inRebuild = false;
    pending = true;
    relayState = 'installed';
    process.env.C3_REBUILD_ENABLED = 'false';
    effects.length = 0;
    await writers['REST setup']('SETUP_IDENTITY_LOCK_REQUIRED');
    assert.equal((await mcp('delete', relayId)).success, true);
    assert.deepEqual(effects, ['delete', 'user unlink']);
});
