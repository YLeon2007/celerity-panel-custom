'use strict';

const { operationErrorMessage: copy } = require('../../services/rebuildOperationErrors');
const { t: translate, i18nMiddleware } = require('../../middleware/i18n');

process.env.C3_REBUILD_ENABLED = 'true';
const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const test = require('node:test');
const express = require('express');
const { Types: { ObjectId }, mongo: { BSON } } = require('mongoose');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');
const { createRebuildService } = require('../../services/rebuildService');
const { composeRebuildProfiles, ingressTag, egressTag } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');

const ids = Object.fromEntries(['portal', 'relay', 'bridge', 'otherBridge', 'portalLink', 'exit', 'otherExit']
    .map((name, i) => [name, (i + 1).toString(16).padStart(24, '0')]));
const choose = (nodeId, relayGeo = true) => ({ nodeId, relayGeo });
const bson = value => BSON.deserialize(BSON.serialize(value));
const create = { name: 'Portal tunnel', portalNodeId: ids.portal, bridgeNodeId: ids.relay, tunnelSecurity: 'none' };

// Evaluate the computed retirement card projection against the fixture's BSON
// row; normal Mongoose field selection cannot produce its typed authority image.
function projectRetireCard(expr, vars) {
    if (typeof expr === 'string' && expr.startsWith('$$')) {
        return expr.slice(2).split('.').reduce((row, key) => row?.[key], vars);
    }
    if (Array.isArray(expr)) return expr.map(value => projectRetireCard(value, vars));
    if (expr === null || typeof expr !== 'object') return expr;
    const evaluate = value => projectRetireCard(value, vars);
    if (expr.$cond) return evaluate(expr.$cond[evaluate(expr.$cond[0]) ? 1 : 2]);
    if (expr.$in) {
        const [value, choices] = evaluate(expr.$in);
        return choices.includes(value);
    }
    if (expr.$isArray) return Array.isArray(evaluate(expr.$isArray));
    if (expr.$map) {
        const { input, as, in: item } = expr.$map;
        return evaluate(input).map(value => projectRetireCard(item, { ...vars, [as]: value }));
    }
    if (expr.$type) {
        const value = evaluate(expr.$type);
        if (value === undefined) return 'missing';
        if (value === null) return 'null';
        if (Array.isArray(value)) return 'array';
        if (value instanceof ObjectId) return 'objectId';
        if (typeof value === 'number') return value === (value | 0) ? 'int' : 'double';
        return typeof value === 'boolean' ? 'bool' : typeof value;
    }
    return Object.fromEntries(Object.entries(expr).flatMap(([key, expression]) => {
        assert.ok(!key.startsWith('$'), `unsupported fixture projection: ${key}`);
        const value = evaluate(expression);
        return value === undefined ? [] : [[key, value]];
    }));
}

function fixture(t, { transport = false, createRelayDirect, serialMainAuthority, checkActivation } = {}) {
    const nodes = ['portal', 'relay', 'bridge', 'otherBridge'].map((name, i) => ({
        _id: new ObjectId(ids[name]), type: 'xray', active: true, name, cascadeRole: name.endsWith('Bridge') ? 'bridge' : name,
        ip: `192.0.2.${i + 1}`, port: 42000 + i,
        xray: { security: 'none', transport: 'tcp', inboundTag: 'client', apiPort: 43000 + i },
    }));
    const rows = [Link.castObject({ _id: ids.exit, portalNode: ids.relay, bridgeNode: ids.bridge, name: 'East',
        mode: 'reverse', active: true, tunnelPort: 44001, tunnelSecurity: 'none', tunnelProtocol: 'vless', tunnelEncryption: 'none',
        tunnelUuid: '3558f625-6822-4565-8dfb-d9460b33d312' }), Link.castObject({
        _id: ids.otherExit, portalNode: ids.relay, bridgeNode: ids.otherBridge, name: 'West', mode: 'forward',
        active: true, priority: 150, tunnelPort: 44002, tunnelSecurity: 'none', tunnelProtocol: 'vless', tunnelEncryption: 'none',
        tunnelUuid: '127631bf-c944-4260-ab85-8ce1440f1094' })];
    let held = false, retained = false, failReadback = false, loseCommit = false;
    const effects = [];
    const generator = require('../../services/configGenerator');
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const profiles = new Map(nodes.map(n => [String(n._id), { main: JSON.parse(generator.generateXrayConfigWithApi(n, [])), bridge: null }]));
    const env = { C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.fixture.invalid', ENCRYPTION_KEY: '0'.repeat(64) };
    const service = createRebuildService({
        locks: { async run(fn) {
            if (retained) throw Object.assign(new Error('retained lock'), { code: 'REBUILD_BUSY' });
            assert.equal(held, false); held = true;
            try { return await fn(async () => assert.ok(held), () => { retained = true; effects.push('retain'); }); }
            finally { held = false; }
        } },
        env, createRelayDirect, serialMainAuthority,
        cache: { invalidateNodes: async () => { effects.push('node-cache'); },
            invalidateAllSubscriptions: async () => { effects.push('cache'); } },
        sync: { _getUsersForNode: async () => [] },
        connect(node) {
            assert.ok(held);
            effects.push('connect');
            if (!transport) throw new Error('no transport expected');
            const pair = profiles.get(String(node._id));
            return { async requireSupportedCore() {}, async close() {}, checkActivation,
                async read(profile, expectedMainSha256) {
                    const snapshot = structuredClone(pair[profile]);
                    if (expectedMainSha256) effects.push('readback');
                    if (failReadback && expectedMainSha256) snapshot.log = { loglevel: 'debug' };
                    return snapshot;
                },
                async stagePair() { effects.push('stage'); },
                async putPair(patches) { effects.push('activate'); for (const p of patches) pair[p.profile] = structuredClone(p.config); } };
        },
    });
    function matches(row, f) {
        return Object.entries(f).every(([k, v]) => {
            const x = k.split('.').reduce((o, key) => o?.[key], row);
            if (k === '$or') return v.some(part => matches(row, part));
            if (v?.$in) return v.$in.some(y => String(y) === String(x));
            if (v?.$ne !== undefined) return v.$ne instanceof ObjectId ? !v.$ne.equals(x) : v.$ne !== x;
            if (v?.$exists !== undefined) return (x !== undefined) === v.$exists;
            return v === null ? x == null : v instanceof ObjectId ? v.equals(x) : x === v;
        });
    }
    const read = (docs, filter, options) => {
        const apply = require('mongoose/lib/helpers/projection/applyProjection');
        const projection = options?.projection;
        return docs.filter(row => matches(row, filter)).map(row => {
            const projected = options?.raw && projection?.image
                ? { _id: row._id, image: projectRetireCard(projection.image, { ROOT: row }) }
                : apply(bson(row), Object.values(projection ?? {}).includes(1) ? { _id: 1, ...projection } : projection);
            return options?.raw ? BSON.serialize(projected) : projected;
        });
    };
    // Empty raw stores for the account intent/directory, grants and retired IDs.
    // Keep both the ordinary writer fence and Retire's own fence read active.
    t.mock.method(Node.db.collection('c3_rebuild_relay_accounts'), 'findOne', async filter => {
        assert.ok(['pending', 'directory'].includes(filter._id));
        assert.deepEqual(Object.keys(filter), ['_id']);
        return null;
    });
    t.mock.method(Node.db.collection('c3_rebuild_l2tp_relay_grants'), 'find', () => ({ toArray: async () => [] }));
    t.mock.method(Node.db.collection('c3_rebuild_l2tp_retired_relays'), 'findOne', async filter => {
        assert.deepEqual(filter, { _id: ids.relay });
        return null;
    });
    const sessionDB = new class FixtureTransaction {}();
    const inSession = (docs, session) => session?.snapshots?.get(docs) ?? docs;
    for (const [model, docs] of [[Link, rows], [Node, nodes], [require('../../models/settingsModel'), []],
        [require('../../modules/relay-l2tp/models/relayL2tpStateModel'), []],
        [require('../../modules/relay-l2tp/models/cascadeTopologyStateModel'), []],
        [require('../../modules/relay-l2tp/models/l2tpUserModel'), []]]) {
        t.mock.method(model.collection, 'find', (f, o) => ({ toArray: async () => {
            if (model === Link && f['geoRouting.enabled']?.$ne === true) assert.ok(held, 'priority read must hold the draft lock');
            return read(inSession(docs, o?.session), f, o);
        } }));
        t.mock.method(model.collection, 'findOne', async (f, o) => read(inSession(docs, o?.session), f, o)[0] ?? null);
    }
    t.mock.method(Link.db, 'transaction', fn => { effects.push('finish'); return fn(sessionDB); });
    const sessions = new Set();
    t.mock.method(Link.db, 'startSession', async () => {
        assert.ok(held);
        // Mongoose retains the identity of driver sessions when cloning query options.
        const session = new class FixtureRemovalSession {
            active = false;
            inTransaction() { return this.active; }
            startTransaction(options) {
                assert.deepEqual(options, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' }, readPreference: 'primary' });
                this.active = true;
                this.snapshots = new Map([[rows, rows.map(bson)], [nodes, nodes.map(bson)]]);
                effects.push('finish');
            }
            async abortTransaction() { assert.ok(this.active); this.active = false; effects.push('abort'); }
            async endSession() { assert.equal(this.active, false); assert.ok(sessions.delete(this)); }
            transaction = { transition: state => {
                assert.equal(state, 'TRANSACTION_COMMITTED');
                this.active = false;
            } };
        }();
        sessions.add(session);
        return session;
    });
    t.mock.method(Link.db, 'getClient', () => ({ db(name) {
        assert.equal(name, 'admin');
        return { async command(command, { session, maxTimeMS, timeoutMS }) {
            assert.ok(held && sessions.has(session) && session.inTransaction());
            assert.deepEqual(command, { commitTransaction: 1, writeConcern: { w: 'majority', wtimeout: 5000 }, maxTimeMS: 5000 });
            assert.equal(maxTimeMS, 5000);
            assert.equal(timeoutMS, 5000);
            for (const [docs, snapshot] of session.snapshots) docs.splice(0, docs.length, ...snapshot);
            effects.push('commit');
            if (loseCommit) throw new Error('fixture lost the commit acknowledgement');
            return { ok: 1 };
        } };
    } }));
    t.after(() => assert.equal(sessions.size, 0));
    t.mock.method(Link.collection, 'deleteMany', async (filter, options) => {
        assert.ok(held);
        assert.ok(options.session === sessionDB || sessions.has(options.session) && options.session.inTransaction());
        const stored = inSession(rows, options.session), deleted = stored.filter(row => matches(row, filter));
        for (const row of deleted) stored.splice(stored.indexOf(row), 1);
        return { acknowledged: true, deletedCount: deleted.length };
    });
    const insert = t.mock.method(Link.collection, 'insertOne', async row => {
        assert.ok(held); rows.push(bson(row)); return { acknowledged: true, insertedId: row._id };
    });
    const update = t.mock.method(Link.collection, 'updateOne', async (f, u, options) => {
        if (u.$set?.rebuildApplied) assert.ok(options.session === sessionDB || sessions.has(options.session) && options.session.inTransaction());
        assert.ok(held); const row = inSession(rows, options?.session).find(r => matches(r, f));
        if (row) {
            // The driver honors toBSON() on Mongoose's SingleNested update
            // values; a lean read cannot return those live documents.
            if (u.$set) Object.assign(row, bson(u.$set));
            for (const field of Object.keys(u.$unset ?? {})) delete row[field];
        }
        return { acknowledged: true, matchedCount: Number(!!row), modifiedCount: Number(!!row) };
    });
    t.mock.method(require('../../services/cascadeService'), '_invalidateTopologyCache', () => {});
    const app = express();
    app.use(i18nMiddleware);
    app.use('/api/cascade', require('../../middleware/auth'), routerForRebuild({ service, env, operations: persistence().operations }));
    app.use('/api/cascade', require('../../middleware/auth'), require('../cascade'));
    app.use('/api/mcp', require('../../middleware/auth'), require('../mcp'));
    t.mock.method(require('../../services/rebuildService'), 'createRebuildService', () => service);
    const mcp = require('../../services/mcpService');
    const tool = (name, args, scopes = ['nodes:read', 'nodes:write']) => mcp.callTool(name, args, { scopes });
    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
    async function send(method, path, body, extraHeaders = {}) {
        const result = await request(app, `/api/cascade${path}`, { method, session, sessionID: 'fixture-session',
            headers: { ...headers, ...extraHeaders }, body });
        return { status: result.status, json: JSON.parse(result.body) };
    }
    async function mcpSend(args, lang = 'en') {
        const result = await request(app, '/api/mcp', { session, headers: { ...headers, 'accept-language': lang }, body: {
            jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'manage_cascade', arguments: args },
        } });
        assert.equal(result.status, 200);
        const frame = JSON.parse(result.body.match(/^data: (.+)$/m)[1]);
        const body = JSON.parse(frame.result.content[0].text);
        assert.equal(frame.result.isError, body.error ? true : undefined);
        return body;
    }
    return { service, env, nodes, rows, profiles, effects, send, tool, insert, update, app, session, headers,
        mcpSend, failReadback: enabled => { failReadback = enabled; }, loseCommit: () => { loseCommit = true; } };
}

function unchanged(f, allowedEffects = []) {
    const rows = f.rows.map(bson), nodes = f.nodes.map(bson), profiles = structuredClone(f.profiles);
    const writes = f.update.mock.callCount() + f.insert.mock.callCount(), start = f.effects.length;
    return () => {
        assert.deepEqual(f.rows, rows);
        assert.deepEqual(f.nodes, nodes);
        assert.deepEqual(f.profiles, profiles);
        assert.equal(f.update.mock.callCount() + f.insert.mock.callCount(), writes);
        assert.deepEqual([...new Set(f.effects.slice(start))], allowedEffects);
    };
}

const defaultRule = profile => profile.routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default');
const defaultExitCode = 'REBUILD_DEFAULT_EXIT_AMBIGUOUS';
const exitInUse = 'REBUILD_EXIT_IN_USE';
const typedRemoval = (nodeId, nodeName) => ({ status: 409, json: { error: { code: exitInUse,
    removalRefusal: { code: exitInUse, nodeId, nodeName },
} } });
const portalRemovalRefusal = typedRemoval(ids.portal, 'portal');
const directRemovalRefusal = typedRemoval(ids.portal, 'Portal Direct');
const removalJournal = operationId => ({ 'x-rebuild-operation-id': operationId, 'x-rebuild-operation-journal': '1' });
test('MCP confirms the exact removal plan and never reports an uncertain or mismatched deletion as success', async t => {
    const { tool } = fixture(t);
    const linkId = ids.otherExit, expectedPreview = 'a'.repeat(128);
    const args = { action: 'delete', id: linkId, expectedPreview };
    const calls = [];
    let reply;
    const factory = require('../../services/rebuildService').createRebuildService;
    factory.mock.mockImplementation(() => ({ execute: async input => { calls.push(input); return reply; } }));
    const accepted = { allowed: true, previewId: expectedPreview, removal: true, nodes: [] };
    for (const change of [{ status: 'unknown' }, { allowed: false }, { deleted: ids.exit },
        { previewId: 'b'.repeat(128) }, { status: 'rolled-back' }, { transitBlocked: true }]) {
        reply = { ...accepted, ...change };
        const result = await tool('manage_cascade', args);
        assert.deepEqual(result, { status: 409, code: 'REBUILD_DELETE_OUTCOME_UNKNOWN', error: 'REBUILD_DELETE_OUTCOME_UNKNOWN' });
        assert.deepEqual(calls.splice(0), [{ linkId, remove: true, preview: false, expectedPreview }]);
    }
});

const deleteReceiptPath = id => `/rebuild/operations/${id}/delete`;
const conflictKey = 'network.rebuildDefaultExitConflict', blockedKey = 'network.rebuildDefaultExitBlocked';
const geoRoute = { enabled: true, domains: ['full:geo.example.invalid'] };
const defaultExitError = (lang, priority, linkNames) => ({ code: defaultExitCode,
    ...(priority !== undefined && { priority, linkNames }),
    message: priority === undefined ? translate(blockedKey, lang) : translate(conflictKey, lang)
        .replace(/\{(priority|links)\}/g, (_, key) => key === 'priority' ? priority : linkNames.join(', ')),
});

for (const role of ['portal', 'relay']) {
    test(`REST and MCP serialize ${role} draft priorities and reject conflicting edits`, async t => {
        const { rows, send, mcpSend, insert, update, effects } = fixture(t, { transport: true });
        // Another source shares priority 100. An inactive row and two geo
        // rows from this source must not influence the allocation.
        if (role === 'relay') {
            rows[0].portalNode = new ObjectId(ids.portal);
            rows[0].bridgeNode = new ObjectId(ids.relay);
        }
        rows[1].portalNode = new ObjectId(ids[role]);
        rows[1].active = false;
        rows[1].priority = 900;
        const from = { ...create, portalNodeId: ids[role], bridgeNodeId: role === 'portal' ? ids.relay : ids.bridge };
        const post = (name, tunnelPort, extra) => send('POST', '/links', { ...from, name, tunnelPort, ...extra });
        const viaMcp = (action, data, id) => mcpSend({ action, ...(id && { id }), data }, 'zh-CN');
        const priorityOf = ({ linkId }) => rows.find(row => String(row._id) === linkId)?.priority;
        const inactive = rows[1];
        const geo = await post('Geo high', 44100, { geoRouting: geoRoute, priority: 200 });
        assert.equal(geo.status, 200);
        assert.equal(priorityOf(geo.json), 200);
        const first = await post('First', 44101);
        assert.equal(first.status, 200);
        assert.equal(priorityOf(first.json), 100);
        assert.equal(first.json.priorityAdjusted, undefined);
        const geoEqual = await post('Geo equal', 44102, { geoRouting: geoRoute, priority: 100 });
        assert.equal(geoEqual.status, 200);
        assert.equal(priorityOf(geoEqual.json), 100);
        assert.equal(geoEqual.json.priorityAdjusted, undefined);
        const second = await viaMcp('create', { ...from, name: 'Second', tunnelPort: 44103 });
        assert.equal(second.success, true);
        assert.equal(priorityOf(second), 110);
        assert.deepEqual({ priorityAdjusted: second.priorityAdjusted, priority: second.priority, priorityConflict: second.priorityConflict },
            { priorityAdjusted: true, priority: 110, priorityConflict: { priority: 100, linkNames: ['First'] } });
        const third = await post('Third', 44104, { priority: 100, autoDeploy: true });
        assert.equal(third.status, 200, JSON.stringify(third.json));
        assert.equal(third.json.status, 'awaiting_preview');
        assert.equal(third.json.desiredSaved, true);
        assert.equal(priorityOf(third.json), 120);
        assert.deepEqual({ priorityAdjusted: third.json.priorityAdjusted, priority: third.json.priority, priorityConflict: third.json.priorityConflict },
            { priorityAdjusted: true, priority: 120, priorityConflict: { priority: 100, linkNames: ['First'] } });
        assert.deepEqual(await send('PUT', `/links/${second.linkId}`, { priority: 100 }, { 'accept-language': 'ru' }),
            { status: 409, json: { error: defaultExitError('ru', 100, ['Second', 'First']) } });
        assert.deepEqual(await viaMcp('update', { priority: 100 }, second.linkId),
            { status: 409, code: defaultExitCode, error: defaultExitError('zh-CN', 100, ['Second', 'First']) });
        assert.equal(priorityOf(second), 110);
        assert.equal(rows[1], inactive);
        assert.equal(insert.mock.callCount(), 5);
        assert.equal(update.mock.callCount(), 0);
        assert.ok(!effects.some(effect => ['stage', 'activate', 'finish', 'cache'].includes(effect)));
    });
}

test('mounted Preview and Apply refuse legacy duplicate default priorities before opening hosts', async t => {
    const { rows, profiles, effects, send, mcpSend, update } = fixture(t, { transport: true });
    const selector = { linkId: ids.exit };
    const before = await send('POST', '/rebuild/preview', selector);
    assert.equal(before.json.allowed, true);
    assert.equal((await send('POST', '/topology/deploy', { ...selector, expectedPreview: before.json.previewId })).status, 200);
    assert.equal(defaultRule(profiles.get(ids.relay).main).outboundTag, egressTag({ id: ids.exit, mode: 'reverse' }));
    // Old stored data can still contain ties. The previous Preview token
    // reflects different rows, and the old-format token skips that check.
    rows[1].priority = 100;
    const removalAnchor = { ...rows[1], _id: new ObjectId(ids.portalLink), portalNode: new ObjectId(ids.portal),
        bridgeNode: new ObjectId(ids.relay), tunnelPort: 44107, rebuildApplied: null };
    rows.push(removalAnchor);
    effects.length = 0;
    const snapshot = structuredClone(profiles), updates = update.mock.callCount();
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const headers = { 'accept-language': lang };
        const error = defaultExitError(lang, 100, ['East', 'West']);
        assert.deepEqual(await send('POST', '/rebuild/preview', selector, headers), { status: 409, json: { error } });
        const operationId = randomUUID();
        assert.deepEqual(await send('POST', '/topology/deploy', { ...selector, expectedPreview: before.json.previewId },
            { ...headers, 'x-rebuild-operation-id': operationId }),
        { status: 409, json: { error, operationId, applyOutcome: 'not-dispatched' } });
        assert.deepEqual(await send('POST', `/links/${ids.exit}/deploy`, { expectedPreview: 'a'.repeat(64) }, headers),
            { status: 409, json: { error } });
        assert.deepEqual((await mcpSend({ action: 'preview_remove', id: ids.portalLink }, lang)).error, error);
        assert.deepEqual((await mcpSend({ action: 'delete', id: ids.portalLink, expectedPreview: 'a'.repeat(64) }, lang)).error, error);
    }
    assert.deepEqual(effects, []);
    assert.deepEqual(profiles, snapshot);
    assert.equal(update.mock.callCount(), updates);
});

for (const mode of ['forward', 'reverse']) test(`a working shared ${mode} tunnel cannot become block with a surviving geo exit, but the last exit can be removed`, async t => {
    const { rows, profiles, effects, send, update } = fixture(t, { transport: true });
    rows.splice(1);
    rows[0].mode = mode;
    const selector = { linkId: ids.exit };
    assert.equal((await send('POST', '/rebuild/preview', selector)).json.allowed, true);
    // A geo-only graph can start with a blocked default.
    rows[0].geoRouting = geoRoute;
    assert.equal((await send('POST', '/rebuild/preview', selector)).json.allowed, true);
    delete rows[0].geoRouting;
    const initial = await send('POST', '/rebuild/preview', selector);
    assert.equal((await send('POST', '/topology/deploy', { ...selector, expectedPreview: initial.json.previewId })).status, 200);
    assert.equal(defaultRule(profiles.get(ids.relay).main).outboundTag, egressTag({ id: ids.exit, mode }));
    rows[0].geoRouting = geoRoute;
    effects.length = 0;
    const snapshot = structuredClone(profiles), updates = update.mock.callCount();
    const headers = { 'accept-language': 'en' }, error = defaultExitError('en');
    assert.deepEqual(await send('POST', '/rebuild/preview', selector, headers), { status: 409, json: { error } });
    assert.deepEqual(await send('POST', '/topology/deploy', { ...selector, expectedPreview: 'a'.repeat(64) }, headers),
        { status: 409, json: { error } });
    assert.ok(!effects.some(effect => ['stage', 'activate', 'finish', 'cache'].includes(effect)));
    assert.deepEqual(profiles, snapshot);
    assert.equal(update.mock.callCount(), updates);
    const removal = await send('POST', '/rebuild/preview', { ...selector, remove: true });
    assert.equal(removal.json.allowed, true);
    const deleted = await send('DELETE', `/links/${ids.exit}`, { expectedPreview: removal.json.previewId });
    assert.equal(deleted.status, 200, JSON.stringify(deleted));
    assert.equal(deleted.json.deleted, ids.exit);
    assert.equal(rows.length, 0);
    assert.equal(effects.filter(effect => effect === 'commit').length, 1);
    assert.equal(defaultRule(profiles.get(ids.relay).main).outboundTag, 'block');
});

test('mounted removal with a lost commit acknowledgement stays unknown and does not replay', async t => {
    const f = fixture(t, { transport: true });
    const { send, rows, effects } = f;
    const selector = { linkId: ids.exit };
    const path = `/links/${ids.exit}`;
    const initial = await send('POST', '/rebuild/preview', selector);
    assert.equal(initial.json.allowed, true);
    assert.equal((await send('POST', `${path}/deploy`, { expectedPreview: initial.json.previewId })).status, 200);
    const removal = await send('POST', '/rebuild/preview', { ...selector, remove: true });
    assert.equal(removal.json.allowed, true, JSON.stringify(removal));
    effects.length = 0;
    f.loseCommit();
    const operationId = randomUUID();
    const remove = () => send('DELETE', path, { expectedPreview: removal.json.previewId }, removalJournal(operationId));
    assert.deepEqual(await remove(), { status: 409, json: {
        error: { code: 'REBUILD_DELETE_OUTCOME_UNKNOWN' }, operationId, kind: 'delete', deleteOutcome: 'unknown',
    } });
    assert.ok(!rows.some(row => String(row._id) === ids.exit), 'the modeled commit applied before its acknowledgement was lost');
    assert.deepEqual(effects.filter(effect => ['finish', 'commit', 'abort', 'retain', 'node-cache', 'cache'].includes(effect)),
        ['finish', 'commit', 'retain']);
    const unchangedAfterCommit = unchanged(f);
    const lookup = await request(f.app, `/api/cascade${deleteReceiptPath(operationId)}`, {
        method: 'GET', session: f.session, sessionID: 'fixture-session', headers: f.headers,
    });
    assert.equal(lookup.status, 404);
    const repeated = await remove();
    assert.equal(repeated.status, 409);
    assert.equal(repeated.json.error.code, 'REBUILD_APPLY_ID_IN_USE');
    assert.equal(repeated.json.deleteOutcome, undefined);
    unchangedAfterCommit();
});

test('MCP removal with a lost commit acknowledgement retains the original component across the split', async t => {
    const f = fixture(t, { transport: true });
    const { send, rows, effects, tool } = f;
    const inFlight = require('../../services/rebuildInFlight');
    const selector = { linkId: ids.exit };
    const original = [ids.relay, ids.bridge, ids.otherBridge].sort().join(',');
    const scopedUnknowns = () => {
        let count = 0;
        inFlight.snapshot(undefined, ({ link, nodes }) => {
            if (link === ids.exit && nodes && [...nodes].sort().join(',') === original) count++;
            return false;
        });
        return count;
    };
    const initial = await send('POST', '/rebuild/preview', selector);
    assert.equal(initial.json.allowed, true);
    assert.equal((await send('POST', `/links/${ids.exit}/deploy`, { expectedPreview: initial.json.previewId })).status, 200);
    const { preview } = await tool('manage_cascade', { action: 'preview_remove', id: ids.exit });
    assert.equal(preview.allowed, true);
    effects.length = 0;
    f.loseCommit();
    const before = scopedUnknowns();
    const reply = await tool('manage_cascade', { action: 'delete', id: ids.exit, expectedPreview: preview.previewId });
    assert.equal(reply.status, 409);
    assert.equal(reply.code, 'REBUILD_DELETE_OUTCOME_UNKNOWN');
    assert.ok(!rows.some(row => String(row._id) === ids.exit));
    assert.deepEqual(effects.filter(effect => ['finish', 'commit', 'abort', 'retain', 'node-cache', 'cache'].includes(effect)),
        ['finish', 'commit', 'retain']);
    assert.equal(scopedUnknowns(), before + 1,
        'the original selected link and pre-split component must be captured together');
});

test('mounted Rebuild API rejects malformed exit selectors before draft or transport effects', async t => {
    const { send, insert, update, effects } = fixture(t);
    for (const details of [
        { rebuildExit: [] }, { rebuildExit: {} }, { rebuildExit: { nodeId: [ids.bridge] } }, { rebuildExit: { linkId: ids.exit } },
        { rebuildExit: { nodeId: ids.bridge, relayGeo: 'false' } },
        { rebuildExit: { nodeId: ids.bridge, extra: true } },
        { 'rebuildExit.nodeId': ids.bridge }, { $set: { rebuildExit: choose(ids.bridge) } },
        { rebuildAppliedExit: choose(ids.bridge) },
    ]) {
        const result = await send('POST', '/links', { ...create, ...details });
        const code = Object.hasOwn(details, 'rebuildExit') ? 'REBUILD_PORTAL_EXIT_INVALID' : 'REBUILD_INVALID_REQUEST';
        assert.deepEqual(result, { status: 400, json: { error: { code,
            ...(code === 'REBUILD_INVALID_REQUEST' && { message: copy(code) }),
        } } }, JSON.stringify(details));
    }
    assert.equal(insert.mock.callCount() + update.mock.callCount(), 0);
    assert.deepEqual(effects, []);
});

test('mounted Rebuild delete/disable and relay retirement refuse a surviving portal reference', async t => {
    const f = fixture(t);
    const { send, tool, rows, update, service, effects } = f;
    const receipt = { listener: new ObjectId(ids.portal), mode: 'reverse', protocol: 'vless', port: 42009, uuid: 'fixture' };
    rows.push({ _id: new ObjectId(ids.portalLink), portalNode: new ObjectId(ids.portal), bridgeNode: new ObjectId(ids.relay),
        active: true, rebuildExit: choose(new ObjectId(ids.otherBridge)), rebuildApplied: receipt, rebuildDesiredEdited: true,
        rebuildAppliedExit: choose(new ObjectId(ids.bridge)) });
    const topology = await send('GET', '/topology');
    assert.equal(topology.status, 200);
    const edge = topology.json.edges.find(({ data }) => data.linkId === ids.portalLink).data;
    assert.deepEqual(edge.rebuildExit, choose(ids.otherBridge));
    assert.deepEqual(edge.appliedRebuildExit, choose(ids.bridge));
    assert.equal(edge.hasUnappliedChanges, true);
    const listed = await tool('query', { resource: 'cascade', id: ids.portalLink });
    assert.deepEqual(listed.link.rebuildExit, choose(ids.otherBridge));
    assert.deepEqual(listed.link.appliedRebuildExit, choose(ids.bridge));
    assert.ok(!Object.hasOwn(listed.link, 'rebuildAppliedExit'));
    const preserved = unchanged(f);
    assert.deepEqual(await send('POST', '/rebuild/preview', { linkId: ids.exit, remove: true }), portalRemovalRefusal);
    const operationId = randomUUID();
    const rejected = { ...portalRemovalRefusal.json, operationId, kind: 'delete', deleteOutcome: 'not-dispatched' };
    assert.deepEqual(await send('DELETE', `/links/${ids.exit}`, { expectedPreview: 'a'.repeat(128) }, removalJournal(operationId)),
        { status: 409, json: rejected });
    assert.deepEqual(await send('GET', deleteReceiptPath(operationId)), { status: 200,
        json: { operationId, kind: 'delete', status: 'not-dispatched' } });
    assert.deepEqual(await send('PUT', `/links/${ids.exit}`, { active: false }),
        { status: 409, json: { error: { code: exitInUse, portalNames: ['portal'] } } });
    // Retirement deletes incident rows, but a surviving portal node can still
    // run its old MAIN if the relay is retired without first clearing the pin.
    await assert.rejects(service.locks.run(verify => service.retireGraph({ nodeId: ids.relay, mode: 'abandon', preview: true }, verify)),
        { code: 'REBUILD_EXIT_IN_USE' });
    await assert.rejects(service.previewRetireRelay(ids.relay), { code: 'REBUILD_EXIT_IN_USE' });
    const veto = await tool('manage_cascade', { action: 'delete', id: ids.exit, expectedPreview: 'a'.repeat(128) });
    assert.deepEqual(veto, { error: 'REBUILD_EXIT_IN_USE', code: 'REBUILD_EXIT_IN_USE', status: 409, portalNames: ['portal'] });
    preserved();
    rows[2].rebuildAppliedExit = null;
    const desiredPreserved = unchanged(f);
    assert.equal((await tool('manage_cascade', { action: 'preview_remove', id: ids.otherExit })).code, 'REBUILD_EXIT_IN_USE');
    assert.deepEqual(await send('POST', '/rebuild/preview', { linkId: ids.otherExit, remove: true }), portalRemovalRefusal);
    desiredPreserved();
    assert.equal(update.mock.callCount(), 0);
    assert.deepEqual(effects, []);
});

const directExitRefusal = { status: 409, json: { error: {
    code: 'REBUILD_EXIT_IN_USE', portalNames: ['Portal Direct'], extraInboundTags: ['extra-fixture'],
} } };
function directExitFixture(t, options) {
    const f = fixture(t, options);
    const [portal] = f.nodes;
    portal.name = 'Portal\u202e <Direct>\n';
    for (const row of f.rows) row.portalNode = portal._id;
    f.rows[0].priority = 10;
    f.rows[1].priority = 20;
    const extra = { port: 45001, inboundTag: 'extra-fixture', transport: 'tcp', security: 'none' };
    // The normal profile generator already owns this subscriber interface.
    // Only its routing may change on ordinary Apply.
    portal.xray.extraInbounds = [extra];
    f.profiles.get(ids.portal).main = JSON.parse(require('../../services/configGenerator').generateXrayConfigWithApi(portal, []));
    return { ...f, extra };
}

test('selected direct extra-inbound edge cannot be removed, disabled or retargeted by a Rebuild writer', async t => {
    const f = directExitFixture(t);
    f.extra.exitLinkId = new ObjectId(ids.otherExit);
    const wrongPortal = f.nodes[1];
    wrongPortal.cascadeRole = 'portal';
    wrongPortal.name = 'Wrong owner';
    wrongPortal.xray.extraInbounds = [{ exitLinkId: new ObjectId(ids.otherExit) }];
    const path = `/links/${ids.otherExit}`;
    const preserved = unchanged(f);
    assert.equal((await request(f.app, `/api/cascade${path}`, { method: 'DELETE', session: f.session,
        body: { expectedPreview: 'a'.repeat(128) } })).status, 403);
    await assert.rejects(f.tool('manage_cascade', { action: 'delete', id: ids.otherExit, expectedPreview: 'a'.repeat(128) },
        ['nodes:read']), { code: 403 });
    assert.deepEqual(await f.send('POST', '/rebuild/preview', { linkId: ids.otherExit, remove: true }), directRemovalRefusal);
    assert.deepEqual(await f.send('DELETE', path, { expectedPreview: 'a'.repeat(128) }), directRemovalRefusal);
    assert.deepEqual(await f.send('PUT', path, { active: false }), directExitRefusal);
    assert.deepEqual(await f.send('PUT', path, { bridgeNodeId: ids.bridge }), directExitRefusal);
    assert.deepEqual(await f.tool('manage_cascade', { action: 'preview_remove', id: ids.otherExit }), {
        error: 'REBUILD_EXIT_IN_USE', status: 409, ...directExitRefusal.json.error,
    });
    preserved();
    assert.equal(f.update.mock.callCount() + f.insert.mock.callCount(), 0);
    assert.deepEqual(f.effects, []);
});

test('stock Preview carries the never-applied sentinel through link preparation', async t => {
    const f = directExitFixture(t, { transport: true });
    f.rows[1].rebuildApplied = null;
    f.extra.exitLinkId = ids.otherExit;
    const preimage = f.rows.map(bson);
    const result = await f.send('POST', '/rebuild/preview', { linkId: ids.otherExit });
    assert.equal(result.status, 409);
    assert.equal(result.json.error.code, 'REBUILD_EXTRA_INBOUND_EXIT_INVALID');
    assert.deepEqual(f.rows, preimage);
    assert.ok(!f.effects.some(effect => ['stage', 'activate', 'finish'].includes(effect)));
});

test('inactive unpublished edge still refuses removal while the owning portal selects it', async t => {
    const f = directExitFixture(t);
    f.rows[1].active = false;
    f.rows[1].rebuildApplied = null;
    f.extra.exitLinkId = ids.otherExit;
    const preserved = unchanged(f);
    assert.deepEqual(await f.send('DELETE', `/links/${ids.otherExit}`, { expectedPreview: 'a'.repeat(128) }), directRemovalRefusal);
    preserved();
    assert.equal(f.update.mock.callCount() + f.insert.mock.callCount(), 0);
    assert.deepEqual(f.effects, []);
});

test('retirement does not drop an extra-inbound reference after the target card changed roles', async t => {
    const f = directExitFixture(t);
    // The former bridge is now a relay in the node inventory.
    f.rows[1].bridgeNode = new ObjectId(ids.relay);
    f.extra.exitLinkId = ids.otherExit;
    const preimage = f.rows.map(bson);
    const { exitRefusalForError } = require('../../services/rebuildExit');
    await assert.rejects(f.service.previewRetireRelay(ids.relay), error => {
        assert.deepEqual(exitRefusalForError(error), directExitRefusal.json.error, error.code);
        return true;
    });
    assert.deepEqual(f.rows, preimage);
    assert.equal(f.update.mock.callCount() + f.insert.mock.callCount(), 0);
    assert.deepEqual(f.effects, []);
});

for (const [mode, selected] of [['forward', ids.otherExit], ['reverse', ids.exit]]) {
    test(`observed ${mode} extra-inbound MAIN reference refuses removal after a desired-only clear`, async t => {
        const f = directExitFixture(t, { transport: true });
        const { rows, profiles, effects, send } = f;
        const preview = async (remove = false) => send('POST', '/rebuild/preview', { linkId: selected, remove });
        const deploy = async () => {
            const p = await preview();
            assert.equal(p.json.allowed, true, JSON.stringify(p));
            const applied = await send('POST', `/links/${selected}/deploy`, { expectedPreview: p.json.previewId });
            assert.equal(applied.status, 200, JSON.stringify(applied.json));
        };
        const path = `/links/${selected}`;
        const { EXTRA_INBOUND_RULE_PREFIX } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
        const route = () => profiles.get(ids.portal).main.routing.rules.find(r => r.ruleTag === `${EXTRA_INBOUND_RULE_PREFIX}0-default`);

        await deploy();
        const unselected = await preview(true);
        assert.equal(unselected.json.allowed, true, JSON.stringify(unselected));
        f.extra.exitLinkId = selected;
        const preservedSelected = unchanged(f);
        assert.deepEqual(await send('DELETE', path, { expectedPreview: unselected.json.previewId }), directRemovalRefusal);
        preservedSelected();
        await deploy();
        assert.deepEqual(route(), { type: 'field', ruleTag: `${EXTRA_INBOUND_RULE_PREFIX}0-default`,
            inboundTag: ['extra-fixture'], outboundTag: egressTag({ id: selected, mode }) });
        // A separate desired-only save does not change the observed MAIN.
        f.extra.exitLinkId = null;
        // The inventory half of an actual stock Preview token lets the
        // DELETE reach the MAIN read rather than fail on stale link rows.
        // It is not a remove token; no confirmation is available here.
        const current = await preview();
        assert.equal(current.json.allowed, true, JSON.stringify(current));
        effects.length = 0;
        const preservedObserved = unchanged(f, ['connect']);
        assert.deepEqual(await preview(true), directRemovalRefusal);
        assert.deepEqual(await send('DELETE', path, { expectedPreview: current.json.previewId }), directRemovalRefusal);
        preservedObserved();
        await deploy();
        assert.equal(route(), undefined);
        const clear = await preview(true);
        assert.equal(clear.json.allowed, true, JSON.stringify(clear));
        const removed = await send('DELETE', path, { expectedPreview: clear.json.previewId });
        assert.equal(removed.status, 200, JSON.stringify(removed));
        assert.equal(removed.json.deleted, selected);
        assert.ok(!rows.some(row => String(row._id) === selected));
        assert.equal(effects.filter(effect => effect === 'commit').length, 1);
    });
}

test('a duplicate geo edge survives removal, but removing the entire relay/target pair is refused', async t => {
    const f = fixture(t, { transport: true });
    const { send, tool, rows, service, profiles, effects } = f;
    const { egressTag } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
    const duplicate = '00000000000000000000000d';
    rows[0].priority = 10;
    const sibling = { ...rows[0], _id: new ObjectId(duplicate), tunnelPort: 44003, priority: 20,
        tunnelUuid: 'acf62a77-770d-4757-aced-43c41ab2430c', geoRouting: { enabled: true, domains: ['fixture.invalid'] } };
    rows.push(sibling);
    const saved = await send('POST', '/links', { ...create, rebuildExit: choose(ids.bridge, false) });
    assert.equal(saved.status, 200);
    const linkId = saved.json.linkId;
    const first = await send('POST', '/rebuild/preview', { linkId });
    assert.equal(first.json.allowed, true);
    assert.equal((await send('POST', `/links/${linkId}/deploy`, { expectedPreview: first.json.previewId })).status, 200);
    const selectedChannel = () => profiles.get(ids.relay).main.routing.rules
        .find(rule => rule.ruleTag === `rebuild-policy-portal-${linkId.slice(-8)}-default`)?.outboundTag;
    assert.equal(selectedChannel(), egressTag({ id: ids.exit, mode: 'reverse' }));
    effects.length = 0;
    assert.deepEqual(await send('PUT', `/links/${ids.exit}`, { active: false, expectedPreview: first.json.previewId }),
        { status: 428, json: { error: { code: 'REBUILD_PREVIEW_REQUIRED', message: copy('REBUILD_PREVIEW_REQUIRED') } } });
    assert.equal((await tool('manage_cascade', { action: 'update', id: ids.exit, data: { active: false } })).status, 428);
    assert.equal(rows[0].active, true);
    const previewRemove = () => send('POST', '/rebuild/preview', { linkId: ids.exit, remove: true });
    const veto = { status: 409, json: { error: { code: 'REBUILD_EXIT_IN_USE', portalNames: ['portal'] } } };
    const checkPreview = async (expected, caption) => {
        const preserved = unchanged(f);
        assert.deepEqual(await previewRemove(), expected, caption);
        preserved();
    };
    sibling.rebuildDelete = true;
    await checkPreview({ status: 200, json: { allowed: false, nodes: [], removal: true, removalRefusal: {
        code: 'REBUILD_CONFLICTING_LINK_LIFECYCLE', nodeId: ids.relay,
    } } }, 'ordinary removal cannot also delete a sibling tombstone');
    delete sibling.rebuildDelete;
    sibling.active = false;
    await checkPreview(portalRemovalRefusal);
    sibling.active = true;
    sibling.lifecycle = { state: 'deleting' };
    await checkPreview(portalRemovalRefusal);
    delete sibling.lifecycle;
    sibling.portalNode = new ObjectId(ids.portal);
    await checkPreview(portalRemovalRefusal, 'the same target on a different source cannot replace the relay edge');
    sibling.portalNode = new ObjectId(ids.relay);
    await assert.rejects(service.previewRetireRelay(ids.relay), { code: 'REBUILD_EXIT_IN_USE' });
    assert.deepEqual(effects, []);
    const bridge = f.nodes.find(row => String(row._id) === ids.bridge);
    Object.assign(bridge, { flag: '🇫🇮', status: 'offline', lastError: 'fixture-private-error' });
    const readOnly = unchanged(f, ['connect']);
    const p = await previewRemove();
    assert.equal(p.status, 200, JSON.stringify(p.json));
    assert.equal(p.json.allowed, true);
    readOnly();
    const changed = new Set(p.json.nodes.filter(row => row.profiles.some(profile => profile.change !== 'unchanged'))
        .map(row => row.nodeId));
    assert.ok(changed.size > 0 && changed.size < f.nodes.length, 'the planned profile changes are not the entire component');
    const edge = (id, source, target, state = 'retained') => ({ id, source, target, state });
    assert.deepEqual(p.json.previewGraph, {
        version: 1, kind: 'remove-link',
        nodes: f.nodes.map(({ _id, name, cascadeRole }) => ({ id: String(_id), label: name,
            state: changed.has(String(_id)) ? 'changed' : 'retained', role: cascadeRole,
            flag: String(_id) === ids.bridge ? '🇫🇮' : '', status: String(_id) === ids.bridge ? 'offline' : 'unknown' })),
        edges: [edge(linkId, ids.portal, ids.relay), edge(ids.exit, ids.relay, ids.bridge, 'removed'),
            edge(ids.otherExit, ids.relay, ids.otherBridge), edge(duplicate, ids.relay, ids.bridge)].sort((a, b) => a.id.localeCompare(b.id)),
    });
    bridge.status = 'online';
    const readAgain = unchanged(f, ['connect']);
    assert.deepEqual(await previewRemove(), { ...p, json: { ...p.json, previewGraph: { ...p.json.previewGraph,
        nodes: p.json.previewGraph.nodes.map(node => node.id === ids.bridge ? { ...node, status: 'online' } : node),
    } } });
    readAgain();
    const removed = await send('DELETE', `/links/${ids.exit}`, { expectedPreview: p.json.previewId });
    assert.equal(removed.status, 200, JSON.stringify(removed.json));
    assert.equal(removed.json.previewGraph, undefined);
    assert.equal(removed.json.deleted, ids.exit);
    assert.ok(!rows.some(r => String(r._id) === ids.exit));
    assert.equal(selectedChannel(), egressTag({ id: duplicate, mode: 'reverse' }));
    assert.deepEqual((await send('GET', `/links/${linkId}`)).json.appliedRebuildExit, choose(ids.bridge, false));
    const preservedLastPath = unchanged(f);
    assert.deepEqual(await send('POST', '/rebuild/preview', { linkId: duplicate, remove: true }), portalRemovalRefusal);
    assert.deepEqual(await send('PUT', `/links/${duplicate}`, { active: false }), veto);
    assert.equal((await tool('manage_cascade', { action: 'update', id: duplicate, data: { active: false } })).code, 'REBUILD_EXIT_IN_USE');
    preservedLastPath();
});

test('an unrepresentable removal graph leaves the mounted text Preview confirmable', async t => {
    const f = fixture(t, { transport: true });
    f.rows.splice(1);
    const selector = { linkId: ids.exit };
    const initial = await f.send('POST', '/rebuild/preview', selector);
    assert.equal(initial.json.allowed, true);
    assert.equal(initial.json.previewGraph, undefined);
    assert.equal((await f.send('POST', '/topology/deploy', { ...selector, expectedPreview: initial.json.previewId })).status, 200);
    const read = () => f.send('POST', '/rebuild/preview', { ...selector, remove: true });
    const rendered = await read();
    assert.ok(rendered.json.previewGraph);
    f.nodes.find(node => String(node._id) === ids.bridge).name = '\u202e<>\n';
    const preserved = unchanged(f, ['connect']);
    const textOnly = await read();
    preserved();
    assert.deepEqual([textOnly.status, textOnly.json.allowed, textOnly.json.removal], [200, true, true]);
    assert.deepEqual(textOnly.json.nodes, rendered.json.nodes);
    assert.equal(Object.hasOwn(textOnly.json, 'previewGraph'), false);
    assert.match(textOnly.json.previewId, /^[a-f0-9]{128}$/);
});

test('mounted MCP checks panel CSRF for session Rebuild writes and admits an authenticated API key', async t => {
    const { app, session, headers, insert, update, effects } = fixture(t);
    const call = action => ({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'manage_cascade',
        arguments: action === 'create' ? { action, data: create } : { action, id: ids.exit } } });
    for (const [action, path, extra, code] of [
        ['create', '/api/mcp', {}, 'CSRF_TOKEN_INVALID'],
        ['update', '/api/mcp', {}, 'CSRF_TOKEN_INVALID'],
        ['delete', '/api/mcp', {}, 'CSRF_TOKEN_INVALID'],
        ['delete', '/api/mcp/messages?sessionId=fixture', {}, 'CSRF_TOKEN_INVALID'],
        ['create', '/api/mcp', { ...headers, origin: 'http://other.fixture.invalid' }, 'CSRF_ORIGIN_INVALID'],
    ]) {
        const r = await request(app, path, { session, headers: extra, body: call(action) });
        assert.equal(r.status, 403);
        assert.equal(JSON.parse(r.body).code, code);
    }
    assert.equal((await request(app, '/api/mcp', { body: call('create'), headers })).status, 401);
    const rpc = async (body, options) => {
        const r = await request(app, '/api/mcp', { body, ...options });
        assert.equal(r.status, 200);
        const frame = r.body.split('\n').find(line => line.startsWith('data: '));
        return frame ? JSON.parse(frame.slice(6)).result : JSON.parse(r.body).result;
    };
    const queried = await rpc({ id: 1, method: 'tools/call', params: { name: 'query', arguments: { resource: 'cascade' } } }, { session });
    assert.equal(JSON.parse(queried.content[0].text).links.length, 2);
    assert.equal(insert.mock.callCount() + update.mock.callCount(), 0);
    const viaSession = await rpc(call('create'), { session, headers });
    assert.equal(JSON.parse(viaSession.content[0].text).status, 'saved');
    const ApiKey = require('../../models/apiKeyModel');
    t.mock.method(ApiKey, 'findByKey', async key => key === 'fixture-key' ? { _id: ids.portal, scopes: ['mcp:enabled', 'nodes:write'] } : null);
    t.mock.method(ApiKey, 'findByIdAndUpdate', async () => {});
    t.mock.method(require('../../services/cacheService'), 'checkApiKeyRateLimit', async () => ({ allowed: true, limit: 10, count: 1 }));
    const viaKey = await rpc(call('create'), { headers: { authorization: 'Bearer fixture-key' } });
    assert.equal(JSON.parse(viaKey.content[0].text).status, 'saved');
    assert.equal(insert.mock.callCount(), 2);
    assert.deepEqual(effects, []);
});

test('REST and registered MCP reject wrong roles, stale targets, and schema-stripping aliases before effects', async t => {
    const { send, tool, nodes, rows, insert, effects } = fixture(t);
    async function invalid(data) {
        assert.deepEqual(await send('POST', '/links', data), { status: 400, json: { error: { code: 'REBUILD_PORTAL_EXIT_INVALID' } } });
        assert.equal((await tool('manage_cascade', { action: 'create', data })).code, 'REBUILD_PORTAL_EXIT_INVALID');
    }
    const selected = { ...create, rebuildExit: choose(ids.bridge) };
    await invalid({ ...selected, bridgeNodeId: ids.bridge });
    await invalid({ ...selected, portalNodeId: ids.relay, bridgeNodeId: ids.bridge });
    await invalid({ ...selected, rebuildExit: choose(ids.portalLink) });
    await invalid({ ...selected, rebuildExit: { linkId: ids.exit } });
    rows[0].active = false;
    await invalid(selected);
    rows[0].active = true; rows[0].rebuildDelete = true;
    await invalid(selected);
    delete rows[0].rebuildDelete; rows[0].lifecycle = { state: 'deleting' };
    await invalid(selected);
    delete rows[0].lifecycle; nodes[2].cascadeRole = 'relay';
    await invalid(selected);
    nodes[2].cascadeRole = 'bridge'; nodes[2].active = false;
    await invalid(selected);
    nodes[2].active = true; rows[0].portalNode = new ObjectId(ids.portal);
    await invalid(selected);
    const malformed = await tool('manage_cascade', { action: 'create', data: { ...create, 'rebuildExit.nodeId': ids.bridge } });
    assert.equal(malformed.code, 'REBUILD_INVALID_REQUEST');
    await assert.rejects(tool('manage_cascade', { action: 'create', data: selected }, ['nodes:read']), { code: 403 });
    await assert.rejects(tool('query', { resource: 'cascade' }, ['stats:read']), { code: 403 });
    assert.equal(insert.mock.callCount(), 0);
    assert.deepEqual(effects, []);
});

test('registered MCP creates and updates Rebuild drafts without Apply or host operations', async t => {
    const { tool, rows, effects } = fixture(t);
    const saved = await tool('manage_cascade', { action: 'create', data: create });
    assert.equal(saved.status, 'saved');
    assert.equal(saved.desiredSaved, true);
    const id = saved.linkId;
    const edited = await tool('manage_cascade', { action: 'update', id, data: { name: 'Edited in MCP' } });
    assert.equal(edited.status, 'saved');
    const row = rows.find(r => String(r._id) === id);
    assert.equal(row.name, 'Edited in MCP');
    assert.equal(row.rebuildDesiredEdited, true);
    assert.equal(row.rebuildApplied, null);
    assert.equal((await tool('manage_cascade', { action: 'delete', id })).status, 428);
    assert.deepEqual(effects, []);
});

test('mounted REST/MCP resolve a terminal bridge and guard its applied path on removal', async t => {
    const f = fixture(t);
    const { send, tool, nodes, rows, insert, effects } = f;
    const tail = new ObjectId('00000000000000000000000a');
    const transit = new ObjectId('00000000000000000000000b');
    nodes.push({ _id: tail, name: 'Tail relay', cascadeRole: 'relay', type: 'xray', active: true });
    const via = { ...rows[0], _id: transit, bridgeNode: tail, priority: 1 };
    rows[0].portalNode = tail;
    // Both direct legs qualify for the explicitly selected terminal bridge;
    // only the unrestricted leg qualifies for the shared default.
    rows.push(via, { ...rows[0], _id: new ObjectId('00000000000000000000000c'), geoRouting: geoRoute });
    const spec = { ...create, rebuildExit: choose(ids.bridge, false) };
    const code = 'REBUILD_PORTAL_EXIT_AMBIGUOUS';
    assert.deepEqual(await send('POST', '/links', spec), { status: 409, json: { error: { code } } });
    assert.deepEqual(await tool('manage_cascade', { action: 'create', data: spec }), { status: 409, code, error: code });
    assert.equal(insert.mock.callCount(), 0);
    rows.pop();
    const saved = await send('POST', '/links', spec);
    assert.equal(saved.status, 200, JSON.stringify(saved.json));
    const ingress = rows.find(row => String(row._id) === saved.json.linkId);
    ingress.rebuildAppliedExit = ingress.rebuildExit;
    ingress.rebuildExit = choose(new ObjectId(ids.otherBridge), false);
    ingress.rebuildApplied = { listener: ingress.portalNode, mode: 'reverse', protocol: 'vless', port: 42009, uuid: 'fixture' };
    const preserved = unchanged(f);
    for (const linkId of [String(transit), ids.exit]) {
        const result = await send('POST', '/rebuild/preview', { linkId, remove: true });
        assert.deepEqual(result, portalRemovalRefusal);
    }
    preserved();
    assert.deepEqual(effects, []);
});

test('mounted REST/MCP refuse a relay exit, live geo transit and a non-routed portal ingress', async t => {
    const { send, tool, nodes, rows, insert, update, effects } = fixture(t);
    const extraRelay = new ObjectId('00000000000000000000000a');
    const chain = new ObjectId('00000000000000000000000b');
    const direct = new ObjectId('00000000000000000000000c');
    nodes.push({ _id: extraRelay, name: 'Extra relay', cascadeRole: 'relay', type: 'xray', active: true });
    rows.push({ ...rows[0], _id: chain, bridgeNode: extraRelay, priority: 30 },
        { ...rows[0], _id: direct, portalNode: extraRelay });
    rows[0].priority = 10;
    rows[1].priority = 20;
    const code = 'REBUILD_PORTAL_EXIT_UNSUPPORTED';
    async function unsupported(data, id) {
        assert.deepEqual(await send(id ? 'PUT' : 'POST', id ? `/links/${id}` : '/links', data), { status: 409, json: { error: { code } } });
        const mcp = await tool('manage_cascade', { action: id ? 'update' : 'create', ...(id && { id }), data });
        assert.deepEqual(mcp, { status: 409, code, error: code });
    }
    assert.deepEqual(await send('POST', '/links', { ...create, rebuildExit: choose(String(extraRelay), false) }),
        { status: 400, json: { error: { code: 'REBUILD_PORTAL_EXIT_INVALID' } } });
    rows[2].geoRouting = { enabled: true, domains: ['geo.fixture.invalid'] };
    await unsupported({ ...create, rebuildExit: choose(ids.bridge) });
    assert.equal(insert.mock.callCount() + update.mock.callCount(), 0);
    const success = await send('POST', '/links', { ...create, rebuildExit: choose(ids.bridge, false) });
    assert.equal(success.status, 200);
    rows.push({ ...rows[0], _id: new ObjectId(ids.portalLink), portalNode: new ObjectId(ids.portal), priority: 1 });
    await unsupported({ rebuildExit: choose(ids.bridge, false) }, success.json.linkId);
    const preview = await send('POST', '/rebuild/preview', { linkId: success.json.linkId });
    assert.deepEqual(preview, { status: 409, json: { error: { code } } });
    assert.equal((await send('PUT', `/links/${success.json.linkId}`, { rebuildExit: null })).status, 200);
    assert.equal(update.mock.callCount(), 1);
    assert.deepEqual(effects, []);
});

test('selector-only REST and MCP saves preserve live reverse observation and its timestamp binding', async t => {
    const { send, tool, rows, update, effects } = fixture(t);
    rows[0].priority = 10;
    rows[1].priority = 20;
    const ingress = Link.castObject({ ...create, _id: ids.portalLink, portalNode: ids.portal, bridgeNode: ids.relay,
        active: true, status: 'deployed', mode: 'reverse', tunnelPort: 44004, tunnelSecurity: 'reality',
        tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelUuid: '96a46cab-0210-484d-8403-bd0fd054f460',
        tunnelEncryption: 'vless-enc', updatedAt: new Date(Date.now() - 5000), rebuildApplyEpoch: '5'.repeat(32),
        rebuildAppliedExit: null, rebuildApplied: { listener: ids.portal, mode: 'reverse', protocol: 'vless',
            port: 44004, uuid: '96a46cab-0210-484d-8403-bd0fd054f460' } });
    const proof = { version: 1, established: true, observedAt: new Date(), generation: createHash('sha256').update(JSON.stringify([
        ids.portalLink, ids.portal, ids.relay, ingress.tunnelPort, ingress.tunnelUuid, ingress.tunnelEncryption,
        ingress.updatedAt.getTime(), ingress.rebuildApplyEpoch,
    ])).digest('hex') };
    ingress.rebuildReverseObservation = proof;
    rows.push(ingress);
    const path = `/links/${ids.portalLink}`;
    const status = async () => (await send('GET', path)).json.status;
    assert.equal(await status(), 'online');
    const initial = bson(ingress);
    const saved = await send('PUT', path, { rebuildExit: choose(ids.otherBridge) });
    assert.equal(saved.status, 200, JSON.stringify(saved.json));
    assert.equal((await tool('manage_cascade', { action: 'update', id: ids.portalLink,
        data: { rebuildExit: choose(ids.otherBridge, false) } })).status, 'saved');
    assert.equal(update.mock.callCount(), 2);
    for (const { arguments: [, write] } of update.mock.calls) {
        assert.deepEqual(Object.keys(write.$set).sort(), ['rebuildDesiredEdited', 'rebuildExit']);
        assert.equal(write.$unset, undefined);
    }
    for (const key of ['updatedAt', 'status', 'rebuildReverseObservation', 'rebuildAppliedExit']) {
        assert.deepEqual(ingress[key], initial[key]);
    }
    assert.equal(await status(), 'online');
    assert.deepEqual(effects, []);
});

test('mounted Preview reports known default exit changes from MAIN, never from a desired-only lookup', async t => {
    const { send, nodes, rows, profiles, effects } = fixture(t, { transport: true });
    const createDraft = await send('POST', '/links', { ...create, tunnelEncryption: 'none' });
    assert.equal(createDraft.status, 200);
    const { linkId } = createDraft.json;
    const compose = require('../../modules/relay-l2tp/services/rebuildTopologyComposer').composeRebuildProfiles;
    rows[0].priority = 10; rows[1].priority = 20;
    for (const p of compose({ nodes, links: rows })) profiles.get(p.nodeId)[p.profile] = p.config;
    rows[1].priority = 5;
    const outcome = await send('POST', '/rebuild/preview', { linkId });
    assert.equal(outcome.status, 200);
    assert.deepEqual(outcome.json.nodes.find(n => n.nodeId === ids.portal).portalExitChange, {
        before: { nodeId: ids.bridge, name: 'bridge' }, after: { nodeId: ids.otherBridge, name: 'otherBridge' },
    });
    const old = profiles.get(ids.portal).main.routing.rules;
    profiles.get(ids.portal).main.routing.rules = old.filter(r => !r.ruleTag?.startsWith('rebuild-policy-'));
    const unknown = await send('POST', '/rebuild/preview', { linkId });
    assert.equal(unknown.status, 200);
    assert.ok(unknown.json.nodes.every(n => !Object.hasOwn(n, 'portalExitChange')));
    assert.ok(!effects.some(effect => ['stage', 'activate'].includes(effect)));
});

function extraExitFixture(t, options) {
    const f = fixture(t, { transport: true, ...options });
    const portal = f.nodes[0], [east, west] = f.rows;
    east.portalNode = west.portalNode = portal._id;
    east.geoRouting = { enabled: true, domains: ['full:geo.fixture.invalid'], geoip: ['cn'] };
    portal.xray.extraInbounds = [{ id: 'fixture-extra', inboundTag: 'Extra-Inbound', port: 45000, security: 'none', transport: 'tcp' }];
    // Start from an already topology-managed component, not classic MAIN.
    for (const p of composeRebuildProfiles({ nodes: f.nodes.filter(n => n.cascadeRole !== 'relay'), links: f.rows })) {
        f.profiles.get(p.nodeId)[p.profile] = p.config;
    }
    return { ...f, portal, east, west, extra: portal.xray.extraInbounds[0], main: () => f.profiles.get(ids.portal).main };
}

test('mounted node and link Preview report observed extra routes and apply with both optional flags off', async t => {
    const { send, east, west, extra, effects, main } = extraExitFixture(t);
    const byNode = { nodeId: ids.portal }, byLink = { linkId: ids.otherExit };
    const preview = async selector => {
        const { status, json } = await send('POST', '/rebuild/preview', selector);
        assert.equal(status, 200, json.error?.code);
        assert.equal(json.allowed, true);
        assert.equal(json.clientChangesConfirmable, undefined);
        assert.ok(json.nodes.every(row => row.portalExitChange === undefined && row.portalExitGeoChange === undefined));
        return json;
    };
    const expected = (before, after) => [{ nodeId: ids.portal, inboundTag: 'Extra-Inbound', before, after }];
    const eastLabel = 'bridge (East · #00000006)', westLabel = 'otherBridge (West · #00000007)';
    const apply = (selector, previewId) => send('POST', '/topology/deploy', { ...selector, expectedPreview: previewId });
    const original = structuredClone(main());
    extra.exitLinkId = east._id;
    const add = await preview(byNode);
    assert.deepEqual(add.extraInboundExitChanges, expected(null, eastLabel));
    assert.deepEqual((await preview(byLink)).extraInboundExitChanges, add.extraInboundExitChanges);
    assert.ok(!effects.some(event => ['stage', 'activate', 'finish'].includes(event)));
    assert.equal((await apply(byNode, add.previewId)).status, 200);
    assert.deepEqual(main().routing.rules.at(-2), { type: 'field', ruleTag: 'rebuild-extra-inbound-0-default',
        outboundTag: egressTag({ id: ids.exit, mode: 'reverse' }), inboundTag: ['Extra-Inbound'] });

    // The saved node now names West, but observed MAIN still names East.
    extra.exitLinkId = west._id;
    const change = await preview(byLink);
    assert.deepEqual(change.extraInboundExitChanges, expected(eastLabel, westLabel));
    assert.equal((await apply(byLink, change.previewId)).status, 200);
    assert.equal((await preview(byLink)).extraInboundExitChanges, undefined);

    extra.exitLinkId = null;
    const clear = await preview(byNode);
    assert.deepEqual(clear.extraInboundExitChanges, expected(westLabel, null));
    assert.equal((await apply(byNode, clear.previewId)).status, 200);
    assert.deepEqual(main(), original); // includes the original shared and Geo rule ordering
    const noop = await send('POST', '/rebuild/preview', byNode);
    assert.equal(noop.status, 409);
    assert.equal(noop.json.error.code, 'REBUILD_NODE_SELECTION_DISABLED');
});

test('mounted extra exit Preview does not guess a legacy or malformed preimage and cannot enable unrelated node changes', async t => {
    const { send, east, extra, effects, main, profiles } = extraExitFixture(t);
    const node = { nodeId: ids.portal }, link = { linkId: ids.exit };
    const preview = selector => send('POST', '/rebuild/preview', selector);
    extra.exitLinkId = east._id;
    const valid = await preview(node);
    assert.equal(valid.status, 200);
    const checkDisabled = async () => {
        const refused = await preview(node);
        assert.equal(refused.status, 409);
        assert.equal(refused.json.error.code, 'REBUILD_NODE_SELECTION_DISABLED');
    };
    const wrongNode = await preview({ nodeId: ids.bridge });
    assert.equal(wrongNode.json.error.code, 'REBUILD_NODE_SELECTION_DISABLED');
    const bridge = profiles.get(ids.bridge).bridge;
    bridge.routing.domainStrategy = 'AsIs';
    await checkDisabled();
    const attempt = await send('POST', '/topology/deploy', { ...node, expectedPreview: valid.json.previewId });
    assert.equal(attempt.status, 409);
    bridge.routing.domainStrategy = 'IPIfNonMatch';

    const rules = main().routing.rules;
    const shared = rules.pop();
    assert.equal((await preview(link)).json.extraInboundExitChanges, undefined);
    await checkDisabled();
    rules.push({ type: 'field', inboundTag: ['Extra-Inbound'], outboundTag: shared.outboundTag }, shared);
    assert.equal((await preview(link)).json.extraInboundExitChanges, undefined);
    rules.splice(-2, 2);
    rules.push({ type: 'field', ruleTag: 'rebuild-extra-inbound-0-default', inboundTag: ['Extra-Inbound'],
        outboundTag: 'unrecognized-PRIVATE_MARKER' }, shared);
    const unknown = await preview(link);
    assert.equal(unknown.status, 200);
    assert.equal(unknown.json.extraInboundExitChanges, undefined);
    assert.doesNotMatch(JSON.stringify(unknown.json), /PRIVATE_MARKER/);
    await checkDisabled();
    assert.ok(!effects.some(event => ['stage', 'activate', 'finish'].includes(event)));
});

test('mounted confirmation pins extra choices for node, link and protected-client consent', async t => {
    let lateDrift;
    const { send, east, west, effects, extra, main } = extraExitFixture(t, { checkActivation() { lateDrift?.(); } });
    const preview = selector => send('POST', '/rebuild/preview', selector);
    const apply = (selector, report, consent) => send('POST', '/topology/deploy', { ...selector, expectedPreview: report.previewId,
        ...(consent && { acceptClientChanges: consent }) });
    const node = { nodeId: ids.portal }, link = { linkId: ids.exit };
    extra.exitLinkId = east._id;
    const oldNode = await preview(node), oldLink = await preview(link);
    assert.equal(oldNode.status, 200);
    assert.equal(oldLink.status, 200);
    extra.exitLinkId = west._id;
    for (const [selector, old] of [[node, oldNode], [link, oldLink]]) {
        const fresh = await preview(selector);
        assert.notEqual(fresh.json.previewId, old.json.previewId);
        assert.equal((await apply(selector, old.json)).json.error.code, 'REBUILD_PREVIEW_CHANGED');
    }
    const current = await preview(node);
    lateDrift = () => { extra.exitLinkId = east._id; };
    assert.equal((await apply(node, current.json)).json.error.code, 'REBUILD_PREVIEW_CHANGED');
    extra.exitLinkId = west._id;
    lateDrift = () => { main().log.loglevel = 'debug'; };
    assert.equal((await apply(node, current.json)).json.error.code, 'REBUILD_PREVIEW_CHANGED');
    lateDrift = undefined;
    main().log.loglevel = 'warning';

    // A protected port change retains the established consent path. Changing
    // only the route invalidates both the previous preview and its consent.
    extra.port++;
    const westDraft = await preview(node);
    assert.equal(westDraft.json.allowed, false);
    assert.equal(westDraft.json.clientChangesConfirmable, true);
    assert.match(westDraft.json.acceptClientChanges, /^[a-f0-9]{64}$/);
    extra.exitLinkId = east._id;
    const eastDraft = await preview(node);
    assert.equal(eastDraft.json.clientChangesConfirmable, true);
    assert.notEqual(eastDraft.json.acceptClientChanges, westDraft.json.acceptClientChanges);
    assert.equal((await apply(node, westDraft.json, westDraft.json.acceptClientChanges)).json.error.code, 'REBUILD_PREVIEW_CHANGED');
    assert.equal((await apply(node, eastDraft.json, westDraft.json.acceptClientChanges)).json.error.code, 'REBUILD_CLIENT_CHANGE');
    assert.equal((await apply(node, eastDraft.json)).json.error.code, 'REBUILD_CLIENT_CHANGE');
    assert.ok(!effects.some(event => ['stage', 'activate', 'finish'].includes(event)));
    const accepted = await apply(node, eastDraft.json, eastDraft.json.acceptClientChanges);
    assert.equal(accepted.status, 200);
    assert.equal(main().inbounds.find(i => i.tag === 'Extra-Inbound').port, extra.port);
});

test('classic mode and live scoped or account artifacts still veto a pending extra exit change', async t => {
    const { send, env, east, extra, effects, profiles } = extraExitFixture(t);
    const node = { nodeId: ids.portal }, link = { linkId: ids.exit };
    extra.exitLinkId = east._id;
    // The scoped artifact lives on a peer, so the portal delta is still
    // independently observable even when the component cannot be applied.
    const scoped = profiles.get(ids.bridge).main.routing.rules;
    scoped.push({ ruleTag: 'rebuild-policy-transit-01234567-default' });
    const check = async code => {
        for (const selector of [node, link]) {
            const { status, json } = await send('POST', '/rebuild/preview', selector);
            assert.equal(status, 200);
            assert.equal(json.allowed, false);
            assert.equal(json.extraInboundExitChanges.length, 1);
            assert.equal(json.clientChangesConfirmable, undefined);
            const result = await send('POST', '/topology/deploy', { ...selector, expectedPreview: json.previewId });
            assert.equal(result.status, 409);
            assert.equal(result.json.error.code, code);
        }
    };
    await check('REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE');
    scoped.pop();
    profiles.get(ids.bridge).bridge.inbounds.push({ tag: `relay-l2tp-x-${'a'.repeat(24)}`, protocol: 'dokodemo-door' });
    await check('REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
    env.C3_REBUILD_ENABLED = 'false';
    for (const selector of [node, link]) {
        assert.equal((await send('POST', '/rebuild/preview', selector)).json.error.code, 'REBUILD_DISABLED');
    }
    assert.ok(!effects.some(event => ['stage', 'activate', 'finish'].includes(event)));
});

for (const chainApply of [false, true]) {
    test(`mounted routing-only two-relay exit applies and clears with chain flag ${chainApply ? 'on' : 'off'}`, async t => {
        const { send, nodes, rows, profiles, effects, env } = fixture(t, { transport: true,
            serialMainAuthority: async () => assert.fail('shared channels must use ordinary Apply') });
        if (chainApply) env.C3_REBUILD_CHAIN_APPLY = '1';
        nodes.find(node => String(node._id) === ids.otherBridge).cascadeRole = 'relay';
        rows[0].portalNode = new ObjectId(ids.otherBridge); // b → b6
        // rows[1] already connects r → b. Apply all physical links first.
        const saved = await send('POST', '/links', { ...create, tunnelEncryption: 'none' });
        assert.equal(saved.status, 200);
        const { linkId } = saved.json;
        const path = `/links/${linkId}`;
        const preview = async () => {
            const { status, json } = await send('POST', '/rebuild/preview', { linkId });
            assert.equal(status, 200);
            assert.equal(json.allowed, true, JSON.stringify(json.nodes.map(({ nodeId, profiles }) => ({ nodeId, profiles }))));
            assert.equal(json.transitBlocked, undefined);
            assert.ok(json.nodes.every(node => node.mainRestartCount === undefined));
            return json;
        };
        const apply = async report => {
            effects.length = 0;
            const result = await send('POST', `${path}/deploy`, { expectedPreview: report.previewId });
            assert.equal(result.status, 200, JSON.stringify(result.json));
            assert.deepEqual(effects.filter(effect => effect !== 'connect'), [
                ...Array(4).fill('stage'), ...Array(4).fill('activate'), ...Array(4).fill('readback'), 'finish', 'cache',
            ]);
        };
        await apply(await preview());
        assert.equal(rows.length, 3);
        assert.ok(rows.every(row => row.rebuildApplied));
        const shared = structuredClone(profiles);
        const portal = rows.find(row => String(row._id) === linkId);
        const pick = choose(ids.bridge, false);
        const routeOnly = report => assert.deepEqual(report.nodes.flatMap(({ nodeId, profiles }) => profiles
            .filter(profile => profile.change !== 'unchanged').map(({ profile, sections }) => [nodeId, profile, sections])),
        [[ids.relay, 'main', ['routing']]]);

        assert.equal((await send('PUT', path, { rebuildExit: pick })).status, 200);
        const selected = await preview();
        routeOnly(selected);
        assert.deepEqual(selected.nodes.find(node => node.nodeId === ids.portal).portalExitPath.after.map(hop => hop.nodeId),
            [ids.relay, ids.otherBridge, ids.bridge]);
        await apply(selected);
        assert.deepEqual(portal.rebuildAppliedExit, choose(new ObjectId(ids.bridge), false));
        const rule = (id, tag) => profiles.get(id).main.routing.rules.find(r => r.ruleTag === tag);
        const ingress = { id: linkId, mode: portal.mode };
        const mid = { id: ids.otherExit, mode: rows[1].mode };
        const tail = { id: ids.exit, mode: rows[0].mode };
        assert.deepEqual(rule(ids.relay, `rebuild-policy-portal-${linkId.slice(-8)}-default`), {
            type: 'field', ruleTag: `rebuild-policy-portal-${linkId.slice(-8)}-default`,
            inboundTag: [ingressTag(ingress)], outboundTag: egressTag(mid),
        });
        assert.equal(rule(ids.otherBridge, 'rebuild-policy-default').outboundTag, egressTag(tail));
        assert.deepEqual(profiles.get(ids.otherBridge), shared.get(ids.otherBridge));

        assert.equal((await send('PUT', path, { rebuildExit: null })).status, 200);
        const clear = await preview();
        routeOnly(clear);
        await apply(clear);
        assert.equal(portal.rebuildAppliedExit, null);
        assert.deepEqual(profiles, shared);
    });
}

test('joined core: mounted draft → Preview/Apply → map and MCP readback preserve the old pin until clear is applied', async t => {
    assert.ok(Link.schema.path('rebuildExit') && Link.schema.path('rebuildAppliedExit'), 'joined core and applied-exit schema required');
    const { send, tool, rows, profiles, effects, update, failReadback } = fixture(t, { transport: true });
    rows[1].priority = 20;
    rows[1].geoRouting = { enabled: true, domains: ['PRIVATE_GEO_FIXTURE'], geoip: [] };
    const saved = await tool('manage_cascade', { action: 'create', data: create });
    assert.equal(saved.status, 'saved');
    const { linkId } = saved;
    const row = rows.find(r => String(r._id) === linkId);
    const path = `/links/${linkId}`;
    const preview = async () => {
        const result = await send('POST', '/rebuild/preview', { linkId });
        assert.equal(result.status, 200, JSON.stringify(result.json));
        assert.equal(result.json.allowed, true);
        return result.json;
    };
    const apply = async p => {
        const result = await send('POST', `${path}/deploy`, { expectedPreview: p.previewId });
        assert.equal(result.status, 200, JSON.stringify(result.json));
    };
    const graph = async () => {
        const result = await send('GET', '/topology');
        assert.equal(result.status, 200, JSON.stringify(result.json));
        assert.ok(!JSON.stringify(result.json).includes('PRIVATE_GEO_FIXTURE'));
        return result.json;
    };
    const map = async () => (await graph()).edges.find(edge => edge.data.linkId === linkId).data;
    assert.deepEqual(effects, [], 'draft must not perform host operations');
    assert.equal((await map()).appliedRebuildExit, undefined);
    await apply(await preview());
    const sharedProfiles = structuredClone(profiles);
    assert.equal(row.rebuildAppliedExit, null, 'BSON stores the known shared policy');
    assert.equal((await map()).appliedRebuildExit, null);
    assert.deepEqual(Object.keys(row.rebuildApplied).sort(), ['listener', 'mode', 'port', 'protocol', 'uuid']);
    const graphEdges = (await graph()).edges.map(edge => edge.data);
    const shared = graphEdges.find(edge => edge.linkId === ids.exit);
    assert.deepEqual([shared.canEdit, shared.priority, shared.geoRouting], [true, 100, { enabled: false }]);
    assert.deepEqual(graphEdges.find(edge => edge.linkId === ids.otherExit).geoRouting, { enabled: true });
    effects.length = 0;
    const beforeEdit = await preview();
    effects.length = 0;
    assert.equal((await send('PUT', path, { rebuildExit: { nodeId: ids.otherBridge } })).status, 200);
    const draft = await map();
    assert.deepEqual(draft.rebuildExit, choose(ids.otherBridge));
    assert.equal(draft.appliedRebuildExit, null);
    assert.equal(draft.hasUnappliedChanges, true);
    assert.deepEqual(effects, []);
    const stale = await send('POST', `${path}/deploy`, { expectedPreview: beforeEdit.previewId });
    assert.equal(stale.json.error.code, 'REBUILD_LINK_CHANGED');
    assert.deepEqual(effects, []);
    const pending = await preview();
    assert.deepEqual(pending.nodes.find(n => n.nodeId === ids.portal).portalExitChange, {
        before: { nodeId: ids.bridge, name: 'bridge' }, after: { nodeId: ids.otherBridge, name: 'otherBridge' },
    });
    assert.ok(pending.nodes.filter(n => n.nodeId !== ids.portal).every(n => !Object.hasOwn(n, 'portalExitChange')));
    assert.equal((await map()).appliedRebuildExit, null, 'Preview is not Apply');
    await apply(pending);
    const settled = await map();
    assert.deepEqual(settled.appliedRebuildExit, choose(ids.otherBridge));
    assert.deepEqual(row.rebuildAppliedExit, choose(new ObjectId(ids.otherBridge)));
    assert.deepEqual(Object.keys(row.rebuildApplied).sort(), ['listener', 'mode', 'port', 'protocol', 'uuid']);
    assert.equal(settled.hasUnappliedChanges, false);
    const detail = await send('GET', path);
    assert.equal(detail.status, 200);
    assert.deepEqual(detail.json.appliedRebuildExit, choose(ids.otherBridge));
    assert.ok(!Object.hasOwn(detail.json, 'rebuildAppliedExit'));
    assert.deepEqual((await tool('query', { resource: 'cascade', id: linkId })).link.appliedRebuildExit, choose(ids.otherBridge));
    assert.deepEqual((await tool('get_topology', {})).links.find(l => l._id.toString() === linkId).appliedRebuildExit, choose(ids.otherBridge));
    const beforeNoop = update.mock.callCount();
    assert.equal((await tool('manage_cascade', { action: 'update', id: linkId, data: { rebuildExit: choose(ids.otherBridge) } })).status, 'saved');
    assert.equal(update.mock.callCount(), beforeNoop);
    assert.equal((await map()).hasUnappliedChanges, false);
    assert.equal((await send('PUT', path, { rebuildExit: null })).status, 200);
    assert.equal(row.rebuildExit, null);
    assert.deepEqual(row.rebuildAppliedExit, choose(new ObjectId(ids.otherBridge)));
    assert.deepEqual((await map()).appliedRebuildExit, choose(ids.otherBridge));
    assert.equal((await send('DELETE', `/links/${ids.otherExit}`, { expectedPreview: 'a'.repeat(128) })).json.error.code, 'REBUILD_EXIT_IN_USE');
    const clear = await preview();
    assert.deepEqual(clear.nodes.find(n => n.nodeId === ids.portal).portalExitChange, {
        before: { nodeId: ids.otherBridge, name: 'otherBridge' }, after: { nodeId: ids.bridge, name: 'bridge' },
    });
    const beforeFailedApply = update.mock.callCount();
    const receipts = () => rows.map(({ rebuildApplied, rebuildAppliedExit, rebuildApplyEpoch }) => bson({
        rebuildApplied, rebuildAppliedExit, rebuildApplyEpoch,
    }));
    const beforeFailedReceipts = receipts();
    failReadback(true);
    assert.deepEqual(await send('POST', `${path}/deploy`, { expectedPreview: clear.previewId }),
        { status: 409, json: { error: { code: 'REBUILD_READBACK_MISMATCH', message: copy('REBUILD_READBACK_MISMATCH') } } });
    failReadback(false);
    assert.equal(update.mock.callCount(), beforeFailedApply);
    assert.deepEqual(receipts(), beforeFailedReceipts);
    assert.deepEqual((await map()).appliedRebuildExit, choose(ids.otherBridge));
    assert.equal((await send('DELETE', `/links/${ids.otherExit}`, { expectedPreview: 'a'.repeat(128) })).json.error.code, 'REBUILD_EXIT_IN_USE');
    await apply(await preview());
    assert.deepEqual(profiles, sharedProfiles, 'the confirmed inverse restores the original shared profiles');
    assert.equal(row.rebuildAppliedExit, null);
    assert.equal((await map()).appliedRebuildExit, null);
    const savedClear = update.mock.callCount();
    assert.equal((await send('PUT', path, { rebuildExit: null })).status, 200);
    assert.equal(update.mock.callCount(), savedClear, 'equivalent clear does not create a new pending change');
    const noPreview = await tool('manage_cascade', { action: 'delete', id: ids.otherExit });
    assert.equal(noPreview.status, 428);
    assert.equal(noPreview.code, 'REBUILD_PREVIEW_REQUIRED');
    assert.match(noPreview.message, /preview_remove for this link ID.*previewId as expectedPreview/);
    assert.ok(rows.some(r => String(r._id) === ids.otherExit));
    const removal = await tool('manage_cascade', { action: 'preview_remove', id: ids.otherExit });
    assert.ok(removal.preview?.allowed);
    const deleted = await tool('manage_cascade', { action: 'delete', id: ids.otherExit, expectedPreview: removal.preview.previewId });
    assert.equal(deleted.success, true, JSON.stringify(deleted));
    assert.ok(!rows.some(r => String(r._id) === ids.otherExit));
});

test('Install inventory joins the settled pick to its existing MAIN proof and refuses selector drift', async t => {
    const { profileBytes, profileSha256 } = require('../../services/rebuildTransport');
    let pinRow, cut, snapshotPin;
    const frames = [];
    const { service, env, send, rows, profiles, update } = fixture(t, { transport: true, createRelayDirect: async () => ({
        async proveAppliedMain(sha) {
            frames.push('prove');
            assert.equal(sha, snapshotPin);
            if (cut) {
                // Both images can still agree and compile. A change across
                // the two reads is independently a broken Install witness.
                pinRow.rebuildExit = pinRow.rebuildAppliedExit = choose(new ObjectId(ids.otherBridge), false);
            }
            return true;
        },
        async preflight() { frames.push('preflight'); return { machineId: env.C3_REBUILD_L2TP_RELAY_MACHINE_ID }; },
        async close() { frames.push('close'); },
        async install() { assert.fail('no Install dispatch'); },
    }) });
    rows[0].priority = 10;
    rows[1].priority = 20;
    const saved = await send('POST', '/links', { ...create, rebuildExit: choose(ids.otherBridge) });
    assert.equal(saved.status, 200);
    const { linkId } = saved.json;
    const p = await send('POST', '/rebuild/preview', { linkId });
    assert.equal((await send('POST', `/links/${linkId}/deploy`, { expectedPreview: p.json.previewId })).status, 200);
    pinRow = rows.find(row => String(row._id) === linkId);
    const liveMain = profiles.get(ids.relay).main;
    assert.ok(liveMain.routing.rules.some(r => r.ruleTag?.startsWith('rebuild-policy-portal-')));
    snapshotPin = profileSha256(profileBytes(liveMain));
    Object.assign(env, { C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', C3_REBUILD_L2TP_RELAY_ID: ids.relay,
        C3_REBUILD_L2TP_RELAY_MACHINE_ID: 'a'.repeat(32) });
    const writes = update.mock.callCount();
    const notApplied = { code: 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', outcome: 'refused' };
    // The positive control reaches the read-only host prerequisite, not an
    // install command. Neither a draft nor a drifting pin may get that far.
    await assert.rejects(service.installRelay(ids.relay), { code: 'REBUILD_L2TP_HOST_NOT_READY' });
    assert.deepEqual(frames.splice(0), ['prove', 'preflight', 'close']);
    const previous = pinRow.rebuildExit;
    pinRow.rebuildExit = null;
    await assert.rejects(service.installRelay(ids.relay), notApplied);
    assert.deepEqual(frames.splice(0), []);
    pinRow.rebuildExit = previous;
    cut = true;
    await assert.rejects(service.installRelay(ids.relay), notApplied);
    assert.deepEqual(frames, ['prove', 'close']);
    assert.deepEqual(profiles.get(ids.relay).main, liveMain);
    assert.equal(update.mock.callCount(), writes);
});

test.after(() => require('../../services/sshPoolService').closeAll());
