'use strict';

const assert = require('node:assert/strict');
const { test, after } = require('node:test');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { tmpdir } = require('node:os');
const { resolve, join } = require('node:path');
const express = require('express');
const mongoose = require('mongoose');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const Settings = require('../../models/settingsModel');
const RelayState = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const pool = require('../../services/sshPoolService');
const sync = require('../../services/syncService');
const cache = require('../../services/cacheService');
const { makeLocks, REBUILD_LOCK_COLLECTION } = require('../../services/rebuildLocks');
const { collectionName: directory } = require('../../services/rebuildRelayDirectory');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { i18nMiddleware } = require('../../middleware/i18n');
const { projectSubscriptionXray } = require('../../utils/subscriptionNodeProjection');
const panel = require('../panel/nodes');
const api = require('../nodes');
const mcp = require('../../mcp/tools/nodes');
const { PIN_FIELD, assertRelayExitDraftAllowed } = require('../../services/rebuildExtraInboundExitStore');
const { assertExtraInboundExitsUnused } = require('../../services/rebuildExit');
const { withNodeWrite, assertNodeEditAllowed } = require('../../services/rebuildRelayRoleGuard');
const { createRebuildService } = require('../../services/rebuildService');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { routerForRebuild } = require('../cascadeRebuild');

after(() => pool.closeAll());

const host = 'extra-exit.fixture.invalid';
const oid = n => new mongoose.Types.ObjectId(String(n).repeat(24));
const [portal, bridge, reverse, forward, other, bad] = [1, 2, 3, 4, 5, 6].map(oid);
const bson = value => mongoose.mongo.BSON.deserialize(mongoose.mongo.BSON.serialize({ value })).value;
const at = (row, key) => key.split('.').reduce((v, part) => v?.[part], row);
function set(row, key, value) {
    const parts = key.split('.');
    const last = parts.pop();
    for (const part of parts) row = row[part] ??= {};
    row[last] = bson(value);
}
function matches(row, filter) {
    return Object.entries(filter).every(([key, value]) => {
        if (key === '$or') return value.some(clause => matches(row, clause));
        if (key.startsWith('xray.extraInbounds.')) {
            const field = key.slice('xray.extraInbounds.'.length);
            const values = row.xray?.extraInbounds?.map(extra => at(extra, field)) ?? [];
            if (value.$ne === null) return values.some(item => item != null);
            if (value.$in) return values.some(item => value.$in.includes(item));
        }
        const current = at(row, key);
        if (key === PIN_FIELD && value.$in) return current?.some(item => value.$in.includes(item));
        if (value?.$in) return value.$in.some(v => String(v) === String(current));
        if (value?.$ne !== undefined) return String(value.$ne) !== String(current);
        if (value?.$exists !== undefined) return (current !== undefined) === value.$exists;
        return String(value) === String(current);
    });
}
function project(row, { projection = {} } = {}) {
    if (!row) return null;
    const keys = Object.keys(projection);
    for (const k of keys) assert.ok(!keys.some(p => p !== k && k.startsWith(`${p}.`)), 'Mongo projection path collision');
    const included = keys.filter(key => projection[key] === 1 && key !== '_id');
    if (!included.length) return bson(row);
    const result = projection._id === 0 ? {} : { _id: row._id };
    for (const key of included) if (at(row, key) !== undefined) set(result, key, at(row, key));
    const extraPath = 'xray.extraInbounds.';
    const extraKeys = included.filter(key => key.startsWith(extraPath)).map(key => key.slice(extraPath.length));
    if (extraKeys.length && row.xray?.extraInbounds) set(result, 'xray.extraInbounds', row.xray.extraInbounds.map(extra =>
        Object.fromEntries(extraKeys.filter(key => Object.hasOwn(extra, key)).map(key => [key, extra[key]]))));
    return bson(result);
}

function form(rows, exits, fields = {}) {
    const data = new URLSearchParams({ name: 'Fixture portal', active: 'on', type: 'xray', cascadeRole: 'portal',
        ip: '192.0.2.11', 'xray.security': 'none', ...fields });
    for (const { id, port, inboundTag } of rows) {
        data.append('xray_extra_id', id);
        data.append('xray_extra_port', port);
        data.append('xray_extra_inboundTag', inboundTag);
        data.append('xray_extra_security', 'none');
    }
    for (const exit of exits ?? []) data.append('xray_extra_exitLinkId', exit);
    return data;
}

function call(socketPath, method, path, body, token) {
    const headers = { host, origin: `http://${host}`, 'accept-language': 'en' };
    if (token) headers['x-csrf-token'] = token;
    let data;
    if (body !== undefined) {
        const form = body instanceof URLSearchParams;
        data = form ? String(body) : JSON.stringify(body);
        headers['content-type'] = form ? 'application/x-www-form-urlencoded' : 'application/json';
        headers['content-length'] = Buffer.byteLength(data);
    }
    return new Promise((resolve, reject) => {
        const req = request({ socketPath, method, path, headers, agent: false }, res => {
            let text = '';
            res.setEncoding('utf8').on('data', chunk => { text += chunk; });
            res.on('error', reject).on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
        });
        req.setTimeout(5000, () => req.destroy(new Error('HTTP fixture deadline')));
        req.on('error', reject).end(data);
    });
}

function fixture(t) {
    const old = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (old === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = old;
    });
    let lock, reads = 0;
    const writes = [], pushes = [], invalidations = [];
    const store = {
        async insertOne(row) {
            if (lock) throw Object.assign(new Error('fixture duplicate'), { code: 11000 });
            lock = row;
            return { acknowledged: true };
        },
        async findOne(filter) { return lock && matches(lock, filter) ? lock : null; },
        async deleteMany(filter) {
            if (!lock || !matches(lock, filter)) return { acknowledged: true, deletedCount: 0 };
            lock = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const original = Node.db.collection;
    t.mock.method(Node.db, 'collection', function (name, ...args) {
        if (name === REBUILD_LOCK_COLLECTION) return store;
        if (name === directory) return { async findOne() { return null; } };
        return original.call(this, name, ...args);
    });
    const rows = [{ id: 'a', port: 444, inboundTag: 'extra-a', security: 'none' },
        { id: 'b', port: 445, inboundTag: 'extra-b', security: 'none' }];
    const card = new Node({ _id: portal, name: 'Fixture portal', ip: '192.0.2.11', type: 'xray', cascadeRole: 'portal',
        xray: { security: 'none', agentToken: 'fixture-agent', manualKey: 'fixture-private-key',
            accessLogs: { ingestTokenEncrypted: 'fixture-private-ingest' }, extraInbounds: rows } });
    const nodeRows = [bson(card.toObject()),
        { _id: bridge, name: 'Fixture bridge', type: 'xray', active: true, cascadeRole: 'bridge', ip: '192.0.2.12' },
        { _id: other, name: 'Fixture other', type: 'xray', active: true, cascadeRole: 'portal', ip: '192.0.2.13' }];
    const link = (_id, mode) => ({ _id, mode, active: true, portalNode: portal, bridgeNode: bridge });
    const links = [link(reverse, 'reverse'), link(forward, 'forward'), { ...link(bad, 'reverse'), portalNode: other }];
    const patch = (filter, update, options) => {
        if (process.env.C3_REBUILD_ENABLED === 'true') {
            assert.ok(lock, 'persisted outside original writer');
            assert.equal(options.writeConcern.w, 'majority');
        }
        const row = nodeRows.find(r => matches(r, filter));
        if (!row) return null;
        writes.push(bson(update));
        for (const [key, value] of Object.entries(update.$set || {})) set(row, key, value);
        for (const key of Object.keys(update.$unset || {})) delete row[key];
        for (const [key, value] of Object.entries(update.$inc || {})) set(row, key, (at(row, key) || 0) + value);
        return row;
    };
    const replace = (model, methods) => {
        const wrapped = model.collection;
        const { collection, buffer } = wrapped;
        Object.assign(wrapped, { collection: methods, buffer: false });
        t.after(() => Object.assign(wrapped, { collection, buffer }));
    };
    const collection = inventory => ({
        async findOne(filter, options) { return project(inventory.find(row => matches(row, filter)), options); },
        find(filter, options) {
            return { async toArray() { return inventory.filter(row => matches(row, filter)).map(row => project(row, options)); } };
        },
    });
    replace(Node, { ...collection(nodeRows), async updateOne(...args) {
        return { acknowledged: true, matchedCount: patch(...args) ? 1 : 0, modifiedCount: 1 };
    }, async findOneAndUpdate(filter, update, options) { return project(patch(filter, update, options), options); } });
    const linkReads = collection(links);
    replace(Link, { ...linkReads, find(filter, options) {
        if (options.readConcern?.level === 'majority') {
            assert.ok(lock, 'inspected graph outside original writer');
            reads++;
        }
        const cursor = linkReads.find(filter, options);
        return { async toArray() { return cursor.toArray(); } };
    } });
    replace(RelayState, collection([]));
    t.mock.method(Settings, 'get', async () => ({}));
    t.mock.method(cache, 'getGroups', async () => []);
    t.mock.method(cache, 'invalidateNodes', async () => { invalidations.push(true); });
    t.mock.method(cache, 'invalidateAllSubscriptions', async () => {});
    t.mock.method(cache, 'invalidateDashboardCounts', async () => {});
    t.mock.method(sync, 'schedulePush', (...args) => pushes.push(args));
    return { rows, node: nodeRows[0], bridge: nodeRows[1], nodeRows, links, writes, pushes, invalidations, store, get reads() { return reads; } };
}

async function server(t, rebuild) {
    const app = express();
    const session = { authenticated: true };
    const token = issuePanelCsrfToken({ session });
    app.set('views', resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(express.urlencoded({ extended: true }), express.json(), i18nMiddleware, (req, res, next) => {
        req.session = session;
        res.locals.c3Rebuild = process.env.C3_REBUILD_ENABLED === 'true';
        res.locals.csrfToken = token;
        next();
    });
    app.use('/panel', require('../panel/helpers').requireAuth, panel);
    app.use('/api/nodes', require('../../middleware/auth'), api);
    if (rebuild) app.use('/api/cascade', require('../../middleware/auth'), routerForRebuild(rebuild));
    const dir = mkdtempSync(join(tmpdir(), 'exit-wire-'));
    const socket = join(dir, 'http');
    const listener = app.listen(socket);
    await once(listener, 'listening');
    t.after(async () => {
        await new Promise(resolve => listener.close(resolve));
        rmSync(dir, { recursive: true, force: true });
    });
    return {
        post(id, body, csrf = true) {
            if (csrf) body.set('_csrf', token);
            return call(socket, 'POST', `/panel/nodes${id ? `/${id}` : ''}`, body);
        },
        get: id => call(socket, 'GET', `/panel/nodes/${id}`),
        rest: (id, body, method = 'PUT') => call(socket, method, `/api/nodes${id ? `/${id}` : ''}`, body),
        preview: body => call(socket, 'POST', '/api/cascade/rebuild/preview', body, token),
    };
}

const saved = (reply, next = '/panel/nodes') => assert.deepEqual([reply.status, reply.headers.location], [302, next]);
const refused = (reply, id = portal) => {
    assert.equal(reply.status, 302);
    assert.ok(reply.headers.location.startsWith(`/panel/nodes/${id}?error=`));
};
const choices = node => node.xray.extraInbounds.map(({ id, exitLinkId }) => [id, exitLinkId]);

test('legacy selector is exclusive with a canonical relay target in persisted rows', () => {
    const extra = { id: 'a', port: 444, inboundTag: 'extra-a' };
    const model = shape => new Node({ name: 'Fixture', type: 'xray', ip: '192.0.2.11',
        xray: { extraInbounds: [{ ...extra, ...shape }] } });
    assert.equal(model({ relayExitNodeId: String(bridge) }).validateSync(), undefined);
    assert.ok(model({ relayExitNodeId: String(bridge), exitLinkId: String(reverse) }).validateSync());
    assert.ok(model({ relayExitNodeId: 'not-an-id' }).validateSync());
    assert.equal(Object.hasOwn(model({}).toObject().xray.extraInbounds[0], 'relayExitNodeId'), false);
});

test('mounted Preview allows an unchanged component after Save relay then revert to inherit', async t => {
    const f = fixture(t);
    const [relay, tail, exit, alternative] = [7, 8, 9, 0].map(oid);
    for (const [_id, cascadeRole, lastOctet] of [[relay, 'relay', 17], [tail, 'relay', 18],
        [exit, 'bridge', 19], [alternative, 'bridge', 20]]) {
        f.nodeRows.push({ _id, cascadeRole, type: 'xray', active: true, ip: `192.0.2.${lastOctet}`, name: `fixture-${lastOctet}`,
            xray: { security: 'none', transport: 'tcp', inboundTag: `main-${lastOctet}`, apiPort: 13000 + lastOctet } });
    }
    const graph = [[portal, relay], [relay, tail], [tail, exit], [tail, alternative]].map(([portalNode, bridgeNode], i) => {
        const row = { _id: oid('abcd'[i]), portalNode, bridgeNode, active: true, mode: i === 0 ? 'forward' : 'reverse',
            priority: i + 1, tunnelPort: 15000 + i, tunnelTransport: 'tcp', tunnelEncryption: 'none',
            tunnelUuid: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}` };
        return { ...row, rebuildApplied: appliedLink(row) };
    });
    // An independently settled scoped link makes `noChanges` a stock result.
    graph[0].rebuildExit = graph[0].rebuildAppliedExit = { nodeId: String(alternative), relayGeo: false };
    f.links.splice(0, f.links.length, ...graph);

    const env = { C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.invalid' };
    t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    const observed = new Map(), effects = [];
    const unexpected = () => { effects.push('write'); assert.fail('Preview attempted an effect'); };
    const service = createRebuildService({ env, Node, Link, State: RelayState,
        assertNoRelayAccountIntent: async () => {}, cache: { invalidateAllSubscriptions: unexpected },
        sync: { _getUsersForNode: async () => [] },
        connect: node => ({ requireSupportedCore: async () => {}, close: async () => {},
            read: async profile => structuredClone(observed.get(`${node._id}:${profile}`)),
            stagePair: unexpected, putPair: unexpected }) });
    const wire = await server(t, { env, service });
    saved(await wire.post(portal, form(f.rows, ['', ''])));
    const nodes = f.nodeRows.filter(node => node !== f.bridge && String(node._id) !== String(other));
    for (const row of composeRebuildProfiles({ nodes, links: graph, panelTls: { serverName: env.PANEL_DOMAIN },
        controlPlaneAddresses: [env.PANEL_DOMAIN, ...nodes.map(node => node.ip)] })) {
        observed.set(`${row.nodeId}:${row.profile}`, row.config);
    }
    const preview = async () => {
        const reply = await wire.preview({ nodeId: String(portal) });
        const result = JSON.parse(reply.text);
        assert.equal(reply.status, 200, result.error?.code);
        assert.equal(result.nodes.length, nodes.length);
        for (const row of result.nodes) assert.deepEqual(row.profiles.map(({ profile, change, protectedChanged }) =>
            [profile, change, protectedChanged]), [['main', 'unchanged', false], ['bridge', 'unchanged', false]]);
        return [result.allowed, result.noChanges, result.transitBlocked];
    };
    assert.deepEqual(await preview(), [true, true, undefined]);
    f.pushes.length = 0;
    saved(await wire.post(portal, form(f.rows, [`relay:${exit}`, ''])));
    assert.equal(f.node.xray.extraInbounds[0].relayExitNodeId, String(exit));
    const chosen = graph.slice(0, 3);
    for (const edge of chosen) await assert.rejects(assertExtraInboundExitsUnused(Node, [edge]), { code: 'REBUILD_EXIT_IN_USE' });
    const draftPins = f.node[PIN_FIELD];
    saved(await wire.post(portal, form(f.rows, ['', ''])));
    assert.equal(f.node.xray.extraInbounds[0].relayExitNodeId, null);
    const writes = f.writes.length;
    assert.deepEqual(await preview(), [true, true, undefined]);
    assert.equal(f.writes.length, writes);
    assert.equal(Object.hasOwn(f.node, PIN_FIELD), false);
    for (const edge of chosen) await assertExtraInboundExitsUnused(Node, [edge]);
    // An older Save can leave the paired draft markers behind after inherit.
    f.node[PIN_FIELD] = draftPins;
    assert.deepEqual(await preview(), [true, true, undefined]);
    for (const pin of [String(chosen[0]._id), `draft:${chosen[0]._id}`]) {
        f.node[PIN_FIELD] = [pin];
        assert.deepEqual(await preview(), [false, undefined, true], 'unpaired pins still hold scoped');
    }
    assert.equal(f.writes.length, writes);
    assert.deepEqual(f.pushes, []);
    assert.deepEqual(effects, []);
});

test('mounted relay selector guards drafts and retains an unmarked legacy pin after Clear and Drop', async t => {
    const f = fixture(t), wire = await server(t);
    const gateway = oid(7), relay = oid(8), entrance = oid(9), exit = oid(0), competing = oid('a');
    f.links[0].priority = 90;
    const node = (_id, cascadeRole, ip) => ({ _id, type: 'xray', active: true, cascadeRole, ip, name: 'Fixture path endpoint' });
    f.nodeRows.push(node(relay, 'relay', '192.0.2.18'), node(gateway, 'bridge', '192.0.2.17'));
    const [first, last] = [{ _id: entrance, portalNode: portal, bridgeNode: relay, priority: 1 },
        { _id: exit, portalNode: relay, bridgeNode: gateway }].map(row => ({ ...row, active: true, mode: 'reverse',
        tunnelSecurity: 'reality', tunnelTransport: 'tcp', tunnelPort: 10443,
        rebuildApplied: { listener: row.portalNode, mode: 'reverse', protocol: 'vless', port: 10443,
            uuid: '00000000-0000-4000-8000-000000000001' } }));
    f.links.push(first, last);
    // Standalone donor predates the companion compiler export. On the joined
    // tree this fixture exercises the real resolver without substituting it.
    const compiler = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    if (!compiler.resolveExtraInboundRelayExit) {
        compiler.resolveExtraInboundRelayExit = (graph, source, target) => {
            const last = graph.byLinkId.get(String(exit));
            const first = graph.byNodeId.get(source)?.outgoing.filter(edge => edge.target === last?.source && edge.link.rebuildApplied !== null);
            if (first?.length !== 1 || last?.target !== target || last.link.rebuildApplied === null) {
                throw new Error('fixture resolver refusal');
            }
            return { path: [first[0], last] };
        };
        t.after(() => { delete compiler.resolveExtraInboundRelayExit; });
    }
    const chosen = `relay:${gateway}`;
    refused(await wire.post(portal, form(f.rows, [`keep:${chosen}`, ''])));
    refused(await wire.post(portal, form(f.rows, [`relay:${bridge}`, ''])));
    const oldApplied = last.rebuildApplied;
    last.rebuildApplied = null;
    refused(await wire.post(portal, form(f.rows, [chosen, ''])));
    last.rebuildApplied = oldApplied;
    f.node[PIN_FIELD] = [String(entrance)];
    f.pushes.length = 0;
    saved(await wire.post(portal, form(f.rows, [chosen, ''])));
    const leaf = () => f.node.xray.extraInbounds.find(extra => extra.id === 'a');
    assert.equal(leaf().relayExitNodeId, String(gateway));
    assert.ok(!Object.hasOwn(leaf(), 'exitLinkId'));
    assert.ok(!Object.hasOwn(f.node.xray.extraInbounds[1], 'relayExitNodeId'));
    assert.deepEqual(f.node[PIN_FIELD], [String(exit), String(entrance), `draft:${exit}`].sort());
    assert.equal(f.pushes.length, 0);
    saved(await wire.post(portal, form([...f.rows].reverse())));
    assert.equal(leaf().relayExitNodeId, String(gateway));
    const forced = { xray: { extraInbounds: [{ ...f.rows[0], relayExitNodeId: String(bridge) }] } };
    assert.equal((await wire.rest(portal, forced)).status, 400);
    assert.equal((await mcp.manageNode({ action: 'update', id: String(portal), data: forced })).code, 400);
    assert.equal((await wire.rest(portal, { [PIN_FIELD]: [] })).status, 400);
    assert.equal((await mcp.manageNode({ action: 'update', id: String(portal), data: { [PIN_FIELD]: [`draft:${entrance}`] } })).code, 400);
    assert.equal((await wire.rest(portal, { xray: { extraInbounds: [f.rows[1]] } })).status, 409);
    assert.equal((await wire.rest(relay, { active: false })).status, 409);
    assert.equal((await wire.rest(gateway, { active: false })).status, 409);
    assert.equal((await wire.rest(`${relay}/disable`, {}, 'POST')).status, 409);
    await assert.rejects(withNodeWrite(gateway, (_options, current) => assertNodeEditAllowed(current, { ip: '192.0.2.71' })),
        { code: 'REBUILD_EXIT_IN_USE' });
    await assert.rejects(assertRelayExitDraftAllowed({ Node, Link, link: { ...last, mode: 'forward' }, editing: true, repartitions: true }),
        { code: 'REBUILD_EXIT_IN_USE' });
    await assert.rejects(withNodeWrite(portal, () => assertRelayExitDraftAllowed({ Node, Link,
        link: { ...first, _id: competing, rebuildApplied: null }, editing: false, repartitions: true })),
    { code: 'REBUILD_EXTRA_INBOUND_EXIT_IN_USE' });
    saved(await wire.post(portal, form(f.rows, [`keep:${chosen}`, ''])));
    saved(await wire.post(portal, form(f.rows, [String(reverse), ''])));
    assert.equal(leaf().exitLinkId, String(reverse));
    assert.ok(!Object.hasOwn(leaf(), 'relayExitNodeId'));
    assert.deepEqual(f.node[PIN_FIELD], [String(entrance)]);
    saved(await wire.post(portal, form(f.rows, ['', ''])));
    await assert.rejects(assertExtraInboundExitsUnused(Node, [first]), { code: 'REBUILD_EXIT_IN_USE' });
    await assertExtraInboundExitsUnused(Node, [last]);
    saved(await wire.post(portal, form(f.rows, [chosen, ''])));
    // Deleting the selected row via an older form omits the selector field.
    saved(await wire.post(portal, form([f.rows[1]])));
    assert.equal(leaf(), undefined);
    assert.deepEqual(f.node[PIN_FIELD], [String(entrance)]);
    await assertExtraInboundExitsUnused(Node, [last]);
    assert.ok(f.pushes.every(([, payload]) => !Object.hasOwn(payload, PIN_FIELD)));
});

test('real card POST round-trips direct exits by stable ID, omission, and explicit inherit', async t => {
    const f = fixture(t), wire = await server(t);
    assert.ok(f.node.xray.extraInbounds.every(row => !Object.hasOwn(row, 'exitLinkId')));
    const legacyRow = f.rows[0];
    saved(await wire.post(portal, form(f.rows)));
    assert.ok(f.node.xray.extraInbounds.every(row => !Object.hasOwn(row, 'exitLinkId')));
    const before = f.writes.length;
    const subscription = projectSubscriptionXray(f.node.xray);
    f.pushes.length = 0;
    saved(await wire.post(portal, form(f.rows, [reverse, forward])));
    assert.deepEqual(choices(f.node), [['a', String(reverse)], ['b', String(forward)]]);
    assert.equal(f.writes.length, before + 1);
    assert.equal(f.pushes.length, 0, 'routing-only save must not schedule config push');
    assert.deepEqual(projectSubscriptionXray(f.node.xray), subscription);
    assert.ok(f.reads > 0);
    assert.equal(f.node.xray.manualKey, 'fixture-private-key');
    assert.equal(f.node.xray.accessLogs.ingestTokenEncrypted, 'fixture-private-ingest');
    const opened = await wire.get(portal);
    assert.equal(opened.status, 200);
    for (const id of [reverse, forward]) assert.match(opened.text, new RegExp(`value="${id}" selected`));
    assert.ok(!opened.text.includes('fixture-private-key'));
    saved(await wire.post(portal, form([f.rows[1], legacyRow])));
    assert.deepEqual(choices(f.node), [['b', String(forward)], ['a', String(reverse)]]);
    saved(await wire.post(portal, form([f.rows[1], legacyRow], ['', reverse])));
    assert.deepEqual(choices(f.node), [['b', null], ['a', String(reverse)]]);
    assert.equal(f.invalidations.length, 4);
});

test('malformed, forbidden, stale and concurrent selector requests do not persist', async t => {
    const f = fixture(t), wire = await server(t);
    assert.equal((await wire.post(portal, form(f.rows, [reverse, forward]), false)).status, 403);
    const premature = await wire.post(null, form(f.rows, [reverse, forward]));
    assert.equal(premature.status, 302);
    assert.match(premature.headers.location, /^\/panel\/nodes\/add\?error=/);
    refused(await wire.post(portal, form(f.rows, [reverse])));
    refused(await wire.post(portal, form([f.rows[0], { ...f.rows[1], id: 'a' }], [reverse, forward])));
    refused(await wire.post(portal, form(f.rows, [reverse, 'A'.repeat(24)])));
    refused(await wire.post(portal, form(f.rows, [reverse, bad])));
    refused(await wire.post(portal, form(f.rows, [reverse, 'a'.repeat(24)])));
    refused(await wire.post(portal, form(f.rows, [reverse, forward], { cascadeRole: 'bridge' })));
    refused(await wire.post(portal, form(f.rows, [reverse, forward], { active: '' })));
    for (const active of [false, undefined, 'true']) {
        if (active === undefined) delete f.node.active;
        else f.node.active = active;
        refused(await wire.post(portal, form(f.rows, [reverse, forward])));
    }
    f.node.active = true;
    for (const badState of [{ active: false }, { rebuildApplied: null }, { rebuildDelete: true }, { lifecycle: { state: 'deleting' } },
        { rebuildExit: { nodeId: other } }, { mode: 'foreign' }]) {
        const old = f.links[0];
        f.links[0] = { ...old, ...badState };
        refused(await wire.post(portal, form(f.rows, [reverse, forward])));
        f.links[0] = old;
    }
    for (const badState of [{ active: false }, { useCustomConfig: true }, { cascadeRole: 'relay' }, { role: 'relay' }]) {
        Object.assign(f.bridge, badState);
        refused(await wire.post(portal, form(f.rows, [reverse, forward])));
        Object.assign(f.bridge, { active: true, useCustomConfig: false, cascadeRole: 'bridge' });
        delete f.bridge.role;
    }
    await makeLocks(f.store).run(async () => {
        refused(await wire.post(portal, form(f.rows, [reverse, forward])));
        f.links[0].rebuildDelete = true;
    });
    refused(await wire.post(portal, form(f.rows, [reverse, forward])));
    process.env.C3_REBUILD_ENABLED = 'false';
    refused(await wire.post(portal, form(f.rows, [reverse, forward])));
    assert.equal(f.writes.length, 0);
    assert.equal(f.pushes.length, 0);
});

test('foreign REST and MCP cannot create selectors or lose selected rows on legacy edits', async t => {
    const f = fixture(t), wire = await server(t);
    saved(await wire.post(portal, form(f.rows, [reverse, forward])));
    const before = f.writes.length;
    const injected = { xray: { extraInbounds: [{ ...f.rows[0], exitLinkId: String(bad) }] } };
    assert.equal((await wire.rest(portal, injected)).status, 400);
    assert.equal((await wire.rest(null, { name: 'Fixture', type: 'xray', ip: '192.0.2.29', ...injected }, 'POST')).status, 400);
    assert.equal((await mcp.manageNode({ action: 'update', id: String(portal), data: injected })).code, 400);
    assert.equal((await wire.rest(portal, { cascadeRole: 'bridge' })).status, 409);
    assert.equal((await wire.rest(bridge, { active: false })).status, 409);
    assert.equal((await wire.rest(bridge + '/disable', undefined, 'POST')).status, 409);
    assert.equal((await wire.rest(portal, { xray: { extraInbounds: [f.rows[1]] } })).status, 409);
    assert.equal(f.writes.length, before);
    assert.equal((await wire.rest(portal, { xray: { security: 'none' } })).status, 200);
    assert.deepEqual(choices(f.node), [['a', String(reverse)], ['b', String(forward)]]);
    const roster = { xray: { extraInbounds: [...f.rows].reverse() } };
    const mcpResult = await mcp.manageNode({ action: 'update', id: String(portal), data: roster });
    assert.equal(mcpResult.success, true);
    assert.deepEqual(choices(f.node), [['b', String(forward)], ['a', String(reverse)]]);
    // Clear in a dedicated portal save. Subsequent lifecycle changes must
    // not be held by explicit inherit or by earlier selector history.
    saved(await wire.post(portal, form(f.rows, ['', forward])));
    assert.equal((await wire.rest(portal, { active: false })).status, 409);
    saved(await wire.post(portal, form(f.rows, ['', ''])));
    assert.equal((await wire.rest(portal, { active: false })).status, 200);
    saved(await wire.post(portal, form(f.rows)));
    saved(await wire.post(portal, form(f.rows, [reverse, forward])));
    process.env.C3_REBUILD_ENABLED = 'false';
    saved(await wire.post(portal, form(f.rows)));
    assert.deepEqual(choices(f.node), [['a', String(reverse)], ['b', String(forward)]]);
    assert.doesNotMatch((await wire.get(portal)).text, /name="xray_extra_exitLinkId"/);
});
