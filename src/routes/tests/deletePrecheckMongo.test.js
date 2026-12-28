'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

// Opt in only in the same private loopback Mongo fixture as rebuildStockNodeDeleteMongo.test.js.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readlinkSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const parent = process.env.C3_DELETE_PRECHECK_FIXTURE_PARENT || process.env.C3_NODE_DELETE_FIXTURE_PARENT;
const endpoint = '127.0.0.1:27359';
const replica = 'node-delete-fixture';
const host = 'panel.fixture.invalid';
const marker = 'synthetic-precheck-private-detail';
const blocked = { standard: false, unreachable: false, retire: false, chain: false };

function send(socketPath, path, headers, method = 'GET', body) {
    return new Promise((resolve, reject) => {
        const req = request({ socketPath, path, headers: { host, ...headers }, method, agent: false }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('error', reject);
            res.on('end', () => {
                try {
                    const body = Buffer.concat(chunks).toString();
                    assert.ok(!body.includes(marker), 'the route must not reveal private fields or errors');
                    resolve({ status: res.statusCode, headers: res.headers, body: body.startsWith('{') ? JSON.parse(body) : body });
                } catch (error) { reject(error); }
            });
        });
        req.setTimeout(8_000, () => req.destroy(new Error('precheck fixture HTTP deadline')));
        req.on('error', reject);
        req.end(body);
    });
}

function panel(getDb, env, ipWhitelist = (_req, _res, next) => next(), mountExtra) {
    const app = require('express')();
    const session = require('express-session');
    const store = new session.MemoryStore();
    const secret = 'synthetic-delete-precheck-cookie-secret';
    const sid = 'delete-precheck-fixture';
    const sessionData = { authenticated: true, adminUsername: 'fixture', cookie: { path: '/' },
        ...(mountExtra ? { adminId: '000000000000000000000001', authVersion: 1 } : {}) };
    const csrf = require('../panel/csrf').issuePanelCsrfToken({ session: sessionData });
    store.set(sid, sessionData);
    const cookie = `connect.sid=${encodeURIComponent(`s:${require('cookie-signature').sign(sid, secret)}`)}`;
    app.use(require('../panel/deletePrecheck').noStore);
    app.use(require('cors')({ origin: `http://${host}`, credentials: true }), require('express').json(),
        session({ store, secret, resave: false, saveUninitialized: false }));
    app.use(require('cookie-parser')());
    require('../panel/deletePrecheck').mount(app, { getDb, env, ipWhitelist });
    mountExtra?.(app);
    app.use((err, _req, res, _next) => res.status(err.status ?? 500).end());
    app.use((_req, res) => res.status(500).send('must not enter generic pipeline'));
    return { app, cookie, csrf };
}

async function wire(t, getDb, env, ipWhitelist, mountExtra) {
    const { app, cookie, csrf } = panel(getDb, env, ipWhitelist, mountExtra);
    const dir = mkdtempSync(join(tmpdir(), 'dp-'));
    const path = join(dir, 's');
    const server = app.listen(path);
    t.after(async () => {
        try { await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
        finally { rmSync(dir, { recursive: true, force: true }); }
    });
    await once(server, 'listening');
    return { get: (kind, id) => send(path, `/panel/delete-precheck/${kind}/${id}`, { cookie }), path, cookie, csrf };
}

test('mounted precheck rejects non-GET, unauthorized, cross-origin and malformed input before reading inventory', async t => {
    let accesses = 0;
    const { path, cookie } = await wire(t, () => { accesses++; throw Error(marker); }, {});
    const url = '/panel/delete-precheck/node/100000000000000000000001';
    for (const method of ['HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
        const reply = await send(path, url, { cookie }, method);
        // CORS in the production index handles generic OPTIONS ahead of this mount.
        if (method === 'OPTIONS') {
            assert.equal(reply.status, 204);
            assert.equal(reply.headers['cache-control'], 'no-store');
            continue;
        }
        assert.equal(reply.status, 405);
        assert.equal(reply.headers.allow, 'GET');
        assert.equal(reply.headers['cache-control'], 'no-store');
    }
    for (const headers of [{}, { cookie, 'x-api-key': marker }, { cookie, authorization: `Bearer ${marker}` },
        { cookie, origin: 'http://other.invalid' }, { cookie, 'sec-fetch-site': 'cross-site' }]) {
        const reply = await send(path, url, headers);
        assert.equal(reply.status, 403);
        assert.equal(reply.headers['cache-control'], 'no-store');
        assert.equal(reply.headers['access-control-allow-origin'], undefined);
    }
    for (const bad of [url + '?x=1', url + '%0a', url + '%ZZ', url.replace('/node/', '/relay/'), url.replace('/node/', '/Node/')]) {
        const reply = await send(path, bad, { cookie });
        assert.equal(reply.status, 400);
        assert.equal(reply.headers['cache-control'], 'no-store');
    }
    assert.equal(accesses, 0);
    const unavailable = await send(path, url, { cookie });
    assert.equal(unavailable.status, 503);
    assert.deepEqual(unavailable.body, { error: { code: 'precheck-unavailable' } });
    assert.equal(accesses, 1);
});

test('mounted precheck still requires the panel IP middleware after authenticated-session checks', async t => {
    let checks = 0, accesses = 0;
    const { path, cookie } = await wire(t, () => { accesses++; throw Error(marker); }, {}, (_req, res) => {
        checks++;
        res.status(403).type('text/plain').send('Forbidden');
    });
    const url = '/panel/delete-precheck/node/100000000000000000000001';
    assert.equal((await send(path, url, {})).status, 403);
    assert.equal(checks, 0);
    const denied = await send(path, url, { cookie });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers['cache-control'], 'no-store');
    assert.equal(denied.body, 'Forbidden');
    assert.equal(checks, 1);
    assert.equal(accesses, 0);
});

test('no-store covers parser failure without modifying adjacent CORS and parser responses', async t => {
    const { path, cookie } = await wire(t, () => { assert.fail('parser failure must not reach precheck'); }, {});
    const url = '/panel/delete-precheck/node/100000000000000000000001';
    const other = url.replace('/delete-precheck/', '/other/');
    const headers = { cookie, 'content-type': 'application/json', 'content-length': '1' };
    const parsed = await send(path, url, headers, 'POST', '{');
    assert.equal(parsed.status, 400);
    assert.equal(parsed.headers['cache-control'], 'no-store');
    const adjacent = await send(path, other, headers, 'POST', '{');
    assert.equal(adjacent.status, 400);
    assert.equal(adjacent.headers['cache-control'], undefined);
    const options = await send(path, other, { origin: `http://${host}` }, 'OPTIONS');
    assert.equal(options.status, 204);
    assert.equal(options.headers['access-control-allow-origin'], `http://${host}`);
    assert.equal(options.headers['cache-control'], undefined);
});

test('mounted delete precheck on native MongoDB', { skip: !parent, timeout: 40_000 }, async t => {
    assert.match(parent, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parent);
    const ip = (...args) => JSON.parse(execFileSync('/usr/sbin/ip', ['-j', ...args], { timeout: 1000 }));
    const interfaces = ip('link', 'show');
    assert.deepEqual(interfaces.map(link => link.ifname), ['lo']);
    assert.ok(interfaces[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);

    const { MongoClient, ObjectId } = require('mongoose').mongo;
    const uri = `mongodb://${endpoint}/?replicaSet=${replica}`;
    const options = { serverSelectionTimeoutMS: 1500, timeoutMS: 5000 };
    const writer = new MongoClient(uri, options), reader = new MongoClient(uri, { ...options, monitorCommands: true });
    t.after(async () => { await Promise.all([writer.close(), reader.close()]); });
    const hello = await writer.db('admin').command({ hello: 1 });
    assert.equal(hello.isWritablePrimary, true);
    assert.equal(hello.setName, replica);
    assert.deepEqual(hello.hosts, [endpoint]);
    assert.match((await writer.db('admin').command({ buildInfo: 1 })).version, /^7\./);
    const commands = [];
    reader.on('commandStarted', event => commands.push(event));

    async function fixture(st, env, seam) {
        const name = `delete_precheck_${randomUUID().replaceAll('-', '')}`;
        const db = writer.db(name);
        assert.deepEqual(await db.listCollections().toArray(), []);
        const readDb = reader.db(name);
        const { get } = await wire(st, () => seam?.(readDb) ?? readDb, env);
        const use = async (kind, id) => {
            commands.length = 0;
            const result = await get(kind, id);
            assert.equal(result.status, 200);
            assert.equal(result.headers['cache-control'], 'no-store');
            assert.equal(result.headers.etag, undefined);
            assert.equal(result.headers['set-cookie'], undefined);
            const keys = ['actions', 'blockers', 'chain', 'clientImpact', 'coverage', 'dependencies', 'hosts', 'links', 'target', 'version'];
            if (result.body.exitRefusals !== undefined) keys.push('exitRefusals');
            assert.deepEqual(Object.keys(result.body).sort(), keys.sort());
            assert.equal(result.body.version, 1);
            assert.ok(commands.some(command => command.commandName === 'find'));
            for (const { command, databaseName, commandName } of commands) {
                assert.equal(databaseName, name);
                assert.ok(['find', 'aggregate', 'getMore', 'killCursors'].includes(commandName), `non-read command: ${commandName}`);
                assert.notEqual(command.autocommit, false);
                if (['find', 'aggregate'].includes(commandName)) {
                    assert.equal(command.readConcern.level, 'majority');
                    assert.ok(command.maxTimeMS > 0 && command.maxTimeMS <= 5000);
                }
            }
            return result.body;
        };
        const node = (name, cascadeRole) => ({ _id: new ObjectId(), name, type: 'xray', active: true, cascadeRole, ip: marker,
            ssh: { password: marker }, xray: { agentToken: marker } });
        const link = (name, from, to) => ({ _id: new ObjectId(), name, portalNode: from._id, bridgeNode: to._id, active: true,
            rebuildApplied: null, tunnelUuid: marker + name, kcpPassword: marker });
        return { use, db, node, link };
    }

    await t.test('classic unlinked card is panel-only; assignments count rows, not repeated memberships', async st => {
        const { use, db, node } = await fixture(st, { C3_REBUILD_ENABLED: 'false' });
        const card = node('Plain card', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const assignments = [{ nodes: [card._id, card._id], username: marker }, { nodes: [card._id], password: marker }, { nodes: [new ObjectId()] }];
        await db.collection('hyusers').insertMany(assignments);
        const result = await use('node', card._id);
        assert.deepEqual(result.target, { kind: 'node', id: `${card._id}`, label: 'Plain card', presence: 'present' });
        assert.equal(result.coverage, 'complete');
        assert.deepEqual(result.hosts, [{ id: `${card._id}`, label: 'Plain card', role: 'bridge', disposition: 'panel-only' }]);
        assert.deepEqual(result.clientImpact, { kind: 'assignments', assigned: 2 });
        assert.deepEqual(result.actions, { ...blocked, standard: true });
        assert.deepEqual(result.dependencies, []);
        assert.deepEqual(await db.collection('hynodes').findOne({ _id: card._id }), card);
        assert.deepEqual(await db.collection('hyusers').find().sort({ _id: 1 }).toArray(), assignments);
        const absentId = new ObjectId();
        const absent = await use('node', absentId);
        assert.deepEqual(absent.target, { kind: 'node', id: `${absentId}`, label: `${absentId}`, presence: 'absent' });
        assert.deepEqual(absent.actions, blocked);
    });

    const rebuild = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_REMOVE_UNREACHABLE: '1' };
    await t.test('a relay grant is still a deletion dependency while stock revoke waits before the writer lock', async st => {
        const db = writer.db(`delete_precheck_${randomUUID().replaceAll('-', '')}`);
        const nodeId = new ObjectId();
        const grants = db.collection('c3_rebuild_l2tp_relay_grants');
        const mongoose = require('mongoose');
        await db.collection('admins').insertOne({
            _id: new ObjectId('000000000000000000000001'), username: 'fixture', authVersion: 1,
        });
        await mongoose.connect(uri, { dbName: db.databaseName, serverSelectionTimeoutMS: 1500, autoIndex: false, autoCreate: false });
        st.after(() => mongoose.disconnect());
        await db.collection('hynodes').insertOne({ _id: nodeId, name: 'Relay awaiting revoke', type: 'xray', active: true, cascadeRole: 'relay' });
        await grants.insertOne({ nodeId: String(nodeId) });
        const env = { ...rebuild, C3_REBUILD_L2TP_INSTALL_ENABLED: 'true' };
        const entered = withResolversForTest(), release = withResolversForTest();
        const { createRebuildRelayAdmission } = require('../../services/rebuildRelayAdmission');
        const service = createRebuildRelayAdmission({ db, env, probe: {}, store: {
            async snapshot({ nodeIds }) {
                assert.deepEqual(nodeIds, [String(nodeId)]);
                entered.resolve();
                await release.promise;
                throw Error('fixture stops revoke before any host access or write');
            },
            audit: async () => {},
            mutate: () => assert.fail('paused fixture must not revoke'),
        }, loadNode: () => assert.fail('paused fixture must not access a host') });
        const { get, path, cookie, csrf } = await wire(st, () => db, env, undefined, app => {
            const router = require('express').Router();
            const pass = (_req, _res, next) => next();
            require('../panel/rebuildRelayAdmission').mountAdmission(router, () => service, {
                requireSessionId: (req, _res, next) => { assert.ok(req.sessionID); next(); },
                checkCsrf: require('../panel/csrf').requirePanelCsrf,
                requireCompletedOnboarding: () => pass,
            }, pass);
            app.use('/panel', router);
        });
        const pending = send(path, `/panel/rebuild/relays/${nodeId}/l2tp/admission/revoke`, {
            cookie, 'x-csrf-token': csrf, 'content-type': 'application/json', 'content-length': '2',
        }, 'POST', '{}');
        try {
            await Promise.race([entered.promise, pending.then(() => assert.fail('revoke never reached its prior read'))]);
            assert.equal(await db.collection('c3_rebuild_locks').findOne({}), null);
            const result = await get('node', nodeId);
            assert.equal(result.status, 200);
            assert.equal(result.body.coverage, 'complete');
            assert.equal(result.body.actions.standard, false);
            assert.ok(result.body.blockers.includes('bare-delete-dependencies'));
            assert.ok(!result.body.blockers.includes('operation-running'));
            assert.deepEqual(result.body.dependencies.find(row => row.kind === 'relay-grant'),
                { kind: 'relay-grant', id: String(nodeId), label: 'Relay awaiting revoke' });
        } finally {
            release.resolve();
            assert.equal((await pending).status, 503);
        }
        assert.ok(await grants.findOne({ nodeId: String(nodeId) }));
    });
    await t.test('frozen Classic keeps its existing single-link confirmation without gaining Rebuild actions', async st => {
        const { use, db, node, link } = await fixture(st, { C3_REBUILD_ENABLED: 'false' });
        const portal = node('Classic entry', 'portal'), bridge = node('Classic exit', 'bridge');
        const edge = link('Classic link', portal, bridge);
        await db.collection('hynodes').insertMany([portal, bridge]);
        await db.collection('cascadelinks').insertOne(edge);
        const result = await use('link', edge._id);
        assert.equal(result.coverage, 'complete');
        assert.deepEqual(result.actions, { ...blocked, standard: true });
        assert.ok(result.hosts.every(row => row.disposition === 'not-verified'));
    });
    await t.test('persisted inventory shows inactive edges and blockers without offering an inactive stock step', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), relay = node('Relay', 'relay'), bridge = node('Exit', 'bridge');
        const head = link('Head', portal, relay), tail = { ...link('Tail', relay, bridge), active: false };
        await db.collection('hynodes').insertMany([portal, relay, bridge]);
        await db.collection('cascadelinks').insertMany([tail, head]);
        const group = { _id: new ObjectId(), name: 'Group', active: false, paths: [{ pathKey: 'old', linkIds: [tail._id] }] };
        await db.collection('cascaderoutegroups').insertOne(group);
        const operation = { _id: new ObjectId(), status: 'queued', resourceNodeIds: [bridge._id], error: marker };
        await db.collection('topologyoperations').insertOne(operation);
        const card = await use('node', bridge._id);
        assert.equal(card.coverage, 'complete');
        assert.deepEqual(card.links.map(row => row.id).sort(), [`${head._id}`, `${tail._id}`].sort());
        assert.deepEqual(card.chain, { state: 'ambiguous', steps: [] });
        for (const [kind, id, label] of [['incident-link', tail._id, 'Tail'], ['route-group', group._id, 'Group'],
            ['topology-operation', operation._id, `${operation._id}`]]) {
            assert.deepEqual(card.dependencies.find(row => row.kind === kind && row.id === `${id}`), { kind, id: `${id}`, label });
        }
        assert.deepEqual(card.actions, blocked);
        assert.ok(card.hosts.every(row => row.disposition === 'not-verified'));
        const edge = await use('link', tail._id);
        assert.equal(edge.coverage, 'complete');
        assert.deepEqual(edge.actions, blocked);
        assert.equal(edge.clientImpact.kind, 'unknown');
        assert.ok(edge.hosts.length >= 2 && edge.hosts.every(row => row.disposition === 'not-verified'));

        const fork = node('Alternate', 'bridge');
        await db.collection('hynodes').insertOne(fork);
        await db.collection('cascadelinks').insertOne(link('Fork', relay, fork));
        const branched = await use('node', bridge._id);
        assert.deepEqual(branched.chain, { state: 'ambiguous', steps: [] });
        assert.equal(branched.actions.chain, false);
    });

    await t.test('link census includes downstream non-endpoint operation and lock, not disconnected work', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), relay = node('Near relay', 'relay'),
            farRelay = node('Far relay', 'relay'), bridge = node('Far exit', 'bridge'), foreign = node('Other', 'bridge');
        const head = link('Head', portal, relay), middle = link('Middle', relay, farRelay), tail = link('Tail', farRelay, bridge);
        await db.collection('hynodes').insertMany([portal, relay, farRelay, bridge, foreign]);
        await db.collection('cascadelinks').insertMany([head, middle, tail]);
        const clean = await use('link', head._id);
        assert.deepEqual(clean.actions, { ...blocked, standard: true, unreachable: true, chain: true });
        assert.deepEqual(clean.chain, { state: 'ordered', steps: [`${tail._id}`, `${middle._id}`, `${head._id}`] });
        const operation = { _id: new ObjectId(), status: 'queued', resourceNodeIds: [bridge._id] };
        const lock = { _id: new ObjectId(), node: farRelay._id };
        const foreignLock = { _id: new ObjectId(), node: foreign._id };
        await db.collection('topologyoperations').insertOne(operation);
        await db.collection('nodeoperationlocks').insertMany([lock, foreignLock]);
        const result = await use('link', head._id);
        assert.equal(result.coverage, 'complete');
        assert.deepEqual(result.hosts.map(row => row.id).sort(), [portal, relay, farRelay, bridge].map(row => `${row._id}`).sort());
        assert.deepEqual(result.actions, blocked);
        assert.deepEqual(result.chain, { state: 'ambiguous', steps: [] });
        assert.ok(result.dependencies.some(row => row.kind === 'topology-operation' && row.id === `${operation._id}`));
        assert.ok(result.dependencies.some(row => row.kind === 'node-operation-lock' && row.id === `${lock._id}`));
        assert.ok(!result.dependencies.some(row => row.id === `${foreignLock._id}`));
    });

    async function stockPlan(st, db) {
        const mongoose = require('mongoose');
        const conn = mongoose.createConnection(uri, { dbName: db.databaseName, autoCreate: false, autoIndex: false,
            serverSelectionTimeoutMS: 1500 });
        st.after(() => conn.close());
        await conn.asPromise();
        const Node = conn.model('HyNode', require('../../models/hyNodeModel').schema, 'hynodes');
        const Link = conn.model('CascadeLink', require('../../models/cascadeLinkModel').schema, 'cascadelinks');
        const { planRemoval } = require('../../services/rebuildRemovalPlan');
        return row => planRemoval({ Node, Link, removedIds: [String(row._id)] });
    }

    await t.test('the first chain step cannot be a link that stock removal refuses for a configured portal exit', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Portal with configured exit', 'portal');
        const relay = node('Relay', 'relay');
        const bridge = node('Configured exit', 'bridge');
        const head = { ...link('Portal to relay', portal, relay), rebuildExit: { nodeId: bridge._id, relayGeo: false } };
        const tail = link('Relay to configured exit', relay, bridge);
        await db.collection('hynodes').insertMany([portal, relay, bridge]);
        await db.collection('cascadelinks').insertMany([head, tail]);

        const plan = await stockPlan(st, db);
        await assert.rejects(plan(tail), { code: 'REBUILD_EXIT_IN_USE' });
        assert.equal((await plan(head)).rows.length, 1);
        const selected = await use('link', head._id);
        assert.equal(selected.coverage, 'complete');
        assert.ok(selected.dependencies.some(row => row.kind === 'portal-desired-exit' && row.id === String(head._id)));
        st.diagnostic(JSON.stringify({ target: selected.target.label, first: selected.links.find(row => row.id === selected.chain.steps[0])?.label,
            actions: selected.actions, stockFirstStep: 'REBUILD_EXIT_IN_USE' }));
        assert.ok(!selected.actions.chain || selected.chain.steps[0] !== String(tail._id),
            'advisory offered an ordinary Preview for a different link that stock removal demonstrably refuses');
        assert.equal(selected.actions.chain, true);
        assert.deepEqual(selected.chain.steps, [String(head._id)]);
        assert.deepEqual(selected.exitRefusals, [{ linkId: String(tail._id), portalNames: [portal.name] }]);
        const exit = await use('link', tail._id);
        assert.equal(exit.actions.standard, false);
        assert.deepEqual(exit.chain.steps, [String(head._id)]);
        assert.deepEqual(exit.exitRefusals, selected.exitRefusals);
    });

    for (const scenario of ['no selected exit', 'two portals sharing a relay', 'redundant path to the exit',
        'portal extra inbound', 'active reserve', 'applied-only exit', 'all chain candidates refused',
        'draft exit pin on a portal outside the component']) {
        await t.test(`first removal checked against stock planner: ${scenario}`, async st => {
            const { use, db, node, link } = await fixture(st, rebuild);
            const portal = node('Portal with selection', 'portal'), other = node('Another portal', 'portal');
            const relay = node('Common relay', 'relay'), alternate = node('Alternate relay', 'relay'), bridge = node('Exit', 'bridge');
            const head = link('Portal to relay', portal, relay), tail = link('Relay to exit', relay, bridge);
            const links = [head, tail], rows = [portal, relay, bridge];
            const selector = { nodeId: bridge._id, relayGeo: false };
            let selected = head, first = tail, standard = true, expectedOrder = [tail, head];
            const refused = [];
            switch (scenario) {
                case 'two portals sharing a relay': {
                    head.rebuildExit = selector;
                    rows.push(other);
                    const otherHead = link('Second ingress', other, relay);
                    links.push(otherHead);
                    selected = otherHead; first = otherHead; expectedOrder = [];
                    refused.push(tail);
                    break;
                }
                case 'redundant path to the exit':
                    head.rebuildExit = selector;
                    rows.push(alternate);
                    links.push(link('Alternative approach', relay, alternate), link('Alternative exit', alternate, bridge));
                    selected = tail; expectedOrder = [];
                    break;
                case 'portal extra inbound':
                    portal.xray.extraInbounds = [{ inboundTag: 'extra', exitLinkId: head._id }];
                    standard = false;
                    refused.push(head);
                    break;
                case 'active reserve':
                    rows.push(alternate);
                    head.rebuildRelayReserve = { nodeId: alternate._id, inboundLinkId: head._id, outboundLinkId: tail._id };
                    first = undefined; standard = false; expectedOrder = [];
                    refused.push(head, tail);
                    break;
                case 'applied-only exit':
                    head.rebuildAppliedExit = selector;
                    for (const row of links) row.rebuildApplied = { mode: 'reverse', protocol: 'vless', listener: row.portalNode,
                        port: 20443, uuid: String(row._id) };
                    first = head; expectedOrder = [head];
                    refused.push(tail);
                    break;
                case 'all chain candidates refused':
                    head.rebuildExit = selector;
                    portal.xray.extraInbounds = [{ inboundTag: 'extra', exitLinkId: head._id }];
                    first = undefined; standard = false; expectedOrder = [];
                    refused.push(head, tail);
                    break;
                case 'draft exit pin on a portal outside the component': {
                    const { PIN_FIELD } = require('../../services/rebuildExtraInboundExitStore');
                    other[PIN_FIELD] = [`draft:${tail._id}`];
                    rows.push(other);
                    first = head; expectedOrder = [head];
                    refused.push(tail);
                    break;
                }
            }
            await db.collection('hynodes').insertMany(rows);
            await db.collection('cascadelinks').insertMany(links);
            const plan = await stockPlan(st, db);
            for (const row of refused) await assert.rejects(plan(row), { code: 'REBUILD_EXIT_IN_USE' });
            const result = await use('link', selected._id);
            assert.equal(result.coverage, 'complete');
            assert.deepEqual(result.chain.steps, expectedOrder.map(row => String(row._id)));
            assert.equal(result.actions.standard, standard);
            assert.equal(result.actions.chain, expectedOrder.length > 0);
            if (first) {
                const proposedId = result.actions.chain ? result.chain.steps[0] : result.actions.standard ? String(selected._id) : null;
                assert.equal(proposedId, String(first._id));
                assert.equal(String((await plan(first)).rows[0]._id), proposedId);
                if (result.actions.standard && first !== selected) assert.equal(String((await plan(selected)).rows[0]._id), String(selected._id));
            } else {
                assert.deepEqual(result.actions, blocked);
                assert.ok(result.blockers.includes('exit-in-use'));
            }
            for (const row of refused) {
                const denied = await use('link', row._id);
                assert.equal(denied.actions.standard, false);
                assert.ok(denied.blockers.includes('exit-in-use'));
                const info = denied.exitRefusals.find(info => info.linkId === String(row._id));
                const owner = scenario === 'draft exit pin on a portal outside the component' ? other : portal;
                assert.deepEqual(info?.portalNames, scenario === 'active reserve' ? [] : [owner.name]);
            }
        });
    }

    await t.test('a changed link found by the stock planner asks for a fresh check', async st => {
        let changed = false;
        const { use, db, node, link } = await fixture(st, rebuild, native => ({ collection(name) {
            const collection = native.collection(name);
            if (name !== 'cascadelinks') return collection;
            return { find(filter, options) {
                if (!options.raw || !options.projection?.rebuildRelayReserveFor || !filter.$or || changed) {
                    return collection.find(filter, options);
                }
                return { async *[Symbol.asyncIterator]() {
                    const update = await db.collection(name).updateOne({ _id: edge._id }, { $set: { source: bridge._id } });
                    assert.equal(update.modifiedCount, 1);
                    changed = true;
                    yield* collection.find(filter, options);
                } };
            } };
        } }));
        const portal = node('Portal', 'portal'), bridge = node('Exit', 'bridge');
        const edge = link('Connection', portal, bridge);
        await db.collection('hynodes').insertMany([portal, bridge]);
        await db.collection('cascadelinks').insertOne(edge);
        const result = await use('link', edge._id);
        assert.equal(changed, true);
        const plan = await stockPlan(st, db);
        await assert.rejects(plan(edge), { code: 'REBUILD_LINK_CHANGED' });
        assert.equal(result.coverage, 'partial');
        assert.deepEqual(result.actions, blocked);
        assert.ok(result.blockers.includes('inventory-changed'));
        assert.ok(!result.blockers.includes('inventory-incomplete'));
    });

    for (const mode of ['read error', 'unrecognized code', 'result after the common deadline']) {
        await t.test(`the candidate check fails closed on ${mode}`, async st => {
            let hits = 0;
            const { use, db, node, link } = await fixture(st, rebuild, native => ({ collection(name) {
                const collection = native.collection(name);
                if (name !== 'cascadelinks') return collection;
                return { find(filter, options) {
                    if (!options.raw || !options.projection?.rebuildRelayReserveFor || !filter.$or) return collection.find(filter, options);
                    hits++;
                    if (mode === 'read error') throw new Error(marker);
                    if (mode === 'unrecognized code') throw Object.assign(new Error(marker), { code: 'UNKNOWN_FIXTURE_REFUSAL' });
                    const cursor = collection.find(filter, options);
                    return { async *[Symbol.asyncIterator]() {
                        const rows = await cursor.toArray();
                        await require('node:timers/promises').setTimeout(4550);
                        yield* rows;
                    } };
                } };
            } }));
            const portal = node('Portal', 'portal'), bridge = node('Exit', 'bridge');
            const edge = link('Connection', portal, bridge);
            await db.collection('hynodes').insertMany([portal, bridge]);
            await db.collection('cascadelinks').insertOne(edge);
            const result = await use('link', edge._id);
            assert.equal(hits, 1);
            assert.equal(result.coverage, 'partial');
            assert.deepEqual(result.actions, blocked);
            assert.ok(result.blockers.includes('inventory-incomplete'));
            assert.ok(!result.blockers.includes('exit-in-use'));
        });
    }

    await t.test('late route read error preserves the known link blocker but marks the mounted inventory partial', async st => {
        let hits = 0;
        const { use, db, node, link } = await fixture(st, rebuild, native => ({ collection(name) {
            const collection = native.collection(name);
            if (name !== 'hynodes') return collection;
            return { find(filter, options) {
                if (options.projection?.active === 1 && options.projection.cascadeRole === 1) {
                    hits++;
                    throw new Error(marker);
                }
                return collection.find(filter, options);
            } };
        } }));
        const upper = node('Upper relay', 'relay'), lower = node('Lower relay', 'relay'), bridge = node('Exit', 'bridge');
        const applied = row => ({ ...row, priority: 100, status: 'offline', mode: 'reverse',
            rebuildApplied: { mode: 'reverse', protocol: 'vless', listener: row.portalNode, port: 20443, uuid: String(row._id) } });
        const head = applied(link('Entry link', upper, lower)), tail = applied(link('Exit link', lower, bridge));
        await db.collection('hynodes').insertMany([upper, lower, bridge]);
        await db.collection('cascadelinks').insertMany([head, tail]);
        await db.collection('relayl2tpstates').insertOne({ _id: new ObjectId(), node: upper._id,
            status: 'installing', desiredState: 'installed', routingMode: 'follow-relay', routingVersion: 1 });
        const result = await use('link', tail._id);
        assert.equal(hits, 1);
        assert.ok(result.dependencies.some(row => row.kind === 'dependent-link' && row.id === String(head._id)));
        assert.equal(result.coverage, 'partial');
        assert.deepEqual(result.actions, blocked);
        assert.ok(result.blockers.includes('inventory-incomplete'));
    });

    await t.test('node advisory keeps the full displayed path but offers only a proven incident tail', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), relay = node('First relay', 'relay'),
            other = node('Other relay', 'relay'), bridge = node('Exit', 'bridge');
        const head = link('Head', portal, relay), middle = link('Middle', relay, other), tail = link('Tail', other, bridge);
        await db.collection('hynodes').insertMany([portal, relay, other, bridge]);
        await db.collection('cascadelinks').insertMany([head, middle, tail]);
        const exit = await use('node', bridge._id);
        assert.equal(exit.coverage, 'complete');
        assert.deepEqual(exit.links.map(row => row.id).sort(), [head, middle, tail].map(row => `${row._id}`).sort());
        assert.deepEqual(exit.chain, { state: 'ordered', steps: [`${tail._id}`] });
        assert.deepEqual(exit.actions, { ...blocked, chain: true });
        assert.ok(exit.hosts.every(row => row.disposition === 'not-verified'));
        const ingress = await use('node', portal._id);
        assert.deepEqual(ingress.links, exit.links);
        assert.deepEqual(ingress.chain, { state: 'ambiguous', steps: [] });
        assert.deepEqual(ingress.actions, blocked);
    });

    await t.test('legacy tombstone and durable lifecycle block all new actions, even from another link or the relay card', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), relay = node('Relay', 'relay'), bridge = node('Exit', 'bridge');
        const head = link('Head', portal, relay), tail = link('Tail', relay, bridge);
        await db.collection('hynodes').insertMany([portal, relay, bridge]);
        await db.collection('cascadelinks').insertMany([head, tail]);
        for (const pending of [{ rebuildDelete: true }, { lifecycle: { state: 'deleting', deleteJobId: new ObjectId(), desiredVersion: 'a'.repeat(64) } },
            { lifecycle: { state: 'unrecognized' } }]) {
            await db.collection('cascadelinks').replaceOne({ _id: tail._id }, { ...tail, ...pending });
            for (const [kind, id] of [['link', tail._id], ['link', head._id], ['node', relay._id]]) {
                const result = await use(kind, id);
                assert.equal(result.coverage, 'complete');
                assert.deepEqual(result.actions, blocked);
                assert.deepEqual(result.chain, { state: 'ambiguous', steps: [] });
                assert.ok(result.blockers.includes('link-removal-pending'));
                assert.ok(result.dependencies.some(row => row.kind === 'link-removal-pending' && row.id === `${tail._id}`));
                assert.ok(result.hosts.every(row => row.disposition === 'not-verified'));
            }
        }
    });

    await t.test('bare-delete dependencies on a relay do not suppress the ordinary Retire Preview', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const relay = node('Relay', 'relay'), bridge = node('Exit', 'bridge');
        const edge = link('Attached', relay, bridge);
        await db.collection('hynodes').insertMany([relay, bridge]);
        await db.collection('cascadelinks').insertOne(edge);
        const state = { _id: new ObjectId(), node: relay._id, status: 'installed', desiredState: 'installed', pskEncrypted: marker };
        await db.collection('relayl2tpstates').insertOne(state);
        const result = await use('node', relay._id);
        assert.equal(result.coverage, 'complete');
        assert.deepEqual(result.actions, { ...blocked, retire: true });
        assert.equal(result.clientImpact.kind, 'unknown');
        assert.ok(result.hosts.every(row => row.disposition === 'not-verified'));
        assert.ok(result.dependencies.some(row => row.kind === 'relay-state' && row.id === `${state._id}`));
        assert.ok(result.blockers.includes('bare-delete-dependencies'));
        const linkResult = await use('link', edge._id);
        assert.deepEqual(linkResult.actions, { ...blocked, standard: true, unreachable: true });
    });

    await t.test('Retire Preview is not offered over an owned account with an explicit exit', async st => {
        const { use, db, node } = await fixture(st, rebuild);
        const relay = node('Relay', 'relay'), bridge = node('Exit outside this component', 'bridge');
        await db.collection('hynodes').insertMany([relay, bridge]);
        const account = { _id: new ObjectId(), relayNode: relay._id, rebuildExit: { nodeId: bridge._id, relayGeo: false } };
        const accounts = db.collection('l2tpusers');
        await accounts.insertOne(account);
        const { assertRelayDeleteExitsClear } = require('../../services/rebuildNodeDeleteGuard');
        const check = () => assertRelayDeleteExitsClear({ collection: db.collection('relayl2tpstates') },
            { collection: accounts }, relay._id.toHexString());
        await assert.rejects(check, { code: 'REBUILD_ACCOUNT_EXIT_ASSIGNED' });
        const denied = await use('node', relay._id);
        assert.equal(denied.coverage, 'complete');
        assert.deepEqual(denied.actions, blocked);
        assert.ok(denied.blockers.includes('retire-preview-unavailable'));
        await accounts.updateOne({ _id: account._id }, { $unset: { rebuildExit: '' } });
        await check();
        assert.deepEqual((await use('node', relay._id)).actions, { ...blocked, retire: true });
    });

    await t.test('legacy applied listener creates a real incident dependency without inventing a chain', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), bridge = node('Exit', 'bridge'), oldListener = node('Previous listener', 'bridge');
        await db.collection('hynodes').insertMany([portal, bridge, oldListener]);
        const edge = { ...link('Legacy', portal, bridge), active: false,
            rebuildApplied: { listener: oldListener._id.toHexString().toUpperCase(), secret: marker } };
        await db.collection('cascadelinks').insertOne(edge);
        const result = await use('node', oldListener._id);
        assert.equal(result.coverage, 'complete');
        assert.deepEqual(result.dependencies, [{ kind: 'incident-link', id: `${edge._id}`, label: 'Legacy' }]);
        assert.deepEqual(result.actions, blocked);
        assert.deepEqual(result.chain, { state: 'ambiguous', steps: [] });
    });

    await t.test('exceeding the graph read cap fails closed rather than reporting an empty complete census', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const portal = node('Ingress', 'portal'), bridge = node('Exit', 'bridge');
        await db.collection('hynodes').insertMany([portal, bridge]);
        await db.collection('cascadelinks').insertMany(Array.from({ length: 513 }, (_, i) => link(`Edge ${i}`, portal, bridge)));
        const result = await use('node', bridge._id);
        assert.equal(result.target.presence, 'present');
        assert.equal(result.coverage, 'partial');
        assert.deepEqual(result.actions, blocked);
        assert.ok(result.dependencies.length <= 64 && result.links.length <= 64);
    });

    await t.test('an unproved otherwise plain node is not panel-only and has no handoffs', async st => {
        const { use, db, node } = await fixture(st, rebuild, native => ({ collection(name) {
            if (name === 'topologyoperations') throw new Error(marker);
            return native.collection(name);
        } }));
        const card = node('Exit', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const result = await use('node', card._id);
        assert.equal(result.target.presence, 'present');
        assert.equal(result.coverage, 'partial');
        assert.deepEqual(result.actions, blocked);
        assert.equal(result.hosts[0].disposition, 'not-verified');
        assert.ok(result.blockers.includes('inventory-incomplete'));
    });

    await t.test('unknown removal follows both sides of a split without blocking a disconnected card', async st => {
        const { use, db, node, link } = await fixture(st, rebuild);
        const left = node('Left', 'portal'), right = node('Right', 'bridge'), unrelated = node('Unrelated', 'bridge');
        const removed = link('Separator', left, right);
        await db.collection('hynodes').insertMany([left, right, unrelated]);
        await db.collection('cascadelinks').insertOne(removed);
        const registry = require('../../services/rebuildInFlight');
        const operation = '11111111-1111-4111-8111-111111111111';
        const owner = { sessionID: 'synthetic-owner', session: { authenticated: true, adminUsername: 'synthetic-admin' } };
        const flight = registry.begin('apply');
        flight.identify(owner, operation, 'apply');
        // Project only the IDs captured by the stock writer before persistence.
        await registry.observing(flight, async () => {
            await Promise.resolve();
            registry.noteNodes([String(left._id), String(right._id)]);
            await db.collection('cascadelinks').deleteOne({ _id: removed._id });
        });
        flight.finish(true);
        try {
            const unaffected = await use('node', unrelated._id);
            assert.deepEqual(unaffected.actions, { ...blocked, standard: true });
            assert.ok(!unaffected.blockers.includes('operation-unknown'));
            for (const card of [left, right]) {
                const result = await use('node', card._id);
                assert.deepEqual(result.actions, blocked);
                assert.ok(result.blockers.includes('operation-unknown'));
            }
        } finally { registry.confirmed('apply', operation, owner); }
    });

    await t.test('a vanished anchor without a captured group falls back to a global advisory', async st => {
        const { use, db, node } = await fixture(st, rebuild);
        const card = node('Standalone', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const registry = require('../../services/rebuildInFlight');
        const operation = '22222222-2222-4222-8222-222222222222';
        const owner = { sessionID: 'synthetic-owner', session: { authenticated: true, adminUsername: 'synthetic-admin' } };
        const flight = registry.begin('apply');
        flight.identify(owner, operation, 'apply');
        flight.selectLink('333333333333333333333333');
        flight.finish(true);
        try {
            const result = await use('node', card._id);
            assert.deepEqual(result.actions, blocked);
            assert.ok(result.blockers.includes('operation-unknown'));
        } finally { registry.confirmed('apply', operation, owner); }
        assert.equal((await use('node', card._id)).actions.standard, true);
    });

    await t.test('native health-only publication leaves precheck available without hiding any other lock', async st => {
        let betweenReads;
        const { use, db, node } = await fixture(st, rebuild, native => ({ collection(name) {
            const collection = native.collection(name);
            if (name !== 'c3_rebuild_locks' || !betweenReads) return collection;
            return { async findOne(...args) {
                const row = await collection.findOne(...args);
                const work = betweenReads;
                betweenReads = undefined;
                await work?.();
                return row;
            } };
        } }));
        const card = node('Exit', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const collection = db.collection('c3_rebuild_locks');
        const locks = require('../../services/rebuildLocks').makeLocks(collection);
        const ready = withResolversForTest(), release = withResolversForTest();
        const running = locks.runLinkHealth(async verify => {
            await verify();
            ready.resolve();
            await release.promise;
        });
        try {
            await Promise.race([ready.promise, running]);
            assert.equal((await collection.findOne({ _id: 'apply' })).healthOnly, true);
            const result = await use('node', card._id);
            assert.equal(result.coverage, 'complete');
            assert.deepEqual(result.actions, { ...blocked, standard: true });
            assert.deepEqual(result.blockers, []);
        } finally { release.resolve(); await running; }
        betweenReads = () => locks.runLinkHealth(verify => verify());
        const crossed = await use('node', card._id);
        assert.deepEqual(crossed.actions, { ...blocked, standard: true }, 'health does not move the inventory generation');
        for (const mode of [{}, { healthOnly: false }, { healthOnly: 'true' }, { healthOnly: [true] }, { restore: true }]) {
            await collection.insertOne({ _id: 'apply', token: marker, allowStaleUnlock: false, ...mode });
            const result = await use('node', card._id);
            assert.deepEqual(result.actions, blocked);
            assert.ok(result.blockers.includes('operation-running'));
            await collection.deleteOne({ _id: 'apply' });
        }
    });

    await t.test('a non-pristine relay-state residue blocks panel-only on an otherwise unlinked Rebuild node', async st => {
        const { use, db, node } = await fixture(st, rebuild);
        const card = node('Exit', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const clean = await use('node', card._id);
        assert.deepEqual(clean.actions, { ...blocked, standard: true });
        assert.equal(clean.hosts[0].disposition, 'panel-only');
        const state = { _id: new ObjectId(), node: card._id, status: 'not_installed', desiredState: 'absent', pskEncrypted: marker };
        await db.collection('relayl2tpstates').insertOne(state);
        const result = await use('node', card._id);
        assert.deepEqual(result.actions, blocked);
        assert.equal(result.hosts[0].disposition, 'not-verified');
        assert.ok(result.dependencies.some(row => row.kind === 'relay-state' && row.id === `${state._id}`));
    });

    await t.test('a stock-pristine relay state does not hide ordinary node deletion', async st => {
        const { use, db, node } = await fixture(st, rebuild);
        const card = node('Exit', 'bridge');
        await db.collection('hynodes').insertOne(card);
        const state = { _id: new ObjectId(), node: card._id, status: 'not_installed', desiredState: 'absent',
            routingMode: 'route-group', secretRevision: 0, pskEncrypted: '', rebuildAppliedAccountMap: [] };
        await db.collection('relayl2tpstates').insertOne(state);
        assert.equal(require('../../services/rebuildRelayBackendStore').isPristine(state), true);
        for (let i = 0; i < 2; i++) {
            const result = await use('node', card._id);
            assert.equal(result.coverage, 'complete');
            assert.deepEqual(result.actions, { ...blocked, standard: true });
            assert.deepEqual(result.dependencies, []);
            assert.equal(result.hosts[0].disposition, 'panel-only');
        }
    });
});

test('1.3 mounted Mongo precheck and stock removal Preview across a linear cascade', { skip: !parent, timeout: 40_000 }, async t => {
    assert.match(parent, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parent);
    const ip = (...args) => JSON.parse(execFileSync('/usr/sbin/ip', ['-j', ...args], { timeout: 1000 }));
    const interfaces = ip('link', 'show');
    assert.deepEqual(interfaces.map(link => link.ifname), ['lo']);
    assert.ok(interfaces[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);

    const mongoose = require('mongoose');
    const { MongoClient, ObjectId } = mongoose.mongo;
    const dbName = `delete_precheck_pair_${randomUUID().replaceAll('-', '')}`;
    const uri = `mongodb://${endpoint}/${dbName}?replicaSet=${replica}`;
    const options = { serverSelectionTimeoutMS: 1500, timeoutMS: 5000 };
    const fixture = new MongoClient(uri, options);
    t.after(() => fixture.close());
    const hello = await fixture.db('admin').command({ hello: 1 });
    assert.deepEqual([hello.isWritablePrimary, hello.setName, hello.hosts], [true, replica, [endpoint]]);
    assert.equal((await fixture.db('admin').command({ buildInfo: 1 })).version, '7.0.24');
    const db = fixture.db(dbName);
    assert.deepEqual(await db.listCollections().toArray(), []);
    await mongoose.connect(uri, { ...options, autoCreate: false, autoIndex: false, monitorCommands: true });
    t.after(() => mongoose.disconnect());

    const { appliedLink } = require('../../services/rebuildAppliedLink');
    const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
    const cards = ['portal', 'relay', 'relay', 'bridge'].map((cascadeRole, i) => ({
        _id: new ObjectId(`a0000000000000000000000${i + 1}`), name: `Window node ${i + 1}`, cascadeRole,
        active: true, type: 'xray', ip: `192.0.2.${i + 1}`, port: 12000 + i,
        xray: { inboundTag: `window-${i + 1}`, apiPort: 13000 + i, transport: 'tcp', security: 'none' },
    }));
    // Neither BSON ID order nor wire listener placement is the teardown order.
    const edges = [3, 1, 2].map((n, i) => {
        const edge = { _id: new ObjectId(`b0000000000000000000000${n}`), name: ['Head', 'Middle', 'Tail'][i],
            portalNode: cards[i]._id, bridgeNode: cards[i + 1]._id, mode: i === 1 ? 'forward' : 'reverse',
            active: true, status: 'deployed', priority: 100, tunnelPort: 15000 + i, tunnelProtocol: 'vless',
            tunnelTransport: 'tcp', tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelUuid: randomUUID() };
        return { ...edge, rebuildApplied: appliedLink(edge) };
    });
    const [head, middle, tail] = edges.map(row => String(row._id));
    const nodes = db.collection('hynodes'), links = db.collection('cascadelinks');
    const write = { writeConcern: { w: 'majority' } }, read = { readConcern: { level: 'majority' }, readPreference: 'primary' };
    await nodes.insertMany(cards, write);
    await links.insertMany([edges[2], edges[0], edges[1]], write);

    const transportCalls = [], effects = [], commands = [];
    const attemptedEffect = action => { effects.push(action); assert.fail(`unexpected host effect: ${action}`); };
    const profiles = new Map();
    const env = { ...process.env, C3_REBUILD_ENABLED: 'true' };
    const { createRebuildService } = require('../../services/rebuildService');
    const service = createRebuildService({ env, async connect(node) {
        const id = String(node._id);
        transportCalls.push([id, 'open']);
        return {
            async requireSupportedCore() { return '26.1.23'; },
            async read(profile) {
                transportCalls.push([id, profile]);
                assert.ok(profiles.has(`${id}:${profile}`));
                return structuredClone(profiles.get(`${id}:${profile}`));
            },
            async checkActivation(options) { assert.deepEqual(options, { readOnly: true, reattestRuntime: false }); },
            async close() { transportCalls.push([id, 'close']); },
            stagePair: () => attemptedEffect('stagePair'), putPair: () => attemptedEffect('putPair'),
            prepareActivation: () => attemptedEffect('prepareActivation'),
        };
    }, connectBoundRelay: () => attemptedEffect('connectBoundRelay') });
    require('../../services/sshPoolService').cleanupTimer.unref();
    const { get, path, cookie, csrf } = await wire(t, () => mongoose.connection.db, env,
        require('../panel/helpers').checkIpWhitelist, app => {
            const index = require('node:fs').readFileSync(join(__dirname, '../../../index.js'), 'utf8');
            const start = index.indexOf('app.use((req, res, next) => {', index.indexOf('// Sanitize error details from 500 responses'));
            const end = index.indexOf("app.set('view engine'", start);
            assert.ok(start > 0 && end > start);
            new Function('app', index.slice(start, end))(app);
            app.use('/api/cascade', require('../../middleware/auth'), require('../cascadeRebuild').routerForRebuild({ service, env }));
        });
    mongoose.connection.getClient().on('commandStarted', ({ databaseName, commandName, command }) => {
        commands.push({ databaseName, commandName, collection: command[commandName] });
    });
    const reads = ['find', 'aggregate', 'getMore', 'killCursors'];
    async function getReadOnly(kind, id) {
        const start = commands.length;
        const reply = await get(kind, id);
        const observed = commands.slice(start);
        assert.ok(observed.some(row => row.commandName === 'find'));
        assert.ok(observed.every(row => row.databaseName === dbName && reads.includes(row.commandName)));
        return reply;
    }
    const roster = rows => rows.map(row => ({ id: String(row._id), source: String(row.portalNode), target: String(row.bridgeNode), label: row.name }))
        .sort((a, b) => a.id.localeCompare(b.id));
    const triples = rows => rows.map(({ id, source, target }) => ({ id, source, target }));
    async function precheck(kind, id, expectedLinks, steps, state, incident) {
        const reply = await getReadOnly(kind, id);
        const { coverage, target, hosts, links, actions, chain, dependencies } = reply.body;
        const incidentIds = dependencies?.filter(row => row.kind === 'incident-link').map(row => row.id);
        t.diagnostic(JSON.stringify({ route: 'precheck', status: reply.status, coverage, target, hosts: hosts?.map(row => row.id), links, chain, incidentIds, actions }));
        assert.equal(reply.status, 200);
        assert.equal(reply.headers['cache-control'], 'no-store');
        assert.equal(coverage, 'complete');
        assert.deepEqual([target.kind, target.id, target.presence], [kind, id, 'present']);
        assert.deepEqual(links, roster(expectedLinks));
        assert.deepEqual(chain, { state, steps });
        assert.equal(actions.chain, steps.length > 0);
        if (incident) assert.deepEqual(incidentIds, [...incident].sort());
        return reply.body;
    }

    const stepsBySuffix = [[tail, middle, head], [middle, head], []];
    const nodeSteps = [[tail, middle], [middle], []];
    const nodeId = String(cards[2]._id);
    for (const [i, steps] of stepsBySuffix.entries()) {
        const current = edges.slice(0, edges.length - i);
        const survivingCards = cards.slice(0, current.length + 1);
        const incident = current.filter(edge => String(edge.portalNode) === nodeId || String(edge.bridgeNode) === nodeId);
        const state = steps.length ? 'ordered' : 'none';
        const linkId = steps[0] ?? head;
        const advisory = await precheck('link', head, current, steps, state);
        if (linkId !== head) assert.equal((await precheck('link', linkId, current, steps, state)).actions.standard, true);
        const node = await precheck('node', nodeId, incident.length ? current : [], nodeSteps[i],
            incident.length ? 'ordered' : 'none', incident.map(edge => String(edge._id)));
        if (!i) await precheck('node', String(cards[1]._id), current, [], 'ambiguous', [head, middle]);
        assert.equal(advisory.actions.standard, true);
        assert.deepEqual(transportCalls.splice(0), []);

        // Only model the successive installed profile observations. Do not
        // derive them from any wire DTO or invoke stock DELETE/Apply.
        profiles.clear();
        for (const { nodeId, profile, config } of composeRebuildProfiles({ nodes: survivingCards, links: current,
            panelTls: { serverName: host }, controlPlaneAddresses: [host, ...survivingCards.map(card => card.ip)] })) {
            profiles.set(`${nodeId}:${profile}`, config);
        }
        const body = JSON.stringify({ linkId, remove: true });
        const reply = await send(path, '/api/cascade/rebuild/preview', { cookie, origin: `http://${host}`, 'x-csrf-token': csrf,
            'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }, 'POST', body);
        const { allowed, removal, removalRefusal, transitRefusal, previewGraph, error } = reply.body;
        t.diagnostic(JSON.stringify({ route: 'stock-preview', linkId, status: reply.status, allowed, removal,
            removalRefusal, transitRefusal, previewGraph, error }));
        assert.deepEqual([reply.status, allowed, removal], [200, true, true]);
        assert.deepEqual([previewGraph.version, previewGraph.kind], [1, 'remove-link']);
        assert.deepEqual(previewGraph.nodes.map(({ id }) => id), survivingCards.map(card => String(card._id)));
        assert.deepEqual(previewGraph.nodes.map(({ id }) => id), advisory.hosts.map(({ id }) => id));
        assert.deepEqual(previewGraph.edges, triples(advisory.links).map(edge => ({ ...edge, state: edge.id === linkId ? 'removed' : 'retained' })));
        if (nodeSteps[i].length) {
            assert.deepEqual(triples(node.links), triples(previewGraph.edges));
            assert.equal(node.chain.steps[0], linkId);
            assert.ok(node.chain.steps.every(id => incident.some(row => String(row._id) === id)));
        }
        const calls = transportCalls.splice(0);
        for (const card of survivingCards) {
            const id = String(card._id);
            assert.deepEqual([...new Set(calls.filter(row => row[0] === id).map(row => row[1]))].sort(), ['bridge', 'close', 'main', 'open']);
        }
        assert.deepEqual([...new Set(calls.map(row => row[0]))].sort(), survivingCards.map(card => String(card._id)));
        assert.deepEqual(effects, []);
        assert.deepEqual(await db.collection('c3_rebuild_locks').find({}, read).toArray(), []);
        assert.deepEqual(await nodes.find({}, read).sort({ _id: 1 }).toArray(), cards);
        assert.deepEqual(await links.find({}, read).sort({ _id: 1 }).toArray(), [...current].sort((a, b) => String(a._id).localeCompare(String(b._id))));

        // The suffix is explicitly fixture-only, not a successful DELETE.
        assert.equal((await links.deleteOne({ _id: new ObjectId(linkId) }, write)).deletedCount, 1);
        const absent = await getReadOnly('link', linkId);
        t.diagnostic(JSON.stringify({ route: 'fixture-only absence', status: absent.status, target: absent.body.target,
            coverage: absent.body.coverage, blockers: absent.body.blockers }));
        assert.equal(absent.status, 200);
        assert.deepEqual([absent.body.target.kind, absent.body.target.id, absent.body.target.presence, absent.body.coverage],
            ['link', linkId, 'absent', 'partial']);
        assert.deepEqual(absent.body.blockers, ['target-absent']);
        assert.deepEqual(absent.body.actions, blocked);
    }
    await precheck('node', nodeId, [], [], 'none', []);
    assert.deepEqual(await links.find({}, read).toArray(), []);
    assert.deepEqual(transportCalls, []);
    const operationalWrites = commands.filter(row => !reads.includes(row.commandName));
    t.diagnostic(JSON.stringify({ route: 'effects', hostEffects: effects, mongoCommands: operationalWrites.map(({ commandName }) => commandName) }));
    assert.deepEqual(operationalWrites.filter(row => row.commandName !== 'update').map(row => row.commandName),
        ['insert', 'delete', 'insert', 'delete', 'insert', 'delete'], 'each Preview must acquire and release the stock lock');
    for (const { databaseName, collection } of operationalWrites) {
        assert.equal(databaseName, dbName);
        assert.equal(collection, 'c3_rebuild_locks');
    }
});
