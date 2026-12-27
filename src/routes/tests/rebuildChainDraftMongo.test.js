'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync, readdirSync } = require('node:fs');
const { resolve } = require('node:path');
const { runInNewContext } = require('node:vm');
const express = require('express');
const { Types } = require('mongoose');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { routerForRebuild } = require('../cascadeRebuild');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { makeLocks, REBUILD_LOCK_COLLECTION } = require('../../services/rebuildLocks');
const { appliedLink } = require('../../services/rebuildAppliedLink');

Object.assign(process.env, { PANEL_DOMAIN: 'chain-draft.fixture.invalid', ACME_EMAIL: 'test@example.invalid',
    ENCRYPTION_KEY: 'a'.repeat(32), SESSION_SECRET: 'b'.repeat(32) });

const path = '/api/cascade/rebuild/chain-drafts';
const [P, R, R2, G, G2, SPARE] = [...Array(6)].map((_, i) => (i + 1).toString(16).padStart(24, '0'));
const oid = value => new Types.ObjectId(value);
const read = { readConcern: { level: 'majority' }, readPreference: 'primary' };
const write = { writeConcern: { w: 'majority' } };
const edge = (portalNodeId, bridgeNodeId, fields) => ({ portalNodeId, bridgeNodeId, tunnelSecurity: 'none', ...fields });
const geoRouting = { enabled: true, domains: ['category-ru'], geoip: ['ru'] };
const chain = () => ({ batchId: randomUUID(), portalId: P, relayIds: [R], gatewayIds: [G], links: [edge(P, R), edge(R, G)] });
const fork = () => ({ batchId: randomUUID(), portalId: P, relayIds: [R, R2], gatewayIds: [G, G2], links: [
    edge(P, R), edge(R, R2), edge(R2, G), edge(R2, G2, { tunnelPort: 10087, geoRouting }),
] });

test('mounted chain drafts: snapshot save, owner lookup, exact cancellation and refusal paths', {
    skip: !process.env.C3_MONGOD && 'requires the private Mongo replica-set fixture', timeout: 60_000,
}, async t => {
    const mongo = fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node, RelayL2tpState: State } = mongo.models;
    const locks = makeLocks();
    const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1', PANEL_DOMAIN: process.env.PANEL_DOMAIN };
    const { createRebuildService } = require('../../services/rebuildService');
    const { MIN_KCP_XRAY_VERSION } = require('../../utils/cascadeTransport');
    const generator = require('../../services/configGenerator');
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    let ordinary;
    const noTransport = async () => assert.fail('tested save settings do not need host connections');
    const service = createRebuildService({ Link, Node, State, locks, env, sync: { _getUsersForNode: async () => [] },
        cache: {}, connect: node => ordinary ? ordinary.connect(node) : noTransport(), connectBoundRelay: noTransport });
    const execute = (...args) => ordinary ? service.execute(...args) : assert.fail('draft save/read/cancel must not invoke Apply or Preview');
    const app = express();
    app.use(express.json());
    const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
    const admin = panelAdminFixture('operator');
    const peer = panelAdminFixture('other', 'a00000000000000000000002');
    admin.mockLookup(t, peer);
    const operator = { ...admin.session };
    const csrf = issuePanelCsrfToken({ session: operator });
    app.use((req, _res, next) => {
        req.session = req.get('X-Fixture-Actor') === 'other'
            ? { ...peer.session, panelCsrfToken: csrf } : operator;
        req.sessionID = req.get('X-Fixture-Session') || 'fixture-session';
        if (req.get('X-Fixture-Key')) req.apiKey = { scopes: ['nodes:read', 'nodes:write'] };
        next();
    });
    const entry = readFileSync(resolve(__dirname, '../../../index.js'), 'utf8');
    const sanitizer = entry.split('// Sanitize error details from 500 responses in production\n')[1]?.split('\n\n')[0];
    assert.ok(sanitizer?.startsWith('app.use('));
    runInNewContext(sanitizer, { app, process: { env: { NODE_ENV: 'production' } } });
    const routedService = { ...service, execute };
    app.use('/api/cascade', routerForRebuild({ env, Link, Node, State, service: routedService,
        operationSessionSecret: 'fixture-session-secret' }));
    const listener = app.listen(0, '127.0.0.1');
    await once(listener, 'listening');
    t.after(() => listener.close());
    const base = `http://127.0.0.1:${listener.address().port}`;
    async function requestAt(resource, method, body, headers) {
        const res = await fetch(base + resource, { method,
            headers: { 'X-CSRF-Token': csrf, ...(body !== undefined && { 'Content-Type': 'application/json' }), ...headers },
            ...(body !== undefined && { body: JSON.stringify(body) }) });
        return { status: res.status, cache: res.headers.get('cache-control'),
            body: res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text() };
    }
    const send = (method, batchId, body, headers) => requestAt(path + (batchId ? `/${batchId}` : ''), method, body, headers);
    const post = (body, headers) => send('POST', null, body, headers);
    const code = (response, status, code) => {
        assert.equal(response.status, status, JSON.stringify(response.body));
        assert.equal(response.body.error.code, code);
    };
    const rows = () => Link.collection.find({}, read).sort({ _id: 1 }).toArray();
    const card = (id, role, i) => ({ _id: oid(id), name: `${role} ${i}`, type: 'xray', active: true, cascadeRole: role,
        ip: `192.0.2.${i}`, port: 443, machineId: String(i).repeat(32), sshHostKeySha256: 'a'.repeat(64),
        xray: { apiPort: 61000, security: 'none', transport: 'tcp', inboundTag: 'client' }, xrayVersion: MIN_KCP_XRAY_VERSION });
    await Node.collection.insertMany([card(P, 'portal', 1), card(R, 'relay', 2), card(R2, 'relay', 3),
        card(G, 'bridge', 4), card(G2, 'bridge', 5), card(SPARE, 'relay', 6)], write);

    await t.test('requires scope-bound panel actor, same origin and write CSRF', async () => {
        assert.equal((await post(chain(), { 'X-CSRF-Token': 'wrong' })).status, 403);
        assert.equal((await post(chain(), { Origin: 'https://foreign.invalid' })).status, 403);
        assert.equal((await post(chain(), { 'X-Fixture-Key': 'api' })).status, 403);
        assert.deepEqual(await rows(), []);
    });

    await t.test('saves deterministic ordered rows, uses one anchor, and enforces replay and owner binding', async () => {
        const request = fork();
        request.links[0].name = 'untrusted name';
        request.links[0].autoDeploy = true;
        const start = mongo.commands.length;
        const saved = await post(request);
        assert.equal(saved.status, 200, JSON.stringify(saved.body));
        const { batchId, linkId, linkIds, reserveRelayId, desiredSaved } = saved.body;
        assert.deepEqual(Object.keys(saved.body).sort(), ['batchId', 'desiredSaved', 'linkId', 'linkIds', 'reserveRelayId']);
        assert.equal(saved.cache, 'no-store');
        assert.equal(batchId, request.batchId);
        assert.equal(linkId, linkIds[0]);
        assert.equal(linkIds.length, 4);
        assert.equal(reserveRelayId, null);
        assert.equal(desiredSaved, true);
        const snapshot = await rows();
        const ordered = linkIds.map(id => snapshot.find(row => String(row._id) === id));
        assert.deepEqual(ordered.map(row => [String(row.portalNode), String(row.bridgeNode)]), [[P, R], [R, R2], [R2, G], [R2, G2]]);
        assert.ok(ordered.every(row => row.autoDeploy === false && row.rebuildApplied === null && row.status === 'pending'));
        assert.equal(new Set(ordered.map(row => row.tunnelUuid)).size, 4);
        assert.deepEqual(ordered.map(row => row.name), ['portal 1 - relay 2', 'relay 2 - relay 3', 'relay 3 - bridge 4', 'relay 3 - bridge 5']);
        assert.deepEqual(ordered[3].geoRouting, geoRouting);
        const startRead = mongo.commands.length;
        assert.deepEqual(await locks.run(async () => (await send('GET', batchId)).body), saved.body);
        assert.equal(mongo.commands.slice(startRead).filter(c => c.name === 'insert' && c.collection === REBUILD_LOCK_COLLECTION).length, 1);
        assert.equal((await send('GET', batchId, undefined, { Origin: 'https://foreign.invalid' })).status, 403);
        code(await send('GET', batchId, undefined, { 'X-Fixture-Actor': 'other' }), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        code(await send('DELETE', batchId, undefined, { 'X-Fixture-Session': 'other-session' }), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        assert.equal((await send('DELETE', batchId, undefined, { 'X-CSRF-Token': 'wrong' })).status, 403);
        code(await post(request), 409, 'REBUILD_CHAIN_DRAFT_ID_IN_USE');
        code(await post(request, { 'X-Fixture-Actor': 'other' }), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        assert.deepEqual(await rows(), snapshot);
        const result = await send('DELETE', batchId);
        assert.deepEqual(result.body, { batchId, deleted: true });
        assert.equal(result.status, 200);
        assert.deepEqual(await rows(), []);
        code(await send('GET', batchId), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        code(await post(request), 409, 'REBUILD_CHAIN_DRAFT_ID_IN_USE');
        const commands = mongo.commands.slice(start);
        assert.ok(commands.some(c => c.startTransaction && c.readConcern?.level === 'snapshot'));
        const commits = commands.filter(c => c.name === 'commitTransaction' && c.writeConcern?.w === 'majority');
        assert.equal(commits.length, 2);
        for (const commit of commits) {
            const transaction = commands.filter(c => c.lsid === commit.lsid && c.txnNumber === commit.txnNumber && c.autocommit === false);
            assert.equal(transaction.filter(c => c.name === 'update' && c.collection === REBUILD_LOCK_COLLECTION
                && c.updateFields?.some(fields => fields.includes('mongoProof'))).length, 1,
            'business COMMIT must write-fence the original pending lock row');
            assert.ok(transaction.some(c => c.collection === 'c3_rebuild_chain_drafts'));
        }
        assert.ok(commands.some(c => c.name === 'find' && c.collection === Link.collection.name && c.readConcern?.level === 'majority'));
    });

    await t.test('accepts the wizard wire format and fills only missing REALITY settings on Save', async t => {
        const verify = t.mock.method(routedService, 'verifyDraftRealityFingerprint', async row => row.realityFingerprint);
        const { buildChainDraft } = await import('../../../public/js/network/src/core/chain-draft.js');
        const { privateKey, publicKey } = generateKeyPairSync('x25519');
        const keyPair = { realityPrivateKey: privateKey.export({ format: 'jwk' }).d, realityPublicKey: publicKey.export({ format: 'jwk' }).x };
        const listener = await Node.collection.findOne({ _id: oid(P) }, read);
        await Node.collection.updateOne({ _id: listener._id }, { $set: { 'xray.realitySni': ['listener.fixture.invalid'],
            'xray.realityDest': 'listener.fixture.invalid:443' } }, write);
        const before = await Node.collection.find({}, read).sort({ _id: 1 }).toArray();
        const stock = { mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality' };
        const body = buildChainDraft({ batchId: randomUUID(), portalId: P, relayIds: [R], gatewayIds: [G], rows: [
            { ...stock, tunnelPort: 10086 },
            { ...stock, tunnelPort: 10088, realitySni: 'manual.fixture.invalid', realityFingerprint: 'firefox', ...keyPair },
        ] });
        assert.deepEqual(Object.keys(body.links[0]).sort(), [
            'bridgeNodeId', 'mode', 'portalNodeId', 'tunnelPort', 'tunnelProtocol', 'tunnelSecurity', 'tunnelTransport',
        ]);
        try {
            const reply = await post(body);
            assert.equal(reply.status, 200);
            assert.deepEqual(Object.keys(reply.body).sort(), ['batchId', 'desiredSaved', 'linkId', 'linkIds', 'reserveRelayId']);
            const saved = await rows();
            const [first, second] = reply.body.linkIds.map(id => saved.find(row => String(row._id) === id));
            assert.deepEqual(first.realitySni, ['listener.fixture.invalid']);
            assert.equal(first.realityDest, 'listener.fixture.invalid:443');
            assert.equal(first.realityFingerprint, 'chrome');
            assert.equal(typeof first.realityPrivateKey === 'string' && first.realityPrivateKey.length === 43, true);
            assert.equal(typeof first.realityPublicKey === 'string' && first.realityPublicKey.length === 43, true);
            assert.deepEqual(second.realitySni, ['manual.fixture.invalid']);
            assert.equal(second.realityFingerprint, 'firefox');
            assert.ok(second.realityPrivateKey === keyPair.realityPrivateKey && second.realityPublicKey === keyPair.realityPublicKey);
            assert.equal(verify.mock.callCount(), 2, 'only the stock fingerprint gate per new link');
            code(await post(body), 409, 'REBUILD_CHAIN_DRAFT_ID_IN_USE');
            const afterReplay = await rows();
            assert.equal(JSON.stringify(afterReplay) === JSON.stringify(saved), true, 'replay does not rotate any saved material');
            assert.equal(verify.mock.callCount(), 2, 'replay does not reach the fingerprint gate');
            assert.equal(JSON.stringify(await Node.collection.find({}, read).sort({ _id: 1 }).toArray()) === JSON.stringify(before),
                true, 'Save does not change the cards');
            assert.equal((await send('DELETE', body.batchId)).status, 200);
            assert.equal((await rows()).length, 0);
        } finally {
            await Node.collection.updateOne({ _id: listener._id }, { $set: { xray: listener.xray } }, write);
        }
    });

    await t.test('rejects guessed fields, bad roles/topology, selector-less alternatives, and listener conflicts without writes', async () => {
        for (const invalid of [
            b => { b.links[0].status = 'deployed'; },
            b => { b.links[0].bridgeNodeId = G; },
            b => { b.relayIds[0] = P; },
            b => { b.gatewayIds.push(G); },
            b => { b.links[0].geoRouting = geoRouting; },
        ]) {
            const body = chain();
            invalid(body);
            code(await post(body), 400, 'REBUILD_INVALID_REQUEST');
        }
        const badGeo = fork();
        badGeo.links.at(-1).geoRouting = { enabled: true, domains: [], geoip: [] };
        code(await post(badGeo), 400, 'REBUILD_INVALID_GEO');
        const collision = fork();
        delete collision.links.at(-1).tunnelPort;
        code(await post(collision), 409, 'REBUILD_LISTENER_COLLISION');
        const main = chain();
        main.links[0].tunnelPort = 443;
        code(await post(main), 409, 'REBUILD_LISTENER_COLLISION');
        assert.deepEqual(await rows(), []);
    });

    await t.test('retains stock mKCP admission and previously stored neighbors in the combined graph', async () => {
        const request = chain();
        request.links[1].tunnelTransport = 'kcp';
        request.links[1].kcpHeader = 'none';
        await State.collection.insertOne({ node: oid(R), status: 'installed', desiredState: 'installed',
            routingMode: 'follow-relay', rebuildMachineId: '2'.repeat(32) }, write);
        code(await post(request), 409, 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED');
        assert.deepEqual(await rows(), []);
        await State.collection.deleteOne({ node: oid(R) }, write);
        const kcp = await post(request);
        assert.equal(kcp.status, 200, JSON.stringify(kcp.body));
        assert.equal((await rows()).find(row => String(row.portalNode) === R).tunnelTransport, 'kcp');
        assert.equal((await send('DELETE', request.batchId)).status, 200);

        const neighbor = { _id: new Types.ObjectId(), name: 'existing exit', portalNode: oid(P), bridgeNode: oid(G2),
            active: true, tunnelPort: 10088 };
        await Link.collection.insertOne(neighbor, write);
        const candidate = chain();
        code(await post(candidate), 409, 'REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT');
        const duplicate = { ...chain(), relayIds: [], gatewayIds: [G2], links: [edge(P, G2)] };
        code(await post(duplicate), 409, 'REBUILD_CHAIN_DRAFT_EDGE_EXISTS');
        candidate.links[0].priority = 90;
        candidate.links[0].tunnelPort = neighbor.tunnelPort;
        code(await post(candidate), 409, 'REBUILD_LISTENER_COLLISION');
        candidate.links[0].tunnelPort = 10089;
        const created = await post(candidate);
        assert.equal(created.status, 200, JSON.stringify(created.body));
        assert.equal((await send('DELETE', candidate.batchId)).status, 200);
        assert.deepEqual(await rows(), [neighbor]);
        await Link.collection.deleteOne({ _id: neighbor._id }, write);

        // Reserve-enabled stock Preview includes legacy links lacking an
        // explicit active field. The draft must not hide that default exit.
        const { active, ...legacy } = neighbor;
        await Link.collection.insertOne({ ...legacy, priority: 90 }, write);
        try { code(await post(chain()), 409, 'REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT'); }
        finally { await Link.collection.deleteOne({ _id: legacy._id }, write); }

        const forward = chain();
        forward.links[0].mode = 'forward'; // P→R listens at R, as does R→G reverse.
        code(await post(forward), 409, 'REBUILD_LISTENER_COLLISION');
        assert.deepEqual(await rows(), []);
    });

    await t.test('lost commit acknowledgement does not replay; owner can recover the save', async () => {
        const request = chain();
        const adminProto = Object.getPrototypeOf(mongo.connection.getClient().db('admin'));
        const original = adminProto.command;
        let commits = 0;
        const loseCommit = t.mock.method(adminProto, 'command', async function (command, ...args) {
            const reply = await original.call(this, command, ...args);
            if (command.commitTransaction === 1) {
                commits++;
                assert.equal(reply.ok, 1);
                throw new Error('fixture lost the successful commit reply');
            }
            return reply;
        });
        try {
            const lost = await post(request);
            code(lost, 503, 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN');
            assert.deepEqual(lost.body, { error: { code: 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN' } });
        }
        finally { loseCommit.mock.restore(); }
        assert.equal(commits, 1);
        const settled = await send('GET', request.batchId);
        assert.equal(settled.status, 200, JSON.stringify(settled.body));
        assert.equal(settled.body.linkIds.length, 2);
        const held = await Link.db.collection(REBUILD_LOCK_COLLECTION).findOne({ _id: 'apply' }, read);
        const id = held.heldOperation.operationId;
        assert.deepEqual((await requestAt(`/api/cascade/rebuild/held-operations/${id}/resolve`, 'POST', {}, { Origin: base })).body,
            { operationId: id, outcome: 'committed', retryAllowed: false });
        assert.equal((await send('DELETE', request.batchId)).status, 200);
    });

    await t.test('direct fork and spare selection do not create hidden reserve rows', async () => {
        const direct = { ...fork(), relayIds: [], links: [edge(P, G), edge(P, G2, { tunnelPort: 10087, geoRouting })] };
        const saved = await post(direct);
        assert.equal(saved.status, 200, JSON.stringify(saved.body));
        assert.equal(saved.body.linkIds.length, 2);
        assert.equal((await send('DELETE', direct.batchId)).status, 200);
        const relayFork = { ...chain(), gatewayIds: [G, G2], reserveRelayId: SPARE };
        relayFork.links.push(edge(R, G2, { tunnelPort: 10087, geoRouting }));
        const forkSaved = await post(relayFork);
        assert.equal(forkSaved.status, 200, JSON.stringify(forkSaved.body));
        assert.equal(forkSaved.body.reserveRelayId, SPARE);
        assert.equal(forkSaved.body.linkIds.length, 3);
        assert.ok((await rows()).every(row => !row.rebuildRelayReserve && !row.rebuildRelayReserveFor));
        assert.equal((await send('DELETE', relayFork.batchId)).status, 200);
        for (const refused of [{ ...fork(), reserveRelayId: SPARE }, { ...direct, batchId: randomUUID(), reserveRelayId: SPARE }]) {
            const reply = await post(refused);
            code(reply, 409, 'REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS');
            code(await send('GET', refused.batchId), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
            assert.deepEqual(await rows(), []);
        }
        const wrongShape = { ...chain(), reserveRelayId: SPARE };
        wrongShape.links[1].mode = 'forward';
        code(await post(wrongShape), 409, 'REBUILD_CHAIN_DRAFT_RESERVE_UNSUPPORTED');
        code(await post({ ...chain(), reserveRelayId: G2 }), 409, 'REBUILD_CHAIN_DRAFT_RESERVE_UNAVAILABLE');
        const request = { ...chain(), reserveRelayId: SPARE };
        const reserved = await post(request);
        assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
        assert.equal(reserved.body.reserveRelayId, SPARE);
        assert.equal((await rows()).length, 2);
        assert.ok((await rows()).every(row => !row.rebuildRelayReserve && !row.rebuildRelayReserveFor));
        assert.equal((await send('DELETE', request.batchId)).status, 200);
    });

    await t.test('rolls back all rows if second stock persistence throws, refuses partial or modified cancellation', async () => {
        const request = chain();
        const stockSave = Link.prototype.save;
        const testWriteError = t.mock.method(Link.prototype, 'save', function (...args) {
            if (String(this.portalNode) === R) throw Error('fixture rejects second insert');
            return stockSave.apply(this, args);
        });
        try {
            assert.notEqual((await post(request)).status, 200);
            assert.deepEqual(await rows(), []);
            code(await send('GET', request.batchId), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        } finally { testWriteError.mock.restore(); }
        const saved = await post(request);
        assert.equal(saved.status, 200, JSON.stringify(saved.body));
        const [first, second] = saved.body.linkIds.map(oid);
        const before = await rows();
        const batches = Link.db.db.collection('c3_rebuild_chain_drafts');
        const collectionProto = Object.getPrototypeOf(batches);
        const replace = collectionProto.replaceOne;
        const failTombstone = t.mock.method(collectionProto, 'replaceOne', function (filter, ...args) {
            if (this.collectionName === batches.collectionName && filter._id === request.batchId) {
                throw new Error('fixture refuses tombstone after member deletion');
            }
            return replace.call(this, filter, ...args);
        });
        try {
            code(await send('DELETE', request.batchId), 409, 'REBUILD_FAILED');
            assert.deepEqual(await rows(), before);
            assert.deepEqual((await send('GET', request.batchId)).body, saved.body);
        } finally { failTombstone.mock.restore(); }
        await Node.collection.updateOne({ _id: oid(P) }, { $set: { 'xray.extraInbounds': [
            { inboundTag: 'extra-client', port: 9443, exitLinkId: first },
        ] } }, write);
        code(await send('DELETE', request.batchId), 409, 'REBUILD_EXIT_IN_USE');
        assert.deepEqual(await rows(), before);
        await Node.collection.updateOne({ _id: oid(P) }, { $unset: { 'xray.extraInbounds': '' } }, write);
        const firstRow = before.find(row => row._id.equals(first));
        await Link.collection.updateOne({ _id: first }, { $set: { rebuildApplied: appliedLink(firstRow) } }, write);
        const applied = await rows();
        code(await send('DELETE', request.batchId), 409, 'REBUILD_CHAIN_DRAFT_CHANGED');
        assert.deepEqual(await rows(), applied);
        await Link.collection.updateOne({ _id: first }, { $set: { rebuildApplied: null, name: 'edited without an apply marker' } }, write);
        const edited = await rows();
        code(await send('DELETE', request.batchId), 409, 'REBUILD_CHAIN_DRAFT_CHANGED');
        assert.deepEqual(await rows(), edited);
        await Link.collection.deleteOne({ _id: second }, write);
        code(await send('DELETE', request.batchId), 409, 'REBUILD_CHAIN_DRAFT_CHANGED');
        assert.equal((await rows()).length, 1);
        await Link.collection.deleteOne({ _id: first }, write);
    });

    await t.test('ordinary Preview uses the anchor; a lost Apply reply fences the whole roster', async () => {
        const request = fork();
        request.links.forEach(row => { row.tunnelEncryption = 'none'; });
        const saved = await post(request);
        assert.equal(saved.status, 200, JSON.stringify(saved.body));
        const before = await rows();
        const { protectChainDraftsFromCancellation } = require('../../services/rebuildChainDraft');
        const selected = before.find(row => String(row._id) === saved.body.linkId);
        await assert.rejects(() => protectChainDraftsFromCancellation(Link, [selected]), { code: 'REBUILD_LOCK_LOST' });
        await service.locks.run(async () => {
            code(await send('DELETE', request.batchId), 409, 'REBUILD_BUSY');
        });
        const profiles = new Map((await Node.find({}).lean()).map(node => [String(node._id), {
            main: JSON.parse(generator.generateXrayConfigWithApi(node, [])), bridge: null,
        }]));
        const staged = new Map(), published = [];
        ordinary = { connect(node) {
            const nodeId = String(node._id), profilePair = profiles.get(nodeId);
            return {
                async close() {}, async requireSupportedCore() { return MIN_KCP_XRAY_VERSION; },
                async read(profile) { return structuredClone(profilePair[profile]); },
                async stagePair(pair) { staged.set(nodeId, structuredClone(pair)); },
                async putPair(pair) {
                    published.push(nodeId);
                    for (const row of pair) profilePair[row.profile] = structuredClone(row.config);
                    throw new Error('fixture lost the reply after profile publication');
                },
            };
        } };
        try {
            const linkId = saved.body.linkId;
            const preview = await requestAt('/api/cascade/rebuild/preview', 'POST', { linkId });
            assert.equal(preview.status, 200, JSON.stringify(preview.body));
            assert.equal(preview.body.allowed, true, JSON.stringify(preview.body));
            assert.deepEqual(preview.body.nodes.map(row => row.nodeId), [P, R, R2, G, G2]);
            assert.equal(staged.size, 0);
            assert.deepEqual(published, []);
            const batch = Link.db.db.collection('c3_rebuild_chain_drafts');
            assert.equal((await batch.findOne({ _id: request.batchId }, read)).admittedApply, undefined);
            const applied = await requestAt('/api/cascade/chain/deploy', 'POST', { linkId, expectedPreview: preview.body.previewId });
            assert.equal(applied.status, 409, JSON.stringify(applied.body));
            assert.equal((await batch.findOne({ _id: request.batchId }, read)).admittedApply, true);
            assert.deepEqual([...staged.keys()], [P, R, R2, G, G2]);
            assert.deepEqual(published, [P]);
            const relayRules = staged.get(R2).flatMap(profile => profile.config.routing.rules);
            const geosite = relayRules.findIndex(rule => rule.domain?.includes('geosite:category-ru'));
            const geoip = relayRules.findIndex(rule => rule.ip?.includes('geoip:ru'));
            assert.ok(geosite >= 0 && geoip >= 0);
            const selected = relayRules[geosite];
            assert.equal(relayRules[geoip].outboundTag, selected.outboundTag);
            const fallback = relayRules.findIndex(rule => rule.inboundTag?.some(tag => selected.inboundTag.includes(tag)) &&
                rule.outboundTag && rule.outboundTag !== selected.outboundTag && !rule.ip && !rule.domain);
            assert.ok(fallback > geosite && fallback > geoip);
            assert.ok(!staged.get(P).some(profile => profile.config.routing.rules.some(rule => rule.domain?.includes('geosite:category-ru'))));
        } finally { ordinary = undefined; }
        assert.deepEqual(await rows(), before, 'published profiles can lack link settlement receipts');
        code(await send('DELETE', request.batchId), 409, 'REBUILD_CHAIN_DRAFT_CHANGED');
        assert.deepEqual((await send('GET', request.batchId)).body, saved.body);
        assert.deepEqual(await rows(), before);
    });

    await t.test('lost Draft Save and Cancel COMMIT replies are resolved in the same process with topology-only invalidation', async st => {
        const portal = '3'.repeat(24), bridge = '4'.repeat(24);
        const body = { batchId: randomUUID(), portalId: portal, relayIds: [], gatewayIds: [bridge], links: [edge(portal, bridge)] };
        await Node.collection.insertMany([card(portal, 'portal', 9), { ...card(bridge, 'bridge', 8), ip: '192.0.2.10' }], write);
        const singleton = Link.db.collection(REBUILD_LOCK_COLLECTION);
        const observe = () => singleton.findOne({ _id: 'apply' }, read);
        const proto = Object.getPrototypeOf(mongo.connection.getClient().db('admin'));
        const original = proto.command;
        const helpers = require('../../utils/helpers');
        const topology = require('../../services/cascadeService');
        st.mock.method(helpers, 'invalidateNodesCache', () => assert.fail('draft invalidated node/subscription caches'));
        const invalidated = st.mock.method(topology, '_invalidateTopologyCache', () => {});
        for (const [kind, action] of [['draft-save', () => post(body)], ['draft-cancel', () => send('DELETE', body.batchId)]]) {
            let commits = 0;
            const lostAck = st.mock.method(proto, 'command', async function (cmd, ...args) {
                const ack = await original.call(this, cmd, ...args);
                if (cmd.commitTransaction === 1) {
                    assert.equal(ack.ok, 1);
                    assert.equal(ack.writeConcernError, undefined);
                    commits++;
                    throw Error('fixture withholds majority COMMIT reply');
                }
                return ack;
            });
            try { code(await action(), 503, 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN'); }
            finally { lostAck.mock.restore(); }
            assert.equal(commits, 1);
            const locked = await observe(), id = locked.heldOperation.operationId;
            assert.equal(locked.heldOperation.kind, kind);
            assert.deepEqual(locked.mongoProof, { version: 'mongo-only-v1', state: 'committed' });
            assert.equal(invalidated.mock.callCount(), kind === 'draft-save' ? 0 : 1);
            const resource = `/api/cascade/rebuild/held-operations/${id}/resolve`;
            assert.equal((await requestAt(resource, 'POST', {}, { Origin: base, 'X-Fixture-Key': 'api' })).status, 403);
            assert.deepEqual(await observe(), locked);
            const reply = await requestAt(resource, 'POST', {}, { Origin: base });
            assert.equal(reply.status, 200);
            assert.deepEqual(reply.body, { operationId: id, outcome: 'committed', retryAllowed: false });
            assert.equal(await observe(), null);
            assert.equal(invalidated.mock.callCount(), kind === 'draft-save' ? 1 : 2);
            assert.equal((await send('GET', body.batchId)).status, kind === 'draft-save' ? 200 : 404);
        }
        if (process.env.C3_TEST_ARCHIVE) assert.deepEqual(readdirSync('/app/data'), []);
    });

    await t.test('keeps the original writer when a commit has no exact majority readback', async () => {
        // Use fresh disjoint cards so existing fork receipts cannot preempt
        // the commit boundary being modeled here.
        const portal = '1'.repeat(24), bridge = '2'.repeat(24);
        const request = { batchId: randomUUID(), portalId: portal, relayIds: [], gatewayIds: [bridge], links: [edge(portal, bridge)] };
        await Node.collection.insertMany([card(portal, 'portal', 7), card(bridge, 'bridge', 8)], write);
        const before = await rows();
        const lockStore = Link.db.collection(REBUILD_LOCK_COLLECTION);
        const adminProto = Object.getPrototypeOf(mongo.connection.getClient().db('admin'));
        const original = adminProto.command;
        let attempts = 0, writer;
        const unconfirmed = t.mock.method(adminProto, 'command', async function (command, ...args) {
            if (command.commitTransaction !== 1) return await original.call(this, command, ...args);
            attempts++;
            writer = await lockStore.findOne({}, read);
            throw new Error('fixture models a COMMIT with no majority observation');
        });
        try { code(await post(request), 503, 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN'); }
        finally { unconfirmed.mock.restore(); }
        assert.equal(attempts, 1);
        assert.deepEqual(await rows(), before);
        assert.ok(writer?.token);
        assert.equal(writer.allowStaleUnlock, false);
        assert.equal((await lockStore.findOne({}, read)).token, writer.token);
        await assert.rejects(locks.run(() => assert.fail('competing writer entered')), { code: 'REBUILD_BUSY' });
        code(await send('GET', request.batchId), 404, 'REBUILD_CHAIN_DRAFT_NOT_FOUND');
        assert.equal((await lockStore.findOne({}, read)).token, writer.token);
    });
});
