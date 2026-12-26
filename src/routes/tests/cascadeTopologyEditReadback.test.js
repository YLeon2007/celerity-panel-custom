'use strict';

const { operationErrorMessage: copy } = require('../../services/rebuildOperationErrors');

// The mounted cascade read router snapshots its mode when it is imported.
// This node:test worker exercises Rebuild for its entire lifetime.
process.env.C3_REBUILD_ENABLED = 'true';

const assert = require('node:assert/strict');
const test = require('node:test');
const { isDeepStrictEqual } = require('node:util');
const express = require('express');
const { Types: { ObjectId }, mongo: { BSON } } = require('mongoose');
const applyProjection = require('mongoose/lib/helpers/projection/applyProjection');
const requireAuth = require('../../middleware/auth');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');
const Settings = require('../../models/settingsModel');
const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
const { collectionName: accountCollection } = require('../../services/rebuildRelayDirectory');
const { createRebuildService } = require('../../services/rebuildService');
const { makeLocks } = require('../../services/rebuildLocks');
const { generateXrayConfigWithApi } = require('../../services/configGenerator');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { createCascadeTopologyDeployRouter } = require('../cascadeTopologyDeploy');
const cascadeRoutes = require('../cascade');

test.after(() => require('../../services/sshPoolService').closeAll());

const clone = doc => BSON.deserialize(BSON.serialize(doc));
const equal = (a, b) => a instanceof ObjectId ? a.equals(b) : isDeepStrictEqual(a, b);
const matches = (row, filter) => Object.entries(filter).every(([key, want]) => {
    if (key === '$or') return want.some(part => matches(row, part));
    if (key === '$and') return want.every(part => matches(row, part));
    const got = key.split('.').reduce((value, path) => value?.[path], row);
    if (want?.$in) return want.$in.some(v => v === null ? got == null : equal(v, got));
    if (want?.$nin) return !want.$nin.some(v => equal(v, got));
    if (want?.$ne !== undefined) return !equal(want.$ne, got);
    if (want?.$exists !== undefined) return (got !== undefined) === want.$exists;
    if (want?.$type === 'null') return got === null;
    if (want?.$not) return !matches(row, { [key]: want.$not });
    return want === null ? got == null : equal(want, got);
});
function read(rows, filter, { projection } = {}) {
    return rows.filter(row => matches(row, filter)).map(row => applyProjection(clone(row),
        Object.values(projection ?? {}).includes(1) ? { _id: 1, ...projection } : projection));
}

test('mounted Rebuild edit round-trips explicit tunnel encryption without backfilling sparse defaults', async t => {
    const nodes = ['portal', 'bridge'].map((cascadeRole, i) => ({
        _id: new ObjectId(), cascadeRole, name: cascadeRole, type: 'xray', active: true, ip: `192.0.2.${i + 1}`,
    }));
    const row = { _id: new ObjectId(), portalNode: nodes[0]._id, bridgeNode: nodes[1]._id, name: 'Existing',
        active: true, status: 'pending', mode: 'forward', tunnelPort: 24443, tunnelTransport: 'tcp',
        tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelUuid: '11111111-2222-4333-8444-555555555555' };
    t.mock.method(Node.collection, 'find', (filter, options) => ({ toArray: async () => read(nodes, filter, options) }));
    t.mock.method(Link.collection, 'find', (filter, options) => ({ toArray: async () => read([row], filter, options) }));
    t.mock.method(Link.collection, 'findOne', async (filter, options) => read([row], filter, options)[0]);
    const writes = t.mock.method(Link.collection, 'updateOne', async (filter, update) => {
        assert.ok(matches(row, filter));
        Object.assign(row, clone(update.$set));
        for (const key of Object.keys(update.$unset ?? {})) delete row[key];
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    const forbidden = () => assert.fail('draft PUT/GET must not dispatch to nodes');
    const collection = Link.db.collection.bind(Link.db);
    t.mock.method(Link.db, 'collection', (name, ...args) => name === accountCollection ? {
        async findOne(filter) { assert.deepEqual(filter, { _id: 'pending' }); return null; },
    } : collection(name, ...args));
    const service = createRebuildService({ locks: { run: fn => fn(async () => true) }, connect: forbidden });
    const app = express();
    app.use('/api/cascade', requireAuth, routerForRebuild({ service }));
    app.use('/api/cascade', requireAuth, cascadeRoutes);
    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }) };
    const linkId = String(row._id);
    const send = (method, body) => request(app, `/api/cascade/links/${linkId}`, { method, session, sessionID: 'fixture-session', headers, body });
    const detail = async () => {
        const result = await send('GET');
        assert.equal(result.status, 200);
        assert.equal(result.headers['cache-control'], 'no-store');
        return JSON.parse(result.body);
    };
    const save = async (patch, stored) => {
        const n = writes.mock.callCount();
        const result = await send('PUT', patch);
        assert.equal(result.status, 200);
        assert.deepEqual(JSON.parse(result.body), { executionMode: 'rebuild', desiredSaved: true, linkId, status: 'saved' });
        assert.equal(writes.mock.callCount(), n + 1);
        assert.equal(row.tunnelEncryption, stored);
        const current = await detail();
        assert.equal(current.tunnelEncryption, stored);
        assert.equal(current.tunnelProtocol, row.tunnelProtocol);
        assert.equal(current.name, row.name);
        assert.equal(writes.mock.callCount(), n + 1);
    };
    assert.equal(Object.hasOwn(await detail(), 'tunnelEncryption'), false);
    await save({ name: 'Renamed' }, undefined);
    assert.equal(Object.hasOwn(row, 'tunnelEncryption'), false);
    await save({ tunnelEncryption: 'none' }, 'none');
    await save({ tunnelEncryption: 'vless-enc' }, 'vless-enc');
    await save({ tunnelEncryption: 'none' }, 'none');
    // Leaving eligibility omits the value; the server cancels a saved opt-out.
    await save({ tunnelProtocol: 'vmess' }, 'vless-enc');
    const refused = await send('PUT', { tunnelEncryption: 'none' });
    assert.equal(refused.status, 400);
    assert.equal(JSON.parse(refused.body).error.code, 'REBUILD_INVALID_REQUEST');
    assert.equal(writes.mock.callCount(), 5);
    assert.equal((await detail()).tunnelEncryption, 'vless-enc');
});

for (const [mode, transport, initial] of [
        ['reverse','tcp','applied'], ['reverse','kcp','applied'],
        ['reverse','tcp','legacy'], ['reverse','kcp','draft'],
        ['forward','tcp','legacy'], ['forward','kcp','draft'],
        ['reverse','kcp','legacy'], ['reverse','tcp','draft'],
        ['forward','kcp','legacy'], ['forward','tcp','draft'],
    ]) {
    const marker = 'rebuildDesiredEdited';
    test(`mounted Rebuild ${mode}/${transport}/${initial} PUT survives preview cancellation and Apply clears pending`, async t => {
        const nodes = ['portal', 'bridge'].map((cascadeRole, i) => ({
            _id: new ObjectId(), name: cascadeRole, ip: `192.0.2.${i + 1}`, type: 'xray', active: true,
            cascadeRole, xrayVersion: '26.6.1', port: 22000 + i,
            xray: { security: 'none', transport: 'tcp', inboundTag: 'client', apiPort: 23000 + i },
        }));
        const rows = [];
        for (const [model, docs] of [[Link, rows], [Node, nodes], [Settings, []], [State, []], [require('../../modules/relay-l2tp/models/cascadeTopologyStateModel'), []]]) {
            t.mock.method(model.collection, 'find', (filter, options) => ({ toArray: async () => read(docs, filter, options) }));
            t.mock.method(model.collection, 'findOne', async (filter, options) => read(docs, filter, options)[0] ?? null);
        }
        // Real Mongoose save/update casting, selection and validation. Only
        // the collection operations and transaction acknowledgement are modeled.
        t.mock.method(Link.collection, 'insertOne', async row => {
            assert.equal(rows.length, 0);
            rows.push(clone(row));
            return { acknowledged: true, insertedId: row._id };
        });
        let active = false, commits = 0, closed = 0;
        const dbSession = new class FixtureTransaction {
            transaction = { transition(state) { assert.equal(state, 'TRANSACTION_COMMITTED'); active = false; } };
            startTransaction(options) {
                assert.equal(active, false);
                assert.equal(options.readConcern.level, 'snapshot');
                assert.equal(options.writeConcern.w, 'majority');
                active = true;
            }
            inTransaction() { return active; }
            async abortTransaction() { active = false; }
            async endSession() { assert.equal(active, false); closed++; }
        }();
        const writes = t.mock.method(Link.collection, 'updateOne', async (filter, update, options) => {
            if (Object.hasOwn(update.$set ?? {}, 'rebuildApplied')) assert.equal(options.session, dbSession);
            const row = rows.find(doc => matches(doc, filter));
            if (row) {
                // Mongoose adds $setOnInsert.createdAt even on a matched update.
                assert.deepEqual(Object.keys(update).filter(key => !['$set', '$unset', '$setOnInsert'].includes(key)), []);
                if (update.$set) Object.assign(row, clone(update.$set));
                for (const key of Object.keys(update.$unset ?? {})) delete row[key];
            }
            return { acknowledged: true, matchedCount: Number(!!row), modifiedCount: Number(!!row) };
        });
        const transaction = t.mock.method(Link.db, 'transaction', fn => fn(dbSession));
        let lock;
        const locks = makeLocks({
            async insertOne(row, options) {
                assert.equal(lock, undefined);
                if (!row.allowStaleUnlock) assert.equal(options.writeConcern.w, 'majority');
                lock = clone(row);
                return { acknowledged: true };
            },
            async findOne(filter) { return lock && matches(lock, filter) ? clone(lock) : null; },
            async deleteMany(filter) {
                assert.ok(lock && matches(lock, filter));
                lock = undefined;
                return { acknowledged: true, deletedCount: 1 };
            },
        });
        const collection = Link.db.collection.bind(Link.db);
        t.mock.method(Link.db, 'collection', (name, ...args) => name === accountCollection ? {
            async findOne(filter) { assert.deepEqual(filter, { _id: 'pending' }); return null; },
        } : collection(name, ...args));
        t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
        const removals = t.mock.method(Link.collection, 'deleteMany', async (filter, options) => {
            assert.equal(options.session, dbSession);
            assert.ok(active && lock?.allowStaleUnlock === false);
            assert.deepEqual(Object.keys(filter), ['_id']);
            assert.ok(matches(rows[0], filter));
            rows.pop();
            return { acknowledged: true, deletedCount: 1 };
        });
        const profiles = new Map(nodes.map(node => [String(node._id), {
            main: JSON.parse(generateXrayConfigWithApi(node, [])), bridge: null,
        }]));
        let stages = 0;
        let activations = 0;
        const service = createRebuildService({ locks,
            compose(input) {
                for (const link of input.links) assert.equal(Object.hasOwn(link, marker), false);
                return require('../../modules/relay-l2tp/services/rebuildTopologyComposer').composeRebuildProfiles(input);
            }, env: { C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.fixture.invalid' },
            sync: { _getUsersForNode: async () => [] }, cache: { invalidateAllSubscriptions: async () => {} },
            connect(node) {
                const current = profiles.get(String(node._id));
                return {
                    async requireSupportedCore() {}, async close() {},
                    async read(profile) { return structuredClone(current[profile]); },
                    async stagePair(pair) { assert.ok(!JSON.stringify(pair).includes(marker)); stages++; },
                    async putPair(pair) {
                        activations++;
                        for (const { profile, config } of pair) current[profile] = structuredClone(config);
                    },
                };
            },
        });

        const cascade = require('../../services/cascadeService');
        const probes = [[cascade, '_measureTcpLatency'], [cascade, '_checkTunnel'],
            [require('../../services/syncService'), 'readRebuildReverseObservation']]
            .map(([target, key]) => t.mock.method(target, key, () => assert.fail('pending link must not be probed')));
        const app = express();
        app.use('/api/cascade', requireAuth, routerForRebuild({ service }));
        app.use('/api/cascade/topology', createCascadeTopologyDeployRouter());
        app.use('/api/cascade', requireAuth, cascadeRoutes);
        const admin = panelAdminFixture('fixture');
        admin.mockLookup(t);
        const session = { ...admin.session };
        const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }) };
        const send = async (method, path, body) => {
            const framed = body === undefined ? headers : { ...headers, 'content-type': 'application/json',
                'content-length': String(Buffer.byteLength(JSON.stringify(body))) };
            const result = await request(app, `/api/cascade${path}`, { method, session, sessionID: 'fixture-session', headers: framed, body });
            const json = JSON.parse(result.body);
            assert.equal(result.status, 200, `${method} ${path}: ${json.error?.code ?? ''}`);
            if (method === 'GET') assert.equal(result.headers['cache-control'], 'no-store');
            return json;
        };
        const draft = await send('POST', '/links', {
            name: 'Original', portalNodeId: String(nodes[0]._id), bridgeNodeId: String(nodes[1]._id),
            mode, tunnelPort: 24001, tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelTransport: transport,
        });
        const { linkId } = draft;
        assert.equal(draft.status, 'saved');
        const [row] = rows;
        assert.ok(!Object.hasOwn(row, marker), 'creation must not store marker');
        const beforeFailure = clone(row);
        const failSave = t.mock.method(Link.collection, 'updateOne', async () => { throw new Error('fixture write rejected'); });
        try {
            const refused = await request(app, '/api/cascade/links/' + linkId, {
                method: 'PUT', session, sessionID: 'fixture-session', headers, body: { name: 'Rejected' },
            });
            assert.equal(refused.status, 409);
            assert.deepEqual(JSON.parse(refused.body), { error: { code: 'REBUILD_FAILED', message: copy('REBUILD_FAILED') } });
            assert.equal(failSave.mock.callCount(), 1);
            assert.deepEqual(row, beforeFailure);
        } finally { failSave.mock.restore(); }
        const linkPath = `/links/${linkId}`;
        const preview = async () => {
            const report = await send('POST', '/rebuild/preview', { linkId });
            assert.equal(report.allowed, true);
            return report.previewId;
        };
        const apply = async expectedPreview => {
            const result = await send('POST', `${linkPath}/deploy`, { expectedPreview });
            assert.equal(result.status, 'succeeded');
        };
        const edge = async () => (await send('GET', '/topology')).edges.find(({ data }) => data.linkId === linkId).data;

        assert.equal(row.rebuildApplied, null);
        const newDraft = await edge();
        assert.equal(newDraft.rebuildApplied, false);
        assert.equal((await edge()).hasUnappliedChanges, false, 'failed save leaves no pending marker');
        if (initial === 'legacy') delete row.rebuildApplied;
        if (initial === 'applied') {
            await apply(await preview());
            assert.equal(row.status, 'deployed');
            assert.ok(!Object.hasOwn(row, marker));
        }
        const previousEffects = initial === 'applied' ? 2 : 0;
        const previousSettlements = initial === 'applied' ? 1 : 0;
        assert.equal(stages, previousEffects);
        assert.equal(activations, previousEffects);
        const receipt = row.rebuildApplied && clone(row.rebuildApplied);
        const epoch = row.rebuildApplyEpoch;
        const stamp = row.rebuildKcpApplied;
        assert.equal(typeof stamp, transport === 'kcp' && initial === 'applied' ? 'string' : 'undefined');
        const initiallyApplied = await edge();

        const changes = transport === 'kcp' ? { kcpTti: 30 } : { name: 'Renamed' };
        const beforeEditWrites = writes.mock.callCount();
        const saved = await send('PUT', linkPath, changes);
        assert.deepEqual(saved, { executionMode: 'rebuild', desiredSaved: true, linkId, status: 'saved' });
        for (const [field, value] of Object.entries(changes)) assert.equal(row[field], value);
        assert.equal(row.status, 'pending');
        assert.deepEqual(row.rebuildApplied, receipt);
        assert.equal(row.rebuildApplyEpoch, epoch);
        assert.equal(row.rebuildKcpApplied, stamp);
        assert.equal(writes.mock.callCount(), beforeEditWrites + 1);
        const afterPut = await edge();
        const pending = clone(row);
        assert.equal(pending[marker], true);
        const [, savedUpdate] = writes.mock.calls.at(-1).arguments;
        assert.equal(savedUpdate.$set[marker], true);
        assert.equal(savedUpdate.$set.status ?? row.status, 'pending');
        assert.ok(lock === undefined);
        const health = await send('GET', `${linkPath}/health`);
        assert.deepEqual([health.status, health.healthy, health.lastHealthCheck], ['pending', false, null]);
        assert.ok(probes.every(probe => probe.mock.callCount() === 0));
        assert.deepEqual(row, pending, 'health reset does not overwrite the saved draft');
        const beforePreview = { profiles: structuredClone(profiles), writes: writes.mock.callCount() };

        await preview(); // Cancel is omitting the deploy request, not undoing the saved PUT.
        assert.equal(lock, undefined);
        assert.deepEqual(row, pending);
        assert.deepEqual(profiles, beforePreview.profiles);
        assert.equal(writes.mock.callCount(), beforePreview.writes);
        assert.equal(transaction.mock.callCount(), previousSettlements);
        assert.equal(stages, previousEffects);
        assert.equal(activations, previousEffects);
        const afterCancel = await edge();
        assert.deepEqual(afterCancel, afterPut);
        assert.equal(afterCancel.label, changes.name ?? 'Original');
        assert.equal(afterCancel.status, 'pending');
        assert.equal(afterCancel.rebuildApplied, initial === 'applied' ? true : initial === 'draft' ? false : undefined);
        assert.equal(afterCancel.hasUnappliedChanges, true, 'fresh topology retains the saved-but-unapplied edit');
        assert.equal(afterCancel.canEdit, true);
        assert.equal(newDraft.hasUnappliedChanges, false);
        assert.equal(initiallyApplied.hasUnappliedChanges, false);
        assert.equal(JSON.stringify(afterCancel).includes(row.tunnelUuid), false);

        assert.equal(Object.hasOwn(afterCancel, marker), false);
        const list = await send('GET', '/links');
        const detail = await send('GET', linkPath);
        const { linkSnapshot, linkSnapshotBytes } = require('../../services/rebuildLinkSnapshot');
        const { fingerprintLinks } = require('../../services/rebuildCoordinator');
        for (const response of [list, detail, linkSnapshot(row)]) assert.ok(!JSON.stringify(response).includes(marker));
        const marked = await Link.findById(row._id).select('+' + marker);
        assert.equal(marked[marker], true);
        assert.equal(Object.hasOwn(marked.toJSON(), marker), false);
        assert.equal(Object.hasOwn(marked.toObject(), marker), false);
        assert.equal(Object.hasOwn(await Link.findById(row._id).lean(), marker), false);
        const token = await preview();
        delete row[marker];
        assert.ok(linkSnapshotBytes(row).equals(linkSnapshotBytes(pending)));
        assert.equal(fingerprintLinks([row]), fingerprintLinks([pending]));
        const { linkDesiredVersion } = require('../../modules/relay-l2tp/services/topologyIntentService');
        assert.equal(linkDesiredVersion(row), linkDesiredVersion(pending));
        assert.equal(await preview(), token, 'advisory marker cannot change the real preview digest');
        row[marker] = true;
        // Out-of-band legacy telemetry must not clear a saved edit.
        row.status = 'offline';
        assert.equal((await edge()).hasUnappliedChanges, true);
        row.status = 'pending';
        assert.ok(!JSON.stringify([...profiles]).includes(marker));
        await apply(await preview()); // A new explicit confirmation.
        assert.ok(!Object.hasOwn(row, marker));
        const [, update, options] = writes.mock.calls.at(-1).arguments;
        assert.equal(update.$unset[marker], '');
        assert.equal(options.session, dbSession);
        assert.ok(!JSON.stringify([...profiles]).includes(marker));
        assert.equal(transaction.mock.callCount(), previousSettlements + 1);
        assert.equal(activations, previousEffects + 2);
        assert.notEqual(row.rebuildApplyEpoch, epoch);
        if (transport === 'kcp') assert.notEqual(row.rebuildKcpApplied, stamp);
        const applied = await edge();
        assert.deepEqual([applied.canEdit, applied.hasUnappliedChanges, applied.rebuildApplied, applied.status], [true, false, true, 'deployed']);
        assert.equal(applied.lastHealthCheck, null, 'settlement is not runtime health');
        await send('PUT', linkPath, { name: 'Edited before teardown' });
        assert.equal(row[marker], true);
        const unframed = await request(app, '/api/cascade/rebuild/preview', {
            method: 'POST', session, headers, body: { linkId, remove: true },
        });
        assert.equal(unframed.status, 400);
        assert.equal(JSON.parse(unframed.body).error.code, 'REBUILD_INVALID_REQUEST');
        assert.equal(removals.mock.callCount(), 0);
        const plan = async () => send('POST', '/rebuild/preview', { linkId, remove: true });
        const withMarker = await plan();
        delete row[marker];
        assert.deepEqual(await plan(), withMarker, 'teardown plan cannot depend on pending badge');
        row[marker] = true;
        assert.equal(withMarker.allowed, true);
        const starts = t.mock.method(Link.db, 'startSession', async () => dbSession);
        t.mock.method(Link.db, 'getClient', () => ({ db(name) {
            assert.equal(name, 'admin');
            return { async command(cmd, { session }) {
                assert.equal(session, dbSession);
                assert.equal(cmd.commitTransaction, 1);
                assert.equal(cmd.writeConcern.w, 'majority');
                assert.ok(active && lock?.allowStaleUnlock === false);
                assert.equal(removals.mock.callCount(), 1);
                commits++;
                return { ok: 1 };
            } };
        } }));
        await send('DELETE', linkPath, { expectedPreview: withMarker.previewId });
        assert.deepEqual([starts.mock.callCount(), commits, closed], [1, 1, 1]);
        assert.equal(lock, undefined);
        assert.equal(transaction.mock.callCount(), previousSettlements + 1);
        assert.equal(removals.mock.callCount(), 1);
        assert.equal(rows.length, 0);
        assert.ok(!JSON.stringify([...profiles]).includes(marker));
    });
}
