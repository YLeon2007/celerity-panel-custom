'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, readdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { hkdfSync, randomUUID } = require('node:crypto');
const { runInNewContext } = require('node:vm');
const express = require('express');
const auth = require('../../middleware/auth');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { base, mount, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { deriveOrdinaryScopedStageImages } = require('../../services/rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedActivation } = require('../../services/rebuildOrdinaryScopedApply');
const { stockFixture, P, R, EAST, THIRD, LOCAL, FIRST, MIDDLE, EAST_EDGE, GEO_EDGE, tag, sha } = require('../../services/tests/helpers/stockOrdinaryScoped');
const Module = require('node:module');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { dbModel, raw } = require('../../services/tests/helpers/scopedBusinessModel');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('../../services/rebuildOrdinaryScopedPathProof');
const { createFileCutoverJournal, reserveOrdinaryCutover } = require('../../services/rebuildTransitCutoverJournal');
const { makeLocks, REBUILD_LOCK_COLLECTION } = require('../../services/rebuildLocks');
const { collectionName: mainRecoveryRows } = require('../../services/rebuildMainCutoverResolution');
const { createCutoverArtifactStore } = require('../../services/rebuildTransitCutoverArtifacts');
const { prepareExtraPublication, publicationField } = require('../../services/rebuildExtraInboundPublication');
const { PIN_FIELD } = require('../../services/rebuildExtraInboundExitStore');
const { field: accountMapField } = require('../../services/rebuildAccountApply');
const { ordinaryScopedReasons, activationNotDispatched, markScopeFailure } = require('../../services/rebuildOrdinaryScopedRefusals');
const { markNativeFailure } = require('../../services/rebuildOrdinaryScopedNativeDiagnostics');

const privateObservation = 'fixture-private observation payload';
const privateObservationError = () => Object.assign(new Error(privateObservation), { code: 'REBUILD_ORDINARY_SCOPED_UNLISTED' });

// Drive the shipped mounted route and coordinator up to the native effect
// entry. The sentinel always refuses. No successful proof or write is mocked.
for (const [prior, next, nodeSelected] of [[undefined, EAST, false], [EAST, THIRD, false], [THIRD, undefined, true]]) {
    test(`mounted ordinary scoped candidate ${prior ?? 'inherit'} -> ${next ?? 'inherit'} (${nodeSelected ? 'node' : 'link'})`, async t => {
        t.mock.method(require('../../utils/logger'), 'error', () => {});
        const f = stockFixture(prior, next);
        const stage = deriveOrdinaryScopedStageImages(f);
        assert.ok(stage);
        const plan = planOrdinaryScopedActivation(stage.plannerInput);
        assert.ok(plan);
        const parsed = rows => rows.map(({ nodeId, profile, bytes }) => ({ nodeId, profile, config: JSON.parse(bytes) }));
        const before = parsed(f.current), candidates = parsed(f.target);
        const events = [];
        let owned = false, held, scopeBinding = plan.planDigest, hooksEnabled = true, inspectionRefusal;
        const env = { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true' };
        const service = { execute: req => runRebuild({
            async global(fn) {
                assert.equal(owned, false);
                owned = true;
                try { return await fn(async () => assert.ok(owned)); }
                finally { owned = false; }
            },
            async withNodes(ids, fn) {
                assert.ok(owned);
                assert.deepEqual([...ids].sort(), f.nodes.map(row => row.id).sort());
                held = ids;
                try { return await fn(); } finally { held = undefined; }
            },
            links: async () => f.links,
            build: async () => ({ candidates, extraRelayScoped: true }),
            read: async (id, profile) => before.find(row => row.nodeId === id && row.profile === profile).config,
            async inspectOrdinaryScoped({ nodes, links, preimages, candidates, checkSnapshot }) {
                assert.equal(nodes, held);
                assert.deepEqual(links, f.links);
                assert.equal(preimages.length, candidates.length);
                await checkSnapshot();
                if (!hooksEnabled) return inspectionRefusal;
                return { binding: scopeBinding, steps: plan.steps, async activate(input) {
                    assert.equal(input.desired.length, f.links.length);
                    assert.ok(owned && held);
                    events.push('native-entry');
                    throw Object.assign(new Error('fixture effect sentinel'), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
                } };
            },
            stagePair: async () => assert.fail('legacy stage'),
            persistKeys: async () => assert.fail('legacy key persistence'),
            putPair: async () => assert.fail('legacy activation'),
            finish: async () => assert.fail('legacy finish'),
            activateSerial: async () => assert.fail('serial fallback'),
        }, req) };
        const app = express();
        const admin = panelAdminFixture('fixture');
        const { startPanelOperation: admitPanel } = require('../../services/panelAdminAdmission').createAdminAdmission({ readAdmin: admin.readAdmin });
        app.use('/api/cascade', auth, routerForRebuild({ service, env, admitPanel }));
        const session = { ...admin.session };
        const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
        async function send(path, body, extraHeaders = {}) {
            const response = await request(app, `/api/cascade${path}`, { method: 'POST', session, sessionID: 'fixture-sid', headers: { ...headers, ...extraHeaders }, body });
            return { status: response.status, body: JSON.parse(response.body) };
        }
        const selector = nodeSelected ? { nodeId: P } : { linkId: FIRST };
        const { status, body } = await send('/rebuild/preview', selector);
        assert.equal(status, 200);
        assert.equal(body.allowed, true);
        assert.ok(body.nodes.some(row => row.mainRestartCount > 0));
        assert.deepEqual(events, []);
        const confirm = extraHeaders => send(nodeSelected ? '/topology/deploy' : `/links/${FIRST}/deploy`, {
            ...(nodeSelected && selector), expectedPreview: body.previewId,
        }, extraHeaders);
        assert.equal((await confirm({ 'x-csrf-token': 'bad' })).status, 403);
        assert.equal((await send(`/links/${nodeSelected ? FIRST : MIDDLE}/deploy`, { expectedPreview: body.previewId })).status, 409);
        scopeBinding = sha('different generation');
        assert.equal((await confirm()).body.error.code, 'REBUILD_PREVIEW_CHANGED');
        scopeBinding = plan.planDigest;
        hooksEnabled = false;
        const refused = await confirm();
        assert.equal(refused.status, 409);
        assert.equal(refused.body.preview.transitRefusal, 'REBUILD_ORDINARY_SCOPED_INSPECTION');
        assert.equal(refused.body.error.reason, refused.body.preview.transitRefusal);
        inspectionRefusal = 'REBUILD_ORDINARY_SCOPED_UNLISTED';
        const unlisted = await confirm();
        assert.equal(unlisted.body.error.reason, ordinaryScopedReasons.INSPECTION);
        assert.doesNotMatch(JSON.stringify(unlisted.body), /REBUILD_ORDINARY_SCOPED_UNLISTED/);
        assert.deepEqual(events, []);
        hooksEnabled = true;
        assert.equal((await confirm()).status, 409);
        assert.deepEqual(events, ['native-entry']);
    });
}

for (const scenario of ['unique', 'unique non-anchor', 'ambiguous', 'drifted']) test(`mounted node Preview guidance: ${scenario} incident link`, async t => {
    const active = { _id: FIRST, portalNode: P, bridgeNode: R, active: true };
    const sibling = { _id: MIDDLE, portalNode: R, bridgeNode: EAST, active: true };
    let links = [active, sibling];
    let reads = 0;
    const noEffect = () => assert.fail('guidance must not dispatch');
    const service = { execute: input => runRebuild({
        global: fn => fn(async () => true), withNodes: (_ids, fn) => fn(),
        async links() {
            return scenario === 'drifted' && ++reads > 1 ? [...links, { ...active, _id: GEO_EDGE }] : links;
        },
        async build(ids) {
            return { candidates: ids.flatMap(nodeId => ['main', 'bridge'].map(profile => ({
                nodeId, profile, config: { inbounds: [], outbounds: [], routing: { rules: [] } },
            }))) };
        },
        read: async () => ({ inbounds: [], outbounds: [], routing: { rules: [] } }),
        stagePair: noEffect, putPair: noEffect, persistKeys: noEffect, finish: noEffect,
    }, input) };
    const app = await mount(t, service, persistence().operations, {}, { C3_REBUILD_ENABLED: 'true' });
    const nodeId = scenario === 'ambiguous' ? R : scenario === 'unique non-anchor' ? EAST : P;
    const response = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: { nodeId } }).result;
    assert.equal(response.status, 409);
    assert.equal(response.body.error.code, 'REBUILD_NODE_SELECTION_DISABLED');
    if (scenario.startsWith('unique')) {
        const linkId = nodeId === EAST ? MIDDLE : FIRST;
        assert.deepEqual(response.body.error.previewGuidance, { kind: 'incident-link', nodeId, linkId });
        const paired = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: { nodeId, linkId } }).result;
        assert.deepEqual([paired.status, paired.body.error.code], [400, 'REBUILD_INVALID_REQUEST']);
        const observation = { nodeId, linkId, intent: 'incident-link-observation' };
        const next = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: observation }).result;
        assert.equal(next.status, 200);
        assert.equal(next.body.previewId, undefined, 'advisory Preview cannot issue a confirmation ticket');
        assert.equal(next.body.acceptClientChanges, undefined);
        const { body: { csrfToken } } = await app.send(`${base}/rebuild/csrf-token`).result;
        assert.equal(typeof csrfToken, 'string');
        const foreign = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: observation, session: 'other', csrf: csrfToken }).result;
        assert.equal(foreign.status, 403, 'the current session cannot reuse a former session’s CSRF');
        const changed = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: { ...observation, linkId: GEO_EDGE } }).result;
        assert.deepEqual([changed.status, changed.body.error.code], [409, 'REBUILD_LINK_CHANGED']);
        const forgeApply = await app.send(`${base}/topology/deploy`, { method: 'POST', body: { ...observation, expectedPreview: 'a'.repeat(128) } }).result;
        assert.deepEqual([forgeApply.status, forgeApply.body.error.code], [400, 'REBUILD_INVALID_REQUEST']);
        links = links.filter(row => row._id !== linkId);
        const disappeared = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: observation }).result;
        assert.deepEqual([disappeared.status, disappeared.body.error.code], [409, 'REBUILD_LINK_CHANGED']);
    } else assert.equal(response.body.error.previewGuidance, undefined);
});

for (const change of ['none', 'disjoint reserve', 'second link', 'same link applied', 'inactive reserve owner',
    'reserve during readback', 'inactive owner by link ID', 'owner by link ID during readback', 'detached probe by link ID',
    'draft with detached probe', 'foreign source alias to bridge', 'foreign target alias to bridge',
    'inactive applied listener on bridge', 'inactive applied exit on bridge', 'draft with desired exit',
    'clean inactive bridge neighbor', 'inactive bridge neighbor during readback', 'inactive source alias to bridge',
    'foreign desired exit node', 'foreign applied path source', 'foreign applied path gateway', 'foreign applied path group ID',
    'foreign applied path hop during readback', 'foreign desired path hop', 'disjoint path receipt']) {
    test(`mounted L2TP Install link Preview: ${change}`, async t => {
        const draft = { _id: FIRST, portalNode: R, bridgeNode: EAST, active: true,
            status: 'pending', tunnelTransport: 'tcp', rebuildApplied: null };
        const owner = { _id: GEO_EDGE, portalNode: P, bridgeNode: MIDDLE, active: false,
            rebuildAppliedRelayReserve: { nodeId: R } };
        const foreign = { _id: GEO_EDGE, portalNode: P, bridgeNode: MIDDLE, active: false, rebuildApplied: null };
        const ownerById = { ...foreign, rebuildRelayReserveFor: FIRST };
        const inactiveNeighbor = { ...foreign, bridgeNode: EAST };
        const pathGroup = (groupId = GEO_EDGE, sourceNodeId = P, gatewayNodeId = MIDDLE, hop = GEO_EDGE) => ({
            version: 1, groupId, sourceNodeId, gatewayNodeId,
            paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, priority, hops: [{ family, linkId: hop }] })),
        });
        const pathRow = (...args) => ({ ...foreign, rebuildAppliedPathGroup: { ...pathGroup(...args), returnDelaySec: 20 } });
        const rows = [draft];
        if (change === 'second link') rows.push({ ...draft, _id: MIDDLE, portalNode: P });
        if (change === 'same link applied') rows[0] = { ...draft, status: 'deployed', rebuildApplied: {} };
        if (change === 'inactive reserve owner') rows.push(owner);
        if (change === 'disjoint reserve') rows.push({ ...owner, rebuildAppliedRelayReserve: { nodeId: THIRD }, rebuildRelayReserveFor: MIDDLE });
        if (change === 'inactive owner by link ID') rows.push(ownerById);
        if (change === 'detached probe by link ID') rows.push({ ...foreign, rebuildRelayPrimaryProbe: FIRST });
        if (change === 'draft with detached probe') rows[0] = { ...draft, rebuildRelayPrimaryProbe: GEO_EDGE };
        if (change === 'foreign source alias to bridge') rows.push({ ...foreign, active: true, source: EAST });
        if (change === 'foreign target alias to bridge') rows.push({ ...foreign, active: true, target: EAST });
        if (change === 'inactive applied listener on bridge') rows.push({ ...foreign, rebuildApplied: { listener: EAST } });
        if (change === 'inactive applied exit on bridge') rows.push({ ...foreign, rebuildApplied: { listener: P }, rebuildAppliedExit: { nodeId: EAST } });
        if (change === 'draft with desired exit') rows[0] = { ...draft, rebuildExit: { nodeId: EAST } };
        if (change === 'clean inactive bridge neighbor') rows.push(inactiveNeighbor);
        if (change === 'inactive source alias to bridge') rows.push({ ...foreign, source: EAST });
        if (change === 'foreign desired exit node') rows.push({ ...foreign, rebuildExit: { nodeId: EAST } });
        if (change === 'foreign applied path source') rows.push(pathRow(GEO_EDGE, R));
        if (change === 'foreign applied path gateway') rows.push(pathRow(GEO_EDGE, P, EAST));
        if (change === 'foreign applied path group ID') rows.push(pathRow(FIRST));
        if (change === 'foreign desired path hop') rows.push({ ...foreign, pathGroup: pathGroup(GEO_EDGE, P, MIDDLE, FIRST) });
        if (change === 'disjoint path receipt') rows.push(pathRow());
        const late = { 'reserve during readback': owner, 'owner by link ID during readback': ownerById,
            'inactive bridge neighbor during readback': inactiveNeighbor,
            'foreign applied path hop during readback': pathRow(GEO_EDGE, P, MIDDLE, FIRST) }[change];
        let reads = 0, builds = 0;
        const noEffect = () => assert.fail('Install guidance must not dispatch');
        const service = { execute: input => runRebuild({
            global: fn => fn(async () => true), withNodes: (_ids, fn) => fn(),
            async links() { return ++reads > 1 && late ? [...rows, late] : rows; },
            readInstallDraftEndpoints: async () => [
                { _id: R, type: 'xray', active: true, cascadeRole: 'relay' },
                { _id: EAST, type: 'xray', active: true, cascadeRole: 'bridge' },
            ],
            async build(ids) {
                builds++;
                return { candidates: ids.flatMap(nodeId => ['main', 'bridge'].map(profile => ({
                    nodeId, profile, config: { inbounds: [], outbounds: [], routing: { rules: [] } },
                }))) };
            },
            read: async () => ({ inbounds: [], outbounds: [], routing: { rules: [] } }),
            stagePair: noEffect, putPair: noEffect, persistKeys: noEffect, finish: noEffect, relayReserve: noEffect,
        }, input) };
        const app = await mount(t, service, persistence().operations, {}, { C3_REBUILD_ENABLED: 'true' });
        const body = { nodeId: R, linkId: FIRST, intent: 'l2tp-install-link-observation' };
        const reply = await app.send(`${base}/rebuild/preview`, { method: 'POST', body }).result;
        if (!['none', 'disjoint reserve', 'disjoint path receipt'].includes(change)) {
            assert.deepEqual([reply.status, reply.body.error?.code], [409, 'REBUILD_LINK_CHANGED']);
            assert.equal(builds, late ? 1 : 0);
            assert.equal(reads, late ? 2 : 1);
            return;
        }
        assert.equal(reply.status, 200, reply.body.error?.code);
        assert.equal(builds, 1);
        assert.equal(reply.body.previewId, undefined);
        assert.equal(reply.body.acceptClientChanges, undefined);
        assert.deepEqual(new Set(reply.body.nodes.map(row => row.nodeId)), new Set([R, EAST]));
        const writer = await app.send(`${base}/links/${FIRST}/deploy`, { method: 'POST',
            body: { intent: body.intent, expectedPreview: 'a'.repeat(128) } }).result;
        assert.deepEqual([writer.status, writer.body.error?.code], [400, 'REBUILD_INVALID_REQUEST']);
        assert.equal(builds, 1);
    });
}

test('mounted L2TP Install link Preview rejects its intent on writers before any work', async t => {
    const touched = [], journal = persistence();
    const stop = name => () => { touched.push(name); throw Error('unexpected work'); };
    const service = {
        execute: stop('execute'), prepareAppliedProfileSnapshot: stop('snapshot'),
        locks: { unlock: stop('unlock'), status: stop('lock status') }, deleteLink: stop('delete'),
    };
    const operations = { ...journal.operations, track: stop('operation journal') };
    const links = { find: stop('find'), findById: stop('findById'), create: stop('create') };
    const app = await mount(t, service, operations, links, {
        C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1', C3_REBUILD_REMOVE_UNREACHABLE: '1',
    });
    const body = { intent: 'l2tp-install-link-observation', token: 'fixture-unlock',
        linkId: FIRST, expectedPreview: 'a'.repeat(128) };
    const writers = [
        ['POST', '/topology/deploy'], ['POST', `/links/${FIRST}/deploy`], ['POST', '/chain/deploy'],
        ['DELETE', `/links/${FIRST}`], ['POST', '/links'], ['PUT', `/links/${FIRST}`],
        ['POST', '/rebuild/unlock'], ['POST', '/rebuild/applied-profile-snapshot'],
        ['POST', '/rebuild/release-cutover'], ['POST', `/rebuild/operations/${randomUUID()}/resolve`],
        ['PUT', `/rebuild/relay-reserve/${FIRST}`, { nodeId: R }],
        ['POST', '/topology/deploy', { linkId: FIRST, expectedPreview: 'a'.repeat(128), acceptPortalRestart: 'b'.repeat(64) }],
        ['POST', '/rebuild/chain-drafts'], ['DELETE', `/rebuild/chain-drafts/${randomUUID()}`],
        ['PUT', `/rebuild/portals/${P}/publication`],
        ['POST', `/rebuild/links/${FIRST}/remove-unreachable/preview`],
        ['POST', `/rebuild/links/${FIRST}/remove-unreachable/confirm`],
        ['GET', '/rebuild/lock'], ['PUT', '/rebuild/preview'],
    ];
    const ledger = [];
    for (const [method, path, payload] of writers) {
        const submitted = payload ? { ...payload, intent: body.intent } : body;
        const res = await app.send(base + path, { method, body: submitted, id: randomUUID() }).result;
        ledger.push([method, path, res.status, res.body.error?.code, res.body.operationId]);
    }
    assert.deepEqual({ ledger, touched, journalWrites: journal.commands.length + journal.writes.length }, {
        ledger: writers.map(([method, path]) => [method, path, 400, 'REBUILD_INVALID_REQUEST', undefined]),
        touched: [], journalWrites: 0,
    });
});

for (const intent of ['reserve-add-observation', 'reserve-add-preview', 'reserve-first-apply-preview']) {
    test(`mounted ${intent} rejects writers before journal, locks or reads`, async t => {
        const journal = persistence(), touched = [];
        const stop = name => () => { touched.push(name); throw Error('unexpected work'); };
        const service = { execute: stop('execute'), locks: { unlock: stop('unlock'), status: stop('status') } };
        const app = await mount(t, service, { ...journal.operations, track: stop('journal') },
            { find: stop('find'), findById: stop('findById') }, { C3_REBUILD_ENABLED: 'true', C3_REBUILD_RELAY_RESERVE: '1' });
        const routes = [['POST', '/topology/deploy'], ['POST', `/links/${FIRST}/deploy`], ['POST', '/chain/deploy'],
            ['POST', '/rebuild/unlock'], ['GET', '/rebuild/lock'], ['PUT', `/rebuild/relay-reserve/${FIRST}`], ['PUT', '/rebuild/preview']];
        const replies = [];
        for (const [method, path] of routes) {
            const response = await app.send(base + path, { method, id: randomUUID(), body: { intent,
                linkId: FIRST, nodeId: R, reserveNodeId: R, token: 'fixture-unlock', expectedPreview: 'a'.repeat(128) } }).result;
            replies.push([response.status, response.body.error?.code, response.body.operationId]);
        }
        assert.deepEqual({ replies, touched, persisted: journal.commands.length + journal.writes.length }, {
            replies: routes.map(() => [400, 'REBUILD_INVALID_REQUEST', undefined]), touched: [], persisted: 0,
        });
    });
}

for (const drift of [false, true]) test(`mounted scoped Preview guidance: ${drift ? 'profile drift' : 'unchanged profiles'}`, async t => {
    const f = stockFixture(EAST, EAST);
    const candidates = f.target.map(({ nodeId, profile, bytes }) => ({ nodeId, profile, config: JSON.parse(bytes) }));
    const installed = f.current.map(({ nodeId, profile, bytes }) => ({ nodeId, profile, config: JSON.parse(bytes) }));
    if (drift) installed[0].config.log = { loglevel: 'debug' };
    const noEffect = () => assert.fail('guidance must not dispatch');
    const service = { execute: input => runRebuild({
        global: fn => fn(async () => true), withNodes: (_ids, fn) => fn(),
        links: async () => f.links,
        build: async () => ({ candidates, extraRelayScoped: true }),
        read: async (nodeId, profile) => installed.find(row => row.nodeId === nodeId && row.profile === profile).config,
        stagePair: noEffect, putPair: noEffect, persistKeys: noEffect, finish: noEffect,
    }, input) };
    const app = await mount(t, service, persistence().operations, {}, { C3_REBUILD_ENABLED: 'true' });
    const response = await app.send(`${base}/rebuild/preview`, { method: 'POST', body: { linkId: FIRST } }).result;
    assert.equal(response.status, 200);
    assert.equal(response.body.allowed, false);
    assert.equal(response.body.transitBlocked, true);
    assert.equal(response.body.transitRefusal, drift ? ordinaryScopedReasons.INSPECTION : ordinaryScopedReasons.EXACT_PROFILES);
    assert.equal(response.body.acceptClientChanges, undefined);
    assert.deepEqual(response.body.previewGuidance, drift ? undefined : { kind: 'no-changes' });
    const confirm = await app.send(`${base}/links/${FIRST}/deploy`, { method: 'POST', body: { expectedPreview: response.body.previewId } }).result;
    assert.equal(confirm.status, 409);
    assert.equal(confirm.body.preview.transitBlocked, true);
    assert.equal(confirm.body.preview.previewGuidance, undefined);
});

async function mountStockScoped(t, prepareNative, { business = false, hostWindow, panelSave = false, faults = {}, fixture } = {}) {
    const previousMode = process.env.NODE_ENV;
    const previousFlag = process.env.C3_REBUILD_CHAIN_APPLY;
    const previousModeFlag = process.env.C3_REBUILD_ENABLED;
    process.env.NODE_ENV = 'production';
    delete process.env.C3_REBUILD_CHAIN_APPLY;
    if (panelSave) process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (previousMode === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = previousMode;
        if (previousFlag === undefined) delete process.env.C3_REBUILD_CHAIN_APPLY;
        else process.env.C3_REBUILD_CHAIN_APPLY = previousFlag;
        if (previousModeFlag === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = previousModeFlag;
    });
    const env = { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.invalid', ENCRYPTION_KEY: 'k'.repeat(32) };
    const fixtureState = { node: faults.state?.node, status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1, tproxyPort: 18000 };
    const f = fixture ?? stockFixture(undefined, panelSave ? undefined : EAST, { ...(panelSave && { inboundTag: 'Exact-Extra-1' }), edit(composition) {
        composition.followRelayStates = faults.state ? [fixtureState] : [];
        for (const card of composition.nodes) {
            card.ssh = { username: 'root', port: 22, machineId: sha(card.ip).slice(0, 32), hostKeySha256: sha(card.ip) };
            if (faults.nativeApi) Object.assign(card.xray, { apiPort: 61000, agentToken: 'fixture-private-agent-token' });
        }
        if (panelSave) {
            const portal = composition.nodes.find(card => card._id === P);
            delete portal.ssh.machineId;
            delete portal.ssh.hostKeySha256;
            portal.ssh.password = 'fixture-encrypted-ssh-password';
            portal.xray.agentToken = 'fixture-agent';
            const inherited = portal.xray.extraInbounds;
            const hydrated = new (require('../../models/hyNodeModel'))(portal).toObject();
            Object.assign(portal, hydrated, { _id: P });
            inherited.splice(0, inherited.length, ...portal.xray.extraInbounds);
            portal.xray.extraInbounds = inherited;
        }
        composition.controlPlaneAddresses.push(...composition.nodes.map(node => node.ip));
    } });
    if (panelSave) f.composition.nodes.find(card => card._id === P).xray.extraInbounds = f.previousExtras;
    const stockTransport = require('../../services/rebuildTransport');
    const bySlot = new Map(f.current.map((row, i) => {
        // Installed MAIN was serialized by the same stock writer that will undo the edit.
        const bytes = business && row.profile === 'main' ? Buffer.from(stockTransport.profileBytes(JSON.parse(row.bytes))) : row.bytes;
        return [`${row.nodeId}:${row.profile}`, { ...row, bytes, sha256: sha(bytes), native: ['1', String(i + 30), '1700000000000'] }];
    }));
    const store = business && dbModel(f.composition.nodes.map(card => ({ ...card, _id: new ObjectId(card._id) })),
        f.links.map(link => ({ ...link, _id: new ObjectId(link._id), portalNode: new ObjectId(link.portalNode),
            bridgeNode: new ObjectId(link.bridgeNode), rebuildApplied: { ...link.rebuildApplied, listener: new ObjectId(link.rebuildApplied.listener) },
            rebuildAppliedMainSha256: bySlot.get(`${link.portalNode}:main`).sha256 })));
    const privateRoot = mkdtempSync(join(tmpdir(), 'scoped-'));
    t.after(() => rmSync(privateRoot, { recursive: true, force: true }));
    const { initializeRebuildMainStorage, inspectRebuildMainStorage } = require('../../services/rebuildMainStorage');
    const PATHS = Object.fromEntries(['journal', 'artifacts'].map(name => [name, join(privateRoot, 'rebuild-main', name)]));
    const peers = new Map(), events = [];
    const machineId = node => f.composition.nodes.find(card => card._id === node).ssh.machineId;
    const relayState = node => ({ ...fixtureState, rebuildMachineId: machineId(node),
        ...faults.state.fields });
    let owner, candidate;
    const noEffect = async () => { events.push('unexpected-effect'); assert.fail('fixture entered an effect'); };
    const modelTransport = (node, identity, verifyMainBinding) => {
        const id = String(node._id);
        assert.ok(store ? store.owner : owner);
        assert.equal(peers.has(id), false, 'one original connector per peer per request');
        const row = profile => bySlot.get(`${id}:${profile}`);
        const transport = {
            async attest(options) {
                events.push('attest');
                faults.attestOptions?.push([id, options]);
                await fixture?.attest?.(id, identity, verifyMainBinding);
            },
            async requireSupportedCore() {},
            ...(fixture && { async requireSupportedCoreIdentity() { return { version: '26.11.9', buildDigest: sha('fixture-core') }; } }),
            async verifyMainConnection(note) {
                const tail = store?.owner?.cutover && faults.journal?.read(store.owner.cutover.scope);
                if (id === faults.offlineNode && (!faults.offlineAfter ||
                    tail && (faults.offlineAfter === 'promote' || tail.pending))) {
                    note?.('connection');
                    throw Object.assign(privateObservationError(), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
                }
                return !faults.unverifiedConnection && peers.get(id) === transport && !!(store ? store.owner : owner);
            },
            async readOrdinaryScopedDirectAuthority() { return 'unverified fixture DIRECT receipt'; },
            mainConnectionIssue() { return peers.get(id) === transport ? undefined : 'closed fixture reader'; },
            async read(profile) {
                faults.profileReads?.push(`${id}:${profile}`);
                if (fixture?.missingProfile === `${id}:${profile}`) {
                    const {readClassicProfile} = require('../../services/classicAppliedConfig');
                    const paths = {main:'/usr/local/etc/xray/config.json',bridge:'/usr/local/etc/xray-bridge/config.json'};
                    return readClassicProfile({exec:async () => ({code:0,stdout:'C3_CLASSIC_PROFILE_ABSENT',stderr:''})},
                        paths[profile],{allowAbsent:profile==='bridge'});
                }
                return JSON.parse(row(profile).bytes);
            },
            async observeMain(command) {
                if (command.includes('import lzma,hashlib,json,select')) {
                    events.push(`python:${id}`);
                    return faults.pythonNode === id ? { code: 1, stderr: privateObservation, stdout: '' }
                        : { code: 0, stderr: '', stdout: '' };
                }
                const withMetadata = command.endsWith('--metadata /usr/local/etc/xray/config.json');
                const profiles = command.endsWith('/usr/local/etc/xray/config.json') ? ['main'] : command.endsWith('/usr/local/etc/xray/config.json /usr/local/etc/xray-bridge/config.json')
                    ? ['main', 'bridge'] : ['bridge'];
                faults.profileReads?.push(...profiles.map(profile => `${id}:${profile}`));
                if (id === P && (faults.pinRead || faults.heldEstate === 'read')) throw privateObservationError();
                return { code: 0, stderr: '', stdout: JSON.stringify(profiles.map(p => {
                    const {sha256, native} = row(p);
                    return [sha256, id === P && (faults.heldEstate === 'generation' && p === 'main' ||
                        faults.generation && events.includes(`raw:${P}:main`))
                        ? [native[0], native[1], '1700000000001'] : native, ...(withMetadata ? [[384, 0, 0]] : [])];
                })) };
            },
            async readOrdinaryScopedProfile(profile, expected) {
                faults.profileReads?.push(`${id}:${profile}`);
                assert.equal(expected, row(profile).sha256);
                events.push(`raw:${node._id}:${profile}`);
                if (id === P && faults.profile === 'throw') throw privateObservationError();
                if (id === P && faults.profile === 'mismatch') return Buffer.from('{}');
                return Buffer.from(row(profile).bytes);
            },
            async checkActivation(options) {
                assert.equal(options.readOnly, true);
                if (faults.activationChecks) faults.activationChecks.push(options);
                else assert.equal(options.reattestRuntime, false);
            },
            stagePair: noEffect, putPair: noEffect,
            ...(fixture && {
                pathController: options => fixture.controller(id, options),
                async inspectFamilyProfile({profile,before,generation}) {
                    assert.equal(generation,row(profile).native.join(':'));
                    assert.ok(before.equals(row(profile).bytes));
                    return fixture.busy && profile === 'main' ? 'main-writer' : true;
                },
                async replaceFamilyProfile({profile,before,after,generation,verify,onDispatch,linkEditId,pathLinkId}) {
                    await verify();
                    const prior = row(profile);
                    assert.ok(prior.bytes.equals(before));
                    assert.equal(generation, prior.native.join(':'));
                    fixture.onReplace?.({ id, profile, linkEditId, pathLinkId });
                    onDispatch();
                    events.push(`family:${id}:${profile}`);
                    if (profile === 'bridge' && fixture.rejectBridge) {
                        const unknown = fixture.rejectBridge === 'lost';
                        throw Object.assign(Error('bridge'), { code: unknown ? 'REBUILD_FAMILY_PROFILE_OUTCOME_UNKNOWN' :
                            'REBUILD_FAMILY_PROFILE_REFUSED', remoteOutcomeUncertain: unknown });
                    }
                    Object.assign(prior, {bytes: Buffer.from(after), sha256: sha(after),
                        native: ['1', prior.native[1], String(Number(prior.native[2])+1)]});
                    return true;
                },
                async checkFamilyReadiness(input) {
                    events.push(`ready:${id}:${input.profile}`);
                    fixture.onReady?.(id, input);
                    return !fixture.failReady || !events.some(event => event.endsWith(':bridge') && event.startsWith('family:'));
                },
            }),
            openOrdinaryScopedMainWindow: hostWindow ? opts => hostWindow({ id, row, opts, store }) : noEffect,
            async close() { assert.ok(store ? store.owner : owner); peers.delete(id); },
        };
        peers.set(id, transport);
        return transport;
    };
    const load = Module._load;
    t.mock.method(Module, '_load', function (name, parent, main) {
        if (parent?.filename.endsWith('/rebuildService.js')) {
            if (name === './rebuildTransport') return { ...stockTransport, createMainApplyTransport: modelTransport,
                ...(faults.state && { createBoundRelayTransport: modelTransport }),
                createTransport: async node => {
                    events.push('legacy-read');
                    return { ...modelTransport(node), ...(!faults.activationChecks && { checkActivation: undefined }) };
                },
                prepareOrdinaryScopedNative: faults.noNativeReader ? undefined : async input => {
                    candidate = input;
                    events.push('native-readiness');
                    return prepareNative(input, noEffect, bySlot);
                } };
            if (faults.state && name === './rebuildRelayEffectAuthority') return {
                async readRelayAuthority() {},
                captureRelayEffect(_env, _store, _snapshot, id) {
                    if (id === faults.state.node) return { binding: { machineId: machineId(id) }, async check() {} };
                },
            };
            if (name === './rebuildRelayAccountInventory' && (faults.accountExits || faults.state)) return {
                ...load.call(this, name, parent, main),
                async readRelayAccountExits() { return new Map(faults.accountExits ? [[R, [{ exit: null }]]] : []); },
            };
            if (name === './rebuildOrdinaryScopedBusiness' && faults.noBusiness) return {};
            if (name === './rebuildOrdinaryScopedBusiness' && !store) return {
                ...load.call(this, name, parent, main),
                inspectOrdinaryScopedBusiness: () => ({ plan: candidate.plan, plannerInput: candidate.images.plannerInput }),
            };
            if (name === './rebuildOrdinaryScopedStageImages' && faults.noStage) return { deriveOrdinaryScopedStageImages() {} };
            if (name === './rebuildMainStorage') return { PATHS, inspectRebuildMainStorage() { inspectRebuildMainStorage(privateRoot); }, initializeRebuildMainStorage() {
                if (faults.businessStorage) throw privateObservationError();
                events.push('storage');
                initializeRebuildMainStorage(privateRoot);
            } };
            if (store && name === './cascadeService') return { _invalidateTopologyCache() { store.trace.push('invalidate-topology'); } };
        }
        return load.call(this, name, parent, main);
    });
    const serviceModule = require.resolve('../../services/rebuildService');
    const stockModule = require.cache[serviceModule];
    let createRebuildService;
    try {
        delete require.cache[serviceModule];
        ({ createRebuildService } = require(serviceModule));
    } finally {
        if (stockModule) require.cache[serviceModule] = stockModule;
        else delete require.cache[serviceModule];
    }
    t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
        maxTimeMS() { return this; },
        sort(order) { assert.deepEqual(order, { _id: 1 }); this.sortById = true; return this; },
        session(session) { assert.equal(session, store.session); this.transaction = session; return this; },
        async lean() {
            const result = rows(this.transaction);
            return this.sortById ? result.sort((a, b) => String(a._id).localeCompare(String(b._id))) : result;
        } });
    const lean = (name, session) => [...(session?.rows ?? store.current)[name].values()].map(row => BSON.deserialize(raw(row)));
    const db = store ? store.Node.db : {};
    const cards = (session, ids) => (store ? lean('nodes', session) : structuredClone(f.composition.nodes))
        .filter(card => !ids || ids.includes(String(card._id)));
    const Node = { ...store?.Node, db, find: filter => query(session => {
        if (!filter?.$or) return cards(session, filter?._id?.$in);
        const [{ _id: { $in: scope } }, { [PIN_FIELD]: { $in: pins } }] = filter.$or;
        return cards(session).filter(card => scope.includes(String(card._id)) || card[PIN_FIELD]?.some(pin => pins.includes(pin)));
    }),
        findOne: ({_id}) => query(session => cards(session).find(card => String(card._id) === String(_id))), updateOne: noEffect };
    const Link = { ...store?.Link, db, find: filter => query(session => {
        const rows = store ? lean('links', session) : structuredClone(f.links);
        if (fixture && filter._id?.$in) return rows.filter(row=>filter._id.$in.map(String).includes(String(row._id)));
        return filter.active === true ? rows.filter(row => row.active === true) : rows;
    }), updateOne: noEffect };
    const State = { db: faults.splitDb ? {} : db, find: filter => query(() => {
        if (!faults.state) return [];
        if (!faults.stateReads) return [relayState(faults.state.node)];
        const nodeIds = filter.node.$in.map(String);
        faults.stateReads.push(nodeIds);
        return nodeIds.includes(faults.state.node) ? [relayState(faults.state.node)] : [];
    }), updateOne: noEffect };
    const locks = { async run(fn, options) {
        assert.equal(owner, undefined);
        owner = { options };
        try { return await fn(async () => !!owner, () => assert.fail('no effect admitted')); }
        finally { owner = undefined; }
    } };
    const service = createRebuildService({ Link, Node, State, L2tpUser: { db }, locks: store ? store.locks : locks, env,
        ...(f.proveIpv6Pair && { proveIpv6Pair: f.proveIpv6Pair }),
        ...(faults.customCompose && { compose: input => require('../../modules/relay-l2tp/services/rebuildTopologyComposer').composeRebuildProfiles(input) }),
        sync: { _getUsersForNode: async card => f.composition.usersByNode[card._id] ?? [] },
        assertNoRelayAccountIntent: async () => assert.ok(store ? store.owner : owner), cache: store ? {
            invalidateAllSubscriptions() { store.trace.push('invalidate-subscriptions'); }, invalidateNodes() { store.trace.push('invalidate-nodes'); },
        } : { invalidateAllSubscriptions: noEffect, invalidateNodes: noEffect } });
    const panel = panelSave ? mountPortalSave(t, store) : undefined;
    const journal = persistence();
    const app = await mount(t, service, journal.operations, Link, env, panel);
    const send = (path, body, id) => app.send(base + path, { method: 'POST', body, id }).result;
    const snapshot = () => ({ links: structuredClone(f.links), nodes: structuredClone(f.composition.nodes),
        profiles: [...bySlot.values()].map(({ bytes, native }) => ({ digest: sha(bytes), native: [...native] })) });
    return { env, f, bySlot, events, send, app, privateRoot, PATHS, snapshot, store, journal, service,
        get candidate() { return candidate; }, get owner() { return store ? store.owner : owner; } };
}

test('mounted incident link Preview does not authorize legacy runtime repair', async t => {
    const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
    const { appliedLink } = require('../../services/rebuildAppliedLink');
    const nodes = [P, R].map((id, i) => ({ _id: id, name: `fixture-${i}`, cascadeRole: i ? 'bridge' : 'portal',
        active: true, type: 'xray', ip: `192.0.2.${i + 1}`, port: 12000 + i,
        xray: { inboundTag: `main-${i}`, transport: 'tcp', security: 'none' } }));
    const desired = { _id: FIRST, portalNode: P, bridgeNode: R, mode: 'reverse', active: true, status: 'deployed',
        priority: 1, tunnelPort: 15001, tunnelTransport: 'tcp', tunnelSecurity: 'none', tunnelEncryption: 'none',
        tunnelUuid: '00000000-0000-4000-8000-000000000042' };
    const composition = { nodes, links: [desired], usersByNode: {}, followRelayStates: [], controlPlaneAddresses: ['panel.invalid'] };
    const current = composeRebuildProfiles(composition).map(({ config, ...row }) => ({ ...row, bytes: Buffer.from(JSON.stringify(config)) }));
    const link = { ...desired, rebuildApplied: appliedLink(desired) };
    const activationChecks = [];
    const mounted = await mountStockScoped(t, () => assert.fail('no candidate write'), {
        fixture: { composition, current, links: [link] }, faults: { activationChecks },
    });
    const before = mounted.snapshot();
    const ordinary = await mounted.send('/rebuild/preview', { linkId: FIRST });
    assert.equal(ordinary.status, 200, ordinary.body.error?.code);
    assert.ok(activationChecks.length > 0 && activationChecks.every(check => check.reattestRuntime === true));
    const calls = activationChecks.length;
    const incident = await mounted.send('/rebuild/preview', { nodeId: P, linkId: FIRST, intent: 'incident-link-observation' });
    assert.equal(incident.status, 200, incident.body.error?.code);
    assert.equal(incident.body.previewId, undefined);
    assert.deepEqual(activationChecks.slice(calls), Array(calls).fill({ readOnly: true, reattestRuntime: false }));
    assert.deepEqual(mounted.snapshot(), before);
    assert.equal(mounted.owner, undefined);
});

// The panel and Rebuild handlers use the same BSON store and writer lock.
function mountPortalSave(t, store) {
    const Node = require('../../models/hyNodeModel');
    const Link = require('../../models/cascadeLinkModel');
    const { REBUILD_LOCK_COLLECTION } = require('../../services/rebuildLocks');
    const { collectionName } = require('../../services/rebuildRelayDirectory');
    const original = Node.db.collection;
    t.mock.method(Node.db, 'collection', function (name, ...args) {
        if (name === REBUILD_LOCK_COLLECTION) return store.Node.db.collection(name);
        if (name === collectionName) return { async findOne() { assert.ok(store.owner); return null; } };
        if (name === Node.collection.name) return {
            async findOne({ _id }, options) {
                assert.equal(options.readConcern.level, 'majority');
                const row = store.current.nodes.get(String(_id));
                return row ? BSON.deserialize(raw(row)) : null;
            },
            async updateOne({ _id, $expr }, { $set }, options) {
                assert.ok(store.owner);
                assert.equal(options.writeConcern.w, 'majority');
                const row = store.current.nodes.get(String(_id));
                assert.ok(row);
                const get = path => path.slice(1).split('.').reduce((value, key) => value?.[key], BSON.deserialize(raw(row)));
                const matches = $expr.$and.every(({ $eq: [field, value] }) => typeof field === 'string'
                    ? Object.is(get(field), value.$literal) : value === 'missing' && get(field.$type) === undefined);
                if (!matches) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
                assert.deepEqual(Object.keys($set).sort(), ['machineId', 'sshHostKeySha256']);
                Object.assign(row, $set);
                store.trace.push(`portal-enroll:${P}`);
                return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
            },
        };
        return original.call(this, name, ...args);
    });
    const same = (left, right) => String(left) === String(right);
    const matches = (row, filter) => Object.entries(filter).every(([key, value]) => {
        if (value?.$in) return value.$in.some(id => same(row[key], id));
        return same(row[key], value);
    });
    const collection = name => {
        const read = filter => [...store.current[name].values()].map(row => BSON.deserialize(raw(row))).filter(row => matches(row, filter));
        return {
            async findOne(filter) { assert.ok(store.owner); return read(filter)[0] ?? null; },
            find(filter) { assert.ok(store.owner); return { async toArray() { return read(filter); } }; },
        };
    };
    const replace = (model, methods) => {
        const { collection, buffer } = model.collection;
        Object.assign(model.collection, { collection: methods, buffer: false });
        t.after(() => Object.assign(model.collection, { collection, buffer }));
    };
    replace(Link, collection('links'));
    replace(Node, { ...collection('nodes'), async updateOne(filter, update, options) {
        assert.ok(store.owner);
        assert.equal(options.writeConcern.w, 'majority');
        assert.equal(String(filter._id), P);
        const row = store.current.nodes.get(P);
        assert.ok(matches(row, filter));
        const write = (path, value, remove = false) => {
            const keys = path.split('.'), key = keys.pop();
            const parent = keys.reduce((doc, part) => doc[part] ??= {}, row);
            if (remove) delete parent[key]; else parent[key] = value;
        };
        for (const [path, value] of Object.entries(update.$set ?? {})) write(path, value);
        for (const path of Object.keys(update.$unset ?? {})) write(path, undefined, true);
        for (const [key, value] of Object.entries(update.$inc ?? {})) row[key] = Number(row[key] ?? 0) + value;
        store.trace.push(`panel-save:${P}`);
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    } });
    const cache = require('../../services/cacheService');
    for (const method of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) t.mock.method(cache, method, async () => {});
    t.mock.method(require('../../services/syncService'), 'schedulePush', () => store.trace.push('scheduled-sync'));
    const { i18nMiddleware } = require('../../middleware/i18n');
    const { requireAuth } = require('../panel/helpers');
    return app => app.use('/panel', requireAuth, i18nMiddleware, require('../panel/nodes'));
}

test('mounted portal Save → scoped Preview requires a complete identity on the selected portal', { timeout: 10000 }, async t => {
    const addresses = { fallbackIP: '192.0.2.254', geoIPs: { 'geoip:ru': '198.51.100.7' } };
    const mounted = await mountStockScoped(t, ({ plan }, noEffect) => ({
        addresses, binding: sha('fixture native preflight'), bootstraps: new Map(plan.steps.map(({ nodeId }) => [nodeId, {}])),
        readHost: noEffect, testMain: noEffect, verifyReconciled: noEffect, verifyOpening: noEffect, async verifyPreviewOpening() {},
    }), { business: true, panelSave: true });
    const { app, send, events, store, privateRoot } = mounted;
    const readCard = () => BSON.deserialize(raw(store.current.nodes.get(P)));
    const portal = readCard();
    assert.equal(Object.hasOwn(portal, PIN_FIELD), false);
    assert.equal(portal.ssh.machineId == null, true);
    assert.equal(portal.ssh.hostKeySha256 == null, true);
    const form = new URLSearchParams({ name: portal.name, ip: portal.ip, port: portal.port, active: 'on', type: 'xray', cascadeRole: 'portal' });
    for (const [index, extra] of portal.xray.extraInbounds.entries()) {
        for (const key of ['id', 'port', 'inboundTag', 'transport', 'security', 'flow']) form.append(`xray_extra_${key}`, extra[key]);
        form.append('xray_extra_exitLinkId', index === 0 ? `relay:${EAST}` : extra.exitLinkId ? `keep:${extra.exitLinkId}` : '');
    }
    const save = await app.send(`/panel/nodes/${P}`, { method: 'POST', body: form }).result;
    assert.deepEqual([save.status, save.headers.location], [302, '/panel/nodes']);
    assert.equal(store.trace.filter(event => event === `panel-save:${P}`).length, 1);
    const saved = readCard();
    assert.equal(saved.xray.extraInbounds[0].relayExitNodeId, EAST);
    assert.deepEqual(saved.xray.extraInbounds.slice(1), portal.xray.extraInbounds.slice(1));
    assert.deepEqual(saved[publicationField], portal[publicationField]);
    const pathPins = [FIRST, MIDDLE, EAST_EDGE, GEO_EDGE];
    assert.deepEqual(saved[PIN_FIELD], [...pathPins, ...pathPins.map(id => `draft:${id}`)].sort());
    assert.ok(!store.trace.includes('scheduled-sync'));

    const preview = () => send('/rebuild/preview', { nodeId: P });
    const estate = () => ({
        rows: [...store.current.nodes.values(), ...store.current.links.values()].map(raw),
        profiles: mounted.snapshot().profiles,
    });
    const before = estate();
    const refusal = await preview();
    assert.equal(refusal.status, 200, refusal.body.error?.code);
    assert.deepEqual([refusal.body.allowed, refusal.body.transitBlocked], [false, true]);
    assert.equal(events.includes('native-readiness'), false);
    assert.equal(refusal.body.transitRefusal, 'REBUILD_PORTAL_IDENTITY_REQUIRED');
    assert.equal(refusal.body.clientChangesConfirmable, undefined);
    assert.deepEqual(estate(), before);

    const ssh = store.current.nodes.get(P).ssh;
    ssh.machineId = sha('enrolled portal').slice(0, 32);
    assert.equal((await preview()).body.transitRefusal, 'REBUILD_PORTAL_IDENTITY_REQUIRED');
    delete ssh.machineId;
    const machineId = sha('enrolled portal').slice(0, 32);
    const sshHostKeySha256 = sha('enrolled portal public host key');
    const enrollment = `/panel/nodes/${P}/portal-identity`;
    const reads = [];
    t.mock.method(require('../../services/rebuildRelayIdentityProbe'), 'createRelayIdentityProbe', () => ({
        async probeKey(node) {
            assert.ok(store.owner);
            assert.equal(node.ssh.password, undefined);
            reads.push('key');
            return { sshHostKeySha256 };
        },
        async readMachine(node, expectedKey) {
            assert.ok(store.owner);
            assert.equal(expectedKey, sshHostKeySha256);
            assert.equal(node.ssh.password, 'fixture-encrypted-ssh-password');
            reads.push('machine');
            return machineId;
        },
    }));
    const unbound = await app.send(enrollment).result;
    assert.equal(unbound.status, 200);
    assert.equal(unbound.body.status, 'unbound');
    const enrolled = await app.send(enrollment, { method: 'POST', ifMatch: unbound.body.endpointTag,
        body: { sshHostKeySha256: `SHA256:${Buffer.from(sshHostKeySha256, 'hex').toString('base64').slice(0, -1)}` } }).result;
    assert.deepEqual([enrolled.status, enrolled.body], [200, { nodeId: P, status: 'pinned' }]);
    assert.equal((await app.send(enrollment).result).body.status, 'pinned');
    assert.deepEqual(reads, ['key', 'machine']);
    assert.equal(store.trace.filter(event => event === `portal-enroll:${P}`).length, 1);
    assert.deepEqual(readCard(), { ...saved, machineId, sshHostKeySha256 });
    const sibling = [...store.current.nodes.values()].find(row => row.cascadeRole === 'bridge').ssh;
    const oldKey = sibling.hostKeySha256;
    delete sibling.hostKeySha256;
    const blocked = await preview();
    assert.deepEqual([blocked.status, blocked.body.allowed, blocked.body.transitBlocked, blocked.body.transitRefusal],
        [200, false, true, 'REBUILD_SCOPED_PEER_IDENTITY_REQUIRED']);
    sibling.hostKeySha256 = oldKey;
    const accepted = await preview();
    assert.equal(accepted.status, 200, accepted.body.error?.code);
    assert.equal(accepted.body.allowed, true);
    assert.equal(accepted.body.transitRefusal, undefined);
    assert.equal(accepted.body.transitBlocked, undefined);
    assert.equal(events.filter(event => event === 'native-readiness').length, 1);

    // The refused Preview never minted an ordinary-scoped Apply token.
    const rejectedToken = await send('/topology/deploy', { nodeId: P, expectedPreview: refusal.body.previewId }, randomUUID());
    assert.deepEqual([rejectedToken.status, rejectedToken.body.applyOutcome], [409, 'not-dispatched']);
    delete store.current.nodes.get(P).sshHostKeySha256;
    const beforeConfirm = estate();
    const id = randomUUID();
    const confirm = await send('/topology/deploy', { nodeId: P, expectedPreview: accepted.body.previewId }, id);
    assert.equal(confirm.status, 409);
    assert.equal(confirm.body.error?.reason, 'REBUILD_PORTAL_IDENTITY_REQUIRED');
    assert.match(confirm.body.error.message, /«Закрепить идентичность узла»/);
    assert.equal(confirm.body.preview?.transitRefusal, 'REBUILD_PORTAL_IDENTITY_REQUIRED');
    assert.equal(confirm.body.applyOutcome, 'not-dispatched');
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
    assert.equal(events.filter(event => event === 'native-readiness').length, 1);
    assert.ok(!events.includes('unexpected-effect') && !events.includes('storage'));
    assert.deepEqual(readdirSync(privateRoot), []);
    assert.deepEqual(store.commits, []);
    assert.equal(mounted.owner, undefined);
    assert.deepEqual(estate(), beforeConfirm);

    // Pass the unmodified HTTP report and typed confirmation error into the
    // shipped dialog, using the asset revision emitted by the actual partial.
    const lang = 'ru', locales = require('../../locales/ru.json');
    const { t: translate } = require('../../middleware/i18n');
    const root = join(__dirname, '../../..');
    const html = await require('ejs').renderFile(join(root, 'views/partials/rebuild-preview.ejs'),
        { lang, locales, modernMap: false, t: key => translate(key, lang) });
    const elements = new Map([...html.matchAll(/id="(rebuildPreview\w*)"/g)].map(([, id]) => [id, {}]));
    const get = (suffix = '') => elements.get('rebuildPreview' + suffix);
    const context = { document: { getElementById: id => elements.get(id) } };
    context.window = context;
    get().showModal = () => { get().open = true; };
    get().close = () => { get().open = false; get().onclose(); };
    const [, asset, revision] = html.match(/<script src="(\/js\/rebuild-preview\.js)\?v=([a-f0-9]{16})"/);
    const code = readFileSync(join(root, 'public', asset));
    assert.equal(sha(code).slice(0, 16), revision);
    runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    runInNewContext(code.toString('utf8'), context);
    const dialog = context.C3RebuildPreview;
    const approval = dialog.confirmDeploy({ report: refusal.body, removing: false, lookupNode: () => null });
    assert.equal(get().open, true);
    assert.equal(get('Warning').hidden, false);
    assert.match(get('Warning').textContent, /«Закрепить идентичность узла»/);
    assert.equal(get('Apply').hidden, true);
    get('Apply').onclick();
    assert.equal(get().open, true);
    get('Cancel').onclick();
    assert.equal(await approval, null);
    const described = dialog.describeApplyFailure(confirm.status, { ...confirm.body.error, message: 'raw server text' });
    assert.equal(described.message, locales.network.rebuildPreview.portalIdentityRequired);
});

test('mounted stock service passes exact MAIN and BRIDGE bytes and native generations to path readiness', async t => {
    const mounted = await mountStockScoped(t, () => { throw new Error('fixture stops before the affirmative native proof'); });
    const { env, f, bySlot, events, send } = mounted;
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(preview.status, 200);
    const report = preview.body, { candidate } = mounted;
    assert.equal(report.allowed, false);
    assert.equal(report.transitBlocked, true);
    assert.equal(report.transitRefusal, 'REBUILD_ORDINARY_SCOPED_NATIVE_READINESS');
    assert.equal(events.at(-1), 'native-readiness');
    assert.equal(events.filter(value => value.startsWith('raw:')).length, f.current.length);
    for (const row of candidate.images.plannerInput.before) assert.deepEqual(row.bytes, bySlot.get(`${row.nodeId}:${row.profile}`).bytes);
    for (const row of candidate.images.cas.before) assert.equal(row.generation, bySlot.get(`${row.nodeId}:${row.profile}`).native.join(':'));
    assert.equal(candidate.inboundTag, tag);
    assert.equal(candidate.transports.size, 0, 'all original readers were disposed before HTTP returned');
    const confirm = await send(`/links/${FIRST}/deploy`, { expectedPreview: report.previewId }, randomUUID());
    assert.deepEqual([confirm.status, confirm.body.error.reason, confirm.body.preview.transitRefusal, confirm.body.applyOutcome],
        [409, ordinaryScopedReasons.CONFIRMATION_REQUIRED, ordinaryScopedReasons.CONFIRMATION_REQUIRED, 'not-dispatched']);
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);
    assert.ok(!events.includes('unexpected-effect'));
    for (const flag of ['', '0', '1']) {
        env.C3_REBUILD_CHAIN_APPLY = flag;
        const disabled = await send('/rebuild/preview', { linkId: FIRST });
        assert.equal(disabled.status, 200);
        assert.equal(disabled.body.allowed, false);
        assert.equal(disabled.body.transitRefusal, 'REBUILD_ORDINARY_SCOPED_MODE');
        assert.equal(disabled.body.scopedModeIssue, 'chain');
    }
    delete env.C3_REBUILD_CHAIN_APPLY;
    for (const target of [env, process.env]) {
        for (const [mode, issue] of [['test', 'test'], ['development', 'development'], ['', 'empty'], ['private-fixture-value', 'other']]) {
            target.NODE_ENV = mode;
            const disabled = await send('/rebuild/preview', { linkId: FIRST });
            assert.equal(disabled.status, 200);
            assert.equal(disabled.body.allowed, false);
            assert.equal(disabled.body.transitRefusal, ordinaryScopedReasons.MODE);
            assert.equal(disabled.body.scopedModeIssue, issue);
            assert.ok(!JSON.stringify(disabled.body).includes('private-fixture-value'));
        }
        target.NODE_ENV = 'production';
    }
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);
});

test('mounted stock Preview without NODE_ENV reaches the same native gate without mutating process mode', async t => {
    const { env, events, send } = await mountStockScoped(t, () => { throw new Error('stop before native proof'); });
    delete process.env.NODE_ENV;
    delete env.NODE_ENV;
    const { status, body } = await send('/rebuild/preview', { nodeId: P });
    assert.equal(status, 200);
    assert.equal(body.allowed, false);
    assert.equal(body.transitRefusal, ordinaryScopedReasons.NATIVE_READINESS);
    assert.equal(Object.hasOwn(body, 'scopedModeIssue'), false);
    assert.equal(events.at(-1), 'native-readiness');
    assert.ok(!events.includes('unexpected-effect'));
    assert.equal(Object.hasOwn(process.env, 'NODE_ENV'), false);
});

test('mounted Preview and Apply agree on fixed native refusal steps and journal only the safe projection', async t => {
    const native = require('../../services/rebuildOrdinaryScopedNative');
    let fault;
    const mounted = await mountStockScoped(t, (input, noEffect, bySlot) => {
        if (!fault) return nativeReady(input, noEffect);
        for (const [id, transport] of input.transports) {
            const card = input.composition.nodes.find(card => String(card._id) === id);
            const main = bySlot.get(`${id}:main`);
            const flows = [card.xray.inboundTag, ...(card.xray.extraInbounds ?? []).map(row => row.inboundTag)].map(name => [name, '']);
            transport.checkMainRoutingService = async () => true;
            transport.observeMain = async command => {
                if (command.includes('inboundusercount')) return { code: 0, stderr: '', stdout: JSON.stringify({ roster: privateObservation }) };
                assert.match(command, /agent-config-pin$/);
                if (fault === 'MAIN_OBSERVE_EXEC') throw Object.assign(privateObservationError(), {
                    detail: { code: 'PATH_SYSTEMD', nodeId: R, raw: privateObservation },
                });
                if (fault === 'MAIN_OBSERVE_XRAY_UNIT') return { code: 70, stderr: '', stdout: 'observe-xray-unit\n' };
                const agentConfig = ['1', '2', '3'];
                return { code: 0, stderr: '', stdout: JSON.stringify({ main: main.sha256, metadata: [420, 0, 0],
                    generation: main.native, xray: [100, 'a'.repeat(32)], agent: [200, 'b'.repeat(32), 300], agentConfig,
                    agentConfigPin: { sha256: sha('fixture-private agent config'), generation: agentConfig, metadata: [384, 0, 0] },
                    token: sha(card.xray.agentToken), tls: true, flows }) };
            };
        }
        return native.prepareOrdinaryScopedNative(input);
    }, { faults: { nativeApi: true } });
    const { send, app, journal, events } = mounted;
    const before = mounted.snapshot();
    const approved = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(approved.status, 200);
    assert.equal(approved.body.allowed, true);
    assert.equal(approved.body.transitRefusal, undefined);
    for (fault of ['MAIN_OBSERVE_EXEC', 'MAIN_OBSERVE_XRAY_UNIT', 'USERS_RPC_ROSTER']) {
        const previewId = randomUUID(), applyId = randomUUID();
        const expected = { code: ordinaryScopedReasons.NATIVE_READINESS, detail: { code: fault, nodeId: P } };
        const refusal = await send('/rebuild/preview', { linkId: FIRST }, previewId);
        assert.deepEqual([refusal.status, refusal.body.allowed, refusal.body.transitBlocked, refusal.body.transitRefusal], [200, false, true, expected]);
        const confirm = await send(`/links/${FIRST}/deploy`, { expectedPreview: approved.body.previewId }, applyId);
        assert.deepEqual([confirm.status, confirm.body.error.reason, confirm.body.preview.transitRefusal, confirm.body.transitRefusal, confirm.body.applyOutcome],
            [409, expected.code, expected, expected, 'not-dispatched']);
        assert.deepEqual((await app.status(applyId)).body, { operationId: applyId, status: 'not-dispatched' });
        for (const [kind, id, http] of [['preview', previewId, refusal], ['apply', applyId, confirm]]) {
            const polled = await app.poll(id);
            assert.deepEqual([polled.status, polled.body.kind, polled.body.status, polled.body.transitRefusal], [200, kind, 'failed', expected]);
            assert.deepEqual(journal.rows.get(id).transitRefusal, expected);
            assert.doesNotMatch(JSON.stringify([http.body, polled.body, journal.rows.get(id).transitRefusal]), /fixture-private|UNLISTED/);
            const foreign = await app.poll(id, 'other');
            assert.equal(foreign.status, 503, 'the fixture has no Mongo membership fallback');
            assert.doesNotMatch(JSON.stringify(foreign.body), /transitRefusal|fixture-private/);
            assert.equal(await journal.newStore().get(id, 'f'.repeat(64)), null);
        }
    }
    assert.equal(events.filter(event => event === 'native-readiness').length, 7);
    assert.ok(!events.includes('unexpected-effect') && !events.includes('storage'));
    assert.equal(mounted.owner, undefined);
    assert.deepEqual(mounted.snapshot(), before);
    assert.deepEqual(readdirSync(mounted.privateRoot), []);
});

const addresses = { fallbackIP: '192.0.2.254', geoIPs: { 'geoip:ru': '198.51.100.7' } };
const nativeReady = ({ plan }, noEffect) => ({ binding: plan.planDigest, addresses,
    bootstraps: new Map(plan.steps.map(({ nodeId }) => [nodeId, {}])),
    readHost: noEffect, testMain: noEffect, verifyReconciled: noEffect, verifyOpening: noEffect, async verifyPreviewOpening() {} });

test('mounted node Preview retains only closed opening checks and does not dispatch', async t => {
    const code = ordinaryScopedReasons.WINDOW_READINESS;
    const detail = { code: 'SCOPE:ACQUIRE', reason: 'OPEN', nodeId: P };
    const check = 'cc-agent.service:UnitFile';
    let extra;
    const m = await mountStockScoped(t, (...args) => ({ ...nativeReady(...args), async verifyPreviewOpening() {
        throw markScopeFailure(privateObservationError(), { ...detail, ...extra, raw: privateObservation });
    } }));
    const before = m.snapshot();
    for (const [fields, expected] of [
        [{ check, checks: [check] }, { check, checks: [check] }],
        [{ check: 'agent-config' }, { check: 'agent-config' }],
        [{ checkId: 'runtime-proof-users' }, { checkId: 'runtime-proof-users' }],
        [{ checkId: privateObservation }, {}],
        [{ checkId: 'runtime-proof-route', check: 'agent-config' }, {}],
        [{ check, checks: [check, privateObservation] }, {}],
    ]) {
        extra = fields;
        const preview = await m.send('/rebuild/preview', { nodeId: P });
        assert.deepEqual([preview.status, preview.body.allowed, preview.body.transitBlocked], [200, false, true]);
        assert.deepEqual(preview.body.transitRefusal, { code, detail: { ...detail, ...expected } });
        assert.ok(!JSON.stringify(preview.body).includes(privateObservation));
    }
    assert.deepEqual(m.snapshot(), before);
    assert.ok(!m.events.includes('unexpected-effect') && !m.events.includes('storage'));
    assert.deepEqual(readdirSync(m.privateRoot), []);
});

test('mounted Preview and Apply identify missing Python stdlib on a chain peer before opening any window', async t => {
    const faults = {};
    const m = await mountStockScoped(t, nativeReady, { faults });
    const before = m.snapshot();
    const approved = await m.send('/rebuild/preview', { linkId: FIRST });
    assert.equal(approved.body.allowed, true);
    assert.ok(m.events.includes(`python:${P}`) && m.events.includes(`python:${R}`));
    // Fail on a non-portal so a portal-only probe cannot satisfy the test.
    faults.pythonNode = R;
    const previewId = randomUUID(), applyId = randomUUID();
    const preview = await m.send('/rebuild/preview', { linkId: FIRST }, previewId);
    const apply = await m.send(`/links/${FIRST}/deploy`, { expectedPreview: approved.body.previewId }, applyId);
    const code = 'REBUILD_NODE_PYTHON_STDLIB_MISSING';
    const detail = { code, nodeId: R };
    const refusal = { code, detail };
    assert.deepEqual([preview.status, preview.body.allowed, preview.body.transitRefusal], [200, false, refusal]);
    assert.deepEqual([apply.status, apply.body.error.code, apply.body.error.nodeId, apply.body.transitRefusal, apply.body.applyOutcome],
        [409, code, R, refusal, 'not-dispatched']);
    assert.equal(apply.body.error.message, 'На узле не хватает стандартной библиотеки Python (пакет python3 / libpython3-stdlib)');
    for (const id of [previewId, applyId]) assert.deepEqual((await m.app.poll(id)).body.transitRefusal, refusal);
    assert.doesNotMatch(JSON.stringify([preview.body, apply.body]), /fixture-private/);
    assert.ok(!m.events.includes('storage') && !m.events.includes('unexpected-effect'));
    assert.deepEqual(m.snapshot(), before);
});
const editObserved = (mounted, edit) => {
    const row = mounted.bySlot.get(`${P}:main`);
    const config = JSON.parse(row.bytes);
    edit(config);
    row.bytes = Buffer.from(JSON.stringify(config));
    row.sha256 = sha(row.bytes);
};

for (const [step, faults, setup, selector, prepare] of [
    ['STOCK_DEPENDENCIES', { customCompose: true }],
    ['ENCRYPTION_KEY', {}, m => { delete m.env.ENCRYPTION_KEY; }],
    ['NATIVE_READER', { noNativeReader: true }],
    ['DATABASE', { splitDb: true }],
    ['LINK_KEYS', {}, m => { delete m.f.links[0].tunnelEncryption; }],
    ['ACCOUNT_EXITS', { accountExits: true }],
    ['ACCOUNT_MAPS', { state: { node: R, fields: { [accountMapField]: [] } } }],
    ['ACCOUNT_SCOPE', {}, m => editObserved(m, c => { c.routing.rules.push({ inboundTag: ['relay-l2tp-x-fixture'] }); })],
    ['CLIENT_AUTHORITY', { state: { node: R, fields: { routingMode: 'route-group' } } }],
    ['REQUEST', {}, undefined, {}],
    ['ANCHOR', {}, m => {
        m.f.links.length = 0;
        for (const inbound of m.f.composition.nodes[0].xray.extraInbounds) {
            delete inbound.exitLinkId;
            delete inbound.relayExitNodeId;
        }
        m.f.composition.nodes[0][PIN_FIELD] = [FIRST];
    }, { nodeId: P }],
    ['COMPONENT_SCOPE', {}, m => {
        m.f.links = m.f.links.filter(row => row.portalNode === P && row.bridgeNode === LOCAL);
        delete m.f.composition.nodes[0].xray.extraInbounds[0].relayExitNodeId;
        m.f.composition.nodes[0][PIN_FIELD] = [FIRST];
    }, { nodeId: P }],
    ['REMOVED_LINKS', {}, m => { m.f.links.find(row => row.bridgeNode === LOCAL && row.mode === 'forward').rebuildDelete = true; }],
    ['EXACT_PROFILES', {}, m => {
        for (const row of m.f.target) Object.assign(m.bySlot.get(`${row.nodeId}:${row.profile}`), { bytes: row.bytes, sha256: sha(row.bytes) });
    }],
    ['MEMBERSHIP', {}, m => editObserved(m, c => { c.inbounds = c.inbounds.filter(i => i.tag !== tag); })],
    ['PROTECTED_CLIENTS', {}, m => editObserved(m, c => { c.inbounds.find(i => i.tag === tag).port += 100; })],
    ['CLIENT_SAFETY', {}, m => editObserved(m, c => { c.api.services = []; })],
    ['PREDECESSOR', {}, undefined, { nodeId: R }],
    ['RELAY_PEERS', { state: { node: R, fields: { rebuildMachineId: undefined, rebuildInstallToken: 'fixture' } } }],
    ['BUSINESS_READINESS', { noBusiness: true }],
    ['AUTHORITY_OBSERVATION', { unverifiedConnection: true }],
    ['DIRECT_AUTHORITY', { state: { node: R } }],
    ['PROFILE_PINS', { pinRead: true }],
    ['PROFILE_PREIMAGE', { profile: 'mismatch' }],
    ['PROFILE_PREIMAGE', { profile: 'throw' }],
    ['PROFILE_GENERATION', { generation: true }],
    ['STAGE_IMAGES', { noStage: true }],
    ['NATIVE_READINESS', {}, undefined, undefined, () => undefined],
    ['PATH_READINESS', {}, undefined, undefined, (...args) => ({ ...nativeReady(...args), addresses: {} })],
    ['WINDOW_READINESS', {}, undefined, undefined, (...args) => ({ ...nativeReady(...args), bootstraps: new Map() })],
]) {
    test(`mounted ordinary scoped refusal at ${step}${faults.profile ? ` (${faults.profile})` : ''}`, async t => {
        const m = await mountStockScoped(t, prepare ?? nativeReady, { faults });
        setup?.(m);
        const before = m.snapshot();
        if (step === 'REQUEST') {
            // The same anchor is eligible when selected explicitly. An unselected
            // Preview resolves it under the router's existing global lock.
            const explicit = await m.send('/rebuild/preview', { linkId: FIRST });
            assert.deepEqual([explicit.status, explicit.body.allowed, explicit.body.transitRefusal], [200, true, undefined]);
            assert.ok(m.events.includes('native-readiness'));
        }
        const eventStart = m.events.length;
        const preview = await m.send('/rebuild/preview', selector ?? { linkId: FIRST });
        const code = `REBUILD_ORDINARY_SCOPED_${step}`;
        const reason = step === 'NATIVE_READINESS' ? { code, detail: { code: 'NATIVE_RESULT', nodeId: P } } : code;
        assert.deepEqual([preview.status, preview.body.allowed, preview.body.transitBlocked, preview.body.transitRefusal],
            [200, false, true, reason], preview.body.error?.code);
        if (step === 'REQUEST') {
            assert.equal(preview.body.removal, undefined);
            assert.ok(!m.events.slice(eventStart).includes('native-readiness'));
            assert.equal(m.owner, undefined);
        }
        assert.doesNotMatch(JSON.stringify(preview.body), /fixture-private observation payload|REBUILD_ORDINARY_SCOPED_UNLISTED/);
        assert.ok(!m.events.includes('unexpected-effect') && !m.events.includes('storage'));
        assert.deepEqual(readdirSync(m.privateRoot), []);
        assert.deepEqual(m.snapshot(), before);
    });
}

test('mounted removal Preview refuses an extra-inbound Geo dependency on the portal', async t => {
    const m = await mountStockScoped(t, nativeReady);
    const before = m.snapshot();
    const preview = await m.send('/rebuild/preview', { linkId: GEO_EDGE, remove: true });
    const code = 'REBUILD_EXIT_IN_USE';
    assert.deepEqual([preview.status, preview.body], [409, {
        error: { code, removalRefusal: { code, nodeId: P, nodeName: 'fixture-0' } },
    }]);
    assert.deepEqual(m.events, []);
    assert.equal(m.owner, undefined);
    assert.deepEqual(readdirSync(m.privateRoot), []);
    assert.deepEqual(m.snapshot(), before);
});

for (const [step, outerCode, loseAuthority] of [
    ['SCOPE_MISSING', 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', m => {
        delete m.f.composition.nodes[0].xray.extraInbounds[0].relayExitNodeId;
    }],
    ['ACCOUNT_SCOPE', 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY', m => {
        editObserved(m, c => { c.routing.rules.push({ inboundTag: ['relay-l2tp-x-fixture'] }); });
    }],
    ['NATIVE_READINESS', 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', (_m, refuseNative) => refuseNative()],
]) {
    test(`mounted ordinary scoped Confirm at ${step} is localized, read-only and fenced against replay`, async t => {
        let ready = true;
        const m = await mountStockScoped(t, (...args) => {
            if (!ready) throw privateObservationError();
            return nativeReady(...args);
        });
        const preview = await m.send('/rebuild/preview', { nodeId: P });
        assert.equal(preview.body.allowed, true);
        loseAuthority(m, () => { ready = false; });
        const before = m.snapshot();
        const reason = ordinaryScopedReasons[step];
        for (const lang of ['ru', 'en', 'zh-CN']) {
            const id = randomUUID();
            const issue = () => m.app.send(`${base}/topology/deploy`, { method: 'POST', id, lang,
                body: { nodeId: P, expectedPreview: preview.body.previewId } }).result;
            const confirm = await issue();
            assert.equal(confirm.status, 409);
            assert.deepEqual(confirm.body.error, { code: outerCode, reason, retryAllowed: false, outcome: 'not-dispatched',
                message: require(`../../locales/${lang}.json`).network.rebuildPreview.ordinaryScopedRefusals[reason] });
            assert.deepEqual([confirm.body.preview.transitBlocked, confirm.body.preview.transitRefusal, confirm.body.applyOutcome],
                [true, reason, 'not-dispatched']);
            assert.equal(confirm.body.operationId, id);
            assert.deepEqual((await m.app.status(id)).body, { operationId: id, status: 'not-dispatched' });
            assert.doesNotMatch(JSON.stringify(confirm.body), /fixture-private observation payload|REBUILD_ORDINARY_SCOPED_UNLISTED/);
            const count = m.events.length;
            const duplicate = await issue();
            assert.deepEqual([duplicate.status, duplicate.body.error.code], [409, 'REBUILD_APPLY_ID_IN_USE']);
            assert.equal(m.events.length, count);
        }
        assert.ok(!m.events.includes('unexpected-effect') && !m.events.includes('storage'));
        assert.deepEqual(readdirSync(m.privateRoot), []);
        assert.deepEqual(m.snapshot(), before);
    });
}

test('mounted forward Preview accepts the prepared receiver and stale Confirm stays read-only', { timeout: 10000 }, async t => {
    const addresses = { fallbackIP: '192.0.2.254', geoIPs: { 'geoip:ru': '198.51.100.7' } };
    let admission = 'opening generation';
    const mounted = await mountStockScoped(t, ({ plan }, noEffect) => ({
        addresses, binding: sha(admission), bootstraps: new Map(plan.steps.map(({ nodeId }) => [nodeId, {}])),
        readHost: noEffect, testMain: noEffect, verifyReconciled: noEffect, verifyOpening: noEffect, async verifyPreviewOpening() {},
    }));
    const { app, send, events, privateRoot } = mounted;
    const before = mounted.snapshot();
    const preview = await send('/rebuild/preview', { nodeId: P });
    assert.equal(preview.status, 200);
    assert.equal(preview.body.allowed, true);
    assert.match(preview.body.previewId, /^[a-f0-9]{128}$/);
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);

    const { plannerInput } = mounted.candidate.images;
    const main = estate => JSON.parse(estate.find(row => row.nodeId === P && row.profile === 'main').bytes);
    const switched = main(plannerInput.switched);
    const next = switched.routing.rules.find(rule => rule.ruleTag === plannerInput.ruleTag).outboundTag;
    const listenerTag = `fwd-hop-${next.slice(4)}`;
    assert.match(next, /^fwd-[a-f0-9]{8}$/);
    assert.equal(switched.outbounds.filter(outbound => outbound.tag === next).length, 1);
    assert.equal(main(plannerInput.prepared).outbounds.filter(outbound => outbound.tag === next).length, 0);
    assert.equal(plannerInput.prepared.flatMap(row => JSON.parse(row.bytes).inbounds)
        .filter(inbound => inbound.tag === listenerTag).length, 1);
    const path = planOrdinaryScopedPathObservations(plannerInput, addresses);
    assert.equal(path.prepared.preparedExit, EAST);
    assert.deepEqual(path.prepared.preparedCarrier, path.cutover.activeCarrier);
    admission = 'replacement generation';

    const id = randomUUID();
    const confirm = await send('/topology/deploy', { nodeId: P, expectedPreview: preview.body.previewId }, id);
    assert.equal(confirm.status, 409);
    assert.equal(confirm.body.error.code, 'REBUILD_PREVIEW_CHANGED');
    assert.equal(confirm.body.operationId, id);
    assert.equal(confirm.body.applyOutcome, 'not-dispatched');
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
    assert.equal((await app.poll(id)).body.status, 'failed');
    assert.equal(events.filter(value => value === 'native-readiness').length, 2);
    assert.ok(!events.includes('unexpected-effect') && !events.includes('storage'));
    assert.deepEqual(mounted.snapshot(), before);
    assert.deepEqual(readdirSync(privateRoot), []);
    assert.equal(mounted.owner, undefined);
});

// Model host IO while the service owns dispatch, the file journal, encrypted
// artifacts, Mongo settlement and writer handback.
function scopedHostModel(stepFault, prepareNative, getAddresses = () => addresses) {
    const runtime = (row, offset = 0) => [Number(row.native[1]) + offset, sha(row.native.join(':') + offset).slice(0, 32)];
    const metadata = [384, 0, 0];
    const image = row => ({ data: row.bytes.toString('base64'), metadata, generation: [...row.native] });
    const pathRuntime = row => {
        const [pid, invocation] = runtime(row);
        return { pid, invocation, startTicks: row.native[2], executable: sha('fixture-xray'), netns: '4026531993' };
    };
    let generation = 100;
    const phases = [], frames = [], scopes = new Set();
    return {
        phases, frames, scopes,
        async prepareNative(input, _noEffect, bySlot) {
            const { plan, images, verify } = input;
            const addresses = getAddresses();
            const openingPins = Object.fromEntries([...bySlot].map(([key, row]) => [key, { sha256: row.sha256, generation: row.native.join(':') }]));
            const path = planOrdinaryScopedPathObservations(images.plannerInput, addresses);
            const readHost = async ({ nodeId, phase, binding, pins, checks }) => {
                assert.deepEqual(checks, path[phase].hosts.find(host => host.nodeId === nodeId));
                const main = bySlot.get(`${nodeId}:main`), bridge = bySlot.get(`${nodeId}:bridge`);
                for (const [profile, row] of Object.entries({ main, bridge })) {
                    assert.equal(pins[profile].sha256 === sha(row.bytes) && pins[profile].generation === row.native.join(':'), true);
                }
                return { binding, pins, main: pathRuntime(main), bridge: checks.bridgeActive ? pathRuntime(bridge) : null,
                    listeners: checks.listeners.filter(row => row.present).map((row, i) => ({ ...row, inode: String(i + 1) })) };
            };
            const testMain = async ({ nodeId, phase, binding, runtime, checks }) => {
                const row = bySlot.get(`${nodeId}:main`);
                assert.deepEqual(runtime, pathRuntime(row));
                assert.equal(checks.pins.main === sha(row.bytes), true);
                if (nodeId === P) phases.push(phase);
                const { routes, named, orderedRules, configuredOutbounds } = path[phase].hosts.find(host => host.nodeId === nodeId);
                return { binding, routes, named, orderedRules, configuredOutbounds };
            };
            const verifyReconciled = async ({ nodeId, stepId }, snapshot) => {
                const row = bySlot.get(`${nodeId}:main`);
                assert.equal(snapshot.data === row.bytes.toString('base64'), true);
                assert.deepEqual(snapshot.generation, row.native);
                assert.deepEqual(snapshot.xray, runtime(row));
                assert.equal(row.sha256 === plan.steps.find(step => step.id === stepId).afterSha256, true);
                return Buffer.from(JSON.stringify({ generation: row.native, xray: runtime(row) }));
            };
            const bootstraps = new Map(plan.steps.map(({ nodeId }) => [nodeId, {}]));
            if (prepareNative) return prepareNative(input, { readHost, testMain, bootstraps, verifyReconciled });
            const observeOpening = (plan, identity) => createOrdinaryScopedPathObserver({ plan,
                deadline: performance.now() + 30000, verify, readHost, testMain }).observePath('restored', identity, openingPins);
            const scope = randomUUID();
            const opening = await observeOpening(path, { scope, operationId: scope, fenceId: randomUUID(), planDigest: plan.planDigest });
            return { addresses, binding: sha(opening.hosts.map(row => JSON.stringify([row.nodeId, row.main, row.bridge])).join('\n')),
                bootstraps, readHost, testMain,
                async verifyPreviewOpening() {},
                async verifyOpening(path, identity) {
                    const held = await observeOpening(path, identity);
                    return held.hosts.every((row, i) => row.main.invocation === opening.hosts[i].main.invocation);
                },
                verifyReconciled };
        },
        async hostWindow({ id, row, opts, store }) {
            assert.equal(await opts.verifyOwner(), true);
            assert.equal(opts.attestExit, true);
            assert.equal(opts.bootstrap.scopedStop.nodeId, id);
            assert.equal(store.owner.allowStaleUnlock, false);
            scopes.add(opts.bootstrap.scopedStop.scope);
            let expected = 'hold', guarded, target;
            const transitions = { hold: 'read', read: 'stop', stop: 'capture', capture: 'publish', publish: 'restart',
                restart: 'start', start: 'reconcile', reconcile: 'verify', verify: 'check', check: 'read', release: 'finish' };
            return {
                async request(frame) {
                    assert.equal(await opts.verifyBeforeFrame(JSON.stringify(frame)), true);
                    const { action } = frame;
                    assert.ok(action === expected || action === 'release' && expected === 'read');
                    expected = transitions[action];
                    frames.push([id, action]);
                    const refusal = stepFault?.(action);
                    if (refusal) return refusal;
                    const main = row('main'), bridge = row('bridge');
                    let value = null;
                    if (action === 'read') {
                        guarded = { ...image(main), xray: runtime(main), agent: runtime(main, 1000), bridge: {
                            sha256: bridge.sha256, metadata, generation: [...bridge.native], invocationId: null,
                        } };
                        value = guarded;
                    } else if (action === 'stop') {
                        const b = guarded.bridge;
                        assert.equal(frame.beforeSha256, sha(JSON.stringify(['rebuild-main-stop-before-v1',
                            [main.sha256, guarded.metadata, guarded.generation, guarded.xray], [b.sha256, b.metadata, b.generation, null], guarded.agent])));
                    } else if (action === 'capture') {
                        target = Buffer.from(frame.target, 'base64');
                        value = { before: image(main), desired: frame.target };
                    } else if (action === 'publish') {
                        assert.equal(frame.beforeSha256, sha(JSON.stringify(image(main))));
                        assert.equal(frame.desiredSha256, sha(target));
                        main.bytes = target;
                        main.sha256 = sha(target);
                        main.native = ['1', String(++generation), String(1700000000000 + generation)];
                        value = image(main);
                    } else if (['restart', 'reconcile', 'verify'].includes(action)) {
                        value = { ...image(main), xray: runtime(main) };
                    }
                    return { ok: true, value };
                },
                async finish() { assert.equal(expected, 'finish'); frames.push([id, 'finish']); },
                async abortAndDrain() { frames.push([id, 'abort']); },
            };
        },
    };
}

// Run the real native orchestration and path observer with modeled host I/O.
function scopedOpeningModel(t) {
    const file = require.resolve('../../services/rebuildOrdinaryScopedNative');
    const load = Module._load;
    const calls = [], readWindows = [], faults = {};
    const hosts = new WeakMap();
    const getAddresses = () => ({ ...addresses, fallbackIP: faults.geo ?? addresses.fallbackIP });
    const mocks = {
        './rebuildOrdinaryScopedNativeAdmission': { async prepareOrdinaryScopedNativeAdmission({ transports }) {
            const { bootstraps, verifyReconciled } = hosts.get(transports);
            return { bootstraps, verifyReconciled, binding: sha(faults.admission ?? 'pinned admission') };
        } },
        './rebuildOrdinaryScopedGeoWitnesses': { async prepareOrdinaryScopedGeoWitnesses() {
            return getAddresses();
        } },
        './rebuildOrdinaryScopedPathNative': { createOrdinaryScopedPathNative({ transports, touched }) {
            const { readHost, testMain } = hosts.get(transports);
            const label = phase => touched.size ? phase === 'restored' ? 'held' : phase : 'admission';
            return {
                async readHost(request) {
                    calls.push(['host', label(request.phase), request.nodeId]);
                    const result = await readHost(request);
                    if (request.nodeId === P && faults.runtime) result.main.invocation = sha(faults.runtime).slice(0, 32);
                    if (request.nodeId === P && !touched.size && faults.closing &&
                        calls.filter(([kind, phase, nodeId]) => kind === 'host' && phase === 'admission' && nodeId === P).length === 2)
                        result.main.invocation = sha('closing drift').slice(0, 32);
                    return result;
                },
                async testMain(request) {
                    const phase = label(request.phase);
                    calls.push(['route', phase, request.nodeId]);
                    const result = await testMain(faults.runtime && request.nodeId === P ? { ...request,
                        runtime: (await readHost(request)).main } : request);
                    if (phase === faults.badRoute && request.nodeId === P) result.orderedRules = [];
                    return result;
                },
            };
        } },
    };
    const override = t.mock.method(Module, '_load', function (name, parent, isMain) {
        if (parent?.filename === file && Object.hasOwn(mocks, name)) return mocks[name];
        return load.call(this, name, parent, isMain);
    });
    const cached = require.cache[file];
    delete require.cache[file];
    let prepare;
    try { ({ prepareOrdinaryScopedNative: prepare } = require(file)); }
    finally {
        override.mock.restore();
        if (cached) require.cache[file] = cached;
        else delete require.cache[file];
    }
    const host = scopedHostModel(undefined, (input, io) => {
        hosts.set(input.transports, io);
        for (const [nodeId, transport] of input.transports) transport.openOrdinaryScopedReadWindow = async options => {
            assert.equal(await options.verifyOwner(), true);
            readWindows.push(['open', nodeId]);
            return { async release() {
                readWindows.push(['release', nodeId]);
                if (faults.release && nodeId === P) throw privateObservationError();
            } };
        };
        return prepare(input);
    }, getAddresses);
    return { ...host, calls, readWindows, faults };
}

test('mounted scoped route cache reuses only the successful unchanged Preview admission', async t => {
    const host = scopedOpeningModel(t);
    const { send, store, PATHS } = await mountStockScoped(t, host.prepareNative, { business: true, hostWindow: host.hostWindow });
    const phases = kind => host.calls.filter(([event, , node]) => event === kind && node === P).map(([, phase]) => phase);
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    assert.deepEqual(phases('route'), ['admission', 'held']);
    assert.deepEqual(host.readWindows.filter(([action]) => action === 'release').map(([, id]) => id),
        host.readWindows.filter(([action]) => action === 'open').map(([, id]) => id).reverse());
    host.calls.length = 0;
    const id = randomUUID();
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    assert.deepEqual([apply.status, apply.body.previewId, store.commits.length], [200, preview.body.previewId, 1]);
    assert.deepEqual(phases('route'), ['held', 'prepared', 'cutover', 'final']);
    assert.deepEqual(phases('host'), ['admission', 'admission', 'held', 'held', 'prepared', 'prepared', 'cutover', 'cutover', 'final', 'final']);
    assert.deepEqual(createFileCutoverJournal({ directory: PATHS.journal }).read(id).barriers.map(row => row.phase), ['prepared', 'cutover']);
});

for (const drift of ['profile', 'runtime', 'geo', 'admission', 'topology', 'closing', 'live routes']) {
    test(`mounted scoped route cache reproves or refuses ${drift} drift`, async t => {
        const host = scopedOpeningModel(t);
        const { send, bySlot, store } = await mountStockScoped(t, host.prepareNative, { business: true, hostWindow: host.hostWindow });
        const preview = await send('/rebuild/preview', { linkId: FIRST });
        assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
        if (drift === 'profile') bySlot.get(`${P}:main`).native[2] = '1700000000001';
        else if (drift === 'geo') host.faults.geo = '192.0.2.253';
        else if (drift === 'topology') {
            assert.equal((await store.Link.collection.updateMany({ _id: new ObjectId(EAST_EDGE) },
                { $set: { priority: 9876 } })).modifiedCount, 1);
        }
        else if (drift === 'live routes') host.faults.badRoute = 'held';
        else host.faults[drift] = 'changed';
        host.calls.length = 0;
        const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, randomUUID());
        assert.equal(apply.status, 409);
        assert.equal(store.commits.length, 0);
        assert.ok(host.frames.every(([, action]) => ['hold', 'abort'].includes(action)));
        const routes = host.calls.filter(([kind, , nodeId]) => kind === 'route' && nodeId === P).map(([, phase]) => phase);
        const expected = {
            topology: ['REBUILD_LINK_CHANGED', []],
            closing: ['REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', []],
            'live routes': ['REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', ['held']],
        };
        assert.deepEqual([apply.body.error.code, routes], expected[drift] ?? ['REBUILD_PREVIEW_CHANGED', ['admission']]);
    });
}

test('mounted scoped route cache is single-use and a failed Preview cannot refill it', async t => {
    const host = scopedOpeningModel(t);
    const { send, store } = await mountStockScoped(t, host.prepareNative, { business: true, hostWindow: host.hostWindow });
    const preview = () => send('/rebuild/preview', { linkId: FIRST });
    const approved = await preview();
    assert.deepEqual([approved.status, approved.body.allowed], [200, true]);
    async function refuseApply(expectedRoutes) {
        host.calls.length = 0;
        host.faults.badRoute = 'held';
        const applied = await send(`/links/${FIRST}/deploy`, { expectedPreview: approved.body.previewId }, randomUUID());
        assert.deepEqual([applied.status, applied.body.error.code, store.commits.length],
            [409, 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', 0]);
        assert.deepEqual(host.calls.filter(([kind, , id]) => kind === 'route' && id === P).map(([, phase]) => phase), expectedRoutes);
        delete host.faults.badRoute;
    }
    await refuseApply(['held']);
    host.faults.release = true;
    const incomplete = await preview();
    assert.deepEqual([incomplete.status, incomplete.body.allowed, incomplete.body.transitRefusal?.detail?.code],
        [200, false, 'SCOPE:OPENING']);
    delete host.faults.release;
    await refuseApply(['admission', 'held']);
    assert.ok(host.frames.every(([, action]) => ['hold', 'abort'].includes(action)));
});

test('mounted scoped route cache retains at most 64 completed Preview IDs', { timeout: 30000 }, async t => {
    const host = scopedOpeningModel(t);
    const { send, store } = await mountStockScoped(t, host.prepareNative, { business: true, hostWindow: host.hostWindow });
    const previewIds = [];
    for (let i = 0; i <= 64; i++) {
        host.calls.length = 0;
        host.faults.admission = `generation-${i}`;
        const preview = await send('/rebuild/preview', { linkId: FIRST });
        assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
        previewIds.push(preview.body.previewId);
    }
    assert.equal(new Set(previewIds).size, 65);
    host.faults.badRoute = 'held';
    for (const [i, expectedRoutes] of [[0, ['admission', 'held']], [64, ['held']]]) {
        host.calls.length = 0;
        host.faults.admission = `generation-${i}`;
        const applied = await send(`/links/${FIRST}/deploy`, { expectedPreview: previewIds[i] }, randomUUID());
        assert.deepEqual([applied.status, applied.body.error.code, store.commits.length],
            [409, 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', 0]);
        assert.deepEqual(host.calls.filter(([kind, , id]) => kind === 'route' && id === P).map(([, phase]) => phase), expectedRoutes);
    }
});

for (const fault of ['degraded', 'both', 'stale', 'rollback', 'lost', 'roundtrip6', 'replacement', 'shared']) {
    test(`mounted dual controller ${fault}`, async t => {
        const { pathGroupFor } = require('../../services/rebuildPathGroup');
        const replay = fault === 'shared' ? undefined : process.env.REBUILD_FAMILY_FIXTURE;
        const projection = replay ? JSON.parse(readFileSync(replay, 'utf8')) : undefined;
        const {fixture,relay,desired} = require('../../services/tests/helpers/stockOrdinaryFamily')
            .stockFamilyFixture(projection, fault === 'roundtrip6' ? 6 : 4);
        const linkId = String(desired._id), nodeId = String(relay._id);
        const gateway = fixture.composition.nodes.find(row => String(row._id) === String(desired.bridgeNode));
        gateway.ipv6 ??= '2001:4860::202';
        const initial = {bootId:'00000000-0000-4000-8000-000000000001',generation:null,config:null,enabled:false,running:false};
        let host = initial;
        let sibling;
        if (fault === 'shared') {
            const {composeRebuildProfiles} = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
            const {controllerConfigs} = require('../../services/rebuildPathProfiles');
            const {appliedLink} = require('../../services/rebuildAppliedLink');
            const extra = {...gateway,_id:'000000000000000000000707',ip:'192.0.2.207',ipv6:'2001:4860::207',
                ssh:{...gateway.ssh,machineId:'e'.repeat(32),hostKeySha256:'e'.repeat(64)}};
            fixture.composition.nodes.push(extra);
            fixture.composition.controlPlaneAddresses.push(extra.ip);
            fixture.composition.dialerVersions.set(extra._id,'26.11.9');
            sibling = {...desired,_id:'000000000000000000000706',bridgeNode:extra._id,priority:300,
                tunnelPort:desired.tunnelPort+40,tunnelUuid:'00000000-0000-4000-8000-000000000706',
                ipVersion:4,dualStack:true,returnDelaySec:20,status:'deployed',rebuildDesiredEdited:false};
            sibling.pathGroup=pathGroupFor(sibling);
            sibling.rebuildApplied=appliedLink(sibling);
            sibling.rebuildAppliedPathGroup={...sibling.pathGroup,returnDelaySec:20};
            fixture.links.push(sibling);
            const links=fixture.links.map(row=>row===desired?{...row,ipVersion:4}:row);
            const applied=composeRebuildProfiles({...fixture.composition,links});
            fixture.current=applied.map(({config,...row})=>({...row,bytes:Buffer.from(JSON.stringify(config))}));
            host={...initial,generation:'a'.repeat(32),config:controllerConfigs(applied,links).get(nodeId),enabled:true,running:true};
        }
        Object.assign(desired, {ipVersion:fault === 'roundtrip6' ? 6 : 4, dualStack:true, returnDelaySec:10});
        desired.pathGroup = pathGroupFor(desired);
        const effects = [], checks = [];
        fixture.proveIpv6Pair = async ({verify,family,port}) => {
            await verify();
            checks.push([port, family]);
            if (fault === 'both' || fault === 'degraded' && family === 6)
                throw Object.assign(Error(),{code:`REBUILD_IPV${family}_TCP_UNAVAILABLE`});
            return true;
        };
        fixture.controller = (id,{verify}) => {
            assert.equal(id,nodeId);
            return {
                async preflight(){return host;}, async inspect(){return host;},
                async apply(plan){
                    await verify();
                    assert.deepEqual(plan.before,host);
                    if (plan.action === 'keep') return null;
                    effects.push(plan.action);
                    const before=host;
                    host={...host, ...(Object.hasOwn(plan,'release')&&{release:plan.release}),
                        generation:String(effects.length).padStart(32,'0'), config:plan.config,
                        enabled:!!plan.config, running:!!plan.config};
                    if (fault === 'lost') throw Object.assign(Error(),{remoteOutcomeUncertain:true});
                    return {action:plan.action,before,after:host};
                },
                async rollback(receipt){
                    await verify();
                    assert.equal(receipt.after,host);
                    effects.push('rollback');
                    host={...receipt.before,generation:'c'.repeat(32)};
                    return host;
                },
                async status(group){
                    assert.ok(host.config.groups.some(item=>item.groupId===group));
                    if (fault === 'rollback') throw Object.assign(Error(),{code:'REBUILD_PATH_CONTROLLER_UNAVAILABLE'});
                    return {controller:'running',activeFamily:fault === 'degraded'?4:6,observedAt:new Date().toISOString(),
                        paths:[{family:6,ok:fault !== 'degraded'},{family:4,ok:true}]};
                },
            };
        };
        const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), {business:true, fixture});
        const hashes = () => [...mounted.bySlot.values()].map(row=>row.sha256);
        const before = hashes();
        const siblingReceipt = sibling && raw(mounted.store.current.links.get(sibling._id).rebuildAppliedPathGroup);
        const transition = async action => {
            const {status,body}=await mounted.send('/rebuild/preview',{linkId});
            assert.equal(status,200,body.error?.code);
            if (fault === 'both') {
                assert.equal(body.allowed,false);
                assert.equal(body.ipv6Refusal,'REBUILD_PATHS_UNAVAILABLE');
                return;
            }
            assert.equal(body.allowed,true,body.transitRefusal??body.ipv6Refusal);
            assert.deepEqual(body.pathControllers,[{nodeId,action}]);
            assert.ok(!body.clientChanges?.length);
            if (action === 'install') assert.deepEqual(body.ipv6Checks.map(row=>[row.family,row.ok]),[[6,fault!=='degraded'],[4,true]]);
            if (fault === 'stale') host={...host,generation:'b'.repeat(32)};
            const reply=await mounted.send(`/links/${linkId}/deploy`,{expectedPreview:body.previewId});
            if (['lost','stale','rollback'].includes(fault)) assert.ok(reply.status>=400||reply.body.status==='unknown');
            else assert.equal(reply.status,200,reply.body.error?.code);
        };
        await transition(sibling?'update':'install');
        assert.equal(!!mounted.owner,fault==='lost');
        if (['stale','both','rollback'].includes(fault)) {
            assert.deepEqual(hashes(),before);
            assert.equal(host.config,null);
            assert.deepEqual(effects,fault==='rollback'?['install','rollback']:[]);
        } else if (fault==='lost') assert.deepEqual(effects,['install']);
        else {
            assert.equal(host.config.groups[0].returnDelaySec,10);
            assert.equal(mounted.store.current.links.get(linkId).rebuildAppliedPathGroup.groupId,linkId);
            assert.ok(checks.length>=4 && checks.every(([port])=>[desired.tunnelPort,sibling?.tunnelPort].includes(port)));
            if (replay) assert.equal(desired.tunnelPort,10086);
            if (fault === 'replacement') {
                const settled = host;
                const profiles = () => [...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]);
                const installedProfiles = profiles();
                const preview = selector => mounted.send('/rebuild/preview', selector);
                const nodePreview = () => preview({nodeId});
                const nodeApply = expectedPreview => mounted.send('/topology/deploy', {nodeId,expectedPreview});
                const applyLink = expectedPreview => mounted.send(`/links/${linkId}/deploy`,{expectedPreview});
                const card = mounted.store.current.nodes.get(nodeId);
                const activeLinks = () => [...mounted.store.current.links.values()].map(raw);
                const appliedLinks = activeLinks();

                host = {...settled, config:{...settled.config,apiPort:settled.config.apiPort+1}};
                assert.equal((await preview({linkId})).body.allowed,false,'foreign controller');
                host = {...initial, bootId:'00000000-0000-4000-8000-000000000002'};
                const enrolled = {machineId:'e'.repeat(32),sshHostKeySha256:'f'.repeat(64)};
                fixture.attest = async (id, identity, verifyBinding) => {
                    await verifyBinding();
                    if (id===nodeId && identity.sshHostKeySha256!==enrolled.sshHostKeySha256)
                        throw Object.assign(Error(),{code:'SSH_HOST_KEY_MISMATCH'});
                    if (id===nodeId && identity.machineId!==enrolled.machineId)
                        throw Object.assign(Error(),{code:'REBUILD_APPLY_MACHINE_ID_MISMATCH'});
                };
                assert.notEqual((await preview({linkId})).status,200);
                card.ssh.hostKeySha256 = enrolled.sshHostKeySha256;
                assert.notEqual((await preview({linkId})).status,200);
                card.ssh.machineId = enrolled.machineId;

                fixture.missingProfile = `${nodeId}:main`;
                assert.notEqual((await preview({linkId})).status,200);
                fixture.missingProfile = `${nodeId}:bridge`;
                const absentBridge = await preview({linkId});
                assert.equal(absentBridge.body.allowed,false);
                assert.equal(absentBridge.body.pathControllers,undefined);
                fixture.missingProfile = undefined;
                assert.deepEqual(effects,['install']);

                const linkPreview = await preview({linkId});
                assert.equal(linkPreview.body.allowed,true,linkPreview.body.transitRefusal);
                assert.deepEqual(linkPreview.body.pathControllers,[{nodeId,action:'install'}]);
                assert.deepEqual(linkPreview.body.familyRestarts,[]);
                const nodePlan = await nodePreview();
                assert.equal(nodePlan.status,200,nodePlan.body.error?.code);
                assert.equal(nodePlan.body.allowed,true,nodePlan.body.transitRefusal??nodePlan.body.ipv6Refusal);
                assert.deepEqual(nodePlan.body.pathControllers,[{nodeId,action:'install'}]);
                assert.notEqual(linkPreview.body.previewId,nodePlan.body.previewId);
                assert.equal((await nodeApply(linkPreview.body.previewId)).status,409);
                // A re-enrolled replacement can attest successfully, but the
                // earlier Preview still belongs to the original SSH binding.
                enrolled.sshHostKeySha256 = 'c'.repeat(64);
                card.ssh.hostKeySha256 = enrolled.sshHostKeySha256;
                assert.equal((await nodeApply(nodePlan.body.previewId)).status,409);
                const afterPin = await nodePreview();
                host = {...host, bootId:'00000000-0000-4000-8000-000000000003'};
                assert.equal((await nodeApply(afterPin.body.previewId)).status,409);
                assert.deepEqual(effects,['install']);

                const fresh = await nodePreview();
                assert.deepEqual(fresh.body.pathControllers,[{nodeId,action:'install'}]);
                assert.equal((await nodeApply(fresh.body.previewId)).status,200);
                assert.deepEqual(host.config,settled.config);
                assert.deepEqual(profiles(),installedProfiles);
                assert.deepEqual(activeLinks(),appliedLinks);

                // The release-aware planner upgrades a running legacy
                // controller. On older builds exercise the same update path
                // with an owned stopped service.
                const {CONTROLLER_RELEASE} = require('../../services/rebuildPathController');
                host = CONTROLLER_RELEASE ? {...host,release:'legacy'} : {...host,running:false};
                const update = await nodePreview();
                assert.deepEqual(update.body.pathControllers,[{nodeId,action:'update'}]);
                assert.equal((await nodeApply(update.body.previewId)).status,200);
                assert.equal(host.running,true);
                if(CONTROLLER_RELEASE) assert.equal(host.release,CONTROLLER_RELEASE);
                // A fresh link Preview can also confirm repair of the same
                // applied controller with no Xray profile changes.
                host = {...initial,bootId:host.bootId,generation:'d'.repeat(32)};
                const retry = await preview({linkId});
                assert.equal(retry.body.allowed,true,retry.body.transitRefusal);
                assert.deepEqual(retry.body.pathControllers,[{nodeId,action:'install'}]);
                assert.equal((await applyLink(retry.body.previewId)).status,200);
                assert.deepEqual(effects,['install','install','update','install']);
                assert.deepEqual(profiles(),installedProfiles);
                assert.deepEqual(activeLinks(),appliedLinks);
                assert.equal(mounted.owner,undefined);
                return;
            }
            const draft=mounted.store.current.links.get(linkId);
            draft.returnDelaySec=new BSON.Int32(17);
            draft.rebuildDesiredEdited=true;
            draft.status='pending';
            await transition('update');
            assert.equal(host.config.groups[0].returnDelaySec,17);
            const updated=mounted.store.current.links.get(linkId);
            for (const field of ['dualStack','pathGroup','returnDelaySec']) delete updated[field];
            updated.status='pending';updated.rebuildDesiredEdited=true;
            await transition(sibling?'update':'remove');
            if (sibling) {
                assert.equal(host.enabled,true);
                assert.equal(host.running,true);
                assert.deepEqual(host.config.groups.map(row=>row.groupId),[sibling._id]);
                assert.equal(mounted.store.current.links.get(linkId).rebuildAppliedPathGroup,undefined);
                assert.deepEqual(raw(mounted.store.current.links.get(sibling._id).rebuildAppliedPathGroup),siblingReceipt);
                assert.deepEqual(effects,['update','update','update']);
                assert.equal(mounted.owner,undefined);
                assert.deepEqual(hashes(),before);
                return;
            }
            assert.equal(host.config,null);
            assert.deepEqual(effects,['install','update','remove']);
            assert.equal(mounted.store.current.links.get(linkId).rebuildAppliedPathGroup,undefined);
            assert.equal(mounted.owner,undefined);
            assert.deepEqual(hashes(),before);
        }
    });
}

for (const entrance of ['pinned extra', 'unpinned extra', 'ordinary']) test(`mounted dual-stack edit isolates the ${entrance} path from an installed sibling L2TP relay`, async t => {
    const pinned = entrance === 'pinned extra';
    const ordinary = entrance === 'ordinary';
    const { stockFamilyFixture } = require('../../services/tests/helpers/stockOrdinaryFamily');
    const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
    const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const { prepareExtraPublication } = require('../../services/rebuildExtraInboundPublication');
    const { confirmedRelayExitPins, PIN_FIELD } = require('../../services/rebuildExtraInboundExitStore');
    const { pathGroupFor } = require('../../services/rebuildPathGroup');
    const { fixture, relay, desired } = stockFamilyFixture();
    const portal = fixture.composition.nodes.find(card => card.cascadeRole === 'portal');
    if (pinned) Object.assign(portal.xray, {
        security: 'reality', realityDest: desired.realityDest, realitySni: desired.realitySni,
        realityShortIds: desired.realityShortIds, realityPrivateKey: desired.realityPrivateKey,
        realityPublicKey: desired.realityPublicKey,
    });
    const extraTag = portal.xray.extraInbounds[0].inboundTag;
    if (ordinary) portal.xray.extraInbounds = [];
    else if (!pinned) delete portal.xray.extraInbounds[0].relayExitNodeId;
    const sibling = fixture.composition.nodes.find(card => card.cascadeRole === 'relay' && card !== relay);
    const gateway = fixture.composition.nodes.find(card => card._id === desired.bridgeNode);
    gateway.ipv6 = '2001:4860::202';
    // Stock exit-only bridge cards can carry default REALITY fields without
    // a subscriber listener or a generated subscriber key pair.
    gateway.xray.security = 'reality';
    const state = {
        node: sibling._id, status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, tproxyPort: 18000, secretRevision: 1,
        rebuildInstallToken: 'a'.repeat(32), rebuildMachineId: sibling.ssh.machineId,
        clientCidr: '172.31.32.0/24', fwmark: 64, routeTable: 118,
    };
    fixture.composition.followRelayStates = [state];
    const openingComposition = { ...fixture.composition, links: fixture.links.map(link =>
        link === desired ? { ...link, ipVersion: 4 } : link) };
    const applied = composeRebuildProfiles(openingComposition);
    assert.ok(!applied.find(row => row.nodeId === gateway._id && row.profile === 'main')
        .config.inbounds.some(row => row.protocol === 'vless'));
    if (!pinned) {
        const openingGraph = compileRebuildGraph(openingComposition);
        const portalMain = applied.find(row => row.nodeId === portal._id && row.profile === 'main');
        Object.assign(portal, prepareExtraPublication(portal, portalMain.config, {
            nodeId: portal._id, added: [], removed: ordinary ? [extraTag] : [], edited: ordinary ? [] : [extraTag],
        }).update.$set, { [PIN_FIELD]: confirmedRelayExitPins(openingGraph, portal._id) });
        assert.equal(openingGraph.byNodeId.get(portal._id).extraInboundRelayExits?.size ?? 0, 0);
    }
    fixture.current = applied.map(({ config, ...row }) => ({ ...row, bytes: Buffer.from(JSON.stringify(config)) }));
    Object.assign(desired, { ipVersion: 4, dualStack: true, returnDelaySec: 10 });
    desired.pathGroup = pathGroupFor(desired);
    let controller={bootId:'00000000-0000-4000-8000-000000000001',generation:null,
        config:null,enabled:false,running:false};
    let generation=0;
    fixture.controller = (id,{verify}) => ({
        async preflight(){assert.equal(id,relay._id);return controller;},
        async inspect(){assert.equal(id,relay._id);return controller;},
        async apply(plan){
            await verify();
            assert.deepEqual(plan.before,controller);
            if(plan.action==='keep')return null;
            const before=controller;
            controller={...before,config:plan.config,enabled:!!plan.config,running:!!plan.config,
                generation:String(++generation).padStart(32,'0')};
            return {before,after:controller};
        },
        async status(groupId){
            assert.equal(groupId,String(desired._id));
            return {controller:'running',activeFamily:6,observedAt:new Date().toISOString(),
                paths:[{family:6,ok:true},{family:4,ok:true}]};
        },
    });
    const attestOptions = [];
    const stateReads = [];
    const profileReads = [];
    const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), {
        business: true, fixture, faults: { state: { node: sibling._id, fields: state }, attestOptions, stateReads, profileReads },
    });
    const { COLLECTION } = require('../../services/rebuildShortLinkScope');
    const linkId = String(desired._id);
    const initialDraft = mounted.store.current.links.get(linkId);
    const pending = await mounted.send('/rebuild/applied-profile-snapshot', { linkId });
    assert.equal(pending.status, 409);
    assert.equal(mounted.store.current[COLLECTION].size, 0);
    assert.deepEqual(attestOptions, []);
    assert.deepEqual(stateReads, []);
    const opening = { ...initialDraft, status: 'deployed' };
    for (const key of ['dualStack', 'pathGroup', 'returnDelaySec', 'rebuildDesiredEdited']) delete opening[key];
    mounted.store.current.links.set(linkId, opening);
    const baseline = [...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]);
    if (pinned) {
        const { xray } = mounted.store.current.nodes.get(portal._id);
        const publicKey = xray.realityPublicKey;
        xray.realityPublicKey = require('node:crypto').generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x;
        const mismatch = await mounted.send('/rebuild/applied-profile-snapshot', { linkId });
        assert.equal(mismatch.status, 409);
        assert.equal(mismatch.body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        assert.equal(mounted.store.current[COLLECTION].size, 0);
        assert.deepEqual(profileReads.slice().sort(), fixture.composition.nodes
            .filter(card => card.cascadeRole === 'bridge').map(card => `${card._id}:main`).sort());
        assert.equal(mounted.owner, undefined);
        xray.realityPublicKey = publicKey;
    }
    const bridge = mounted.bySlot.get(`${gateway._id}:bridge`);
    const appliedDigest = bridge.sha256;
    bridge.sha256 = 'f'.repeat(64);
    const drift = await mounted.send('/rebuild/applied-profile-snapshot', { linkId });
    assert.equal(drift.status, 409);
    assert.equal(mounted.store.current[COLLECTION].size, 0);
    bridge.sha256 = appliedDigest;
    const prepared = await mounted.send('/rebuild/applied-profile-snapshot', { linkId });
    assert.equal(prepared.status, 200, prepared.body.error?.code);
    assert.deepEqual(prepared.body, { status: 'prepared' });
    assert.equal(mounted.store.current[COLLECTION].size, 1);
    if (ordinary) await t.test('snapshot POST: opt-in Preview journal stays running until checked readback', async () => {
        const { app, journal, store } = mounted;
        const [[scopeId, unobservedRow]] = [...store.current[COLLECTION]];
        assert.equal(journal.rows.size,0);
        store.current[COLLECTION].clear();
        const path = base + '/rebuild/applied-profile-snapshot';
        const id = randomUUID();
        const send = (options = {}) => app.send(path,{method:'POST',id,body:{linkId},...options}).result;
        assert.equal((await send({csrf:'bad'})).status,403);
        assert.equal((await send({body:{linkId, nodeId:portal._id}})).status,400);
        assert.equal(store.current[COLLECTION].size,0);
        assert.equal(journal.rows.size,0);
        const collection = store.Link.db.collection(COLLECTION);
        const find = collection.findOne;
        const reached = withResolversForTest(), release = withResolversForTest();
        let heldReads = 0;
        collection.findOne = async (filter, options) => {
            if (!options.session) {
                heldReads++;
                assert.equal(filter._id,scopeId);
                assert.deepEqual(options.readConcern,{level:'majority'});
                assert.equal(options.readPreference,'primary');
                reached.resolve();
                await release.promise;
            }
            return find(filter,options);
        };
        const wait = async verdict => {
            const deadline = performance.now()+1500;
            do {
                const result = await app.poll(id);
                if (result.status===200 && result.body.status===verdict) return result.body;
                await new Promise(resolve=>setTimeout(resolve,10));
            } while (performance.now()<deadline);
            assert.fail(`missing ${verdict} snapshot journal`);
        };
        const post = send();
        try {
            const first = await Promise.race([post,reached.promise]);
            assert.equal(first,undefined,'POST must wait for exact readback');
            const running = await wait('running');
            assert.equal(running.operationId,id);
            assert.equal(running.kind,'preview');
            assert.equal(running.current.step,'verify');
            assert.ok(running.percent>0 && running.percent<100);
            // The modeled recovery fallback can be unavailable on a journal
            // miss, but the other session must not receive this exact receipt.
            assert.ok([404,503].includes((await app.poll(id,'other')).status));
        } finally {
            release.resolve();
            await post;
            collection.findOne = find;
        }
        const observed = await post;
        assert.deepEqual([observed.status,observed.body],[prepared.status,prepared.body]);
        assert.equal(heldReads,1);
        const { generation: originalGeneration, ...originalProfiles } = unobservedRow;
        const captured = store.current[COLLECTION].get(scopeId);
        const { generation, ...capturedProfiles } = captured;
        assert.match(originalGeneration, /^[a-f0-9]{32}$/);
        assert.match(generation, /^[a-f0-9]{32}$/);
        assert.notEqual(generation,originalGeneration,"an observed-absent snapshot must receive a new generation");
        assert.deepEqual(capturedProfiles,originalProfiles);
        const finished = await wait('succeeded');
        assert.equal(finished.percent,100);
        assert.deepEqual(finished.events.filter(row=>row.result==='started').map(row=>row.step),
            ['snapshot','servers','profiles','settle','verify','finish']);

        // A persisted snapshot whose final proof cannot be read is not a
        // successful terminal observation (nor a reason to resubmit capture).
        const unconfirmedId = randomUUID();
        collection.findOne = async (filter, options) => {
            if (!options.session) throw Error('private snapshot read failure');
            return find(filter,options);
        };
        try {
            const offId = randomUUID();
            const off = await send({id:offId,journal:false});
            const on = await send({id:unconfirmedId});
            assert.equal(off.status,409);
            assert.deepEqual(off.body,{error:{code:'REBUILD_SHORT_LINK_SCOPE_UNPROVED'}});
            assert.deepEqual([on.status,on.body],[off.status,off.body]);
            assert.equal(journal.rows.has(offId),false);
            assert.deepEqual(store.current[COLLECTION].get(scopeId),captured);
            const unknown = await app.poll(unconfirmedId);
            assert.equal(unknown.status,200);
            assert.equal(unknown.body.status,'unknown');
            assert.equal(unknown.body.current.step,'verify');
        } finally { collection.findOne = find; }
    });
    assert.deepEqual([...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]), baseline);
    assert.equal(mounted.owner, undefined);
    mounted.store.current.links.set(linkId, initialDraft);
    attestOptions.length = 0;
    stateReads.length = 0;
    profileReads.length = 0;
    const snapshots = mounted.store.current[COLLECTION];
    const [[scopeId, settledSnapshot]] = [...snapshots];
    if (ordinary) await t.test('scoped Preview distinguishes a proved predecessor profile mismatch without exposing pins', async () => {
        const badDigest = 'e'.repeat(64);
        const profiles = settledSnapshot.profiles.map((slot, i) => i ? slot : { ...slot, sha256: badDigest });
        snapshots.set(scopeId, { ...settledSnapshot, profiles });
        let denied;
        try { denied = await mounted.send('/rebuild/preview', { linkId }); }
        finally { snapshots.set(scopeId, settledSnapshot); }
        assert.equal(denied.status, 409);
        assert.equal(denied.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        assert.deepEqual(denied.body.error.previewGuidance, { kind: 'short-link-scope', reason: 'predecessor-profile-mismatch' });
        assert.doesNotMatch(JSON.stringify(denied.body), new RegExp(badDigest));
        assert.deepEqual(attestOptions, []);
        assert.deepEqual(profileReads, []);
        assert.deepEqual([...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]), baseline);
        assert.equal(mounted.owner, undefined);
    });
    const [relayEvidence] = settledSnapshot.followRelayStates;
    const stale = { ...settledSnapshot, followRelayStates: [{ ...relayEvidence,
        tproxyPort: new BSON.Int32(Number(relayEvidence.tproxyPort) + 1) }] };
    snapshots.set(scopeId, stale);
    const refused = await mounted.send('/rebuild/preview', { linkId });
    assert.equal(refused.status, 409);
    assert.equal(refused.body.error?.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(attestOptions, []);
    assert.deepEqual(stateReads, []);
    assert.deepEqual(profileReads, []);
    assert.deepEqual([...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]), baseline);
    assert.equal(mounted.owner, undefined);
    snapshots.set(scopeId, settledSnapshot);
    const affected=[relay._id,gateway._id].sort();
    const changedProfiles=[`${relay._id}:main`,`${gateway._id}:bridge`].sort();
    const others=()=>[...mounted.bySlot.values()].filter(({nodeId})=>!affected.includes(nodeId))
        .map(({sha256,native})=>[sha256,...native]);
    const initialOthers=others();
    const testEdit=async (dual, checkStaleApply=false)=>{
        const response=await mounted.send('/rebuild/preview',{linkId});
        assert.equal(response.status,200,response.body.error?.code);
        if(dual)assert.deepEqual(response.body.ipv6Checks?.map(({family,ok})=>[family,ok]),[[6,true],[4,true]]);
        assert.equal(response.body.allowed,true,response.body.transitRefusal??response.body.ipv6Refusal);
        const assertAttested=()=>assert.deepEqual([...new Set(attestOptions.splice(0).map(([id])=>id))].sort(),affected);
        assertAttested();
        if(checkStaleApply){
            stateReads.length=0;
            profileReads.length=0;
            snapshots.set(scopeId,stale);
            const rejected=await mounted.send(`/links/${linkId}/deploy`,{expectedPreview:response.body.previewId});
            assert.equal(rejected.status,409);
            assert.equal(rejected.body.error?.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
            assert.deepEqual(attestOptions,[]);
            assert.deepEqual(stateReads,[]);
            assert.deepEqual(profileReads,[]);
            assert.deepEqual([...mounted.bySlot.values()].map(row=>[row.sha256,...row.native]),baseline);
            assert.equal(mounted.owner,undefined);
            snapshots.set(scopeId,settledSnapshot);
        }
        const applied=await mounted.send(`/links/${linkId}/deploy`,{expectedPreview:response.body.previewId});
        assert.equal(applied.status,200,applied.body.error?.code);
        assert.equal(applied.body.status,'succeeded');
        assertAttested();
        assert.ok(stateReads.length > 0, 'changed nodes were checked for L2TP');
        for (const nodeIds of stateReads.splice(0)) {
            assert.deepEqual([...nodeIds].sort(), affected, 'L2TP read must stay on changed nodes');
        }
        assert.deepEqual([...new Set(profileReads.splice(0))].sort(), changedProfiles);
        assert.deepEqual(others(),initialOthers);
        assert.equal(mounted.owner,undefined);
    };
    await testEdit(true,true);
    let draft=mounted.store.current.links.get(linkId);
    for(const key of ['dualStack','pathGroup','returnDelaySec'])delete draft[key];
    draft.rebuildDesiredEdited=true;
    draft.status='pending';
    await testEdit(false);
    if (!pinned) return;
    draft=mounted.store.current.links.get(linkId);
    const port=desired.tunnelPort+77;
    draft.tunnelPort=new BSON.Int32(port);
    draft.rebuildDesiredEdited=true;
    draft.status='pending';
    await testEdit(false);
    assert.equal(Number(mounted.store.current.links.get(linkId).rebuildApplied.port),port);
});

for (const scenario of ['marked inverse', 'lost mark', 'MAIN reverse edit', 'bridge-only reverse edit']) {
    test(`mounted MAIN drift scopes pinned family ${scenario}`, async t => {
        const { mainDriftWriterFixture } = require('../../services/tests/helpers/mainDriftWriterFixture');
        const { fixture, relay, desired } = require('../../services/tests/helpers/stockOrdinaryFamily').stockFamilyFixture();
        const relayId = String(relay._id), linkId = String(desired._id), bridgeId = String(desired.bridgeNode);
        const writes = [];
        fixture.onReplace = () => writes.push('profile dispatch');
        if (scenario === 'bridge-only reverse edit') {
            desired.ipVersion = 4;
            desired.realityFingerprint = 'firefox';
        } else if (scenario === 'MAIN reverse edit') {
            desired.ipVersion = 4;
            desired.tunnelPort += 70;
        }
        const marks = [];
        const { events } = mainDriftWriterFixture(t, { loseMarkAck: scenario === 'lost mark',
            beforeMark(id) { marks.push([id, writes.length]); } });
        const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), { business: true, fixture });
        const preview = await mounted.send('/rebuild/preview', { linkId });
        assert.equal(preview.body.allowed, true, preview.body.transitRefusal);
        assert.deepEqual(marks, []);
        if (scenario === 'marked inverse') fixture.rejectBridge = 'bridge';
        const result = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview: preview.body.previewId });
        const writesAndMarks = events.filter(event => ['mark', 'confirm'].includes(event.kind));
        if (scenario === 'bridge-only reverse edit') {
            assert.equal(result.status, 200, result.body.error?.code);
            assert.deepEqual(mounted.events.filter(event => event.startsWith('family:')), [`family:${bridgeId}:bridge`]);
            assert.deepEqual(writesAndMarks, []);
        } else if (scenario === 'lost mark') {
            assert.ok(result.status >= 400, result.body.status);
            assert.deepEqual(writes, []);
            assert.deepEqual(marks, [[relayId, 0]]);
            assert.deepEqual(writesAndMarks.map(({ kind }) => kind), ['mark']);
        } else if (scenario === 'MAIN reverse edit') {
            assert.equal(result.status, 200, result.body.error?.code);
            assert.deepEqual(marks, [[relayId, 0]]);
            assert.deepEqual(writesAndMarks.map(({ kind, id, basis }) => [kind, id, basis]),
                [['mark', relayId, undefined], ['confirm', relayId, 'readback']]);
        } else {
            assert.deepEqual(mounted.events.filter(event => event.startsWith('family:')),
                [`family:${relayId}:main`, `family:${bridgeId}:bridge`, `family:${relayId}:main`]);
            assert.equal(marks.length, 2);
            assert.deepEqual(marks.map(([id]) => id), [relayId, relayId]);
            assert.equal(marks[0][1], 0);
            assert.ok(marks[1][1] > 0);
            assert.deepEqual(writesAndMarks.map(({ kind, id, source, basis }) => [kind, id, source ?? basis]),
                [['mark', relayId, 'direct'], ['confirm', relayId, 'readback'],
                    ['mark', relayId, 'direct'], ['confirm', relayId, 'readback']]);
            assert.notEqual(writesAndMarks[1].expected, writesAndMarks[3].expected);
        }
    });
}

for (const initialFamily of [4, 6]) {
    const targetFamily = initialFamily === 4 ? 6 : 4;
    test(`mounted pinned reverse family IPv${initialFamily} → IPv${targetFamily} requires a BRIDGE write`, async t => {
        const { stockFamilyFixture } = require('../../services/tests/helpers/stockOrdinaryFamily');
        const replay = process.env.REBUILD_FAMILY_FIXTURE;
        const projection = replay ? JSON.parse(readFileSync(replay, 'utf8')) : undefined;
        const { fixture, checks, relay, desired, affected, familyFieldsOnly, pinnedPathOnly } = stockFamilyFixture(projection, initialFamily);
        assert.equal(pinnedPathOnly, true, 'The selected two-hop path is distinct from the primary default');
        const exactOwners = new Set([`${relay._id}:main`, `${desired.bridgeNode}:bridge`]);
        assert.equal(affected.length === exactOwners.size && affected.every(row => exactOwners.has(row.join(':'))), true,
            'Only the relay MAIN listener and destination BRIDGE dialer change');
        assert.equal(familyFieldsOnly, true, 'All other profile fields, including tags and clients, match the preimage');
        const mounted = await mountStockScoped(t, () => assert.fail('entered native readiness'), { business: true, fixture });
        const linkId = String(desired._id);
        const before = [...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]);
        const { status, body } = await mounted.send('/rebuild/preview', { linkId });
        assert.equal(status, 200, body.error?.code);
        assert.equal(body.allowed, true, body.transitRefusal);
        assert.ok(!body.transitBlocked && !body.transitRefusal);
        assert.deepEqual(body.familyRestarts, [{nodeId: String(relay._id), profile: 'main'},
            {nodeId: String(desired.bridgeNode), profile: 'bridge'}]);
        assert.equal(body.nodes.find(node => node.nodeId === String(relay._id)).mainRestartCount, 1);
        assert.equal(body.nodes.find(node => node.nodeId === String(desired.bridgeNode)).mainRestartCount, undefined);
        assert.equal(body.nodes.find(node => node.nodeId === String(desired.bridgeNode)).bridgeRestartCount, 1);
        assert.equal(Boolean(body.clientChanges?.length), false);
        if (targetFamily === 6) {
            assert.equal(checks.length, 1);
            const [probe] = checks;
            assert.equal(probe.address === relay.ipv6 && probe.port === desired.tunnelPort && probe.previousIpv4Profile === 'main', true);
            assert.equal(body.ipv6Checks?.length, 1);
            const [check] = body.ipv6Checks;
            assert.equal(check.ok === true && check.linkId === linkId && check.listenerId === String(relay._id) &&
                check.dialerId === String(desired.bridgeNode) && check.port === desired.tunnelPort, true);
            fixture.probeAllowed = false;
            const failedProof = await mounted.send('/rebuild/preview', { linkId });
            assert.equal(failedProof.status, 200);
            assert.equal(failedProof.body.allowed, false);
            assert.equal(failedProof.body.ipv6Refusal, 'REBUILD_IPV6_PROBE_UNAVAILABLE');
            fixture.probeAllowed = true;
        } else {
            assert.equal(checks.length, 0);
            assert.equal(body.ipv6Checks, undefined);
        }
        const draft = mounted.store.current.links.get(linkId);
        draft.ipVersion = new BSON.Int32(initialFamily);
        const stale = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview: body.previewId });
        assert.equal(stale.status, 409);
        assert.equal(stale.body.error.code, 'REBUILD_LINK_CHANGED');
        draft.ipVersion = new BSON.Int32(targetFamily);
        assert.deepEqual([...mounted.bySlot.values()].map(row => [row.sha256, ...row.native]), before);
        const cards = [...mounted.store.current.nodes.values()].map(raw);
        const confirmed = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview: body.previewId });
        assert.equal(confirmed.status, 200, confirmed.body.error?.code);
        assert.deepEqual(mounted.events.filter(event=>event.startsWith('family:')),
            [`family:${relay._id}:main`, `family:${desired.bridgeNode}:bridge`]);
        assert.equal(mounted.events.includes('unexpected-effect'), false);
        const current = mounted.store.current.links.get(linkId);
        assert.equal(current.status, 'deployed');
        assert.equal(current.rebuildDesiredEdited, undefined);
        assert.equal(current.rebuildAppliedMainSha256, mounted.bySlot.get(`${relay._id}:main`).sha256);
        assert.ok([...mounted.store.current.nodes.values()].every((node,i)=>raw(node).equals(cards[i])));
        assert.equal(mounted.store.commits.length, 1);
        assert.equal(mounted.owner, undefined);
        assert.equal([...mounted.bySlot.entries()].every(([key, row], i) =>
            exactOwners.has(key) === (row.sha256 !== before[i][0])), true);
        if (targetFamily === 6) assert.ok(checks.length >= 3);
        t.diagnostic(`IPv${initialFamily} → IPv${targetFamily}, Preview + Apply, MAIN then BRIDGE, same cards and pins`);
    });
}

for (const fault of ['bridge', 'lost', 'other edit', 'lost pin', 'profile drift', 'readiness', 'probe', 'active agent']) {
    test(`mounted pinned reverse family protects against ${fault}`, async t => {
        const {fixture,relay,desired} = require('../../services/tests/helpers/stockOrdinaryFamily').stockFamilyFixture();
        if (fault === 'active agent') fixture.busy = true;
        if (fault === 'other edit') desired.tunnelPort++;
        if (fault === 'lost pin') delete fixture.composition.nodes[0][PIN_FIELD];
        const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), {business: true, fixture});
        const linkId = String(desired._id);
        const before = [...mounted.bySlot.values()].map(row=>row.sha256);
        const { status, body } = await mounted.send('/rebuild/preview', { linkId });
        if (fault === 'other edit') {
            assert.equal(status,409);
            assert.equal(body.error?.code,'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH');
        } else if (fault === 'lost pin' || fault === 'active agent') {
            assert.equal(body.allowed, false);
        } else {
            assert.equal(body.allowed, true, body.transitRefusal);
            if (fault === 'profile drift') mounted.bySlot.get(`${relay._id}:main`).native[2] = '99999';
            if (fault === 'probe') fixture.probeAllowed = false;
            if (fault === 'readiness') fixture.failReady = true;
            if (fault === 'bridge' || fault === 'lost') fixture.rejectBridge = fault;
            const result = await mounted.send(`/links/${linkId}/deploy`, {expectedPreview: body.previewId});
            assert.ok(result.status >= 400 || result.body.status === 'unknown');
        }
        const effects = mounted.events.filter(event=>event.startsWith('family:'));
        if (fault === 'bridge') assert.deepEqual(effects,[`family:${relay._id}:main`, `family:${desired.bridgeNode}:bridge`, `family:${relay._id}:main`]);
        else if (fault === 'readiness') assert.equal(effects.length,4);
        else if (fault === 'lost') assert.equal(effects.length,2);
        else assert.deepEqual(effects, []);
        if (fault !== 'lost') assert.deepEqual([...mounted.bySlot.values()].map(row=>row.sha256), before);
        assert.equal(!!mounted.owner, fault === 'lost' || fault === 'readiness');
        assert.equal(mounted.store.commits.length,0);
        assert.equal(mounted.store.current.links.get(linkId).status,'pending');
    });
}

const reverseLinkEdits = [
    ['tunnelPort', 51900, true],
    ['realitySni', ['another-cover.invalid', 'cover.invalid'], true],
    ['realityFingerprint', 'firefox', false],
];
for (const [dual, field, value, mainChanges] of [false, true].flatMap(dual => reverseLinkEdits.map(row => [dual, ...row]))) {
    test(`mounted pinned reverse link applies and restores ${field}${dual ? ' with settled dual-stack' : ''}`, async t => {
        const { stockFamilyFixture } = require('../../services/tests/helpers/stockOrdinaryFamily');
        const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
        const { appliedLink } = require('../../services/rebuildAppliedLink');
        const { fixture, relay, desired } = stockFamilyFixture();
        desired.ipVersion = 4;
        const linkId = String(desired._id), relayId = String(relay._id), exitId = String(desired.bridgeNode);
        const controllerReads = [];
        if (dual) {
            const { pathGroupFor } = require('../../services/rebuildPathGroup');
            const { controllerConfigs } = require('../../services/rebuildPathProfiles');
            fixture.composition.nodes.find(card => card._id === desired.bridgeNode).ipv6 = '2001:4860::202';
            Object.assign(desired, { dualStack: true, returnDelaySec: 10 });
            desired.pathGroup = pathGroupFor(desired);
            desired.rebuildAppliedPathGroup = { ...desired.pathGroup, returnDelaySec: 10 };
            const installed = composeRebuildProfiles(fixture.composition);
            fixture.current = installed.map(({ config, ...row }) => ({ ...row, bytes: Buffer.from(JSON.stringify(config)) }));
            const config = controllerConfigs(installed, fixture.links).get(relayId);
            fixture.controller = id => {
                assert.equal(id, relayId);
                return {
                    async inspect() {
                        return { bootId: '00000000-0000-4000-8000-000000000001', generation: 'a'.repeat(32),
                            config, enabled: true, running: true };
                    },
                    preflight: () => assert.fail('controller write preflight'),
                    apply: () => assert.fail('controller write'),
                    rollback: () => assert.fail('controller rollback'),
                    async status(groupId) {
                        assert.equal(groupId, linkId);
                        controllerReads.push(groupId);
                        return { controller: 'running', activeFamily: 6, observedAt: new Date().toISOString(),
                            paths: [{ family: 6, ok: true }, { family: 4, ok: true }] };
                    },
                };
            };
        }
        const original = desired[field];
        desired[field] = value;
        const writes = [], ports = [];
        fixture.onReplace = args => writes.push(args);
        fixture.onReady = (id, input) => { if (id === relayId) ports.push(input.port); };
        const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), { business: true, fixture });
        const before = [...mounted.bySlot].map(([key, row]) => [key, row.sha256, ...row.native]);
        const cards = [...mounted.store.current.nodes.values()].map(raw);
        const touched = new Set([...(mainChanges ? [`${relayId}:main`] : []), `${exitId}:bridge`]);
        const steps = [...touched].map(key => {
            const [nodeId, profile] = key.split(':');
            return { nodeId, profile };
        });
        const oldPort = desired.rebuildApplied.port;
        const newPort = desired.tunnelPort;
        async function apply(fromPort, toPort, snapshotRead=false) {
            const dialerOnly=snapshotRead&&!mainChanges;
            writes.length = ports.length = controllerReads.length = 0;
            const preview = await mounted.send('/rebuild/preview', { linkId });
            assert.equal(preview.status, 200, preview.body.error?.code);
            assert.equal(preview.body.allowed, true, preview.body.transitRefusal ?? preview.body.ipv6Refusal);
            assert.ok(!preview.body.clientChanges?.length);
            assert.deepEqual(preview.body.familyRestarts, steps);
            if (dual&&!dialerOnly) {
                assert.deepEqual(preview.body.pathControllers, [{ nodeId: relayId, action: 'keep' }]);
                assert.deepEqual(preview.body.ipv6Checks.map(({ family, ok, port }) => [family, ok, port]), [[6, true, toPort], [4, true, toPort]]);
                assert.deepEqual(controllerReads, [linkId]);
            } else if(dialerOnly){
                assert.equal(preview.body.pathControllers,undefined);
                assert.deepEqual(ports,[]);
                assert.deepEqual(controllerReads,[]);
            } else assert.deepEqual(ports, [fromPort]);
            assert.deepEqual(writes, []);
            const oldEpoch = mounted.store.current.links.get(linkId).rebuildApplyEpoch;
            const result = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview: preview.body.previewId });
            assert.equal(result.status, 200, result.body.error?.code);
            assert.deepEqual(writes, steps.map(({ nodeId, profile }) => ({ id: nodeId, profile, linkEditId: linkId, pathLinkId: undefined })));
            if(dialerOnly){
                assert.deepEqual(ports,[]);
                assert.deepEqual(controllerReads,[]);
            } else if (dual) {
                assert.deepEqual(ports, []);
                assert.ok(controllerReads.length >= 4);
            } else {
                assert.equal(ports.at(-1), toPort);
                assert.ok(ports.slice(0, -1).every(port => port === fromPort));
            }
            const saved = BSON.deserialize(raw(mounted.store.current.links.get(linkId)));
            assert.equal(saved.rebuildDesiredEdited, undefined);
            assert.deepEqual(saved.rebuildApplied, appliedLink(saved));
            assert.deepEqual(saved.rebuildAppliedPathGroup, desired.rebuildAppliedPathGroup);
            assert.equal(saved.rebuildApplied.port, toPort);
            assert.notEqual(saved.rebuildApplyEpoch, oldEpoch);
            assert.equal(saved.rebuildAppliedMainSha256, mounted.bySlot.get(`${relayId}:main`).sha256);
            assert.deepEqual([...mounted.store.current.nodes.values()].map(raw), cards);
            assert.equal(mounted.owner, undefined);
        }
        if (field === 'tunnelPort') {
            const { COLLECTION } = require('../../services/rebuildShortLinkScope');
            const commitsBefore = mounted.store.commits.length;
            const automatic = await mounted.send('/rebuild/preview', { linkId });
            assert.equal(automatic.status, 200, JSON.stringify(automatic.body));
            assert.equal(automatic.body.allowed, true);
            assert.equal(mounted.store.commits.length, commitsBefore + 1);
            const snapshots = mounted.store.current[COLLECTION];
            assert.equal(snapshots.size, 1);
            const [[scopeId, captured]] = [...snapshots];
            snapshots.delete(scopeId);
            const absentAtApply = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview:automatic.body.previewId });
            assert.equal(absentAtApply.status,409);
            assert.equal(snapshots.size,0, 'Apply never fills the missing record');
            assert.equal(mounted.store.commits.length,commitsBefore+1);
            snapshots.set(scopeId,captured);
            assert.deepEqual(writes, []);
            assert.deepEqual([...mounted.store.current.nodes.values()].map(raw), cards);
            assert.deepEqual([...mounted.bySlot].map(([key, row]) => [key, row.sha256, ...row.native]), before);
            assert.equal(mounted.store.current.links.get(linkId).rebuildDesiredEdited, true);
            assert.equal(mounted.owner, undefined);
        }
        await apply(oldPort, newPort);
        const forward = composeRebuildProfiles(fixture.composition);
        for (const [index, [key, row]] of [...mounted.bySlot].entries()) {
            const target = forward.find(({ nodeId, profile }) => `${nodeId}:${profile}` === key);
            assert.deepEqual(JSON.parse(row.bytes), target.config);
            assert.equal(row.sha256 !== before[index][1], touched.has(key));
            assert.equal(row.native[2] !== before[index].at(-1), touched.has(key));
        }
        const inverse = mounted.store.current.links.get(linkId);
        inverse[field] = field === 'tunnelPort' ? new BSON.Int32(original) : original;
        inverse.status = 'pending';
        inverse.rebuildDesiredEdited = true;
        await apply(newPort, oldPort, true);
        assert.deepEqual([...mounted.bySlot].map(([key, row]) => [key, row.sha256]), before.map(row => row.slice(0, 2)));
        assert.equal(mounted.store.commits.length, field === 'tunnelPort' ? 3 : 2);
    });
}

for (const fault of ['mixed port and REALITY edit', 'changed REALITY destination', 'wrong applied port', 'unselected preimage drift', 'stale peer generation']) {
    test(`mounted pinned reverse link refuses ${fault}`, async t => {
        const { fixture, desired } = require('../../services/tests/helpers/stockOrdinaryFamily').stockFamilyFixture();
        const linkId = String(desired._id);
        desired.ipVersion = 4;
        desired.tunnelPort = 51900;
        if (fault === 'mixed port and REALITY edit') desired.realitySni = ['another-cover.invalid'];
        if (fault === 'changed REALITY destination') desired.realityDest = 'another-cover.invalid:443';
        if (fault === 'wrong applied port') desired.rebuildApplied.port++;
        const mounted = await mountStockScoped(t, () => assert.fail('selector writer'), { business: true, fixture });
        const unselected = mounted.bySlot.get(`${fixture.composition.nodes[0]._id}:bridge`);
        if (fault === 'unselected preimage drift') {
            const profile = JSON.parse(unselected.bytes);
            profile.log.loglevel = 'debug';
            unselected.bytes = Buffer.from(JSON.stringify(profile));
            unselected.sha256 = sha(unselected.bytes);
        }
        const preview = await mounted.send('/rebuild/preview', { linkId });
        if (fault === 'stale peer generation') {
            assert.equal(preview.status, 200);
            assert.equal(preview.body.allowed, true, preview.body.transitRefusal);
            unselected.native[2] = '99999';
            const apply = await mounted.send(`/links/${linkId}/deploy`, { expectedPreview: preview.body.previewId });
            assert.equal(apply.status, 409);
        } else {
            assert.equal(preview.status,409);
            assert.equal(preview.body.error?.code,'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH');
        }
        assert.equal(mounted.events.some(event => event.startsWith('family:') || event === 'unexpected-effect'), false);
        assert.equal(mounted.store.commits.length, fault === 'stale peer generation' ? 1 : 0);
        assert.equal(mounted.store.current.links.get(linkId).rebuildDesiredEdited, true);
        assert.equal(mounted.owner, undefined);
    });
}

test('mounted scoped Apply journals only the first safe pre-promotion refusal after handback', async t => {
    const host = scopedHostModel(), faults = {};
    let fault;
    const mounted = await mountStockScoped(t, async (...args) => {
        const native = await host.prepareNative(...args);
        return { ...native, async verifyOpening(...input) {
            const verified = await native.verifyOpening(...input);
            if (fault === 'opening') throw markNativeFailure(privateObservationError(), 'PATH_FLOCK', P);
            faults.heldEstate = fault;
            return verified;
        } };
    }, { business: true, hostWindow: host.hostWindow, faults });
    const { send, app, journal, store, PATHS } = mounted;
    const before = mounted.snapshot();
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed, preview.body.transitRefusal], [200, true, undefined]);
    for (fault of ['BUSINESS', 'generation', 'read', 'opening']) {
        faults.businessStorage = fault === 'BUSINESS';
        delete faults.heldEstate;
        const id = randomUUID(), frameOffset = host.frames.length;
        const code = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
        const detail = fault === 'BUSINESS' ? { code: fault } : fault === 'opening' ? { code: 'SCOPE:OPENING', nodeId: P }
            : { code: 'ESTATE', nodeId: P, profile: 'main', pinDiff: fault };
        const expected = { code, detail };
        const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
        assert.deepEqual([apply.status, apply.body.error?.code, apply.body.applyOutcome, apply.body.transitRefusal],
            [409, code, 'not-dispatched', expected]);
        const polled = await app.poll(id);
        assert.deepEqual([polled.status, polled.body.status, polled.body.current.step, polled.body.transitRefusal],
            [200, 'failed', 'prepare', expected]);
        assert.deepEqual(journal.rows.get(id).transitRefusal, expected);
        assert.doesNotMatch(JSON.stringify([apply.body, polled.body]), /fixture-private|UNLISTED/);
        assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
        assert.equal(mounted.owner, undefined);
        assert.equal(store.commits.length, 0);
        assert.ok(host.frames.slice(frameOffset).every(([, action]) => ['hold', 'abort'].includes(action)));
    }
    assert.deepEqual(mounted.snapshot(), before);
    assert.deepEqual(readdirSync(PATHS.journal), []);
});

test('mounted scoped Apply reports unjoined acquisition without claiming handback', async t => {
    const host = scopedHostModel();
    let nodeId;
    const { send, app, journal, store, PATHS, snapshot } = await mountStockScoped(t, host.prepareNative, {
        business: true, async hostWindow({ id, opts }) {
            nodeId = id;
            assert.equal(await opts.verifyOwner(), true);
            throw privateObservationError();
        },
    });
    const before = snapshot();
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    const id = randomUUID();
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    assert.match(nodeId, /^[a-f0-9]{24}$/);
    const code = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const expected = { code, detail: { code: 'SCOPE:ACQUIRE', nodeId, reason: 'OPEN' } };
    assert.deepEqual([apply.status, apply.body.error?.code, apply.body.error?.retryAllowed, apply.body.applyOutcome, apply.body.transitRefusal],
        [409, code, false, 'unknown', expected]);
    const polled = await app.poll(id);
    assert.deepEqual([polled.status, polled.body.status, polled.body.error, polled.body.current.step, polled.body.transitRefusal],
        [200, 'unknown', 'unconfirmed', 'prepare', expected]);
    assert.deepEqual(journal.rows.get(id).transitRefusal, expected);
    assert.doesNotMatch(JSON.stringify([apply.body, polled.body]), /fixture-private|UNLISTED/);
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'unknown' });
    assert.equal(store.owner?.allowStaleUnlock, false);
    assert.equal(store.owner?.cutover, undefined);
    assert.equal(store.commits.length, 0);
    assert.deepEqual(readdirSync(PATHS.journal), []);
    assert.deepEqual(snapshot(), before);
});

for (const offlineAfter of ['held', 'promote', 'intent']) test(`mounted scoped Apply loses original SSH at ${offlineAfter}`, async t => {
    const host = scopedHostModel(), faults = { attestOptions: [] };
    const mounted = await mountStockScoped(t, async (...args) => {
        const native = await host.prepareNative(...args);
        return { ...native, async verifyOpening(...input) {
            const verified = await native.verifyOpening(...input);
            faults.offlineNode = R;
            if (offlineAfter !== 'held') faults.offlineAfter = offlineAfter;
            return verified;
        } };
    }, { business: true, hostWindow: host.hostWindow, faults });
    const { app, store, PATHS, send, snapshot } = mounted;
    const before = snapshot();
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    const roster = faults.attestOptions.splice(0).map(([nodeId, options]) => {
        assert.equal(options, undefined);
        return nodeId;
    });
    assert.ok(roster.includes(R));
    const id = randomUUID();
    if (offlineAfter !== 'held') {
        faults.journal = { read: scope => createFileCutoverJournal({ directory: PATHS.journal }).read(scope) };
    }
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    assert.deepEqual(faults.attestOptions, roster.map(nodeId => [nodeId, { retryInitialConnect: true }]));
    const polled = await app.poll(id);
    assert.equal(store.commits.length, 0);
    assert.deepEqual(snapshot(), before);
    assert.ok(host.frames.length && host.frames.every(([, action]) => ['hold', 'abort'].includes(action)));
    assert.doesNotMatch(JSON.stringify([apply.body, polled.body]), /fixture-private|UNLISTED/);
    if (offlineAfter === 'intent') {
        assert.deepEqual([apply.status, apply.body.error.code, apply.body.applyOutcome, polled.body.status],
            [409, 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', 'unknown', 'unknown']);
        assert.equal(store.owner.cutover.scope, id);
        assert.equal(faults.journal.read(id).pending.step.id, 'step-1');
        const status = await app.status(id);
        assert.deepEqual([status.body.operationId, status.body.status], [id, 'unknown']);
        return;
    }
    const code = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
    const refusal = { code, detail: { code: 'SCOPE:SSH', nodeId: R } };
    assert.deepEqual([apply.status, apply.body.error.code, apply.body.applyOutcome, apply.body.transitRefusal],
        [409, code, 'not-dispatched', refusal]);
    assert.equal(apply.body.error.handbackConfirmed, true);
    assert.match(apply.body.error.message, /SSH/);
    assert.ok(apply.body.error.message.includes(R));
    assert.deepEqual([polled.body.status, polled.body.transitRefusal], ['failed', refusal]);
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
    assert.equal(store.owner, undefined);
    if (offlineAfter === 'held') assert.deepEqual(readdirSync(PATHS.journal), []);
    else assert.deepEqual([faults.journal.read(id).status, faults.journal.read(id).pending], ['not-dispatched', null]);
});

test('mounted first native read refusal hands back the real scoped owner and admits a fresh Preview without Resolve', async t => {
    const reason = 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId = 'runtime-proof-route';
    const host = scopedHostModel(action => action === 'read' && { ok: false, reason, checkId });
    const { send, app, journal, store, PATHS, snapshot } = await mountStockScoped(t, host.prepareNative,
        { business: true, hostWindow: host.hostWindow });
    const before = snapshot();
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    const id = randomUUID();
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    const saved = createFileCutoverJournal({ directory: PATHS.journal }).read(id);
    const { nodeId, phase } = saved.plan.steps[0];
    const detail = { code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action: 'read', reason, checkId };
    const refusal = { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail };
    assert.deepEqual([apply.status, apply.body.applyOutcome, apply.body.transitRefusal], [409, 'not-dispatched', refusal]);
    assert.deepEqual([apply.body.error.handbackConfirmed, apply.body.error.retryAllowed, apply.body.error.failure],
        [true, false, { phase: 'read', reason, nodeId, checkId }]);
    assert.deepEqual([saved.status, saved.pending, saved.initialReadRefusal?.detail], ['not-dispatched', null, detail]);
    assert.equal(saved.initialReadRefusal.stepId, 'step-1');
    assert.match(saved.initialReadRefusal.intentHead, /^[a-f0-9]{64}$/);
    assert.equal(store.owner, undefined);
    assert.equal(store.commits.length, 0);
    assert.deepEqual(snapshot(), before);
    assert.deepEqual(host.frames.filter(([, action]) => !['hold', 'abort'].includes(action)), [[nodeId, 'read']]);
    const polled = await app.poll(id);
    assert.deepEqual([polled.body.status, polled.body.error, polled.body.transitRefusal], ['failed', 'refused', refusal]);
    assert.deepEqual(journal.rows.get(id).transitRefusal, refusal);
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
    const again = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([again.status, again.body.allowed], [200, true]);
    assert.equal(store.owner, undefined);
    assert.deepEqual(snapshot(), before);
});

test('mounted DIRECT busctl refusal is localized and Apply requires real lock handback', async t => {
    const code = 'REBUILD_L2TP_XRAY_BUSCTL_FAILED';
    const { t: translate } = require('../../middleware/i18n');
    const { locks, trace } = dbModel([], []);
    const result = { status: 'not-dispatched', allowed: false, retryAllowed: false, reason: code };
    let handedBack = true;
    const app = await mount(t, { async execute(input) {
        if (input.preview) throw Object.assign(new Error(privateObservation), { code });
        if (!handedBack) return { ...result, handbackConfirmed: true };
        return locks.run(() => ({ ...result }), { allowStaleUnlock: false, ordinaryMembership: true });
    } }, persistence().operations);
    const post = (path, lang, body, id) => app.send(`${base}${path}`, { method: 'POST', body, lang, id, journal: false }).result;
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const message = translate(`network.rebuildPreview.operationErrors.${code}`, lang);
        const preview = await post('/rebuild/preview', lang, { linkId: FIRST });
        assert.deepEqual([preview.status, preview.body], [409, { error: { code, message } }]);
        const apply = await post(`/links/${FIRST}/deploy`, lang, { expectedPreview: 'a'.repeat(64) }, randomUUID());
        assert.equal(apply.status, 409);
        assert.equal(apply.body.applyOutcome, 'not-dispatched');
        const error = apply.body.error;
        assert.deepEqual([error.code, error.reason, error.outcome, error.handbackConfirmed, error.retryAllowed],
            ['REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', code, 'not-dispatched', true, false]);
        assert.equal(error.message, `${translate('network.rebuildPreview.mainCutover.notDispatched', lang)} ${message}`);
    }
    assert.equal(trace.filter(event => event === 'release-owner').length, 3);
    handedBack = false;
    const unconfirmed = await post(`/links/${FIRST}/deploy`, 'ru', { expectedPreview: 'a'.repeat(64) }, randomUUID());
    assert.deepEqual([unconfirmed.status, unconfirmed.body.applyOutcome, unconfirmed.body.error.code,
        unconfirmed.body.error.reason, unconfirmed.body.error.handbackConfirmed],
        [409, 'unknown', 'REBUILD_MAIN_CUTOVER_UNRESOLVED', undefined, undefined]);
});

test('mounted scoped Apply projects runtime reads through the HTTP and operation journal dispositions', async t => {
    const journal = persistence();
    const { locks, trace } = dbModel([], []);
    const activationCode = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
    const unknownCode = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const reason = 'REBUILD_MAIN_RUNTIME_UNPROVED';
    const detail = { code: `STEP:prepare:NATIVE_STEP:${R}`, nodeId: R, action: 'read', reason, checkId: 'runtime-plan' };
    const { checkId, ...legacy } = detail;
    const before = 'b'.repeat(64);
    const rawFailure = { phase: 'read', reason, nodeId: R, checkId, privateObservation };
    let execute;
    const app = await mount(t, { execute: input => {
        assert.equal(input.expectedPreview, before);
        assert.equal(input.preview, false);
        return execute();
    } }, journal.operations);
    const post = id => app.send(`${base}/links/${FIRST}/deploy`, { method: 'POST', id, body: { expectedPreview: before } }).result;
    for (const native of [detail, legacy]) {
        const failure = { phase: 'read', reason, nodeId: R, ...(native.checkId && { checkId: native.checkId }) };
        for (const handedBack of [true, false]) {
            // Use the original lock path to brand a completed callback result.
            // The fixture supplies the Apply result at the service boundary.
            execute = handedBack ? () => locks.run(() => activationNotDispatched(native), { allowStaleUnlock: false, ordinaryMembership: true })
                : () => { throw markScopeFailure(Object.assign(new Error(privateObservation), { code: unknownCode }), { ...native, privateObservation }); };
            const id = randomUUID();
            const transitRefusal = { code: handedBack ? activationCode : unknownCode, detail: native };
            const outcome = handedBack ? 'not-dispatched' : 'unknown';
            const apply = await post(id);
            assert.deepEqual([apply.status, apply.body.operationId, apply.body.applyOutcome, apply.body.transitRefusal],
                [409, id, outcome, transitRefusal]);
            const { error } = apply.body;
            assert.deepEqual([error.code, error.outcome, error.retryAllowed, error.handbackConfirmed, error.failure],
                [transitRefusal.code, outcome, false, handedBack ? true : undefined, failure]);
            const polled = await app.poll(id);
            assert.deepEqual([polled.status, polled.body.status, polled.body.error, polled.body.transitRefusal],
                [200, handedBack ? 'failed' : 'unknown', handedBack ? 'refused' : 'unconfirmed', transitRefusal]);
            assert.deepEqual(journal.rows.get(id).transitRefusal, transitRefusal);
            assert.deepEqual((await app.status(id)).body, { operationId: id, status: outcome, ...(!handedBack && { transitRefusal }) });
            assert.equal((await app.poll(id, 'other')).status, 404);
            assert.doesNotMatch(JSON.stringify([apply.body, polled.body, journal.rows.get(id).transitRefusal]), /fixture-private/);
        }
    }
    assert.equal(trace.filter(event => event === 'release-owner').length, 2);
    for (const suspect of [
        () => ({ ...activationNotDispatched(detail), handbackConfirmed: true, failure: rawFailure }),
        () => { throw Object.assign(new Error(privateObservation), { code: activationCode, handbackConfirmed: true, failure: rawFailure }); },
        () => { throw Object.assign(new Error(privateObservation), { code: unknownCode, detail, failure: rawFailure }); },
        () => { throw markScopeFailure(Object.assign(new Error(privateObservation), { code: unknownCode }), { ...detail, action: 'stop', checkId: undefined }); },
    ]) {
        execute = suspect;
        const id = randomUUID();
        const apply = await post(id);
        assert.deepEqual([apply.status, apply.body.applyOutcome, apply.body.error.handbackConfirmed], [409, 'unknown', undefined]);
        assert.notEqual(apply.body.error.failure?.phase, 'read');
        assert.equal(apply.body.error.failure?.nodeId, undefined);
        assert.equal(apply.body.error.failure?.checkId, undefined);
        assert.equal(journal.rows.get(id).status, 'unknown');
        assert.notEqual(journal.rows.get(id).transitRefusal?.code, activationCode);
        assert.doesNotMatch(JSON.stringify(apply.body), /fixture-private/);
    }
});

for (const fault of ['receiver', 'observer', 'fence']) test(`mounted scoped Apply emits and reads back a redacted reconcile failure (${fault})`, async t => {
    const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});
    const host = scopedHostModel(action => fault === 'receiver' && action === 'reconcile' && {
        ok: false, reason: 'REBUILD_AGENT_RECONCILE_UNPROVED', checkId: 'journal-timeout',
    });
    const { send, app, journal, store, PATHS, service } = await mountStockScoped(t, async (...args) => {
        const native = await host.prepareNative(...args);
        if (fault === 'receiver') return native;
        return { ...native, async verifyReconciled({ nodeId }) {
            if (fault === 'fence') throw markNativeFailure(privateObservationError(), 'ADMISSION_CONNECTION_ISSUE', nodeId,
                undefined, { fence: 'after-serving' });
            const { createTransport } = require('../../services/rebuildTransport');
            const { observeMain } = require('../../services/rebuildMainAuthority');
            const card = args[0].composition.nodes.find(card => String(card._id) === nodeId);
            const probe = createTransport(card, class {}, { mainApply: true });
            const { performance } = require('node:perf_hooks');
            const clock = t.mock.method(performance, 'now', () => 4000);
            try { await observeMain(probe, card, true); }
            catch (error) { throw markNativeFailure(privateObservationError(), 'MAIN_OBSERVE_EXEC', nodeId, error); }
            finally { clock.mock.restore(); }
        } };
    }, { business: true, hostWindow: host.hostWindow, faults: { nativeApi: fault === 'observer' } });
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    const id = randomUUID();
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    const native = createFileCutoverJournal({ directory: PATHS.journal });
    const saved = native.read(id);
    const { id: stepId, nodeId, phase } = saved.plan.steps[0];
    const [check, fields] = fault === 'observer' ? ['MAIN_OBSERVE_EXEC', { observeCause: 'attest', elapsedMs: 0 }]
        : fault === 'fence' ? ['ADMISSION_CONNECTION_ISSUE', { fence: 'after-serving' }]
            : ['NATIVE_STEP', { reason: 'REBUILD_AGENT_RECONCILE_UNPROVED', checkId: 'journal-timeout' }];
    const detail = { code: `STEP:${phase}:${check}:${nodeId}`, nodeId,
        action: fault === 'receiver' ? 'reconcile' : 'verify-reconciled', ...fields };
    const transitRefusal = { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', detail };
    assert.deepEqual([apply.status, apply.body.applyOutcome, apply.body.transitRefusal], [409, 'unknown', transitRefusal]);
    assert.deepEqual(saved.failure, { detail, stepId, direction: 'forward' });
    assert.equal(saved.pending.step.id, stepId);
    assert.equal(saved.restored.length, 0);
    assert.equal(store.commits.length, 0);
    assert.equal(store.owner.allowStaleUnlock, false);
    assert.deepEqual(journal.rows.get(id).transitRefusal, transitRefusal);
    assert.deepEqual((await app.poll(id)).body.transitRefusal, transitRefusal);
    assert.deepEqual((await app.status(id)).body.transitRefusal, transitRefusal);
    const warnings = warn.mock.calls.map(({ arguments: [message] }) => message).filter(message =>
        message.includes('rebuild.ordinary_scoped.step_failed')).map(JSON.parse);
    assert.deepEqual(warnings, [{ event: 'rebuild.ordinary_scoped.step_failed', operationId: id, stepId, direction: 'forward', ...detail }]);
    assert.doesNotMatch(JSON.stringify(warn.mock.calls.map(({ arguments: [message] }) => message)), /fixture-private|UNLISTED/);

    store.Node.db.db = { collection(name) {
        assert.equal(name, mainRecoveryRows);
        return { async findOne() { return null; } };
    } };
    const locks = makeLocks(store.Node.db.collection(REBUILD_LOCK_COLLECTION), Date.now, { cutoverJournalDirectory: PATHS.journal });
    const fresh = await mount(t, { ...service, locks }, persistence().operations);
    assert.deepEqual((await fresh.status(id)).body.detail, detail);
    assert.deepEqual((await fresh.poll(id)).body.detail, detail);
});

test('mounted scoped Apply and its status expose the durable barrier diagnostic', async t => {
    const host = scopedHostModel();
    const mounted = await mountStockScoped(t, async (...args) => {
        const native = await host.prepareNative(...args);
        return { ...native, async testMain(request) {
            if (request.phase === 'prepared' && request.nodeId === R) {
                throw markNativeFailure(privateObservationError(), 'PATH_EXEC', R, undefined, { reason: 'timeout', stage: 'rpc' });
            }
            return native.testMain(request);
        } };
    }, { business: true, hostWindow: host.hostWindow });
    const { send, app, journal, store, PATHS, service } = mounted;
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.deepEqual([preview.status, preview.body.allowed], [200, true]);
    const id = randomUUID();
    const apply = await send(`/links/${FIRST}/deploy`, { expectedPreview: preview.body.previewId }, id);
    const code = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
    const detail = { code: `BARRIER:prepared:PATH_EXEC:${R}`, nodeId: R };
    const expected = { code, detail };
    assert.deepEqual([apply.status, apply.body.error?.code, apply.body.error?.retryAllowed, apply.body.applyOutcome, apply.body.transitRefusal],
        [409, code, false, 'unknown', expected]);
    const polled = await app.poll(id);
    assert.deepEqual([polled.status, polled.body.status, polled.body.transitRefusal], [200, 'unknown', expected]);
    const status = await app.status(id);
    assert.deepEqual(status.body, { operationId: id, status: 'unknown', transitRefusal: expected });
    assert.deepEqual(journal.rows.get(id).transitRefusal, expected);
    assert.equal(store.owner.cutover.operationId, id);
    const nativeJournal = createFileCutoverJournal({ directory: PATHS.journal });
    const recorded = nativeJournal.read(store.owner.cutover.scope);
    assert.deepEqual(recorded.failure, { detail });
    assert.doesNotMatch(JSON.stringify([apply.body, polled.body, status.body]), /fixture-private|UNLISTED/);
    assert.equal(store.owner.allowStaleUnlock, false);
    assert.equal(store.commits.length, 0);

    // The fresh router has no local Apply row or advisory journal. Its only
    // evidence is the retained owner and the real on-disk v4 journal.
    let lookupId = id;
    store.Node.db.db = { collection(name) {
        assert.equal(name, mainRecoveryRows);
        return { async findOne(filter, { readPreference, readConcern }) {
            assert.deepEqual([filter, readPreference, readConcern], [{ _id: lookupId }, 'primary', { level: 'majority' }]);
            return null;
        } };
    } };
    const locks = makeLocks(store.Node.db.collection(REBUILD_LOCK_COLLECTION), Date.now, { cutoverJournalDirectory: PATHS.journal });
    const fresh = await mount(t, { ...service, locks }, persistence().operations);
    const durable = { operationId: id, kind: 'apply', recovery: 'main-cutover', status: 'unknown', applyOutcome: 'unknown', detail };
    assert.deepEqual((await fresh.status(id)).body, durable);
    assert.deepEqual((await fresh.poll(id)).body, durable);

    // Model the historical format with a separately generated native UUID
    // and a journal prefix from before the diagnostic field was introduced.
    const legacy = randomUUID();
    const cutover = { ...store.owner.cutover, scope: legacy, operationId: legacy, fenceId: randomUUID() };
    await reserveOrdinaryCutover(nativeJournal, { ...recorded.plan, ...cutover }, () => {});
    store.owner.cutover = cutover;
    const { detail: _detail, ...legacyPending } = durable;
    lookupId = legacy;
    assert.deepEqual((await fresh.poll(legacy)).body, { ...legacyPending, operationId: legacy });
    assert.deepEqual((await fresh.status(legacy)).body, { ...legacyPending, operationId: legacy });
    lookupId = id;
    assert.equal((await fresh.status(id)).status, 404);
});

for (const unsetMode of [false, true]) test('mounted scoped forward and inverse Confirm settle across reverse observations and restore the exact profile bytes' +
    (unsetMode ? ' (NODE_ENV absent)' : ''), { timeout: 30000 }, async t => {
    const host = scopedHostModel();
    const mounted = await mountStockScoped(t, host.prepareNative, { business: true, hostWindow: host.hostWindow });
    if (unsetMode) {
        delete process.env.NODE_ENV;
        delete mounted.env.NODE_ENV;
    }
    const { send, app, store, events, bySlot, PATHS } = mounted;
    const estate = () => new Map([...bySlot].map(([key, row]) => [key, { bytes: Buffer.from(row.bytes), native: [...row.native] }]));
    const opening = estate();
    const readCard = () => BSON.deserialize(raw(store.current.nodes.get(P)));
    const openingPublication = readCard()[publicationField];
    const pathPins = [FIRST, MIDDLE, EAST_EDGE, GEO_EDGE].sort();
    const draft = readCard();
    if (!unsetMode) Object.assign(draft.xray.extraInbounds.find(row => row.inboundTag === tag), { label: '🚀 Восток', uniqueName: true });
    const saveDraft = await store.Node.collection.updateMany({ _id: draft._id },
        { $set: { xray: draft.xray, [PIN_FIELD]: [...pathPins, ...pathPins.map(id => `draft:${id}`)] } });
    assert.equal(saveDraft.modifiedCount, 1);
    const diagnostic = response => JSON.stringify({ code: response.body.error?.code, outcome: response.body.applyOutcome,
        commits: store.commits.length, storageCalls: events.filter(event => event === 'storage').length,
        frameActions: host.frames.map(([, action]) => action), phases: host.phases });
    let lastPreview;
    async function apply(leg) {
        const frameOffset = host.frames.length;
        const traceOffset = store.trace.length;
        const oldScopes = new Set(host.scopes), before = estate(), card = readCard();
        const preview = await send('/rebuild/preview', { nodeId: P });
        assert.equal(preview.status, 200);
        assert.equal(preview.body.allowed, unsetMode, diagnostic(preview));
        if (!unsetMode) {
            assert.equal(preview.body.clientChangesConfirmable, true, JSON.stringify(preview.body.clientChanges));
            assert.deepEqual(preview.body.clientChanges[0].inbounds[0].changes.map(change => change.field), ['label', 'uniqueName']);
            assert.equal((await send('/topology/deploy', { nodeId: P, expectedPreview: preview.body.previewId }, randomUUID())).status, 409);
            const consent = { nodeId: P, expectedPreview: preview.body.previewId, acceptClientChanges: preview.body.acceptClientChanges };
            assert.equal((await send('/topology/deploy', { ...consent,
                acceptClientChanges: 'f'.repeat(64) }, randomUUID())).status, 409);
            const changedDraft = readCard();
            changedDraft.xray.extraInbounds.find(row => row.inboundTag === tag).label = '🧭 Другое имя';
            await store.Node.collection.updateMany({ _id: card._id }, { $set: { xray: changedDraft.xray } });
            assert.equal((await send('/topology/deploy', consent, randomUUID())).body.error.code, 'REBUILD_PREVIEW_CHANGED');
            await store.Node.collection.updateMany({ _id: card._id }, { $set: { xray: card.xray } });
            assert.deepEqual(readCard()[publicationField], card[publicationField]);
        }
        assert.match(preview.body.previewId, /^[a-f0-9]{128}$/);
        assert.equal(preview.body.previewId !== lastPreview, true);
        lastPreview = preview.body.previewId;
        assert.equal(host.frames.length, frameOffset);
        const phaseOffset = host.phases.length;
        assert.equal(store.commits.length, leg - 1);
        assert.equal(events.filter(event => event === 'storage').length, leg - 1);
        // The sweep publishes liveness while the operator holds the Preview.
        const observation = await store.Link.collection.updateMany({ _id: new ObjectId(EAST_EDGE) },
            { $set: { rebuildReverseObservation: { observedAt: new Date(1700000000000 + leg) } } });
        assert.equal(observation.modifiedCount, 1);
        const links = new Map([...store.current.links].map(([id, row]) => [id, raw(row)]));
        const expected = mounted.candidate.images.plannerInput.after;
        const id = randomUUID();
        const ack = await send('/topology/deploy', { nodeId: P, expectedPreview: preview.body.previewId,
            ...(!unsetMode && { acceptClientChanges: preview.body.acceptClientChanges }) }, id);
        assert.equal(ack.status, 200, diagnostic(ack));
        assert.equal(ack.body.executionMode, 'rebuild');
        assert.equal(ack.body.allowed, true);
        assert.equal(ack.body.status, 'succeeded');
        assert.equal(ack.body.operationId, id);
        assert.equal(ack.body.previewId === lastPreview, true);
        assert.deepEqual(await app.status(id).then(row => [row.status, row.body]), [200, { operationId: id, status: 'succeeded' }]);
        const poll = await app.poll(id);
        assert.equal(poll.status, 200);
        assert.equal(poll.body.operationId, id);
        assert.equal(poll.body.status, 'succeeded');
        const lock = await app.send(`${base}/rebuild/lock`).result;
        assert.deepEqual([lock.status, lock.body], [200, { locked: false }]);
        assert.equal(store.commits.length, leg);
        assert.equal(mounted.owner, undefined);
        assert.deepEqual(host.phases.slice(phaseOffset), ['restored', 'restored', 'prepared', 'cutover', 'final']);
        const trace = store.trace.slice(traceOffset);
        for (const name of ['invalidate-nodes', 'invalidate-subscriptions', 'invalidate-topology']) {
            assert.equal(trace.filter(event => event === name).length, 1);
            assert.ok(trace.indexOf('commit') < trace.indexOf(name) && trace.indexOf(name) < trace.lastIndexOf('release-owner'));
        }
        const scopes = [...host.scopes].filter(scope => !oldScopes.has(scope));
        assert.equal(scopes.length, 1);
        const tail = createFileCutoverJournal({ directory: PATHS.journal }).read(scopes[0]);
        assert.equal(tail.version, 4);
        assert.equal(tail.status, 'applied');
        assert.equal(tail.pending, null);
        assert.deepEqual(tail.barriers.map(row => row.phase), ['prepared', 'cutover']);
        assert.deepEqual(tail.confirmed.map(row => row.step), mounted.candidate.plan.steps);
        const frames = host.frames.slice(frameOffset);
        assert.deepEqual(frames.filter(([, action]) => action === 'publish').map(([id]) => id), tail.plan.steps.map(step => step.nodeId));
        assert.deepEqual(frames.filter(([, action]) => action === 'finish').map(([id]) => id).sort(),
            [...new Set(tail.plan.steps.map(step => step.nodeId))].sort());
        assert.equal(frames.some(([, action]) => action === 'abort'), false);

        const artifacts = createCutoverArtifactStore({ directory: PATHS.artifacts,
            key: Buffer.from(hkdfSync('sha256', mounted.env.ENCRYPTION_KEY, 'celerity/rebuild/main/v1', 'artifacts', 32)) });
        const proof = artifacts.read({ plan: tail.plan, step: { id: 'terminal' } }, 'confirmed', tail.terminalProof);
        const terminalPins = JSON.parse(proof.subarray(0, proof.indexOf(10)));
        assert.equal(Object.keys(terminalPins).length, expected.length);
        assert.equal(bySlot.size, expected.length);
        for (const { nodeId, profile, bytes } of expected) {
            const slot = `${nodeId}:${profile}`, observed = bySlot.get(slot), prior = before.get(slot);
            assert.ok(observed.bytes.equals(bytes), `${slot} differs`);
            assert.deepEqual(terminalPins[slot], { sha256: sha(observed.bytes), generation: observed.native.join(':') });
            assert.equal(observed.native.join(':') === prior.native.join(':'), bytes.equals(prior.bytes));
        }
        const main = bySlot.get(`${P}:main`).bytes;
        const publication = prepareExtraPublication(card, JSON.parse(main), { nodeId: P, added: [], removed: [], edited: [tag] });
        assert.deepEqual(readCard()[publicationField], publication.update.$set[publicationField]);
        for (const [id, stored] of store.current.links) {
            const source = String(stored.portalNode), prior = BSON.deserialize(links.get(id));
            assert.equal(stored.rebuildAppliedMainSha256, sha(bySlot.get(`${source}:main`).bytes));
            if (stored.rebuildAppliedMainSha256 === prior.rebuildAppliedMainSha256) assert.ok(raw(stored).equals(links.get(id)));
            else assert.notEqual(stored.rebuildApplyEpoch, prior.rebuildApplyEpoch);
        }
    }
    await apply(1);
    assert.equal(readCard().xray.extraInbounds.find(row => row.inboundTag === tag).relayExitNodeId, EAST);
    if (!unsetMode) {
        assert.equal(readCard()[publicationField].extras.find(row => row.tag === tag).client.label, '🚀 Восток');
        assert.equal(readCard()[publicationField].extras.find(row => row.tag === tag).client.uniqueName, true);
    }
    assert.deepEqual(readCard()[PIN_FIELD], pathPins);
    const applied = estate();

    // Model only the desired-card Save result, keeping the actual forward
    // publication receipt, guards, links and host estate as inverse inputs.
    const card = readCard(), extra = card.xray.extraInbounds.find(row => row.inboundTag === tag);
    extra.relayExitNodeId = null;
    if (!unsetMode) for (const field of ['label', 'uniqueName']) {
        const client = openingPublication.extras.find(row => row.tag === tag).client;
        if (Object.hasOwn(client, field)) extra[field] = client[field];
        else delete extra[field];
    }
    const saved = await store.Node.collection.updateMany({ _id: card._id }, { $set: { xray: card.xray } });
    assert.equal(saved.modifiedCount, 1);
    await apply(2);
    assert.equal(readCard().xray.extraInbounds.find(row => row.inboundTag === tag).relayExitNodeId, null);
    assert.equal(Object.hasOwn(readCard(), PIN_FIELD), false);
    assert.deepEqual(readCard()[publicationField], openingPublication);
    for (const [slot, observed] of estate()) {
        const prior = opening.get(slot), forward = applied.get(slot);
        assert.ok(observed.bytes.equals(prior.bytes), `${slot} was not restored`);
        assert.equal(observed.native.join(':') === prior.native.join(':'), forward.bytes.equals(prior.bytes));
    }
});
