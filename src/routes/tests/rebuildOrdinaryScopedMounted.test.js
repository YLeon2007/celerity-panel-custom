'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const auth = require('../../middleware/auth');
const { routerForRebuild } = require('../cascadeRebuild');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { deriveOrdinaryScopedStageImages } = require('../../services/rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedActivation } = require('../../services/rebuildOrdinaryScopedApply');
const { stockFixture, P, FIRST, MIDDLE, EAST, THIRD, tag, sha } = require('../../services/tests/helpers/stockOrdinaryScoped');
const Module = require('node:module');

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
        let owned = false, held, scopeBinding = plan.planDigest, hooksEnabled = true;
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
                if (!hooksEnabled) return;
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
        app.use('/api/cascade', auth, routerForRebuild({ service, env }));
        const session = { authenticated: true, adminUsername: 'fixture' };
        const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
        async function send(path, body, extraHeaders = {}) {
            const response = await request(app, `/api/cascade${path}`, { method: 'POST', session, headers: { ...headers, ...extraHeaders }, body });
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
        assert.equal((await confirm()).status, 409);
        assert.deepEqual(events, []);
        hooksEnabled = true;
        assert.equal((await confirm()).status, 409);
        assert.deepEqual(events, ['native-entry']);
    });
}

test('mounted stock service passes exact MAIN and BRIDGE bytes and native generations to path readiness', async t => {
    const previousMode = process.env.NODE_ENV;
    const previousFlag = process.env.C3_REBUILD_CHAIN_APPLY;
    process.env.NODE_ENV = 'production';
    delete process.env.C3_REBUILD_CHAIN_APPLY;
    t.after(() => {
        if (previousMode === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = previousMode;
        if (previousFlag === undefined) delete process.env.C3_REBUILD_CHAIN_APPLY;
        else process.env.C3_REBUILD_CHAIN_APPLY = previousFlag;
    });
    const env = { NODE_ENV: 'production', C3_REBUILD_ENABLED: 'true', PANEL_DOMAIN: 'panel.invalid', ENCRYPTION_KEY: 'k'.repeat(32) };
    const f = stockFixture(undefined, EAST, { edit(composition) {
        composition.followRelayStates = [];
        for (const card of composition.nodes) {
            card.ssh = { username: 'root', port: 22, machineId: sha(card.ip).slice(0, 32), hostKeySha256: sha(card.ip) };
        }
        composition.controlPlaneAddresses.push(...composition.nodes.map(node => node.ip));
    } });
    const bySlot = new Map(f.current.map((row, i) => [`${row.nodeId}:${row.profile}`, { ...row, native: ['1', String(i + 30), '1700000000000'] }]));
    const peers = new Map(), events = [];
    let owner, candidate;
    const stockTransport = require('../../services/rebuildTransport');
    const noEffect = async () => { events.push('unexpected-effect'); assert.fail('fixture entered an effect'); };
    const modelTransport = node => {
        assert.ok(owner);
        assert.equal(peers.has(node._id), false, 'one original connector per peer per request');
        const row = profile => bySlot.get(`${node._id}:${profile}`);
        const transport = {
            async attest() { events.push('attest'); },
            async requireSupportedCore() {},
            async verifyMainConnection() { return !!owner; },
            async read(profile) { return JSON.parse(row(profile).bytes); },
            async observeMain() { return { code: 0, stderr: '', stdout: JSON.stringify(['main', 'bridge'].map(p => [row(p).sha256, row(p).native])) }; },
            async readOrdinaryScopedProfile(profile, expected) {
                assert.equal(expected, row(profile).sha256);
                events.push(`raw:${node._id}:${profile}`);
                return Buffer.from(row(profile).bytes);
            },
            async checkActivation(options) { assert.equal(options.readOnly, true); assert.equal(options.reattestRuntime, false); },
            stagePair: noEffect, putPair: noEffect, openOrdinaryScopedMainWindow: noEffect,
            async close() { assert.ok(owner); peers.delete(node._id); },
        };
        peers.set(node._id, transport);
        return transport;
    };
    const load = Module._load;
    t.mock.method(Module, '_load', function (name, parent, main) {
        if (parent?.filename.endsWith('/rebuildService.js')) {
            if (name === './rebuildTransport') return { ...stockTransport, createMainApplyTransport: modelTransport,
                createTransport: async node => { events.push('legacy-read'); return { ...modelTransport(node), checkActivation: undefined }; },
                async prepareOrdinaryScopedNative(input) {
                    candidate = input;
                    events.push('native-readiness');
                    throw new Error('fixture stops before the affirmative native proof');
                } };
            if (name === './rebuildOrdinaryScopedBusiness') return { prepareOrdinaryScopedBusiness: noEffect };
            if (name === './rebuildOrdinaryScopedPathProof') return {
                planOrdinaryScopedPathObservations: noEffect, createOrdinaryScopedPathObserver: noEffect,
            };
        }
        return load.call(this, name, parent, main);
    });
    const serviceModule = require.resolve('../../services/rebuildService');
    const stockModule = require.cache[serviceModule];
    delete require.cache[serviceModule];
    const { createRebuildService } = require(serviceModule);
    require.cache[serviceModule] = stockModule;
    t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; }, async lean() { return structuredClone(rows); } });
    const db = {};
    const Node = { db, find: () => query(f.composition.nodes), findOne: ({_id}) => query(f.composition.nodes.find(card => card._id === _id)), updateOne: noEffect };
    const Link = { db, find: () => query(f.links), updateOne: noEffect };
    const State = { db, find: () => query([]), updateOne: noEffect };
    const locks = { async run(fn, options) {
        assert.equal(owner, undefined);
        owner = { options };
        try { return await fn(async () => !!owner, () => assert.fail('no effect admitted')); }
        finally { owner = undefined; }
    } };
    const service = createRebuildService({ Link, Node, State, L2tpUser: { db }, locks, env,
        sync: { _getUsersForNode: async card => f.composition.usersByNode[card._id] ?? [] },
        assertNoRelayAccountIntent: async () => assert.ok(owner), cache: { invalidateAllSubscriptions: noEffect, invalidateNodes: noEffect } });
    const app = express();
    app.use('/api/cascade', auth, routerForRebuild({ service, env }));
    const session = { authenticated: true, adminUsername: 'fixture' };
    const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
    const send = (path, body) => request(app, `/api/cascade${path}`, { method: 'POST', session, headers, body });
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(preview.status, 200, JSON.stringify({ body: JSON.parse(preview.body), events }));
    const report = JSON.parse(preview.body);
    assert.equal(report.allowed, false);
    assert.equal(report.transitBlocked, true);
    assert.equal(events.at(-1), 'native-readiness');
    assert.equal(events.filter(value => value.startsWith('raw:')).length, f.current.length);
    for (const row of candidate.images.plannerInput.before) assert.deepEqual(row.bytes, bySlot.get(`${row.nodeId}:${row.profile}`).bytes);
    for (const row of candidate.images.cas.before) assert.equal(row.generation, bySlot.get(`${row.nodeId}:${row.profile}`).native.join(':'));
    assert.equal(candidate.inboundTag, tag);
    assert.equal(candidate.transports.size, 0, 'all original readers were disposed before HTTP returned');
    assert.equal((await send(`/links/${FIRST}/deploy`, { expectedPreview: report.previewId })).status, 409);
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);
    assert.ok(!events.includes('unexpected-effect'));
    for (const flag of ['', '0', '1']) {
        env.C3_REBUILD_CHAIN_APPLY = flag;
        const disabled = await send('/rebuild/preview', { linkId: FIRST });
        assert.equal(disabled.status, 200);
        assert.equal(JSON.parse(disabled.body).allowed, false);
    }
    delete env.C3_REBUILD_CHAIN_APPLY;
    process.env.NODE_ENV = 'test';
    const development = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(development.status, 200);
    assert.equal(JSON.parse(development.body).allowed, false);
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);
});
