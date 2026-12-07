'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, readdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { randomUUID } = require('node:crypto');
const express = require('express');
const auth = require('../../middleware/auth');
const { routerForRebuild } = require('../cascadeRebuild');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { base, mount, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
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

async function mountStockScoped(t, prepareNative) {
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
    const privateRoot = mkdtempSync(join(tmpdir(), 'scoped-'));
    t.after(() => rmSync(privateRoot, { recursive: true, force: true }));
    const { initializeRebuildMainStorage } = require('../../services/rebuildMainStorage');
    const PATHS = Object.fromEntries(['journal', 'artifacts'].map(name => [name, join(privateRoot, 'rebuild-main', name)]));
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
                    return prepareNative(input, noEffect);
                } };
            if (name === './rebuildMainStorage') return { PATHS, initializeRebuildMainStorage() {
                events.push('storage');
                initializeRebuildMainStorage(privateRoot);
            } };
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
    const app = await mount(t, service, persistence().operations, Link, env);
    const send = (path, body, id) => app.send(base + path, { method: 'POST', body, id }).result;
    const snapshot = () => ({ links: structuredClone(f.links), nodes: structuredClone(f.composition.nodes),
        profiles: [...bySlot.values()].map(({ bytes, native }) => ({ digest: sha(bytes), native: [...native] })) });
    return { env, f, bySlot, events, send, app, privateRoot, snapshot, get candidate() { return candidate; }, get owner() { return owner; } };
}

test('mounted stock service passes exact MAIN and BRIDGE bytes and native generations to path readiness', async t => {
    const mounted = await mountStockScoped(t, () => { throw new Error('fixture stops before the affirmative native proof'); });
    const { env, f, bySlot, events, send } = mounted;
    const preview = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(preview.status, 200);
    const report = preview.body, { candidate } = mounted;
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
        assert.equal(disabled.body.allowed, false);
    }
    delete env.C3_REBUILD_CHAIN_APPLY;
    process.env.NODE_ENV = 'test';
    const development = await send('/rebuild/preview', { linkId: FIRST });
    assert.equal(development.status, 200);
    assert.equal(development.body.allowed, false);
    assert.equal(events.filter(value => value === 'native-readiness').length, 1);
});

test('mounted forward Preview accepts the prepared receiver and stale Confirm stays read-only', { timeout: 10000 }, async t => {
    const addresses = { fallbackIP: '192.0.2.254', geoIPs: { 'geoip:ru': '198.51.100.7' } };
    let admission = 'opening generation';
    const mounted = await mountStockScoped(t, ({ plan }, noEffect) => ({
        addresses, binding: sha(admission), bootstraps: new Map(plan.steps.map(({ nodeId }) => [nodeId, {}])),
        readHost: noEffect, testMain: noEffect, verifyReconciled: noEffect, verifyOpening: noEffect,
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
    const { planOrdinaryScopedPathObservations } = require('../../services/rebuildOrdinaryScopedPathProof');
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
