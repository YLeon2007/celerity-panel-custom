// The exact stock Express router + authenticated PanelSession on private lo.
// The card uses stock composition/coordinator over modeled transport and store.
// The later reserve controller, draft and journal backing store are modeled.
'use strict';
const assert = require('node:assert/strict');
const { readlinkSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const express = require('express');
const auth = require('../../src/middleware/auth');
const { requirePanelCsrf } = require('../../src/routes/panel/csrf');
const { routerForRebuild } = require('../../src/routes/cascadeRebuild');
const { runRebuild } = require('../../src/services/rebuildCoordinator');
const { generateXrayConfigWithApi } = require('../../src/services/configGenerator');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { createHash } = require('node:crypto');

assert.match(process.env.C3_FORK_HTTP_PARENT_NS, /^net:\[\d+\]$/);
assert.notEqual(process.env.C3_FORK_HTTP_PARENT_NS, readlinkSync('/proc/self/ns/net'));
assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
const id = n => n.toString(16).padStart(24, '0');
const [anchor, portal, primary, reserve, geo, fallback] = [1, 2, 3, 4, 5, 6].map(id);
const main = node => [node, 'main'];
const bridge = node => [node, 'bridge'];
const order = [main(reserve), bridge(fallback), bridge(geo), main(portal)];
const prefix = '/api/cascade';
const reservePath = prefix + '/rebuild/relay-reserve/';
const session = {authenticated: true, adminUsername: 'offline-fixture', panelCsrfToken: 'fixture-csrf'};
const tracked = new Map(), calls = [];
let draft = null, applied = null;
assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_REMOVE_UNREACHABLE'), false);
const card = {_id: reserve, cascadeRole: 'relay', type: 'xray', active: true, ip: '127.0.0.1',
    port: 18004, xray: {inboundTag: 'fixture-client', apiPort: 19004, security: 'none'}};
const compose = composeRebuildProfiles({nodes: [card], links: [], usersByNode: {[reserve]: []}});
const setupMain = generateXrayConfigWithApi(card, []);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
let cardPreview, modeledBridge = null, modeledMain = JSON.parse(setupMain);
let held = false;
const cardDeps = {
    async global(work) {
        assert.equal(held, false);
        held = true;
        try { return await work(async () => assert(held)); } finally { held = false; }
    },
    async withNodes(ids, work) {
        assert(held);
        assert.deepEqual(ids, [reserve]);
        return work(async () => assert(held));
    },
    links: async () => [],
    nodeRole: () => 'relay',
    build: async (ids, links) => {
        assert.deepEqual(ids, [reserve]);
        assert.deepEqual(links, []);
        return {candidates: compose};
    },
    read: async (id, slot) => structuredClone(slot === 'main' ? modeledMain : modeledBridge),
    observeIdleRelayPreparation: async id => {
        assert.equal(id, reserve);
        assert(held);
        assert.equal(modeledBridge, null);
        assert.deepEqual(modeledMain, JSON.parse(setupMain));
        return {mainSha256: sha(setupMain), mainGeneration: '17', normalizeMain: true};
    },
    async putPair(id, pair) {
        assert(held);
        assert.equal(id, reserve);
        assert.equal(modeledBridge, null);
        modeledMain = pair.find(row => row.profile === 'main').config;
        modeledBridge = pair.find(row => row.profile === 'bridge').config;
        calls.push(['card-put']);
    },
    async checkIdleRelayBridgeInactive(id) {
        assert(held);
        assert.equal(id, reserve);
        assert.deepEqual(modeledBridge, compose.find(row => row.profile === 'bridge').config);
    },
    finish: async () => assert(held),
};
const cardState = () => ({mainSha256: sha(modeledBridge === null ? setupMain : JSON.stringify(modeledMain)),
    bridgeSha256: modeledBridge === null ? null : sha(JSON.stringify(modeledBridge))});
const project = () => ({linkId: anchor, gatewayId: fallback, geoGatewayId: geo, options: [{nodeId: reserve}],
    reserveNodeId: draft, appliedReserveNodeId: applied});
const report = () => {
    const adding = draft !== null;
    const rows = adding ? order : order.toReversed();
    return {allowed: true, previewId: (adding ? 'd' : 'e').repeat(128),
        nodes: rows.map(([nodeId, profile]) => ({nodeId, profiles: [{profile, change: 'replace', protectedChanged: false}]})),
        reserveRestart: {consentToken: (adding ? 'b' : 'c').repeat(64), nodes: rows.map(([nodeId, profile]) =>
            ({nodeId, profile, ppp: false, estimatedSeconds: [5, 10]}))}};
};
const service = {
    async execute(input) {
        if (input.nodeSelection === true) {
            assert.equal(input.nodeId, reserve);
            assert.equal(input.clientConfirmationOnly, true);
            assert.equal(input.linkId, undefined);
            assert.equal(input.acceptClientChanges, undefined);
            assert.equal(input.acceptPortalRestart, undefined);
            calls.push([input.preview ? 'card-preview' : 'card-apply']);
            const result = await runRebuild(cardDeps, input);
            if (input.preview) cardPreview = result.previewId;
            return result;
        }
        assert.equal(input.linkId, anchor);
        assert.equal(input.remove, false, 'reserve removal must never preview deleting the anchor');
        if (input.preview && calls.length === 3) {
            calls.push(['baseline-preview']);
            return {allowed: true, previewId: 'f'.repeat(128)};
        }
        const adding = draft !== null;
        const response = report();
        if (input.preview) {
            calls.push(['preview', adding]);
            return response;
        }
        assert.equal(input.expectedPreview, response.previewId);
        assert.equal(input.acceptPortalRestart, response.reserveRestart.consentToken);
        calls.push(['apply', adding]);
        applied = draft;
        return {allowed: true, previewId: response.previewId};
    },
};
const operations = {
    track(operationId, binding, kind) {
        assert.equal(tracked.has(operationId), false);
        const row = {operationId, kind, status: 'running'};
        tracked.set(operationId, {binding, row});
        return {plan() {}, start() {}, success() {}, async finish(status) { row.status = status; }};
    },
    async get(id, binding) {
        const value = tracked.get(id);
        return value?.binding === binding ? value.row : null;
    },
};
const app = express();
app.use(express.json(), (req, _res, next) => {
    assert.equal(req.headers.cookie, 'fixture-cookie');
    req.session = session;
    req.sessionID = 'one-loopback-session';
    next();
});
// Fixture-only read projection at a separate endpoint, never called by the harness.
app.get('/fixture/r2', auth, (_req, res) => res.json(cardState()));
// A real draft/store is already covered by the separately mounted Mongo test.
app.get(reservePath + primary, auth, (_req, res) => res.json({chains: [project()]}));
app.put(reservePath + anchor, auth, requirePanelCsrf, (req, res) => {
    assert.deepEqual(req.body, {nodeId: applied === null ? reserve : null});
    assert.equal(req.get('X-Rebuild-Operation-Id'), undefined);
    draft = req.body.nodeId;
    calls.push(['draft', draft !== null]);
    res.json(project());
});
app.use((req, _res, next) => {
    if (req.path === prefix + '/rebuild/preview') {
        const expected = calls.length === 0 ? {nodeId: reserve} : calls.length === 3 ? {linkId: anchor}
            : draft ? {domainLinkId: anchor} : {linkId: anchor, remove: false};
        assert.deepEqual(req.body, expected);
    }
    if (req.path === prefix + '/topology/deploy') {
        if (calls.length === 1) assert.deepEqual(req.body, {nodeId: reserve, expectedPreview: cardPreview});
        else {
            const expected = report();
            assert.deepEqual(req.body, {linkId: anchor, expectedPreview: expected.previewId,
                acceptPortalRestart: expected.reserveRestart.consentToken});
        }
    }
    next();
});
app.use(prefix, auth, routerForRebuild({env: {}, service, Link: {}, Node: {}, State: {}, operations,
    operationSessionSecret: 'owned-fixture-session-store'}));
const server = app.listen(0, '127.0.0.1', () => console.log(server.address().port));
process.stdin.on('end', () => server.close(() => {
    assert.deepEqual(calls, [['card-preview'], ['card-apply'], ['card-put'], ['baseline-preview'],
        ['draft', true], ['preview', true], ['apply', true],
        ['draft', false], ['preview', false], ['apply', false]]);
    assert.equal(draft, null);
    assert.equal(applied, null);
    assert.deepEqual([...tracked.values()].map(({row}) => [row.kind, row.status]),
        [['preview', 'succeeded'], ['apply', 'succeeded'], ['preview', 'succeeded'],
            ['preview', 'succeeded'], ['apply', 'succeeded'], ['preview', 'succeeded'], ['apply', 'succeeded']]);
    console.log('stock preview/apply/status routes: R2 card preparation, baseline Preview and two confirmed changes');
}));
process.stdin.resume();
