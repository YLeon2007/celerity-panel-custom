// The exact stock Express router + authenticated PanelSession on private lo.
// The card uses stock composition/coordinator over modeled transport and store.
// The later reserve controller, draft and journal backing store are modeled.
'use strict';
const assert = require('node:assert/strict');
const { readlinkSync, readFileSync, mkdirSync, writeFileSync, statfsSync } = require('node:fs');
const { spawnSync } = require('node:child_process');
const { networkInterfaces } = require('node:os');
const express = require('express');
const auth = require('../../src/middleware/auth');
const { requirePanelCsrf } = require('../../src/routes/panel/csrf');
const { routerForRebuild } = require('../../src/routes/cascadeRebuild');
const { runRebuild } = require('../../src/services/rebuildCoordinator');
const { readReserveProfilePins } = require('../../src/services/rebuildRelayReserveActivation');
const { createProgress } = require('../../src/services/rebuildOperationProgress');
const { generateXrayConfigWithApi } = require('../../src/services/configGenerator');
const { composeRebuildProfiles } = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { createHash } = require('node:crypto');

assert.match(process.env.C3_FORK_HTTP_PARENT_NS, /^net:\[\d+\]$/);
assert.notEqual(process.env.C3_FORK_HTTP_PARENT_NS, readlinkSync('/proc/self/ns/net'));
assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
assert.equal(process.getuid(), 0);
assert.equal(statfsSync('/usr/local').type, 0x01021994); // Disposable fixture tmpfs only.
const id = n => n.toString(16).padStart(24, '0');
const [anchor, portal, primary, reserve, geo, fallback] = [1, 2, 3, 4, 5, 6].map(id);
const main = node => [node, 'main'];
const bridge = node => [node, 'bridge'];
const order = [main(reserve), bridge(fallback), bridge(geo), main(portal)];
const prefix = '/api/cascade';
const reservePath = prefix + '/rebuild/relay-reserve/';
const admin = Object.freeze({_id: 'a00000000000000000000001', username: 'offline-fixture', authVersion: 3});
const session = {authenticated: true, adminId: admin._id, adminUsername: admin.username, authVersion: admin.authVersion, panelCsrfToken: 'fixture-csrf'};
const Admin = require('../../src/models/adminModel');
let adminReads = 0;
Admin.findById = selected => ({
    read(mode) { assert.equal(mode, 'primary'); return this; },
    readConcern(level) { assert.equal(level, 'majority'); return this; },
    setOptions(opts) { assert.equal(opts.timeoutMS, 4000); return this; },
    lean() { return this; },
    async exec() { adminReads++; return String(selected) === admin._id ? admin : null; }
});
const tracked = new Map(), calls = [];
let draft = null, applied = null;
assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_REMOVE_UNREACHABLE'), false);
const card = {_id: reserve, cascadeRole: 'relay', type: 'xray', active: true, ip: '127.0.0.1',
    port: 18004, xray: {inboundTag: 'fixture-client', apiPort: 19004, security: 'none'}};
const compose = composeRebuildProfiles({nodes: [card], links: [], usersByNode: {[reserve]: []}});
const setupMain = generateXrayConfigWithApi(card, []);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
let cardPreview, primarySettled = false, modeledBridge = null, modeledMain = JSON.parse(setupMain);
const link = (_id, portalNode, bridgeNode) => ({_id, portalNode, bridgeNode, active:true});
const primaryRows = [link(anchor,portal,primary), link('8'.repeat(24),primary,geo),
    link('9'.repeat(24),primary,fallback)];
const mainPath = '/usr/local/etc/xray/config.json';
const bridgePath = '/usr/local/etc/xray-bridge/config.json';
for (const path of [mainPath, bridgePath]) mkdirSync(require('node:path').dirname(path), { recursive: true });
writeFileSync(mainPath, setupMain, { mode: 0o600, flag: 'wx' });
const nativePins = () => readReserveProfilePins(new Map([[reserve, {
    verifyMainConnection: async () => true,
    async observeMain(command) {
        assert(command.endsWith(` ${mainPath} ${bridgePath}`));
        const proc = spawnSync('/usr/bin/sh', ['-c', command], { encoding:'utf8', timeout:4000 });
        assert(!proc.error && !proc.signal);
        return {code:proc.status, stdout:proc.stdout, stderr:proc.stderr};
    },
}]]), new Map([[reserve, 'reserve']]), { needsIdlePins:true, preview:true });
let held = false;
const cardDeps = {
    async global(work) {
        assert.equal(held, false);
        held = true;
        try { return await work(async () => assert(held)); } finally { held = false; }
    },
    async withNodes(ids, work) {
        assert(held);
        if (ids.length === 1) assert.deepEqual(ids, [reserve]);
        else assert.deepEqual([...ids].sort(), [portal,primary,reserve,geo,fallback].sort());
        return work(async () => assert(held));
    },
    links: async () => structuredClone(primaryRows),
    async proposeRelayReserve(rows, linkId, nodeId) {
        assert(held && primarySettled && draft === null && applied === null);
        assert.deepEqual(rows, primaryRows);
        assert.equal(linkId, anchor);
        assert.equal(nodeId, reserve);
        return [{...rows[0], rebuildRelayReserve:{nodeId}}, ...rows.slice(1),
            link(id(10),portal,reserve), link(id(11),reserve,geo), link(id(12),reserve,fallback)];
    },
    async relayReserve({rows, req, originalInventory, verify}) {
        assert(held && rows.length === 6 && req.preview === true);
        assert.deepEqual(originalInventory, primaryRows);
        await verify();
        calls.push(['reserve-observation']);
        await nativePins(); // Real paired observer: valid MAIN, then native ENOENT on BRIDGE.
        assert.fail('unprepared reserve unexpectedly passed paired pins');
    },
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
        writeFileSync(mainPath, JSON.stringify(modeledMain));
        writeFileSync(bridgePath, JSON.stringify(modeledBridge), { mode: 0o600, flag: 'wx' });
        calls.push(['card-put']);
    },
    async checkIdleRelayBridgeInactive(id) {
        assert(held);
        assert.equal(id, reserve);
        assert.deepEqual(modeledBridge, compose.find(row => row.profile === 'bridge').config);
    },
    finish: async () => assert(held),
};
const cardState = () => ({mainSha256: sha(readFileSync(mainPath)),
    bridgeSha256: modeledBridge === null ? null : sha(readFileSync(bridgePath))});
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
        if (input.reserveProposal !== undefined) {
            assert.equal(input.linkId, anchor);
            assert.equal(input.reserveProposal, reserve);
            assert.equal(input.preview, true);
            assert(primarySettled && draft === null && applied === null);
            return runRebuild(cardDeps, input);
        }
        if (input.nodeSelection === true) {
            assert(primarySettled && draft === null && applied === null);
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
        const savedAddPreview = input.preview === true && draft !== null;
        if (savedAddPreview) {
            assert.equal(Object.hasOwn(input, 'remove'), false);
            assert.equal(input.reserveAddExpected, reserve);
            assert.equal(input.reserveAddExpected, draft);
            assert.equal(applied, null);
        } else {
            assert.equal(input.remove, false, 'reserve removal must never preview deleting the anchor');
            assert.equal(Object.hasOwn(input, 'reserveAddExpected'), false);
        }
        if (!primarySettled) {
            if (!input.preview) {
                assert.equal(input.expectedPreview, 'f'.repeat(128));
                primarySettled = true;
                assert.equal(modeledBridge, null);
            }
            calls.push([input.preview ? 'baseline-preview' : 'baseline-apply']);
            return {allowed: true, previewId: 'f'.repeat(128)};
        }
        const adding = draft !== null;
        const response = report();
        if (input.preview) {
            calls.push(['preview', adding]);
            return savedAddPreview ? {...response, reserveAddNodeId: input.reserveAddExpected} : response;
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
        return createProgress(async value => Object.assign(row, value), () => Date.now());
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
app.put(reservePath + anchor, auth, requirePanelCsrf, async (req, res) => {
    const pins = await nativePins();
    assert.deepEqual(pins.map(pin => pin.sha256), [cardState().mainSha256, cardState().bridgeSha256]);
    assert.deepEqual(req.body, {nodeId: applied === null ? reserve : null});
    assert.equal(req.get('X-Rebuild-Operation-Id'), undefined);
    draft = req.body.nodeId;
    calls.push(['draft', draft !== null]);
    res.json(project());
});
app.use((req, _res, next) => {
    if (req.path === prefix + '/rebuild/preview') {
        const expected = calls.length === 0 ? {linkId: anchor}
            : calls.length === 2 ? {intent:'reserve-add-observation',linkId:anchor,reserveNodeId:reserve}
            : calls.length === 3 ? {nodeId: reserve}
            : draft ? {intent: 'reserve-add-preview', linkId: anchor, reserveNodeId: reserve} : {linkId: anchor, remove: false};
        assert.deepEqual(req.body, expected);
    }
    if (req.path === prefix + '/topology/deploy') {
        if (calls.length === 1) assert.deepEqual(req.body, {linkId: anchor, expectedPreview: 'f'.repeat(128)});
        else if (calls.length === 4) assert.deepEqual(req.body, {nodeId: reserve, expectedPreview: cardPreview});
        else {
            const expected = report();
            assert.deepEqual(req.body, {linkId: anchor, expectedPreview: expected.previewId,
                acceptPortalRestart: expected.reserveRestart.consentToken});
        }
    }
    next();
});
app.use(prefix, auth, routerForRebuild({env: { C3_REBUILD_ENABLED:'true', C3_REBUILD_RELAY_RESERVE:'1' }, service, Link: {}, Node: {}, State: {}, operations,
    operationSessionSecret: 'owned-fixture-session-store'}));
const server = app.listen(0, '127.0.0.1', () => console.log(server.address().port));
process.stdin.on('end', () => server.close(() => {
    assert.ok(adminReads > 0);
    assert.deepEqual(calls, [['baseline-preview'], ['baseline-apply'], ['reserve-observation'], ['card-preview'], ['card-apply'], ['card-put'],
        ['draft', true], ['preview', true], ['apply', true],
        ['draft', false], ['preview', false], ['apply', false]]);
    assert.equal(draft, null);
    assert.equal(applied, null);
    assert.deepEqual([...tracked.values()].map(({row}) => [row.kind, row.status]),
        [['preview', 'succeeded'], ['apply', 'succeeded'], ['preview','failed'], ['preview', 'succeeded'], ['apply', 'succeeded'],
            ['preview', 'succeeded'], ['apply', 'succeeded'], ['preview', 'succeeded'], ['apply', 'succeeded']]);
    assert.deepEqual([...tracked.values()].flatMap(({row}) => row.error ? [row.error] : []), ['refused']);
    console.log('primary Apply, paired refusal, signed R2 preparation, and separate reserve Add/Remove');
}));
process.stdin.resume();
