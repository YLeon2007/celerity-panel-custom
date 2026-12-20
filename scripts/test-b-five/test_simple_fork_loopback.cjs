// The exact stock Express router + authenticated PanelSession on private lo.
// Only the reserve draft, business engine and journal backing store are modeled.
'use strict';
const assert = require('node:assert/strict');
const { readlinkSync } = require('node:fs');
const { networkInterfaces } = require('node:os');
const express = require('express');
const auth = require('../../src/middleware/auth');
const { requirePanelCsrf } = require('../../src/routes/panel/csrf');
const { routerForRebuild } = require('../../src/routes/cascadeRebuild');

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
        assert.equal(input.linkId, anchor);
        assert.equal(input.remove, false, 'reserve removal must never preview deleting the anchor');
        if (input.preview && calls.length === 0) {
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
        return {async finish(status) { row.status = status; }};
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
        const expected = calls.length === 0 ? {linkId: anchor}
            : draft ? {domainLinkId: anchor} : {linkId: anchor, remove: false};
        assert.deepEqual(req.body, expected);
    }
    if (req.path === prefix + '/topology/deploy') {
        const expected = report();
        assert.deepEqual(req.body, {linkId: anchor, expectedPreview: expected.previewId,
            acceptPortalRestart: expected.reserveRestart.consentToken});
    }
    next();
});
app.use(prefix, auth, routerForRebuild({env: {}, service, Link: {}, Node: {}, State: {}, operations,
    operationSessionSecret: 'owned-fixture-session-store'}));
const server = app.listen(0, '127.0.0.1', () => console.log(server.address().port));
process.stdin.on('end', () => server.close(() => {
    assert.deepEqual(calls, [['baseline-preview'], ['draft', true], ['preview', true], ['apply', true],
        ['draft', false], ['preview', false], ['apply', false]]);
    assert.equal(draft, null);
    assert.equal(applied, null);
    assert.deepEqual([...tracked.values()].map(({row}) => [row.kind, row.status]),
        [['preview', 'succeeded'], ['preview', 'succeeded'], ['apply', 'succeeded'],
            ['preview', 'succeeded'], ['apply', 'succeeded']]);
    console.log('stock preview/apply/status routes: baseline Preview and two confirmed changes');
}));
process.stdin.resume();
