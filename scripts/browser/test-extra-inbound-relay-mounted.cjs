'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { request } = require('node:http');
const { networkInterfaces, tmpdir } = require('node:os');
const { isAbsolute, join } = require('node:path');
const { test } = require('node:test');
const { source, relay, gateway, inlet, relayName, gatewayName, relayTag, previewPath, applyPath, topology } =
    require('./extra-inbound-relay-fixture.cjs');

assert.equal(process.env.NODE_ENV, 'production');
assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'), false);
assert.deepEqual(Object.keys(networkInterfaces()).filter(name => name !== 'lo'), []);

const relayL2tp = 'src/modules/relay-l2tp/services/rebuildTopologyComposer.js';
// Don't create the panel's file transports in either read-only source tree.
function quietLogger(root) {
    const id = require.resolve(join(root, 'src/utils/logger.js'));
    const noop = () => {};
    require.cache[id] = { id, filename: id, loaded: true,
        exports: { error: noop, warn: noop, info: noop, debug: noop } };
}
quietLogger(join(__dirname, '../..'));
const { composeRebuildProfiles } = require(join(__dirname, '../..', relayL2tp));

test('mounted relay Preview supplies the full report; separate Apply is refused before effects', { timeout: 10_000 }, async t => {
    const replayFile = process.env.RELAY_PREVIEW_FILE;
    assert.ok(replayFile && isAbsolute(replayFile), 'set RELAY_PREVIEW_FILE to a new private fixture path');
    const express = require('express');
    const auth = require('../../src/middleware/auth');
    const { routerForRebuild } = require('../../src/routes/cascadeRebuild');
    const { issuePanelCsrfToken } = require('../../src/routes/panel/csrf');
    const { createRebuildService } = require('../../src/services/rebuildService');
    const { t: translate } = require('../../src/middleware/i18n');
    t.mock.method(require('../../src/services/configGenerator'), 'buildPanelInlineCertificate', () => null);
    const { nodes, links } = topology();
    const profiles = composeRebuildProfiles({ nodes, links });
    nodes[0].xray.extraInbounds[1].relayExitNodeId = gateway;
    const preimage = JSON.stringify({ nodes, links, profiles });
    const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
        lean: async () => structuredClone(rows) });
    const effects = [], reads = [];
    const noEffect = name => () => { effects.push(name); assert.fail(`Unexpected effect: ${name}`); };
    let held = false, acquisitions = 0;
    // Explicit non-production service config exercises the refusal even with a production process.
    const env = { C3_REBUILD_ENABLED: 'true', NODE_ENV: 'development' };
    const service = createRebuildService({ env,
        locks: { async run(fn) {
            assert.equal(held, false);
            held = true;
            acquisitions++;
            reads.push(new Set());
            try { return await fn(async () => assert.equal(held, true), noEffect('retain')); }
            finally { held = false; }
        } },
        Node: { find: f => query(nodes.filter(node => f._id.$in.includes(node._id))), updateOne: noEffect('node update') },
        Link: { find: f => query(f._id ? links.filter(link => f._id.$in.includes(link._id)) : links),
            updateOne: noEffect('link update'), deleteMany: noEffect('link delete'), db: { transaction: noEffect('settlement') } },
        State: { find: () => query([]), updateOne: noEffect('state update') },
        assertNoRelayAccountIntent: async () => {},
        cache: { invalidateAllSubscriptions: noEffect('invalidate') },
        sync: { _getUsersForNode: async () => [] },
        serialMainAuthority: noEffect('serial authority'),
        connect: node => ({ requireSupportedCore: async () => {}, close: async () => {},
            read: async profile => {
                assert.equal(held, true);
                reads.at(-1).add(`${node._id}:${profile}`);
                return structuredClone(profiles.find(row => row.nodeId === node._id && row.profile === profile).config);
            },
            stagePair: noEffect('stage'), prepareActivation: noEffect('prepare'), putPair: noEffect('put') }),
    });

    const app = express();
    const session = { authenticated: true, adminUsername: 'fixture-operator' };
    const csrf = issuePanelCsrfToken({ session });
    app.use(express.json(), (req, res, next) => {
        req.session = session;
        req.sessionID = 'fixture-session';
        res.locals.lang = 'en';
        next();
    });
    app.use('/api/cascade', auth, routerForRebuild({ service, env }));
    const scratch = mkdtempSync(join(tmpdir(), 'relay-http-'));
    const socketPath = join(scratch, 'http.sock');
    const server = app.listen(socketPath);
    const send = (method, path, payload, headers) => new Promise((resolve, reject) => {
        const body = payload && JSON.stringify(payload);
        const req = request({ socketPath, method, path, agent: false, headers: {
            host: 'panel.fixture.invalid', origin: 'http://panel.fixture.invalid', 'x-csrf-token': csrf,
            ...(body && { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }), ...headers,
        } }, async res => {
            try {
                const chunks = [];
                for await (const chunk of res) chunks.push(chunk);
                const raw = Buffer.concat(chunks);
                assert.match(res.headers['content-type'], /^application\/json\b/);
                resolve({ status: res.statusCode, raw, json: JSON.parse(raw) });
            } catch (error) { reject(error); }
        });
        req.once('error', reject);
        req.end(body);
    });
    try {
        await once(server, 'listening');
        const selector = { linkId: inlet };
        const preview = await send('POST', previewPath, selector);
        assert.equal(preview.status, 200, preview.json.error?.code);
        const report = preview.json;
        assert.equal(report.allowed, false);
        assert.equal(report.transitBlocked, true);
        assert.equal(report.transitRefusal, 'REBUILD_ORDINARY_SCOPED_MODE');
        assert.equal(report.scopedModeIssue, 'development');
        assert.equal(Object.hasOwn(report, 'acceptClientChanges'), false);
        assert.match(report.previewId, /^[a-f0-9]{128}$/);
        assert.deepEqual(report.extraInboundRelayPaths, [{ nodeId: source, inboundTag: relayTag,
            path: [{ nodeId: relay, name: relayName }, { nodeId: gateway, name: gatewayName }] }]);
        const profileRoster = profiles.map(({ nodeId, profile }) => `${nodeId}:${profile}`).sort();
        assert.deepEqual(report.nodes.flatMap(({ nodeId, profiles }) => profiles.map(({ profile }) => `${nodeId}:${profile}`)).sort(),
            profileRoster);

        // Not a Firefox request: explicitly exercise the mounted writer with
        // the same selector and token despite the browser withholding Apply.
        const operationId = randomUUID();
        const confirmation = await send('POST', applyPath, { ...selector, expectedPreview: report.previewId },
            { 'x-rebuild-operation-id': operationId });
        assert.equal(confirmation.status, 409);
        assert.equal(confirmation.json.applyOutcome, 'not-dispatched');
        assert.equal(confirmation.json.operationId, operationId);
        const reason = 'REBUILD_ORDINARY_SCOPED_CONFIRMATION_REQUIRED';
        assert.deepEqual(confirmation.json.error, {
            code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', outcome: 'not-dispatched', retryAllowed: false,
            reason, message: translate(`network.rebuildPreview.ordinaryScopedRefusals.${reason}`, 'en'),
        });
        const { scopedModeIssue, ...baseReport } = report;
        assert.deepEqual(confirmation.json.preview, { ...baseReport, transitRefusal: reason });
        const poll = await send('GET', `/api/cascade/rebuild/operations/${operationId}`);
        assert.equal(poll.status, 200);
        assert.deepEqual(poll.json, { operationId, status: 'not-dispatched' });
        assert.equal(acquisitions, 2);
        assert.equal(held, false);
        assert.deepEqual(reads.map(profilesRead => [...profilesRead].sort()), [profileRoster, profileRoster]);
        assert.deepEqual(effects, []);
        assert.equal(JSON.stringify({ nodes, links, profiles }), preimage);
        // Preserve all producer fields and raw HTTP body bytes, not a projected DTO.
        writeFileSync(replayFile, preview.raw, { flag: 'wx', mode: 0o600 });
    } finally {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        rmSync(scratch, { recursive: true, force: true });
    }
});

test('N=0 complete MAIN and BRIDGE bytes match the immutable 1.6.52 export', () => {
    const release = process.env.RELAY_RELEASE_DIR;
    assert.ok(release && isAbsolute(release), 'set RELAY_RELEASE_DIR to the pinned Git export from the runner');
    quietLogger(release);
    const composeRelease = require(join(release, relayL2tp)).composeRebuildProfiles;
    const bytes = rows => Buffer.from(JSON.stringify(rows, null, 2));
    const input = topology();
    const expected = composeRelease(structuredClone(input));
    assert.equal(expected.length, 2 * input.nodes.length);
    assert.ok(expected.some(row => row.profile === 'bridge' && row.config));
    const releaseBytes = bytes(expected);
    for (const relayField of [{}, { relayExitNodeId: null }]) {
        const candidate = structuredClone(input);
        Object.assign(candidate.nodes[0].xray.extraInbounds[1], relayField);
        assert.ok(releaseBytes.equals(bytes(composeRebuildProfiles(candidate))), 'ordered profile bytes differ from release');
    }
});
