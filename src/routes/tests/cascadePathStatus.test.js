'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const { Types: { ObjectId } } = require('mongoose');
const applyProjection = require('mongoose/lib/helpers/projection/applyProjection');
const requireAuth = require('../../middleware/auth');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');
const ApiKey = require('../../models/apiKeyModel');
const transport = require('../../services/rebuildTransport');
const { pathGroupFor } = require('../../services/rebuildPathGroup');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');

process.env.C3_REBUILD_ENABLED = 'true';
const cascadeRoutes = require('../cascade');
const { routerForRebuild } = require('../cascadeRebuild');
const { createCascadeLinksRouter } = require('../cascadeLinks');
test.after(() => require('../../services/sshPoolService').closeAll());

const [linkId, source, gateway, movedSource] = Array.from({ length: 4 }, () => new ObjectId());
const path = `/api/cascade/links/${linkId}/path-status`;
const identity = { machineId: 'a'.repeat(32), sshHostKeySha256: 'b'.repeat(64) };
const sentinel = 'SYNTHETIC_PRIVATE_MARKER';
const unknown = { activeFamily: null, lastSwitchAt: null, observedAt: null,
    paths: [{ family: 6, ok: null }, { family: 4, ok: null }], controller: 'unknown' };
const admin = { authenticated: true };

function fixture(t) {
    const row = { _id: linkId, portalNode: source, bridgeNode: gateway, active: true,
        mode: 'forward', status: 'deployed', dualStack: true, returnDelaySec: 10,
        rebuildApplyEpoch: 'c'.repeat(32), tunnelUuid: sentinel };
    row.pathGroup = pathGroupFor(row);
    row.rebuildAppliedPathGroup = { ...row.pathGroup, returnDelaySec: 10 };
    const node = { _id: source, cascadeRole: 'relay', type: 'xray', active: true, useCustomConfig: false,
        ip: '192.0.2.1', ssh: { port: 22, username: 'root', password: sentinel }, ...identity };
    const status = { activeFamily: 4, lastSwitchAt: new Date(Date.now() - 1000).toISOString(),
        observedAt: new Date().toISOString(), paths: [{ family: 4, ok: true, private: sentinel }, { family: 6, ok: false }],
        controller: 'running', raw: sentinel };
    const calls = [];
    const state = { row, node, status };
    for (const [model, key] of [[Link, 'row'], [Node, 'node']]) {
        t.mock.method(model.collection, 'findOne', async (filter, options) => {
            calls.push(key);
            const doc = state[key];
            if (!doc || !doc._id.equals(filter._id)) return null;
            assert.equal(options.readPreference, 'primary');
            assert.equal(options.readConcern.level, 'majority');
            return applyProjection(doc, { _id: 1, ...options.projection });
        });
        for (const operation of ['updateOne', 'findOneAndUpdate', 'insertOne', 'deleteOne']) {
            t.mock.method(model.collection, operation, async () => { calls.push(operation); assert.fail('business write'); });
        }
    }
    t.mock.method(transport, 'createMainApplyTransport', (card, pins, verify) => {
        calls.push('open');
        assert.equal(String(card._id), String(source));
        assert.deepEqual(pins, identity);
        return {
            async attest() { calls.push('attest'); await verify(); if (state.attestError) throw Error(sentinel); },
            pathController() {
                return {
                    async status(id) {
                        calls.push(['status', id]);
                        assert.equal(id, String(linkId));
                        await verify();
                        state.inStatus?.();
                        if (state.statusError) throw Error(sentinel);
                        return state.status;
                    },
                };
            },
            async close() { calls.push('close'); if (state.closeError) throw Error(sentinel); },
        };
    });
    const app = express();
    // Match the production mounting order, including the Rebuild writer.
    app.use('/api/cascade', requireAuth, routerForRebuild());
    app.use('/api/cascade', requireAuth, cascadeRoutes);
    async function get(url = path, options = { session: admin }) {
        const result = await request(app, url, { method: 'GET', ...options });
        assert.equal(result.body.includes(sentinel), false);
        return { status: result.status, headers: result.headers, json: JSON.parse(result.body) };
    }
    return { state, calls, get };
}

test('mounted path status reads an attested source and projects only the public DTO', async t => {
    const { state, calls, get } = fixture(t);
    for (const role of ['relay', 'portal']) {
        state.node.cascadeRole = role;
        const result = await get();
        assert.equal(result.status, 200);
        assert.equal(result.headers['cache-control'], 'no-store');
        assert.deepEqual(result.json, { activeFamily: 4, lastSwitchAt: state.status.lastSwitchAt,
            observedAt: state.status.observedAt, paths: [{ family: 6, ok: false }, { family: 4, ok: true }], controller: 'running' });
    }
    assert.deepEqual(calls.filter(entry => !['row', 'node'].includes(entry)),
        ['open', 'attest', ['status', String(linkId)], 'close', 'open', 'attest', ['status', String(linkId)], 'close']);
});

test('mounted path status enforces authentication and nodes:read before accessing inventory', async t => {
    const { calls, get } = fixture(t);
    assert.equal((await get(path, {})).status, 401);
    const key = { scopes: ['nodes:write'], keyPrefix: 'fixture', allowedIPs: [], rateLimit: 10 };
    t.mock.method(ApiKey, 'findByKey', async () => key);
    t.mock.method(ApiKey, 'findByIdAndUpdate', async () => {});
    t.mock.method(require('../../services/cacheService'), 'checkApiKeyRateLimit', async () => ({ allowed: true, limit: 10, remaining: 9 }));
    const options = { headers: { 'x-api-key': 'fixture-api-key' } };
    assert.equal((await get(path, options)).status, 403);
    assert.deepEqual(calls, []);
    key.scopes = ['nodes:read'];
    assert.equal((await get(path, options)).status, 200);
});

test('path status rejects malformed ids and is absent in Classic', async t => {
    const { state, calls, get } = fixture(t);
    assert.equal((await get('/api/cascade/links/123456789012/path-status')).status, 400);
    assert.deepEqual(calls, []);
    state.row = null;
    const missing = await get();
    assert.equal(missing.status, 404);
    assert.equal(missing.json.error.code, 'CASCADE_LINK_NOT_FOUND');
    const classic = express();
    classic.use('/api/cascade/links', requireAuth, createCascadeLinksRouter({ deploymentEnv: {} }));
    assert.equal((await request(classic, path, { method: 'GET', session: admin })).status, 404);
    assert.deepEqual(calls, ['row']);
});

test('path status uses applied source across draft changes and skips never-applied groups', async t => {
    const { state, calls, get } = fixture(t);
    const applied = state.row.rebuildAppliedPathGroup;
    delete state.row.rebuildAppliedPathGroup;
    state.row.status = 'pending';
    assert.deepEqual((await get()).json, unknown);
    assert.deepEqual(calls, ['row']);

    state.row.rebuildAppliedPathGroup = applied;
    state.row.portalNode = movedSource;
    delete state.row.dualStack;
    delete state.row.pathGroup;
    assert.equal((await get()).json.activeFamily, 4);

    calls.length = 0;
    state.row.rebuildAppliedPathGroup = { ...applied, groupId: String(gateway) };
    assert.deepEqual((await get()).json, unknown);
    state.row.rebuildAppliedPathGroup = applied;
    state.row.rebuildDelete = true;
    assert.deepEqual((await get()).json, unknown);
    assert.deepEqual(calls, ['row', 'row']);
});

test('path status requires eligible stored pins and discards a concurrent re-Apply or card change', async t => {
    const { state, calls, get } = fixture(t);
    delete state.node.sshHostKeySha256;
    assert.deepEqual((await get()).json, unknown);
    state.node.sshHostKeySha256 = identity.sshHostKeySha256;
    state.node.cascadeRole = 'bridge';
    assert.deepEqual((await get()).json, unknown);
    assert.equal(calls.includes('open'), false);

    state.node.cascadeRole = 'relay';
    state.inStatus = () => { state.row.rebuildApplyEpoch = 'd'.repeat(32); };
    assert.deepEqual((await get()).json, unknown);
    state.inStatus = () => { state.node.ssh = { ...state.node.ssh, password: 'changed-fixture' }; };
    assert.deepEqual((await get()).json, unknown);
    assert.equal(calls.filter(entry => entry === 'close').length, 2);
});

test('path status preserves timestamps while withholding stale or stopped path observations', async t => {
    const { state, get } = fixture(t);
    state.status.observedAt = new Date(Date.now() - 31_000).toISOString();
    assert.deepEqual((await get()).json, { ...unknown, controller: 'running',
        lastSwitchAt: state.status.lastSwitchAt, observedAt: state.status.observedAt });
    state.status.observedAt = new Date().toISOString();
    state.status.controller = 'stopped';
    assert.deepEqual((await get()).json, { ...unknown, controller: 'stopped',
        lastSwitchAt: state.status.lastSwitchAt, observedAt: state.status.observedAt });
    state.status.controller = 'running';
    state.status.paths.push({ family: 6, ok: true });
    state.status.lastSwitchAt = sentinel;
    assert.deepEqual((await get()).json, { ...unknown, controller: 'running', activeFamily: 4,
        observedAt: state.status.observedAt, paths: [{ family: 6, ok: null }, { family: 4, ok: true }] });
});

test('path status closes the transport on attestation and status failures and returns a safe unknown', async t => {
    const { state, calls, get } = fixture(t);
    state.attestError = true;
    assert.deepEqual((await get()).json, unknown);
    assert.equal(calls.some(Array.isArray), false);
    state.attestError = false;
    state.statusError = true;
    assert.deepEqual((await get()).json, unknown);
    state.statusError = false;
    state.closeError = true;
    assert.deepEqual((await get()).json, unknown);
    assert.equal(calls.filter(entry => entry === 'close').length, 3);
});

test('mounted path status reports independent applied relay roles through a draft removal', async t => {
    const { state, calls, get } = fixture(t);
    const [relay, inbound, outbound] = Array.from({ length: 3 }, () => new ObjectId());
    const marker = { nodeId: relay, inboundLinkId: inbound, outboundLinkId: outbound };
    Object.assign(state.row, { mode: 'reverse', status: 'pending', rebuildAppliedPathGroup: null,
        rebuildApplied: { mode: 'reverse', protocol: 'vless', listener: source }, rebuildRelayReserve: marker });
    state.node.cascadeRole = 'portal';
    assert.deepEqual((await get()).json, unknown);
    assert.equal(calls.includes('open'), false);

    state.row.rebuildAppliedRelayReserve = marker;
    delete state.row.rebuildRelayReserve;
    state.status = { ...state.status, activePathId: 'reserve', activeFamily: 4,
        paths: [{ pathId: 'primary', family: 4, ok: false }, { pathId: 'reserve', family: 4, ok: true, private: sentinel }] };
    const result = await get();
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.deepEqual(result.json, { activePathId: 'reserve', activeFamily: 4, lastSwitchAt: state.status.lastSwitchAt,
        observedAt: state.status.observedAt, controller: 'running',
        paths: [{ pathId: 'primary', family: 4, ok: false }, { pathId: 'reserve', family: 4, ok: true }] });

    // A simple fork adds another owned exit, not another public failover path.
    state.row.rebuildAppliedRelayReserve = { ...marker, geoOutboundLinkId: new ObjectId() };
    assert.deepEqual((await get()).json, result.json);

    state.status.observedAt = new Date(Date.now() - 31_000).toISOString();
    const stale = (await get()).json;
    assert.equal(stale.activePathId, null);
    assert.deepEqual(stale.paths, [{ pathId: 'primary', family: null, ok: null },
        { pathId: 'reserve', family: null, ok: null }]);
    state.status.observedAt = new Date().toISOString();
    state.status.paths[1].family = 6;
    assert.equal((await get()).json.activePathId, null);
    state.status.paths[1].family = 4;

    state.inStatus = () => { state.row.rebuildAppliedRelayReserve = null; };
    const raced = (await get()).json;
    assert.equal(raced.activePathId, null);
    assert.deepEqual(raced.paths, stale.paths);
    calls.length = 0;
    assert.deepEqual((await get()).json, unknown);
    assert.deepEqual(calls, ['row']);
});
