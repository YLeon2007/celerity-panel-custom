'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const express = require('express');
const cors = require('cors');
const { mongo: { ObjectId } } = require('mongoose');
const { mount } = require('../panel/rebuildIncidentLinks');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');

const nodeId = 'a'.repeat(24), peer = 'b'.repeat(24);
const url = `/panel/nodes/${nodeId}/incident-links`;
const origin = 'http://panel.fixture.invalid';
const secret = 'synthetic-private-link-field';
const session = Object.freeze({ authenticated: true, adminUsername: 'fixture' });
const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_REMOVE_UNREACHABLE: '1' };
const getId = n => n.toString(16).padStart(24, '0');

function fixture(rows, mode = env) {
    const calls = [];
    const app = express();
    app.use(cors({ origin, credentials: true }));
    mount(app, { collection: { find(filter, options) {
        calls.push({ filter, options });
        return { toArray: async () => {
            if (rows instanceof Error) throw rows;
            return rows.filter(row => filter.$or.some(clause => Object.entries(clause).every(([key, condition]) => {
                const value = key.split('.').reduce((r, part) => r?.[part], row);
                return condition.$in.some(id => id instanceof RegExp ? typeof value === 'string' && id.test(value) : id.equals(value) && value instanceof ObjectId);
            }))).slice(0, options.limit).map(row => Object.fromEntries(
                Object.keys(options.projection).filter(key => Object.hasOwn(row, key)).map(key => [key, row[key]])));
        } };
    } } }, mode);
    let fellThrough = false;
    app.use((_req, res) => { fellThrough = true; res.sendStatus(500); });
    return { calls, get fellThrough() { return fellThrough; }, get: (path = url, options) => request(app, path,
        { method: 'GET', session, sessionID: 'fixture-session', ...options }) };
}

test('mounted card inventory returns only bounded, projected stored references, not just active links', async () => {
    const canonical = { portalNode: new ObjectId(nodeId), bridgeNode: new ObjectId(peer) };
    const rows = [{ _id: new ObjectId(getId(0)), ...canonical, name: 'x'.repeat(180), active: false, tunnelUuid: secret },
        { _id: getId(1), source: nodeId.toUpperCase(), target: peer, active: null },
        { _id: getId(2), portalNode: peer, bridgeNode: getId(999), rebuildApplied: { listener: nodeId, uuid: secret } },
        ...Array.from({ length: 100 }, (_, i) => ({ _id: getId(i + 3), ...canonical, active: true })),
        { _id: getId(103), portalNode: peer, bridgeNode: getId(999) }];
    const f = fixture(rows);
    const result = await f.get(url, { headers: { origin, 'sec-fetch-site': 'same-origin' } });
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'no-store');
    for (const key of ['access-control-allow-origin', 'access-control-allow-credentials', 'etag', 'set-cookie']) assert.equal(result.headers[key], undefined);
    const { links, truncated, nodeId: observed } = JSON.parse(result.body);
    assert.equal(observed, nodeId);
    assert.equal(truncated, true);
    assert.deepEqual(links.map(row => row.id), Array.from({ length: 100 }, (_, i) => getId(i)));
    assert.deepEqual(links.slice(0, 3), [
        { id: getId(0), source: nodeId, target: peer, name: 'x'.repeat(120), active: false },
        { id: getId(1), source: null, target: null, name: '', active: null },
        { id: getId(2), source: peer, target: getId(999), name: '', active: null },
    ]);
    assert.doesNotMatch(result.body, new RegExp(secret));
    assert.equal(f.fellThrough, false);
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.calls[0].filter.$or.map(clause => Object.keys(clause)),
        ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener'].map(field => [field]));
    for (const clause of f.calls[0].filter.$or) {
        assert.deepEqual(Object.values(clause)[0].$in, [new ObjectId(nodeId), new RegExp(`^${nodeId}$`, 'i')]);
    }
    assert.deepEqual(f.calls[0].options, { projection: { _id: 1, portalNode: 1, bridgeNode: 1, name: 1, active: 1 },
        sort: { _id: 1 }, limit: 101, maxTimeMS: 5000, timeoutMS: 5000, collation: { locale: 'simple' },
        readPreference: 'primary', readConcern: { level: 'majority' } });
    const empty = await fixture(rows).get(`/panel/nodes/${'f'.repeat(24)}/incident-links`);
    assert.deepEqual(JSON.parse(empty.body), { nodeId: 'f'.repeat(24), links: [], truncated: false });
});

test('card inventory refuses unauthenticated, API-key, cross-origin, invalid and non-GET requests without querying', async () => {
    const f = fixture([]);
    for (const [path, options, status] of [
        [url, { session: undefined }, 403], [url, { sessionID: undefined }, 403],
        [url, { session: { authenticated: true } }, 403],
        [url, { headers: { 'x-api-key': 'fixture' } }, 403], [url, { headers: { authorization: 'Bearer fixture' } }, 403],
        [url, { headers: { origin: 'http://other.fixture.invalid' } }, 403],
        [url, { headers: { 'sec-fetch-site': 'same-site' } }, 403],
        [url, { method: 'POST' }, 405], [url, { method: 'HEAD' }, 405],
        [`${url}?active=false`, {}, 400], ['/panel/nodes/not-an-id/incident-links', {}, 400],
    ]) {
        const result = await f.get(path, options);
        assert.equal(result.status, status);
        assert.equal(result.headers['cache-control'], 'no-store');
        assert.equal(result.headers['access-control-allow-origin'], undefined);
    }
    assert.equal(f.fellThrough, false);
    assert.deepEqual(f.calls, []);
    for (const flags of [{ ...env, C3_REBUILD_REMOVE_UNREACHABLE: 'true' }, { ...env, C3_REBUILD_ENABLED: 'false' }]) {
        const off = fixture([], flags);
        assert.equal((await off.get()).status, 404);
        assert.deepEqual(off.calls, []);
        assert.equal(off.fellThrough, false);
    }
});

test('a failed stored-link read is not an empty census and does not disclose the exception', async () => {
    const f = fixture(new Error(secret));
    const result = await f.get();
    assert.equal(result.status, 503);
    assert.deepEqual(JSON.parse(result.body), { error: 'Incident links unavailable' });
    assert.equal(f.calls.length, 1);
    assert.equal(f.fellThrough, false);
});
