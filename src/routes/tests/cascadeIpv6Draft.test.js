'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { issuePanelCsrfToken } = require('../panel/csrf');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');

// The integration branch installs the locale handoff. Seed the English schema
// keys in this isolated process because the stock REST vocabulary is catalogue-backed.
const operationErrors = require('../../locales/en.json').network.rebuildPreview.operationErrors;
const addressCode = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const transportCode = 'REBUILD_IPV6_TRANSPORT_UNSUPPORTED';
const classicCode = 'CLASSIC_IPV6_REBUILD_ONLY';
for (const code of [addressCode, transportCode]) operationErrors[code] ??= code;

const { routerForRebuild } = require('../cascadeRebuild');
const { createCascadeLinksRouter } = require('../cascadeLinks');
const { manageCascade, queryCascade } = require('../../mcp/tools/cascade');
const rebuildService = require('../../services/rebuildService');
const cascadeService = require('../../services/cascadeService');
test.after(() => require('../../services/sshPoolService').closeAll());

const portal = '1'.repeat(24);
const bridge = '2'.repeat(24);
const id = '3'.repeat(24);
const base = { name: 'Draft', portalNodeId: portal, bridgeNodeId: bridge, tunnelSecurity: 'none' };

function fixture(t, listener) {
    const env = { C3_REBUILD_ENABLED: 'true' };
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (previous === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = previous;
    });
    let row, held = false, effects = [];
    const nodes = [{ _id: portal, cascadeRole: 'portal' }, { _id: bridge, cascadeRole: 'bridge' }].map(node => ({
        ...node, type: 'xray', active: true, ip: '192.0.2.1', ...(node._id === listener && { ipv6: '2001:db8::7' }),
    }));
    const chain = val => ({ select() { return this; }, sort() { return this; }, populate() { return this; },
        limit() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; },
        lean() { return this; }, then(resolve, reject) { return Promise.resolve(val).then(resolve, reject); } });
    t.mock.method(Node, 'find', filter => {
        assert.ok(held);
        if (!filter?._id?.$in) return chain([]);
        const query = chain(nodes);
        query.select = fields => {
            const picked = new Set(fields.split(' '));
            return chain(nodes.map(node => Object.fromEntries(Object.entries(node).filter(([key]) => picked.has(key)))));
        };
        return query;
    });
    t.mock.method(Link, 'findById', () => {
        const query = chain(row && Link.hydrate(row));
        query.lean = () => Object.assign(query, chain(row));
        return query;
    });
    t.mock.method(Link, 'find', () => chain([]));
    t.mock.method(Link.prototype, 'save', async function () {
        assert.ok(held);
        await this.validate();
        row = this.toObject();
        effects.push('save');
    });
    t.mock.method(cascadeService, '_invalidateTopologyCache', () => {});
    const service = { locks: { async run(fn) {
        assert.equal(held, false);
        held = true;
        try { return await fn(async () => { assert.ok(held); }); } finally { held = false; }
    } }, execute: async input => { effects.push(input.preview ? 'preview' : 'apply'); return { allowed: false }; },
    verifyDraftKcp() { assert.fail('mKCP host check ran'); } };
    t.mock.method(rebuildService, 'createRebuildService', () => service);
    const app = express();
    app.use('/api/cascade', routerForRebuild({ env, service, Link, Node }));
    const session = { authenticated: true, adminUsername: 'fixture' };
    const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
    return { effects, row: () => row, send: async (method, body) => {
        const res = await request(app, `/api/cascade/links${method === 'PUT' ? '/' + row._id : ''}`,
            { method, session, headers, body });
        return { status: res.status, body: JSON.parse(res.body) };
    } };
}

for (const [mode, listener] of [['reverse', portal], ['forward', bridge]]) {
    test(`REST saves ${mode} IPv6 and preserves it on an unrelated partial edit`, async t => {
        const f = fixture(t, listener);
        const result = await f.send('POST', { ...base, mode, ipVersion: '6', autoApply: true });
        assert.equal(result.status, 200, JSON.stringify(result));
        assert.equal(f.row().ipVersion, 6);
        assert.equal((await f.send('PUT', { name: 'New name' })).status, 200);
        assert.equal(f.row().ipVersion, 6);
        assert.deepEqual(f.effects, ['save', 'save']);
        const query = await queryCascade({ id: String(f.row()._id) });
        assert.equal(query.link.ipVersion, 6);
    });
}

test('REST refuses a v4-only listener and v6/mKCP using the effective edit values', async t => {
    const f = fixture(t, portal);
    for (const [body, code] of [[{ mode: 'forward', ipVersion: 6 }, addressCode],
        [{ ipVersion: 6, tunnelTransport: 'kcp', tunnelSecurity: 'reality' }, transportCode]]) {
        const reply = await f.send('POST', { ...base, ...body });
        assert.equal(reply.status, 409, JSON.stringify(reply));
        assert.equal(reply.body.error.code, code);
    }
    const malformed = await f.send('POST', { ...base, ipVersion: ['6'] });
    assert.equal(malformed.status, 400, JSON.stringify(malformed));
    assert.deepEqual(f.effects, []);
    assert.equal((await f.send('POST', { ...base, ipVersion: 6 })).status, 200);
    for (const [body, code] of [[{ mode: 'forward' }, addressCode], [{ tunnelTransport: 'kcp' }, transportCode]]) {
        const reply = await f.send('PUT', body);
        assert.equal(reply.body.error.code, code);
    }
    assert.deepEqual(f.effects, ['save']);
    assert.equal((await f.send('PUT', { ipVersion: 4, mode: 'forward' })).status, 200);
    assert.equal(f.row().ipVersion, 4);
});

test('MCP uses the same draft validation and leaves omitted IPv4 sparse', async t => {
    const f = fixture(t, bridge);
    const create = data => manageCascade({ action: 'create', data: { ...base, ...data } });
    const refused = await create({ ipVersion: 6 });
    assert.equal(refused.code, addressCode);
    assert.equal(refused.status, 409);
    assert.deepEqual(f.effects, []);
    assert.equal((await create({})).status, 'saved');
    assert.equal(Object.hasOwn(f.row(), 'ipVersion'), false);
    const id = String(f.row()._id);
    assert.equal((await queryCascade({ id })).link.ipVersion, 4);
    const saved = await manageCascade({ action: 'update', id, data: { mode: 'forward', ipVersion: 6 } });
    assert.equal(saved.status, 'saved');
    assert.equal(f.row().ipVersion, 6);
    assert.deepEqual(f.effects, ['save', 'save']);
});

test('Classic REST and MCP refuse explicit v6 before reading the topology or writing', async () => {
    const app = express();
    app.use(createCascadeLinksRouter({ deploymentEnv: {}, Node: { findById: () => assert.fail('Classic node read') },
        Link: { findById: () => assert.fail('Classic link read') } }));
    for (const method of ['POST', 'PUT']) {
        const reply = await request(app, method === 'POST' ? '/' : `/${id}`, { method, session: { authenticated: true },
            body: { ...base, ipVersion: '6', expectedTopologyRevision: 0 } });
        assert.equal(reply.status, 409, reply.body);
        assert.equal(JSON.parse(reply.body).error.code, classicCode);
    }
    for (const action of ['create', 'update']) {
        await assert.rejects(manageCascade({ action, id, data: { ...base, ipVersion: 6 } }), { code: classicCode });
    }
});
