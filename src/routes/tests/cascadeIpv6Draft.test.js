'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const express = require('express');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { request: httpRequest } = require('node:http');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { i18nMiddleware } = require('../../middleware/i18n');
const Link = require('../../models/cascadeLinkModel');
const Node = require('../../models/hyNodeModel');

const addressCode = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const transportCode = 'REBUILD_IPV6_TRANSPORT_UNSUPPORTED';
const classicCode = 'CLASSIC_IPV6_REBUILD_ONLY';

const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { PIN_FIELD } = require('../../services/rebuildExtraInboundExitStore');
const { createCascadeLinksRouter } = require('../cascadeLinks');
const { manageCascade, queryCascade } = require('../../mcp/tools/cascade');
const rebuildService = require('../../services/rebuildService');
const cascadeService = require('../../services/cascadeService');
test.after(() => require('../../services/sshPoolService').closeAll());

const portal = '1'.repeat(24);
const bridge = '2'.repeat(24);
const id = '3'.repeat(24);
const base = { name: 'Draft', portalNodeId: portal, bridgeNodeId: bridge, tunnelSecurity: 'none' };

function fixture(t, listener, { pinned = false, resolveFingerprint = link => link.realityFingerprint } = {}) {
    const env = { C3_REBUILD_ENABLED: 'true' };
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (previous === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = previous;
    });
    let row, held = false, effects = [];
    const nodes = [{ _id: portal, cascadeRole: 'portal' }, { _id: bridge, cascadeRole: 'bridge' }].map(node => ({
        ...node, type: 'xray', active: true, port: 20443, ip: '192.0.2.1',
        ...((listener === 'both' || node._id === listener) && { ipv6: '2001:db8::7' }),
    }));
    const chain = val => ({ select() { return this; }, sort() { return this; }, populate() { return this; },
        limit() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; },
        lean() { return this; }, then(resolve, reject) { return Promise.resolve(val).then(resolve, reject); } });
    t.mock.method(Node, 'find', filter => {
        assert.ok(held);
        // A portal extra inbound pinned to this link through a relay exit.
        if (pinned && filter?.[PIN_FIELD]?.$in) {
            return chain([{ _id: '4'.repeat(24), name: 'Pinned portal', [PIN_FIELD]: [...filter[PIN_FIELD].$in] }]);
        }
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
    t.mock.method(Link.prototype, 'save', async function (options) {
        assert.ok(held);
        await this.validate();
        const next = this.toObject({ transform: !options?.pathsToSave });
        if (!options?.pathsToSave) row = next;
        else for (const field of new Set(this.modifiedPaths().map(path => path.split('.')[0]))) {
            assert.ok(options.pathsToSave.includes(field), `unexpected draft write: ${field}`);
            if (Object.hasOwn(next, field)) row[field] = next[field];
            else delete row[field];
        }
        effects.push('save');
    });
    t.mock.method(cascadeService, '_invalidateTopologyCache', () => {});
    const service = { locks: { async run(fn) {
        assert.equal(held, false);
        held = true;
        try { return await fn(async () => { assert.ok(held); }); } finally { held = false; }
    } }, execute: async input => { effects.push(input.preview ? 'preview' : 'apply'); return { allowed: false }; },
    verifyDraftKcp() { assert.fail('mKCP host check ran'); }, async verifyDraftRealityFingerprint(link, verify) {
        await verify();
        effects.push('fingerprint-check');
        return resolveFingerprint(link);
    } };
    t.mock.method(rebuildService, 'createRebuildService', () => service);
    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const app = express();
    app.use('/api/cascade', routerForRebuild({ env, service, Link, Node }));
    const session = { ...admin.session };
    const headers = { 'x-csrf-token': issuePanelCsrfToken({ session }), 'content-type': 'application/json', 'content-length': '1' };
    return { effects, row: () => row, send: async (method, body) => {
        const res = await request(app, `/api/cascade/links${method === 'PUT' ? '/' + row._id : ''}`,
            { method, session, sessionID: 'fixture-session', headers, body });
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

test('a family-only save on a legacy pinned REALITY link does not request new inter-node material', async t => {
    const f = fixture(t, portal, { pinned: true });
    assert.equal((await f.send('POST', { ...base, mode: 'reverse' })).status, 200);
    const row = f.row();
    row.tunnelSecurity = 'reality';
    delete row.realityFingerprint;
    const saved = await f.send('PUT', { ipVersion: 6 });
    assert.equal(saved.status, 200);
    assert.equal(f.row().ipVersion, 6);
    assert.equal(f.row().status, 'pending');
    assert.equal(f.row().realityPrivateKey, row.realityPrivateKey);
    assert.equal(f.row().realityPublicKey, row.realityPublicKey);
});

test('pinned dual-path draft preserves its single-family baseline and writes only its own fields', async t => {
    const f = fixture(t, 'both', { pinned: true });
    assert.equal((await f.send('POST', { ...base, ipVersion: 6 })).status, 200);
    assert.equal(f.row().dualStack, undefined);
    f.row().tunnelSecurity = 'reality';
    delete f.row().realityFingerprint;
    const groupId = String(f.row()._id);
    const group = { version: 1, groupId, sourceNodeId: portal, gatewayNodeId: bridge, paths: [
        { pathId: 'v6', priority: 0, hops: [{ linkId: groupId, family: 6 }] },
        { pathId: 'v4', priority: 1, hops: [{ linkId: groupId, family: 4 }] },
    ] };
    for (const body of [{ dualStack: 'true' }, { dualStack: true, returnDelaySec: '10' },
        { dualStack: true, returnDelaySec: 301 }, { dualStack: true, pathGroup: group }]) {
        assert.equal((await f.send('PUT', body)).status, 400);
    }
    const refused = await f.send('PUT', { dualStack: true, tunnelPort: 20000 });
    assert.equal(refused.body.error.code, 'REBUILD_EXIT_IN_USE');
    assert.equal((await f.send('PUT', { dualStack: true })).status, 200);
    assert.equal(f.row().ipVersion, 6);
    assert.equal(f.row().dualStack, true);
    assert.equal(f.row().returnDelaySec, 10);
    assert.deepEqual(f.row().pathGroup, group);
    assert.equal((await f.send('PUT', { returnDelaySec: 3 })).status, 200);
    assert.equal(f.row().returnDelaySec, 3);
    assert.deepEqual(f.row().pathGroup, group);
    assert.equal((await f.send('PUT', { dualStack: false })).status, 200);
    assert.equal(f.row().ipVersion, 6);
    assert.equal(f.row().dualStack, undefined);
    assert.equal(f.row().pathGroup, undefined);
    assert.equal(f.row().returnDelaySec, undefined);
    assert.equal(f.row().realityFingerprint, undefined);
    assert.deepEqual(f.effects, ['save', 'save', 'save', 'save']);
});

test('POST dualStack saves a draft with explicit hysteresis', async t => {
    const f = fixture(t, 'both');
    const result = await f.send('POST', { ...base, mode: 'forward', dualStack: true, returnDelaySec: 300 });
    assert.equal(result.status, 200);
    assert.equal(f.row().mode, 'forward');
    assert.equal(f.row().dualStack, true);
    assert.equal(f.row().returnDelaySec, 300);
    assert.equal(f.row().ipVersion, undefined);
    assert.equal(f.row().pathGroup.sourceNodeId, portal);
    assert.equal(f.row().pathGroup.gatewayNodeId, bridge);
    assert.deepEqual(f.effects, ['save']);
});

test('POST dualStack requires IPv6 at both endpoints in either direction', async t => {
    const f = fixture(t, portal);
    for (const mode of ['reverse', 'forward']) {
        const result = await f.send('POST', { ...base, mode, dualStack: true });
        assert.equal(result.body.error?.code, addressCode);
    }
    assert.deepEqual(f.effects, []);
});

test('relay-pinned family drafts stay isolated from other tunnel edits', async t => {
    const f = fixture(t, portal, { pinned: true });
    assert.equal((await f.send('POST', { ...base, mode: 'reverse' })).status, 200);
    assert.equal(f.row().ipVersion, undefined);
    for (const body of [{ tunnelPort: 20000, tcpNoDelay: false }, { ipVersion: 6, tunnelPort: 20000 }, { ipVersion: 6, realityFingerprint: 'chrome' }]) {
        const refused = await f.send('PUT', body);
        assert.equal(refused.status, 409, JSON.stringify(refused));
        assert.equal(refused.body.error.code, 'REBUILD_EXIT_IN_USE');
    }
    assert.equal(f.row().ipVersion, undefined);
    const switched = await f.send('PUT', { ipVersion: 6, name: 'Renamed' });
    assert.equal(switched.status, 200, JSON.stringify(switched));
    assert.equal(f.row().ipVersion, 6);
    assert.equal(f.row().status, 'pending');
    assert.equal((await f.send('PUT', { ipVersion: 4 })).status, 200);
    assert.equal(f.row().ipVersion, 4);
    assert.deepEqual(f.effects, ['save', 'save', 'save']);
});

test('a pinned reverse TCP draft saves only port, SNI and verified fingerprint and still requires Apply', async t => {
    const f = fixture(t, 'both', { pinned: true });
    assert.equal((await f.send('POST', { ...base, mode: 'reverse' })).status, 200);
    Object.assign(f.row(), { tunnelSecurity: 'reality', realitySni: ['old.example'], realityFingerprint: 'chrome',
        realityDest: 'cover.example:443', realityPrivateKey: 'A'.repeat(43), realityPublicKey: 'B'.repeat(43), realityShortIds: [''] });
    const preimage = { ...f.row() };
    const fullForm = { mode: 'reverse', tunnelTransport: 'tcp', tunnelSecurity: 'reality',
        realityDest: preimage.realityDest, realityShortIds: '', realityPrivateKey: preimage.realityPrivateKey,
        realityPublicKey: preimage.realityPublicKey };
    const port = await f.send('PUT', { ...fullForm, tunnelPort: 20001, autoDeploy: true });
    assert.equal(port.status, 200, JSON.stringify(port));
    assert.equal(port.body.status, 'awaiting_preview');
    assert.equal(f.row().tunnelPort, 20001);
    const reality = await f.send('PUT', { ...fullForm, realitySni: 'new.example, alternate.example', realityFingerprint: 'firefox' });
    assert.equal(reality.status, 200, JSON.stringify(reality));
    assert.deepEqual(f.row().realitySni, ['new.example', 'alternate.example']);
    assert.equal(f.row().realityFingerprint, 'firefox');
    assert.equal(f.row().rebuildDesiredEdited, true);
    for (const key of ['realityPrivateKey', 'realityPublicKey', 'realityDest', 'realityShortIds', 'tunnelUuid'])
        assert.deepEqual(f.row()[key], preimage[key]);
    assert.deepEqual(f.effects, ['save', 'save', 'preview', 'fingerprint-check', 'save']);
    const savedRow = { ...f.row() };
    for (const tunnelPort of [20443, 61000]) {
        const response = await f.send('PUT', { tunnelPort });
        assert.equal(response.body.error.code, 'REBUILD_LISTENER_COLLISION');
        assert.deepEqual(f.row(), savedRow);
    }
    for (const body of [{ realitySni: 'link.example:443' }, { realityFingerprint: 'unexpected' }, { tunnelPort: 20002, realitySni: 'newer.example' },
        { tunnelPort: 20002, realityPrivateKey: 'C'.repeat(43) }, { realitySni: 'newer.example', realityShortIds: 'aa' },
        { realitySni: 'newer.example', tunnelUuid: '00000000-0000-4000-8000-000000000000' }]) {
        const response = await f.send('PUT', body);
        assert.ok(response.status >= 400, JSON.stringify(response));
        assert.deepEqual(f.row(), savedRow);
    }
});

test('a pinned draft refuses an unexpected post-validation REALITY fingerprint', async t => {
    const f = fixture(t, portal, { pinned: true, resolveFingerprint: () => 'safari' });
    assert.equal((await f.send('POST', { ...base, mode: 'reverse' })).status, 200);
    Object.assign(f.row(), { tunnelSecurity: 'reality', realitySni: ['old.example'], realityFingerprint: 'chrome' });
    assert.equal((await f.send('PUT', { realityFingerprint: 'firefox' })).status, 400);
    assert.equal(f.row().realityFingerprint, 'chrome');
    assert.deepEqual(f.effects, ['save', 'fingerprint-check']);
});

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

test('mounted Rebuild HTTP publishes the four localized IPv6 codes', async t => {
    const codes = [addressCode, transportCode, 'REBUILD_IPV6_TCP_UNAVAILABLE', 'REBUILD_IPV6_PROBE_UNAVAILABLE'];
    const admin = panelAdminFixture('fixture');
    admin.mockLookup(t);
    const session = { ...admin.session };
    const csrf = issuePanelCsrfToken({ session });
    const app = express();
    app.use(express.json(), (req, _res, next) => { Object.assign(req, { session, sessionID: 'fixture-session' }); next(); }, i18nMiddleware);
    const previewPath = '/api/cascade/rebuild/preview';
    const deletePath = `/api/cascade/links/${id}`;
    let code, expectedPreview;
    const service = { execute(input) {
        assert.equal(input.linkId, id);
        assert.equal(input.remove, true);
        assert.equal(input.preview, expectedPreview === undefined);
        assert.equal(input.expectedPreview, expectedPreview);
        throw Object.assign(new Error('private IPv6 diagnostic 2001:db8::5'), { code });
    } };
    app.use('/api/cascade', routerForRebuild({ env: { C3_REBUILD_ENABLED: 'true' }, service, Link, Node }));
    const dir = mkdtempSync(join(tmpdir(), 'iv6-http-'));
    const socketPath = join(dir, 'http');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true, force: true });
    });
    const send = (lang, method, path, body) => new Promise((resolve, reject) => {
        const data = JSON.stringify(body);
        const req = httpRequest({ socketPath, agent: false, path, method, headers: {
            host: 'fixture.invalid', origin: 'http://fixture.invalid', 'accept-language': lang,
            'x-csrf-token': csrf, 'content-type': 'application/json', 'content-length': Buffer.byteLength(data),
        } }, res => {
            let raw = '';
            res.setEncoding('utf8');
            res.on('data', chunk => { raw += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
        });
        req.on('error', reject).end(data);
    });
    const messages = new Map(codes.map(code => [code, new Set()]));
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const copy = require(`../../locales/${lang}.json`).network.rebuildPreview.operationErrors;
        for (code of codes) {
            expectedPreview = undefined;
            assert.deepEqual(await send(lang, 'POST', previewPath, { linkId: id, remove: true }), {
                status: 409, body: { error: { code, message: copy[code] } },
            });
            expectedPreview = 'a'.repeat(128);
            assert.deepEqual(await send(lang, 'DELETE', deletePath, { expectedPreview }), {
                status: 409, body: { error: { code, message: copy[code] } },
            });
            assert.ok(copy[code]?.includes('IPv6'));
            messages.get(code).add(copy[code]);
        }
        code = 'REBUILD_IPV6_PRIVATE_FIXTURE';
        assert.deepEqual(await send(lang, 'DELETE', deletePath, { expectedPreview }), {
            status: 409, body: { error: { code: 'REBUILD_FAILED', message: copy.REBUILD_FAILED } },
        });
    }
    for (const [code, values] of messages) assert.equal(values.size, 3, code);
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
