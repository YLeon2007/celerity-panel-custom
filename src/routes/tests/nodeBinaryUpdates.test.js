'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs/promises');
const { mountNodeBinaryUpdates } = require('../panel/nodeBinaryUpdates');
const { createNodeBinaryUpdates } = require('../../services/nodeBinaryUpdates');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');

const a = 'a'.repeat(24), b = 'b'.repeat(24), c = 'c'.repeat(24);
const version = '26.11.9';
const { createAdminAdmission } = require('../../services/panelAdminAdmission');
const admin = panelAdminFixture('operator');
const ownerSession = { ...admin.session, panelCsrfToken: 'synthetic-token' };
const payload = { kind: 'xray', nodeIds: [b,a,c], canaryId: a };

function storeFixture() {
    const map = new Map();
    return { map, insert: async row => { map.set(row._id, structuredClone(row)); },
        save: async row => { assert.ok(map.has(row._id)); map.set(row._id, structuredClone(row)); },
        get: async (owner, id) => [...map.values()].reverse().find(row => row.owner === owner && (!id || row._id === id)) ?? null };
}

async function fixture(t, service, socketName) {
    // Full checkout pathname exceeds sun_path; /proc/self aliases this exact worktree cwd.
    const dir = await fs.mkdtemp(path.join(path.resolve(__dirname, '../../..'), '.bu-'));
    const relative = path.relative(process.cwd(), path.join(dir, socketName));
    assert.ok(!relative.startsWith('..') && relative.length < 80);
    const socketPath = '/proc/self/cwd/' + relative;
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
        const sid = req.get('x-fixture-session');
        if (sid) { req.sessionID = sid; req.session = { ...ownerSession }; }
        next();
    });
    const router = express.Router();
    const { startPanelOperation: admitPanel } = createAdminAdmission({ readAdmin: admin.readAdmin });
    mountNodeBinaryUpdates(router, { service, admitPanel, sessionSecret: 'synthetic-session-secret' });
    app.use('/panel', router);
    const server = http.createServer(app);
    await new Promise((resolve,reject) => { server.once('error', reject); server.listen(socketPath,resolve); });
    t.after(async () => { await new Promise(resolve => server.close(resolve)); await fs.rm(dir,{recursive:true,force:true}); });
    return (method, suffix = '', { sid = 'owner', csrf = 'synthetic-token', body, headers = {} } = {}) => new Promise((resolve,reject) => {
        const bytes = body === undefined ? null : JSON.stringify(body);
        const req = http.request({ socketPath, agent: false, method, path: '/panel/broadcast-updates' + suffix,
            headers: { host:'fixture.test', origin:'http://fixture.test', ...(sid && { 'x-fixture-session':sid }),
                ...(csrf && { 'x-csrf-token':csrf }), ...(bytes && { 'content-type':'application/json', 'content-length':Buffer.byteLength(bytes) }), ...headers } }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => { try { resolve({ status:res.statusCode, body:JSON.parse(Buffer.concat(chunks)), headers:res.headers }); } catch (error) { reject(error); } });
        });
        req.on('error', reject);
        req.end(bytes);
    });
}

function serviceFixture(store, overrides = {}) {
    return createNodeBinaryUpdates({ store,
        loadRoster: async ids => ids.map(id => ({ _id:id, name:`fixture-${id[0]}` })),
        resolveRelease: async () => ({ version }),
        withNode: async (id, _op, work) => work({ _id:id }, async () => {}, () => {}, [id]),
        updateNode: async () => ({ status:'skipped', reason:'ALREADY_CURRENT', currentVersion:version }), ...overrides });
}

async function terminal(request, id) {
    for (let i = 0; i < 40; i++) {
        const reply = await request('GET', '/' + id);
        if (!['queued','running'].includes(reply.body.operation?.status)) return reply.body.operation;
        await new Promise(resolve => setTimeout(resolve, 5));
    }
    assert.fail('operation failed to reach a terminal state');
}

test('real HTTP requires operator session and CSRF; same-ID polls are read-only and scoped', async t => {
    const store = storeFixture();
    let release, dispatches = [];
    const barrier = new Promise(resolve => { release = resolve; });
    const service = serviceFixture(store, { async updateNode({ node }) {
        dispatches.push(String(node._id));
        await barrier;
        return { status:'skipped', reason:'ALREADY_CURRENT', currentVersion:version };
    } });
    const request = await fixture(t, service, 's');
    assert.equal((await request('GET', '/current', { sid:null })).status, 401);
    assert.equal((await request('POST','',{ csrf:null,body:payload })).status, 403);
    assert.equal((await request('POST','',{ headers:{'X-API-Key':'synthetic'},body:payload })).status, 401);
    for (const body of [{ ...payload, waveSize:2 }, { ...payload, url:'https://evil.invalid/' }, { ...payload,targetVersion:'v26.11.9\n' }, { ...payload,nodeIds:[a,a] }]) {
        assert.equal((await request('POST','',{body})).status,400);
    }
    assert.deepEqual(await store.get('no-such-owner'),null);
    assert.equal(store.map.size,0);
    assert.deepEqual((await request('GET','/current')).body,{operation:null});
    const accepted = await request('POST','',{body:payload});
    try {
        assert.equal(accepted.status,202);
        assert.equal(accepted.headers['cache-control'],'no-store');
        const { operationId } = accepted.body.operation;
        assert.deepEqual(accepted.body.operation.rows.map(row=>row.nodeId),[a,b,c]);
        assert.equal((await request('GET','/current')).body.operation.operationId,operationId);
        assert.equal((await request('GET','/'+operationId,{sid:'different'})).status,404);
        assert.deepEqual((await request('GET','/current',{sid:'different'})).body,{operation:null});
        assert.equal((await request('POST','',{body:payload})).status,409);
        assert.deepEqual(dispatches,[a]);
    } finally { release(); }
    const result = await terminal(request,accepted.body.operation.operationId);
    assert.equal(result.status,'succeeded');
    assert.equal(result.progress,100);
    assert.deepEqual(dispatches,[a,b,c]);
});

test('confirmed rollback and unknown stop the tail; only verified changed Xray enters reattestation', async t => {
    for (const status of ['rolled-back','unknown','succeeded']) {
        const store = storeFixture();
        const dispatched = [], snapshots = [];
        const service = serviceFixture(store, {
            async updateNode({ node }) {
                dispatched.push(node._id);
                if (node._id === a) return { status:'skipped', reason:'ALREADY_CURRENT', currentVersion:version };
                if (node._id === c) return { status:'skipped', reason:'REBUILD_BUSY' };
                return { status, reason:status === 'rolled-back' ? 'UPDATE_REVERTED' : 'raw command stderr',
                    currentVersion:version, previousCore:{version,digest:'a'.repeat(64)}, currentCore:{version,digest:'b'.repeat(64)} };
            },
            async reattest(value) { snapshots.push(value); return { status:'review-required' }; },
        });
        const request = await fixture(t,service,'s');
        const accept = await request('POST','',{body:payload});
        assert.equal(accept.status,202);
        const end = await terminal(request,accept.body.operation.operationId);
        assert.equal(end.status,status === 'rolled-back' ? 'failed' : status);
        assert.deepEqual(dispatched,status === 'succeeded' ? [a,b,c] : [a,b]);
        assert.equal(snapshots.length,status === 'succeeded' ? 1 : 0);
        assert.equal(end.rows[2].reason,status === 'succeeded' ? 'REBUILD_BUSY' : 'AFTER_FAILURE');
        assert.equal(end.rows[1].reason,status === 'succeeded' ? 'SNAPSHOT_REVIEW_REQUIRED' : status === 'rolled-back' ? 'UPDATE_REVERTED' : null);
    }
});

test('fresh panel observes original unfinished ID without writes, replay or cross-session disclosure', async t => {
    const store = storeFixture();
    let begin, drain, dispatched = 0;
    const running = new Promise(resolve => { begin = resolve; });
    const barrier = new Promise(resolve => { drain = resolve; });
    const old = await fixture(t,serviceFixture(store,{ async updateNode() {
        dispatched++; begin(); await barrier; return { status:'unknown', reason:'REMOTE_UNCONFIRMED' };
    } }),'old');
    const accepted = await old('POST','',{body:payload});
    const id = accepted.body.operation.operationId;
    await running;
    const current = await fixture(t,serviceFixture(store,{ updateNode() { assert.fail('unexpected replay'); } }),'fresh');
    try {
        const before = structuredClone(store.map);
        for (const suffix of ['/current','/'+id]) {
            const {body} = await current('GET',suffix);
            assert.equal(body.operation.operationId,id);
            assert.equal(body.operation.status,'unknown');
            assert.deepEqual(body.operation.rows.map(row => [row.status,row.reason]),[
                ['unknown','PANEL_INTERRUPTED'],['stopped','PANEL_INTERRUPTED'],['stopped','PANEL_INTERRUPTED'],
            ]);
        }
        assert.deepEqual(store.map,before);
    } finally { drain(); }
    assert.equal((await terminal(old,id)).status,'unknown');
    assert.equal(dispatched,1);
});
