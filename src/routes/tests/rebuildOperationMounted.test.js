'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { setImmediate: tick } = require('node:timers/promises');
const test = require('node:test');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { createRebuildOperationStore } = require('../../services/rebuildOperationStore');
const { observePanelOperation, nodeSetupTabScope } = require('../../services/panelOperationObserver');
const { sessionBinding } = require('../../services/rebuildOperationProgress');
const { base, pathFor, mount, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');

const portal = '1'.repeat(24), relay = '2'.repeat(24), linkId = 'a'.repeat(24);
const deploy = base + '/topology/deploy';
const opaque = 'b'.repeat(64);
const staleMs = 60 * 60 * 1000, ttlMs = 30 * 24 * staleMs;
const post = (app, id, options = {}) => app.send(deploy, { method: 'POST', id, body: { expectedPreview: opaque, linkId }, ...options });
const deferred = () => withResolversForTest();
const accepted = id => ({ operationId: id, status: 'running' });
const resolution = { kind: 'apply', recovery: 'resolve' };

async function resolveStatus(app, id) {
    for (let i = 0; i < 50; i++) {
        const response = await app.status(id);
        if (response.status === 200 && response.body.recovery === 'resolve' && response.body.status !== 'running') return response.body;
        await tick();
    }
    assert.fail('Resolve did not settle');
}

test('Setup journal projects only the exact request card and remains session-owned', async t => {
    const id = randomUUID(), malformed = randomUUID(), otherKind = randomUUID();
    const store = persistence();
    const secret = 'fixture-private-signing-secret';
    const binding = req => sessionBinding(req.sessionID, req.session.adminUsername, secret);
    const app = await mount(t, {}, store.newStore(), {}, {}, expressApp => {
        // The writer body is not involved: mount the same observer the stock Setup calls.
        expressApp.post('/fixture/setup/:id', async (req, res) => {
            const kind = req.params.id === relay ? 'preview' : 'node-setup';
            const progress = observePanelOperation(req, kind, { operations: store.operations, binding, firstStep: 'snapshot' });
            if (req.params.id === portal) {
                for (let i = 0; i < 69; i++) {
                    store.advance(1);
                    if (i === 65) progress.log?.('agent-transfer', 1234567);
                    else if (i === 66) progress.log?.('agent-transfer', '2718');
                    else if (i === 67) progress.log?.('agent-fetch', 1234567);
                    else progress.log?.(i === 68 ? 'verify-ready' : 'ssh-opening', 'fixture-private ignored argument');
                }
                for (const code of ['fixture-private', 'verify-ready\n', ['ssh-ready'], { code: 'ssh-ready' }]) progress.log?.(code);
            }
            await progress.finish('succeeded');
            res.sendStatus(204);
        });
    });
    const publish = (node, id) => app.send(`/fixture/setup/${encodeURIComponent(node)}`, { method: 'POST', id }).result;
    const req = { sessionID: 'fixture-private-session-same', session: { authenticated: true, adminUsername: 'fixture-private-actor' } };
    const scope = nodeSetupTabScope(req, secret);
    assert.match(scope, /^[a-f0-9]{64}$/);
    assert.notEqual(scope, binding(req)); // The private journal binding is not sent to the tab.
    assert.equal(nodeSetupTabScope(structuredClone(req), secret), scope);
    assert.notEqual(nodeSetupTabScope({ ...req, sessionID: 'fixture-private-session-other' }, secret), scope);
    assert.equal(nodeSetupTabScope({ ...req, session: null }, secret), undefined);
    assert.equal((await publish(portal, id)).status, 204);
    assert.equal((await publish(portal + '\n', malformed)).status, 204);
    assert.equal((await publish(relay, otherKind)).status, 204);
    assert.equal((await app.poll(id, 'other')).status, 404);
    assert.equal((await app.poll(id, 'actor')).status, 404);
    assert.equal((await app.poll(id, 'api')).status, 403);
    const success = await app.poll(id);
    assert.equal(success.headers['cache-control'], 'no-store');
    assert.equal(success.status, 200);
    assert.equal(success.body.operationId, id);
    assert.equal(success.body.kind, 'node-setup');
    assert.equal(success.body.status, 'succeeded');
    assert.equal(success.body.nodeId, portal, 'the journal must bind success to the exact Setup card');
    assert.equal(success.body.binding, undefined);
    assert.equal(Object.hasOwn(success.body, 'setupLog'), false, 'general Rebuild journal is not node-scoped');
    const reader = store.newStore();
    const lookup = () => reader.get(id, binding(req), { setupNodeId: portal });
    const card = await lookup();
    assert.equal(card.setupLog.length, 64);
    assert.deepEqual(card.setupLog.slice(-4), [
        { at: new Date(+store.now() - 3).toISOString(), code: 'agent-transfer', fileBytes: 1234567 },
        { at: new Date(+store.now() - 2).toISOString(), code: 'agent-transfer' },
        { at: new Date(+store.now() - 1).toISOString(), code: 'agent-fetch' },
        { at: store.now().toISOString(), code: 'verify-ready' },
    ]);
    assert.equal(card.setupLog[0].at, new Date(+store.now() - 63).toISOString());
    assert.ok(card.setupLog.every(({ at }, i, rows) => i === 0 || at >= rows[i - 1].at));
    const persisted = store.rows.get(id).setupLog;
    assert.equal(persisted.length, 64);
    assert.equal(persisted.filter(row => Object.hasOwn(row, 'fileBytes')).length, 1);
    assert.deepEqual(persisted.at(-4), card.setupLog.at(-4));
    assert.ok(persisted.filter(row => !Object.hasOwn(row, 'fileBytes')).every(row => Object.keys(row).sort().join(',') === 'at,code'));
    persisted.at(-3).fileBytes = 32 * 1024 * 1024 + 1;
    persisted.at(-2).fileBytes = 100;
    persisted.at(-1).stderr = 'fixture-private';
    persisted[0].code = 'fixture-private';
    [persisted[1], persisted[2]] = [persisted[2], persisted[1]];
    assert.deepEqual((await lookup()).setupLog, card.setupLog.slice(1));
    assert.equal(await reader.get(id, binding(req), { setupNodeId: relay }), null);
    assert.equal(await reader.get(otherKind, binding(req), { setupNodeId: relay }), null);
    assert.equal((await app.poll(otherKind)).body.setupLog, undefined);
    assert.equal((await app.poll(malformed)).body.nodeId, undefined);
    assert.equal((await app.poll(otherKind)).body.nodeId, undefined);
});

test('mounted membership Resolve uses the original operation and exposes settlement on a fresh router', async t => {
    const id = randomUUID();
    const path = `${base}/rebuild/operations/${id}/resolve`;
    const store = persistence();
    const resolutions = [];
    const nativeLookups = [];
    let originalBinding;
    let verdict;
    const service = () => ({
        async getMainCutover(operation) {
            assert.equal(operation, id);
            return null;
        },
        async resolveMainCutover(operation) {
            nativeLookups.push(operation);
            return null;
        },
        async execute({ membershipRecovery }) {
            assert.equal(membershipRecovery.id, id);
            assert.equal(typeof membershipRecovery.binding, 'string');
            originalBinding = membershipRecovery.binding;
            verdict = { operationId: id, status: 'unknown', applyOutcome: 'unknown' };
            return { allowed: true };
        },
        async getMembershipOperation(operation, binding) {
            return operation === id && binding === originalBinding ? verdict : null;
        },
        async resolveMembershipOperation(operation, binding) {
            assert.equal(operation, id);
            assert.equal(binding, originalBinding);
            resolutions.push(operation);
            verdict = { operationId: id, status: 'succeeded', applyOutcome: 'applied' };
            return verdict;
        },
    });
    const original = await mount(t, service(), store.operations);
    const apply = await post(original, id, { body: {
        nodeId: portal, expectedPreview: opaque.repeat(2), acceptClientChanges: opaque,
    } }).result;
    assert.equal(apply.status, 200);
    const replacement = await mount(t, service(), store.newStore());
    const resolve = options => replacement.send(path, { method: 'POST', body: {}, ...options }).result;
    assert.equal((await resolve({ csrf: 'invalid' })).status, 403);
    assert.equal((await resolve({ session: 'api' })).status, 403);
    assert.equal((await resolve({ body: { force: true } })).status, 400);
    const pending = await replacement.poll(id);
    assert.equal(pending.body.status, 'unknown');
    assert.equal(pending.body.recovery, 'ordinary-membership');
    const confirmed = await resolve();
    assert.equal(confirmed.status, 202);
    assert.equal(confirmed.headers['cache-control'], 'no-store');
    assert.deepEqual(confirmed.body, accepted(id));
    assert.deepEqual(await resolveStatus(replacement, id), { ...resolution, operationId: id, status: 'succeeded', applyOutcome: 'applied' });
    assert.equal((await replacement.poll(id)).body.status, 'succeeded');
    assert.equal((await replacement.poll(id, 'other')).status, 404);
    assert.deepEqual(resolutions, [id]);
    assert.deepEqual(nativeLookups, [id]);
    assert.equal(store.commands.length, 1);
});

test('mounted MAIN Resolve acknowledges before work and deduplicates while progress is running', { timeout: 5000 }, async t => {
    const id = randomUUID(), unrelated = randomUUID();
    const path = `${base}/rebuild/operations/${id}/resolve`;
    const store = persistence();
    const writes = [], reads = [];
    const profiles = [{ nodeId: portal, label: 'main' }, { nodeId: relay, label: 'main' }];
    const unknown = { operationId: id, status: 'unknown', applyOutcome: 'unknown' };
    const terminal = { operationId: id, status: 'rolled-back', applyOutcome: 'rolled-back', profiles };
    const journal = { kind: 'apply', recovery: 'main-cutover' };
    const entered = deferred(), next = deferred(), rollingBack = deferred(), finish = deferred();
    t.after(() => { next.resolve(); finish.resolve(); });
    let settled = false;
    const service = () => ({
        async getMainCutover(operation) {
            reads.push(operation);
            if (operation !== id) return null;
            return { ...journal, ...(settled ? terminal : unknown), private: 'fixture-private-artifact' };
        },
        async resolveMainCutover(operation, report) {
            writes.push(operation);
            assert.equal(operation, id);
            report('resolve-observe', 1, 2);
            entered.resolve();
            await next.promise;
            report('fixture-private-stage', 1, 2);
            report('resolve-rollback', 2, 3);
            rollingBack.resolve();
            await finish.promise;
            settled = true;
            return { ...terminal, profiles: profiles.map(row => ({ ...row, raw: 'fixture-private-profile' })),
                token: 'fixture-private-lock' };
        },
        async resolveMembershipOperation() { assert.fail('native Resolve reached membership'); },
    });
    const app = await mount(t, service(), store.operations);
    const resolve = options => app.send(path, { method: 'POST', body: {}, ...options }).result;
    assert.equal((await resolve({ session: 'anonymous' })).status, 401);
    const denied = await resolve({ session: 'api-read' });
    assert.equal(denied.status, 403);
    assert.equal(denied.body.required, 'nodes:write');
    assert.equal((await resolve({ session: 'api' })).status, 403);
    assert.equal((await resolve({ csrf: 'invalid' })).status, 403);
    assert.equal((await resolve({ origin: 'https://other.invalid' })).status, 403);
    assert.equal((await resolve({ body: { force: true } })).status, 400);
    assert.equal((await app.send(`${base}/rebuild/operations/${id.toUpperCase()}/resolve`,
        { method: 'POST', body: {} }).result).status, 400);
    assert.deepEqual(writes, []);

    assert.equal((await app.poll(id, 'api')).status, 403);
    assert.equal((await app.poll(id, 'same', 'https://other.invalid')).status, 403);
    assert.deepEqual(reads, []);
    assert.deepEqual((await app.poll(id)).body, { ...unknown, ...journal });
    assert.equal((await app.poll(unrelated)).status, 404);
    const [response, duplicate] = await Promise.all([resolve(), resolve()]);
    assert.equal(response.status, 202);
    assert.deepEqual(duplicate.body, accepted(id));
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.equal(response.headers['access-control-allow-origin'], undefined);
    assert.deepEqual(response.body, accepted(id));
    await entered.promise;
    assert.deepEqual((await app.status(id)).body, { ...resolution, ...accepted(id), current: { step: 'resolve-observe', index: 1, count: 2 } });
    assert.equal((await app.send(pathFor(id), { session: 'other' }).result).status, 404);
    assert.deepEqual((await app.poll(id, 'other')).body, { ...unknown, ...journal });
    next.resolve();
    await rollingBack.promise;
    assert.deepEqual((await app.status(id)).body.current, { step: 'resolve-rollback', index: 2, count: 3 });
    const fresh = await mount(t, service(), store.newStore());
    assert.equal((await fresh.status(id)).status, 404);
    assert.deepEqual((await fresh.poll(id)).body, { ...unknown, ...journal });
    finish.resolve();
    assert.deepEqual(await resolveStatus(app, id), { ...terminal, ...resolution });
    assert.deepEqual((await resolve()).body, accepted(id));

    const readback = await fresh.poll(id);
    assert.equal(readback.status, 200);
    assert.equal(readback.headers['cache-control'], 'no-store');
    assert.deepEqual(readback.body, { ...terminal, ...journal });
    assert.deepEqual((await fresh.status(id)).body, { ...terminal, ...journal });
    assert.deepEqual(writes, [id]);
    assert.equal(store.rows.size, 0);
    assert.equal(store.commands.length, 0);
});

test('mounted MAIN Resolve keeps unknown public reasons bounded and suppresses malformed profile labels', async t => {
    const id = randomUUID(), wrongId = randomUUID();
    const path = `${base}/rebuild/operations/${id}/resolve`;
    const unknown = { operationId: id, status: 'unknown', applyOutcome: 'unknown' };
    let verdict = { ...unknown, reason: 'mismatch', profiles: [{ nodeId: portal, label: 'main' }] };
    const app = await mount(t, {
        async resolveMainCutover() { return verdict; },
        async getMainCutover() { return { ...verdict, kind: 'apply', recovery: 'main-cutover' }; },
        async resolveMembershipOperation() { assert.fail('uncertain native Resolve reached membership'); },
    }, persistence().operations);
    const resolve = async () => {
        const reply = await app.send(path, { method: 'POST', body: {} }).result;
        assert.equal(reply.status, 202);
        assert.deepEqual(reply.body, accepted(id));
        return { body: await resolveStatus(app, id).then(({ kind, recovery, ...outcome }) => outcome) };
    };
    assert.deepEqual((await resolve()).body, verdict);
    verdict = { ...unknown, reason: `observe-target:${portal}` };
    assert.deepEqual((await resolve()).body, verdict);
    verdict = { ...unknown, reason: `observe:${portal}:loaded` };
    assert.deepEqual((await resolve()).body, verdict);
    verdict = { ...unknown, reason: 'prepare:tunnel-trust' };
    assert.deepEqual((await resolve()).body, verdict);
    verdict = { ...unknown, reason: `observe-target:${portal}\n` };
    assert.deepEqual((await resolve()).body, { ...unknown, reason: 'resolve:projection' });
    verdict = { ...unknown, reason: 'fixture-private-error', profiles: [{ nodeId: portal, label: 'fixture-private-path' }] };
    assert.deepEqual((await resolve()).body, { ...unknown, reason: 'resolve:projection' });
    assert.deepEqual((await app.poll(id)).body, { ...unknown, kind: 'apply', recovery: 'main-cutover' });
    verdict = { operationId: wrongId, status: 'rolled-back', applyOutcome: 'rolled-back' };
    assert.deepEqual((await resolve()).body, { ...unknown, reason: 'resolve:projection' });
    assert.equal((await app.poll(id)).status, 503);
});

async function terminal(app, id) {
    for (let i = 0; i < 50; i++) {
        const response = await app.poll(id);
        if (response.status === 200 && response.body.status !== 'running') return response.body;
        await tick();
    }
    assert.fail('journal did not settle');
}

test('mounted Preview journals only opted-in measurements, isolated from Apply and from the business reply', async t => {
    const store = persistence(), previewId = randomUUID(), failedId = randomUUID(), legacyId = randomUUID(), applyId = randomUUID();
    const expectedPreview = '4'.repeat(128);
    const observed = [];
    const service = { async execute(input) {
        observed.push(typeof input.progress?.start === 'function');
        if (input.linkId === relay) throw Object.assign(Error('fixture-private command'), { code: 'REBUILD_LINK_NOT_FOUND' });
        return { allowed: true, previewId: expectedPreview };
    } };
    const app = await mount(t, service, store.operations);
    const preview = (id, body, journal = true) => app.send(base + '/rebuild/preview', { method: 'POST', id, body, journal }).result;
    assert.deepEqual((await preview(previewId, { linkId })).body, { allowed: true, previewId: expectedPreview });
    const row = await terminal(app, previewId);
    assert.equal(row.kind, 'preview');
    assert.equal(row.status, 'succeeded');
    assert(row.events.some(e => e.type === 'operation-timing' && Number.isSafeInteger(e.durationMs) && e.durationMs >= 0));
    assert.deepEqual((await app.status(previewId)).status, 404);
    assert.equal((await preview(failedId, { linkId: relay })).status, 404);
    const failedRow = await terminal(app, failedId);
    assert.equal(failedRow.status, 'failed');
    assert(failedRow.events.some(e => e.type === 'operation-timing'));
    assert(!JSON.stringify(failedRow).includes('fixture-private'));
    assert.deepEqual((await post(app, applyId, { body: { linkId, expectedPreview } }).result).body.operationId, applyId);
    assert.equal((await terminal(app, applyId)).kind, 'apply');
    assert.equal((await preview(legacyId, { linkId }, false)).status, 200);
    assert.deepEqual(observed, [true, true, true, false]);
    assert.equal((await app.poll(legacyId)).status, 404);
    assert.equal((await app.poll(previewId, 'other')).status, 404);
});

test('mounted Apply persists handshake attempts, retry and attestation against the original request', async t => {
    const { Client } = require('ssh2');
    const { EventEmitter } = require('node:events');
    const NodeSSH = require('../../services/nodeSSH');
    const { createTransport } = require('../../services/rebuildTransport');
    // NodeSSH loads the real management pool; its cleanup interval keeps the
    // test process alive unless the pool is closed.
    t.after(() => require('../../services/sshPoolService').closeAll());
    const machineId = '8'.repeat(32), expectedPreview = '4'.repeat(128);
    const inventory = { _id: portal, ip: '192.0.2.166', ssh: { password: 'fixture-private-ssh' } };
    const counts = { attempts: 0, ready: 0, exec: 0 };
    let tickMs = 0;
    t.mock.method(Client.prototype, 'connect', function () {
        counts.attempts++;
        tickMs += 7;
        if (counts.attempts === 1) {
            this.emit('error', Object.assign(Error('fixture-private dial'), { code: 'ECONNREFUSED' }));
            return;
        }
        counts.ready++;
        this._sock = { destroy() {} };
        this.emit('ready');
    });
    t.mock.method(Client.prototype, 'exec', function (command, cb) {
        assert.match(command, /\/etc\/machine-id$/);
        counts.exec++;
        tickMs += 11;
        const stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
        cb(null, stream);
        stream.emit('data', Buffer.from(machineId + '\n'));
        stream.stderr.emit('end');
        stream.emit('close', 0);
    });
    t.mock.method(Client.prototype, 'end', function () {});
    const store = persistence(() => tickMs), id = randomUUID();
    const app = await mount(t, { async execute() {
        const transport = createTransport(inventory, NodeSSH, { mainApply: true, machineId, verify: async () => true });
        try { await transport.attest({ retryInitialConnect: true }); }
        finally { await transport.close(); }
        return { allowed: true, previewId: expectedPreview };
    } }, store.operations);
    assert.equal((await post(app, id, { body: { linkId, expectedPreview } }).result).status, 200);
    const row = await terminal(app, id);
    assert.equal(row.status, 'succeeded');
    assert.deepEqual(counts, { attempts: 2, ready: 1, exec: 1 });
    const summaries = row.events.filter(e => e.type === 'timing-summary');
    assert(summaries.every(e => e.nodeId === portal));
    assert.deepEqual(Object.fromEntries(summaries.map(e => [e.metric, [e.count, e.errors, e.durationMs]])), {
        'ssh-connect': [counts.attempts, counts.attempts - counts.ready, 14],
        'ssh-retry': [1, 0, 7], 'ssh-reuse': [counts.exec, 0, 11], 'attest-machine': [counts.exec, 0, 11],
    });
    assert.equal(row.events.find(e => e.type === 'operation-timing').durationMs, 25);
    assert.equal(store.writes.length, 1);
    for (const text of [JSON.stringify(row), JSON.stringify(store.rows.get(id))]) {
        assert(!text.includes(machineId) && !text.includes(inventory.ip) && !text.includes(inventory.ssh.password));
    }
});

function ordinary() {
    const link = { _id: linkId, portalNode: portal, bridgeNode: relay, active: true };
    const fixtureUuid = 'e10ffaa0-ec04-4469-9606-7f5eb64dee40';
    const pair = id => ['main', 'bridge'].map(profile => ({ nodeId: id, profile, config: { inbounds: [],
        outbounds: [{ tag: 'blackhole' }], fixtureUuid, other: 'private-config-key' } }));
    const active = new Map([portal, relay].map(id => [id, pair(id)]));
    const calls = [], hooks = {};
    const d = { global: fn => fn(async () => {}), withNodes: (_, fn) => fn(), links: async () => [link],
        build: async ids => ({ candidates: ids.flatMap(pair) }), nodeName: id => id === portal ? 'Портал 1' : 'Relay 2',
        read: async (id, profile, before) => structuredClone(await hooks.read?.(id, profile, before) ?? active.get(id).find(row => row.profile === profile).config),
        stagePair: async id => { calls.push(['stage', id]); },
        prepareActivation: async () => { calls.push(['prepared']); },
        persistKeys: async () => { calls.push(['keys']); },
        putPair: async (id, pair) => { calls.push(['put', id]); active.set(id, structuredClone(pair)); await hooks.put?.(id); },
        finish: async () => { calls.push(['finish']); await hooks.finish?.(); },
    };
    const service = { execute: req => runRebuild(d, req) };
    return { service, calls, hooks, d, fixtureUuid };
}

test('mounted relay card prepares BRIDGE without the removal flag, only after a matching Preview', async t => {
    const f=ordinary();
    const main={inbounds:[],outbounds:[{tag:'block',protocol:'blackhole'}],routing:{rules:[]}};
    const bridge={log:{loglevel:'warning',access:'none'},inbounds:[],outbounds:[{tag:'block',protocol:'blackhole'}],
        routing:{domainStrategy:'IPIfNonMatch',rules:[]}};
    let installed=null;
    f.d.links=async()=>[];
    f.d.nodeRole=id=>id===relay?'relay':'portal';
    f.d.build=async ids=>({candidates:ids.flatMap(nodeId=>[{nodeId,profile:'main',config:main},{nodeId,profile:'bridge',config:bridge}])});
    f.d.read=async(id,profile)=>structuredClone(profile==='main'?main:installed);
    f.d.observeIdleRelayPreparation=async()=>installed===null?{mainSha256:'a'.repeat(64),mainGeneration:'17'}:null;
    f.d.checkIdleRelayBridgeInactive=async id=>{assert.equal(id,relay);assert.deepEqual(installed,bridge);};
    const put=f.d.putPair;
    f.d.putPair=async (id,pair)=>{await put(id,pair);installed=pair.find(p=>p.profile==='bridge').config;};
    const app=await mount(t,f.service,persistence().operations,{},{C3_REBUILD_ENABLED:'true'});
    const preview=nodeId=>app.send(base+'/rebuild/preview',{method:'POST',body:{nodeId}}).result;
    const apply=body=>app.send(deploy,{method:'POST',id:randomUUID(),body:{nodeId:relay,...body}}).result;
    const seen=await preview(relay);
    assert.equal(seen.status,200,JSON.stringify(seen.body));
    assert.equal(seen.body.allowed,true);
    assert.deepEqual(seen.body.idleRelayPreparation,{nodeId:relay,mainRestart:true});
    assert.deepEqual(seen.body.nodes.map(n=>[n.nodeId,n.profiles.map(({profile,change})=>[profile,change])]),
        [[relay,[['main','unchanged'],['bridge','create']]]]);
    assert.equal((await preview(portal)).body.error.code,'REBUILD_NODE_SELECTION_DISABLED');
    assert.equal((await apply({})).body.error.code,'REBUILD_PREVIEW_REQUIRED');
    const stale=await apply({expectedPreview:seen.body.previewId.slice(0,-1)+(seen.body.previewId.endsWith('0')?'1':'0')});
    assert.equal(stale.body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(f.calls,[]);
    const applied=await apply({expectedPreview:seen.body.previewId});
    assert.equal(applied.status,200,JSON.stringify(applied.body));
    assert.equal(applied.body.executionMode,'rebuild');
    assert.deepEqual(f.calls,[['stage',relay],['prepared'],['keys'],['put',relay],['finish']]);
    assert.deepEqual(installed,bridge);
    assert.equal((await preview(relay)).body.error.code,'REBUILD_NODE_SELECTION_DISABLED');
});

test('mounted card joins stock service, Setup MAIN, transport and inactive BRIDGE readback', async t => {
    const {createHash}=require('node:crypto');
    const NodeSSH=require('../../services/nodeSSH');
    const {createRebuildService}=require('../../services/rebuildService');
    const {generateXrayConfigWithApi}=require('../../services/configGenerator');
    const {MAIN,BRIDGE}=require('../../services/classicAppliedConfig');
    const card={_id:relay,name:'R2',type:'xray',active:true,cascadeRole:'relay',ip:'192.0.2.22',port:443,
        ssh:{username:'root',port:22},xray:{transport:'tcp',security:'none',flow:'',inboundTag:'vless-in',apiPort:61000,
            accessLogs:{enabled:true}}};
    const setup=generateXrayConfigWithApi(card,[]);
    const slot={main:setup,bridge:null}, staged={}, writes=[];
    const hash=value=>createHash('sha256').update(value).digest('hex');
    const ok=(stdout='')=>({code:0,stdout,stderr:''});
    let owner=false, stored=null, serviceActive=false, pinReads=0;
    const noNetwork=()=>assert.fail('unexpected transport');
    t.mock.method(NodeSSH.prototype,'connect',noNetwork);
    t.mock.method(NodeSSH.prototype,'disconnect',()=>{});
    t.mock.method(NodeSSH.prototype,'connectApplyOnce',async()=>{
        assert(owner);
        const exec=async(command,options)=>{
            assert(owner);
            const profile=command.includes(BRIDGE)?'bridge':'main';
            if(command.includes(' -I -B -c ')&&command.includes('profile-pins-metadata')){
                pinReads++;
                if(command.endsWith(`${MAIN} ${BRIDGE}`)) {
                    if(slot.bridge===null)return {code:70,stdout:'STEP:profile-pins-bridge-missing\n',stderr:''};
                    return ok(JSON.stringify([[hash(slot.main),['1','2','3']],[hash(slot.bridge),['1','4','5']]]));
                }
                assert.ok(command.endsWith(` --metadata ${MAIN}`));
                return ok(JSON.stringify([[hash(slot.main),['1','2','3'],[0o640,0,0]]]));
            }
            if(command.includes(' -p DropInPaths -- xray-bridge.service'))return ok('MainPID='+(serviceActive?'123':'0')+
                '\nId=xray-bridge.service\nLoadState=not-found\nActiveState='+(serviceActive?'active':'inactive')+
                '\nSubState=dead\nFragmentPath=\nDropInPaths=\nJob=\n');
            if(command.startsWith('if test -f '))return ok(slot[profile]??'C3_CLASSIC_PROFILE_ABSENT');
            if(command==='/usr/local/bin/xray version')return ok('Xray 26.11.9 fixture');
            if(command.startsWith('systemctl show -p LoadState --value '))return ok(command.includes('xray-bridge')?'not-found':'loaded');
            if(command==='systemctl show -p ExecStart --value xray.service')return ok(`{ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${MAIN} ; }`);
            if(command.includes('/usr/local/bin/xray run -test -config ')){
                staged[profile]=options.stdin;writes.push('stage:'+profile);return ok();
            }
            if(command.includes('mv -fT ')){
                assert.equal(typeof staged[profile],'string');
                slot[profile]=staged[profile];writes.push('publish:'+profile);return ok();
            }
            if(command==='systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service'){
                writes.push('main:restart');return ok();
            }
            if(command.startsWith('rm -f -- '))return ok();
            assert.fail('unmodeled stock command');
        };
        exec.verifyConnection=()=>owner;
        return exec;
    });
    const query=value=>({select(){return this;},read(){return this;},readConcern(){return this;},lean:async()=>structuredClone(value)});
    const env={C3_REBUILD_ENABLED:'true',C3_REBUILD_RELAY_RESERVE:'1',PANEL_DOMAIN:'panel.fixture.invalid'};
    const service=createRebuildService({env,Node:{find:()=>query([card]),findOne:()=>query(card)},
        Link:{find:()=>query([]),db:{transaction:fn=>fn({})}},State:{find:()=>query(stored?[stored]:[]),findOne:()=>query(stored)},
        assertNoRelayAccountIntent:async()=>{},sync:{_getUsersForNode:async()=>[]},cache:{invalidateAllSubscriptions:async()=>{}},
        locks:{async run(fn){assert(!owner);owner=true;try{return await fn(async()=>owner);}finally{owner=false;}}}});
    const app=await mount(t,service,persistence().operations,{},env);
    const preview=()=>app.send(base+'/rebuild/preview',{method:'POST',body:{nodeId:relay}}).result;
    stored={node:relay,status:'not_installed',desiredState:'not_installed'};
    assert.equal((await preview()).body.error.code,'REBUILD_NODE_SELECTION_DISABLED');
    stored=null;
    serviceActive=true;
    assert.equal((await preview()).body.error.code,'REBUILD_NODE_SELECTION_DISABLED');
    serviceActive=false;
    const seen=await preview();
    assert.equal(seen.status,200,JSON.stringify(seen.body));
    assert.deepEqual(seen.body.nodes[0].profiles.map(row=>[row.profile,row.change]),[['main','replace'],['bridge','create']]);
    assert.deepEqual(writes,[]);
    const applied=await app.send(deploy,{method:'POST',id:randomUUID(),body:{nodeId:relay,expectedPreview:seen.body.previewId}}).result;
    assert.equal(applied.status,200,JSON.stringify(applied.body));
    assert.equal(applied.body.status,'succeeded');
    assert.deepEqual(writes,['stage:main','stage:bridge','publish:bridge','publish:main','main:restart']);
    assert.ok(pinReads>=9);
    assert.deepEqual(JSON.parse(slot.main).inbounds,JSON.parse(setup).inbounds);
    assert.deepEqual(JSON.parse(slot.bridge).inbounds,[]);
});

test('mounted Preview and Apply keep the same business effects with and without the observer', async t => {
    const runs = [];
    for (const journal of [false, true]) {
        const f = ordinary(), store = persistence(), previewId = randomUUID(), applyId = randomUUID();
        const app = await mount(t, f.service, store.operations);
        const preview = await app.send(base + '/rebuild/preview', { method: 'POST', id: previewId, journal,
            body: { linkId } }).result;
        assert.equal(preview.status, 200);
        const read = await app.poll(previewId);
        assert.equal(read.status, journal ? 200 : 404);
        if (journal) {
            assert.equal(read.body.kind, 'preview');
            assert.equal(read.body.work.percent, 100);
            assert.equal((await app.poll(previewId, 'actor')).status, 404);
        }
        const apply = await post(app, applyId, { journal, body: { linkId, expectedPreview: preview.body.previewId } }).result;
        assert.equal(apply.status, 200);
        assert.equal(apply.body.operationId, applyId);
        assert.equal((await app.status(applyId)).body.status, 'succeeded');
        const { operationId, previewId: _confirmation, ...receipt } = apply.body;
        const beforeRemoval = f.calls.length;
        const finish = f.d.finish;
        f.d.finish = async input => {
            f.calls.push(['settle-removal', input.removed.map(row => String(row._id))]);
            return finish(input);
        };
        f.d.activateRemoval = async ({ publishPeers, finish }) => {
            f.calls.push(['activate-removal']);
            await publishPeers();
            await finish();
            return { status: 'applied' };
        };
        const removalPreview = await app.send(base + '/rebuild/preview', { method: 'POST', id: randomUUID(), journal,
            body: { linkId, remove: true } }).result;
        assert.equal(removalPreview.status, 200);
        assert.equal(removalPreview.body.allowed, true);
        assert.equal(f.calls.length, beforeRemoval);
        const deleteId = journal ? randomUUID() : undefined;
        const removal = await app.send(base + `/links/${linkId}`, { method: 'DELETE', id: deleteId, journal,
            body: { expectedPreview: removalPreview.body.previewId } }).result;
        assert.equal(removal.status, 200, JSON.stringify(removal.body));
        assert.equal(removal.body.deleted, linkId);
        assert.deepEqual(f.calls.filter(([name]) => name === 'settle-removal'), [['settle-removal', [linkId]]]);
        if (journal) assert.equal((await app.poll(deleteId)).body.work.percent, 100);
        const { operationId: _deleteId, previewId: _deleteConfirmation, kind: _deleteKind,
            deleteOutcome: _deleteOutcome, ...removalReceipt } = removal.body;
        runs.push({ receipt, removalReceipt, calls: f.calls });
        assert.equal(store.commands.length, journal ? 4 : 0);
    }
    assert.deepEqual(runs[0], runs[1]);
});

test('mounted lost reply: real runGraph continues, poll sees distinct node phases, duplicate never reenters', async t => {
    const f = ordinary(), store = persistence(), id = randomUUID();
    const app = await mount(t, f.service, store.operations);
    const body = { linkId, expectedPreview: (await f.service.execute({ linkId, preview: true })).previewId };
    const gate = deferred(), started = deferred();
    f.hooks.put = async node => { if (node === portal) { started.resolve(); await gate.promise; } };
    const write = post(app, id, { body });
    const lost = assert.rejects(write.result, /fixture client dropped|socket hang up/);
    await started.promise;
    let status;
    for (let i = 0; i < 50; i++) {
        await tick();
        status = await app.poll(id);
        if (status.body.current?.step === 'publish') break;
    }
    // Unblock the writer on an assertion failure as well as on lost HTTP.
    try {
    assert.equal(status.headers['cache-control'], 'no-store');
    assert.equal(status.headers['access-control-allow-origin'], undefined);
    assert.equal(status.body.status, 'running');
    assert.equal(status.body.work.stepCount, status.body.total);
    assert.equal(status.body.work.stepNumber, status.body.completed + 1);
    assert.ok(status.body.work.totalWeight > status.body.total);
    assert.ok(status.body.work.percent > 0 && status.body.work.percent < 100);
    assert.deepEqual(status.body.current, { step: 'publish', nodeName: 'Портал 1', index: 1, count: 2 });
    assert.equal(status.body.events.some(e => e.step === 'publish' && e.result === 'succeeded'), false);
    assert.equal((await app.poll(id, 'other')).status, 404);
    assert.equal((await app.poll(id, 'actor')).status, 404);
    assert.equal((await app.poll(id, 'api')).status, 403);
    const duplicate = await app.send(base + `/links/${linkId}/deploy`, { method: 'POST', id, body }).result;
    assert.equal(duplicate.body.error.code, 'REBUILD_APPLY_ID_IN_USE');
    } finally {
    write.req.destroy(Error('fixture client dropped'));
    await lost;
    gate.resolve();
    }
    const reader = await mount(t, f.service, store.newStore());
    for (let i = 0; i < 50; i++) {
        status = await reader.poll(id);
        if (status.body.status === 'succeeded') break;
    }
    assert.equal(status.body.status, 'succeeded');
    assert.equal(status.body.completed, status.body.total);
    assert.equal(status.body.work.percent, 100);
    assert.deepEqual(Object.keys(status.body).sort(), ['completed', 'current', 'events', 'kind', 'operationId', 'percent', 'status', 'total', 'work']);
    for (const phase of ['prepare', 'publish', 'verify']) assert.deepEqual(status.body.events.filter(e =>
        e.step === phase && e.nodeName && e.result === 'succeeded').map(e => [e.nodeName, e.index, e.count]), [['Портал 1', 1, 2], ['Relay 2', 2, 2]]);
    assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'succeeded' });
    assert.equal((await reader.status(id)).status, 404);
    assert.equal((await app.poll(id, 'same', 'https://wrong.invalid')).status, 403);
    assert.deepEqual(f.calls, [['stage', portal], ['stage', relay], ['prepared'], ['keys'], ['put', portal], ['put', relay], ['finish']]);
    for (const payload of [JSON.stringify(status.body), JSON.stringify([...store.rows.values()])]) {
        for (const secret of [portal, relay, linkId, body.expectedPreview, f.fixtureUuid, 'private-config-key', 'fixture-private-'])
            assert(!payload.includes(secret));
    }
    assert.equal(store.commands.length, 1);
});

for (const selector of [{ linkId }, { nodeId: portal, nodeSelection: true }]) {
    test(`ordinary publish unknown observes the original ${selector.nodeId ? 'node' : 'link'} scope`, { timeout: 10000 }, async t => {
        const f = ordinary(), store = persistence(), id = randomUUID();
        const app = await mount(t, f.service, store.operations, {}, { C3_REBUILD_REMOVE_UNREACHABLE: '1' });
        const preview = await f.service.execute({ ...selector, preview: true });
        const body = { ...(selector.nodeId ? { nodeId: portal } : { linkId }), expectedPreview: preview.previewId };
        const entered = deferred(), failPublish = deferred();
        t.after(() => failPublish.resolve());
        f.hooks.put = async () => { entered.resolve(); await failPublish.promise; throw Error('lost publish ACK'); };

        const write = post(app, id, { body });
        const path = `${base}/rebuild/operations/${id}/resolve`;
        const resolve = (router, options) => router.send(path, { method: 'POST', body: {}, ...options }).result;
        try {
            await Promise.race([entered.promise, write.result.then(reply => assert.fail(`Apply returned before publish: ${reply.status}`))]);
            assert.equal((await resolve(app)).status, 409);
            const { body: { csrfToken } } = await app.send(base + '/rebuild/csrf-token', { session: 'other' }).result;
            const foreign = await resolve(app, { session: 'other', csrf: csrfToken });
            assert.equal(foreign.status, 409);
            assert.deepEqual(foreign.body, { error: { code: 'REBUILD_BUSY' } });
        } finally {
            failPublish.resolve();
        }
        assert.equal((await write.result).body.applyOutcome, 'unknown');
        const publicJournal = await terminal(app, id);
        assert(!JSON.stringify(publicJournal).includes(linkId));
        const originalWrites = [...f.calls], observations = [];
        const wrongResolver = name => async () => { observations.push(name); };
        const reader = await mount(t, { ...f.service,
            resolveMainCutover: wrongResolver('cutover'), resolveMembershipOperation: wrongResolver('membership'),
            async observeOrdinaryApply(evidence) {
                observations.push(evidence.selector);
                assert.deepEqual(evidence.nodes, [portal, relay]);
                return runRebuild(f.d, { ...evidence.selector, preview: true, ordinaryObservation: evidence });
            },
        }, store.newStore());
        assert.equal((await resolve(reader, { csrf: 'bad' })).status, 403);
        assert.equal((await resolve(reader, { body: { linkId } })).status, 400);
        const inconclusive = { ...resolution, operationId: id, status: 'unknown', applyOutcome: 'unknown', reason: 'ordinary-unconfirmed' };
        assert.deepEqual((await resolve(reader)).body, accepted(id));
        assert.deepEqual(await resolveStatus(reader, id), inconclusive);
        f.d.checkOrdinarySettlement = async () => true;
        f.hooks.read = (node, profile) => node === relay && profile === 'bridge' ? { inbounds: [], outbounds: [] } : undefined;
        assert.deepEqual((await resolve(reader)).body, accepted(id));
        assert.deepEqual(await resolveStatus(reader, id), inconclusive);
        const originalBuild = f.d.build;
        const replacement = { inbounds: [], outbounds: [{ tag: 'replaced-draft' }] };
        f.d.build = async ids => ({ candidates: (await originalBuild(ids)).candidates.map(row => ({ ...row, config: replacement })) });
        f.hooks.read = () => replacement;
        assert.deepEqual((await resolve(reader)).body, accepted(id));
        assert.deepEqual(await resolveStatus(reader, id), inconclusive);
        f.d.build = originalBuild;
        f.hooks.read = undefined;
        assert.deepEqual((await resolve(reader)).body, accepted(id));
        assert.deepEqual(await resolveStatus(reader, id), { ...resolution, operationId: id,
            status: 'succeeded', applyOutcome: 'applied' });
        const expected = selector.nodeId ? { nodeId: portal, nodeSelection: true } : { linkId };
        assert.deepEqual(observations, [expected, expected, expected, expected]);
        assert.deepEqual(f.calls, originalWrites);
        assert.equal((await post(app, id, { body }).result).body.error.code, 'REBUILD_APPLY_ID_IN_USE');
    });
}

test('opt-in only after the existing auth/CSRF and Apply admission: legacy ID lookup unchanged', async t => {
    const store = persistence(), calls = [];
    const app = await mount(t, { execute: async input => {
        calls.push(input); return { allowed: true, previewId: input.expectedPreview };
    } }, store.operations);
    for (const [options, status] of [[{ csrf: 'bad' }, 403], [{ session: 'anonymous' }, 401], [{ session: 'api' }, 400]]) {
        const id = randomUUID();
        assert.equal((await post(app, id, options).result).status, status);
        assert.equal((await app.poll(id)).status, 404);
    }
    const legacy = randomUUID();
    const receipt = await post(app, legacy, { journal: false }).result;
    assert.equal(receipt.body.operationId, legacy);
    assert.deepEqual((await app.status(legacy)).body, { operationId: legacy, status: 'succeeded' });
    assert.equal((await app.poll(legacy)).status, 404);
    assert.equal(store.commands.length, 0);
    assert.equal(calls.length, 1);
    assert.equal(Object.hasOwn(calls[0], 'progress'), false);

    for (const [method, path, fields, kind] of [
        ['POST', base + '/chain/deploy', { linkId }, 'apply'],
        ['POST', base + `/links/${linkId}/deploy`, {}, 'apply'],
        ['POST', deploy, { nodeId: portal, acceptClientChanges: opaque }, 'apply'],
        ['DELETE', base + `/links/${linkId}`, {}, 'delete'],
    ]) {
        const expectedPreview = opaque.repeat(2), id = randomUUID();
        const write = await app.send(path, { method, id, body: { ...fields, expectedPreview } }).result;
        assert.equal(write.status, 200);
        assert.equal(write.body.previewId, expectedPreview);
        if (kind === 'delete') {
            assert.equal(write.body.deleted, linkId);
            assert.equal((await app.status(id)).status, 404);
        } else assert.equal(write.body.operationId, id);
        assert.equal((await terminal(app, id)).kind, kind);
    }
    assert.equal(calls[3].nodeId, portal);
    assert.equal(calls[3].acceptClientChanges, opaque);
    assert.equal(calls[4].remove, true);
    assert.equal(calls[4].linkId, linkId);
});

test('delete runs the graph; a failed readback is red/unknown and never an existing Apply receipt', async t => {
    const f = ordinary(), store = persistence(), id = randomUUID();
    const app = await mount(t, f.service, store.operations);
    const path = base + `/links/${linkId}`;
    const preview = await app.send(base + '/rebuild/preview', { method: 'POST', body: { linkId, remove: true } }).result;
    assert.deepEqual([preview.status, preview.body.allowed, preview.body.removal], [200, true, true]);
    assert.match(preview.body.previewId, /^[a-f0-9]{128}$/);
    const deleteLink = router => router.send(path, { method: 'DELETE', id, body: { expectedPreview: preview.body.previewId } }).result;

    let activations = 0;
    f.d.activateRemoval = async ({ publishPeers, finish }) => {
        activations++;
        await publishPeers();
        await finish();
        return { status: 'applied' };
    };
    f.d.nodeName = () => f.fixtureUuid;
    const read = f.d.read, readbacks = [];
    f.d.read = async (nodeId, profile, before, expected) => {
        const observed = await read(nodeId, profile, before);
        if (before) return observed;
        readbacks.push([nodeId, profile]);
        assert.deepEqual(observed, expected);
        return { ...observed, log: { loglevel: 'warning' } };
    };
    const reply = await deleteLink(app);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_READBACK_MISMATCH');
    assert.deepEqual([reply.body.operationId, reply.body.kind, reply.body.deleteOutcome], [id, 'delete', 'unknown']);
    assert.equal(reply.body.applyOutcome, undefined);
    assert.equal(reply.body.deleted, undefined);
    const p = await terminal(app, id);
    assert.equal(p.kind, 'delete');
    assert.equal(p.status, 'unknown');
    assert.equal(p.error, 'readback-mismatch');
    assert.deepEqual(p.current, { step: 'verify', nodeName: null, index: 1, count: 2 });
    assert(p.percent < 100);
    assert(!JSON.stringify([p, ...store.rows.values()]).includes(f.fixtureUuid));
    assert.equal((await app.status(id)).status, 404);
    assert.equal(+store.rows.get(id).expiresAt - +store.rows.get(id).finishedAt, ttlMs);

    const reader = await mount(t, f.service, store.newStore());
    assert.deepEqual((await reader.poll(id)).body, p);
    for (const router of [app, reader]) {
        assert.equal((await router.send(pathFor(id) + '/delete').result).status, 404);
        const duplicate = await deleteLink(router);
        assert.deepEqual([duplicate.status, duplicate.body.error.code], [409, 'REBUILD_APPLY_ID_IN_USE']);
    }
    assert.equal(activations, 1);
    assert.deepEqual(readbacks, [[portal, 'main']]);
    assert.deepEqual(f.calls, [['stage', portal], ['stage', relay], ['prepared'], ['put', portal], ['put', relay]]);
    assert.deepEqual((await reader.poll(id)).body, p);
});

test('journal insert and terminal ACK faults cannot change the acknowledged business reply', async t => {
    const store = persistence(), f = ordinary();
    const app = await mount(t, f.service, store.operations);
    const expectedPreview = (await f.service.execute({ linkId, preview: true })).previewId;
    const body = { linkId, expectedPreview };
    for (const mode of ['lostInsert', 'lostTerminal']) {
        const id = randomUUID();
        store.faults.lostInsert = mode === 'lostInsert';
        store.faults.afterUpdate = state => { if (state.status !== 'running') throw Error('fixture-private journal ACK'); };
        const result = await post(app, id, { body }).result;
        assert.equal(result.status, 200);
        assert.equal(result.body.previewId, expectedPreview);
        assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'succeeded' });
        assert.equal((await app.poll(id)).body.status, mode === 'lostInsert' ? 'running' : 'succeeded');
    }
    assert.equal(f.calls.filter(([action]) => action === 'finish').length, 2);
});

test('retention caps mixed inactive history at 50 with stable ties and leaves active/foreign rows alone', async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const { operations, rows, now, advance } = persistence();
    const binding = 'f'.repeat(64), abandoned = 'abandoned', active = 'active', foreign = 'foreign';
    rows.set(abandoned, { _id: abandoned, binding, kind: 'apply', status: 'running', updatedAt: now() });
    await operations.track(foreign, 'e'.repeat(64), 'apply').finish('succeeded');
    const progress = operations.track(active, binding, 'apply');
    t.after(() => progress.finish('unknown'));
    await tick();
    advance(staleMs);
    t.mock.timers.tick(staleMs);
    await tick();
    assert.equal((await operations.get(active, binding)).status, 'running');
    assert.equal((await operations.get(abandoned, binding)).status, 'unknown');
    for (let i = 0; i < 49; i++) {
        await operations.track(`r${String(i).padStart(2, '0')}`, binding, 'apply').finish(i % 2 ? 'succeeded' : 'unknown');
    }
    assert.equal(rows.has(abandoned), true);
    await operations.track('r49', binding, 'apply').finish('refused');
    assert.equal(await operations.get(abandoned, binding), null);
    await operations.track('r50', binding, 'delete').finish('unknown');
    assert.equal(await operations.get('r00', binding), null);
    assert.equal((await operations.get('r01', binding)).status, 'succeeded');
    assert.equal((await operations.get('r02', binding)).status, 'unknown');
    assert.equal((await operations.get('r49', binding)).status, 'failed');
    assert.equal((await operations.get(active, binding)).status, 'running');
    assert.equal(rows.size, 52); // 50 inactive, one active, one foreign
    assert.equal(rows.has(foreign), true);
});

test('a heartbeat between the cutoff read and deletion protects the running row', async () => {
    const { operations, rows, faults, now, advance } = persistence();
    const binding = 'f'.repeat(64), resumed = 'resumed';
    rows.set(resumed, { _id: resumed, binding, kind: 'apply', status: 'running', updatedAt: now() });
    advance(staleMs);
    for (let i = 0; i < 49; i++) await operations.track(`r${i}`, binding, 'apply').finish('unknown');
    let raced = false;
    // It stays older than the count cutoff but is no longer stale.
    faults.beforePrune = () => { raced = true; rows.get(resumed).updatedAt = new Date(+now() - 1); };
    await operations.track('last', binding, 'apply').finish('succeeded');
    assert.equal(raced, true);
    assert.equal((await operations.get(resumed, binding)).status, 'running');
});

test('unknown and orphan expire at 30 days even before Mongo TTL; original GETs never write or grant retry', async t => {
    const store = persistence(), unknown = randomUUID(), legacy = randomUUID(), orphan = randomUUID();
    const foreign = randomUUID();
    let calls = 0;
    const service = { execute: async () => { calls++; throw Error('modeled unknown'); } };
    const app = await mount(t, service, store.operations);
    assert.equal((await post(app, unknown).result).status, 409);
    assert.equal((await terminal(app, unknown)).status, 'unknown');
    const row = store.rows.get(unknown);
    assert.equal(+row.expiresAt - +row.updatedAt, ttlMs);
    store.rows.set(legacy, { _id: legacy, kind: 'apply', status: 'unknown', binding: row.binding, updatedAt: store.now() });
    store.rows.set(foreign, { ...store.rows.get(legacy), _id: foreign, binding: 'e'.repeat(64) });
    // Lost initial ACK leaves a real inserted running row without a live observer.
    store.faults.lostInsert = true;
    await store.operations.track(orphan, row.binding, 'delete').finish('unknown');
    assert.equal(+store.rows.get(orphan).expiresAt - +store.rows.get(orphan).updatedAt, ttlMs);
    store.advance(ttlMs - 1);
    const reader = await mount(t, service, store.newStore());
    const writes = [store.commands.length, store.writes.length, store.maintenance.length];
    for (const id of [unknown, legacy, orphan]) {
        const observed = await reader.poll(id);
        assert.equal(observed.status, 200);
        assert.equal(observed.body.status, 'unknown');
        assert.equal(Object.hasOwn(observed.body, 'retryAllowed'), false);
        assert.equal((await reader.status(id)).status, 404);
    }
    store.advance(1);
    for (const id of [unknown, legacy, orphan, randomUUID()]) {
        assert.equal((await reader.poll(id)).status, 404);
        assert.equal((await reader.status(id)).status, 404);
    }
    assert.deepEqual([store.commands.length, store.writes.length, store.maintenance.length], writes);
    assert.deepEqual((await app.status(unknown)).body, { operationId: unknown, status: 'unknown' });
    assert.equal((await post(app, unknown).result).body.error.code, 'REBUILD_APPLY_ID_IN_USE');
    assert.equal(calls, 1);
    assert.equal(store.rows.has(orphan), true); // no TTL monitor in the fixture
    assert.equal(Object.hasOwn(store.rows.get(legacy), 'expiresAt'), false);
    store.faults.lostInsert = false;
    await store.newStore().track(randomUUID(), row.binding, 'apply').finish('succeeded');
    for (const id of [legacy, foreign]) assert.equal(+store.rows.get(id).expiresAt, +store.now());
});

test('native Mongo journal survives a fresh reader and enforces inactive retention', { skip: !process.env.C3_MONGOD }, async t => {
    const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const model = require('../../models/rebuildOperationModel');
    await model.init();
    const collection = mongo.connection.db.collection(model.collection.name);
    const binding = 'd'.repeat(64), uncertain = randomUUID();
    let ms = Date.now();
    const legacy = { _id: randomUUID(), binding: 'e'.repeat(64), kind: 'apply', status: 'running',
        revision: 0, updatedAt: new Date(ms - staleMs) };
    await collection.insertOne(legacy);
    const writer = createRebuildOperationStore({ now: () => new Date(ms) });
    await writer.track(uncertain, binding, 'delete').finish('unknown');
    const settled = [];
    for (let i = 0; i < 49; i++) {
        settled.push(randomUUID()); ms++;
        await writer.track(settled.at(-1), binding, 'apply').finish('succeeded');
    }
    const reader = createRebuildOperationStore();
    assert.equal((await reader.get(settled.at(-1), binding)).percent, 100);
    assert.equal((await reader.get(uncertain, binding)).status, 'unknown');
    ms++;
    await writer.track(randomUUID(), binding, 'apply').finish('unknown');
    assert.equal(await reader.get(uncertain, binding), null);
    assert.equal((await reader.get(settled[0], binding)).status, 'succeeded');
    assert.equal(await collection.countDocuments({ binding }), 50);
    assert.deepEqual(await collection.findOne({ _id: legacy._id }), { ...legacy, expiresAt: new Date(+legacy.updatedAt + ttlMs) });
    assert.equal((await collection.indexes()).find(index => index.key.expiresAt === 1)?.expireAfterSeconds, 0);
    assert(mongo.commands.some(c => c.name === 'insert' && c.collection === model.collection.name && c.writeConcern?.w === 'majority'));

    const setupId = randomUUID(), setupBinding = 'c'.repeat(64);
    const setup = writer.track(setupId, setupBinding, 'node-setup', { nodeId: portal });
    setup.log('ssh-opening');
    setup.log('agent-transfer', 32 * 1024 * 1024);
    setup.log('private stdout');
    await setup.finish('unknown');
    const savedSetup = await collection.findOne({ _id: setupId }, { readConcern: { level: 'majority' } });
    assert.equal(model.hydrate(savedSetup).validateSync(), undefined);
    assert.deepEqual(savedSetup.setupLog, [
        { at: new Date(ms).toISOString(), code: 'ssh-opening' },
        { at: new Date(ms).toISOString(), code: 'agent-transfer', fileBytes: 32 * 1024 * 1024 },
    ]);
    const freshSetup = await reader.get(setupId, setupBinding, { setupNodeId: portal });
    assert.equal(freshSetup.status, 'unknown');
    assert.deepEqual(freshSetup.setupLog, savedSetup.setupLog);
    assert.equal(Object.hasOwn(await reader.get(setupId, setupBinding), 'setupLog'), false);
    assert.equal(await reader.get(setupId, setupBinding, { setupNodeId: relay }), null);
    assert.equal(await reader.get(setupId, binding, { setupNodeId: portal }), null);

    const openId = randomUUID(), openBinding = 'f'.repeat(64);
    const transitRefusal = { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN',
        detail: { code: 'SCOPE:ACQUIRE', nodeId: 'a'.repeat(24), reason: 'OPEN' } };
    const opening = writer.track(openId, openBinding, 'apply');
    opening.start('prepare');
    const reserveActivationFailure = { stage: 'profile-replace', code: 'REBUILD_FAMILY_PROFILE_OUTCOME_UNKNOWN',
        role: 'portal', profile: 'main', detail: 'STEP:hot-inbounds' };
    opening.reserveActivationFailure({ ...reserveActivationFailure, message: 'private exception message',
        stack: 'private stack', controllerDiff: ['private field'] });
    opening.reserveActivationFailure({ stage: 'controller-inspect-after', code: 'REBUILD_PREVIEW_CHANGED', detail: 'private substage' });
    await opening.finish('unknown', transitRefusal);
    const persisted = await collection.findOne({ _id: openId }, { readConcern: { level: 'majority' } });
    assert.equal(model.hydrate(persisted).validateSync(), undefined);
    assert.deepEqual([persisted.status, persisted.error, persisted.transitRefusal], ['unknown', 'unconfirmed', transitRefusal]);
    assert.deepEqual(persisted.reserveActivationFailure, reserveActivationFailure);
    const projectedOpening = await createRebuildOperationStore().get(openId, openBinding);
    assert.deepEqual(projectedOpening.transitRefusal, transitRefusal);
    assert.equal(Object.hasOwn(projectedOpening, 'reserveActivationFailure'), false);

    const inspectId = randomUUID();
    const inspect = writer.track(inspectId, openBinding, 'apply');
    inspect.start('prepare');
    const inspectFailure = { stage: 'profile-inspect-runtime', code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED',
        role: 'portal', profile: 'main', detail: 'STEP:unit' };
    inspect.reserveActivationFailure({ ...inspectFailure, stdout: 'private stdout' });
    await inspect.finish('unknown');
    const inspected = await collection.findOne({ _id: inspectId }, { readConcern: { level: 'majority' } });
    assert.deepEqual(inspected.reserveActivationFailure, inspectFailure);
    assert.equal(Object.hasOwn(await createRebuildOperationStore().get(inspectId, openBinding), 'reserveActivationFailure'), false);

    for (const [detail, expectedDetail] of [['STEP:preimage', 'STEP:preimage'], ['STEP:preimage\nprivate stdout', undefined]]) {
        const refusalId = randomUUID();
        const refusal = writer.track(refusalId, openBinding, 'apply');
        const failure = { stage: 'profile-replace', code: 'REBUILD_FAMILY_PROFILE_REFUSED', role: 'portal', profile: 'main' };
        refusal.start('snapshot');
        refusal.reserveActivationFailure({ ...failure, detail });
        await refusal.finish('unknown');
        const refused = await collection.findOne({ _id: refusalId }, { readConcern: { level: 'majority' } });
        assert.deepEqual(refused.reserveActivationFailure, expectedDetail ? { ...failure, detail: expectedDetail } : failure);
        assert.equal(Object.hasOwn(await createRebuildOperationStore().get(refusalId, openBinding), 'reserveActivationFailure'), false);
    }

    const { measure } = require('../../services/rebuildOperationTiming');
    let monotonic = 0;
    const timedStore = createRebuildOperationStore({ monotonicNow: () => monotonic });
    const timedId = randomUUID();
    const submitter = await mount(t, { execute: () => measure('route-proof', portal, async () => {
        monotonic += 37;
        return { allowed: true };
    }) }, timedStore);
    assert.equal((await submitter.send(base + '/rebuild/preview', { method: 'POST', id: timedId, body: { linkId } }).result).status, 200);
    const freshApp = await mount(t, {}, createRebuildOperationStore());
    const timedRow = await terminal(freshApp, timedId);
    const rawTimed = await collection.findOne({ _id: timedId }, { readConcern: { level: 'majority' } });
    assert.equal(model.hydrate(rawTimed).validateSync(), undefined);
    assert.deepEqual(timedRow.events.filter(e => e.type).map(({ at, ...e }) => e), [
        { type: 'timing', metric: 'route-proof', nodeId: portal, durationMs: 37, failed: false },
        { type: 'timing-summary', metric: 'route-proof', nodeId: portal, durationMs: 37, count: 1, errors: 0 },
        { type: 'operation-timing', durationMs: 37 },
    ]);
});
