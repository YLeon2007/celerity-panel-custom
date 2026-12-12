'use strict';

const assert = require('node:assert/strict');
const { randomUUID, webcrypto } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setImmediate: tick } = require('node:timers/promises');
const test = require('node:test');
const { runInNewContext } = require('node:vm');
const { network, common } = require('../../locales/en.json');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { assertExtraInboundExitsUnused } = require('../../services/rebuildExit');
const { base, mount, pathFor, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');

const [linkId, portal, relay] = ['a', '1', '2'].map(ch => ch.repeat(24));
const linkPath = `${base}/links/${linkId}`, previewPath = `${base}/rebuild/preview`;
const lookupPath = id => `${pathFor(id)}/delete`;
const topologyPath = `${base}/topology`;
const edgeId = 'link-' + linkId;
const changed = 'REBUILD_LINK_CHANGED', stale = 'REBUILD_PREVIEW_CHANGED';
const origin = 'http://fixture.invalid';

async function fixture(t) {
    const link = { _id: linkId, portalNode: portal, bridgeNode: relay, active: true };
    const config = { inbounds: [], outbounds: [] };
    const writes = [], entered = [];
    const state = { drift: false, lateCode: null, extraExit: false };
    const assertExit = () => assertExtraInboundExitsUnused({ find() {
        const query = { read: () => query, readConcern: () => query, select: () => query,
            lean: async () => [{ _id: portal, name: 'Portal fixture',
                xray: { extraInbounds: [{ inboundTag: 'fixture-extra', exitLinkId: linkId }] } }] };
        return query;
    } }, [link]);
    const d = { global: fn => fn(async () => {}), withNodes: (_, fn) => fn(), links: async () => [link],
        assertExitsUnused: async () => { if (state.extraExit) await assertExit(); },
        build: async ids => ({ candidates: ids.flatMap(nodeId => ['main', 'bridge'].map(profile => ({ nodeId, profile, config }))) }),
        read: async () => state.drift ? { ...config, log: { loglevel: 'warning' } } : config,
        stagePair: async () => { writes.push('stage'); }, prepareActivation: async () => { writes.push('prepare'); },
        persistKeys: async () => { writes.push('keys'); }, markDelete: async () => { writes.push('mark'); },
        putPair: async () => { writes.push('put'); if (state.lateCode === 'REBUILD_EXIT_IN_USE') await assertExit();
            if (state.lateCode) throw Object.assign(Error(), { code: state.lateCode }); },
        finish: async () => { writes.push('finish'); },
    };
    const service = { execute: input => { entered.push(input.remove && !input.preview ? 'delete' : 'preview'); return runRebuild(d, input); } };
    const app = await mount(t, service, persistence().operations);
    const preview = () => app.send(previewPath, { method: 'POST', body: { linkId, remove: true } }).result;
    const remove = (id, body) => app.send(linkPath, { id, method: 'DELETE', body }).result;
    const lookup = (id, session) => app.send(lookupPath(id), { session }).result;
    return { ...app, preview, remove, lookup, link, state, writes, entered };
}

for (const [name, status, code] of [['profile drift', 409, stale], ['topology drift', 409, changed],
    ['extra-inbound exit selected', 409, 'REBUILD_EXIT_IN_USE'], ['validation', 400, 'REBUILD_INVALID_REQUEST']]) {
    test(`ordinary DELETE receipt: ${name} before dispatch is session and kind bound`, async t => {
        const f = await fixture(t), id = randomUUID();
        const preview = await f.preview();
        assert.equal(preview.status, 200);
        const expectedPreview = preview.body.previewId;
        if (name === 'profile drift') f.state.drift = true;
        if (name === 'topology drift') f.link.priority = 2;
        if (name === 'extra-inbound exit selected') f.state.extraExit = true;
        const result = await f.remove(id, { expectedPreview: name === 'validation' ? null : expectedPreview });
        assert.equal(result.status, status);
        assert.equal(result.body.error.code, code);
        if (name === 'extra-inbound exit selected') assert.deepEqual(result.body.error.extraInboundTags, ['fixture-extra']);
        assert.deepEqual(f.writes, []);
        assert.equal(f.entered.filter(kind => kind === 'delete').length, name === 'validation' ? 0 : 1);
        assert.equal(result.body.operationId, id);
        assert.equal(result.body.kind, 'delete');
        assert.equal(result.body.deleteOutcome, 'not-dispatched');
        const receipt = await f.lookup(id);
        assert.equal(receipt.status, 200);
        assert.equal(receipt.headers['cache-control'], 'no-store');
        assert.deepEqual(receipt.body, { operationId: id, kind: 'delete', status: 'not-dispatched' });
        for (const session of ['other', 'actor']) assert.equal((await f.lookup(id, session)).status, 404);
        assert.equal((await f.lookup(id, 'api')).status, 403);
        assert.equal((await f.lookup(randomUUID())).status, 404);
        assert.equal((await f.status(id)).status, 404);
        // A repeated ID with a fresh ticket cannot turn a refusal receipt into a replay.
        f.state.extraExit = false;
        const fresh = await f.preview();
        assert.equal((await f.remove(id, { expectedPreview: fresh.body.previewId })).status, 409);
        assert.deepEqual(f.writes, []);
    });
}

for (const late of [changed, 'REBUILD_EXIT_IN_USE']) test(`ordinary DELETE receipt: ${late} after publication stays unknown`, async t => {
    const f = await fixture(t), id = randomUUID();
    const { body: { previewId: expectedPreview } } = await f.preview();
    f.state.lateCode = late;
    const result = await f.remove(id, { expectedPreview });
    assert.equal(result.status, 409);
    assert.equal(result.body.error.code, late);
    assert(f.writes.includes('mark') && f.writes.includes('put'));
    assert.notEqual(result.body.deleteOutcome, 'not-dispatched');
    assert.equal((await f.lookup(id)).status, 404);
});

async function controller(t, f, deliver, legacy = false) {
    const { createActions } = await import('../../../public/js/network/src/core/actions.js');
    const elements = new Map();
    const get = (suffix = '') => {
        if (!elements.has(suffix)) elements.set(suffix, {});
        return elements.get(suffix);
    };
    const dialog = get();
    dialog.showModal = () => { assert(!dialog.open); dialog.open = true; };
    dialog.close = () => { dialog.open = false; dialog.onclose(); };
    const document = { getElementById: id => get(id.slice('rebuildPreview'.length)) };
    const labels = { ...network.rebuildPreview, cancel: common.cancel, close: common.close, ...network.rebuildProgress };
    const pending = new Map(), calls = [], acknowledgements = [];
    const window = { location: { origin }, _networkCsrfToken: 'f'.repeat(43), _networkRebuildPreviewI18n: labels,
        crypto: webcrypto, sessionStorage: { getItem: key => pending.get(key), setItem: (key, id) => pending.set(key, id),
            removeItem: key => pending.delete(key) },
        // Inject only progress rendering/polling. The actual shared lookup and dialog are below.
        C3RebuildProgress: { async track(_, kind, send, classify) {
            assert.equal(kind, 'delete');
            const result = await send().then(value => ({ value }), error => ({ error }));
            const acknowledged = classify(result);
            acknowledgements.push(acknowledged);
            return { ...result, acknowledged };
        }, async restore() {} },
    };
    const fetch = async (url, init) => {
        const path = new URL(url).pathname;
        const id = new Headers(init.headers).get('x-rebuild-operation-id');
        calls.push([init.method, path, id]);
        const reply = await f.send(path, { method: init.method, id: id ?? undefined, body: init.body && JSON.parse(init.body) }).result;
        const { status, body, headers } = deliver(init.method, path, reply);
        return { url, status, ok: status === 200, headers: new Headers(headers), json: async () => body };
    };
    const previous = { window: global.window, document: global.document, fetch: global.fetch };
    Object.assign(global, { window, document, fetch });
    t.after(() => Object.assign(global, previous));
    runInNewContext(readFileSync(join(__dirname, '../../../public/js/rebuild-preview.js'), 'utf8'),
        { window, document, URL, AbortController, AbortSignal, setTimeout, clearTimeout, fetch });
    const loadTopology = async () => { calls.push(['GET', topologyPath, null]); };
    let actions;
    if (legacy) {
        // Legacy map in Rebuild, with Remove Unreachable disabled.
        delete labels.removeUnreachable;
        const source = readFileSync(join(__dirname, '../../../public/js/network.js'), 'utf8');
        const extract = name => source.match(new RegExp(`    async function ${name}\\([^\\n]*\\) \\{[\\s\\S]*?\\n    \\}`))[0];
        const remove = runInNewContext(['rebuildPreview', 'stopOnApplyFailure', 'deleteCascadeLink'].map(extract)
            .join('\n') + '\ndeleteCascadeLink', {
            window, previewLabels: labels, rebuild: true, csrfToken: window._networkCsrfToken,
            topologyRevision: undefined, _allLinks: [{ _id: linkId }], _allNodes: new Map(),
            deleteTombstones: new Map(), sshDrawerRefusal: null,
            i18n: {}, setActionLoading() {}, resetActionLoading() {}, loadTopology,
            createRequestHeaders: () => ({ 'Content-Type': 'application/json' }),
            fetchTopologyWrite: (path, init) => fetch(origin + path, init),
            isJson: response => response.headers.get('content-type')?.startsWith('application/json'),
            RebuildApplyStopped: class extends Error {}, RebuildPreviewStopped: class extends Error {},
            RebuildFingerprintRefusal: class extends Error {}, TopologyCsrfRejection: class extends Error {},
            topologyCauseText: () => undefined,
        });
        actions = { remove: () => remove(linkId) };
    } else {
        actions = createActions({ index: { links: new Map([[edgeId, {}]]), nodes: new Map() }, refreshAfterWrite: loadTopology });
    }
    const wait = async predicate => {
        for (let i = 0; i < 200; i++) { if (predicate()) return; await tick(); }
        assert.fail('dialog or lookup did not settle');
    };
    const start = async (beforeConfirm = () => { f.state.drift = true; }) => {
        const result = actions.remove(edgeId);
        await wait(() => dialog.open);
        assert.equal(get('Apply').hidden, false);
        beforeConfirm();
        get('Apply').onclick();
        await wait(() => dialog.open);
        return { result };
    };
    return { actions, start, wait, dialog, get, labels, pending, calls, acknowledgements };
}

test('ordinary DELETE UI shows the selected input only on a bound pre-dispatch refusal', async t => {
    const f = await fixture(t);
    const ui = await controller(t, f, (_method, _path, reply) => reply);
    const { result } = await ui.start(() => { f.state.extraExit = true; });
    assert.equal(ui.get('Warning').textContent, ui.labels.extraInboundExitInUse.replace('{tags}', 'fixture-extra'));
    assert.equal(ui.get('Apply').hidden, true);
    assert.deepEqual(ui.acknowledgements, ['failed']);
    assert.equal(ui.pending.has('c3.rebuild.pendingDelete'), false);
    assert.equal(ui.calls.filter(([method]) => method === 'DELETE').length, 1);
    assert.deepEqual(f.writes, []);
    ui.dialog.close();
    assert.equal(await result, false);
});

for (const mode of ['matching', 'wrong ID', 'after publication']) test(`legacy Rebuild map DELETE: extra inbound refusal ${mode}`, async t => {
    const f = await fixture(t);
    const ui = await controller(t, f, (method, _path, reply) => {
        if (method === 'DELETE' && mode === 'wrong ID') reply.body.operationId = randomUUID();
        return reply;
    }, true);
    const { result } = await ui.start(() => {
        if (mode === 'after publication') f.state.lateCode = 'REBUILD_EXIT_IN_USE';
        else f.state.extraExit = true;
    });
    const matching = mode === 'matching';
    const deletes = ui.calls.filter(([method]) => method === 'DELETE');
    ui.dialog.close();
    await result;
    assert.equal(deletes.length, 1);
    assert.deepEqual(ui.acknowledgements, [matching ? 'failed' : undefined]);
    assert.equal(ui.get('Title').textContent, matching ? ui.labels.refused : ui.labels.applyUnknownTitle);
    assert.equal(ui.get('Warning').textContent, matching
        ? ui.labels.extraInboundExitInUse.replace('{tags}', 'fixture-extra') : ui.labels.deleteUnknownWarning);
    assert.equal(ui.pending.get('c3.rebuild.pendingDelete'), matching ? undefined : deletes[0][2]);
    assert.equal(f.writes.includes('put'), mode === 'after publication');
    if (mode !== 'after publication') assert.deepEqual(f.writes, []);
});

for (const mode of ['matching reply', 'unbound 409', 'wrong reply ID', 'lost reply']) test(`ordinary DELETE receipt: modern UI ${mode}`, async t => {
    const f = await fixture(t);
    let lookup = 'wrong kind';
    const ui = await controller(t, f, (method, path, reply) => {
        if (method === 'DELETE' && mode === 'lost reply') throw Error('fixture reply lost');
        if (method === 'DELETE' && mode === 'wrong reply ID') reply.body.operationId = randomUUID();
        if (method === 'DELETE' && mode === 'unbound 409') delete reply.body.deleteOutcome;
        if (method === 'GET' && path.endsWith('/delete')) {
            if (lookup === 'wrong kind') reply.body.kind = 'apply';
            if (lookup === 'wrong ID') reply.body.operationId = randomUUID();
            if (lookup === 'missing') return { ...reply, status: 404, body: null };
        }
        return reply;
    });
    const { result } = await ui.start();
    const pendingKey = 'c3.rebuild.pendingDelete';
    const [, , id] = ui.calls.find(([method]) => method === 'DELETE');
    let reopened;
    if (mode === 'matching reply') {
        assert.equal(ui.get('Title').textContent, ui.labels.refused);
        assert.deepEqual(ui.acknowledgements, ['failed']);
        assert.equal(ui.pending.has(pendingKey), false);
    } else {
        assert.equal(ui.get('Title').textContent, ui.labels.applyUnknownTitle);
        assert.equal(ui.get('Warning').textContent, ui.labels.deleteUnknownWarning);
        assert.equal(ui.pending.get(pendingKey), id);
        for (lookup of ['wrong kind', 'wrong ID', 'missing']) {
            await ui.get('Lookup').onclick();
            assert.equal(ui.get('Title').textContent, ui.labels.applyUnknownTitle);
            assert.equal(ui.pending.get(pendingKey), id);
        }
        ui.dialog.close();
        assert.equal(await result, false);
        reopened = ui.actions.remove(edgeId);
        await ui.wait(() => ui.dialog.open);
        assert.equal(ui.get('Apply').hidden, true);
        lookup = 'matching';
        await ui.get('Lookup').onclick();
        assert.equal(ui.get('Title').textContent, ui.labels.refused);
        assert.equal(ui.pending.has(pendingKey), false);
        assert.deepEqual(ui.calls.filter(([, path]) => path.endsWith('/delete')),
            Array.from({ length: 4 }, () => ['GET', lookupPath(id), null]));
    }
    assert.deepEqual(ui.calls.filter(([method]) => method !== 'GET'), [['POST', previewPath, null], ['DELETE', linkPath, id]]);
    assert.deepEqual(f.writes, []);
    ui.dialog.close();
    assert.equal(await (reopened ?? result), false);
});
