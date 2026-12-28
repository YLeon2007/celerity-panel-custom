'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { randomUUID, webcrypto } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setImmediate: tick } = require('node:timers/promises');
const test = require('node:test');
const { runInNewContext } = require('node:vm');
const { t: translate } = require('../../middleware/i18n');
const { runRebuild } = require('../../services/rebuildCoordinator');
const { assertExtraInboundExitsUnused } = require('../../services/rebuildExit');
const { planRemoval, removalError } = require('../../services/rebuildRemovalPlan');
const { base, mount, pathFor, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');

const [linkId, portal, relay] = ['a', '1', '2'].map(ch => ch.repeat(24));
const linkPath = `${base}/links/${linkId}`, previewPath = `${base}/rebuild/preview`;
const lookupPath = id => `${pathFor(id)}/delete`;
const topologyPath = `${base}/topology`;
const edgeId = 'link-' + linkId;
const changed = 'REBUILD_LINK_CHANGED', stale = 'REBUILD_PREVIEW_CHANGED';
const origin = 'http://fixture.invalid';
const signed = 'a'.repeat(128), consent = 'b'.repeat(64);
const consentBody = { expectedPreview: signed, acceptClientChanges: consent };

test('ordinary DELETE wire: exact JSON consent reaches only the explicit removal writer', async t => {
    const inputs = [];
    const app = await mount(t, { async execute({ progress, ...input }) {
        inputs.push(input);
        return { allowed: true, previewId: input.expectedPreview };
    } }, persistence().operations);
    const remove = (body, options) => app.send(linkPath, { method: 'DELETE', id: randomUUID(), body, ...options }).result;
    for (const body of [
        { ...consentBody, expectedPreview: signed.slice(64) }, { ...consentBody, expectedPreview: `${signed}\n` },
        { ...consentBody, acceptClientChanges: consent.toUpperCase() }, { ...consentBody, acceptClientChanges: null },
        { ...consentBody, nodeId: portal }, { ...consentBody, linkId: relay }, { ...consentBody, domainLinkId: relay },
        { ...consentBody, linkId: null }, { ...consentBody, remove: true }, { ...consentBody, unknown: true },
        new URLSearchParams(consentBody),
    ]) {
        const reply = await remove(body);
        assert.equal(reply.status, 400, JSON.stringify(body));
        assert.equal(reply.body.deleteOutcome, 'not-dispatched');
    }
    assert.equal((await remove(consentBody, { csrf: 'invalid' })).status, 403);
    assert.equal((await remove(consentBody, { session: 'anonymous' })).status, 401);
    assert.equal((await remove(consentBody, { session: 'api-read' })).status, 403);
    assert.equal((await remove(consentBody, { session: 'api' })).status, 400);
    assert.equal((await remove(consentBody, { id: undefined })).status, 400);
    for (const [path, body] of [[previewPath, { linkId, ...consentBody }],
        [previewPath, { linkId, remove: true, ...consentBody }],
        [previewPath, { linkId, domainLinkId: relay, remove: true }],
        [previewPath, new URLSearchParams({ linkId, remove: 'true' })],
        [`${base}/rebuild/links/${linkId}/remove-unreachable/preview`, { acceptClientChanges: consent }],
        [`${base}/rebuild/links/${linkId}/remove-unreachable/confirm`, { token: consent, acceptClientChanges: consent }]]) {
        assert.equal((await app.send(path, { method: 'POST', body }).result).status, 400);
    }
    assert.deepEqual(inputs, []);
    const id = randomUUID();
    const receipt = await remove({ ...consentBody, linkId, expectedTopologyRevision: 7 }, { id });
    assert.equal(receipt.status, 200);
    assert.equal(receipt.body.operationId, id);
    assert.equal(receipt.body.deleted, linkId);
    assert.deepEqual(inputs, [{ linkId, preview: false, remove: true, ...consentBody }]);
    const legacy = await remove({ expectedPreview: signed, expectedTopologyRevision: null });
    assert.equal(legacy.status, 200);
    assert.deepEqual(inputs[1], { linkId, preview: false, remove: true, expectedPreview: signed });
    assert.equal((await remove({ expectedTopologyRevision: 7 })).status, 428);
});

test('ordinary DELETE wire: removal Preview preserves safe public report fields', async t => {
    const safe = { nodeId: portal, nodeName: 'Portal fixture', tag: 'fixture-extra', label: '🚀 Резервный вход' };
    const report = { allowed: false, nodes: [], previewId: signed, removalFallbacks: [safe] };
    const app = await mount(t, { async execute(input) {
        assert.deepEqual(input, { linkId, remove: true, preview: true, expectedPreview: undefined });
        return { ...report, removalFallbacks: [{ ...safe, password: 'fixture-private-value' }] };
    } }, persistence().operations);
    const reply = await app.send(previewPath, { method: 'POST', body: { linkId, remove: true } }).result;
    assert.deepEqual([reply.status, reply.body], [200, { ...report, removal: true }]);
});

test('ordinary DELETE wire: blocked reports and branded errors expose only bounded removal details', async t => {
    const code = 'REBUILD_EXIT_IN_USE';
    const hidden = 'fixture-private-value';
    const safe = { code, nodeId: relay, nodeName: 'Relay fixture' };
    let mode = 'report';
    const app = await mount(t, { async execute() {
        if (mode === 'report') return { allowed: false, removal: true, nodes: [], removalRefusal: { ...safe, raw: hidden } };
        if (mode === 'wrong code') return { allowed: true, removal: true, nodes: [], previewId: signed,
            clientChangesConfirmable: true, acceptClientChanges: consent, removalRefusal: { ...safe, code: 'REBUILD_PRIVATE_VALUE' } };
        if (mode === 'link is not a node') return { allowed: false, removal: true, nodes: [], removalRefusal: { code, nodeId: linkId } };
        if (mode === 'branded') throw Object.assign(removalError(code, relay, safe.nodeName), { message: hidden });
        if (mode === 'unsafe name') throw removalError(code, relay, 'https://user:***@fixture.invalid');
        throw Object.assign(Error(hidden), { code, nodeId: portal, nodeName: hidden, removalRefusal: safe });
    } }, persistence().operations);
    const preview = body => app.send(previewPath, { method: 'POST', body, lang: 'en' }).result;

    const selection = { linkId, remove: true };
    assert.deepEqual((await preview(selection)).body,
        { allowed: false, nodes: [], removal: true, removalRefusal: safe });
    const blockedId = randomUUID();
    const blocked = await app.send(linkPath, { method: 'DELETE', id: blockedId, body: consentBody }).result;
    assert.deepEqual([blocked.status, blocked.body], [409, {
        error: { code, removalRefusal: safe }, operationId: blockedId, kind: 'delete', deleteOutcome: 'not-dispatched',
    }]);
    assert.deepEqual((await app.send(lookupPath(blockedId)).result).body,
        { operationId: blockedId, kind: 'delete', status: 'not-dispatched' });
    mode = 'wrong code';
    assert.deepEqual((await preview(selection)).body, { allowed: false, nodes: [], removal: true });
    mode = 'link is not a node';
    assert.deepEqual((await preview(selection)).body.removalRefusal, { code });
    mode = 'branded';
    const thrown = await preview(selection);
    assert.deepEqual([thrown.status, thrown.body], [409, { error: { code, removalRefusal: safe } }]);
    assert.deepEqual((await preview({ linkId })).body, { error: { code } });
    const id = randomUUID();
    const confirmation = await app.send(linkPath, { method: 'DELETE', id, body: consentBody }).result;
    assert.deepEqual([confirmation.status, confirmation.body], [409, {
        error: { code, removalRefusal: safe }, operationId: id, kind: 'delete', deleteOutcome: 'unknown',
    }]);
    assert.equal((await app.send(lookupPath(id)).result).status, 404);
    mode = 'unsafe name';
    assert.deepEqual((await preview(selection)).body, { error: { code, removalRefusal: { code, nodeId: relay } } });
    mode = 'unbranded';
    assert.deepEqual((await preview(selection)).body, { error: { code } });
});

test('ordinary DELETE wire: losing the HTTP reply preserves a session-bound success without redispatch', async t => {
    const store = persistence(), id = randomUUID();
    const entered = withResolversForTest(), settle = withResolversForTest();
    let executions = 0;
    const service = { async execute(input) {
        executions++;
        entered.resolve();
        await settle.promise;
        return { allowed: true, previewId: input.expectedPreview };
    } };
    const app = await mount(t, service, store.operations);
    const original = app.send(linkPath, { method: 'DELETE', id, body: consentBody });
    const originalResult = original.result.then(reply => ({ reply }), error => ({ error }));
    try {
        assert.equal(await Promise.race([entered.promise, originalResult]), undefined, 'writer did not enter');
        original.req.destroy();
        assert((await originalResult).error);
        assert.equal((await app.send(lookupPath(id)).result).status, 404);
        const duplicate = await app.send(linkPath, { method: 'DELETE', id, body: consentBody }).result;
        assert.equal(duplicate.status, 409);
        assert.equal(duplicate.body.deleteOutcome, undefined);
    } finally { settle.resolve(); }
    const replacement = await mount(t, service, store.newStore());
    let proof;
    for (let i = 0; i < 20 && proof?.body?.status !== 'succeeded'; i++) proof = await replacement.poll(id);
    assert.equal(proof?.body?.operationId, id);
    assert.equal(proof.body.kind, 'delete');
    assert.equal(proof.body.status, 'succeeded');
    const local = await app.send(lookupPath(id)).result;
    assert.deepEqual(local.body, { operationId: id, kind: 'delete', status: 'succeeded' });
    assert.equal((await app.send(lookupPath(id), { session: 'other' }).result).status, 404);
    assert.equal((await replacement.poll(id, 'other')).status, 404);
    assert.equal((await replacement.poll(id, 'actor')).status, 404);
    assert.equal((await replacement.poll(id, 'api')).status, 403);
    assert.equal((await replacement.poll(id, undefined, 'http://other.invalid')).status, 403);
    assert.equal((await replacement.send(linkPath, { method: 'DELETE', id, body: consentBody }).result).status, 409);
    assert.equal(executions, 1);
});

test('ordinary DELETE wire: non-applied service results stay unknown and cannot be replayed', async t => {
    const store = persistence();
    const badResults = [{ status: 'unknown' }, { status: 'not-dispatched' }, { status: 'rolled-back' }, { noChanges: true },
        { deleteOutcome: 'unknown' },
        { deleted: portal }, { previewId: 'c'.repeat(128) }, { allowed: false }, { error: 'fixture-private-value' },
        { allowed: false, removal: true, nodes: [], status: 'unknown', removalRefusal: { code: 'REBUILD_EXIT_IN_USE' } }];
    let result, executions = 0;
    const app = await mount(t, { async execute(input) {
        executions++;
        return { allowed: true, previewId: input.expectedPreview, ...result };
    } }, store.operations);
    for (result of badResults) {
        const id = randomUUID();
        const remove = () => app.send(linkPath, { method: 'DELETE', id, body: consentBody }).result;
        const reply = await remove();
        assert.equal(reply.status, 409);
        assert.equal(reply.body.deleted, undefined);
        assert.equal(reply.body.deleteOutcome, 'unknown');
        assert.equal(reply.body.operationId, id);
        assert(!JSON.stringify(reply.body).includes('fixture-private-value'));
        assert.equal((await app.send(lookupPath(id)).result).status, 404);
        assert.equal((await app.poll(id)).body.status, 'unknown');
        assert.equal((await remove()).status, 409);
        assert.equal((await app.send(linkPath, { method: 'DELETE', id, body: consentBody, journal: false }).result).status, 400);
    }
    assert.equal(executions, badResults.length);
});

async function fixture(t, { protectedDrop = false } = {}) {
    const link = { _id: linkId, portalNode: portal, bridgeNode: relay, active: true };
    const config = { inbounds: [], outbounds: [] };
    const extra = { tag: 'fixture-extra', port: 8443, protocol: 'vless', settings: { clients: [] }, streamSettings: { security: 'none' } };
    const live = new Map(protectedDrop ? [[`${portal}:main`, { ...config, inbounds: [extra] }]] : []);
    const writes = [], entered = [];
    const state = { drift: false, lateCode: null, extraExit: false, label: 'Portal fixture', typedExit: false };
    const assertExit = () => assertExtraInboundExitsUnused({ find() {
        const query = { read: () => query, readConcern: () => query, select: () => query,
            lean: async () => [{ _id: portal, name: 'Portal fixture',
                xray: { extraInbounds: [{ inboundTag: 'fixture-extra', exitLinkId: linkId }] } }] };
        return query;
    } }, [link]);
    const queryModel = rows => ({ find() {
        const query = { select: () => query, read: () => query, readConcern: () => query, maxTimeMS: () => query,
            lean: async () => rows };
        return query;
    } });
    const d = { global: fn => fn(async () => {}), withNodes: (_, fn) => fn(), links: async () => [link],
        assertExitsUnused: async (_ids, _retire, selection) => {
            assert.equal(selection?.ordinaryRemoval, true);
            if (state.typedExit) return planRemoval({ Link: queryModel([link]), removedIds: [linkId],
                Node: queryModel([{ _id: portal, name: state.label, xray: { extraInbounds: [{ exitLinkId: linkId }] } }]) });
            if (state.extraExit) await assertExit();
        },
        build: async ids => ({ candidates: ids.flatMap(nodeId => ['main', 'bridge'].map(profile => ({ nodeId, profile, config }))),
            ...(protectedDrop && { removal: { binding: ['fixture-removal'], beforeLinks: [link] } }) }),
        nodeName: () => state.label,
        read: async (nodeId, profile) => {
            const profileConfig = live.get(`${nodeId}:${profile}`) ?? config;
            return state.drift ? { ...profileConfig, log: { loglevel: 'warning' } } : profileConfig;
        },
        inspectRemovalMembership: async ({ memberships }) => {
            assert(protectedDrop);
            assert.equal(memberships[0].change.tag, extra.tag);
            return { binding: ['fixture-publication'], clientPatch: [portal, 'removed', extra.tag, extra],
                async activate({ publishPeers, finish }) {
                    writes.push('portal');
                    live.set(`${portal}:main`, config);
                    await publishPeers();
                    await finish({ mainSha256: 'f'.repeat(64) });
                    return { status: 'applied' };
                } };
        },
        stagePair: async () => { writes.push('stage'); }, prepareActivation: async () => { writes.push('prepare'); },
        activateRemoval: async ({ publishPeers, finish }) => { await publishPeers(); await finish(); },
        markDelete: () => assert.fail('exact DELETE must not write a legacy tombstone'),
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
    assert(f.writes.includes('put') && !f.writes.includes('finish'));
    assert.notEqual(result.body.deleteOutcome, 'not-dispatched');
    assert.equal((await f.lookup(id)).status, 404);
    assert.equal((await f.remove(id, { expectedPreview })).status, 409);
    assert.equal(f.entered.filter(kind => kind === 'delete').length, 1);
});

async function controller(t, f, deliver, legacy = false, { lang = 'en', progress = true, session = () => undefined } = {}) {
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
    const ejs = readFileSync(join(__dirname, '../../../views/partials/rebuild-preview.ejs'), 'utf8');
    const labels = runInNewContext(ejs.match(/^<%([\s\S]*?)%>/)[1] + '\npreviewLabels', {
        t: key => translate(key, lang), lang, locales: require(`../../locales/${lang}.json`),
        locals: { canUseRebuildLinkActions: true, canRemoveUnreachable: false },
    });
    const pending = new Map(), calls = [], acknowledgements = [];
    const window = { location: { origin }, _networkCsrfToken: 'f'.repeat(43), _networkRebuildPreviewI18n: labels,
        crypto: webcrypto, sessionStorage: { getItem: key => pending.get(key), setItem: (key, id) => pending.set(key, id),
            removeItem: key => pending.delete(key) },
        // Inject only progress rendering/polling. The actual shared lookup and dialog are below.
        ...(progress && { C3RebuildProgress: { async track(_, kind, send, classify) {
            assert.equal(kind, 'delete');
            const result = await send().then(value => ({ value }), error => ({ error }));
            const acknowledged = classify(result);
            acknowledgements.push(acknowledged);
            return { ...result, acknowledged };
        }, async restore() {} } }),
    };
    const fetch = async (url, init) => {
        const path = new URL(url).pathname;
        const headersIn = new Headers(init.headers);
        const id = headersIn.get('x-rebuild-operation-id');
        calls.push([init.method, path, id]);
        const csrf = headersIn.get('x-csrf-token') === 'f'.repeat(43) || init.method === 'GET' ? undefined : 'invalid';
        const payload = init.body && JSON.parse(init.body);
        const reply = await f.send(path, { method: init.method, id: id ?? undefined, lang, csrf, session: session(),
            journal: headersIn.get('x-rebuild-operation-journal') === '1', body: payload }).result;
        const { status, body, headers } = deliver(init.method, path, reply, payload);
        return { url, status, ok: status === 200, headers: new Headers(headers), json: async () => body };
    };
    const previous = { window: global.window, document: global.document, fetch: global.fetch };
    Object.assign(global, { window, document, fetch });
    t.after(() => Object.assign(global, previous));
    const reload = () => runInNewContext(readFileSync(join(__dirname, '../../../public/js/rebuild-preview.js'), 'utf8'),
        { window, document, URL, AbortController, AbortSignal, setTimeout, clearTimeout, fetch });
    reload();
    const loadTopology = async () => { calls.push(['GET', topologyPath, null]); };
    let actions;
    if (legacy) {
        // Legacy map in Rebuild, with Remove Unreachable disabled.
        delete labels.removeUnreachable;
        const source = readFileSync(join(__dirname, '../../../public/js/network.js'), 'utf8');
        const extract = name => source.match(new RegExp(`    async function ${name}\\([^\\n]*\\) \\{[\\s\\S]*?\\n    \\}`))[0];
        const remove = runInNewContext(extract('rebuildPreview') + '\n' + extract('deleteLinkOrdinarily') + '\nlet deletingRebuildLink = false;\n' +
            source.match(/    window\._cascadeDelete = async function \(linkId\) \{[\s\S]*?\n    \};/)[0] + '\nwindow._cascadeDelete', {
            window, previewLabels: labels, rebuild: true, csrfToken: window._networkCsrfToken,
            topologyRevision: undefined, _allLinks: [{ _id: linkId }], _allNodes: new Map(),
            deleteTombstones: new Map(), sshDrawerRefusal: null,
            i18n: {}, setActionLoading() {}, resetActionLoading() {}, showToast() {}, loadTopology, cy: null,
            createRequestHeaders: () => ({ 'Content-Type': 'application/json' }),
            fetchTopologyWrite: (path, init, csrf) => fetch(origin + path, { ...init, headers: { ...init.headers, 'x-csrf-token': csrf } }),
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
    return { actions, start, wait, dialog, get, labels, pending, calls, acknowledgements, reload, window };
}

for (const lang of ['ru', 'en']) test(`${lang}: mounted coordinator removal consent reaches the shared dialog and exact DELETE`, async t => {
    const f = await fixture(t, { protectedDrop: true });
    const previewReplies = [], terminalReads = [];
    let deleteReply, deleteBody, who;
    const ui = await controller(t, f, (method, path, reply, body) => {
        if (method === 'POST') previewReplies.push(reply.body);
        if (method === 'DELETE') {
            deleteBody = body;
            deleteReply = reply;
            if (lang === 'ru') throw Error('fixture lost the HTTP acknowledgement');
        }
        if (path.endsWith('/delete')) terminalReads.push(reply.status);
        return reply;
    }, lang === 'en', { lang, progress: false, session: () => who });

    const reviewRemoval = async () => {
        // Wrap the promise because the action settles only after the dialog closes.
        const result = ui.actions.remove(edgeId);
        await ui.wait(() => ui.dialog.open);
        assert.equal(ui.get('Apply').textContent, ui.labels.linkRemoval.review);
        const removedCopy = ui.labels.clientChanges.inboundRemoved.replace('{tag}', 'fixture-extra').replace('{port}', '8443');
        assert.ok(ui.get('Details').textContent.includes(removedCopy));
        assert.deepEqual(f.writes, []);
        ui.get('Apply').onclick({ detail: 1 });
        await ui.wait(() => ui.dialog.open);
        assert.equal(ui.get('Title').textContent, ui.labels.linkRemoval.confirmTitle);
        assert.equal(ui.get('Apply').hidden, false);
        return { result };
    };
    const first = await reviewRemoval();
    ui.dialog.close();
    await first.result;
    assert.equal(ui.calls.filter(([method]) => method === 'DELETE').length, 0);

    f.state.label = 'Fresh portal label';
    const fresh = await reviewRemoval();
    assert.notEqual(previewReplies[0].previewId, previewReplies[1].previewId);
    assert.notEqual(previewReplies[0].acceptClientChanges, previewReplies[1].acceptClientChanges);
    assert.deepEqual(previewReplies[1].previewGraph, {
        version: 1, kind: 'remove-link',
        nodes: [{ id: portal, label: f.state.label, state: 'changed' }, { id: relay, label: f.state.label, state: 'retained' }]
            .map(row => ({ ...row, role: 'standalone', flag: '', status: 'unknown' }))
            .sort((a, b) => a.id.localeCompare(b.id)),
        edges: [{ id: linkId, source: portal, target: relay, state: 'removed' }],
    });
    assert.deepEqual(previewReplies[1].clientChanges[0].inbounds,
        [{ tag: 'fixture-extra', port: 8443, changes: [{ field: 'removed' }] }]);
    ui.get('Apply').onclick({ detail: 1 });
    const key = 'c3.rebuild.pendingDelete';
    if (lang === 'ru') {
        await ui.wait(() => ui.dialog.open);
        assert.equal(ui.get('Title').textContent, ui.labels.applyUnknownTitle);
        assert.deepEqual([...ui.pending], [[key, deleteReply.body.operationId]]);
        ui.dialog.close();
        assert.equal(await fresh.result, false);
        ui.reload();
        let refreshes = 0;
        ui.window.C3RebuildPreview.onRemoveReadback(() => { refreshes++; });
        const reopened = ui.actions.remove(edgeId);
        await ui.wait(() => ui.dialog.open);
        who = 'other';
        await ui.get('Lookup').onclick();
        assert.equal(ui.get('Title').textContent, ui.labels.applyUnknownTitle);
        assert.equal(ui.pending.get(key), deleteReply.body.operationId);
        assert.equal(refreshes, 0);
        who = undefined;
        await ui.get('Lookup').onclick();
        assert.equal(ui.get('Title').textContent, ui.labels.deleteConfirmed);
        assert.deepEqual(terminalReads, [404, 200]);
        await ui.wait(() => refreshes === 1);
        ui.dialog.close();
        assert.equal(await reopened, false);
    } else await fresh.result;
    assert.equal(ui.pending.has(key), false);
    assert.equal(deleteReply.status, 200);
    assert.equal(deleteReply.body.deleteOutcome, 'applied');
    const { previewId: expectedPreview, acceptClientChanges } = previewReplies[1];
    assert.deepEqual(deleteBody, { expectedPreview, acceptClientChanges });
    assert.deepEqual(f.writes, ['portal', 'stage', 'prepare', 'put', 'finish']);
    assert.deepEqual(f.entered, ['preview', 'preview', 'delete']);
});

for (const lang of ['ru', 'en']) test(`${lang}: mounted planner refusal displays localized text before and after confirmation`, async t => {
    const f = await fixture(t);
    f.state.typedExit = true;
    f.state.label = lang === 'ru' ? 'Портал' : 'https://fixture.invalid';
    let rejection;
    const ui = await controller(t, f, (method, _path, reply) => {
        if (reply.status === 200) return reply;
        assert.deepEqual([reply.status, reply.body.error], [409, { code: 'REBUILD_EXIT_IN_USE', removalRefusal: {
            code: 'REBUILD_EXIT_IN_USE', nodeId: portal, ...(lang === 'ru' && { nodeName: 'Портал' }),
        } }]);
        if (method === 'DELETE') rejection = reply.body;
        return reply;
    }, false, { lang });
    const result = ui.actions.remove(edgeId);
    await ui.wait(() => ui.dialog.open);
    assert.equal(ui.get('Title').textContent, ui.labels.refused);
    assert.equal(ui.get('Warning').textContent, ui.labels.linkRemoval.blockedNode
        .replace('{node}', lang === 'ru' ? 'Портал' : `#${portal}`).replace('{reason}', ui.labels.linkRemoval.reasons.REBUILD_EXIT_IN_USE));
    assert.equal(ui.get('Apply').hidden, true);
    ui.dialog.close();
    assert.equal(await result, false);
    assert.deepEqual(f.entered, ['preview']);
    f.state.typedExit = false;
    const { result: blocked } = await ui.start(() => { f.state.typedExit = true; });
    assert.equal(ui.get('Title').textContent, ui.labels.refused);
    assert.equal(ui.get('Apply').hidden, true);
    assert.equal(rejection.deleteOutcome, 'not-dispatched');
    assert.equal(rejection.operationId, ui.calls.find(([method]) => method === 'DELETE')[2]);
    assert.deepEqual(ui.acknowledgements, ['failed']);
    ui.dialog.close();
    assert.equal(await blocked, false);
    assert.deepEqual(f.entered, ['preview', 'preview', 'delete']);
    assert.deepEqual(f.writes, []);
});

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
