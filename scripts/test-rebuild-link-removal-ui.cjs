'use strict';

// Execute the original map and shared dialog scripts and the modern source
// controller. DOM and responses are in-process, with no sockets or bundles.
const assert = require('node:assert/strict');
const { createHash, webcrypto } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { t: translate } = require('../src/middleware/i18n');

const source = file => readFileSync(resolve(__dirname, '..', file), 'utf8');
const shared = source('public/js/rebuild-preview.js');
const original = source('public/js/network.js');
const partial = source('views/partials/rebuild-preview.ejs');
const linkId = 'a'.repeat(24), nodeId = 'b'.repeat(24), peerId = 'c'.repeat(24);
const sessionToken = 's'.repeat(43), privateText = 'untrusted-backend-message';
const operationIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const previewPath = '/api/cascade/rebuild/preview', deletePath = `/api/cascade/links/${linkId}`;
const previewCall = { method: 'POST', path: previewPath, body: { linkId, remove: true } };
const origin = 'https://panel.invalid';
const flush = () => new Promise(done => setImmediate(done));
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };

function deletionReport(revision = '1') {
    return {
        removal: true, allowed: false, previewId: revision.repeat(128), acceptClientChanges: revision.repeat(64),
        clientChangesConfirmable: true,
        removalFallbacks: [
            { nodeId, nodeName: 'Portal <north>', tag: 'extra-one', label: '<img src=x> $& {tag}' },
            { nodeId: peerId, nodeName: 'Peer\n\u202e Two', tag: 'extra-two', label: '' },
        ],
        clientChanges: [{ nodeId, nodeName: 'Portal <north>', inbounds: [{ tag: 'main', port: 443,
            changes: [{ field: 'port', before: 443, after: 8443 }] }] }],
        nodes: [{ nodeId, role: 'portal', profiles: [
            { profile: 'main', change: 'replace', sections: ['inbounds'], protectedChanged: true },
            { profile: 'bridge', change: 'unchanged', sections: [], protectedChanged: false },
        ] }],
    };
}

async function fixture(t, lang, path, respond, { canRemoveUnreachable = false, readReceipt } = {}) {
    // Run the actual EJS label projection in isolation from template rendering.
    const labels = vm.runInNewContext(partial.match(/^<%([\s\S]*?)%>/)[1] + '\npreviewLabels', {
        t: key => translate(key, lang), lang, locales: require(`../src/locales/${lang}.json`),
        locals: { canUseRebuildLinkActions: true, canRemoveUnreachable },
    });
    const parts = new Map();
    function get(id) {
        if (id === 'btnDelete' && path === 'classicChain') return { disabled: false, getAttribute: () => `window._cascadeDelete('${linkId}')` };
        if (id === 'nodeInfoBody' || !id.startsWith('rebuildPreview')) return null;
        if (!parts.has(id)) parts.set(id, {
            open: false, hidden: true, textContent: '',
            set innerHTML(value) { assert.fail(`dialog used HTML: ${value}`); },
            showModal() { assert.equal(this.open, false); this.open = true; },
            close() { if (this.open) { this.open = false; queueMicrotask(() => this.onclose?.()); } },
            click(detail = 1) { this.onclick?.({ detail }); },
        });
        return parts.get(id);
    }
    const document = { readyState: 'loading', getElementById: get, addEventListener() {}, querySelector: () => null,
        querySelectorAll: () => [], createElement: () => ({}) };
    const window = { _c3Rebuild: true, _networkRebuildPreviewI18n: labels, _networkCsrfToken: sessionToken,
        location: { origin }, crypto: webcrypto, showToast() {} };
    const calls = [], deadlines = [], errors = [], toasts = [], reads = [];
    window.showToast = message => toasts.push(message);
    const fetch = async (input, init = {}) => {
        const url = new URL(input, origin);
        const method = init.method || 'GET';
        if (method === 'GET') {
            reads.push(url.pathname);
            if (url.pathname.endsWith('/delete') && readReceipt) {
                return { status: 200, ok: true, url: url.href, headers: new Headers({ 'content-type': 'application/json' }),
                    json: async () => readReceipt(url.pathname) };
            }
            const data = url.pathname === '/api/cascade/links' ? { links: [], topologyRevision: 12, deployedRevision: 12 }
                : { nodes: [], edges: [] };
            return { ok: true, url: url.href, json: async () => data };
        }
        const headers = new Headers(init.headers);
        try {
            assert.equal(url.origin, origin);
            assert.equal(headers.get('x-csrf-token'), sessionToken);
            assert.equal(headers.get('content-type'), 'application/json');
            const call = { method, path: url.pathname, body: JSON.parse(init.body) };
            if (method === 'DELETE') {
                call.operationId = headers.get('X-Rebuild-Operation-Id');
                assert.equal(headers.get('X-Rebuild-Operation-Journal'), '1');
            }
            calls.push(call);
            const { status = 200, data } = await respond(call);
            return { status, ok: status === 200, url: url.href, headers: new Headers({ 'content-type': 'application/json' }),
                json: async () => structuredClone(data) };
        } catch (error) {
            if (error instanceof assert.AssertionError) errors.push(error);
            throw error;
        }
    };
    const context = vm.createContext({ window, document, location: window.location, performance, cytoscape() {}, fetch, URL, URLSearchParams, AbortController, AbortSignal,
        setTimeout: (_, ms) => deadlines.push(ms), clearTimeout() {}, console: { error() {} } });
    vm.runInContext(shared, context);
    let remove;
    if (path === 'original' || path === 'classicChain') {
        vm.runInContext(original, context);
        remove = () => window._cascadeDelete(linkId);
    } else if (path === 'modern') {
        const { createActions } = await import('../public/js/network/src/core/actions.js');
        const previous = { window: global.window, document: global.document, fetch: global.fetch };
        Object.assign(global, { window, document, fetch });
        t.after(() => Object.assign(global, previous));
        const edgeId = `link-${linkId}`;
        const store = { index: { links: new Map([[edgeId, {}]]), nodes: new Map() }, refreshAfterWrite() {} };
        const actions = createActions(store);
        remove = () => actions.remove(edgeId);
    } else {
        remove = () => window.C3RebuildPreview.removeUnreachable({ linkId, ordinaryOnly: path === 'ordinaryOnly' });
    }
    t.after(() => assert.deepEqual(errors, []));
    return { window, labels, calls, reads, deadlines, remove, toasts, dialog: get('rebuildPreview'), part: key => get(`rebuildPreview${key}`),
        loadProgress() {
            const element = { addEventListener() {}, removeAttribute() {}, replaceChildren() {}, closest: () => ({}) };
            const pane = { dataset: { words: JSON.stringify({ status: {}, error: {} }) }, lang,
                querySelector: selector => selector === '[data-setup-live-log]' ? null : element };
            document.getElementById = id => ['rebuildOperationProgress', 'rebuildOperationJournal'].includes(id) ? pane : get(id);
            vm.runInContext(source('public/js/rebuild-operation-progress.js'), context);
            return window.C3RebuildProgress;
        } };
}

const plainRemove = () => ({ allowed: true, removal: true, previewId: 'a'.repeat(128), nodes: deletionReport().nodes.map(row =>
    ({ ...row, profiles: row.profiles.map(profile => ({ ...profile, protectedChanged: false })) })) });
const simpleGraph = () => ({ version: 1, kind: 'remove-link', nodes: [nodeId, peerId].map(id => ({ id, label: id, state: 'retained' })),
    edges: [{ id: linkId, source: nodeId, target: peerId, state: 'removed' }] });
const deleteAck = call => ({ data: { kind: 'delete', operationId: call.operationId, executionMode: 'rebuild', allowed: true,
    deleted: linkId, previewId: call.body.expectedPreview, deleteOutcome: 'applied' } });

for (const invalidation of ['window closed', 'session replaced']) test(`dispatch boundary: ${invalidation} after consent sends no DELETE and polls no delete journal`, async t => {
    const ui = await fixture(t, 'en', 'ordinaryOnly', call => call.method === 'POST' ? { data: plainRemove() } : deleteAck(call));
    const stock = ui.loadProgress(), store = new Map();
    ui.window.sessionStorage = { getItem: key => store.get(key), setItem: (key, id) => store.set(key, id), removeItem: key => store.delete(key) };
    let current = true, pendingAtTrack;
    ui.window.C3RebuildProgress = { waiting: () => () => {}, track(...args) {
        pendingAtTrack = store.get('c3.rebuild.pendingDelete');
        // Insert the state change after consent and track entry, ahead of the stock send microtask.
        queueMicrotask(() => {
            if (invalidation === 'window closed') current = false;
            else ui.window._networkCsrfToken = 'x'.repeat(43);
        });
        return stock.track(...args);
    } };
    const onStepReceipt = Object.assign(() => assert.fail('No receipt can be acknowledged'), {
        current: () => current && ui.window._networkCsrfToken === sessionToken,
        matchesGraph: () => true,
    });
    const operation = ui.window.C3RebuildPreview.removeUnreachable({ linkId, ordinaryOnly: true, onStepReceipt });
    await flush();
    assert.equal(ui.part('Apply').hidden, false);
    ui.part('Apply').onclick({ detail: 1, isTrusted: true });
    const result = await operation;
    assert.match(pendingAtTrack, operationIdPattern);
    assert.deepEqual(ui.calls.map(({ method }) => method), ['POST'], 'A stale step must not dispatch DELETE');
    assert.deepEqual(ui.reads.filter(path => path.includes(pendingAtTrack)), []);
    assert.deepEqual([...store], []);
    assert.equal(result.status, 'not-dispatched');
    assert.equal(result.operationId, undefined);
    assert.equal(ui.dialog.open, false);
});

test('graph boundary: a returned removal Preview inconsistent with the passage cannot ask for consent', async t => {
    const graph = simpleGraph();
    [graph.edges[0].source, graph.edges[0].target] = [graph.edges[0].target, graph.edges[0].source];
    const ui = await fixture(t, 'en', 'ordinaryOnly', () => ({ data: { ...plainRemove(), previewGraph: graph } }));
    const onStepReceipt = Object.assign(() => assert.fail('No receipt can be acknowledged'), {
        current: () => true,
        matchesGraph: graph => graph?.edges[0]?.source === nodeId && graph.edges[0].target === peerId,
    });
    const operation = ui.window.C3RebuildPreview.removeUnreachable({ linkId, ordinaryOnly: true, onStepReceipt });
    await flush();
    const offered = !ui.part('Apply').hidden;
    if (ui.dialog.open) ui.part('Cancel').click();
    const result = await operation;
    assert.equal(offered, false, 'An inconsistent graph must not offer consent');
    assert.equal(result.status, 'graph-changed');
    assert.deepEqual(ui.calls, [previewCall]);
});

for (const [entry, outcome] of [
    ['modern', 'succeeded'], ['classicChain', 'succeeded'], ['modern', 'closed'],
    ['classicChain', 'lost'], ['modern', 'journal-only'], ['modern', 'refused'],
]) test(`${entry} chain: ${outcome} binds the check-again choice to the original DELETE reply`, async t => {
    const proved = outcome === 'succeeded' || outcome === 'closed';
    const report = deletionReport();
    const ui = await fixture(t, 'en', entry, call => {
        if (call.method === 'POST') return { data: report };
        assert.equal(call.path, deletePath);
        if (outcome === 'lost' || outcome === 'journal-only') throw Error('reply lost');
        if (outcome === 'refused') return { status: 404, data: { operationId: call.operationId, kind: 'delete',
            deleteOutcome: 'not-dispatched', error: { code: 'REBUILD_LINK_NOT_FOUND' } } };
        return { data: { operationId: call.operationId, kind: 'delete', executionMode: 'rebuild', allowed: true,
            deleted: linkId, previewId: call.body.expectedPreview, deleteOutcome: 'applied' } };
    });
    if (outcome === 'journal-only') ui.window.C3RebuildProgress = {
        async track(_id, _kind, send) { try { return { value: await send() }; } catch { return { recovered: true }; } },
    };
    let opening;
    ui.window.C3DeleteWindow = { open: options => { opening = options; } };
    await ui.remove();
    assert.equal(opening?.id, linkId);
    let receipt, selected = 0;
    const result = opening.chainStep(linkId, value => {
        receipt = value;
        return { label: 'Check again', target: 'Original link', open: () => { selected++; } };
    });
    await flush();
    ui.part('Apply').click(); await flush();
    ui.part('Apply').click(); await flush();
    assert.deepEqual(ui.calls.map(({ method, path }) => [method, path]), [['POST', previewPath], ['DELETE', deletePath]]);
    assert.equal(ui.part('Apply').hidden, true);
    assert.equal(ui.part('Followup').hidden, !proved);
    if (proved) {
        assert.equal(ui.part('Title').textContent, 'Link removal');
        assert.equal(ui.part('Warning').className, 'rebuild-preview-success');
        assert.equal(ui.part('Followup').textContent, 'Check again');
        assert.equal(ui.part('Details').textContent, 'Original link');
        assert.equal(receipt.operationId, ui.calls[1].operationId);
        assert.equal(receipt.status, 'succeeded');
    } else {
        assert.notEqual(ui.part('Warning').className, 'rebuild-preview-success');
        assert.equal(receipt, undefined);
    }
    ui.part(outcome === 'succeeded' ? 'Followup' : 'Cancel').click();
    await result;
    ui.part('Followup').click();
    assert.equal(ui.part('Followup').hidden, true);
    assert.equal(selected, outcome === 'succeeded' ? 1 : 0);
    assert.equal(ui.calls.length, 2);
});

test('the templates reference the exact shared and original script bytes', () => {
    const hash = script => createHash('sha256').update(script).digest('hex').slice(0, 16);
    assert.ok(partial.includes(`/js/rebuild-preview.js?v=${hash(shared)}`));
    for (const view of ['views/nodes.ejs', 'views/network.ejs']) {
        assert.ok(source(view).includes(`/js/network.js?v=${hash(original)}`));
    }
});

test('the route, shared dialog and localized removal refusal lists match', async t => {
    const enums = text => [...text.match(/\bremovalRefusalCodes\s*=\s*new Set\(\[([\s\S]*?)\]/)[1]
        .matchAll(/'(REBUILD_[A-Z0-9_]+)'/g)].map(match => match[1]).sort();
    const expected = enums(source('src/routes/cascadeRebuild.js'));
    assert.equal(expected.length, 7);
    assert.deepEqual(enums(shared), expected);
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const ui = await fixture(t, lang, 'ordinaryOnly', () => assert.fail('refusal formatting dispatches no requests'));
        assert.deepEqual(Object.keys(ui.labels.linkRemoval.reasons).sort(), expected);
        for (const code of expected) {
            const reason = ui.labels.linkRemoval.reasons[code];
            assert.ok(typeof reason === 'string' && reason.trim() && !reason.startsWith('network.'));
            const refusal = ui.window.C3RebuildPreview.describeRemovalFailure(409, { error: { code, removalRefusal: { code } } });
            assert.equal(refusal?.message, reason);
        }
    }
});

for (const [name, respond, reason] of [
    ['typed HTTP refusal', () => ({ status: 409, data: { error: {
        code: 'REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED', message: privateText,
    } } }), 'REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED'],
    ['blocked plan', () => ({ data: { linkId, mode: 'panel-only', skipped: [
        { nodeId, side: 'source' }, { nodeId: peerId, side: 'target' },
    ], changes: [], dependencies: [{ kind: 'route-group', id: peerId }] } }), 'REBUILD_UNREACHABLE_IN_USE'],
    ['unreadable reply', () => { throw new Error(privateText); }, undefined],
]) test(`unreachable Preview: ${name} passes the displayed refusal to the deletion window`, async t => {
    const ui = await fixture(t, 'en', 'unreachable', respond, { canRemoveUnreachable: true });
    const notices = [];
    ui.window.C3DeleteWindow = { previewRefused: (...args) => notices.push(args) };
    const result = ui.remove();
    await flush();
    const copy = ui.labels.removeUnreachable;
    const expected = [copy.refused, reason && copy.reasons[reason]].filter(Boolean).join(' ');
    assert.equal(ui.dialog.open, true);
    assert.equal(ui.part('Apply').hidden, true);
    assert.equal(ui.part('Warning').textContent, expected);
    assert.ok(!expected.includes(privateText));
    ui.part('Cancel').click();
    assert.equal(await result, undefined);
    assert.deepEqual(ui.calls, [{ method: 'POST', path: `/api/cascade/rebuild/links/${linkId}/remove-unreachable/preview`, body: {} }]);
    assert.deepEqual(notices, [[linkId, expected]]);
});

for (const path of ['original', 'modern', 'ordinaryOnly']) test(`${path}: a session change invalidates consent before DELETE`, async t => {
    const ui = await fixture(t, 'en', path, ({ method }) => {
        assert.equal(method, 'POST');
        return { data: deletionReport() };
    });
    const pending = ui.remove(); await flush();
    ui.part('Apply').click(); await flush();
    assert.equal(ui.part('Apply').textContent, ui.labels.linkRemoval.confirm);
    ui.window._networkCsrfToken = 't'.repeat(43);
    ui.part('Apply').click(); await flush();
    assert.equal(ui.part('Apply').hidden, true);
    assert.equal(ui.window.C3RebuildPreview.applyPending(), false);
    ui.part('Cancel').click(); await pending;
    assert.deepEqual(ui.calls, [previewCall]);
});

for (const lang of ['ru', 'en']) for (const path of ['original', 'modern', 'ordinaryOnly']) {
    test(`${lang} ${path}: fallback rows, cancel/reopen, separate consent and one bound DELETE`, async t => {
        const hold = deferred();
        let round = 0;
        const ui = await fixture(t, lang, path, async ({ method, operationId }) => {
            if (method === 'POST') return { data: deletionReport(String(++round)) };
            await hold.promise;
            return { data: { executionMode: 'rebuild', allowed: true, deleted: linkId, previewId: '3'.repeat(128),
                operationId, kind: 'delete', deleteOutcome: 'applied' } };
        });
        const apply = ui.part('Apply'), cancel = ui.part('Cancel'), details = ui.part('Details');
        const expectReview = async () => {
            await flush();
            assert.equal(ui.dialog.open, true);
            assert.equal(apply.hidden, false);
            assert.equal(apply.textContent, ui.labels.linkRemoval.review);
            assert.match(details.textContent, lang === 'ru' ? /маршрут по умолчанию/i : /default route/i);
            for (const value of ['Portal <north>', 'extra-one', '<img src=x> $& {tag}', 'Peer Two', 'extra-two', '443 → 8443']) {
                assert.ok(details.textContent.includes(value), value);
            }
            assert.ok(!details.textContent.includes('\u202e'));
        };
        let pending = ui.remove(); await expectReview();
        cancel.click(); await pending;
        pending = ui.remove(); await expectReview();
        apply.click(); await flush();
        assert.equal(apply.textContent, ui.labels.linkRemoval.confirm);
        cancel.click(); await pending;
        assert.deepEqual(ui.calls, [previewCall, previewCall]);
        pending = ui.remove(); await expectReview();
        await ui.remove();
        apply.click(); await flush(); apply.click(2); await flush();
        assert.deepEqual(ui.calls, [previewCall, previewCall, previewCall]);
        assert.match(apply.textContent, lang === 'ru' ? /^Удалить с изменением/ : /^Remove and change/);
        apply.click(); apply.click(); await flush(); await ui.remove();
        const [write] = ui.calls.slice(3);
        assert.match(write?.operationId, operationIdPattern);
        assert.deepEqual(ui.calls.slice(3), [{ method: 'DELETE', path: deletePath, operationId: write.operationId,
            body: { expectedPreview: '3'.repeat(128), acceptClientChanges: '3'.repeat(64) } }]);
        assert.deepEqual(ui.deadlines.filter(ms => ms === 180_000), [180_000, 180_000, 180_000]);
        hold.resolve(); await flush();
        if (path === 'ordinaryOnly') {
            assert.equal(ui.part('Warning').textContent, ui.labels.ordinaryRemove.ordinaryDeleted);
            assert.equal(ui.part('Title').textContent, lang === 'ru' ? 'Удаление связи' : 'Link removal');
            assert.equal(ui.part('Warning').className, 'rebuild-preview-success');
            cancel.click();
        } else {
            assert.equal(ui.dialog.open, false);
            assert.equal(ui.toasts.length, 1);
        }
        await pending;
    });
}

for (const path of ['original', 'modern', 'ordinaryOnly']) test(`${path}: ordinary removal without client changes omits consent`, async t => {
    const base = deletionReport();
    const { nodes, removalFallbacks, previewId } = base;
    nodes[0].profiles[0].protectedChanged = false;
    const ui = await fixture(t, 'en', path, ({ method, operationId }) => method === 'POST'
        ? { data: { removal: true, allowed: true, nodes, previewId, removalFallbacks } }
        : { data: { executionMode: 'rebuild', allowed: true, deleted: linkId, previewId, operationId, kind: 'delete', deleteOutcome: 'applied' } });
    const pending = ui.remove(); await flush();
    assert.equal(ui.part('Apply').textContent, ui.labels.remove);
    assert.ok(ui.part('Details').textContent.includes('extra-two'));
    ui.part('Apply').click(); await flush();
    assert.match(ui.calls[1]?.operationId, operationIdPattern);
    assert.deepEqual(ui.calls[1]?.body, { expectedPreview: previewId });
    if (path === 'ordinaryOnly') ui.part('Cancel').click();
    await pending;
});

for (const path of ['original', 'modern', 'ordinaryOnly']) test(`${path}: unknown DELETE remains blocked after closing and reopening`, async t => {
    const ui = await fixture(t, 'en', path, ({ method, operationId }) => {
        if (method === 'POST') return { data: deletionReport() };
        if (path === 'modern') return { data: { executionMode: 'rebuild', allowed: true, deleted: linkId,
            previewId: '1'.repeat(128), kind: 'delete', deleteOutcome: 'applied',
            operationId: (operationId[0] === 'a' ? 'b' : 'a') + operationId.slice(1) } };
        if (path === 'original') return { data: { executionMode: 'rebuild', allowed: true, deleted: linkId, previewId: '1'.repeat(128) } };
        throw new Error(privateText);
    });
    const first = ui.remove(); await flush();
    ui.part('Apply').click(); await flush(); ui.part('Apply').click(); await flush();
    assert.equal(ui.dialog.open, true);
    assert.equal(ui.part('Title').textContent, ui.labels.applyUnknownTitle);
    assert.equal(ui.part('Apply').hidden, true);
    assert.ok(!ui.part('Warning').textContent.includes(privateText));
    ui.part('Cancel').click(); await first;
    const reopened = ui.remove(); await flush();
    assert.equal(ui.part('Title').textContent, ui.labels.applyUnknownTitle);
    assert.equal(ui.part('Apply').hidden, true);
    ui.part('Cancel').click(); await reopened;
    assert.deepEqual(ui.calls.map(({ method }) => method), ['POST', 'DELETE']);
});

test('a lost DELETE reply can recover through the bound read-only receipt', async t => {
    const lookups = [];
    let operationId;
    const ui = await fixture(t, 'en', 'ordinaryOnly', call => {
        if (call.method === 'POST') return { data: deletionReport() };
        operationId = call.operationId;
        throw new Error(privateText);
    }, { readReceipt(path) {
        lookups.push(path);
        return { operationId, kind: 'delete', status: 'succeeded' };
    } });
    const pending = ui.remove(); await flush();
    ui.part('Apply').click(); await flush(); ui.part('Apply').click(); await flush();
    assert.equal(ui.part('Title').textContent, ui.labels.applyUnknownTitle);
    ui.part('Lookup').click(); await flush();
    assert.equal(ui.part('Title').textContent, ui.labels.deleteConfirmed);
    assert.equal(ui.window.C3RebuildPreview.applyPending(), false);
    assert.deepEqual(lookups, [`/api/cascade/rebuild/operations/${operationId}/delete`]);
    assert.deepEqual(ui.calls.map(({ method }) => method), ['POST', 'DELETE']);
    ui.part('Cancel').click(); await pending;
});

for (const [lang, path] of [['ru', 'original'], ['en', 'modern'], ['ru', 'ordinaryOnly']]) {
    test(`${lang} ${path}: a bound pre-dispatch DELETE refusal shows the localized reason`, async t => {
        const code = 'REBUILD_CONFLICTING_LINK_LIFECYCLE';
        const ui = await fixture(t, lang, path, ({ method, operationId }) => {
            if (method === 'POST') return { data: deletionReport() };
            return { status: 409, data: { operationId, kind: 'delete', deleteOutcome: 'not-dispatched',
                error: { code, message: privateText, removalRefusal: { code, nodeId, nodeName: 'Portal north' } } } };
        });
        const pending = ui.remove(); await flush();
        ui.part('Apply').click(); await flush(); ui.part('Apply').click(); await flush();
        assert.equal(ui.part('Apply').hidden, true);
        assert.equal(ui.part('Title').textContent, ui.labels.refused);
        assert.match(ui.part('Warning').textContent, /Portal north/);
        assert.ok(ui.part('Warning').textContent.includes(ui.labels.operationErrors[code]));
        assert.ok(!ui.part('Warning').textContent.includes(privateText));
        assert.equal(ui.window.C3RebuildPreview.applyPending(), false);
        ui.part('Cancel').click(); await pending;
        assert.deepEqual(ui.calls.map(({ method }) => method), ['POST', 'DELETE']);
    });
}

for (const [lang, path] of [['ru', 'ordinaryOnly'], ['en', 'original'], ['en', 'modern']]) test(`${lang} ${path}: legacy contradictions and typed refusals block DELETE`, async t => {
    const refusal = { code: 'REBUILD_EXIT_IN_USE', nodeId, nodeName: 'Portal north' };
    const { acceptClientChanges, clientChanges, clientChangesConfirmable, ...withoutConsent } = deletionReport();
    withoutConsent.nodes[0].profiles[0].protectedChanged = false;
    const scenarios = [
        { data: { ...deletionReport(), allowed: true, removal: undefined } },
        { data: { ...withoutConsent, allowed: true, removal: undefined } },
        { data: { ...deletionReport(), transitBlocked: true } },
        { data: { ...deletionReport(), accountExitPreviewOnly: true } },
        { data: { ...deletionReport(), acceptClientChanges: '2'.repeat(64) + '\n' } },
        { data: { ...deletionReport(), clientChanges: [{ nodeId: peerId }] } },
        { data: { ...deletionReport(), previewId: '1'.repeat(64) } },
        { data: { ...deletionReport(), removalFallbacks: [{ nodeId }] } },
        { data: { removal: true, allowed: false, nodes: [], removalRefusal: refusal } },
        { status: 409, data: { error: { code: refusal.code, message: privateText, removalRefusal: refusal } } },
    ];
    const ui = await fixture(t, lang, path, () => scenarios.shift());
    while (scenarios.length) {
        const pending = ui.remove(); await flush();
        assert.equal(ui.dialog.open, true);
        assert.equal(ui.part('Apply').hidden, true);
        ui.part('Apply').click();
        if (scenarios.length < 2) {
            assert.match(ui.part('Warning').textContent, /Portal north/);
            assert.match(ui.part('Warning').textContent, lang === 'ru' ? /маршрут по умолчанию/ : /default route/);
            assert.ok(!ui.part('Warning').textContent.includes(privateText));
        }
        ui.part('Cancel').click(); await pending;
    }
    assert.ok(ui.calls.every(({ method }) => method === 'POST'));
});

test('a refused unreachable plan never falls through to ordinary removal or unreachable confirm', async t => {
    const path = `/api/cascade/rebuild/links/${linkId}/remove-unreachable/preview`;
    const ui = await fixture(t, 'en', 'unreachable', () => ({ status: 409,
        data: { error: { code: 'REBUILD_UNREACHABLE_IN_USE', message: privateText } } }), { canRemoveUnreachable: true });
    const pending = ui.remove(); await flush();
    assert.equal(ui.part('Apply').hidden, true);
    assert.match(ui.part('Warning').textContent, /Other resources still depend on this link/);
    assert.equal(ui.part('Title').textContent, ui.labels.removeUnreachable.title);
    assert.notEqual(ui.part('Warning').className, 'rebuild-preview-success');
    assert.ok(!ui.part('Warning').textContent.includes(privateText));
    ui.part('Apply').click(); ui.part('Cancel').click(); await pending;
    assert.deepEqual(ui.calls, [{ method: 'POST', path, body: {} }]);
});