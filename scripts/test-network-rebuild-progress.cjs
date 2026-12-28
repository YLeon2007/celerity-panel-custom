'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');

// Socket-free UI/transport test. The shared progress API is modeled; the old
// map, modern source actions and shared consent dialog are the production code.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { createContext, runInContext } = require('node:vm');
const { buildSync } = require('esbuild');
const { network, common } = require('../src/locales/en.json');
const root = resolve(__dirname, '..');
const source = file => readFileSync(resolve(root, file), 'utf8');
const modern = buildSync({ absWorkingDir: root, stdin: { resolveDir: root, contents: `
    export { createActions } from './public/js/network/src/core/actions.js';
` }, bundle: true, format: 'iife', globalName: 'fixture', write: false }).outputFiles[0].text;
const shared = source('public/js/rebuild-preview.js');
const legacy = source('public/js/network.js');
const labels = { ...network.rebuildPreview, cancel: common.cancel, close: common.close, lang: 'en' };
const origin = 'https://panel.invalid', csrf = 'A'.repeat(43);
const linkId = 'a'.repeat(24), nodeId = 'b'.repeat(24), edgeId = `link-${linkId}`;
const batchId = 'b80d2597-eccc-49b1-906b-7b880f4c2917';
const token = 'f'.repeat(128), applyId = '3108a587-bdb0-4e90-8266-e497102b7337';
const report = { allowed: true, previewId: token, nodes: [{ nodeId, profiles: ['main', 'bridge'].map(profile => ({
    profile, change: 'replace', protectedChanged: false, sections: ['routing'],
})) }] };
const prefix = '/api/cascade';
const preview = `${prefix}/rebuild/preview`, chainDraft = `${prefix}/rebuild/chain-drafts`;
const linkDraft = `${prefix}/links`, deploy = `${linkDraft}/${linkId}/deploy`, unreachable = `${prefix}/rebuild/links/${linkId}/remove-unreachable`;
const ok = (data, status = 200) => ({ data, status });
const draft = { batchId, links: [{}] };
const draftReceipt = { batchId, desiredSaved: true, linkId, linkIds: [linkId] };
const applyReceipt = { ...report, operationId: applyId, executionMode: 'rebuild', status: 'succeeded' };

function mount(replies, { uuid = true, cards = {} } = {}) {
    const elements = new Map(), wire = [], states = [];
    const markup = source('views/partials/rebuild-preview.ejs');
    for (const [, id] of markup.matchAll(/\bid="([\w-]+)"/g)) {
        elements.set(id, { hidden: true, focus() {}, addEventListener() {}, removeEventListener() {} });
    }
    const get = (suffix = '') => elements.get('rebuildPreview' + suffix);
    const modal = get(), events = {};
    modal.showModal = () => { modal.open = true; };
    modal.close = () => { modal.open = false; modal.onclose(); };
    const panelLabels = { ...labels, removeUnreachable: { ...network.removeUnreachable, ordinaryDeleted: network.map.rebuild.removed } };
    const document = { readyState: 'loading', addEventListener: (key, fn) => { events[key] = fn; },
        querySelector: () => null, createElement: () => ({}),
        querySelectorAll: selector => cards[selector] ?? [],
        getElementById: id => id === 'networkI18n' ? { textContent: JSON.stringify(network) } : elements.get(id) ?? null };
    const context = createContext({ document, URL, AbortController, AbortSignal, setTimeout, clearTimeout,
        location: { origin }, sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        crypto: { getRandomValues: bytes => { bytes.set(Buffer.from(applyId.replaceAll('-', ''), 'hex')); return bytes; } },
        _networkCsrfToken: csrf, _c3Rebuild: true, _networkRebuildPreviewI18n: panelLabels,
        cytoscape() {}, confirm: () => true, showToast() {},
        fetch: async (url, init = {}) => {
            const path = new URL(url, origin).pathname, key = `${init.method || 'GET'} ${path}`;
            const body = init.body === undefined ? undefined : JSON.parse(init.body);
            wire.push({ key, body, id: new Headers(init.headers).get('x-rebuild-operation-id'),
                journal: new Headers(init.headers).get('x-rebuild-operation-journal') });
            const reply = replies[key];
            if (!reply) throw new Error(`Unscripted request: ${key}`);
            const { data, status } = typeof reply === 'function' ? await reply(body) : reply;
            return { url: new URL(url, origin).href, status, ok: status < 300, redirected: false,
                headers: new Headers({ 'content-type': 'application/json' }), json: async () => data };
        },
    });
    let idCount = 0;
    const distinctId = () => `e0ac6700-1b2e-4ff5-96f7-${String(++idCount).padStart(12, '0')}`;
    const observed = [];
    context.window = context;
    context.C3RebuildProgress = {
        newId: () => uuid ? distinctId() : null,
        headers: id => ({ 'X-Rebuild-Operation-Id': id, 'X-Rebuild-Operation-Journal': '1' }),
        async observe(id, kind, send, acknowledge = () => true) {
            observed.push({ id, kind });
            states.push(kind);
            try {
                const result = await send();
                states.push(acknowledge(result) ? 'ack' : 'unconfirmed');
                return result;
            } catch (error) { states.push('rejected'); throw error; }
        },
        waiting() { states.push('waiting'); },
        async track(id, kind, send, acknowledge) {
            observed.push({ id, kind });
            states.push(kind);
            const value = await send();
            states.push(acknowledge({ value }));
            return { value };
        },
    };
    runInContext(shared, context);
    runInContext(modern, context);
    const actions = context.fixture.createActions({ index: { nodes: new Map(), links: new Map([[edgeId, {}]]) },
        refreshAfterWrite() {} });
    const click = name => get(name).onclick({ detail: 1 });
    const opened = async () => {
        for (let i = 0; i < 16 && !modal.open; i++) await tick();
        assert.ok(modal.open, 'stock dialog did not open');
    };
    return { actions, context, wire, observed, states, get, click, opened, elements, events,
        startLegacy: () => runInContext(legacy, context) };
}

function verifyWire(ui, kinds, keys) {
    assert.deepEqual(ui.wire.map(request => request.key), keys);
    assert.deepEqual(ui.observed.map(request => request.kind), kinds);
    const sent = ui.wire.filter(request => request.journal);
    assert.deepEqual(sent.map(request => request.id), ui.observed.map(request => request.id));
    assert.equal(new Set(sent.map(request => request.id)).size, kinds.length);
    assert.ok(sent.every(request => request.journal === '1'));
}

test('chain: draft and Preview share the consent pause with Apply, but not their request IDs', async () => {
    const ui = mount({ [`POST ${chainDraft}`]: ok(draftReceipt, 201), [`POST ${preview}`]: ok(report), [`POST ${deploy}`]: ok(applyReceipt) });
    const result = ui.actions.createChainAndDeploy(draft);
    await ui.opened();
    assert.deepEqual(ui.states, ['chain-draft', 'ack', 'preview', 'ack', 'waiting']);
    assert.ok(ui.get('Waiting').hidden, 'legacy Preview banner would be a second progress indicator');
    assert.equal(ui.wire.length, 2);
    ui.click('Apply');
    assert.equal((await result).status, 'applied');
    verifyWire(ui, ['chain-draft', 'preview', 'apply'], [`POST ${chainDraft}`, `POST ${preview}`, `POST ${deploy}`]);
    assert.deepEqual(ui.wire[2].body, { expectedPreview: token });
});

test('chain: Preview Cancel still only compensates an acknowledged save', async () => {
    for (const fresh of [true, false]) {
        const path = `${chainDraft}/${batchId}`;
        const ui = mount({ [`POST ${chainDraft}`]: fresh ? ok(draftReceipt, 201) : () => { throw new Error('Lost reply'); },
            [`GET ${path}`]: ok(draftReceipt), [`POST ${preview}`]: ok(report), [`DELETE ${path}`]: ok({ batchId, deleted: true }) });
        const result = ui.actions.createChainAndDeploy(draft);
        await ui.opened();
        assert.equal(ui.states.at(-1), 'waiting');
        ui.click('Cancel');
        assert.equal((await result).status, fresh ? 'cancelled' : 'retained');
        verifyWire(ui, ['chain-draft', 'preview'], fresh ? [`POST ${chainDraft}`, `POST ${preview}`, `DELETE ${path}`]
            : [`POST ${chainDraft}`, `GET ${path}`, `POST ${preview}`]);
    }
});

test('link draft does not Apply on a rejected Preview or bypass the Preview on Cancel', async () => {
    for (const reply of [ok(report), ok({ error: { code: 'REBUILD_BUSY' } }, 409)]) {
        const ui = mount({ [`POST ${linkDraft}`]: ok({ executionMode: 'rebuild', status: 'saved', desiredSaved: true, linkId }),
            [`POST ${preview}`]: reply });
        const result = ui.actions.createAndDeploy({ name: 'Draft' });
        await ui.opened();
        assert.equal(ui.states.includes('waiting'), reply.status === 200);
        ui.click('Cancel');
        assert.equal((await result).status, 'saved');
        verifyWire(ui, ['link-draft', 'preview'], [`POST ${linkDraft}`, `POST ${preview}`]);
    }
});

test('legacy map Preview opts in, but retains its original deadline cue without an ID', async () => {
    for (const uuid of [true, false]) {
        const held = withResolversForTest();
        const ui = mount({ [`POST ${preview}`]: () => held.promise }, { uuid });
        ui.startLegacy();
        const done = ui.context._cascadeDeployFull();
        await tick();
        const waiting = ui.get('Waiting').hidden, sent = ui.wire.length;
        held.resolve(ok({ error: { code: 'REBUILD_BUSY' } }, 409));
        await ui.opened();
        assert.equal(ui.get('Waiting').hidden, true);
        assert.equal(ui.get('Apply').hidden, true);
        ui.click('Cancel');
        await done;
        assert.equal(waiting, uuid);
        assert.equal(sent, 1);
        verifyWire(ui, uuid ? ['preview'] : [], [`POST ${preview}`]);
        assert.deepEqual(ui.states, uuid ? ['preview', 'unconfirmed'] : []);
    }
});

test('legacy quick add monitors its embedded Preview without requesting another', async () => {
    const ui = mount({ [`POST ${linkDraft}`]: ok({ executionMode: 'rebuild', status: 'awaiting_preview', desiredSaved: true, linkId, preview: report }),
        [`GET ${prefix}/topology`]: ok({ nodes: [], edges: [] }), [`GET ${linkDraft}`]: ok({ topologyRevision: 1, deployedRevision: 0, links: [] }) });
    const add = (id, fields = {}) => {
        const el = { addEventListener: (event, fn) => { el[event] = fn; }, ...fields };
        ui.elements.set(id, el);
        return el;
    };
    const nodesTemplate = source('views/nodes.ejs');
    for (const id of ['btnAutoLayout', 'btnFitView', 'btnRefresh', 'btnAddLink', 'nodeInfoClose', 'nodeInfoModal',
        'modalClose', 'modalCancel', 'addLinkForm', 'quickLinkForm']) {
        assert.ok(nodesTemplate.includes(`id="${id}"`));
        add(id);
    }
    for (const [id, value] of Object.entries({ quickLinkName: '', quickLinkMode: 'reverse', quickPortalId: nodeId,
        quickBridgeId: 'c'.repeat(24), quickTunnelPort: '10086', quickTunnelProtocol: 'vless', quickTunnelSecurity: 'none' })) {
        assert.ok(nodesTemplate.includes(`id="${id}"`));
        add(id, { value });
    }
    add('quickAutoDeploy', { checked: true });
    ui.context.cytoscape = () => ({ on() {}, edges: () => [], nodes: () => [], elements: () => ({ remove() {} }) });
    ui.context.setInterval = () => {};
    ui.context.setTimeout = (fn, ms) => ms === 30 ? undefined : setTimeout(fn, ms);
    ui.startLegacy();
    ui.events.DOMContentLoaded();
    const done = ui.elements.get('quickLinkForm').submit({ preventDefault() {} });
    await ui.opened();
    const beforeConsent = [...ui.states];
    ui.click('Cancel');
    await done;
    assert.deepEqual(beforeConsent, ['link-draft', 'ack', 'waiting']);
    assert.equal(ui.wire[0].body.interactivePreview, true);
    verifyWire(ui, ['link-draft'], [`POST ${linkDraft}`, `GET ${prefix}/topology`, `GET ${linkDraft}`]);
});

test('node and link cards preserve the exact Preview selector and never Apply on Cancel', async () => {
    for (const [selector, dataset, expected] of [
        ['[data-apply-node-settings]', { applyNodeSettings: nodeId }, { nodeId }],
        ['[data-deploy-rebuild-link]', { deployRebuildLink: linkId }, { linkId }],
    ]) {
        const button = { dataset, addEventListener(event, callback) { this[event] = callback; }, closest: () => null };
        const ui = mount({ [`POST ${preview}`]: ok(report) }, { cards: { [selector]: [button] } });
        const done = button.click();
        await ui.opened();
        assert.deepEqual(ui.wire[0].body, expected);
        assert.deepEqual(ui.states, ['preview', 'ack', 'waiting']);
        ui.click('Cancel');
        await done;
        verifyWire(ui, ['preview'], [`POST ${preview}`]);
    }
});

test('ordinary DELETE keeps its receipt tracking separate from removal Preview', async () => {
    const path = `${linkDraft}/${linkId}`;
    const ui = mount({ [`POST ${preview}`]: ok({ ...report, removal: true }),
        [`DELETE ${path}`]: ok({ ...applyReceipt, kind: 'delete', deleted: linkId, deleteOutcome: 'applied' }) });
    const done = ui.context.C3RebuildPreview.removeUnreachable({ linkId, ordinaryOnly: true });
    await ui.opened();
    assert.deepEqual(ui.wire[0].body, { linkId, remove: true });
    assert.deepEqual(ui.states, ['preview', 'ack', 'waiting']);
    ui.click('Apply');
    await ui.opened();
    assert.equal(ui.get('Warning').textContent, network.map.rebuild.removed);
    ui.click('Cancel');
    await done;
    verifyWire(ui, ['preview', 'delete'], [`POST ${preview}`, `DELETE ${path}`]);
    assert.deepEqual(ui.wire[1].body, { expectedPreview: token });
});

test('remove-unreachable keeps refusal and a lost Confirm distinct from a deletion receipt', async () => {
    const plan = { linkId, mode: 'panel-only', token: 'a'.repeat(64), changes: [], dependencies: [], skipped: [
        { nodeId, side: 'source' }, { nodeId: 'c'.repeat(24), side: 'target' },
    ] };
    for (const confirm of [ok({ deleted: linkId, outcome: 'panel-only' }), () => { throw new Error('Lost Confirm'); }]) {
        const ui = mount({ [`POST ${unreachable}/preview`]: ok(plan), [`POST ${unreachable}/confirm`]: confirm });
        const result = ui.context.C3RebuildPreview.removeUnreachable({ linkId });
        await ui.opened();
        assert.deepEqual(ui.states, ['unreachable-preview', 'ack', 'waiting']);
        ui.click('Apply');
        await ui.opened();
        const lost = typeof confirm === 'function';
        assert.ok(ui.get('Warning').textContent.includes(network.removeUnreachable[lost ? 'confirmUnknown' : 'panelOnlyDeleted']));
        ui.click('Cancel');
        await result;
        verifyWire(ui, ['unreachable-preview', 'unreachable-confirm'], [`POST ${unreachable}/preview`, `POST ${unreachable}/confirm`]);
        assert.equal(ui.states.at(-1), lost ? 'rejected' : 'ack');
    }
});
