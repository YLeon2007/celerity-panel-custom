'use strict';

const assert = require('node:assert/strict');
const { createHash, randomUUID, webcrypto } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { runInNewContext } = require('node:vm');
const ejs = require('ejs');
const { getLocale, t } = require('../src/middleware/i18n');
const deferred = require('./test-helpers/with-resolvers.cjs');

const root = join(__dirname, '..');
const origin = 'https://fixture.invalid', csrf = 'x'.repeat(43);
const key = 'c3.rebuild.pendingApply';
const ids = ['a', 'b', 'c', 'd', 'e'].map(char => char.repeat(24));
const [one, two, three, four, five] = ids;
const target = id => `/api/cascade/rebuild/operations/${id}/ordinary-recovery`;
const deleteTarget = id => `/api/cascade/rebuild/operations/${id}/delete-recovery`;
const observation = (operationId, ...nodes) => ({ operationId, status: 'unknown', nodes });
const offer = (nodeId, action, reason) => ({ nodeId, state: `can-${action}`, reason, action, confirmation: randomUUID() });
const response = (data, status = 200) => ({ data, status });
const copy = (lang, label) => t(`network.ordinaryApplyRecovery.${label}`, lang);

class Element extends EventTarget {
    constructor(tag, text = '') { super(); this.tag = tag; this.children = []; this.dataset = {}; this.text = text; }
    set textContent(text) { this.text = text; this.children = []; }
    get textContent() { return this.text + this.children.map(node => node.textContent).join(''); }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute() {}
    showModal() { assert.ok(!this.open); this.open = true; }
    close() {
        this.open = false;
        queueMicrotask(() => { this.dispatchEvent(new Event('close')); this.onclose?.(); });
    }
    click(detail = 1) {
        if (this.disabled) return;
        this.dispatchEvent(new Event('click'));
        return this.onclick?.({ detail });
    }
    insertCell() { const cell = new Element('td'); this.append(cell); return cell; }
    get buttons() { return [...this.children.flatMap(child => child.buttons), ...(this.tag === 'button' ? [this] : [])]; }
}

async function fixture({ lang = 'en', storage = new Map(), token = csrf, maintenance = false, setup = false, observationOnly = false } = {}) {
    const template = maintenance ? 'maintenance-progress' : setup ? 'rebuild-operation-progress' : 'rebuild-preview';
    const html = await ejs.renderFile(join(root, `views/partials/${template}.ejs`), {
        lang, t: label => t(label, lang), locales: getLocale(lang), rebuildPreviewObservationOnly: observationOnly,
        canEditRelayReserve: storage.has('c3.rebuild.pendingReservePreparation'),
    });
    const byId = new Map([...html.matchAll(/<([a-z][a-z0-9]*)\b[^>]*\bid="([^"\n]+)"/g)]
        .map(([, tag, id]) => [id, new Element(tag)]));
    const get = id => byId.get(id) ?? null;
    const meter = get('rebuildOperationProgress'), journal = get('rebuildOperationJournal');
    const words = html.match(/data-words="([^"]+)"/)[1];
    Object.assign(meter, { lang, hidden: true });
    meter.dataset.words = words.replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    if (html.includes('data-maintenance="1"')) meter.dataset.maintenance = '1';
    if (html.includes('data-ordinary-apply-journal="1"')) meter.dataset.ordinaryApplyJournal = '1';
    const table = new Element('table'), body = new Element('tbody'), meterButton = new Element('button');
    body.closest = () => table;
    const stock = new Map();
    meter.querySelector = selector => {
        if (selector === 'button') return meterButton;
        if (selector === '[data-setup-live-log]') return null;
        if (!stock.has(selector)) stock.set(selector, new Element(selector));
        return stock.get(selector);
    };
    const pane = html.includes('data-ordinary-recovery hidden') ? new Element('section') : null;
    const nodes = new Element('ul'), notice = new Element('p'), operation = new Element('p'), read = new Element('button');
    if (pane) {
        pane.hidden = true;
        pane.querySelector = selector => ({ '[data-recovery-operation]': operation, '[data-recovery-status]': notice,
            '[data-recovery-nodes]': nodes, '[data-recovery-read]': read })[selector];
        pane.append(operation, notice, nodes, read);
    }
    const deletePane = html.includes('data-delete-recovery hidden') ? new Element('section') : null;
    const deleteUi = Object.fromEntries(['operation', 'status', 'nodes', 'read', 'database', 'next', 'release'].map(
        key => [key, new Element(key === 'read' ? 'button' : 'div')]));
    if (deletePane) {
        deletePane.hidden = true;
        deletePane.querySelector = selector => Object.entries(deleteUi).find(([key]) => selector === `[data-delete-${key}]`)?.[1];
        deletePane.append(...Object.values(deleteUi));
    }
    const originalJournal = html.includes('data-original-journal') ? new Element('div') : null;
    journal.querySelector = selector => ({ tbody: body, '[data-operation-empty]': new Element('p'), '[data-ordinary-recovery]': pane,
        '[data-delete-recovery]': deletePane, '[data-original-journal]': originalJournal })[selector];
    const calls = [], prompts = [];
    let recoveryGet, recoveryPost, consent = true, now = 0;
    const window = {
        location: { origin }, _networkCsrfToken: token, crypto: webcrypto,
        sessionStorage: { getItem: name => storage.get(name) ?? null, setItem: (name, value) => storage.set(name, value),
            removeItem: name => storage.delete(name) },
        confirm: message => { prompts.push(message); return consent; },
    };
    const context = { window, location: window.location, URL, AbortSignal, performance: { now: () => (now += 5000) },
        setTimeout: (fn, ms) => setTimeout(fn, ms === 750 ? 0 : ms), clearTimeout,
        document: { getElementById: get, createElement: tag => new Element(tag) },
        async fetch(url, options) {
            const parsed = new URL(url), path = parsed.pathname;
            assert.equal(parsed.origin, origin);
            const { method, body, headers, mode, credentials, redirect } = options;
            assert.equal(mode, 'same-origin'); assert.equal(credentials, 'same-origin'); assert.equal(redirect, 'error');
            calls.push({ method, path, body: body && JSON.parse(body), csrf: headers['x-csrf-token'] });
            let reply;
            if (path === '/api/cascade/rebuild/ordinary-recovery' && method === 'GET') reply = await recoveryGet?.(path + parsed.search);
            else if (path === '/api/cascade/rebuild/csrf-token' && method === 'GET') reply = response({ csrfRequired: true, csrfToken: csrf });
            else if (path === '/api/cascade/topology/deploy' && method === 'POST') {
                assert.equal(headers['X-Rebuild-Operation-Id'], storage.get(key));
                assert.equal(headers['X-Rebuild-Operation-Journal'], '1');
                throw new Error('lost original Apply response');
            } else if (/\/(?:ordinary|delete)-recovery$/.test(path) && method === 'GET') reply = await recoveryGet?.(path);
            else if (/\/(?:ordinary|delete)-recovery\//.test(path) && method === 'POST') reply = await recoveryPost?.(path,JSON.parse(body));
            else if (method !== 'GET' || !path.startsWith('/api/cascade/rebuild/operations/')) assert.fail(`unexpected request: ${method} ${path}`);
            const { data, status, type = 'application/json' } = reply ?? response({}, 404);
            return { status, url, redirected: false, headers: { get: () => type }, json: async () => data };
        },
    };
    for (const match of html.matchAll(/<script(?: src="\/(js\/rebuild-[a-z-]+\.js)\?v=([a-f0-9]+)")?>([\s\S]*?)<\/script>/g)) {
        const [, asset, version, inline] = match;
        const source = asset ? readFileSync(join(root, 'public', asset), 'utf8') : inline;
        if (asset) assert.equal(version, createHash('sha256').update(source).digest('hex').slice(0, 16), asset);
        runInNewContext(source, context, { filename: asset ?? 'rendered preview labels' });
    }
    const recover = (get, post) => { recoveryGet = get; recoveryPost = post; };
    const originalApply = id => context.fetch(`${origin}/api/cascade/topology/deploy`, {
        method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
        headers: window.C3RebuildProgress.headers(id),
    });
    const open = () => { const button = get('rebuildPreviewJournal'); assert.ok(button && !button.hidden); button.click(); assert.ok(journal.open); };
    return { window, storage, get, meter, meterButton, journal, originalJournal, pane, operation, read, nodes, notice, deletePane, deleteUi, calls, prompts, open, recover, originalApply,
        consent: value => { consent = value; }, posts: () => calls.filter(call => call.method === 'POST') };
}

test('original Apply loss exposes only observed node actions and a dispatched restart never promotes Apply', async () => {
    const ui = await fixture(), preview = ui.window.C3RebuildPreview, progress = ui.window.C3RebuildProgress;
    const id = preview.beginApply(), restart = offer(one, 'restart', 'MAIN_PREDECESSOR');
    const tracked = await progress.track(id, 'apply', () => ui.originalApply(id), () => undefined);
    assert.match(tracked.error.message, /lost original Apply/);
    void preview.showApplyUnknown(id);
    ui.open();
    assert.equal(ui.meter.dataset.status, 'unknown');
    assert.equal(ui.pane.hidden, false);
    assert.match(ui.operation.textContent, new RegExp(id));
    assert.equal(ui.calls.filter(call => call.path === target(id)).length, 0);
    assert.equal(ui.nodes.buttons.length, 0);

    const receipt = deferred(), privateText = '<img src=/private/key onerror=secret()>';
    ui.recover(() => response(observation(id, { ...restart, stageId: privateText },
        { ...offer(two, 'complete', privateText), action: 'return' },
        { ...offer(three, 'return', 'EXACT_PREIMAGE'), confirmation: 'A'.repeat(36) },
        offer(four.toUpperCase(), 'return', 'EXACT_PREIMAGE'),
        { ...offer(five, 'restart', 'MAIN_PREDECESSOR'), nodeId: `${five}\n` },
        { nodeId: four, state: 'completed', reason: 'RESTART_DISPATCHED' })), () => receipt.promise);
    ui.read.click(); await tick();
    assert.deepEqual(ui.nodes.buttons.map(button => button.textContent), [copy('en', 'action.restart')]);
    assert.ok(ui.nodes.textContent.includes('MAIN_PREDECESSOR'));
    assert.ok(!ui.pane.textContent.includes(privateText));
    assert.ok(!ui.pane.textContent.includes(restart.confirmation));
    assert.ok(!ui.pane.textContent.includes('RESTART_DISPATCHED'));
    const button = ui.nodes.buttons[0];
    ui.consent(false); await button.click();
    assert.match(ui.prompts[0], /briefly disrupt/i);
    const original = { method: 'POST', path: '/api/cascade/topology/deploy', body: undefined, csrf: undefined };
    assert.deepEqual(ui.posts(), [original]);
    ui.consent(true); const send = button.click(); button.click(2); button.click();
    assert.equal(ui.nodes.buttons.length, 0);
    await tick();
    const restartRequest = { method: 'POST', path: `${target(id)}/${one}/restart`, body: { confirmed: true, confirmation: restart.confirmation }, csrf };
    assert.deepEqual(ui.posts(), [original, restartRequest]);
    receipt.resolve(response({ operationId: id, nodeId: one, state: 'dispatched', reason: 'RESTART_DISPATCHED' }));
    await send; await tick();
    assert.ok(ui.nodes.textContent.includes(copy('en', 'result.RESTART_DISPATCHED')));
    assert.ok(ui.nodes.textContent.includes('RESTART_DISPATCHED'));
    assert.ok(!ui.pane.textContent.includes(privateText));
    assert.equal(ui.nodes.buttons.length, 0);
    assert.equal(ui.calls.filter(call => call.path === target(id)).length, 1);
    assert.equal(ui.storage.get(key), id);
    assert.equal(ui.meter.dataset.status, 'unknown');
    assert.equal(ui.get('rebuildPreviewApply').hidden, true);
    assert.equal(preview.applyPending(), true);
    assert.deepEqual(ui.posts(), [original, restartRequest]);
    ui.journal.close(); ui.get('rebuildPreviewCancel').click(); await tick();
    ui.meterButton.click();
    assert.equal(ui.journal.open, true);
    assert.ok(ui.nodes.textContent.includes(copy('en', 'result.RESTART_DISPATCHED')));
    assert.equal(ui.calls.filter(call => call.path === target(id)).length, 1);
});

test('restored Apply explicitly reads again after a lost node result; locks out only the ambiguous action', async () => {
    const id = randomUUID(), storage = new Map([[key, id]]);
    const ui = await fixture({ lang: 'ru', storage, token: '' });
    assert.equal(ui.get('rebuildPreview').open, true);
    ui.open();
    assert.deepEqual(ui.calls, []);
    let row = offer(one, 'return', 'EXACT_PREIMAGE'), deny = true;
    ui.recover(() => response(observation(id, row, offer(two, 'restart', 'MAIN_PREDECESSOR'))), () => {
        if (deny) return response({ error: 'intermediary timed out; no node receipt' }, 408);
        return response({ operationId: id, nodeId: one, state: 'completed', reason: 'APPLIED_LOCALLY' });
    });
    ui.read.click(); await tick();
    assert.equal(ui.nodes.buttons[0].textContent, copy('ru', 'action.return'));
    await ui.nodes.buttons[0].click(); await tick();
    assert.ok(ui.nodes.textContent.includes(copy('ru', 'state.unknown')));
    assert.equal(ui.nodes.buttons.length, 0);
    assert.deepEqual(ui.calls.map(({ method, path }) => [method, path]), [
        ['GET', target(id)], ['GET', '/api/cascade/rebuild/csrf-token'], ['POST', `${target(id)}/${one}/return`],
    ]);
    assert.equal(ui.posts()[0].csrf, csrf);
    row = offer(one, 'return', 'EXACT_PREIMAGE');
    ui.read.click(); await tick();
    assert.deepEqual(ui.nodes.buttons.map(btn => btn.textContent), [copy('ru', 'action.restart')]);
    deny = false;
    row = offer(one, 'complete', 'LAUNCH_PROVED');
    ui.read.click(); await tick();
    assert.equal(ui.nodes.buttons[0].textContent, copy('ru', 'action.complete'));
    await ui.nodes.buttons[0].click(); await tick();
    assert.ok(ui.nodes.textContent.includes(copy('ru', 'result.APPLIED_LOCALLY')));
    assert.equal(ui.meter.dataset.status, 'unknown');
    assert.equal(storage.get(key), id);
    assert.equal(ui.posts().length, 2);
    row = { nodeId: one, state: 'completed', reason: 'RETURNED_LOCALLY' };
    ui.read.click(); await tick();
    assert.ok(ui.nodes.textContent.includes(copy('ru', 'result.RETURNED_LOCALLY')));
    assert.equal(ui.posts().length, 2);
});

test('only a bound, exact refusal releases the tab’s per-action fence', async () => {
    for(const [receipt, released] of [[{state:'stop',reason:'WRITER_BUSY'},true],
        [{state:'stop',reason:'ACTION_OUTCOME_UNKNOWN'},false], [{state:'stop',detail:'refused'},false],
        [{state:'completed',reason:'APPLIED_LOCALLY'},false]]) {
        const id=randomUUID(), row=offer(one,'return','EXACT_PREIMAGE');
        const ui=await fixture({storage:new Map([[key,id]])});
        ui.open();
        ui.recover(()=>response(observation(id,row)),()=>response({operationId:id,nodeId:one,...receipt}));
        ui.read.click();await tick();
        await ui.nodes.buttons[0].click();await tick();
        assert.ok(ui.nodes.textContent.includes(copy('en',released?'state.stop':'state.unknown')));
        ui.read.click();await tick();
        assert.equal(ui.nodes.buttons.length,Number(released));
        assert.equal(ui.posts().length,1);
        assert.equal(ui.storage.get(key),id);
    }
});

test('late observation and action replies do not cross journals; 404 and shared non-Apply views offer no actions', async () => {
    const id = randomUUID(), first = offer(one, 'return', 'EXACT_PREIMAGE');
    const ui = await fixture({ storage: new Map([[key, id]]) });
    const preview = ui.window.C3RebuildPreview, progress = ui.window.C3RebuildProgress;
    ui.open();
    ui.recover(() => ({ ...response({}, 404), type: 'text/plain' }));
    ui.read.click(); await tick();
    assert.equal(ui.notice.textContent, copy('en', 'unavailable'));
    assert.equal(ui.nodes.buttons.length, 0);
    ui.recover(() => response({ ...observation(id, first), status: 'succeeded' }));
    ui.read.click(); await tick();
    assert.equal(ui.notice.textContent, copy('en', 'readFailed'));
    assert.equal(ui.nodes.buttons.length, 0);
    const late = deferred();
    ui.recover(() => late.promise);
    ui.read.click();
    await progress.observe(randomUUID(), 'preview', () => true);
    late.resolve(response(observation(id, first)));
    await tick();
    assert.equal(ui.pane.hidden, true);
    assert.equal(ui.nodes.buttons.length, 0);
    ui.journal.close(); ui.get('rebuildPreviewCancel').click(); await tick();
    void preview.showApplyUnknown(); ui.open();
    const latePost = deferred();
    ui.recover(() => response(observation(id, first)), () => latePost.promise);
    ui.read.click(); await tick();
    const clicked = ui.nodes.buttons[0].click(); await tick();
    preview.finishApply(id);
    ui.journal.close(); ui.get('rebuildPreviewCancel').click(); await tick();
    const next = preview.beginApply();
    void preview.showApplyUnknown(next); ui.open();
    latePost.resolve(response({ operationId: id, nodeId: one, state: 'completed', reason: 'RETURNED_LOCALLY' }));
    await clicked; await tick();
    assert.match(ui.operation.textContent, new RegExp(next));
    assert.ok(!ui.pane.textContent.includes('RETURNED_LOCALLY'));
    assert.equal(ui.posts().length, 1);
    ui.recover(() => response(observation(next, first)), () => response({ error: '/private/diagnostic' }, 409));
    ui.read.click(); await tick();
    await ui.nodes.buttons[0].click(); await tick();
    assert.ok(ui.nodes.textContent.includes(copy('en', 'state.unknown')));
    assert.ok(!ui.pane.textContent.includes('/private/diagnostic'));
    assert.equal(ui.nodes.buttons.length, 0);
    assert.equal(ui.posts().length, 2);
    for (const args of [{ maintenance: true }, { setup: true }, { observationOnly: true },
        { storage: new Map([['c3.rebuild.pendingDelete', id]]) }, { storage: new Map([['c3.rebuild.pendingReservePreparation', id]]) }]) {
        const another = await fixture(args);
        if (another.pane) assert.equal(another.pane.hidden, true);
        assert.ok(!another.get('rebuildPreviewJournal') || another.get('rebuildPreviewJournal').hidden);
        assert.deepEqual(another.calls, []);
    }
});

test('a new tab discovers operations without its old journal; names, statuses and read-only result survive a lost reply', async () => {
    for (const lang of ['ru','en']) {
        const ui=await fixture({lang}), id=randomUUID(), cursor=randomUUID(), directory='/api/cascade/rebuild/ordinary-recovery';
        const row={nodeId:one,nodeName:'Relay One'}, at=Date.now(), confirmation=offer(one,'complete','LAUNCH_PROVED');
        assert.equal(ui.storage.size,0);
        assert.equal(ui.window.C3RebuildPreview.applyPending(),false);
        const rows=ui.get('rebuildRecoveryDirectoryRows'), more=ui.get('rebuildRecoveryDirectoryMore');
        let observed=0;
        ui.recover(url=>{
            if(url===directory)return response({operations:[{operationId:id,status:'running',updatedAt:at,nodes:[row]}],next:cursor});
            if(url===`${directory}?after=${cursor}`)return response({operations:[],next:null});
            assert.equal(url,target(id));
            return response({operationId:id,status:'running',updatedAt:at,...(!observed&&{unlockAt:at+120000,waitUntil:at+3600000}),nodes:[
                observed++?{...row,...confirmation}:{...row,state:'stop',reason:'STALE_UNLOCK_REQUIRED'},
            ]});
        },()=>{throw Error('fixture: response lost');});
        const disclosure=ui.get('rebuildRecoveryDirectory');
        assert.ok(disclosure);
        disclosure.open=true;disclosure.dispatchEvent(new Event('toggle'));await tick();
        assert.ok(rows.textContent.includes(`${row.nodeName} · ${copy(lang,'node').replace('{id}',one)}`));
        assert.equal(rows.buttons[0].textContent,copy(lang,'inspect'));
        assert.equal(more.hidden,false);
        more.click();await tick();
        assert.equal(ui.get('rebuildRecoveryDirectoryStatus').textContent,copy(lang,'directoryEmpty'));
        ui.get('rebuildRecoveryDirectoryRead').click();await tick();
        rows.buttons[0].click();await tick();
        assert.equal(ui.journal.open,true);
        assert.equal(ui.originalJournal.hidden,true);
        assert.ok(ui.operation.textContent.includes(copy(lang,'recordRunning')));
        assert.ok(ui.notice.textContent.includes(copy(lang,'unlockAt').split('{time}')[0]));
        assert.equal(ui.nodes.buttons.length,0);
        ui.read.click();await tick();
        assert.equal(ui.nodes.buttons[0].textContent,copy(lang,'action.complete'));
        await ui.nodes.buttons[0].click();await tick();
        assert.ok(ui.prompts[0].includes(`${row.nodeName} (${one})`));
        assert.ok(ui.nodes.textContent.includes(copy(lang,'state.unknown')));
        ui.journal.close();await tick();
        assert.equal(ui.originalJournal.hidden,false);
        assert.equal(ui.pane.hidden,true);
        rows.buttons[0].click();await tick();
        assert.equal(ui.nodes.buttons.length,0);
        assert.deepEqual(ui.posts().map(x=>x.path),[`${target(id)}/${one}/complete`]);
        assert.equal(ui.storage.size,0);
    }
});

const directoryPath = '/api/cascade/rebuild/ordinary-recovery';
const deleteRecord = (operationId, nodes) => ({ operationId, kind: 'delete', status: 'running', updatedAt: Date.now(), nodes });
const deleteCopy = (lang, key) => copy(lang, `deleteRecovery.${key}`);

async function openDeleteRecovery(ui, record, get, post) {
    ui.recover(path => path === directoryPath ? response({ operations: [record], next: null }) : get(path), post);
    ui.get('rebuildRecoveryDirectoryRead').click();
    await tick();
    const inspect = ui.get('rebuildRecoveryDirectoryRows').buttons[0];
    assert.ok(inspect);
    inspect.click();
    await tick();
    assert.deepEqual(ui.calls.map(({ method, path }) => [method, path]), [['GET', directoryPath], ['GET', deleteTarget(record.operationId)]]);
    assert.equal(ui.journal.open, true);
    assert.equal(ui.originalJournal.hidden, true);
    assert.equal(ui.pane.hidden, true);
    assert.equal(ui.deletePane.hidden, false);
    return inspect;
}

test('DELETE recovery shows original status, DB outcome and every named node in both locales; release never submits a new DELETE', async () => {
    for (const [lang, linkState] of [['en', 'not-committed'], ['ru', 'committed']]) {
        const ui = await fixture({ lang }), id = randomUUID(), confirmation = randomUUID();
        const record = deleteRecord(id, [{ nodeId: one, nodeName: 'Portal One' }]);
        let nodes = [{ ...record.nodes[0], state: 'completed', reason: 'APPLIED_LOCALLY', profileState: 'after' },
            { nodeId: two, nodeName: 'Bridge Two', state: 'stop', reason: 'DELETE_PEER_AFTER', profileState: 'after' },
            { nodeId: three, nodeName: 'Bridge Three', state: 'stop', reason: 'DELETE_PEER_BEFORE', profileState: 'before' },
            { nodeId: four, nodeName: 'Bridge Four', state: 'stop', reason: 'DELETE_PEER_UNPROVED' }];
        let ready = false;
        await openDeleteRecovery(ui, record, () => response({ ...record, nodes, linkState, linkId: five, ...(ready && { releaseConfirmation: confirmation }) }),
            () => response({ operationId: id, state: 'released', linkState }));
        const { operation, database, next, nodes: roster, release, read } = ui.deleteUi;
        assert.ok(operation.textContent.includes(deleteCopy(lang, 'recordRunning')));
        assert.ok(database.textContent.includes(deleteCopy(lang, `linkState.${linkState}`)));
        assert.ok(database.textContent.includes(five));
        for (const { nodeId, nodeName } of nodes) {
            assert.ok(roster.textContent.includes(nodeId));
            assert.ok(roster.textContent.includes(nodeName));
        }
        for (const code of ['DELETE_PEER_AFTER', 'DELETE_PEER_BEFORE', 'DELETE_PEER_UNPROVED']) {
            assert.ok(roster.textContent.includes(code));
            assert.ok(roster.textContent.includes(deleteCopy(lang, `reason.${code}`)));
        }
        for (const state of ['before', 'after']) assert.ok(roster.textContent.includes(deleteCopy(lang, `profileState.${state}`)));
        assert.equal(release.buttons.length, 0);
        nodes = nodes.map(row => linkState === 'not-committed' && row.profileState === 'before' ? row :
            { ...row, reason: row.state === 'completed' ? 'APPLIED_LOCALLY' : 'DELETE_PEER_AFTER', profileState: 'after' });
        ready = true;
        read.click(); await tick();
        assert.ok(!ui.deletePane.textContent.includes(confirmation));
        const button = release.buttons[0];
        assert.ok(button);
        ui.consent(false);
        await button.click();
        assert.deepEqual(ui.posts(), []);
        assert.ok(!next.textContent.includes(deleteCopy(lang, 'nextPreview')));
        ui.consent(true);
        await button.click();
        assert.deepEqual(ui.posts(), [{ method: 'POST', path: `${deleteTarget(id)}/release`, body: { confirmed: true, confirmation }, csrf }]);
        assert.ok(next.textContent.includes(deleteCopy(lang, linkState === 'committed' ? 'nextNoRepeat' : 'nextPreview')));
        assert.equal(release.buttons.length, 0);
    }
});

test('a pending COMMIT has its own confirmation, leaves the tab guard, and cannot be mistaken for release', async () => {
    for (const lang of ['ru','en']) {
        const ui=await fixture({lang}), id=randomUUID(), fence=randomUUID(), unlock=randomUUID();
        const record=deleteRecord(id,[{nodeId:one,state:'stop',reason:'DELETE_PANEL_UNGUARDED'}]);
        let projection={...record,linkState:'unproved'};
        assert.notEqual(fence,unlock);
        await openDeleteRecovery(ui,record,()=>response(projection),(_path,body)=>{
            if(body.confirmation===fence)return response({operationId:id,state:'commit-fenced'});
            assert.equal(body.confirmation,unlock);
            return response({operationId:id,state:'released',linkState:'not-committed'});
        });
        const {read,release,nodes,next,status}=ui.deleteUi;
        assert.ok(nodes.textContent.includes(deleteCopy(lang,'reason.DELETE_PANEL_UNGUARDED')));
        assert.equal(release.buttons.length,0);
        projection={...projection,nodes:[{nodeId:one,state:'stop',reason:'DELETE_PANEL_BOOT_CHANGED'}]};
        read.click(); await tick();
        assert.ok(nodes.textContent.includes(deleteCopy(lang,'reason.DELETE_PANEL_BOOT_CHANGED')));
        assert.equal(release.buttons.length,0);
        projection={...record,linkState:'unproved',fencePending:true,releaseConfirmation:fence,
            nodes:[{nodeId:one,state:'stop',reason:'DELETE_PEER_AFTER',profileState:'after'}]};
        read.click(); await tick();
        assert.equal(release.buttons[0].textContent,deleteCopy(lang,'fenceCommit'));
        await release.buttons[0].click();
        assert.equal(status.textContent,deleteCopy(lang,'commitFenced'));
        assert.equal(release.buttons.length,0);
        assert.ok(!next.textContent.includes(deleteCopy(lang,'released')));
        projection={...projection,linkState:'not-committed',fencePending:undefined,releaseConfirmation:unlock};
        read.click(); await tick();
        assert.equal(release.buttons[0].textContent,deleteCopy(lang,'release'));
        await release.buttons[0].click();
        assert.ok(next.textContent.includes(deleteCopy(lang,'nextPreview')));
        assert.deepEqual(ui.posts().map(x=>[x.path,x.body.confirmation]),[[`${deleteTarget(id)}/release`,fence],[`${deleteTarget(id)}/release`,unlock]]);
    }
});

test('DELETE recovery rejects stale or unbound offers and reopens lost node and release replies with GET only', async () => {
    const ui = await fixture(), id = randomUUID(), linkState = 'not-committed';
    const record = deleteRecord(id, [{ nodeId: one, nodeName: 'Relay One' }, { nodeId: two, nodeName: 'Bridge Two' }]);
    const privateText = '<img src=/private/key onerror=secret()>', late = deferred();
    let read = () => response({ ...record, kind: undefined, linkState, releaseConfirmation: randomUUID(), nodes: [offer(one, 'return', 'EXACT_PREIMAGE')] });
    const inspect = await openDeleteRecovery(ui, record, () => read(), path => {
        if (path.endsWith('/release')) return late.promise;
        throw new Error('fixture: reply lost');
    });
    const { nodes, read: refresh, release, next, status } = ui.deleteUi;
    assert.equal(status.textContent, copy('en', 'readFailed'));
    assert.deepEqual([...nodes.buttons, ...release.buttons], []);
    read = () => response({ ...record, linkState: 'unproved', releaseConfirmation: randomUUID(),
        nodes: [{ nodeId: one, state: 'stop', reason: 'DELETE_DATABASE_UNPROVED' }, offer(two, 'restart', 'MAIN_PREDECESSOR')] });
    refresh.click(); await tick();
    assert.ok(nodes.textContent.includes('DELETE_DATABASE_UNPROVED'));
    assert.deepEqual([...nodes.buttons, ...release.buttons], []);

    const available = () => response({ ...record, linkState, releaseConfirmation: randomUUID(),
        nodes: [{ ...offer(one, 'return', 'EXACT_PREIMAGE'), detail: privateText }, offer(two, 'restart', 'MAIN_PREDECESSOR')] });
    read = available;
    refresh.click(); await tick();
    const stale = nodes.buttons[0];
    const current = available();
    read = () => current;
    refresh.click(); await tick();
    await stale.click();
    assert.deepEqual(ui.posts(), []);
    assert.ok(!ui.deletePane.textContent.includes(privateText));
    await nodes.buttons[0].click();
    assert.ok(nodes.textContent.includes(copy('en', 'state.unknown')));
    assert.deepEqual(ui.posts(), [{ method: 'POST', path: `${deleteTarget(id)}/${one}/return`,
        body: { confirmed: true, confirmation: current.data.nodes[0].confirmation }, csrf }]);
    assert.equal(release.buttons.length, 0);
    ui.journal.close(); await tick();
    read = available;
    inspect.click(); await tick();
    assert.deepEqual(nodes.buttons.map(button => button.textContent), [copy('en', 'action.restart')]);

    const send = release.buttons[0].click();
    await tick();
    ui.journal.close(); await tick();
    inspect.click(); await tick();
    assert.equal(release.buttons.length, 0);
    late.reject(new Error('fixture: release reply lost after close'));
    await send;
    assert.ok(!next.textContent.includes(deleteCopy('en', 'nextPreview')));
    read = () => response({ ...record, status: 'unknown', linkState, released: true, nodes: [] });
    refresh.click(); await tick();
    assert.ok(next.textContent.includes(deleteCopy('en', 'nextPreview')));
    assert.equal(release.buttons.length, 0);
    assert.equal(nodes.buttons.length, 0);
    assert.equal(ui.posts().length, 2);
    assert.deepEqual(ui.posts().map(({ path }) => path), [`${deleteTarget(id)}/${one}/return`, `${deleteTarget(id)}/release`]);
    assert.equal(ui.storage.size, 0);
});

test('DELETE release withholds follow-up on a typed unknown, stop, wrong ID or contradictory disposition', async () => {
    for (const [properties, refused] of [
        [{ state: 'unknown', reason: 'DELETE_RELEASE_UNKNOWN' }, false],
        [{ state: 'stop', reason: 'DELETE_RELEASE_UNPROVED' }, true],
        [{ state: 'stop', reason: 'DELETE_PANEL_BOOT_CHANGED' }, true],
        [{ operationId: randomUUID(), state: 'released', linkState: 'not-committed' }, false],
        [{ state: 'released', linkState: 'committed' }, false],
    ]) {
        const ui = await fixture(), id = randomUUID();
        const record = deleteRecord(id, [{ nodeId: one, nodeName: 'Portal One' }]);
        const readback = () => response({ ...record, nodes: [{ ...record.nodes[0], state: 'completed', reason: 'APPLIED_LOCALLY' }],
            linkState: 'not-committed', releaseConfirmation: randomUUID() });
        const inspect = await openDeleteRecovery(ui, record, readback, () => response({ operationId: id, ...properties }));
        const { release, status, next } = ui.deleteUi;
        const obsolete = release.buttons[0];
        ui.journal.close();
        ui.meterButton.click(); // The native close callback can still be queued.
        await obsolete.click();
        assert.deepEqual(ui.posts(), []);
        ui.journal.close(); await tick();
        inspect.click(); await tick();
        await release.buttons[0].click();
        assert.ok(status.textContent.includes(deleteCopy('en', refused ? 'releaseRefused' : 'releaseUnknown')));
        if (refused) assert.ok(status.textContent.includes(deleteCopy('en', `reason.${properties.reason}`)));
        assert.ok(!next.textContent.includes(deleteCopy('en', 'nextPreview')));
        ui.journal.close(); await tick();
        inspect.click(); await tick();
        assert.equal(release.buttons.length, 0);
        assert.equal(ui.posts().length, 1);
    }
});

test('DELETE node recovery discards prior-session tickets and preserves a bound local completion without treating it as release', async () => {
    const ui = await fixture(), id = randomUUID(), nextCsrf = 'y'.repeat(43);
    const record = deleteRecord(id, [{ nodeId: one, nodeName: 'Portal One' }]);
    let proof = offer(one, 'complete', 'LAUNCH_PROVED');
    await openDeleteRecovery(ui, record, () => response({ ...record, nodes: [proof], linkState: 'not-committed' }), () =>
        response({ operationId: id, nodeId: one, state: 'completed', reason: 'APPLIED_LOCALLY', profileState: 'after' }));
    const { nodes, next, release } = ui.deleteUi;
    const obsolete = nodes.buttons[0];
    ui.window._networkCsrfToken = nextCsrf;
    await obsolete.click();
    assert.deepEqual(ui.posts(), []);
    assert.equal(ui.prompts.length, 0);
    ui.journal.close(); await tick();
    proof = offer(one, 'complete', 'LAUNCH_PROVED');
    ui.get('rebuildRecoveryDirectoryRead').click(); await tick();
    ui.get('rebuildRecoveryDirectoryRows').buttons[0].click(); await tick();
    await nodes.buttons[0].click();
    assert.deepEqual(ui.posts(), [{ method: 'POST', path: `${deleteTarget(id)}/${one}/complete`,
        body: { confirmed: true, confirmation: proof.confirmation }, csrf: nextCsrf }]);
    assert.ok(nodes.textContent.includes(copy('en', 'result.APPLIED_LOCALLY')));
    assert.ok(nodes.textContent.includes(deleteCopy('en', 'profileState.after')));
    assert.ok(next.textContent.includes(deleteCopy('en', 'waitForRelease')));
    assert.equal(release.buttons.length, 0);
});

test('only exact released DELETE recovery clears the matching original tab guard for a fresh Preview', async () => {
    const id = randomUUID(), pendingDelete = 'c3.rebuild.pendingDelete';
    const ui = await fixture({ storage: new Map([[pendingDelete, id]]) });
    const unknownDialog = ui.get('rebuildPreview');
    if (unknownDialog.open) { ui.get('rebuildPreviewCancel').click(); await tick(); }
    const record = deleteRecord(id, [{ nodeId: one, nodeName: 'Portal One' }]);
    const preview = ui.window.C3RebuildPreview;
    let reply = { ...record, linkState: 'not-committed' };
    await openDeleteRecovery(ui, record, () => response(reply));
    const { read } = ui.deleteUi;
    assert.equal(preview.applyPending(), true);
    reply = { ...reply, operationId: randomUUID(), released: true, nodes: [] };
    read.click(); await tick();
    assert.equal(preview.applyPending(), true);
    reply = { ...reply, operationId: id };
    read.click(); await tick();
    assert.equal(preview.applyPending(), false);
    assert.equal(ui.storage.has(pendingDelete), false);
    assert.deepEqual(ui.posts(), []);
});
