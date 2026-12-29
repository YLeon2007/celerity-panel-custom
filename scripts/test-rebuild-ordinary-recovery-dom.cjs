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
    const originalJournal = html.includes('data-original-journal') ? new Element('div') : null;
    journal.querySelector = selector => ({ tbody: body, '[data-operation-empty]': new Element('p'), '[data-ordinary-recovery]': pane,
        '[data-original-journal]': originalJournal })[selector];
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
            } else if (/\/ordinary-recovery$/.test(path) && method === 'GET') reply = await recoveryGet?.(path);
            else if (/\/ordinary-recovery\//.test(path) && method === 'POST') reply = await recoveryPost?.(path);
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
    return { window, storage, get, meter, meterButton, journal, originalJournal, pane, operation, read, nodes, notice, calls, prompts, open, recover, originalApply,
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
