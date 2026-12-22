'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setImmediate: tick } = require('node:timers/promises');
const { test } = require('node:test');
const vm = require('node:vm');
const ejs = require('ejs');
const { t } = require('../src/middleware/i18n');

const root = join(__dirname, '..');
const source = 'js/broadcast-updates.js';
const endpoint = '/panel/broadcast-updates';
const nodeIds = ['a'.repeat(24), 'b'.repeat(24), 'c'.repeat(24)];
const operationId = '59a0d308-2ae7-4690-aa97-87835fdd1ef4';
const otherId = '44fae99f-1ac7-4a17-bb29-5f79bd52e38c';
const csrf = 'fixture-csrf';
const dto = (overrides = {}) => ({ operationId, kind: 'xray', status: 'running', progress: 36, rows: [], ...overrides });
const response = (body, status = 200) => Response.json(body, { status });
const reply = (operation, status) => response({ operation }, status);
const locale = lang => require(`../src/locales/${lang}.json`);
async function render(lang = 'en', nodes = nodeIds.map((_id, i) => ({ _id, name: `Node ${i + 1}` }))) {
    return ejs.renderFile(join(root, 'views/broadcast-terminal.ejs'), {
        lang, csrfToken: csrf, nodes, t: key => t(key, lang),
    });
}

class Element {
    constructor(tag = '') { this.tagName = tag.toUpperCase(); this.dataset = {}; this.listeners = {}; this.children = []; this.value = ''; }
    addEventListener(name, fn) { this.listeners[name] = fn; }
    fire(name, fields = {}) { return this.listeners[name]?.({ preventDefault() {}, currentTarget: this, ...fields }); }
    setAttribute(k, v) { this[k] = String(v); }
    removeAttribute(k) { delete this[k]; }
    getAttribute(k) { return this[k] ?? null; }
    replaceChildren(...children) { this.children = children; }
    append(...children) { this.children.push(...children); }
    showModal() { this.open = true; }
    close() { this.open = false; }
    reportValidity() { return true; }
    focus() {}
}
async function mount({ lang = 'en', storage = new Map(), respond } = {}) {
    const html = await render(lang);
    assert.ok(/<section\b[^>]*id="broadcastUpdates"/.test(html), 'rendered managed update panel');
    const bytes = readFileSync(join(root, 'public', source), 'utf8');
    const version = createHash('sha256').update(bytes).digest('hex').slice(0, 16);
    assert.ok(html.includes(`/${source}?v=${version}"`), 'template selects exact browser asset');
    assert.match(html, /class="rebuild-progress-meter"/);
    const names = ['broadcastUpdates', 'broadcastUpdateXray', 'broadcastUpdateAgent', 'broadcastUpdateDialog',
        'broadcastUpdateForm', 'broadcastUpdateCanary', 'broadcastUpdateWave', 'broadcastUpdateVersion',
        'broadcastUpdateConfirm', 'broadcastUpdateCancel', 'broadcastUpdateTitle', 'broadcastUpdateSelection',
        'broadcastUpdateResult', 'broadcastUpdateRows', 'broadcastUpdateMessage', 'broadcastUpdateRefresh', 'nodeSelector'];
    const dom = Object.fromEntries(names.map(name => [name, new Element()]));
    const selectors = Object.fromEntries(['progress', '[data-progress-percent]', '[data-progress-text]'].map(k => [k, new Element()]));
    const entities = { '&#34;': '"', '&#39;': "'", '&amp;': '&', '&lt;': '<', '&gt;': '>' };
    const words = html.match(/id="broadcastUpdates"[^>]*data-words="([^"]+)"/)[1];
    dom.broadcastUpdates.dataset = { csrfToken: csrf, words: words.replace(/&#34;|&#39;|&amp;|&lt;|&gt;/g, value => entities[value]) };
    dom.broadcastUpdateResult.querySelector = key => selectors[key];
    const chips = nodeIds.map((id, i) => ({ selected: true, dataset: { nodeId: id }, querySelector: () => ({ textContent: `Node ${i + 1}` }) }));
    dom.nodeSelector.querySelectorAll = () => chips.filter(chip => chip.selected);
    const calls = [], timers = new Map();
    let timerId = 0;
    const context = {
        AbortSignal,
        document: { getElementById: name => dom[name], createElement: tag => new Element(tag) },
        sessionStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value),
            removeItem: key => storage.delete(key) },
        setTimeout: (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId; },
        clearTimeout: id => timers.delete(id),
        fetch: (url, options) => { calls.push([url, options]); return respond(url, options); },
    };
    vm.runInNewContext(bytes, context, { filename: source });
    await tick();
    return { ...dom, calls, chips, meter: selectors.progress, percent: selectors['[data-progress-percent]'],
        stage: selectors['[data-progress-text]'], storage, poll: async () => {
            const [id, timer] = [...timers][0]; timers.delete(id); timer.fn(); await tick();
        } };
}

if (require.main === module) {
test('restores current operation, shows shared progress, and reload uses the original ID', async () => {
    const initial = await mount({ respond: (url, options) => {
        assert.equal(url, endpoint + '/current');
        assert.equal(options.method, 'GET');
        return reply(dto());
    } });
    assert.equal(initial.broadcastUpdateResult.hidden, false);
    assert.equal(initial.broadcastUpdateResult.dataset.operationId, operationId);
    assert.equal(initial.meter.value, 36);
    assert.equal(initial.percent.textContent, '36%');
    assert.equal(initial.broadcastUpdateXray.disabled, true);
    const restored = await mount({ storage: initial.storage, respond: (url, options) => {
        assert.equal(url, `${endpoint}/${operationId}`);
        assert.equal(options.method, 'GET');
        return reply(dto({ progress: 63 }));
    } });
    assert.deepEqual(restored.calls.map(([url]) => url), [`${endpoint}/${operationId}`]);
    assert.equal(restored.percent.textContent, '63%');
});

test('confirmed update sends the selected subset once; a 202 for a different roster is not accepted', async () => {
    const ack = Promise.withResolvers();
    let recovery = null;
    const mounted = await mount({ respond: (url, options) => options.method === 'POST' ? ack.promise : reply(recovery) });
    mounted.chips[0].selected = false;
    mounted.nodeSelector.fire('broadcast-selection-change');
    mounted.broadcastUpdateXray.fire('click');
    assert.equal(mounted.broadcastUpdateCanary.value, '');
    assert.equal(mounted.broadcastUpdateConfirm.disabled, true);
    assert.equal(mounted.broadcastUpdateWave.value, '1');
    assert.equal(mounted.broadcastUpdateWave.max, '2');
    assert.deepEqual(mounted.broadcastUpdateCanary.children.map(option => option.value), ['', ...nodeIds.slice(1)]);
    await mounted.broadcastUpdateForm.fire('submit');
    assert.equal(mounted.calls.length, 1);
    mounted.broadcastUpdateCanary.value = nodeIds[2];
    mounted.broadcastUpdateCanary.fire('change');
    assert.equal(mounted.broadcastUpdateConfirm.disabled, false);
    mounted.broadcastUpdateWave.value = '3';
    await mounted.broadcastUpdateForm.fire('submit');
    assert.equal(mounted.calls.length, 1);
    mounted.broadcastUpdateWave.value = '2';
    const sent = mounted.broadcastUpdateForm.fire('submit');
    void mounted.broadcastUpdateForm.fire('submit');
    assert.equal(mounted.calls.length, 2);
    const [url, request] = mounted.calls[1];
    assert.equal(url, endpoint);
    assert.equal(request.headers['X-CSRF-Token'], csrf);
    assert.equal(request.credentials, 'same-origin');
    assert.deepEqual(JSON.parse(request.body), { kind: 'xray', nodeIds: nodeIds.slice(1), canaryId: nodeIds[2], waveSize: 2 });
    ack.resolve(reply(dto({ operationId: otherId, rows: [{ nodeId: nodeIds[0] }] }), 202));
    await sent;
    await tick();
    assert.notEqual(mounted.broadcastUpdateResult.dataset.operationId, otherId, 'stale acceptance must not bind another roster');
    assert.equal(mounted.broadcastUpdateMessage.textContent, locale('en').broadcast.updates.outcomeUnknown);
    assert.equal(mounted.broadcastUpdateXray.disabled, true);
    assert.equal(mounted.calls.filter(([, options]) => options.method === 'POST').length, 1);

    // A reload after an unconfirmed reply performs a current read, not a replay.
    const reloaded = await mount({ storage: mounted.storage, respond: (url, options) => {
        assert.equal(url, endpoint + '/current');
        assert.equal(options.method, 'GET');
        return reply(null);
    } });
    assert.equal(reloaded.broadcastUpdateXray.disabled, true);
    recovery = dto({ rows: nodeIds.slice(1).map(nodeId => ({ nodeId })) });
    await mounted.broadcastUpdateRefresh.fire('click');
    assert.equal(mounted.broadcastUpdateResult.dataset.operationId, operationId);
});

test('all locales render every row status and safe reason; unknown values never become text or attributes', async () => {
    const statuses = ['queued', 'running', 'skipped', 'succeeded', 'failed', 'rolled-back', 'unknown', 'stopped'];
    const reasonCodes = Object.keys(locale('en').broadcast.updates.reason);
    const rows = reasonCodes.map((reason, i) => ({ nodeId: String(i + 1).padStart(24, '0'), nodeName: '<img id="untrusted">',
        currentVersion: 'secret://raw-version', targetVersion: '1.6.91', status: statuses[i % statuses.length], reason }));
    rows.push({ nodeId: 'f'.repeat(24), nodeName: null, status: { toString: null }, reason: 'constructor', privateLog: 'do not render' });
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const words = locale(lang).broadcast.updates;
        assert.deepEqual(Object.keys(words.reason), reasonCodes);
        assert.deepEqual(Object.keys(words.status), statuses);
        const mounted = await mount({ lang, respond: () => reply(dto({ kind: 'agent', status: 'unknown', progress: null, rows })) });
        assert.equal(mounted.percent.textContent, '');
        assert.equal(mounted.broadcastUpdateAgent.disabled, true);
        assert.equal(mounted.broadcastUpdateRows.children.length, rows.length);
        const cells = mounted.broadcastUpdateRows.children.map(tr => tr.children.map(cell => cell.textContent));
        for (const [i, reason] of reasonCodes.entries()) assert.deepEqual(cells[i], ['<img id="untrusted">', words.emptyValue, '1.6.91',
            words.status[rows[i].status], words.reason[reason]]);
        assert.deepEqual(cells.at(-1), [words.unnamedNode, words.emptyValue, words.emptyValue, words.status.unknown, words.otherReason]);
    }
});
}

module.exports = { render, root, endpoint, nodeIds, operationId, otherId, csrf, dto };
