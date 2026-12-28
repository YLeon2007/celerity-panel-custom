'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { runInNewContext } = require('node:vm');
const { escapeXML, renderFile } = require('ejs');
const { t } = require('../../middleware/i18n');
const { codes: logCodes } = require('../../services/setupOperationLog');

const root = join(__dirname, '../../..');
const wizard = join(root, 'views/wizard.ejs');
const taskId = '2ed74f17-6a2c-49ba-924e-8a9bbe1dda18';
const defaults = { hyPort: 443, hyDomain: 'panel.fixture.invalid', xrayPort: 8443 };

for (const lang of ['ru', 'en', 'zh-CN']) test(`shipped wizard entry, scoped progress and cache keys (${lang})`, async () => {
    const words = key => t(key, lang);
    const common = { lang, t: words, csrfToken: 'fixture-csrf', defaults, panelDomain: defaults.hyDomain };
    const form = await renderFile(wizard, { ...common, step: 'self-host', canPrepareCards: true });
    const actions = [...form.matchAll(/<button\b[^>]*name="selfHostAction" value="([^"]+)"[^>]*>([\s\S]*?)<\/button>/g)];
    assert.deepEqual(actions.map(group => group[1]), ['setup', 'save-cards']);
    for (const [group, key] of [[actions[0], 'setupInWizard'], [actions[1], 'saveCards']]) {
        assert.notEqual(words(`wizard.${key}`), `wizard.${key}`);
        assert.ok(group[2].includes(escapeXML(words(`wizard.${key}`))));
    }
    assert.doesNotMatch(form, /<input[^>]*name="selfHostAction"/);
    const classic = await renderFile(wizard, { ...common, step: 'scenario', canPrepareCards: false });
    assert.match(classic, /value="self-host"/);
    assert.doesNotMatch(classic, /name="selfHostAction"/);
    assert.ok(classic.includes(escapeXML(words('wizard.classicManualHint'))));
    const classicForm = await renderFile(wizard, { ...common, step: 'self-host', canPrepareCards: false });
    assert.deepEqual([...classicForm.matchAll(/name="selfHostAction" value="([^"]+)"/g)].map(match => match[1]), ['save-cards']);
    assert.ok(classicForm.includes(escapeXML(words('wizard.classicSaveOnlyHint'))));

    const html = await renderFile(wizard, { ...common, step: 'progress', taskId });
    assert.ok(html.includes(`data-task-id="${taskId}"`));
    assert.match(html, /id="setupIdentityDialog"/);
    assert.doesNotMatch(html, /id="setupIdentityCard"|name="ssh\./);
    assert.match(html, /id="rebuildOperationProgress"[^>]*data-maintenance="1"/s);
    assert.ok(html.includes(`<details data-setup-live-log hidden>\n        <summary>${escapeXML(words('nodes.setupLiveLog.title'))}</summary>`));
    assert.ok(html.includes(`<details data-wizard-node-log>\n                    <summary>${escapeXML(words('nodes.setupLiveLog.title'))}</summary>`));
    assert.ok(html.includes(`<p data-wizard-node-log-empty>${escapeXML(words('nodes.setupLiveLog.empty'))}</p>`));
    const meterWords = html.match(/id="rebuildOperationProgress"[^>]*data-words="([^"]+)"/s)[1];
    const logWords = JSON.parse(meterWords.replace(/&#34;/g, '"').replace(/&#39;/g, "'")
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')).setupLog;
    assert.deepEqual(Object.keys(logWords).sort(), logCodes.slice().sort());
    for (const code of logCodes) {
        assert.equal(logWords[code], words(`nodes.setupLiveLog.${code}`));
        assert.notEqual(logWords[code], `nodes.setupLiveLog.${code}`);
    }
    const tags = [...html.matchAll(/(?:src|href)="(\/(?:js|css)\/[\w-]+?\.(?:js|css))\?v=([^"\s]+)"/g)];
    assert.deepEqual(tags.map(([, url]) => url).sort(), [
        '/css/rebuild-progress.css', '/js/maintenance-progress.js', '/js/node-setup-identity.js',
        '/js/rebuild-operation-progress.js', '/js/wizard-setup.js',
    ]);
    for (const [, url, key] of tags) assert.equal(key,
        createHash('sha256').update(readFileSync(join(root, 'public', url))).digest('hex').slice(0, 16), url);
    const hostile = '"><script>unsafe fixture</script>';
    const escaped = await renderFile(wizard, { ...common, step: 'progress', taskId: hostile, csrfToken: hostile });
    assert.ok(escaped.includes(`data-task-id="${escapeXML(hostile)}"`));
    assert.ok(!escaped.includes(hostile));
});

test('shipped wizard on reload never treats SSE or unverified status as an acknowledgement', async () => {
    const origin = 'http://wizard.fixture.invalid', path = `/panel/wizard/progress/${taskId}`, id = 'a'.repeat(24);
    const marker = `c3.wizard.pending:${taskId}`, url = 'https://subscription.fixture.invalid/sub/fake';
    const stored = new Map([[marker, JSON.stringify({ id, wasFailed: false, admitted: true })]]);
    const controls = new Map(), requests = [], painted = [];
    const element = () => {
        const children = new Map();
        return { dataset: {}, addEventListener() {}, appendChild() {}, replaceChildren() {}, removeAttribute(key) { delete this[key]; },
            querySelector(selector) {
                if (selector === '[data-wizard-start]') return null;
                if (!children.has(selector)) children.set(selector, element());
                return children.get(selector);
            } };
    };
    const meter = { ...element(), dataset: { taskId, csrf: 'fixture-csrf', words: JSON.stringify({ running: 'running', succeeded: 'done' }) },
        querySelector(key) { if (!controls.has(key)) controls.set(key, element()); return controls.get(key); } };
    meter.querySelector('[data-wizard-node-template]').content = { firstElementChild: { cloneNode: element } };
    const progress = { operationId: taskId, kind: 'onboarding-wizard', status: 'running', current: { step: 'agent-install' }, events: [] };
    const status = state => ({ taskId, state, nodes: [{ id, type: 'xray', state }], progress: { ...progress, status: 'succeeded' },
        subscription: { url } });
    let receive, onClosed, closes = 0, connects = 0, poll, get = withResolversForTest();
    runInNewContext(readFileSync(join(root, 'public/js/wizard-setup.js'), 'utf8'), {
        AbortController, AbortSignal, URL, location: { origin }, performance: { now: () => 0 },
        clearTimeout() {}, setTimeout(fn) { poll = fn; },
        sessionStorage: { getItem: key => stored.get(key), removeItem: key => stored.delete(key), setItem: (key, value) => stored.set(key, value) },
        window: { addEventListener() {}, C3Maintenance: { paint: row => painted.push(row.status) },
            C3RebuildProgress: { setupEvents(address, callback, disconnected) {
                assert.equal(address, `${path}/events`); connects++; receive = callback;
                onClosed = disconnected;
                return () => { closes++; };
            } } },
        document: { getElementById: () => meter, createElement: element },
        async fetch(address, { method }) {
            requests.push([method, address]);
            const data = await get.promise;
            return { url: address, status: 200, headers: { get: () => 'application/json' }, json: async () => data };
        },
    });
    receive({ ...progress, operationId: 'wrong-id' });
    receive({ ...progress, status: 'succeeded', subscription: { url } });
    assert.deepEqual(painted, []);
    receive(progress);
    assert.deepEqual(painted, ['running']);
    assert.ok(stored.has(marker));
    const stale = receive;
    assert.equal(typeof onClosed, 'function', 'permanent SSE closure notifies the caller');
    onClosed();
    get.resolve(status('running'));
    await tick();
    assert.deepEqual(painted, ['running', 'running']);
    assert.equal(meter.querySelector('[data-subscription]').href, undefined);
    assert.ok(stored.has(marker));
    assert.equal(connects, 2);
    get = withResolversForTest();
    poll();
    get.resolve(status('succeeded'));
    await tick();
    assert.deepEqual(painted, ['running', 'running', 'succeeded']);
    assert.equal(meter.querySelector('[data-subscription]').href, url);
    assert.equal(stored.has(marker), false);
    assert.equal(closes, 1);
    stale(progress);
    receive(progress);
    assert.deepEqual(painted, ['running', 'running', 'succeeded']);
    assert.deepEqual(requests, Array.from({ length: 2 }, () => ['GET', `${origin}${path}/status`]));
});

test('shipped wizard renders an allowlisted finish code from task status, not server-supplied text', async () => {
    const lang = 'zh-CN';
    const html = await renderFile(wizard, { lang, t: key => t(key, lang), csrfToken: 'fixture-csrf', step: 'progress', taskId });
    const rawWords = html.match(/id="wizard-setup"[^>]*data-words="([^"]+)"/s)[1]
        .replaceAll('&#34;', '"').replaceAll('&#39;', "'").replaceAll('&amp;', '&');
    const control = () => ({ dataset: {}, addEventListener() {}, appendChild() {}, replaceChildren() {}, removeAttribute() {}, remove() {},
        querySelector: () => control() });
    const children = new Map();
    const rootElement = { dataset: { taskId, csrf: 'fixture-csrf', words: rawWords }, querySelector(key) {
        if (!children.has(key)) children.set(key, control());
        return children.get(key);
    } };
    rootElement.querySelector('[data-wizard-node-template]').content = { firstElementChild: { cloneNode: control } };
    const requests = [];
    runInNewContext(readFileSync(join(root, 'public/js/wizard-setup.js'), 'utf8'), {
        AbortController, AbortSignal, URL, location: { origin: 'http://wizard.fixture.invalid' }, performance: { now: () => 0 },
        clearTimeout() {}, setTimeout() {}, window: { addEventListener() {} }, sessionStorage: { getItem() {} },
        document: { getElementById: id => id === 'wizard-setup' ? rootElement : null },
        async fetch(url, { method }) {
            requests.push(method);
            return { url, status: 200, headers: { get: () => 'application/json' }, json: async () => ({
                taskId, state: 'failed', nodes: [{ id: 'a'.repeat(24), type: 'xray', state: 'succeeded' }],
                finishCode: 'USER_ID_CASE_CONFLICT', finishRetryAllowed: true, error: 'not-for-rendering',
            }) };
        },
    });
    await tick();
    assert.equal(children.get('[data-wizard-status]').textContent, '此用户 ID 已存在（不区分大小写）。请选择其他 ID。');
    assert.equal(children.get('[data-wizard-finish]').hidden, false);
    assert.equal(children.get('[data-wizard-subscription]').hidden, true);
    assert.deepEqual(requests, ['GET']);
});
