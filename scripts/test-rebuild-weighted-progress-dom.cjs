'use strict';
const withResolversForTest = require('./test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const test = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { createHash, randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ejs = require('ejs');
const root = path.join(__dirname, '..');

async function setup(lang = 'ru') {
    const file = 'js/rebuild-operation-progress.js';
    const sheet = 'css/rebuild-progress.css';
    const locale = require(`../src/locales/${lang}.json`);
    const html = await ejs.renderFile(path.join(root, 'views/partials/rebuild-operation-progress.ejs'), {
        lang, t: key => key.split('.').reduce((o, k) => o?.[k], locale) ?? key,
    });
    const asset = name => readFileSync(path.join(root, 'public', name), 'utf8');
    for (const name of [file, sheet]) {
        assert.ok(html.includes(`/${name}?v=${createHash('sha256').update(asset(name)).digest('hex').slice(0,16)}"`));
    }
    assert.match(html, /<div class="rebuild-progress-track">\s*<progress[^>]+>[^]*?<span data-progress-percent>/);
    const raw = html.match(/data-words="([^"]+)"/)[1];
    const element = () => ({ dataset: {}, addEventListener() {}, removeAttribute(k) { delete this[k]; } });
    const bar = element(), status = element(), stage = element(), percent = element(), wait = element();
    const observation = { ...element(), textContent: '' };
    const logRows = { replaceChildren(...items) { this.items = items; } };
    const log = { ...element(), querySelector: k => k === 'ol' ? logRows : element() };
    const meter = { ...element(), lang, dataset: { words: raw.replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&') },
        querySelector: k => ({ progress: bar, '[data-operation-status]': status, '[data-progress-text]': stage,
            '[data-progress-percent]': percent, '[data-progress-wait]': wait, '[data-setup-live-log]': log,
            '[data-setup-observation]': observation })[k] ?? element() };
    const journal = { querySelector: k => k === 'tbody' ? { replaceChildren() {}, closest: () => element() } : element() };
    const window = { crypto: { randomUUID } }, urls = [], timers = new Map(), streams = [];
    class FixtureEventSource {
        static CONNECTING = 0;
        static OPEN = 1;
        static CLOSED = 2;
        readyState = FixtureEventSource.OPEN;
        constructor(url) { this.url = url; this.listeners = new Map(); streams.push(this); }
        addEventListener(name, receive) { this.listeners.set(name, receive); }
        message(detail) { this.listeners.get('setup-progress')?.({ origin: 'http://fixture.invalid', data: JSON.stringify(detail) }); }
        open() { this.readyState = FixtureEventSource.OPEN; this.listeners.get('open')?.(); }
        error(state) { this.readyState = state; this.listeners.get('error')(); }
        close() { this.readyState = FixtureEventSource.CLOSED; this.closed = true; }
    }
    let detail, responseStatus, unreadable, elapsed = 0, next = 0;
    const started = Date.now();
    class FixtureDate extends Date { static now() { return started + elapsed; } }
    const sandbox = { window, AbortSignal, EventSource: FixtureEventSource, Date: FixtureDate, URL, performance: { now: () => elapsed }, location: { origin: 'http://fixture.invalid' },
        setTimeout: (fn, ms) => { const id = ++next; timers.set(id, { fn, ms }); return id; },
        clearTimeout: id => timers.delete(id),
        document: { getElementById: k => k === 'rebuildOperationProgress' ? meter : journal, createElement: element },
        fetch(url, options) {
            assert.equal(options.method, 'GET');
            urls.push(url);
            return Promise.resolve({ status: responseStatus ?? (detail ? 200 : 404), url, redirected: false,
                headers: { get: () => 'application/json' }, json: async () => {
                    if (unreadable) throw new SyntaxError('truncated journal');
                    return structuredClone(detail);
                } });
        },
    };
    vm.runInNewContext(asset(file), sandbox, { filename: file });
    const { C3RebuildProgress: progress } = window;
    function state(operationId, kind, step, n, count, pct, status = 'running') {
        detail = { operationId, kind, status, current: { step, nodeName: 'Relay 1', index: 1, count: 1 }, events: [],
            completed: 1, total: 5, percent: 20, work: { stepNumber: n, stepCount: count, percent: pct,
                startedAt: new Date(Date.now() - 8000).toISOString() } };
    }
    const advance = async (ms = 750) => {
        elapsed += ms;
        for (const [id, timer] of timers) if (timer.ms === 750) { timers.delete(id); timer.fn(); }
        await tick();
    };
    const respond = (body, status, badJson = false) => { detail = body; responseStatus = status; unreadable = badJson; };
    return { html, meter, bar, status, stage, percent, wait, observation, log, logRows, progress, state, advance, respond, urls, streams };
}

test('Setup interruption is distinct from the last confirmed stage and never settles on an SSE frame', async () => {
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const p = await setup(lang), id = randomUUID(), nodeId = 'a'.repeat(24), settled = [];
        const current = { step: 'core-install', index: 1, count: 1 };
        const detail = { operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 40,
            completed: 2, total: 5, current, events: [] };
        p.respond(detail);
        p.progress.watchSetup(id, nodeId, value => settled.push(value));
        await tick();
        const [stream] = p.streams;
        stream.open();
        p.respond(undefined, 503);
        await p.advance();
        stream.error(stream.constructor.CONNECTING);
        assert.match(p.html, /data-setup-observation[^>]*role="status"/);
        const { observationInterrupted, observationLast } = require(`../src/locales/${lang}.json`).network.rebuildProgress;
        assert.ok(observationInterrupted && observationLast);
        assert.ok(p.observation.textContent.includes(observationInterrupted));
        assert.ok(p.observation.textContent.includes(observationLast.split('{time}')[0]));
        assert.match(p.observation.textContent, /\d/u);
        const interrupted = p.observation.textContent;
        assert.equal(p.meter.dataset.status, 'running');
        assert.equal(p.percent.textContent, '40%');
        const success = { ...detail, status: 'succeeded', percent: 100, completed: 5,
            current: { step: 'finish', index: 1, count: 1 } };
        stream.message(success);
        stream.message({ ...detail, operationId: randomUUID() });
        await p.advance();
        assert.equal(p.observation.textContent, interrupted);
        assert.deepEqual(settled, []);
        stream.open(); // Last-Event-ID can suppress the first snapshot on reconnect.
        assert.equal(p.observation.textContent, '');
        await p.advance(2000);
        assert.equal(p.observation.textContent, '');
        assert.equal(p.percent.textContent, '40%');
        stream.error(stream.constructor.CONNECTING);
        assert.equal(p.observation.textContent, interrupted); // Opening the stream did not confirm a new stage or time.
        stream.open();
        stream.message({ ...detail, percent: 60 });
        assert.equal(p.observation.textContent, '');
        assert.equal(p.percent.textContent, '60%');
        await p.advance(); // A failing fallback GET is not an outage after a matching SSE frame.
        assert.equal(p.observation.textContent, '');
        assert.equal(p.percent.textContent, '60%');
        stream.error(stream.constructor.CLOSED);
        assert.ok(p.observation.textContent);
        p.respond(success);
        await p.advance();
        assert.deepEqual(settled, ['succeeded']);
        assert.equal(p.meter.dataset.status, 'succeeded');
        assert.equal(p.observation.textContent, '');
        assert.ok(p.urls.every(url => url.endsWith(`/${id}/journal`)));
    }
});

test('Wizard keeps the exported positional SSE observer contract', async () => {
    const p = await setup('en'), id = randomUUID(), received = [], errors = [];
    const close = p.progress.setupEvents(`/panel/wizard/progress/${id}/events`, detail => received.push(detail),
        () => errors.push('closed'));
    const [stream] = p.streams;
    stream.open();
    const frame = { operationId: id, kind: 'onboarding-wizard', status: 'running' };
    stream.message(frame);
    assert.deepEqual(JSON.parse(JSON.stringify(received)), [frame]);
    stream.error(stream.constructor.CONNECTING);
    assert.deepEqual(errors, []);
    stream.error(stream.constructor.CLOSED);
    assert.deepEqual(errors, ['closed']);
    stream.message(frame);
    assert.equal(received.length, 1);
    close();
});

test('Setup does not show an outage while matching journal reads continue', async () => {
    const p = await setup('en'), id = randomUUID(), nodeId = 'a'.repeat(24), settled = [];
    p.respond({ operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 40, completed: 2, total: 5,
        current: { step: 'core-install', index: 1, count: 1 }, events: [] });
    p.progress.watchSetup(id, nodeId, value => settled.push(value));
    await tick();
    for (let i = 0; i < 2; i++) {
        const stream = p.streams[i];
        stream.error(stream.constructor.CLOSED);
        assert.equal(p.observation.textContent, '');
        await p.advance();
        assert.equal(p.observation.textContent, '');
        assert.equal(p.percent.textContent, '40%');
    }
    p.respond(undefined, 503);
    p.streams[2].error(p.streams[2].constructor.CLOSED);
    await p.advance();
    assert.ok(p.observation.textContent);
    assert.deepEqual(settled, []);
    assert.ok(p.urls.every(url => url.endsWith(`/${id}/journal`)));
});

test('Setup paints only matching advisory SSE and falls back to the original GET without trusting raw log data', async () => {
    const p = await setup('en'), nodeId = 'a'.repeat(24), id = randomUUID(), next = randomUUID();
    const at = '2026-12-20T12:00:00.000Z', secret = '<raw fixture content>';
    const detail = { operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 100, completed: 2, total: 5,
        current: { step: 'core-install', index: 1, count: 1 }, events: [], logs: [secret],
        setupLog: [{ at, code: 'ssh-ready', stderr: secret }, { at, code: secret }, { at: secret, code: 'verify-ready' }] };
    const success = { ...detail, status: 'succeeded', completed: 5, current: { step: 'finish', index: 1, count: 1 } };
    const settled = [];
    p.respond({ ...detail, percent: 40, setupLog: undefined });
    p.progress.watchSetup(id, nodeId, status => settled.push(status));
    await tick();
    assert.equal(p.streams[0]?.url, `http://fixture.invalid/panel/nodes/${nodeId}/setup/${id}/events`);
    const [stream] = p.streams;
    stream.message({ ...detail, nodeId: 'b'.repeat(24) });
    assert.equal(p.percent.textContent, '40%');
    stream.message(detail);
    assert.equal(p.log.hidden, false);
    assert.equal(p.logRows.items.length, 1);
    const label = require('../src/locales/en.json').nodes.setupLiveLog['ssh-ready'];
    assert.ok(label);
    const time = new Intl.DateTimeFormat('en', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(at));
    assert.equal(p.logRows.items[0].textContent, `${time} · ${label}`);
    assert.ok(!p.logRows.items[0].textContent.includes(secret));
    assert.equal(p.percent.textContent, '99%');
    stream.message(success);
    assert.equal(p.percent.textContent, '99%');
    assert.deepEqual(settled, []);
    stream.error(stream.constructor.CONNECTING);
    assert.equal(stream.closed, undefined);
    stream.error(stream.constructor.CLOSED);
    assert.equal(stream.closed, true);
    p.respond({ ...detail, setupLog: Array.from({ length: 65 }, () => ({ at, code: 'verify-ready' })) });
    await p.advance();
    assert.equal(p.logRows.items.length, 64);
    assert.deepEqual(p.streams.map(source => source.url), [stream.url, stream.url]);
    p.respond(success);
    await p.advance();
    assert.equal(p.percent.textContent, '100%');
    assert.deepEqual(settled, ['succeeded']);
    assert.ok(p.urls.every(url => url.endsWith(`/${id}/journal`)));
    p.respond(null);
    p.progress.watchSetup(next, nodeId, () => assert.fail('new Setup was not verified'));
    assert.equal(p.logRows.items.length, 0);
    stream.message(detail);
    assert.equal(p.meter.dataset.status, 'unknown');
    assert.equal(p.logRows.items.length, 0);
});

test('one rendered widget follows draft, Preview, manual approval and Apply without replay', async () => {
    const p = await setup();
    const order = [], ids = [];
    for (const [kind, step, label] of [['chain-draft','draft-save','Сохранение черновика'],
        ['reserve-draft','applied-profile-snapshot','Снимок применённых профилей'], ['preview','traffic','Проверка трафика'],
        ['apply','wait-paths','Ожидание готовности путей']]) {
        const id = p.progress.newId();
        assert.ok(!ids.includes(id)); ids.push(id);
        assert.equal(p.progress.headers(id)['X-Rebuild-Operation-Journal'], '1');
        const ack = withResolversForTest();
        p.state(id, kind, step, 3, 5, 57);
        const job = p.progress.observe(id, kind, () => { order.push(kind); return ack.promise; });
        await tick();
        assert.equal(p.stage.textContent, `Шаг 3 из 5 · ${label} · Relay 1`);
        assert.equal(p.percent.textContent, '57%');
        if (['traffic', 'wait-paths'].includes(step)) assert.match(p.wait.textContent, /^ожидание [0-9]+ с$/);
        await p.advance();
        assert.equal(p.bar.value, 57);
        p.state(id, kind, 'finish', 5, 5, 100, 'succeeded');
        await p.advance();
        assert.equal(p.percent.textContent, '99%');
        const result = { allowed: true }; ack.resolve(result);
        assert.equal(await job, result);
        await tick();
        assert.equal(p.percent.textContent, '100%');
        if (kind === 'preview') {
            const leave = p.progress.waiting();
            assert.equal(p.status.textContent, 'Ожидается подтверждение');
            assert.equal(p.percent.textContent, '');
            assert.deepEqual(order, ['chain-draft','reserve-draft','preview']);
            leave();
        }
    }
    assert.deepEqual(order, ['chain-draft','reserve-draft','preview','apply']);
});

test('rollback and a lost reply do not show 100; a reload observes only the original UUID', async () => {
    const p = await setup('en');
    const id = p.progress.newId(), ack = withResolversForTest();
    p.state(id,'apply','rollback',3,5,55);
    const job = p.progress.observe(id,'apply',() => ack.promise);
    const rejection = assert.rejects(job,/lost transport/);
    await tick();
    assert.equal(p.percent.textContent,'55%');
    p.state(id,'apply','finish',5,5,100,'succeeded');
    ack.reject(Error('lost transport'));
    await rejection;
    await tick();
    assert.equal(p.meter.dataset.status,'unknown');
    assert.equal(p.percent.textContent,'99%');

    const fresh = await setup('en'), install = fresh.progress.newId();
    fresh.state(install,'l2tp-install','l2tp-packages',4,10,35);
    const resume = fresh.progress.resume(install,'l2tp-install');
    await tick();
    assert.match(fresh.stage.textContent,/^Step 4 of 10 · Prepare packages/);
    fresh.state(install,'l2tp-install','l2tp-verify',8,10,80);
    await fresh.advance();
    assert.equal(fresh.percent.textContent,'80%');
    fresh.state(install,'l2tp-install','settle',9,10,85,'failed');
    await fresh.advance();
    assert.equal((await resume).status,'failed');
    assert.ok(fresh.urls.length >= 3 && fresh.urls.every(url => url.endsWith(`/${install}/journal`)));
});

test('an unknown denominator shows a stage without a percentage in Chinese', async () => {
    const p = await setup('zh-CN');
    const id = p.progress.newId(), ack = withResolversForTest();
    p.state(id,'l2tp-admission','l2tp-admission',2,null,null);
    const job = p.progress.observe(id,'l2tp-admission',() => ack.promise);
    await tick();
    assert.match(p.stage.textContent,/^检查准入/);
    assert.equal(p.percent.textContent,'');
    assert.equal(p.bar.value,undefined);
    ack.resolve({ status:'checked' });
    await job;
});

test('Setup journal retains matching progress and cannot settle on missing, foreign or malformed replies', async () => {
    const p = await setup('en'), id = randomUUID(), nodeId = 'a'.repeat(24);
    const detail = { operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 40, completed: 2, total: 5,
        current: { step: 'core-install', index: 1, count: 1, nodeName: 'Fixture node' }, events: [] };
    const success = { ...detail, status: 'succeeded', percent: 100, completed: 5, current: { step: 'finish', index: 1, count: 1 } };
    const settled = [];
    p.respond(detail);
    p.progress.watchSetup(id, nodeId, status => settled.push(status));
    await tick();
    assert.match(p.stage.textContent, /Install core · Fixture node/);
    for (const args of [[undefined], [undefined, 503], [undefined, 200, true],
        [{ ...success, operationId: randomUUID() }], [{ ...success, kind: 'apply' }],
        [{ ...success, nodeId: 'b'.repeat(24) }], [{ ...success, nodeId: undefined }],
        [{ ...success, current: {} }], [{ ...success, work: { percent: '100' } }],
        [{ ...success, status: 'failed', error: 'unconfirmed' }], [{ ...success, status: 'not-dispatched' }]]) {
        p.respond(...args);
        await p.advance();
        assert.equal(p.meter.dataset.status, 'running');
        assert.equal(p.percent.textContent, '40%');
        assert.deepEqual(settled, []);
    }
    p.respond({ ...detail, status: 'unknown' });
    await p.advance();
    assert.equal(p.meter.dataset.status, 'unknown');
    assert.deepEqual(settled, []);
    p.respond(success);
    await p.advance();
    assert.deepEqual(settled, ['succeeded']);
    assert.equal(p.meter.dataset.status, 'succeeded');
    assert.equal(p.percent.textContent, '100%');
    assert.equal(p.urls.length, 14);
    assert.ok(p.urls.every(url => url.endsWith(`/${id}/journal`)));
});

test('Setup observer exhaustion leaves the last confirmed stage and does not permit another launch', async () => {
    const p = await setup(), id = randomUUID(), nodeId = 'a'.repeat(24);
    const settled = [];
    p.respond({ operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 40, completed: 2, total: 5,
        current: { step: 'core-install', index: 1, count: 1 }, events: [] });
    p.progress.watchSetup(id, nodeId, status => settled.push(status));
    await tick();
    p.respond(undefined, 503);
    await p.advance(15 * 60 * 1000);
    await p.advance();
    assert.equal(p.meter.dataset.status, 'running');
    assert.equal(p.percent.textContent, '40%');
    assert.deepEqual(settled, []);
});

test('Setup renders the weighted identity phase in all locales without exposing unsafe phase metadata', async () => {
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const p = await setup(lang), id = randomUUID(), nodeId = 'a'.repeat(24), settled = [];
        const detail = { operationId: id, kind: 'node-setup', nodeId, status: 'running', percent: 30, completed: 2, total: 9,
            current: { step: 'identity', index: 1, count: 1, nodeName: '<img src=x onerror=alert(1)>', fingerprint: 'not-for-journal' },
            work: { stepNumber: 3, stepCount: 9, percent: 12, startedAt: new Date(Date.now() - 8000).toISOString() }, events: [] };
        p.respond(detail);
        p.progress.watchSetup(id, nodeId, status => settled.push(status));
        await tick();
        const { stage, ordinal } = require(`../src/locales/${lang}.json`).network.rebuildProgress;
        assert.ok(stage.identity, `${lang}: localized identity stage`);
        assert.equal(p.stage.textContent, `${ordinal.replace('{index}', '3').replace('{count}', '9')} · ${stage.identity}`);
        assert.equal(p.percent.textContent, '12%');
        assert.ok(p.wait.textContent);
        p.respond({ ...detail, status: 'unknown', work: { ...detail.work, percent: 100 } });
        await p.advance();
        assert.equal(p.percent.textContent, '99%');
        assert.deepEqual(settled, []);
    }
});

test('Setup visually waits for a live POST, then accepts the exact journal if the reply was lost', async () => {
    const p = await setup(), id = randomUUID(), nodeId = 'a'.repeat(24), settled = [];
    let sending = true;
    p.respond({ operationId: id, kind: 'node-setup', nodeId, status: 'succeeded', percent: 100, completed: 5, total: 5,
        current: { step: 'finish', index: 1, count: 1 }, events: [] });
    p.progress.watchSetup(id, nodeId, status => settled.push(status), () => sending);
    await tick();
    assert.equal(p.meter.dataset.status, 'running');
    assert.equal(p.percent.textContent, '99%');
    assert.deepEqual(settled, []);
    sending = false;
    await p.advance();
    assert.deepEqual(settled, ['succeeded']);
    assert.equal(p.percent.textContent, '100%');
});

test('Setup can clear the fence only after a matching refused journal', async () => {
    const p = await setup(), id = randomUUID(), nodeId = 'a'.repeat(24), settled = [];
    p.respond({ operationId: id, kind: 'node-setup', nodeId, status: 'failed', error: 'refused', percent: 0, completed: 0, total: 0,
        current: { step: 'snapshot', index: 1, count: 1 }, events: [] });
    p.progress.watchSetup(id, nodeId, status => settled.push(status));
    await tick();
    assert.deepEqual(settled, ['failed']);
    assert.equal(p.meter.dataset.status, 'failed');
});
