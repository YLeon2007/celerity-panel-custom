'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const ejs = require('ejs');

const rootPath = path.resolve(__dirname, '../../..');
const views = path.join(rootPath, 'views/partials');
const origin = 'https://panel.fixture.invalid';
const id = '2ed74f17-6a2c-49ba-924e-8a9bbe1dda18';
const otherId = '3ed74f17-6a2c-49ba-924e-8a9bbe1dda18';
const exact = `/panel/settings/update-status?operationId=${id}`;
const marker = 'c3.maintenance.pending.update';
const ticks = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };

async function boot(lang, entries, handler, appVersion = '1.6.81') {
    const words = require(`../../locales/${lang}.json`);
    const t = key => key.split('.').reduce((o, k) => o?.[k], words) ?? key;
    const widget = await ejs.renderFile(path.join(views, 'maintenance-progress.ejs'), { t, lang });
    const card = await ejs.renderFile(path.join(views, 'settings/maintenance.ejs'), { t, appVersion, admin: {} });
    const element = () => ({ dataset: {}, style: {}, classList: { add() {}, remove() {}, toggle() {} },
        addEventListener() {}, appendChild() {}, setAttribute() {}, removeAttribute(name) { delete this[name]; },
        closest: () => element(), replaceChildren() {}, textContent: '', insertCell: () => element() });
    const ids = new Map([...`${widget}${card}`.matchAll(/\bid="([^"]+)"/g)].map(m => [m[1], element()]));
    const controls = new Map();
    const control = k => { if (!controls.has(k)) controls.set(k, element()); return controls.get(k); };
    const root = ids.get('rebuildOperationProgress');
    const journal = ids.get('rebuildOperationJournal');
    const innerWords = widget.match(/data-words="([^"]+)"/)[1].replaceAll('&#34;', '"').replaceAll('&amp;', '&');
    const expectedStage = t('network.maintenanceProgress.pull');
    assert.notEqual(expectedStage, 'network.maintenanceProgress.pull');
    assert.equal(JSON.parse(innerWords).stage.pull, expectedStage);
    const setupLog = widget.includes('data-setup-live-log') ? { ...element(), querySelector: k => control(`setup-log:${k}`) } : null;
    Object.assign(root, { lang, hidden: true, querySelector: k => k === '[data-setup-live-log]' ? setupLog : control(k),
        dataset: { words: innerWords, maintenance: '1' } });
    journal.querySelector = control;
    ids.get('updateCard').dataset = { currentVersion: appVersion, totpEnabled: '0' };
    ids.get('updateApplyBtn').disabled = true;
    Object.assign(ids.get('updatePassword'), { value: 'fixture-credential' });
    ids.get('updateBackup').checked = true;
    let clock = 0, sequence = 0;
    const alarms = new Map();
    const requests = [];
    const redirects = [];
    const storage = { getItem: k => entries.get(k) ?? null, setItem: (k, v) => entries.set(k, v), removeItem: k => entries.delete(k) };
    const context = { document: { getElementById: k => ids.get(k) || null, readyState: 'complete',
        createElement: element, body: { appendChild() {} } }, location: { origin, replace: path => redirects.push(path) }, URL, AbortSignal,
        sessionStorage: storage, crypto: { randomUUID: () => id }, performance: { now: () => clock },
        setTimeout(fn, ms) { alarms.set(++sequence, [clock + ms, fn]); return sequence; }, clearTimeout: k => alarms.delete(k),
        showToast() {}, fetch: async (url, opts) => {
            const target = new URL(url, origin);
            const item = { url: target.pathname + target.search, method: opts?.method || 'GET', opts };
            requests.push(item);
            const [status, payload] = await handler(item);
            return { status, ok: status >= 200 && status < 300, url: target.href, redirected: false,
                headers: { get: k => k === 'content-type' ? 'application/json' : null }, json: async () => payload };
        } };
    context.window = context;
    vm.createContext(context);
    for (const [, asset, digest] of widget.matchAll(/<script src="(\/js\/[\w-]+\.js)\?v=([a-f\d]{16})"><\/script>/g)) {
        const code = fs.readFileSync(path.join(rootPath, 'public', asset), 'utf8');
        assert.equal(createHash('sha256').update(code).digest('hex').slice(0, 16), digest);
        vm.runInContext(code, context, { filename: asset });
    }
    assert.equal(typeof context.C3Maintenance?.resume, 'function');
    for (const [, script] of card.matchAll(/<script>([\s\S]*?)<\/script>/g)) vm.runInContext(script, context);
    await ticks();
    return { context, root, requests, redirects, control, expectedStage, apply: ids.get('updateApplyBtn'),
        async advance(ms) {
            clock += ms;
            for (const [key, [at, fn]] of [...alarms]) if (at <= clock && alarms.delete(key)) fn();
            await ticks();
        } };
}

const releases = { releases: [{ version: '1.6.82' }], latestVersion: '1.6.82', updater: { available: true } };
const stage = (step, status, operationId = id) => ({ kind: 'update', status, operationId, current: { step, index: 1, count: 1 },
    work: { percent: status === 'succeeded' ? 100 : null }, events: [] });
const isSessionProbe = item => item.method === 'HEAD' && item.url === '/panel/settings/update-status'
    && item.opts.headers['X-Panel-Update-Session'] === '1';

test('rendered update card resumes its original operation after reload and backend outage without a second POST', async () => {
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const storage = new Map();
        const before = await boot(lang, storage, item => {
            if (isSessionProbe(item)) return [204, {}];
            if (item.url === '/panel/settings/update-status') return [200, releases];
            if (item.method === 'POST') {
                assert.equal(item.url, '/panel/settings/apply-update');
                assert.equal(storage.get(marker), id, 'stored before dispatch');
                assert.equal(item.opts.headers['X-Rebuild-Operation-Id'], id);
                assert.equal(item.opts.headers['X-Rebuild-Operation-Journal'], '1');
                assert.equal(JSON.parse(item.opts.body).version, '1.6.82');
                throw new Error('fixture lost reply');
            }
            assert.equal(item.url, exact);
            return [200, stage('pull', 'running')];
        });
        await before.context.submitUpdate();
        await ticks();
        assert.equal(before.root.dataset.status, 'running');
        assert.match(before.control('[data-progress-text]').textContent, new RegExp(before.expectedStage));
        assert.equal(before.control('[data-progress-percent]').textContent, '');
        const replies = [[503, {}], [200, stage('verify-version', 'succeeded', otherId)],
            [200, stage('recreate', 'running')], [200, { ...stage('verify-version', 'succeeded'),
                currentVersion: '1.6.82', targetVersion: '1.6.82' }]];
        const after = await boot(lang, storage, item => {
            if (isSessionProbe(item)) return [204, {}];
            assert.equal(item.method, 'GET');
            if (item.url === '/panel/settings/update-status') {
                assert.equal(storage.has(marker), false, 'no unscoped fallback while pending');
                return [200, releases];
            }
            assert.equal(item.url, exact);
            assert.equal(item.opts.cache, 'no-store');
            return replies.shift();
        });
        await after.context.submitUpdate();
        await after.advance(2000);
        assert.equal(storage.get(marker), id, 'another run did not settle this tab');
        await after.advance(2000);
        assert.equal(after.root.dataset.status, 'running');
        assert.equal(after.apply.disabled, true);
        await after.advance(2000);
        assert.equal(after.root.dataset.status, 'succeeded');
        assert.equal(after.control('[data-progress-percent]').textContent, '100%');
        assert.equal(storage.has(marker), false);
        assert.equal(after.context.document.getElementById('updateCurrentVersion').textContent, 'v1.6.82');
        await after.context.submitUpdate();
        assert.equal([...before.requests, ...after.requests].filter(r => r.method === 'POST').length, 1);
    }
});

test('unknown update result retains the exact marker; failed work stays below 100%', async () => {
    const storage = new Map([[marker, id]]);
    const page = await boot('en', storage, item => {
        if (isSessionProbe(item)) return [204, {}];
        assert.equal(item.url, exact);
        assert.equal(item.method, 'GET');
        return [200, stage('trigger', 'unknown')];
    });
    assert.equal(page.root.dataset.status, 'unknown');
    await page.context.submitUpdate();
    assert.equal(storage.get(marker), id);
    assert.equal(page.requests.filter(item => !isSessionProbe(item)).length, 1);
    page.context.C3Maintenance.paint({ ...stage('import-users', 'failed'), kind: 'marzban-migration', work: { percent: 100 } });
    assert.equal(page.control('[data-progress-percent]').textContent, '99%');
});

test('the rendered update poll goes to login on revocation, not on a backend outage or missing receipt', async () => {
    const storage = new Map([[marker, id]]);
    let probeStatus = 503;
    const page = await boot('en', storage, item => {
        if (isSessionProbe(item)) return [probeStatus, {}];
        assert.equal(item.url, exact);
        assert.equal(item.method, 'GET');
        return [404, {}];
    });
    assert.deepEqual(page.redirects, []);
    assert.equal(page.root.dataset.status, 'running');
    probeStatus = 204;
    await page.advance(2000);
    assert.deepEqual(page.redirects, []);
    probeStatus = 401;
    await page.advance(2000);
    assert.deepEqual(page.redirects, ['/panel/login']);
    assert.equal(storage.get(marker), id, 'does not discard the exact operation or retry the POST');
    assert.equal(page.requests.filter(r => r.method === 'POST').length, 0);
});

test('exact rollback refusal shows only the localized allowlisted reason and clears the pending tab marker', async () => {
    const reasons = [
        ['rollback-session-cleanup-failed', words => words.settings.updateRollbackSessionCleanupFailed],
        ['rollback-running', words => words.panelAdmins.rollbackRunning],
        ['<img src=x onerror=alert(1)>', () => ''],
    ];
    for (const lang of ['ru', 'en', 'zh-CN']) {
        for (const [reason, translated] of reasons) {
            const storage = new Map([[marker, id]]);
            const page = await boot(lang, storage, item => {
                if (isSessionProbe(item)) return [204, {}];
                assert.equal(item.method, 'GET');
                if (item.url === '/panel/settings/update-status') {
                    assert.equal(storage.has(marker), false, 'no generic read while awaiting exact result');
                    return [200, releases];
                }
                assert.equal(item.url, exact);
                return [200, { ...stage('trigger', 'failed'), reason }];
            });
            assert.equal(page.root.dataset.status, 'failed');
            assert.equal(storage.has(marker), false);
            const note = page.context.document.getElementById('updateFailureReason');
            assert.ok(note, 'the real card renders a refusal reason slot');
            const words = require(`../../locales/${lang}.json`);
            const expected = translated(words);
            assert.equal(note.textContent, expected);
            assert.equal(note.hidden, !expected);
            assert.doesNotMatch(note.textContent, /rollback-session-cleanup-failed|onerror/);
        }
    }
});
