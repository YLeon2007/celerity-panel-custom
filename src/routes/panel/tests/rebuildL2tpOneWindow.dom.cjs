'use strict';
const withResolversForTest = require('../../../../scripts/test-helpers/with-resolvers.cjs');

// Explicit offline DOM suite; jsdom is a fixture dependency (as in scripts/test-modern-create-workflow.cjs).
// Run with `node --test src/routes/panel/tests/rebuildL2tpOneWindow.dom.cjs` and jsdom on NODE_PATH.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { JSDOM } = require('jsdom');
const { t } = require('../../../middleware/i18n');
const { installCheckIds } = require('../../../services/rebuildRelayInstallDiagnostics');
const { rebuildL2tpScriptVersion } = require('../rebuildL2tpObservation');

const root = resolve(__dirname, '../../../..');
const origin = 'https://fixture.invalid';
const id = 'a'.repeat(24), name = 'Relay 1 <literal>';
const nodePath = `/panel/rebuild/relays/${id}/l2tp`;
const receipt = { nodeId: id, host: '192.0.2.1', port: 2222, username: 'root', sshHostKeySha256: '1'.repeat(64) };
const machineId = '2'.repeat(32), continuationTicket = '3'.repeat(64);
const probe = { ...receipt, sshHostKeyType: 'ssh-ed25519', challenge: '4'.repeat(64) };
const verify = { ...probe, machineId, challenge: '5'.repeat(64) };
const grant = { ...receipt, machineId, continuationTicket };
const installed = { nodeId: id, status: 'installed', executionMode: 'rebuild' };
const foreign = { error: { code: 'REBUILD_L2TP_FOREIGN_CONFIG', outcome: 'refused', check: 'L2TP_FOREIGN_CONFIG',
    keys: ['OPTIONS_PRESENT'], cleanable: ['OPTIONS_PRESENT'], manual: [], cleanupToken: '6'.repeat(64), raw: '<secret>' } };
const header = 'x-rebuild-l2tp-install-continuation';
const journal = 'x-rebuild-operation-id', observation = 'x-rebuild-l2tp-observation';
const markerKey = 'c3:rebuild:l2tp:install-window';
const entrySelector = '[data-install-with-admission]';
const modal = '[data-admission-dialog]';
const foreignModal = '[data-foreign-cleanup-dialog]';
const asset = file => readFileSync(resolve(root, `public/js/${file}`), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));
async function until(predicate, message) {
    for (let i = 0; i < 100; i++) {
        if (predicate()) return;
        await flush();
    }
    assert.fail(message);
}

function state() {
    return { grant: false, installed: false, posts: [], reads: [], observations: new Map(), replies: [], journals: new Map() };
}

async function launch(context, server = state(), { lang = 'en', storage = {}, relay = {}, storageFailure = false } = {}) {
    const words = require(`../../../locales/${lang}.json`).rebuildL2tp;
    const render = () => ejs.renderFile(resolve(root, 'views/rebuild-l2tp.ejs'), {
        t: key => t(key, lang), csrfToken: 'fixture', rebuildL2tpScriptVersion: rebuildL2tpScriptVersion(),
        installChecks: Object.fromEntries(installCheckIds.map(key => [key, words.installChecks[key]])),
        relays: [{ id, name, ip: receipt.host, bound: server.grant, status: server.installed ? 'installed' : 'not_installed',
            grantSource: server.grant ? 'db' : null, canGrant: !server.grant, canReconfirm: server.grant,
            canRevoke: server.grant, canInstall: server.grant && !server.installed, ...relay }],
        accounts: [], canManageAccounts: false, canRequestInstallRecovery: relay.canRecoverInstall === true,
    });
    const dom = new JSDOM(await render(), { url: `${origin}/panel/l2tp`, runScripts: 'outside-only' });
    const w = dom.window, $ = selector => w.document.querySelector(selector);
    context.after(() => { w.dispatchEvent(new w.Event('pagehide')); w.close(); });
    if (!w.HTMLDialogElement.prototype.showModal) {
        w.HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', ''); };
        w.HTMLDialogElement.prototype.close = function () {
            if (!this.open) return;
            this.removeAttribute('open');
            this.dispatchEvent(new w.Event('close'));
        };
    }
    for (const [key, value] of Object.entries(storage)) w.sessionStorage.setItem(key, value);
    if (storageFailure) w.Storage.prototype.setItem = () => { throw new Error('storage unavailable'); };
    w.fetch = async (url, options) => {
        const path = new URL(url, origin).pathname, headers = new Headers(options.headers);
        if (options.method === 'GET') {
            server.reads.push({ path, nonce: headers.get(observation) });
            if (path === '/panel/l2tp') {
                const nonce = headers.get(observation), outcome = server.observations.get(nonce);
                return { status: 200, url: `${origin}${path}`, text: render, headers: new Headers({ 'content-type': 'text/html',
                    'cache-control': 'no-store', ...(outcome && { [observation]: `${nonce}:${outcome}` }) }) };
            }
            const m = /^\/api\/cascade\/rebuild\/operations\/([^/]+)\/journal$/.exec(path);
            assert.ok(m, `unexpected GET ${path}`);
            const data = server.journals.get(m[1]);
            return { status: data ? 200 : 404, url: `${origin}${path}`, json: async () => data,
                headers: new Headers({ 'content-type': 'application/json' }) };
        }
        assert.equal(options.method, 'POST');
        const call = { path, body: JSON.parse(options.body), csrf: headers.get('x-csrf-token'), optIn: headers.get(header),
            journalId: headers.get(journal), journalOptIn: headers.get('x-rebuild-operation-journal'), nonce: headers.get(observation),
            pointer: JSON.parse(w.sessionStorage.getItem(markerKey)) };
        server.posts.push(call);
        const next = server.replies.shift();
        assert.ok(next, `unexpected POST ${path}`);
        const [status, data] = typeof next === 'function' ? await next(call) : next;
        return { status, ok: status >= 200 && status < 300, url: `${origin}${path}`,
            headers: new Headers({ 'content-type': 'application/json' }), json: async () => data };
    };
    w.eval(asset('rebuild-operation-progress.js'));
    const previewLabels = [...w.document.scripts].find(script => script.textContent.includes('window._networkRebuildPreviewI18n ='));
    if (previewLabels) {
        w.eval(previewLabels.textContent);
        w.eval(asset('rebuild-preview.js'));
    }
    w.eval(asset('rebuild-l2tp.js'));
    function button(selector) {
        const button = $(selector);
        assert.ok(button, `missing ${selector}`);
        return button;
    }
    function click(selector) {
        const item = button(selector);
        assert.equal(item.disabled, false, selector);
        assert.equal(item.closest('[hidden]'), null, selector);
        item.click();
    }
    const approve = stage => `[data-admission-approve="${stage}"]`;
    return { w, $, click, button, approve, words, storage: () => Object.fromEntries(Object.entries(w.sessionStorage)) };
}

async function reachConfirm(f) {
    f.click(entrySelector);
    await until(() => f.$(f.approve('verify'))?.hidden === false, 'verify should be available');
    assert.equal(f.$(modal).open, true);
    assert.equal(f.$('[data-admission-name]').textContent, name);
    assert.equal(f.$('[data-admission-key]').textContent, receipt.sshHostKeySha256);
    assert.equal(f.$('[data-admission-identity]').hidden, false);
    assert.equal(f.$('[data-admission-install-percent]').textContent, '25%');
    f.click(f.approve('verify'));
    await until(() => f.$(f.approve('confirm'))?.hidden === false, 'confirm should be available');
    assert.equal(f.$(modal).open, true);
    assert.equal(f.$('[data-admission-machine]').textContent, machineId);
    assert.equal(f.$('[data-admission-install-consequences]').hidden, false);
    assert.equal(f.$('[data-admission-install-effects]').hidden, false);
    assert.equal(f.$('[data-admission-install-percent]').textContent, '50%');
}

const expectedPath = stage => `${nodePath}/${stage === 'install' ? 'install' : `admission/${stage}`}`;
const trail = server => server.posts.map(call => [call.path, call.body, call.optIn]);
const entryTrail = [
    [expectedPath('probe'), {}, null], [expectedPath('verify'), { challenge: probe.challenge }, null],
    [expectedPath('confirm'), { challenge: verify.challenge }, '1'],
];

for (const [lang, label] of Object.entries({ en: 'Install L2TP', ru: 'Установить L2TP', 'zh-CN': '安装 L2TP' })) test(`fresh relay uses one window with exact opt-in and explicit two-stage consent (${lang})`, async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], () => {
        server.grant = server.installed = true;
        return [200, installed];
    });
    const f = await launch(context, server, { lang });
    assert.equal(f.$(entrySelector)?.textContent.trim(), label, 'fresh relay must expose Install L2TP');
    await reachConfirm(f);
    assert.deepEqual(trail(server), entryTrail.slice(0, 2));
    assert.equal(f.$('[data-admission-step="confirm"]').hidden, true, 'standalone consent promises no installation');
    assert.equal(f.$(f.approve('confirm')).textContent, f.words.oneWindow.grantAndInstall);
    const confirm = f.button(f.approve('confirm'));
    confirm.click(); confirm.click();
    await until(() => f.$('[data-admission-install-percent]')?.textContent === '100%', 'terminal percent');
    assert.equal(f.$(modal).open, true);
    assert.deepEqual(trail(server), [...entryTrail, [expectedPath('install'), { continuationTicket }, null]]);
    for (const [i, stage] of ['probe', 'verify', 'confirm', 'install'].entries()) {
        const post = server.posts[i];
        assert.equal(post.csrf, 'fixture');
        assert.equal(post.journalOptIn, '1');
        assert.match(post.journalId, /^[0-9a-f-]{36}$/);
        assert.deepEqual(post.pointer, { stage, id: post.journalId, nodeId: id });
        assert.equal(post.nonce, i < 2 ? null : post.journalId.replaceAll('-', ''));
    }
    assert.equal(new Set(server.posts.map(post => post.journalId)).size, 4);
    assert.equal(f.$('[data-admission-status]').textContent, f.words.messages.installed);
    const expected = {
        ru: ['Служба: установлена', 'Клиентское подключение: не проверено'],
        en: ['Service: installed', 'Client connection: not checked'],
        'zh-CN': ['服务：已安装', '客户端连接：未检查'],
    }[lang];
    assert.deepEqual([...f.$('[data-admission-install-ppp]').children].map(row => row.textContent.trim()), expected);
    const card = await launch(context, server, { lang });
    assert.equal(card.$(`#relay-${id} .badge-success`).textContent.trim(), expected[0]);
    assert.equal(card.$(`#relay-${id} [data-relay-client-status]`).textContent.trim(), expected[1]);
    assert.equal(f.$('[data-admission-install-ppp]').hidden, false);
    assert.deepEqual(f.storage(), {});
});

for (const invalid of [
    { nodeId: 'b'.repeat(24) }, { host: '192.0.2.2' }, { port: 22 }, { username: 'other' },
    { sshHostKeySha256: '7'.repeat(64) }, { machineId: '8'.repeat(32) }, { continuationTicket: undefined },
    { continuationTicket: 'A'.repeat(64) }, { continuationTicket: ['3'.repeat(64)] }, { continuationTicket: `${continuationTicket}\n` },
]) test(`wrong or malformed confirm receipt refuses continuation: ${Object.keys(invalid)[0]} (${JSON.stringify(Object.values(invalid)[0])?.length ?? 'absent'})`, async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, { ...grant, ...invalid }]);
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => f.$('[data-admission-status]').textContent === f.words.messages.uncertain, 'confirm outcome remains unknown');
    assert.deepEqual(trail(server), entryTrail);
    assert.equal(f.$('[data-admission-manual-install]').hidden, true);
});

test('foreign continuation consumes one ticket; second request contains only separately approved cleanup', async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], [409, foreign], [200, installed]);
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => f.$(foreignModal).open, 'explicit refusal opens foreign modal');
    assert.deepEqual(trail(server), [...entryTrail, [expectedPath('install'), { continuationTicket }, null]]);
    assert.doesNotMatch(f.$(foreignModal).textContent, /<secret>/);
    f.click('[data-foreign-cleanup-confirm]');
    await until(() => f.$('[data-admission-status]').textContent === f.words.messages.installed, 'cleanup acknowledgement');
    assert.deepEqual(trail(server).at(-1), [expectedPath('install'), { foreignCleanup: {
        token: foreign.error.cleanupToken, fixXrayUnitMode: false,
    } }, null]);
    assert.equal(server.posts.length, 5);
});

for (const stage of ['probe', 'verify', 'confirm', 'install']) test(`lost ${stage} stays fenced and reload only reads the original pointer`, async context => {
    const server = state();
    const positions = ['probe', 'verify', 'confirm', 'install'];
    server.replies.push(...[[200, probe], [200, verify], [200, grant], [200, installed]].slice(0, positions.indexOf(stage)));
    server.replies.push(() => { throw new Error('lost response secret'); });
    const f = await launch(context, server);
    f.click(entrySelector);
    if (stage !== 'probe') {
        await until(() => f.$(f.approve('verify')).hidden === false, 'probe acknowledged');
        f.click(f.approve('verify'));
    }
    if (['confirm', 'install'].includes(stage)) {
        await until(() => f.$(f.approve('confirm')).hidden === false, 'verify acknowledged');
        f.click(f.approve('confirm'));
    }
    await until(() => server.posts.at(-1)?.path === expectedPath(stage), `${stage} dispatched`);
    const pointer = f.storage(), sent = server.posts.at(-1);
    assert.deepEqual(Object.keys(pointer), [markerKey]);
    assert.deepEqual(JSON.parse(pointer[markerKey]), { stage, id: sent.journalId, nodeId: id });
    for (const secret of [receipt.sshHostKeySha256, machineId, probe.challenge, verify.challenge, continuationTicket]) {
        assert.doesNotMatch(JSON.stringify(pointer), new RegExp(secret));
    }
    f.w.dispatchEvent(new f.w.Event('pagehide'));
    server.grant = true; // The badge/available stock control does not prove who issued this grant.
    const restored = await launch(context, server, { storage: pointer });
    await until(() => restored.$(modal).open, 'reload shows original operation');
    assert.equal(restored.$('[data-admission-manual-install]').hidden, true);
    assert.equal(restored.$('[data-admission-install-ppp]').hidden, true);
    assert.equal(restored.$(`#relay-${id} [data-relay-client-status]`), null);
    assert.equal(restored.button('[data-install-url]').disabled, true);
    restored.button('[data-install-url]').click();
    await until(() => server.reads.some(get => get.path.endsWith(`/${sent.journalId}/journal`)), 'observes the exact original journal');
    assert.equal(server.posts.length, positions.indexOf(stage) + 1);
});

for (const [lang, copy] of Object.entries({
    ru: '3 из 4 · Допуск выдан, установка не запускалась',
    en: '3 of 4 · Grant issued, installation was not started',
    'zh-CN': '第 3 步（共 4 步）· 已授权，尚未启动安装',
})) test(`reload between confirm and first Install allows manual stock Install only with the exact observed grant (${lang})`, async context => {
    const server = state();
    let held;
    server.replies.push([200, probe], [200, verify], call => new Promise(resolve => {
        server.grant = true;
        server.observations.set(call.nonce, 'granted');
        held = () => resolve([200, grant]);
    }));
    const f = await launch(context, server, { lang });
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => held, 'confirm in flight');
    const pointer = f.storage();
    f.w.dispatchEvent(new f.w.Event('pagehide'));
    held();
    const restored = await launch(context, server, { lang, storage: pointer });
    await until(() => restored.$('[data-admission-manual-install]')?.hidden === false, 'exact grant readback offers only manual install');
    assert.equal(restored.$('[data-admission-status]').textContent, restored.words.oneWindow.grantNotStarted);
    assert.equal(restored.$('[data-admission-install-phase]').textContent, copy);
    assert.equal(restored.$('[data-admission-install-progress] progress').value, 75);
    assert.equal(restored.$('[data-admission-install-percent]').textContent, '75%');
    assert.equal(restored.$('[data-admission-check-result]').hidden, true);
    assert.deepEqual(trail(server), entryTrail);
    server.replies.push([200, installed]);
    restored.click('[data-admission-manual-install]');
    assert.equal(restored.$('[data-admission-install-phase]').textContent, restored.words.oneWindow.install);
    await until(() => server.posts.length === 4, 'manual install');
    assert.deepEqual(trail(server).at(-1), [expectedPath('install'), {}, null]);
});

test('cannot fence a write if tab storage is unavailable', async context => {
    const server = state();
    const f = await launch(context, server, { storageFailure: true });
    f.click(entrySelector);
    await flush();
    assert.deepEqual(server.posts, []);
    assert.equal(f.$('[data-admission-status]').textContent, f.words.oneWindow.trackingUnavailable);
});

test('a malformed opt-in reply is not a fallback even if a grant observation exists', async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], call => {
        server.grant = true;
        server.observations.set(call.nonce, 'granted');
        const { continuationTicket: _omitted, ...legacy } = grant;
        return [200, legacy];
    });
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => server.reads.some(get => get.nonce && get.nonce === server.posts[2]?.nonce), 'read-only grant lookup');
    await flush();
    assert.equal(f.$('[data-admission-manual-install]').hidden, true);
    const restored = await launch(context, server, { storage: f.storage() });
    await flush();
    assert.equal(restored.$('[data-admission-manual-install]').hidden, true);
    assert.equal(restored.$('[data-install-url]').disabled, true);
    assert.deepEqual(trail(server), entryTrail);
});

test('a spent ticket never falls through to stock Install, including on reload', async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], call => {
        server.grant = true;
        server.observations.set(call.nonce, 'granted');
        return [200, grant];
    }, [409, { error: { code: 'REBUILD_L2TP_INSTALL_CONTINUATION_INVALID', outcome: 'refused', retryAllowed: false, message: '<private>' } }]);
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => f.$('[data-admission-status]').textContent === f.words.oneWindow.continuationInvalid, 'typed refusal shown');
    const restored = await launch(context, server, { storage: f.storage() });
    assert.equal(restored.$('[data-install-url]').disabled, true);
    assert.equal(restored.$('[data-admission-manual-install]').hidden, true);
    assert.equal(restored.$('[data-admission-status]').textContent, f.words.oneWindow.continuationInvalid);
    assert.equal(server.posts.length, 4);
});

test('a late grant reply cannot trigger Install after the original dialog closes', async context => {
    const server = state();
    let release;
    server.replies.push([200, probe], [200, verify], () => new Promise(resolve => { release = () => resolve([200, grant]); }));
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => release, 'confirm dispatched');
    f.$(modal).close();
    release();
    await flush();
    f.button(entrySelector).click();
    assert.deepEqual(trail(server), entryTrail);
    assert.equal(f.$(modal).open, false);
});

test('a malformed grant reply received after dismissal does not enable stock Install on reload', async context => {
    const server = state();
    let release;
    server.replies.push([200, probe], [200, verify], call => new Promise(resolve => {
        server.grant = true;
        server.observations.set(call.nonce, 'granted');
        const { continuationTicket: _omitted, ...legacy } = grant;
        release = () => resolve([200, legacy]);
    }));
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => release, 'confirm dispatched');
    f.$(modal).close();
    release();
    await flush();
    const restored = await launch(context, server, { storage: f.storage() });
    await until(() => server.reads.some(get => get.nonce === server.posts[2].nonce), 'reads original confirm nonce');
    await flush();
    assert.equal(restored.$('[data-admission-manual-install]').hidden, true);
    assert.equal(restored.$('[data-install-url]').disabled, true);
    assert.deepEqual(trail(server), entryTrail);
});

test('a lost Install acknowledgement reports installed only with exact nonce readback, not PPP proof', async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], call => {
        server.grant = server.installed = true;
        server.observations.set(call.nonce, 'installed');
        throw new Error('lost body');
    });
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => f.$('[data-admission-status]').textContent === f.words.messages.installed, 'installed acknowledged by original lookup');
    assert.equal(f.$('[data-admission-install-percent]').textContent, '100%');
    assert.equal(f.$('[data-admission-install-ppp]').hidden, false);
    assert.deepEqual(f.storage(), {});
    assert.equal(server.posts.length, 4);
});

for (const [code, check] of [
    ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'REBUILD_LINKS_NOT_APPLIED'],
    ['REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED', 'KCP_LISTENER_UNSUPPORTED'],
    ['REBUILD_L2TP_NOT_FRESH_RELAY', undefined],
]) test(`known Install refusal provides guidance: ${code}`, async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], [409, { error: { code, check, outcome: 'refused', detail: '<raw>' } }]);
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    const reason = check ? f.words.installChecks[check] : f.words.oneWindow.notFresh;
    await until(() => f.$('[data-admission-status]').textContent.includes(reason), 'diagnostic reason');
    assert.equal(f.$('[data-admission-install-guide]').hidden, !check);
    assert.equal(f.$('[data-admission-install-guide]').getAttribute('href'), '/panel/network');
    assert.doesNotMatch(f.$(modal).textContent, /<raw>/);
    assert.equal(server.posts.length, 4);
});

test('confirmed Install with uncertain cleanup keeps the warning and both independent status lines', async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], [409, { error: {
        code: 'REBUILD_L2TP_INSTALLED_CLEANUP_FAILED', outcome: 'installed',
    } }]);
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    await until(() => f.$('[data-admission-status]').textContent === f.words.messages.installCleanupFailed, 'cleanup warning');
    assert.equal(f.$('[data-admission-install-ppp]').hidden, false);
    assert.equal(f.$('[data-admission-install-ppp]').children.length, 2);
    assert.equal(server.posts.length, 4);
});

const mainDriftMarkCode = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
const mainDriftCopy = lang => require(`../../../locales/${lang}.json`).network.rebuildPreview.operationErrors[mainDriftMarkCode];
for (const [lang, mode] of [['ru', 'already granted'], ['zh-CN', 'one window']]) {
    test(`Install shows the local MAIN mark refusal (${mode}, ${lang})`, async context => {
        const server = state();
        server.grant = mode === 'already granted';
        if (!server.grant) server.replies.push([200, probe], [200, verify], () => {
            server.grant = true;
            return [200, grant];
        });
        server.replies.push(call => {
            server.journals.set(call.journalId, { operationId: call.journalId, kind: 'l2tp-install', status: 'unknown',
                current: { step: 'l2tp-preflight' }, events: [], completed: 2, total: 3, percent: 100 });
            return [409, { error: { code: mainDriftMarkCode, outcome: 'refused', message: '<raw>' } }];
        });
        const f = await launch(context, server, { lang });
        if (mode === 'one window') {
            await reachConfirm(f);
            f.click(f.approve('confirm'));
        } else f.click('[data-install-url]');
        const expected = mode === 'one window' ? mainDriftCopy(lang)
            : f.words.messages.installStopped.replace('{reason}', mainDriftCopy(lang));
        const status = f.$(mode === 'one window' ? '[data-admission-status]' : '[data-relay-action-status]');
        await until(() => status.textContent !== f.words.messages.working && server.posts.at(-1)?.path === expectedPath('install'), 'Install verdict');
        await flush();
        assert.equal(status.textContent, expected);
        assert.equal(f.$('[data-relay-action-status]').textContent, expected);
        assert.equal(f.$('#rebuildOperationProgress').dataset.status, 'refused');
        assert.equal(f.$('[data-l2tp-link-preview]').hidden, true);
        assert.deepEqual(server.posts.map(call => call.path), [...(mode === 'one window' ? ['probe', 'verify', 'confirm'].map(expectedPath) : []),
            expectedPath('install')]);
    });
}

for (const unknown of [false, true]) test(`Recovery distinguishes ${unknown ? 'unknown dispatch' : 'the typed MAIN mark refusal'}`, async context => {
    const server = state();
    const lang = 'en';
    server.grant = true;
    server.replies.push(call => {
        server.journals.set(call.journalId, { operationId: call.journalId, kind: 'l2tp-recover', status: 'unknown',
            current: { step: 'l2tp-recover' }, events: [], completed: 2, total: 3, percent: 100 });
        return [409, { error: { code: mainDriftMarkCode, retryAllowed: false, message: '<raw>', ...(unknown && { outcome: 'unknown' }) } }];
    });
    const f = await launch(context, server, { lang, relay: { status: 'installing', canInstall: false, canRecoverInstall: true } });
    const recovery = '[data-install-recovery-url]';
    f.click(recovery);
    await flush();
    await flush();
    assert.equal(f.$('[data-relay-action-status]').textContent, unknown ? f.words.messages.checkingResult : mainDriftCopy(lang));
    assert.equal(f.$('#rebuildOperationProgress').dataset.status, unknown ? 'unknown' : 'refused');
    assert.equal(Object.hasOwn(f.storage(), 'c3:rebuild:l2tp:recover'), unknown);
    assert.equal(f.$(recovery).disabled, true);
    assert.equal(f.$('[data-install-url]'), null);
    f.$(recovery).click();
    assert.deepEqual(server.posts.map(call => call.path), [`${nodePath}/install/recover`]);
    assert.equal(server.reads.some(call => call.path === '/panel/l2tp'), false);
});

const blockedLink = 'd'.repeat(24);
const topologyRefusal = { code: 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', check: 'REBUILD_LINKS_NOT_APPLIED', outcome: 'refused' };
const l2tpPreviewPath = '/api/cascade/rebuild/preview';
const previewButton = '[data-l2tp-link-preview]';
const previewReport = { allowed: true, nodes: [{ nodeId: id, name, role: 'relay', profiles: [
    { profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] },
] }] };

for (const [label, error, map] of [
    ['ambiguous component', topologyRefusal, true],
    ['array instead of ID', { ...topologyRefusal, linkId: [blockedLink] }, true],
    ['mKCP', { code: 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED', check: 'KCP_LISTENER_UNSUPPORTED', outcome: 'refused', linkId: blockedLink }, true],
    ['unknown', { ...topologyRefusal, outcome: 'unknown', linkId: blockedLink }, false],
    ['unknown with MAIN mark code', { code: mainDriftMarkCode, outcome: 'unknown', retryAllowed: false }, false],
]) test(`Install ${label} never selects a Preview target`, async context => {
    const server = state();
    server.replies.push([200, probe], [200, verify], [200, grant], call => {
        if (!map) server.journals.set(call.journalId, { operationId: call.journalId, kind: 'l2tp-install', status: 'unknown',
            current: { step: 'l2tp-preflight' }, events: [], completed: 2, total: 3, percent: 100 });
        return [409, { error }];
    });
    const f = await launch(context, server);
    await reachConfirm(f);
    f.click(f.approve('confirm'));
    const expected = map ? f.words.installChecks[error.check] : f.words.messages.uncertain;
    await until(() => f.$('[data-admission-status]').textContent.includes(expected), 'expected Install status');
    await flush();
    if (error.code === mainDriftMarkCode) {
        assert.equal(f.$('[data-admission-status]').textContent, `${expected} ${mainDriftCopy('en')}`);
        assert.equal(Object.hasOwn(f.storage(), markerKey), true);
    }
    assert.equal(f.$(`${modal} ${previewButton}`).hidden, true);
    assert.equal(f.$('[data-admission-install-guide]').hidden, !map);
    if (!map) {
        const progress = f.$('#rebuildOperationProgress');
        assert.equal(progress.dataset.status, 'unknown');
        assert.ok(progress.textContent.includes(t('network.rebuildProgress.error.unconfirmed', 'en')));
        assert.equal(progress.querySelector('[data-progress-percent]').textContent, '99%');
    }
    assert.deepEqual(server.posts.map(call => call.path), ['probe', 'verify', 'confirm', 'install'].map(expectedPath));
});

for (const mode of ['one window', 'already granted']) test(`an exact Install refusal opens one stock read-only Preview on click (${mode})`, async context => {
    const server = state();
    server.grant = mode === 'already granted';
    if (!server.grant) server.replies.push([200, probe], [200, verify], () => {
        server.grant = true;
        return [200, grant];
    });
    server.replies.push(call => {
        server.journals.set(call.journalId, { operationId: call.journalId, kind: 'l2tp-install', status: 'failed',
            current: { step: 'l2tp-preflight' }, events: [], completed: 2, total: 3, percent: 100 });
        return [409, { error: { ...topologyRefusal, linkId: blockedLink } }];
    }, [200, previewReport]);
    const f = await launch(context, server);
    if (mode === 'one window') {
        await reachConfirm(f);
        f.click(f.approve('confirm'));
    } else f.click('[data-install-url]');
    const selector = `${mode === 'one window' ? modal : `#relay-${id}`} ${previewButton}`;
    await until(() => f.$(selector)?.hidden === false, 'bound Preview action');
    const progress = f.$('#rebuildOperationProgress');
    assert.equal(progress.querySelector('[data-operation-status]').textContent, 'Request refused.');
    assert.equal(progress.querySelector('[data-progress-percent]').textContent, '');
    assert.equal(progress.querySelector('progress').hidden, true);
    assert.equal(server.posts.filter(call => call.path.endsWith('/install')).length, 1);
    assert.equal(server.posts.filter(call => call.path === l2tpPreviewPath).length, 0);
    f.click(selector);
    f.$(selector).click();
    await until(() => f.$('#rebuildPreview')?.open, 'stock Preview dialog');
    const [preview] = server.posts.filter(call => call.path === l2tpPreviewPath);
    assert.deepEqual(preview.body, { nodeId: id, linkId: blockedLink, intent: 'l2tp-install-link-observation' });
    assert.equal(preview.csrf, 'fixture');
    assert.equal(preview.journalId, null);
    assert.equal(f.$('#rebuildPreviewApply').hidden, true);
    assert.equal(f.$('#rebuildPreviewTitle').textContent, t('network.rebuildPreview.previewGuidance.linkPreviewTitle', 'en'));
    f.click('#rebuildPreviewCancel');
    await flush();
    assert.deepEqual(server.posts.map(call => call.path), [...(mode === 'one window' ? ['probe', 'verify', 'confirm'].map(expectedPath) : []),
        expectedPath('install'), l2tpPreviewPath]);
});

for (const scenario of ['gone', 'foreign CSRF before click', 'session changes during Preview', 'server refuses foreign CSRF']) test(`an exact link handoff fails closed: ${scenario}`, async context => {
    const server = state();
    server.grant = true;
    const hold = withResolversForTest();
    const csrfError = { error: 'CSRF validation failed', code: 'CSRF_TOKEN_INVALID' };
    const reply = scenario === 'gone' ? [409, { error: { code: 'REBUILD_LINK_CHANGED' } }] :
        scenario === 'server refuses foreign CSRF' ? [403, csrfError] : () => hold.promise;
    server.replies.push([409, { error: { ...topologyRefusal, linkId: blockedLink } }], reply);
    const f = await launch(context, server);
    f.click('[data-install-url]');
    const selector = `#relay-${id} ${previewButton}`, csrfRoot = f.$('#rebuild-l2tp');
    await until(() => f.$(selector)?.hidden === false, 'bound Preview action');
    if (scenario === 'foreign CSRF before click') csrfRoot.dataset.csrf = 'foreign';
    f.click(selector);
    if (scenario === 'session changes during Preview') {
        await until(() => server.posts.at(-1).path === l2tpPreviewPath, 'Preview in flight');
        csrfRoot.dataset.csrf = 'foreign';
        hold.resolve([200, previewReport]);
    }
    const showsError = scenario === 'gone' || scenario === 'server refuses foreign CSRF';
    if (showsError) {
        await until(() => f.$('#rebuildPreview').open, 'stock refusal');
        const expected = scenario === 'gone' ? 'network.rebuildPreview.previewGuidance.chooseLink' : 'network.rebuildPreview.clientChanges.sessionChanged';
        assert.equal(f.$('#rebuildPreviewWarning').textContent, t(expected, 'en'));
        f.click('#rebuildPreviewCancel');
    }
    await flush();
    assert.equal(f.$('#rebuildPreview').open, false);
    assert.equal(f.$('#rebuildPreviewApply').hidden, true);
    assert.equal(f.$(selector).hidden, true);
    assert.equal(f.$(`#relay-${id} [data-l2tp-link-map]`).hidden, false);
    assert.deepEqual(server.posts.map(call => call.path), [expectedPath('install'),
        ...(scenario === 'foreign CSRF before click' ? [] : [l2tpPreviewPath])]);
});

test('an already granted relay uses the unchanged ticketless request', async context => {
    const server = state();
    server.grant = true;
    server.replies.push(() => { server.installed = true; return [200, installed]; });
    const f = await launch(context, server);
    assert.equal(f.$(entrySelector), null);
    f.click('[data-install-url]');
    await until(() => f.$('[data-action-status]').textContent === f.words.messages.installed, 'stock install result');
    assert.deepEqual(trail(server), [[expectedPath('install'), {}, null]]);
});

test('standalone reconfirm does not opt into or start Install', async context => {
    const server = state();
    server.grant = true;
    server.replies.push([200, probe], [200, verify], [409, { error: { code: 'REBUILD_L2TP_IDENTITY_CHANGED', outcome: 'refused' } }]);
    const f = await launch(context, server);
    f.click('[data-admission-action="reconfirm"]');
    await until(() => f.$(f.approve('verify')).hidden === false, 'standalone probe');
    f.click(f.approve('verify'));
    await until(() => f.$(f.approve('confirm')).hidden === false, 'standalone verify');
    f.click(f.approve('confirm'));
    await until(() => f.$('[data-admission-status]').textContent === f.words.admission.identityChanged, 'changed identity refused');
    assert.deepEqual(trail(server), [...entryTrail.slice(0, 2), [expectedPath('confirm'), { challenge: verify.challenge }, null]]);
});
