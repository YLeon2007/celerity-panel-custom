'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { createHash, webcrypto } = require('node:crypto');
const { join } = require('node:path');
const vm = require('node:vm');
const ejs = require('ejs');
const { t } = require('../src/middleware/i18n');
const { installCheckIds, publicInstallFailure } = require('../src/services/rebuildRelayInstallDiagnostics');
const { operationErrorMessage, publicOperationErrorCode } = require('../src/services/rebuildOperationErrors');
const { ordinaryScopedReasons, pythonStdlibMissing } = require('../src/services/rebuildOrdinaryScopedRefusals');

const languages = ['en', 'ru', 'zh-CN'];
const copy = Object.fromEntries(languages.map(lang => [lang, require(`../src/locales/${lang}.json`)]));
const read = file => readFileSync(join(__dirname, '..', file), 'utf8');
const params = text => [...new Set(text.match(/\{\w+\}/g))].sort();
const installCode = 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED';
const id = 'a'.repeat(24);
const marker = '<private config>\u202e';
const snapshotKeys = ['snapshotRequired', 'snapshotProfileMismatch', 'snapshotAccountState'];
const runtimeChecks = ['runtime-deadline', 'runtime-snapshot', 'runtime-routes', 'runtime-plan', 'runtime-proof-file',
    'runtime-unit', 'runtime-pid', 'runtime-process', 'runtime-listener', 'runtime-proof-exec', 'runtime-proof-reply',
    'runtime-resample', 'runtime-xray', 'runtime-agent', 'runtime-plan-size', 'runtime-proof-input', 'runtime-proof-api',
    'runtime-proof-route', 'runtime-proof-users'];

test('explicit RU/EN/ZH keys and placeholder parity on the rebuild reason surfaces', () => {
    const scope = l => ({
        ...l.network.rebuildPreview.operationErrors,
        ...l.network.rebuildPreview.coreSsh,
        ...l.network.rebuildPreview.portalRestart,
        ...Object.fromEntries(Object.entries(l.network.rebuildPreview.reserveRestart).map(([key, value]) => [`reserveRestart.${key}`, value])),
        ...l.network.removeUnreachable.reasons,
        ...Object.fromEntries(snapshotKeys.map(key => [`relayReserve.${key}`, l.network.relayReserve[key]])),
        'stage.applied-profile-snapshot': l.network.rebuildProgress.stage['applied-profile-snapshot'],
        ...l.network.rebuildPreview.mainCutover.reason,
        ...Object.fromEntries(installCheckIds.map(id => [id, l.rebuildL2tp.installChecks[id]])),
        ...Object.fromEntries(['rebuildKcpVersionTooOld', 'rebuildKcpVersionUnknown', 'rebuildKcpL2tpListenerUnsupported',
            'rebuildKcpUdpPortConflict'].map(key => [key, l.network[key]])),
    });
    for (const lang of languages) {
        const current = scope(copy[lang]), en = scope(copy.en);
        assert.deepEqual(Object.keys(current).sort(), Object.keys(en).sort());
        for (const [key, value] of Object.entries(current)) {
            assert.ok(typeof value === 'string' && value.trim(), `${lang}: ${key}`);
            assert.deepEqual(params(value), params(en[key]), `${lang}: ${key}`);
        }
        const snapshot = snapshotKeys.map(key => current[`relayReserve.${key}`]);
        assert.equal(new Set(snapshot).size, snapshotKeys.length, lang);
        for (const value of snapshot) assert.ok(value.length <= 512 && !/[\p{Cc}\p{Bidi_Control}]/u.test(value), lang);
        for (const code of Object.keys(copy.en.network.rebuildPreview.operationErrors)) {
            assert.equal(publicOperationErrorCode(code), code);
            const message = operationErrorMessage(code, lang);
            assert.ok(message && !message.startsWith('network.'), `${lang}: ${code}`);
            if (code !== 'REBUILD_FAILED') assert.notEqual(message, operationErrorMessage('REBUILD_FAILED', lang), code);
        }
    }
});

function preview(lang, canRemoveUnreachable, document = {}, globals = {}) {
    const filename = join(__dirname, '..', 'views/partials/rebuild-preview.ejs');
    const html = ejs.render(readFileSync(filename, 'utf8'), {
        lang, t: key => t(key, lang), locales: copy[lang], canRemoveUnreachable,
    }, { filename });
    const window = globals.window ?? {};
    const context = vm.createContext({ document, fetch() { assert.fail('display cannot dispatch'); }, ...globals, window });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    const asset = read('public/js/rebuild-preview.js');
    assert.equal(html.match(/\/js\/rebuild-preview\.js\?v=([0-9a-f]{16})"/)?.[1], createHash('sha256').update(asset).digest('hex').slice(0, 16));
    vm.runInContext(asset, context);
    return window.C3RebuildPreview;
}

test('MAIN diagnostics have an exact locale vocabulary and Apply uses fixed copy', () => {
    const code = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
    const states = { awaiting: [], drift: ['{nodeId}', '{operationId}', '{time}'], historical: ['{operationId}', '{time}'],
        matched: [], read_failed: [], unknown: [] };
    const translated = new Set();
    for (const lang of languages) {
        const labels = copy[lang].nodes.mainDrift;
        assert.deepEqual(Object.keys(labels).sort(), Object.keys(states));
        assert.equal(new Set(Object.values(labels)).size, Object.keys(states).length);
        for (const [state, placeholders] of Object.entries(states)) {
            assert.ok(typeof labels[state] === 'string' && labels[state].trim());
            assert.deepEqual((labels[state].match(/\{\w+\}/g) || []).sort(), placeholders);
        }
        const message = copy[lang].network.rebuildPreview.operationErrors[code];
        assert.ok(message?.trim());
        assert.deepEqual(params(message), []);
        translated.add(message);
        const browser = preview(lang, false);
        assert.equal(browser.describeOperationFailure(409, { code, message: marker }).message, message);
    }
    assert.equal(translated.size, languages.length);
});

test('the node Setup click displays localized MAIN refusal without clearing the pending receipt', async () => {
    const template = read('views/partials/node-form/scripts.ejs');
    const labels = template.match(/const i18n = \{[^]*?\n\};/)[0];
    const handler = template.slice(template.indexOf('function renderSetupResult('), template.indexOf('async function getNodeLogs('));
    const code = 'C3_MAIN_DRIFT_MARK_UNCONFIRMED';
    for (const lang of languages) {
        const rendered = [];
        let pendingId, posts = 0;
        const context = vm.createContext({
            setupButton: { disabled: false, lastElementChild: {} }, setupCsrf: 'fixture', setupMarker: 'marker', setupNodeId: id,
            setupSending: false, setupConfirming: false, setupPending: undefined, setupIdentity: { confirm: async () => ({ cardTag: 'fixture' }) },
            setupProgress: { watchSetup() {}, newId: () => 'fixture-operation', headers: value => ({ 'X-Rebuild-Operation-Id': value }) },
            sessionStorage: { setItem(_key, value) { pendingId = value; } }, updateSetupButton() {}, refreshSetupIdentity() {},
            observeSetup: () => () => assert.fail('a refusal is not a success receipt'),
            document: { createElement: () => ({}), getElementById: () => ({ replaceChildren(child) { rendered.push(child.textContent); } }) },
            fetch: async (_url, options) => {
                posts++;
                assert.equal(options.headers['X-Rebuild-Operation-Id'], pendingId);
                return { ok: false, status: 409, json: async () => ({ success: false, code, error: marker }) };
            },
        });
        vm.runInContext(`${ejs.render(labels, { t: key => t(key, lang) })}\n${handler}`, context);
        await vm.runInContext('setupNode()', context);
        assert.equal(posts, 1);
        assert.equal(pendingId, 'fixture-operation');
        assert.equal(rendered.at(-1), copy[lang].network.rebuildPreview.operationErrors[code]);
    }
});

for (const lang of languages) test(`subscriber naming has two localized confirmation steps (${lang})`, async () => {
    const labels = copy[lang].network.rebuildPreview.clientChanges;
    for (const text of [labels.fields.label, labels.fields.uniqueName, labels.namingWarning, labels.enabled, labels.disabled]) {
        assert.ok(text.trim());
        assert.deepEqual(params(text), []);
    }
    const elements = new Map();
    const get = (suffix = '') => {
        if (!elements.has(suffix)) elements.set(suffix, {});
        return elements.get(suffix);
    };
    const prompts = [];
    get().showModal = () => {
        get().open = true;
        assert.equal(get('Apply').hidden, false);
        assert.ok(get('Details').textContent.includes(`${labels.fields.label}: — → 🚀 Вход`));
        assert.ok(get('Details').textContent.includes(`${labels.fields.uniqueName}: ${labels.disabled} → ${labels.enabled}`));
        assert.ok(get('Warning').textContent.includes(labels.namingWarning));
        prompts.push(get('Apply').textContent);
        queueMicrotask(() => get('Apply').onclick({ detail: 1 }));
    };
    get().close = () => { get().open = false; get().onclose(); };
    const browser = preview(lang, false, { getElementById: id => get(id.replace(/^rebuildPreview/, '')) });
    const report = { allowed: false, previewId: 'a'.repeat(128), acceptClientChanges: 'b'.repeat(64),
        clientChangesConfirmable: true, nodes: [{ nodeId: id, profiles: [
            { profile: 'main', change: 'unchanged', protectedChanged: false, sections: [] },
        ] }], clientChanges: [{ nodeId: id,
            inbounds: [{ tag: 'extra', port: 8443, changes: [
                { field: 'label', before: '', after: '🚀 Вход' },
                { field: 'uniqueName', before: false, after: true },
            ] }],
        }] };
    assert.deepEqual({ ...await browser.confirmDeploy({ report, removing: false, lookupNode: () => null }) },
        { expectedPreview: report.previewId, acceptClientChanges: report.acceptClientChanges });
    assert.deepEqual(prompts, [labels.review, labels.apply]);
});

const restartToken = 'b'.repeat(64), signedPreview = 'c'.repeat(128), linkId = 'd'.repeat(24);
const coreCode = 'REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED';
const restartCode = 'REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED';
function restartReport() {
    return { allowed: true, previewId: signedPreview,
        portalRestart: { nodeId: id, version: '26.3.27', consentToken: restartToken },
        nodes: [{ nodeId: id, role: 'portal', profiles: [
            { profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] },
        ] }] };
}

function modalFixture() {
    const elements = new Map();
    const get = (suffix = '') => {
        if (!elements.has(suffix)) elements.set(suffix, {});
        return elements.get(suffix);
    };
    get().close = () => { get().open = false; get().onclose(); };
    const document = { getElementById: field => /^rebuildPreview/.test(field) ? get(field.replace(/^rebuildPreview/, '')) : null };
    const show = takeAction => {
        get().showModal = () => {
            get().open = true;
            takeAction({ title: get('Title').textContent, label: get('Apply').textContent, hidden: get('Apply').hidden,
                warning: get('Warning').textContent, details: get('Details').textContent });
        };
    };
    return { document, show, click: (suffix, detail = 1) => get(suffix).onclick({ detail }) };
}

test('the shipped link Apply waits for second confirmation and only sends the reopened tokens', async () => {
    const modal = modalFixture();
    const posts = [], prompts = [], errors = [];
    let run, report = restartReport(), responseStatus = 200, unsupportedCore = false;
    const status = {};
    const button = { dataset: { deployRebuildLink: linkId }, addEventListener(_, listener) { run = listener; },
        closest: () => ({ dataset: { linkApplyResult: 'applied' }, querySelector: () => status, querySelectorAll: () => [] }) };
    modal.document.querySelectorAll = selector => selector === '[data-deploy-rebuild-link]' ? [button] : [];
    const browser = preview('en', false, modal.document, {
        window: { _networkCsrfToken: 'a'.repeat(43), location: { origin: 'http://panel.fixture.invalid' }, crypto: webcrypto },
        URL, AbortController, AbortSignal, setTimeout, clearTimeout, location: { origin: 'http://panel.fixture.invalid' },
        async fetch(url, options) {
            const path = new URL(url).pathname;
            const body = JSON.parse(options.body);
            posts.push({ path, body });
            const apply = path === '/api/cascade/topology/deploy';
            const operationId = options.headers['X-Rebuild-Operation-Id'];
            return { url, status: apply ? responseStatus : unsupportedCore ? 409 : 200, headers: { get: () => 'application/json' },
                json: async () => apply ? responseStatus === 409 ? { operationId, applyOutcome: 'not-dispatched',
                    error: { code: restartCode, outcome: 'not-dispatched', message: marker } }
                    : { allowed: true, nodes: report.nodes, previewId: report.previewId, executionMode: 'rebuild', status: 'succeeded', operationId }
                    : unsupportedCore ? { error: { code: coreCode, message: marker, portalCore: { nodeId: id, version: '26.4.1' } } } : report };
        },
    });
    const catalog = copy.en.network.rebuildPreview;
    modal.show(prompt => {
        prompts.push(prompt);
        try {
            assert.equal(prompt.hidden, false);
            assert.match(prompt.warning, /MAIN/);
            assert.match(prompt.warning, /both chains/);
            assert.equal(prompt.warning, catalog.portalRestart.warning.replace('{node}', `#${id}`));
            assert.ok(prompt.warning.includes(id));
            assert.ok(!JSON.stringify(prompt).includes(report.portalRestart.consentToken));
            assert.equal(posts.filter(row => row.path.endsWith('/deploy')).length, prompts.length > 4 ? 1 : 0);
        } catch (error) { errors.push(error); }
        queueMicrotask(() => {
            if (prompts.length === 2) return modal.click('Cancel');
            modal.click('Apply', 2); // A repeated pointer click is not explicit approval.
            modal.click('Apply');
        });
    });
    await run();
    assert.equal(posts.length, 1);
    report = restamp(report, 'e', 'f');
    await run();
    assert.deepEqual(posts, [
        { path: '/api/cascade/rebuild/preview', body: { linkId } },
        { path: '/api/cascade/rebuild/preview', body: { linkId } },
        { path: '/api/cascade/topology/deploy', body: { linkId, expectedPreview: report.previewId, acceptPortalRestart: report.portalRestart.consentToken } },
    ]);
    assert.equal(status.textContent, 'applied');
    responseStatus = 409;
    report = restamp(report, 'f', 'a');
    await run();
    assert.equal(status.textContent, catalog.operationErrors[restartCode]);
    assert.equal(browser.applyPending(), false);
    assert.deepEqual(errors, []);
    assert.deepEqual(prompts.map(prompt => prompt.label), Array.from({ length: 3 }, () => [catalog.clientChanges.review, catalog.portalRestart.confirm]).flat());
    unsupportedCore = true;
    const corePrompts = [];
    modal.show(prompt => { corePrompts.push(prompt); queueMicrotask(() => modal.click('Cancel')); });
    await run();
    assert.equal(corePrompts.length, 1);
    assert.equal(corePrompts[0].hidden, true);
    assert.equal(corePrompts[0].warning, catalog.portalRestart.unsupportedCore.replace('{nodeId}', id).replace('{version}', '26.4.1'));
    assert.equal(posts.filter(row => row.path.endsWith('/deploy')).length, 2);
});

function restamp(report, previewDigit, consentDigit) {
    return { ...report, previewId: previewDigit.repeat(128), portalRestart: { ...report.portalRestart, consentToken: consentDigit.repeat(64) } };
}

test('a malformed, contradictory or out-of-scope restart offer keeps the dialog close-only', async () => {
    const modal = modalFixture();
    const browser = preview('en', false, modal.document);
    const report = restartReport(), offer = report.portalRestart;
    const options = { linkId, removing: false, lookupNode: () => null };
    const prompts = [];
    modal.show(prompt => { prompts.push(prompt); queueMicrotask(() => modal.click('Cancel')); });
    for (const malformed of [null, { ...offer, stale: true }, { ...offer, consentToken: 'B'.repeat(64) },
        { ...offer, consentToken: restartToken + '\n' }, { ...offer, version: '26.3.28' }, { ...offer, nodeId: linkId },
        { ...offer, nodeId: `${id}\n` }, { ...offer, consentToken: [restartToken] }]) {
        assert.equal(await browser.confirmDeploy({ ...options, report: { ...report, portalRestart: malformed } }), null);
    }
    for (const invalid of [{ allowed: false }, { nodes: [{ ...report.nodes[0], profiles: [{ ...report.nodes[0].profiles[0], profile: 'bridge' }] }] },
        { nodes: [...report.nodes, ...report.nodes] }, { noChanges: true }, { acceptClientChanges: restartToken },
        { previewId: 'c'.repeat(64) }, { transitBlocked: true }]) {
        assert.equal(await browser.confirmDeploy({ ...options, report: { ...report, ...invalid } }), null);
    }
    assert.equal(await browser.confirmDeploy({ ...options, linkId: undefined, report }), null);
    assert.equal(await browser.confirmReport({ ...options, report }), null);
    assert.equal(await browser.confirmRemove({ ...options, report: { ...report, removal: true } }), null);
    assert.equal(prompts.length, 18);
    assert.ok(prompts.every(prompt => prompt.hidden));
});

test('a fork restart set cannot fall back to ordinary Apply', async () => {
    const modal = modalFixture();
    const browser = preview('en', false, modal.document);
    const report = { allowed: true, previewId: signedPreview, nodes: ['1', '2', '3', '4'].map((digit, i) => ({
        nodeId: digit.repeat(24), name: `Node ${digit}`, profiles: [{ profile: i < 2 ? 'bridge' : 'main',
            change: 'replace', protectedChanged: false, sections: ['routing'] }],
    })) };
    const rows = report.nodes.map(({ nodeId, profiles }) => ({ nodeId, profile: profiles[0].profile, estimatedSeconds: [5, 10], ppp: false }));
    const offer = { nodes: rows, consentToken: restartToken };
    const prompts = [];
    modal.show(prompt => { prompts.push(prompt); queueMicrotask(() => modal.click('Cancel')); });
    const options = { linkId, removing: false, requireReserveRestart: true, lookupNode: () => null };
    const bad = [null, {}, { nodes: rows }, { ...offer, consentToken: `${restartToken}\n` },
        { ...offer, nodes: [] }, { ...offer, nodes: rows.slice(1) }, { ...offer, nodes: [...rows.slice(0, 3), rows[1]] },
        ...[{ profile: 'main' }, { nodeId: id }, { estimatedSeconds: [10, 5] }, { ppp: 'false' }, { privateField: marker }]
            .map(fields => ({ ...offer, nodes: [{ ...rows[0], ...fields }, ...rows.slice(1)] }))];
    for (const reserveRestart of bad) assert.equal(await browser.confirmDeploy({ ...options, report: { ...report, reserveRestart } }), null);
    for (const fields of [{ portalRestart: restartReport().portalRestart }, { acceptClientChanges: restartToken },
        { applyOutcome: 'unknown', allowed: false }, { transitBlocked: true }, { previewId: 'b'.repeat(64) }]) {
        assert.equal(await browser.confirmDeploy({ ...options, report: { ...report, reserveRestart: offer, ...fields } }), null);
    }
    assert.equal(await browser.confirmDeploy({ ...options, report }), null);
    assert.equal(await browser.confirmReport({ ...options, report: { ...report, reserveRestart: offer } }), null);
    assert.equal(await browser.confirmRemove({ ...options, report: { ...report, reserveRestart: offer, removal: true } }), null);
    assert.equal(prompts.length, bad.length + 8);
    assert.ok(prompts.every(prompt => prompt.hidden && prompt.warning.includes(copy.en.network.rebuildPreview.unavailable)));
    assert.ok(prompts.every(prompt => !prompt.warning.includes(copy.en.network.rebuildPreview.reserveRestart.warning)));
});

test('probe refusal uses the exact public code and local copy in every language', () => {
    const code = 'REBUILD_SIMPLE_FORK_PROBE_UNPROVED';
    assert.equal(publicOperationErrorCode(code), code);
    for (const lang of languages) {
        const message = copy[lang].network.rebuildPreview.operationErrors[code];
        assert.ok(message);
        assert.equal(operationErrorMessage(code, lang), message);
        assert.equal(preview(lang, false).describeOperationFailure(409, { code, message: marker }).message, message);
    }
});

test('unsupported portal core uses only localized copy and validated metadata', () => {
    for (const lang of languages) {
        const browser = preview(lang, false);
        const catalog = copy[lang].network.rebuildPreview;
        const portalCore = { nodeId: id, version: '26.4.1', stderr: marker };
        const safe = browser.describeOperationFailure(409, { code: coreCode, message: marker, portalCore });
        assert.ok(safe);
        assert.equal(safe.message, catalog.portalRestart.unsupportedCore.replace('{nodeId}', id).replace('{version}', portalCore.version));
        for (const invalid of [{ ...portalCore, nodeId: marker }, { ...portalCore, version: '26.4.1\n' }, undefined]) {
            assert.equal(browser.describeOperationFailure(409, { code: coreCode, message: marker, portalCore: invalid }).message,
                catalog.operationErrors[coreCode]);
        }
    }
});

test('restart Apply refusal needs the matching operation and explicit non-dispatch envelope', () => {
    const browser = preview('en', false);
    const operationId = '00000000-0000-4000-8000-000000000001';
    const error = { code: restartCode, outcome: 'not-dispatched' };
    const body = { operationId, applyOutcome: 'not-dispatched', error };
    assert.equal(browser.applyRefused(409, body, operationId), true);
    assert.equal(browser.applyRefused(400, body, operationId), false);
    assert.equal(browser.applyRefused(409, { ...body, error: { code: restartCode } }, operationId), false);
    assert.equal(browser.applyRefused(409, { ...body, applyOutcome: 'unknown' }, operationId), false);
    assert.equal(browser.applyRefused(409, body, linkId), false);
});

test('local display only: SSH and mKCP use bounded metadata, not response prose', () => {
    for (const lang of languages) {
        const labels = copy[lang].network.rebuildPreview;
        const browser = preview(lang, true);
        const code = 'REBUILD_XRAY_VERSION_UNKNOWN';
        for (const known of ['REBUILD_L2TP_STATE_TRANSITION', 'REBUILD_READBACK_MISMATCH']) {
            assert.equal(publicOperationErrorCode(known), known);
            assert.equal(browser.describeOperationFailure(409, { code: known, message: marker }).message, labels.operationErrors[known]);
        }
        const sshFailure = { nodeId: id, nodeName: 'Server 1', removeHint: true };
        const response = { code, sshFailure, message: marker };
        assert.equal(browser.operationErrorText(response), labels.coreSsh.unreachableRemove.replace('{nodeName}', 'Server 1'));
        assert.equal(preview(lang, false).operationErrorText(response), labels.coreSsh.unreachable.replace('{nodeName}', 'Server 1'));
        assert.equal(browser.operationErrorText({ ...response, sshFailure: { ...sshFailure, nodeId: marker } }), labels.operationErrors[code]);
        const noName = labels.coreSsh.unreachableRemove.replace('{nodeName}', labels.coreSsh.unnamedNode);
        assert.equal(browser.operationErrorText({ ...response, sshFailure: { ...sshFailure, nodeName: marker } }), noName);
        assert.equal(operationErrorMessage(code, lang, { nodeId: id, removeHint: true }), noName);
        assert.doesNotMatch(noName, /\{\w+\}/);
        assert.equal(browser.operationErrorText({ code, nodeId: id, nodeName: marker, message: marker }), labels.operationErrors[code]);
        assert.equal(browser.operationErrorText({ code: { toString: marker }, message: marker }), '');
        assert.equal(browser.operationErrorText({ code: 'REBUILD_PRIVATE_TOKEN', message: marker }), '');
        const issue = { nodeId: id, nodeName: 'Relay', message: marker };
        assert.equal(browser.operationErrorText({ code: installCode, issues: [issue], message: marker }),
            copy[lang].network.rebuildKcpL2tpListenerUnsupported.replace('{nodeName}', 'Relay'));
        assert.equal(browser.operationErrorText({ code: installCode, issues: [{ ...issue, nodeName: marker }], message: marker }),
            labels.operationErrors[installCode]);
    }
});

test('scoped portal lifecycle has its own localized, bounded Apply refusal', () => {
    const expected = { ru: 'Сначала отключите развилку у портала', en: 'First disable split routing on the portal',
        'zh-CN': '请先关闭入口节点的分流' };
    for (const lang of languages) {
        const labels = copy[lang].network.rebuildPreview;
        const browser = preview(lang, true);
        const error = { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', outcome: 'not-dispatched', retryAllowed: false,
            reason: 'portal-scoped-lifecycle-unavailable', message: marker };
        assert.equal(labels.portalScopedLifecycleUnavailable, expected[lang]);
        assert.equal(browser.describeApplyFailure(409, error).message, expected[lang]);
        assert.notEqual(browser.describeApplyFailure(409, { ...error, outcome: 'unknown' }).message, expected[lang]);
        assert.notEqual(browser.describeApplyFailure(409, { ...error, reason: 'live-scoped-transition-unavailable' }).message, expected[lang]);
    }
});

test('scoped Apply displays the SSH node only after confirmed handback', () => {
    for (const lang of languages) {
        const browser = preview(lang, false);
        const labels = copy[lang].network.rebuildPreview;
        const localized = t('network.rebuildPreview.mainCutover.scopedSshUnavailable', lang);
        assert.equal(localized, labels.mainCutover.scopedSshUnavailable);
        assert.match(localized, /SSH/);
        const refused = { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', outcome: 'not-dispatched', retryAllowed: false,
            handbackConfirmed: true, failure: { sshNodeId: id }, message: marker };
        assert.equal(browser.describeApplyFailure(409, refused).message, `${labels.mainCutover.notDispatched} ${localized} #${id}`);
        assert.equal(browser.describeApplyFailure(409, { ...refused, handbackConfirmed: false }).message, labels.mainCutover.unknown);
        assert.equal(browser.describeApplyFailure(409, { ...refused, failure: { sshNodeId: marker } }).message, labels.mainCutover.notDispatched);
    }
});

test('DIRECT busctl diagnostics display page-local copy for Preview and confirmed Apply refusal', () => {
    const code = 'REBUILD_L2TP_XRAY_BUSCTL_FAILED';
    const texts = [];
    for (const lang of languages) {
        const browser = preview(lang, false);
        const labels = copy[lang].network.rebuildPreview;
        const localized = labels.operationErrors[code];
        assert.match(localized, /busctl.*D-Bus.*xray\.service/);
        texts.push(localized);
        assert.equal(browser.describeOperationFailure(409, { code, message: marker }).message, localized);
        const refused = { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', outcome: 'not-dispatched', retryAllowed: false,
            handbackConfirmed: true, reason: code, message: marker };
        assert.equal(browser.describeApplyFailure(409, refused).message, `${labels.mainCutover.notDispatched} ${localized}`);
        assert.equal(browser.describeApplyFailure(409, { ...refused, handbackConfirmed: false }).message, labels.mainCutover.unknown);
        assert.equal(browser.describeApplyFailure(409, { ...refused, reason: `${code}\n` }).message, labels.mainCutover.notDispatched);
    }
    assert.equal(new Set(texts).size, languages.length);
});

test('scoped runtime diagnostics use exact HTTP enums and local copy in all three languages', () => {
    for (const lang of languages) {
        const browser = preview(lang, false);
        const cutover = copy[lang].network.rebuildPreview.mainCutover;
        const refused = t('network.rebuildPreview.refused', lang);
        const runtime = cutover.runtimeRead;
        assert.ok(runtime.notDispatched.trim());
        assert.deepEqual(params(runtime.notDispatched), []);
        assert.deepEqual(params(runtime.diagnostic), ['{check}', '{checkId}', '{node}'].sort());
        assert.deepEqual(Object.keys(runtime.checks).sort(), [...runtimeChecks].sort());
        const failure = { phase: 'read', reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', nodeId: id };
        const denied = { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', outcome: 'not-dispatched',
            handbackConfirmed: true, retryAllowed: false };
        const uncertain = { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', outcome: 'unknown', retryAllowed: false };
        for (const checkId of runtimeChecks) {
            assert.ok(runtime.checks[checkId].trim());
            assert.deepEqual(params(runtime.checks[checkId]), []);
            const diagnostic = runtime.diagnostic.replace('{node}', `#${id}`).replace('{checkId}', checkId)
                .replace('{check}', runtime.checks[checkId]);
            const detail = { ...failure, checkId, nodeName: marker, details: marker };
            const result = browser.describeApplyFailure(409, { ...denied, failure: detail, message: marker });
            assert.equal(result.title, refused);
            assert.equal(result.message, `${runtime.notDispatched} ${diagnostic}`);
            const unknown = browser.describeOperationFailure(409, { ...uncertain, failure: detail, message: marker });
            assert.equal(unknown.title, cutover.title);
            assert.equal(unknown.message, `${cutover.unknown} ${diagnostic}`);
        }
        const detail = { ...failure, checkId: 'runtime-proof-reply' };
        for (const forged of [{ checkId: marker }, { checkId: '__proto__' }, { checkId: 'runtime-unit\n' },
            { nodeId: id.toUpperCase() }, { nodeId: `${id}\n` }, { nodeId: marker },
            { phase: 'cutover' }, { reason: 'REBUILD_MAIN_CAS_UNPROVED' }]) {
            const error = { ...uncertain, failure: { ...detail, ...forged } };
            assert.equal(browser.describeApplyFailure(409, error).message, cutover.unknown);
        }
        for (const forged of [{ outcome: 'not-dispatched' }, { retryAllowed: true }, { handbackConfirmed: true }]) {
            const error = { ...uncertain, ...forged, failure: detail };
            assert.equal(browser.describeApplyFailure(409, error).message, cutover.unknown);
        }
        for (const forged of [{ handbackConfirmed: false }, { retryAllowed: true }, { outcome: 'unknown' }]) {
            const error = { ...denied, ...forged, failure: detail };
            assert.equal(browser.describeApplyFailure(409, error).title, cutover.title);
            assert.ok(!browser.describeApplyFailure(409, error).message.includes(detail.checkId));
        }
        assert.equal(browser.describeApplyFailure(400, { ...denied, failure: detail }), null);
    }
});

for (const lang of languages) test(`ordinary scoped Preview and Confirm display each fixed refusal (${lang})`, async () => {
    const labels = copy[lang].network.rebuildPreview;
    const reasons = labels.ordinaryScopedRefusals;
    assert.deepEqual(Object.keys(reasons).sort(), [...Object.values(ordinaryScopedReasons), pythonStdlibMissing].sort());
    assert.equal(new Set(Object.values(reasons)).size, Object.keys(reasons).length);
    const elements = new Map();
    const get = (suffix = '') => {
        if (!elements.has(suffix)) elements.set(suffix, {});
        return elements.get(suffix);
    };
    get().showModal = () => { get().open = true; };
    get().close = () => { get().open = false; get().onclose(); };
    const browser = preview(lang, false, { getElementById: id => get(id.replace(/^rebuildPreview/, '')) });
    const report = { allowed: false, transitBlocked: true, nodes: [], previewId: 'a'.repeat(128) };
    for (const [reason, message] of Object.entries(reasons)) {
        assert.ok(message.trim());
        assert.deepEqual(params(message), []);
        assert.equal(t(`network.rebuildPreview.ordinaryScopedRefusals.${reason}`, lang), message);
        if (reason === pythonStdlibMissing) {
            const detail = { code: reason, nodeId: id };
            const pending = browser.confirmDeploy({ report: { ...report, transitRefusal: { code: reason, detail } },
                removing: false, lookupNode: () => null });
            assert.ok(get('Warning').textContent.includes(message));
            assert.equal(get('Apply').hidden, true);
            get('Cancel').onclick();
            assert.equal(await pending, null);
            const error = { ...detail, outcome: 'not-dispatched', retryAllowed: false, message: marker };
            assert.equal(browser.describeApplyFailure(409, error).message, `${message} (#${id})`);
            assert.equal(browser.describeApplyFailure(409, { ...error, nodeId: marker }), null);
            continue;
        }
        const pending = browser.confirmDeploy({ report: { ...report, transitRefusal: reason }, removing: false, lookupNode: () => null });
        assert.equal(get().open, true);
        assert.equal(get('Warning').hidden, false);
        assert.ok(get('Warning').textContent.includes(message), reason);
        assert.equal(get('Apply').hidden, true);
        get('Apply').onclick();
        assert.equal(get().open, true);
        get('Cancel').onclick();
        assert.equal(await pending, null);
        const error = { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', reason, outcome: 'not-dispatched', retryAllowed: false, message: marker };
        assert.equal(browser.describeApplyFailure(409, error).message, message);
        assert.notEqual(browser.describeApplyFailure(409, { ...error, outcome: 'unknown' }).message, message);
    }
    const detailed = { code: ordinaryScopedReasons.NATIVE_READINESS, detail: { code: 'MAIN_OBSERVE_XRAY_UNIT', nodeId: '1'.repeat(24) } };
    const pending = browser.confirmDeploy({ report: { ...report, transitRefusal: detailed }, removing: false, lookupNode: () => null });
    assert.ok(get('Warning').textContent.includes(reasons[detailed.code]));
    assert.equal(get('Apply').hidden, true);
    get('Cancel').onclick();
    assert.equal(await pending, null);
    for (const reason of ['guarded-preflight', 'REBUILD_ORDINARY_SCOPED_UNLISTED', '__proto__', marker]) {
        const pending = browser.confirmDeploy({ report: { ...report, transitRefusal: reason }, removing: false, lookupNode: () => null });
        assert.ok(get('Warning').textContent.includes(labels.transitBlocked));
        assert.ok(!get('Warning').textContent.includes(reason));
        get('Cancel').onclick();
        assert.equal(await pending, null);
    }
});

test('installer emits a safe check ID with local remediation in all three languages', () => {
    const refusal = publicInstallFailure(Object.assign(new Error(marker), { code: installCode }));
    assert.deepEqual(refusal, { code: installCode, outcome: 'refused', check: 'KCP_LISTENER_UNSUPPORTED' });
    const texts = new Set();
    for (const lang of languages) {
        assert.ok(installCheckIds.includes(refusal.check));
        const message = t(`rebuildL2tp.installChecks.${refusal.check}`, lang);
        assert.match(message, /mKCP.*TCP/);
        assert.doesNotMatch(message, /KCP_LISTENER_UNSUPPORTED/);
        texts.add(message);
    }
    assert.equal(texts.size, languages.length);
});
