'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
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
const runtimeChecks = ['runtime-deadline', 'runtime-snapshot', 'runtime-routes', 'runtime-plan', 'runtime-proof-file',
    'runtime-unit', 'runtime-pid', 'runtime-process', 'runtime-listener', 'runtime-proof-exec', 'runtime-proof-reply',
    'runtime-resample', 'runtime-xray', 'runtime-agent', 'runtime-plan-size', 'runtime-proof-input', 'runtime-proof-api',
    'runtime-proof-route', 'runtime-proof-users'];

test('explicit RU/EN/ZH keys and placeholder parity on the rebuild reason surfaces', () => {
    const scope = l => ({
        ...l.network.rebuildPreview.operationErrors,
        ...l.network.rebuildPreview.coreSsh,
        ...l.network.removeUnreachable.reasons,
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
        for (const code of Object.keys(copy.en.network.rebuildPreview.operationErrors)) {
            assert.equal(publicOperationErrorCode(code), code);
            const message = operationErrorMessage(code, lang);
            assert.ok(message && !message.startsWith('network.'), `${lang}: ${code}`);
            if (code !== 'REBUILD_FAILED') assert.notEqual(message, operationErrorMessage('REBUILD_FAILED', lang), code);
        }
    }
});

function preview(lang, canRemoveUnreachable, document = {}) {
    const filename = join(__dirname, '..', 'views/partials/rebuild-preview.ejs');
    const html = ejs.render(readFileSync(filename, 'utf8'), {
        lang, t: key => t(key, lang), locales: copy[lang], canRemoveUnreachable,
    }, { filename });
    const window = {}, context = vm.createContext({ window, document, fetch() { assert.fail('display cannot dispatch'); } });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    const asset = read('public/js/rebuild-preview.js');
    assert.equal(html.match(/\/js\/rebuild-preview\.js\?v=([0-9a-f]{16})/)[1], createHash('sha256').update(asset).digest('hex').slice(0, 16));
    vm.runInContext(asset, context);
    return window.C3RebuildPreview;
}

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
