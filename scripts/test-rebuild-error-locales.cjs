'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const ejs = require('ejs');
const { t } = require('../src/middleware/i18n');
const { installCheckIds, publicInstallFailure } = require('../src/services/rebuildRelayInstallDiagnostics');
const { operationErrorMessage, publicOperationErrorCode } = require('../src/services/rebuildOperationErrors');

const languages = ['en', 'ru', 'zh-CN'];
const copy = Object.fromEntries(languages.map(lang => [lang, require(`../src/locales/${lang}.json`)]));
const read = file => readFileSync(join(__dirname, '..', file), 'utf8');
const params = text => [...new Set(text.match(/\{\w+\}/g))].sort();
const installCode = 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED';
const id = 'a'.repeat(24);
const marker = '<private config>\u202e';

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

function preview(lang, canRemoveUnreachable) {
    const filename = join(__dirname, '..', 'views/partials/rebuild-preview.ejs');
    const html = ejs.render(readFileSync(filename, 'utf8'), {
        lang, t: key => t(key, lang), locales: copy[lang], canRemoveUnreachable,
    }, { filename });
    const window = {}, context = vm.createContext({ window, document: {}, fetch() { assert.fail('display cannot dispatch'); } });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    vm.runInContext(read('public/js/rebuild-preview.js'), context);
    return window.C3RebuildPreview;
}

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
