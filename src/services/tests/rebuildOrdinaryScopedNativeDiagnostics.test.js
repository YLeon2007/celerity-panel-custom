'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { cutoverFailureDetail, markScopedReceiverRefusal, markScopedStepFailure } = require('../rebuildOrdinaryScopedNativeDiagnostics');
const { activationNotDispatched, activationRefusalCode, scopedUnknownCode, markScopeFailure,
    projectOperationTransitRefusal, projectTransitRefusal, scopedUnknownRefusalForError } = require('../rebuildOrdinaryScopedRefusals');

const nodeId = 'a'.repeat(24), otherNode = 'b'.repeat(24);
const reason = 'REBUILD_MAIN_RUNTIME_UNPROVED';
const checks = ['runtime-deadline', 'runtime-snapshot', 'runtime-routes', 'runtime-plan', 'runtime-proof-file', 'runtime-unit',
    'runtime-pid', 'runtime-process', 'runtime-listener', 'runtime-proof-exec', 'runtime-proof-reply', 'runtime-resample',
    'runtime-xray', 'runtime-agent', 'runtime-plan-size', 'runtime-proof-input', 'runtime-proof-api',
    'runtime-proof-route', 'runtime-proof-users'];
const detailFor = (phase = 'prepare', checkId = 'runtime-plan') => ({
    code: `STEP:${phase}:NATIVE_STEP:${nodeId}`, nodeId, action: 'read', reason, checkId,
});
const detailFromReceiver = (reply, action = 'read') => cutoverFailureDetail('STEP', 'prepare',
    markScopedStepFailure(new Error(), nodeId, { action }, markScopedReceiverRefusal(new Error(), reply)), nodeId, id => id === nodeId);

test('native STEP read retains exactly the runtime check vocabulary', () => {
    for (const checkId of checks) {
        const detail = detailFor('prepare', checkId);
        assert.deepEqual(detailFromReceiver({ ok: false, reason, checkId }), detail);
        const error = markScopeFailure(Object.assign(new Error(), { code: scopedUnknownCode }), detail);
        const transitRefusal = { code: scopedUnknownCode, detail };
        assert.deepEqual(scopedUnknownRefusalForError(error), transitRefusal);
        assert.deepEqual(projectOperationTransitRefusal(transitRefusal, 'unknown'), transitRefusal);
        assert.equal(projectOperationTransitRefusal(transitRefusal, 'refused'), undefined);
    }
    const { checkId, ...legacy } = detailFor();
    assert.deepEqual(detailFromReceiver({ ok: false, reason }), legacy);
    assert.deepEqual(detailFromReceiver({ ok: false, reason, checkId: 'fixture-private-check' }), legacy);
    assert.deepEqual(detailFromReceiver({ ok: false, reason, checkId: `${checkId}\n` }), legacy);
    assert.deepEqual(detailFromReceiver({ ok: false, reason, checkId }, 'stop'), { ...legacy, action: 'stop' });
    assert.equal(projectTransitRefusal({ code: scopedUnknownCode, detail: { ...legacy, action: 'stop', checkId } }), undefined);
    assert.equal(scopedUnknownRefusalForError(Object.assign(new Error(), { code: scopedUnknownCode, detail: detailFor() })), undefined);
});

test('activation accepts only a complete prepare or cutover native runtime read detail', () => {
    for (const phase of ['prepare', 'cutover']) {
        const { checkId, ...legacy } = detailFor(phase);
        for (const detail of [legacy, { ...legacy, checkId }]) {
            const transitRefusal = { code: activationRefusalCode, detail };
            assert.deepEqual(activationNotDispatched(detail), { status: 'not-dispatched', retryAllowed: false, transitRefusal });
            assert.deepEqual(projectOperationTransitRefusal(transitRefusal, 'refused'), transitRefusal);
            assert.equal(projectOperationTransitRefusal(transitRefusal, 'unknown'), undefined);
        }
    }
    const detail = detailFor();
    const { checkId, ...legacy } = detail;
    for (const invalid of [
        { code: detail.code }, detailFor('retire'), { ...detail, nodeId: otherNode }, { ...detail, nodeId: `${nodeId}\n` },
        { ...detail, code: `STEP:prepare:NATIVE_STEP:${nodeId}\n` }, { ...detail, code: `BARRIER:prepared:NATIVE_STEP:${nodeId}` },
        { ...detail, code: `STEP:prepare:PATH_REPLY:${nodeId}` }, { ...detail, action: 'stop' },
        { ...detail, reason: 'REBUILD_MAIN_LOCK_UNPROVED' }, { ...detail, reason: undefined },
        { ...detail, checkId: 'runtime-private' }, { ...detail, checkId: null }, { ...detail, checkId: [checkId] },
        { ...detail, transportCode: 'SSH_HELD_IO' }, { ...detail, frameCheck: 'liveness' },
        { ...detail, private: 'fixture-private' }, Object.defineProperty({ ...legacy }, 'checkId', { get: () => checkId }),
        Object.assign(Object.create(detail), { code: detail.code }),
    ]) assert.equal(projectTransitRefusal({ code: activationRefusalCode, detail: invalid }), undefined);
    const retired = { code: scopedUnknownCode, detail: detailFor('retire') };
    assert.deepEqual(projectOperationTransitRefusal(retired, 'unknown'), retired);
    const ssh = { code: activationRefusalCode, detail: { code: 'SCOPE:SSH', nodeId } };
    assert.deepEqual(projectOperationTransitRefusal(ssh, 'refused'), ssh);
});
