'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { projectReserveActivationDiagnostic } = require('../rebuildReserveActivationDiagnostic');

test('reserve activation retains the four DIRECT stages in bounded diagnostics', () => {
    for (const [stage, code] of [
        ['direct-attest-before', 'REBUILD_PREVIEW_CHANGED'],
        ['direct-stage', 'REBUILD_L2TP_SCOPED_RUNTIME_IO'],
        ['direct-publish', 'REBUILD_LOCK_LOST'],
        ['direct-readback', 'REBUILD_READBACK_MISMATCH'],
    ]) {
        const failure = { stage, code, role: 'reserve', profile: 'main' };
        assert.deepEqual(projectReserveActivationDiagnostic({ ...failure,
            detail: 'STEP:publish', nodeId: 'private-node', message: 'private host output',
        }), failure, stage);
    }
});

test('DIRECT diagnostics do not admit new codes, suffixes, or profile detail', () => {
    assert.equal(projectReserveActivationDiagnostic({ stage: 'direct-publish-extra' }), undefined);
    assert.deepEqual(projectReserveActivationDiagnostic({ stage: 'direct-publish', code: 'PRIVATE_ERROR',
        role: 'other', profile: 'other', detail: 'STEP:publish', controllerDiff: ['private'],
    }), { stage: 'direct-publish', code: 'UNCLASSIFIED' });
});