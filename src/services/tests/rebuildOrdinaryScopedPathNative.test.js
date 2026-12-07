'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { createOrdinaryScopedPathNative } = require('../rebuildOrdinaryScopedPathNative');

const nodeId = '0'.repeat(24);
const request = { nodeId, phase: 'prepared', binding: 'a'.repeat(64), checks: { nodeId, apiPort: 61000, listeners: [] },
    pins: { main: { sha256: 'b'.repeat(64), generation: '1:2:3' }, bridge: { sha256: 'c'.repeat(64), generation: '4:5:6' } } };

test('unavailable connection refuses before executing the observer', async () => {
    const transport = { verifyMainConnection: async () => false, observeOrdinaryScopedPath: async () => assert.fail('dispatched') };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
});

test('successful observation requires a closing connection check', async () => {
    let calls = 0;
    const transport = { verifyMainConnection: async () => ++calls === 1, observeOrdinaryScopedPath: async () => ({
        code: 0, stderr: '', stdout: JSON.stringify({ binding: request.binding, pins: request.pins, main: {}, bridge: {}, listeners: [] }),
    }) };
    const native = createOrdinaryScopedPathNative({ transports: new Map([[nodeId, transport]]), touched: new Set(), verify: async () => true });
    await assert.rejects(native.readHost(request), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
    assert.equal(calls, 2);
});
