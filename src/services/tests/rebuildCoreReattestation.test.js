'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { coreSuccessor, assertCompatibleCoreSnapshot, reattestAfterCoreUpdate,
    CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNSUPPORTED } = require('../rebuildCoreReattestation');
const p = '000000000000000000000001', b = '000000000000000000000002';
const old = { version: '26.3.27', digest: '1'.repeat(64) };
const next = { version: old.version, digest: '2'.repeat(64) };
const peer = { version: '26.5.9', digest: '3'.repeat(64) };
const opening = [[p, old], [b, peer]];
const closing = [[p, next], [b, peer]];
const snapshot = { versions: [[p, old.version]], profiles: [{ sha256: '4'.repeat(64) }], other: { history: true } };

test('same Xray version, different binary: publish only the verified core and preserve applied profile pins', () => {
    const successor = coreSuccessor({ snapshot, nodeId: p, previousCore: old, currentCore: next, opening, closing });
    assert.deepEqual(successor.coreIdentities, closing);
    assert.deepEqual(successor.versions, snapshot.versions);
    assert.deepEqual(successor.profiles, snapshot.profiles);
    assert.deepEqual(successor.other, snapshot.other);
    assert.match(successor.generation, /^[a-f0-9]{32}$/);
});

test('a valid numeric upgrade refreshes only the selected composition version hint', () => {
    const update = { ...next, version: '26.5.9' };
    const successor = coreSuccessor({ snapshot, nodeId: p, previousCore: old, currentCore: update,
        opening, closing: [[p, update], [b, peer]] });
    assert.deepEqual(successor.versions, [[p, update.version]]);
});

test('wrong old, wrong selected new and same-version neighbor drift never publish', () => {
    const run = input => coreSuccessor({ snapshot, nodeId: p, previousCore: old, currentCore: next, opening, closing, ...input });
    for (const input of [{ previousCore: next }, { currentCore: old },
        { closing: [[p, next], [b, { ...peer, digest: '5'.repeat(64) }]] },
        { snapshot: { ...snapshot, coreIdentities: [[p, old], [b, { ...peer, digest: '5'.repeat(64) }]] } }]) {
        assert.throws(() => run(input), { code: CORE_SNAPSHOT_MISMATCH });
    }
    assert.throws(() => run({ currentCore: { ...next, digest: [next.digest] } }), { code: CORE_SNAPSHOT_UNSUPPORTED });
});

test('older settled REALITY fingerprint is not normalized for a more restrictive core', () => {
    const link = { portalNode: p, bridgeNode: b, mode: 'reverse', tunnelSecurity: 'reality', realityFingerprint: 'random' };
    const nodes = [{ _id: p, cascadeRole: 'portal' }, { _id: b, cascadeRole: 'bridge' }];
    const checked = { versions: [[p, old.version], [b, peer.version]] };
    assert.doesNotThrow(() => assertCompatibleCoreSnapshot(checked, nodes, [link], opening));
    assert.throws(() => assertCompatibleCoreSnapshot(checked, nodes, [link], [[p, { ...next, version: '26.11.1' }], [b, peer]]),
        { code: CORE_SNAPSHOT_UNSUPPORTED });
    assert.equal(link.realityFingerprint, 'random');
});

test('receipt and caller-authored scope alone cannot open reattestation', async () => {
    await assert.rejects(reattestAfterCoreUpdate({ nodeId: p, previousCore: old, currentCore: next, scope: Object.freeze({}) }),
        { code: CORE_SNAPSHOT_UNSUPPORTED });
});
