'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const test = require('node:test');

test('DIRECT runtime reattestation: modeled host with real file and lock guards', () => {
    const result = spawnSync('/usr/bin/python3', ['-I', '-B', join(__dirname, 'rebuildRelayDirectReattestHost.py'), '-v'],
        { cwd: join(__dirname, '../../..'), env: {}, encoding: 'utf8', timeout: 60000 });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
});

test('DIRECT Debian charon upgrade: authenticated conffiles and native private dpkg-query', () => {
    const result = spawnSync('/usr/bin/python3', ['-I', '-B', join(__dirname, 'rebuildRelayDirectSwanUpgradeHost.py')],
        { cwd: join(__dirname, '../../..'), env: {}, encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
});

test('DIRECT settled Apply receipt: real file, lock, wire and stock absence predicates', () => {
    // This fixture imports a sibling native-I/O veto before loading the helper.
    const result = spawnSync('/usr/bin/python3', ['-B', join(__dirname, 'rebuildTransitDirectReceiptHost.py'), '-v'],
        { cwd: join(__dirname, '../../..'), env: {}, encoding: 'utf8', timeout: 45000 });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
});
