'use strict';

const assert = require('node:assert/strict');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { deflateSync, inflateSync } = require('node:zlib');
const Module = require('node:module');
const test = require('node:test');

const file = require.resolve('../rebuildRelayDirect');
const manifest = require('../rebuildRelayDirectPayload.json');
const limits = '-k 4s 125s';
const request = JSON.stringify({ action: 'prove-applied-main', machineId: 'a'.repeat(32), appliedMain: 'b'.repeat(64) });
const sha = data => createHash('sha256').update(data).digest('hex');

function loadDirect({ source = readFileSync(file), overrides = {}, overrideManifest = manifest } = {}) {
    const m = new Module(file, module);
    m.filename = file;
    m.paths = module.paths;
    const original = m.require.bind(m);
    m.require = name => name === './rebuildRelayDirectPayload.json' ? overrideManifest
        : name === 'node:fs' ? { readFileSync: path => overrides[path] ?? readFileSync(path) } : original(name);
    m._compile(source.toString(), file);
    return m.exports;
}

// Make both cases use the same checked-in pack; never substitute the host bytes.
test('Apply prefers bounded binary framing over 120 KiB and keeps JSON out of argv', () => {
    const { directRequest, directBundleSizes } = require('../rebuildRelayDirect');
    const sizes = directBundleSizes(limits);
    const legacy = directRequest(limits, request);
    const framed = directRequest(limits, request, { mapApply: true });
    assert.equal(sizes.encodedBytes, Math.ceil(manifest.directSize / 120) * 139);
    if (sizes.legacyArgvBytes <= 128 * 1024) {
        assert.equal(Buffer.byteLength(legacy.command) + 1, sizes.legacyArgvBytes);
        assert.equal(legacy.stdin, request);
    } else assert.ok(Buffer.isBuffer(legacy.stdin));
    assert.ok(sizes.encodedBytes > 120 * 1024, 'fixture must exercise stream selection');
    assert.ok(Buffer.isBuffer(framed.stdin));
    assert.equal(sha(framed.stdin.subarray(0, manifest.directSize)), manifest.sha256);
    assert.deepEqual(framed.stdin.subarray(manifest.directSize), Buffer.from(request));
    assert.equal(Buffer.byteLength(framed.command) + 1, sizes.stdinArgvBytes);
    assert.ok(sizes.stdinArgvBytes < 4096);
    assert.ok(!framed.command.includes('prove-applied-main') && !framed.command.includes('a'.repeat(32)));
    assert.throws(() => directRequest('125s; false', request), { code: 'REBUILD_L2TP_DIRECT_COMMAND_INVALID' });
    assert.throws(() => directRequest(limits, 'x'.repeat(25 * 1024 * 1024 + 1)), { code: 'REBUILD_L2TP_INSTALL_INPUT_INVALID' });
});

test('stock-compatible command is byte-identical when its assembled argument fits', () => {
    const { directRequest, directBundleSizes } = require('../rebuildRelayDirect');
    // A joined successor can be larger than the stock command; the separate
    // oversized test below verifies that case without invoking old E2BIG.
    if (manifest.sha256 !== 'c310aedbb1a327ca58387cce92dba7f47a227bd504ce4794e0b8c8db8137f4c1') return;
    const packed = directRequest(limits, request);
    // Actual baseline argv SHA-256 (excluding the terminal NUL), measured
    // from 2669857e. This stays runnable in source archives with no .git.
    assert.equal(sha(packed.command), '44b316654a653e96adbbeebc6cc6dab2930d145c80ab3f974e7a35d6ac25357d');
    assert.equal(packed.stdin, request);
    assert.equal(directBundleSizes(limits).legacyArgvBytes, Buffer.byteLength(packed.command) + 1);
});

test('opens no command on stale local source or local compressed artifact', () => {
    const dir = join(__dirname, '..');
    const host = join(dir, 'rebuildRelayDirectHost.py');
    assert.throws(() => loadDirect({ overrides: { [host]: Buffer.concat([readFileSync(host), Buffer.from('\n')]) } })
        .directRequest(limits, request, { mapApply: true }), { code: 'REBUILD_L2TP_DIRECT_BUNDLE_INVALID' });
    const xz = join(dir, 'rebuildRelayDirectPayload.xz');
    const changed = readFileSync(xz);
    changed[changed.length > 100 ? 100 : 0] ^= 1;
    assert.throws(() => loadDirect({ overrides: { [xz]: changed } }).directRequest(limits, request),
        { code: 'REBUILD_L2TP_DIRECT_BUNDLE_INVALID' });
});

test('large packed closure still selects the bounded command, even for legacy callers', () => {
    const xz = join(__dirname, '..', 'rebuildRelayDirectPayload.xz');
    const orig = readFileSync(xz);
    // Selection-only test: a larger same-manifest-shape section. Do not run it.
    const packed = Buffer.concat([orig.subarray(0, manifest.directSize), Buffer.alloc(4096)]);
    const { directRequest, directBundleSizes } = loadDirect({
        overrides: { [xz]: Buffer.concat([packed, orig.subarray(manifest.directSize)]) },
        overrideManifest: { ...manifest, directSize: packed.length, sha256: sha(packed) },
    });
    const sizes = directBundleSizes(limits);
    assert.ok(sizes.legacyArgvBytes > 128 * 1024);
    const invocation = directRequest(limits, request);
    assert.ok(Buffer.isBuffer(invocation.stdin));
    assert.deepEqual(invocation.stdin.subarray(packed.length), Buffer.from(request));
    // This repository's inline budget corresponds to Linux on 4 KiB pages.
    const pageSize = Number(spawnSync('/usr/bin/getconf', ['PAGESIZE'], { encoding: 'ascii' }).stdout);
    if (process.platform === 'linux' && pageSize === 4096) {
        assert.equal(spawnSync('/usr/bin/true', ['x'.repeat(sizes.legacyArgvBytes - 1)]).error?.code, 'E2BIG');
    }
});

test('unframeDirectStdin recognizes the producer and owns the exact UTF-8 request tail', () => {
    const { directRequest } = require('../rebuildRelayDirect');
    const text = JSON.stringify({ action: 'preflight', label: 'привет 🌐' });
    const { command, stdin } = directRequest(limits, text, { mapApply: true });
    assert.ok(Buffer.isBuffer(stdin));
    // SSH writes can split inside both the pack and the UTF-8 tail.
    const received = Buffer.concat([stdin.subarray(0, 17), stdin.subarray(17, stdin.length - 4), stdin.subarray(-4)]);
    const tail = unframeDirectStdin(command, received);
    received.fill(0);
    assert.equal(tail, text);
    assert.deepEqual(JSON.parse(tail), JSON.parse(text));
    const inlineCommand = command.replace("-c '", "-c '_c3_payload=\"fixture\"\n");
    assert.equal(unframeDirectStdin(inlineCommand, text), text);
    const inlineBytes = Buffer.from(text);
    assert.equal(unframeDirectStdin(inlineCommand, inlineBytes), inlineBytes);
});

test('unframeDirectStdin rejects corrupt, short, and mismatched frames', () => {
    const { command, stdin } = require('../rebuildRelayDirect').directRequest(limits, request, { mapApply: true });
    const corrupt = Buffer.from(stdin);
    corrupt[0] = 0x7b; // Looking like JSON cannot turn a framed invocation into a legacy one.
    assert.throws(() => unframeDirectStdin(command, corrupt), /packed prefix must match/);
    assert.throws(() => unframeDirectStdin(command, stdin.subarray(0, manifest.directSize - 1)), /complete packed prefix/);
    assert.throws(() => unframeDirectStdin(command, Buffer.concat([stdin.subarray(0, manifest.directSize - 1), Buffer.from(request)])),
        /packed prefix must match/);
    assert.throws(() => unframeDirectStdin(command, stdin.subarray(0, manifest.directSize)), /complete packed prefix and JSON/);
    assert.throws(() => unframeDirectStdin(command, request), /must be binary/);
    const commandWithWrongPin = command.replace(/b64decode\("([^"]+)"\)/, (_, encoded) => {
        const loader = inflateSync(Buffer.from(encoded, 'base64')).toString('ascii');
        const changed = loader.replace(`_c3_take(${manifest.directSize},`, `_c3_take(${manifest.directSize + 1},`);
        assert.notEqual(changed, loader);
        return `b64decode("${deflateSync(changed).toString('base64')}")`;
    });
    assert.throws(() => unframeDirectStdin(commandWithWrongPin, stdin), /loader pins must match/);
    const invalidUtf8 = Buffer.from(stdin);
    invalidUtf8[manifest.directSize + 1] = 0xff;
    assert.throws(() => unframeDirectStdin(command, invalidUtf8), { code: 'ERR_ENCODING_INVALID_ENCODED_DATA' });
});

test('ordinary Apply publication carries both complete ordered map images only when supplied', async () => {
    const { applyRelayNetwork } = require('../rebuildRelayDirect');
    const machineId = 'a'.repeat(32), backupId = 'b'.repeat(32), nodeId = 'c'.repeat(24);
    const proof = 'd'.repeat(64), newProof = 'e'.repeat(64);
    const state = { node: nodeId, rebuildMachineId: machineId, backupId, clientCidr: '10.20.30.0/24',
        tproxyPort: 12345, fwmark: 321, routeTable: 321, rebuildInstallToken: '12345678-1234-4234-8234-123456789abc' };
    const publication = { nodeId, stageId: state.rebuildInstallToken, profiles: { main: proof, bridge: proof },
        bridgeUnit: 'fixture', bridgeActive: false };
    const a = { ipAddress: '10.20.30.2', port: 32001 }, b = { ipAddress: '10.20.30.3', port: 32002 };
    const accountMap = { before: [a], after: [a, b] };
    const seen = [];
    const run = async (command, { stdin }) => {
        seen.push(JSON.parse(unframeDirectStdin(command, stdin)));
        return { code: 0, stdout: `${JSON.stringify({ ok: true, backupId, proof: newProof })}\n`, stderr: '' };
    };
    const publish = value => applyRelayNetwork(run, machineId, state, 'publish-apply-profiles', proof, false, undefined, value);
    await publish(publication);
    await publish({ ...publication, accountMap });
    await assert.rejects(publish({ ...publication, accountMap: { before: [b, a], after: [a] } }));
    assert.equal(seen.length, 2);
    assert.equal(Object.hasOwn(seen[0], 'accountMap'), false);
    assert.deepEqual(seen[1], { ...seen[0], accountMap });
});
