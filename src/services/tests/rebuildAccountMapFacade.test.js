'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const Module = require('node:module');
const { EventEmitter } = require('node:events');
const { createHash } = require('node:crypto');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, basename } = require('node:path');
const { spawnSync } = require('node:child_process');

process.env.PANEL_DOMAIN = 'codec.fixture.invalid';
process.env.ACME_EMAIL = 'test@example.invalid';
process.env.ENCRYPTION_KEY = '0'.repeat(64);
process.env.SESSION_SECRET = 'fixture-only-map-codec';
const logger = require.resolve('../../utils/logger');
require.cache[logger] = { loaded: true, exports: Object.freeze({ debug() {}, info() {}, warn() {}, error() {} }) };
const NodeSSH = require('../nodeSSH');
test.after(() => require('../sshPoolService').closeAll());

const packRoot = process.env.C3_CODEC_PACK_ROOT; // optional offline repack; production has no such override
const hostPath = require.resolve('../rebuildRelayDirectHost.py');
const directPath = require.resolve('../rebuildRelayDirect');
const transportPath = require.resolve('../rebuildTransport');
const manifestPath = require.resolve('../rebuildRelayDirectPayload.json');
const payloadPath = require.resolve('../rebuildRelayDirectPayload.xz');
const manifest = packRoot ? JSON.parse(readFileSync(join(packRoot, 'src/services', basename(manifestPath)))) : require(manifestPath);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const current = manifest.sources.at(-1).sha256 === sha(readFileSync(hostPath));
const packedTest = (name, fn) => test(name, { skip: current ? false : 'requires assembled offline repack (C3_CODEC_PACK_ROOT)' }, fn);

function load(file, overrides) {
    const m = new Module(file, module);
    m.filename = file;
    m.paths = module.paths;
    const original = m.require.bind(m);
    m.require = name => Object.hasOwn(overrides, name) ? overrides[name] : original(name);
    const baseline = file === transportPath && process.env.C3_CODEC_TEST_TRANSPORT_BASELINE;
    m._compile(readFileSync(baseline || file, 'utf8'), file);
    return m.exports;
}

const readPackedSource = path => readFileSync(packRoot && path === payloadPath
    ? join(packRoot, 'src/services', basename(path)) : path);
const loadDirect = (bundleManifest, read = readPackedSource) => load(directPath, {
    './rebuildRelayDirectPayload.json': bundleManifest,
    'node:fs': { readFileSync: read },
});
const direct = loadDirect(manifest);
const nodeId = '1'.repeat(24), machineId = 'a'.repeat(32), backupId = 'b'.repeat(32), profileSha256 = 'c'.repeat(64);
const network = { clientCidr: '10.255.1.0/24', tproxyPort: 12345, fwmark: 77, routeTable: 177 };
const state = { rebuildMachineId: machineId, backupId, rebuildInstallToken: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', ...network };
const ip = '192.0.2.10';
const before = [{ ipAddress: '10.255.1.4', port: 32001 }, { ipAddress: '10.255.1.10', port: 32002 }];
const after = [{ ...before[0], port: 32002 }, before[1]];
const generation = 'a'.repeat(64), successor = 'b'.repeat(64);
const read = { profileSha256, rows: before }, write = { profileSha256, before, after, generation };
const reply = rows => ({ ok: true, backupId, profileSha256, rows, generation: rows === before ? generation : successor });
const frame = rows => ({ code: 0, stdout: `${JSON.stringify(reply(rows))}\n`, stderr: '' });
const refuse = { code: 'REBUILD_L2TP_APPLY_NETWORK_REFUSED' };
const unknown = { code: 'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true, retryAllowed: false };
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';
const exactPacket = (bytes, writing) => {
    assert.ok(Buffer.isBuffer(bytes));
    assert.equal(sha(bytes.subarray(0, manifest.directSize)), manifest.sha256);
    const expected = { action: writing ? 'apply-account-map' : 'observe-apply-account-map', machineId, backupId, network,
        profileSha256, ...(writing && { before, after, generation }) };
    assert.deepEqual(bytes.subarray(manifest.directSize), Buffer.from(JSON.stringify(expected)));
};

function bound(handle, { grant = true, protocol = true, onOpen = () => {}, onEnd = () => {} } = {}) {
    const client = new EventEmitter();
    client._sock = { destroy() { this.destroyed = true; } };
    client.end = () => {};
    let locked = true, entitled = grant, opened = 0, ownerChecks = 0, chunksWritten = 0;
    const commands = [], packets = [];
    client.exec = (command, ack) => {
        commands.push(command);
        const emit = (stream, result) => setImmediate(() => {
            if (result.stdout) stream.emit('data', Buffer.from(result.stdout));
            if (result.stderr) stream.stderr.emit('data', Buffer.from(result.stderr));
            stream.emit('close', result.code);
            stream.stderr.emit('end');
        });
        const stream = new EventEmitter();
        stream.stderr = new EventEmitter();
        stream.destroy = () => stream.emit('close');
        if (command === machineCommand) {
            stream.write = () => assert.fail('machine probe must not carry stdin');
            ack(null, stream);
            emit(stream, { code: 0, stdout: `${machineId}\n`, stderr: '' });
            return;
        }
        assert.match(command, /^\/usr\/bin\/timeout -k 4s 125s \/usr\/bin\/python3 -I -B -c /);
        assert.ok(Buffer.byteLength(command) + 1 < 4096);
        const chunks = [];
        stream.write = chunk => { chunksWritten++; chunks.push(Buffer.from(chunk)); return true; };
        stream.end = done => {
            const bytes = Buffer.concat(chunks);
            packets.push(bytes);
            onEnd();
            done?.();
            emit(stream, handle(command, bytes));
        };
        onOpen(); // exact exec acknowledgement seam, before NodeSSH's verifier
        ack(null, stream);
    };
    class FixtureSSH extends NodeSSH {
        async _openDirectClient() { opened++; return client; }
        exec() { assert.fail('must use the original execPinned, not the general executor'); }
    }
    let receiver = direct;
    if (!protocol) receiver = { ...direct, supportsAccountProfileApply: () => false };
    else if (process.env.C3_CODEC_TEST_TRANSPORT_BASELINE) receiver = { ...direct, accountMapProtocol: 1 };
    const transport = load(transportPath, { './nodeSSH': FixtureSSH, './rebuildRelayDirect': receiver });
    const fence = { binding: { nodeId, host: ip, port: 22, username: 'test', sshHostKeySha256: 'e'.repeat(64), machineId },
        merged: true, check: async () => entitled };
    const peer = transport.createBoundRelayTransport({ ssh: {} }, fence, async () => { ownerChecks++; return locked; },
        state, undefined, true);
    return { peer, commands, packets, opened: () => opened, ownerChecks: () => ownerChecks, chunksWritten: () => chunksWritten,
        lose: () => { locked = false; }, revokeBinding: () => { entitled = false; }, replaceSocket: () => { client._sock = {}; } };
}

packedTest('exact receiver source pin enables the scoped account protocol', () => {
    assert.equal(direct.supportsAccountProfileApply(), true);
});

packedTest('historical and current DIRECT pins cannot be cross-paired', () => {
    const previousSource = '88e5b0f5d150caae6e53ce871545cab3c70a82fe302f14b6c1bbf201fd8096b9';
    const previousPrefix = '9f2b2deed7bf6f7d5e336980c0adf35017a191e9042f26d847696311af33ce35';
    assert.notEqual(manifest.sources.at(-1).sha256, previousSource);
    assert.notEqual(manifest.sha256, previousPrefix);
    const withSource = sha256 => ({ ...manifest, sources: [...manifest.sources.slice(0, -1),
        { ...manifest.sources.at(-1), sha256 }] });
    for (const mixed of [withSource(previousSource), { ...manifest, sha256: previousPrefix }]) {
        let reads = 0;
        const candidate = loadDirect(mixed, path => { reads++; return readPackedSource(path); });
        assert.equal(candidate.supportsAccountProfileApply(), false);
        // A late hash/length rejection alone would also return false. Require
        // the exact-pair gate to refuse before even reading any bundle bytes.
        assert.equal(reads, 0);
    }
});

packedTest('changed DIRECT bytes cannot advertise account support, even with a matching manifest digest', () => {
    const changed = readPackedSource(payloadPath);
    changed[0] ^= 1;
    const readChanged = path => path === payloadPath ? changed : readPackedSource(path);
    assert.equal(loadDirect(manifest, readChanged).supportsAccountProfileApply(), false);
    const repinned = { ...manifest, sha256: sha(changed.subarray(0, manifest.directSize)) };
    assert.equal(loadDirect(repinned, readChanged).supportsAccountProfileApply(), false);
});

test('an unqualified receiver does not expose account map actions, even with codec methods present', async () => {
    assert.equal(Object.hasOwn(direct, 'accountMapProtocol'), false);
    const f = bound(() => assert.fail('unqualified transport has no map dispatch'), { protocol: false });
    assert.equal(f.peer.observeApplyAccountMap, undefined);
    assert.equal(f.peer.applyAccountMap, undefined);
    assert.equal(f.peer.applyAccountProfiles, undefined);
    assert.equal(f.opened(), 0);
});

test('reject invalid independent pins, non-owned rows and invalid one-source deltas before any command', async () => {
    const never = () => assert.fail('invalid request reached exec');
    for (const input of [{ ...write, profileSha256: `${profileSha256}\n` }, { profileSha256, before, after },
        { ...write, generation: `${generation}\n` }, { ...write, generation: null }, { ...write, extra: 1 },
        { ...write, after: before }, { ...write, after: [] }, { ...write, before: [...before].reverse() },
        { ...write, before: [Object.create(before[0]), before[1]] }, { ...write, before: [before[0], before[0]] },
        { ...write, before: [{ ...before[0], ipAddress: '10.255.1.0' }, before[1]] },
        { ...write, before: [{ ...before[0], ipAddress: '10.255.1.255' }] },
        { ...write, before: [{ ...before[0], ipAddress: '10.255.2.4' }] }]) {
        await assert.rejects(direct.applyAccountMap(never, machineId, state, input), refuse);
    }
    for (const invalid of [{ ...state, backupId: `${backupId}\n` }, { ...state, rebuildMachineId: '0'.repeat(32) }]) {
        await assert.rejects(direct.observeApplyAccountMap(never, machineId, invalid, read), refuse);
    }
    await assert.rejects(direct.observeApplyAccountMap(never, machineId, state, { profileSha256 }), refuse);
});

packedTest('exact observe → apply → independent observe on one pinned client, no second write', async t => {
    const f = bound((_command, bytes) => {
        const nth = f.packets.length;
        assert.ok(nth >= 1 && nth <= 3);
        exactPacket(bytes, nth === 2);
        return frame(nth === 1 ? before : after);
    });
    t.after(() => f.peer.close());
    await f.peer.attest();
    assert.deepEqual(await f.peer.observeApplyAccountMap(read), reply(before));
    assert.deepEqual(await f.peer.applyAccountMap(write), reply(after));
    assert.deepEqual(await f.peer.observeApplyAccountMap({ profileSha256, rows: after }), reply(after));
    await assert.rejects(f.peer.applyAccountMap(write), refuse);
    assert.equal(f.opened(), 1);
    assert.equal(f.packets.length, 3);
    assert.equal(f.ownerChecks(), 15); // initial attestation + four barriers per RPC
    assert.equal(f.commands.filter(command => command === machineCommand).length, 4);
});

packedTest('late loss of original lock, binding, or socket has zero chunks and no retry', async t => {
    for (const cut of ['lose', 'revokeBinding', 'replaceSocket']) await t.test(cut, async t => {
        const f = bound(() => assert.fail('no bytes after handoff veto'), { onOpen: () => f[cut]() });
        t.after(() => f.peer.close());
        await f.peer.attest();
        await assert.rejects(f.peer.applyAccountMap(write), unknown);
        await assert.rejects(f.peer.applyAccountMap(write), refuse);
        assert.equal(f.opened(), 1);
        assert.equal(f.chunksWritten(), 0);
        assert.equal(f.packets.length, 0);
        assert.equal(f.commands.length, 3); // initial probe, per-RPC probe, receiver open
    });
});

packedTest('an exact write ACK arriving after owner loss does not settle', async t => {
    const f = bound((_command, bytes) => { exactPacket(bytes, true); return frame(after); }, { onEnd: () => f.lose() });
    t.after(() => f.peer.close());
    await f.peer.attest();
    await assert.rejects(f.peer.applyAccountMap(write), unknown);
    await assert.rejects(f.peer.applyAccountMap(write), refuse);
    assert.equal(f.opened(), 1);
    assert.equal(f.packets.length, 1);
});

packedTest('malformed replies, refusal and missing ACK never become successful write proof', async () => {
    const expected = frame(after), shape = reply(after);
    const out = value => ({ ...expected, stdout: `${JSON.stringify(value)}\n` });
    for (const result of [{ ...expected, stderr: '!' }, { ...expected, code: undefined }, { ...expected, code: 75 },
        { code: 70, stderr: 'DIRECT_ACCOUNT_MAP_UNSUPPORTED\n', stdout: '' }, { ...expected, stdout: expected.stdout.trimEnd() },
        { ...expected, stdout: expected.stdout.replace('{', '{"ok":false,') }, out({ ...shape, extra: true }),
        out({ ...shape, rows: after.slice(0, 1) }), out({ ...shape, rows: before }), out({ ...shape, rows: [...after].reverse() }),
        out({ ...shape, backupId: '0'.repeat(32) }), out({ ...shape, profileSha256: '0'.repeat(64) }),
        out({ ...shape, generation }), out({ ...shape, generation: undefined }), out({ ...shape, generation: 'G'.repeat(64) }),
        out({ ...shape, generation: `${successor}\n` }),
        { ...expected, stdout: expected.stdout.replace('"ok":true', `"generation":"${successor}","ok":true`) }]) {
        let calls = 0;
        await assert.rejects(direct.applyAccountMap(async (_command, options) => {
            exactPacket(options.stdin, true);
            assert.equal(options.timeout, 145000);
            assert.equal(options.maxOutputBytes, Buffer.byteLength(expected.stdout));
            calls++;
            return result;
        }, machineId, state, write), unknown);
        assert.equal(calls, 1);
    }
});

packedTest('both real packed receivers parse their frames over local pipes (isolated wrong-machine refusals)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'map-codec-pipe-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const machine = join(dir, 'machine-id');
    writeFileSync(machine, `${'0'.repeat(32)}\n`);
    for (const writing of [false, true]) {
        const action = writing ? direct.applyAccountMap : direct.observeApplyAccountMap;
        let invocation, raw;
        await assert.rejects(action(async (command, {stdin}) => {
            invocation = { command, stdin };
            // No host /etc, /run, credentials or network. The file is deliberately
            // wrong; parsing and the real DIRECT flock must precede this refusal.
            const result = spawnSync('/usr/bin/bwrap', ['--unshare-user', '--uid', '0', '--gid', '0', '--unshare-net',
                '--die-with-parent', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
                '--symlink', 'usr/lib64', '/lib64', '--symlink', 'usr/bin', '/bin', '--dev', '/dev',
                '--dir', '/etc/systemd/system', '--ro-bind', machine, '/etc/machine-id', '--', '/bin/sh', '-c', command],
            { input: stdin, encoding: 'utf8', timeout: 7000, env: { LC_ALL: 'C' } });
            return raw = { code: result.status, stdout: result.stdout, stderr: result.stderr };
        }, machineId, state, writing ? write : read), writing ? unknown : refuse);
        exactPacket(invocation.stdin, writing);
        assert.equal(spawnSync('/bin/sh', ['-n', '-c', invocation.command], { timeout: 5000 }).status, 0);
        assert.deepEqual(raw, { code: 70, stdout: '', stderr: 'DIRECT_IDENTITY\n' });
    }
});
