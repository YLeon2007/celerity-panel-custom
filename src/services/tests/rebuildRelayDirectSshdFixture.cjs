'use strict';

// Called only by test-rebuild-relay-direct-sshd.py, after private netns and
// listener admission. No IP, credentials, paths, or command accepted as args.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { readFileSync, readlinkSync } = require('node:fs');
const { after, test } = require('node:test');

const logPath = require.resolve('../../utils/logger');
require.cache[logPath] = { loaded: true, exports: Object.freeze({ debug() {}, info() {}, warn() {}, error() {} }) };
const NodeSSH = require('../nodeSSH');
after(() => require('../sshPoolService').closeAll());
const { directRequest, directBundleSizes } = require('../rebuildRelayDirect');
const { directSize, sha256 } = require('../rebuildRelayDirectPayload.json');
const { parentNet, port } = JSON.parse(readFileSync('/fixture/scope.json', 'utf8'));
const self = readlinkSync('/proc/self/ns/net');
assert.notEqual(self, parentNet);
assert.deepEqual(JSON.parse(execFileSync('/usr/sbin/ip', ['-j', 'link'])).map(x => x.ifname), ['lo']);
assert.equal(process.geteuid(), 0);
const ip = '127.0.0.1', username = 'root';
assert.ok(Number.isSafeInteger(port) && port >= 1024 && port <= 65535);
const hostKey = Buffer.from(readFileSync('/fixture/host.pub', 'utf8').split(' ')[1], 'base64');
const hostPin = createHash('sha256').update(hostKey).digest('hex');
const node = { _id: '000000000000000000001648', ip,
    ssh: { username, port, privateKey: readFileSync('/fixture/client', 'utf8') } };
const dial = pin => {
    const ssh = new NodeSSH(node, { expectedEndpoint: { ip, port, username }, expectedHostKeySha256: pin });
    ssh.usePool = false;
    return ssh;
};
const machine = readFileSync('/etc/machine-id', 'utf8');
assert.match(machine, /^[a-f0-9]{32}\n$/);
const request = JSON.stringify({ action: 'prove-applied-main', machineId: machine.trim(), appliedMain: 'a'.repeat(64) });
const limits = '-k 4s 125s';
const actual = directRequest(limits, request, { mapApply: true });
assert.ok(Buffer.isBuffer(actual.stdin) && actual.stdin.length === directSize + Buffer.byteLength(request));
assert.deepEqual(actual.stdin.subarray(directSize), Buffer.from(request));
assert.equal(createHash('sha256').update(actual.stdin.subarray(0, directSize)).digest('hex'), sha256);
const outcome = { code: 0, stdout: '{"applied":false}\n', stderr: '' };
const badFrame = { code: 75, stdout: '', stderr: '' };

test('unpinned, wrong OpenSSH host key cannot establish the DIRECT executor', async () => {
    const ssh = dial((hostPin[0] === 'a' ? 'b' : 'a') + hostPin.slice(1));
    try { await assert.rejects(ssh.connectDirectOnce(5000), { code: 'SSH_HOST_KEY_MISMATCH' }); }
    finally { ssh.disconnect(); }
});

test('genuine DIRECT through one pinned NodeSSH connection: exact, changed, truncated and shifted', async t => {
    const ssh = dial(hostPin);
    const pinned = await ssh.connectDirectOnce(5000);
    let guardCalls = 0;
    const verify = () => { assert.equal(pinned.verifyConnection(), true); guardCalls++; return true; };
    const send = (invocation, guard = verify) => pinned(invocation.command,
        { stdin: invocation.stdin, timeout: 6000, maxOutputBytes: 256 }, guard);
    const probe = () => pinned('/usr/bin/head -c 34 /etc/machine-id', { timeout: 5000, maxOutputBytes: 34 });
    assert.deepEqual(await probe(), { code: 0, stdout: machine, stderr: '' });
    try {
        t.diagnostic(JSON.stringify({ hostKeySha256: hostPin, compressedSha256: sha256, ...directBundleSizes(limits) }));
        await t.test('existing caller framing reaches the actual DIRECT read', async () => {
            const legacy = directRequest(limits, request);
            assert.deepEqual(await send(legacy), outcome);
        });
        await t.test('genuine binary frame reaches the actual DIRECT read', async () => {
            assert.deepEqual(await send(actual), outcome);
        });
        await t.test('one changed compressed byte refuses before DIRECT', async () => {
            const changed = Buffer.from(actual.stdin);
            changed[directSize >> 1] ^= 1;
            assert.deepEqual(await send({ ...actual, stdin: changed }), badFrame);
        });
        await t.test('EOF during compressed prefix refuses before DIRECT', async () => {
            // Short after more than one ssh2 frame, not a write or empty-input failure.
            assert.deepEqual(await send({ ...actual, stdin: actual.stdin.subarray(0, directSize - 1) }), badFrame);
        });
        await t.test('one-byte prefix shift refuses despite a complete request', async () => {
            const prefix = actual.stdin.subarray(0, directSize);
            const shifted = Buffer.concat([Buffer.from([0]), prefix.subarray(0, -1), Buffer.from(request)]);
            assert.equal(shifted.length, actual.stdin.length);
            assert.deepEqual(await send({ ...actual, stdin: shifted }), badFrame);
        });
        await t.test('local guard veto certifies zero stdin attempts', async () => {
            await assert.rejects(send(actual, () => false), error => NodeSSH.execStdinWasNotAttempted(error));
        });
        await t.test('host also refuses a different machine on an otherwise exact frame', async () => {
            const wrong = JSON.stringify({ ...JSON.parse(request), machineId: '0'.repeat(32) });
            const reply = await send(directRequest(limits, wrong, { mapApply: true }));
            assert.deepEqual(reply, { code: 70, stdout: '', stderr: 'DIRECT_IDENTITY\n' });
        });
        await t.test('a separate genuine request still reaches the same original connection', async () => {
            assert.equal(pinned.verifyConnection(), true);
            assert.deepEqual(await probe(), { code: 0, stdout: machine, stderr: '' });
            assert.deepEqual(await send(actual), outcome);
        });
        assert.equal(guardCalls, 7);
    } finally { await pinned.dispose(); }
});
