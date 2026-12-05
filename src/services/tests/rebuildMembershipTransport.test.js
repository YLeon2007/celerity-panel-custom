'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { spawn } = require('node:child_process');
const { EventEmitter } = require('node:events');
const { performance } = require('node:perf_hooks');
const { test } = require('node:test');
const { heldOptions, openHeldExec } = require('../sshHeldExec');
const { runMembershipTransport, MAX_FRAME } = require('../rebuildMembershipTransport');
const { bundledMembershipReceiverCommand } = require('../rebuildRelayDirect');

const sha = data => createHash('sha256').update(data).digest('hex');
const json = value => Buffer.from(JSON.stringify(value));
const b64 = obj => json(obj).toString('base64');
const API = 'API_INBOUND';
const tag = 'extra';
const agent = extra => ({ listen: '127.0.0.1:9000', xray_api: '127.0.0.1:61000', inbound_tag: 'base',
    inbounds: ['base', ...(extra ? [tag] : [])].map(tag => ({ tag, flow: '' })), token: 'FAKE_PRIVATE_SENTINEL', data_dir: '/var/lib/cc-agent' });
const main = extra => ({ inbounds: [
    { tag: API, listen: '127.0.0.1', port: 61000, protocol: 'dokodemo-door', settings: { address: '127.0.0.1' } },
    ...['base', ...(extra ? [tag] : [])].map((tag, i) => ({ tag, listen: '127.0.0.1', port: 2000 + i, protocol: 'vless',
        settings: { clients: [], decryption: 'none' }, streamSettings: { network: 'tcp', security: 'none' } })),
], outbounds: [{ tag: 'out', protocol: 'blackhole' }], api: { tag: 'api', services: ['HandlerService', 'RoutingService'] },
routing: { rules: [{ type: 'field', inboundTag: [API], outboundTag: 'api' }, { type: 'field', outboundTag: 'out' }] } });
const meta = ['384', '0', '0'];
const gen = ['1', '18446744073709551615', '1699999999999999999'];
const processPin = i => [String(i), String(i).repeat(32), '20', [gen, ['493', '0', '0']], ['1', '2']];
const route = tag => [tag, 'tcp', '443', 'out', '192.0.2.1'];
const proof = Buffer.alloc(128); // Loader identity exercise only; no execution as ELF.
Buffer.from([127, 69, 76, 70, 2, 1]).copy(proof);
const coreSha = '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed';
const agentSha = 'e4d1f39f3b61b5007f1c13b97edced139af5604f135746254c73ad803b593580';
const op = 'b'.repeat(32);
function plan() {
    return [tag, [[b64(main(false)), meta, gen], [b64(agent(false)), meta, gen]], [b64(main(true)), b64(agent(true))],
        [processPin(1), processPin(2)], [coreSha, agentSha, sha(proof)], [['user@example.test', '12345678-1234-1234-1234-123456789012']],
        [[route('base')], [route('base'), route(tag)]]];
}

// SSH event adapter backed by the actual shell, Python and raw OS pipes, never a socket.
// Explicitly omit the SSH exit event or contradict it while preserving the same wire bytes.
function pipeExec(fault) {
    const scriptRunner = process.getuid() === 0 ? '/bin/sh' : '/usr/bin/unshare';
    let child, opened = 0, killed = false;
    const observed = { frames: [], writes: [], code: undefined, stderr: 0 };
    let reap;
    const closed = new Promise(resolve => { reap = resolve; });
    const socket = new EventEmitter();
    socket.destroy = () => { killed = true; child?.kill(); };
    const client = new EventEmitter();
    client._sock = socket;
    client.exec = (command, callback) => {
        opened++;
        child = spawn(scriptRunner, [...(scriptRunner === '/bin/sh' ? [] : ['-Ur', '--', '/bin/sh']), '-c', command], { env: {} });
        const channel = new EventEmitter();
        channel.stderr = child.stderr;
        Object.defineProperties(channel, {
            readableLength: { get: () => child.stdout.readableLength }, readableEnded: { get: () => child.stdout.readableEnded },
            writableEnded: { get: () => child.stdin.writableEnded }, destroyed: { get: () => child.stdout.destroyed },
        });
        child.stdout.on('data', bytes => {
            observed.frames.push(bytes);
            const out = fault === 'oversized-reply' ? Buffer.alloc(512, 0x20)
                : fault === 'noncanonical-reply' ? Buffer.concat([Buffer.from(' '), bytes]) : bytes;
            channel.emit('data', out);
        });
        child.stdout.on('end', () => channel.emit('end'));
        child.stdout.on('error', err => channel.emit('error', err));
        channel.write = (bytes, done) => {
            observed.writes.push(bytes.length);
            if (observed.writes.length === 1 && fault === 'changed-proof') {
                bytes = Buffer.from(bytes);
                const { main } = require('../rebuildRelayDirectPayload.json');
                bytes[main.size + 100] ^= 1;
            }
            if (observed.writes.length === 2 && fault === 'numeric-generation') {
                const request = JSON.parse(bytes);
                request[2][1][0][2][0] = 1;
                bytes = Buffer.from(`${JSON.stringify(request)}\n`);
            }
            if (observed.writes.length === 3 && (fault === 'apply' || fault === 'wrong-nonce')) {
                const request = JSON.parse(bytes);
                if (fault === 'apply') request[0] = 'apply';
                else request[3] = '1'.repeat(32);
                bytes = Buffer.from(`${JSON.stringify(request)}\n`);
            }
            return child.stdin.write(bytes, done);
        };
        channel.end = done => child.stdin.end(done);
        channel.close = () => child.kill();
        child.stdin.on('error', err => channel.emit('error', err));
        child.once('exit', (code, signal) => {
            observed.code = code;
            if (fault !== 'missing-exit') channel.emit('exit', fault === 'bad-exit' ? 75 : code, signal);
        });
        child.stderr.on('data', bytes => { observed.stderr += bytes.length; });
        child.once('close', (code, signal) => { channel.emit('close', code, signal); reap(); });
        callback(null, channel);
    };
    const exec = { verifyConnection: () => !killed, openHeld: (command, options) => openHeldExec(command, heldOptions(command, options), {
        client, socket, assertConnection() { assert.equal(killed, false); }, signal: new AbortController().signal, onTerminal() {},
    }) };
    return { exec, observed, closed, get opened() { return opened; } };
}
const options = () => ({ operationId: op, plan: plan(), proof, proofSha256: sha(proof),
    deadline: performance.now() + 5000, verifyOwner: () => true });

test('exact assembled root loader and Python natural exit attest only DISABLED', async () => {
    const f = pipeExec();
    const result = await runMembershipTransport(f.exec, options()).catch(error => {
        throw new Error(`runner failed at child status ${f.observed.code}, reply bytes ${Buffer.concat(f.observed.frames).length}`, { cause: error });
    });
    assert.deepEqual(result, { outcome: 'DISABLED' });
    assert.equal(f.observed.code, 0);
    assert.equal(f.observed.stderr, 0);
    assert.equal(f.opened, 1);
    await assert.rejects(runMembershipTransport(f.exec, options()), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    assert.equal(f.opened, 1);
});

for (const fault of ['missing-exit', 'bad-exit']) test(`an exact receipt plus ${fault} stays UNKNOWN`, async () => {
    const f = pipeExec(fault);
    await assert.rejects(runMembershipTransport(f.exec, options()), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    assert.equal(f.opened, 1);
    assert.equal(f.observed.code, 0);
    assert.match(Buffer.concat(f.observed.frames).toString(), /^\["prepared"[^\n]+\n\["disabled"[^\n]+\n$/);
});

test('drop is independently decoded with the same fixed receiver and typed plan', async () => {
    const f = pipeExec(), o = options();
    const [, old, next, , , , routes] = o.plan;
    [old[0][0], next[0]] = [next[0], old[0][0]];
    [old[1][0], next[1]] = [next[1], old[1][0]];
    routes.reverse();
    assert.deepEqual(await runMembershipTransport(f.exec, o), { outcome: 'DISABLED' });
});

for (const fault of ['changed-proof', 'numeric-generation', 'apply', 'wrong-nonce']) test(`the real loader/receiver silently rejects ${fault}`, async () => {
    const f = pipeExec(fault);
    await assert.rejects(runMembershipTransport(f.exec, options()), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    await f.closed;
    assert.ok(f.observed.code === 75 || f.observed.code === null); // transport abort can win the process-close race
    assert.equal(f.observed.stderr, 0);
    const output = Buffer.concat(f.observed.frames).toString();
    if (fault === 'changed-proof' || fault === 'numeric-generation') assert.equal(output, '');
    else assert.match(output, /^\["prepared"[^\n]+\n$/);
});

for (const fault of ['oversized-reply', 'noncanonical-reply']) test(`outer wire refuses ${fault}`, async () => {
    const f = pipeExec(fault);
    await assert.rejects(runMembershipTransport(f.exec, options()), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    await f.closed;
    assert.equal(f.observed.writes.length, 2);
    assert.match(Buffer.concat(f.observed.frames).toString(), /^\["prepared"[^\n]+\n$/);
});

test('owner loss after PREPARED never writes CLOSE', async () => {
    const f = pipeExec(), o = options();
    let checks = 0;
    o.verifyOwner = () => ++checks < 3;
    await assert.rejects(runMembershipTransport(f.exec, o), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    await f.closed;
    assert.equal(checks, 3);
    assert.equal(f.observed.writes.length, 2);
    assert.match(Buffer.concat(f.observed.frames).toString(), /^\["prepared"[^\n]+\n$/);
});

test('invalid plan/proof/owner never opens the transport', async () => {
    for (const change of [o => { o.plan[1][0][2] = [1, 2, 3]; }, o => { o.plan[4][0] = 'c'.repeat(64); },
        o => { o.proofSha256 = 'a'.repeat(64); }, o => { o.verifyOwner = () => 1; }]) {
        const f = pipeExec(), o = options();
        change(o);
        await assert.rejects(runMembershipTransport(f.exec, o), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
        assert.equal(f.opened, 0);
    }
});

test('shell argv includes no request bytes and stays below the bounded DIRECT size', () => {
    const packed = bundledMembershipReceiverCommand(proof, sha(proof));
    const argvBytes = Buffer.byteLength(packed.command) + 1;
    assert.ok(argvBytes <= 16 * 1024);
    assert.ok(MAX_FRAME > 128 * 1024);
    assert.ok(!packed.command.includes('FAKE_PRIVATE_SENTINEL'));
});

test('both maximum-size MAIN images cross raw stdin, one byte over refuses before open', async () => {
    const f = pipeExec(), o = options();
    const size = 8 * 1024 * 1024;
    const sized = (input, length) => {
        const buffer = Buffer.alloc(length, 0x20);
        Buffer.from(input, 'base64').copy(buffer);
        return buffer.toString('base64');
    };
    o.plan[1][0][0] = sized(o.plan[1][0][0], size);
    o.plan[2][0] = sized(o.plan[2][0], size);
    assert.deepEqual(await runMembershipTransport(f.exec, o), { outcome: 'DISABLED' });
    assert.ok(f.observed.writes[1] > 16 * 1024 * 1024 && f.observed.writes[1] <= MAX_FRAME);
    const g = pipeExec();
    o.plan[2][0] = sized(o.plan[2][0], size + 1);
    await assert.rejects(runMembershipTransport(g.exec, o), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
    assert.equal(g.opened, 0);
});
