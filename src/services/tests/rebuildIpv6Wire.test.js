'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const { readlinkSync } = require('node:fs');
const { createTransport, proveIpv6Pair } = require('../rebuildTransport');

const address = '2001:db8:1658::1';
const port = 21658;
const verify = async () => true;
const addressError = { code: 'REBUILD_IPV6_ADDRESS_REQUIRED' };
const probeError = { code: 'REBUILD_IPV6_PROBE_UNAVAILABLE' };
const tcpError = { code: 'REBUILD_IPV6_TCP_UNAVAILABLE' };
const machineId = 'a'.repeat(32);

async function endpoint(id, execute, check = verify, onHandoff = async () => {}) {
    class SSH {
        async connectDirectOnce() {
            return Object.assign(async (command, options, beforeStdin) => {
                if (command === '/usr/bin/head -c 34 /etc/machine-id') {
                    return { code: 0, stdout: machineId + '\n', stderr: '' };
                }
                if (beforeStdin) {
                    await onHandoff();
                    try { await beforeStdin(); }
                    catch { throw new Error('sanitized SSH stdin refusal'); }
                }
                return execute(command, options);
            }, { verifyConnection: () => true });
        }
        exec(command, options) { return this.connectDirectOnce().then(exec => exec(command, options)); }
        disconnect() {}
    }
    const transport = createTransport({ _id: id }, SSH, {
        machineId, verify: check, sshOptions: { expectedHostKeySha256: 'b'.repeat(64) },
    });
    await transport.attest();
    return transport;
}

const options = (listener, dialer, overrides) => ({ listener, dialer, address, port, verify, existing: false, ...overrides });

const unexpected = () => assert.fail('wire exec must not run');

test('invalid addresses, ports and endpoint pairs fail before dispatch', async () => {
    const listener = await endpoint('listener', unexpected);
    const dialer = await endpoint('dialer', unexpected);
    for (const address of ['::1', '::ffff:127.0.0.1', 'fe80::1%eth0', '2001:0db8:1658::1', '2001:db8::1\n', 'example.test']) {
        await assert.rejects(proveIpv6Pair(options(listener, dialer, { address })), addressError);
    }
    for (const port of [0, 65536, '21658']) {
        await assert.rejects(proveIpv6Pair(options(listener, dialer, { port })), probeError);
    }
    await assert.rejects(proveIpv6Pair(options(listener, listener)), probeError);
    await assert.rejects(proveIpv6Pair(options(listener, {})), probeError);
});

test('a false lock check or a thrown authority failure retains its identity', async () => {
    const lost = new Error('authority error');
    const listener = await endpoint('listener', unexpected);
    const dialer = await endpoint('dialer', unexpected);
    await assert.rejects(proveIpv6Pair(options(listener, dialer, { verify: async () => false })), { code: 'REBUILD_LOCK_LOST' });
    await assert.rejects(proveIpv6Pair(options(listener, dialer, { verify: async () => { throw lost; } })), error => error === lost);
});

test('guarded stdin preserves a handoff veto and a pinned contact failure', async () => {
    const lost = new Error('authority error');
    const contact = require('../sshExecFailure').markExecConnectionFailure(new Error('contact failure'));
    const dialer = await endpoint('dialer', unexpected);
    let handedOff = false;
    const listener = await endpoint('listener', unexpected, verify, () => { handedOff = true; });
    await assert.rejects(proveIpv6Pair(options(listener, dialer, { verify: async () => {
        if (handedOff) throw lost;
    } })), error => error === lost);
    const disconnected = await endpoint('disconnected', async () => { throw contact; });
    await assert.rejects(proveIpv6Pair(options(disconnected, dialer)), error => error === contact);
});

function ip(args) {
    return execFileSync('/usr/sbin/ip', args, { encoding: 'utf8', timeout: 1500 });
}

function wire(command, options, { noRoute = false, xrayFixture = false } = {}) {
    assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 6s /);
    if (xrayFixture) {
        assert.equal(command.split('/usr/local/bin/xray').length, 2);
        // Model the installed binary inode using the real fixture interpreter.
        command = command.replace('/usr/local/bin/xray', '/proc/self/exe');
    }
    const child = noRoute
        ? spawn('/usr/bin/unshare', ['-Urn', '/bin/sh', '-ec',
            'test "$(readlink /proc/self/ns/net)" != "$1"; /usr/sbin/ip link set lo up; exec /bin/sh -c "$2"',
            'route-free-dialer', readlinkSync('/proc/self/ns/net'), command])
        : spawn('/bin/sh', ['-c', command]);
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => {
        stderr += chunk;
        options.observeStderr?.(chunk);
    });
    child.stdin.end(options.stdin);
    return once(child, 'close').then(([code]) => ({ code, stdout, stderr }));
}

async function withListener(family, host, port, fn) {
    const child = spawn('/usr/bin/python3', ['-I', '-B', '-S', '-c', `
import socket,sys
with socket.socket(int(sys.argv[1]), socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.bind((sys.argv[2], int(sys.argv[3])))
    s.listen(1)
    print("READY", flush=True)
    c,_=s.accept()
    with c:
        c.settimeout(5)
        print(c.recv(64).hex() or "EMPTY", flush=True)
`, String(family), host, String(port), 'run', '-config', '/usr/local/etc/xray/config.json']);
    const closed = once(child, 'close');
    try {
        const ready = await Promise.race([once(child.stdout, 'data'), closed]);
        assert.equal(String(ready[0]), 'READY\n');
        return await fn(child);
    } finally {
        child.kill();
        await closed;
    }
}

if (process.env.C3_IPV6_NETNS_PARENT === undefined) {
    test('native TCP tests in a fresh loopback-only namespace', { timeout: 25000 }, async () => {
        const env = { ...process.env, C3_IPV6_NETNS_PARENT: readlinkSync('/proc/self/ns/net') };
        delete env.NODE_TEST_CONTEXT;
        const child = spawn('/usr/bin/unshare', ['-Urn', process.execPath, '--test', __filename], {
            env,
        });
        let transcript = '';
        child.stdout.on('data', chunk => { transcript += chunk; });
        child.stderr.on('data', chunk => { transcript += chunk; });
        const [code] = await once(child, 'close');
        assert.equal(code, 0, transcript);
        assert.match(transcript, /# pass 11\b/);
        assert.match(transcript, /# skipped 0\b/);
    });
} else {
    assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_IPV6_NETNS_PARENT);
    assert.deepEqual(JSON.parse(ip(['-j', 'link', 'show'])).map(row => row.ifname), ['lo']);
    ip(['link', 'set', 'lo', 'up']);
    for (const family of ['-4', '-6']) assert.equal(ip([family, 'route', 'show']), '');
    ip(['-6', 'addr', 'add', `${address}/128`, 'dev', 'lo', 'nodad']);
    const deprecated = '2001:db8:1658::2';
    ip(['-6', 'addr', 'add', `${deprecated}/128`, 'dev', 'lo', 'nodad', 'preferred_lft', '0']);

    test('real TCPv6 challenge and response, listener released and closed peer refused', async () => {
        let lastDial;
        const listener = await endpoint('listener', wire);
        const dialer = await endpoint('dialer', (command, opts) => {
            lastDial = [command, opts];
            return wire(command, opts);
        });
        const input = options(listener, dialer);
        assert.equal(await proveIpv6Pair(input), true);
        const first = lastDial[1].stdin;
        assert.equal(await proveIpv6Pair(input), true);
        assert.notEqual(lastDial[1].stdin, first);
        assert.deepEqual(await wire(...lastDial), { code: 72, stdout: '', stderr: '' });
    });

    test('unassigned and deprecated IPv6 addresses refused before dialing', async () => {
        const listener = await endpoint('listener', wire);
        const dialer = await endpoint('dialer', unexpected);
        for (const address of [deprecated, '2001:db8:1658::3'])
            await assert.rejects(proveIpv6Pair(options(listener, dialer, { address })), addressError);
    });

    test('dialer without IPv6 route fails and the temporary listener is reaped', async () => {
        const listener = await endpoint('listener', wire);
        const dialer = await endpoint('dialer', (command, opts) => wire(command, opts, { noRoute: true }));
        const input = options(listener, dialer, { port: port + 1 });
        await assert.rejects(proveIpv6Pair(input), tcpError);
        await withListener(10, address, input.port, () => {});
    });

    test('a real dial with the wrong challenge cannot satisfy the exchange', async () => {
        const listener = await endpoint('listener', wire);
        const dialer = await endpoint('dialer', (command, opts) => {
            const frame = JSON.parse(opts.stdin);
            frame[3] = '00'.repeat(32);
            return wire(command, { ...opts, stdin: JSON.stringify(frame) });
        });
        await assert.rejects(proveIpv6Pair(options(listener, dialer, { port: port + 2 })), tcpError);
    });

    test('occupied IPv6 socket and IPv4-only preimage do not trigger a dial', async () => {
        const listener = await endpoint('listener', wire);
        const dialer = await endpoint('dialer', unexpected);
        const input = options(listener, dialer, { port: port + 3 });
        await withListener(10, address, input.port, async () => {
            await assert.rejects(proveIpv6Pair(input), tcpError);
            await assert.rejects(proveIpv6Pair({ ...input, existing: true }), tcpError);
        });
        await withListener(2, '127.0.0.1', input.port, async () => {
            await assert.rejects(proveIpv6Pair({ ...input, existing: true }), tcpError);
        });
    });

    test('existing exact socket and accepted TCP6 stream have the same binary owner', async () => {
        const listener = await endpoint('listener', (command, opts) => wire(command, opts, { xrayFixture: true }));
        const dialer = await endpoint('dialer', wire);
        const input = options(listener, dialer, { port: port + 4, existing: true });
        await withListener(10, address, input.port, async child => {
            const empty = once(child.stdout, 'data');
            assert.equal(await proveIpv6Pair(input), true);
            assert.equal(String((await empty)[0]), 'EMPTY\n');
        });
    });

    test('IPv4 migration proves an owned dual-stack socket over IPv6, with the correct profile only', async () => {
        const listener = await endpoint('listener', (command, opts) => wire(command, opts, { xrayFixture: true }));
        const dialer = await endpoint('dialer', wire);
        const input = options(listener, dialer, { port: port + 5, previousIpv4Profile: 'main' });
        await withListener(10, '::', input.port, async child => {
            await assert.rejects(proveIpv6Pair({ ...input, previousIpv4Profile: 'bridge' }), tcpError);
            await assert.rejects(proveIpv6Pair({ ...input, previousIpv4Profile: undefined }), tcpError);
            const empty = once(child.stdout, 'data');
            assert.equal(await proveIpv6Pair(input), true);
            assert.equal(String((await empty)[0]), 'EMPTY\n');
        });
        await withListener(2, '0.0.0.0', input.port + 1, async () => {
            assert.equal(await proveIpv6Pair({ ...input, port: input.port + 1 }), true);
        });
    });

    test('lock loss after readiness preserves the error and reaps the listener', async () => {
        let lost = false;
        const listener = await endpoint('listener', (command, opts) => wire(command, {
            ...opts, observeStderr(chunk) { lost = true; opts.observeStderr(chunk); },
        }));
        const dialer = await endpoint('dialer', unexpected);
        const input = options(listener, dialer, { port: port + 5, verify: async () => !lost });
        await assert.rejects(proveIpv6Pair(input), { code: 'REBUILD_LOCK_LOST' });
        await withListener(10, address, input.port, () => {});
    });
}
