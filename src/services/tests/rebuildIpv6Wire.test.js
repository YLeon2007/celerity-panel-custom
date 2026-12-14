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
const pathProbeError = { code: 'REBUILD_PATH_PROBE_UNAVAILABLE' };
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

function wire(command, options, { noRoute = false, sourceCidr = '', xrayFixture = false } = {}) {
    assert.match(command, /^exec \/usr\/bin\/timeout -k 1s 6s /);
    if (xrayFixture) {
        assert.equal(command.split('/usr/local/bin/xray').length, 2);
        // Model the installed binary inode using the real fixture interpreter.
        command = command.replace('/usr/local/bin/xray', '/proc/self/exe');
    }
    const child = noRoute
        ? spawn('/usr/bin/unshare', ['-Urn', '/bin/sh', '-ec',
            'test "$(readlink /proc/self/ns/net)" != "$1"; test "$(/usr/sbin/ip -o link show | /usr/bin/wc -l)" = 1; /usr/sbin/ip link set lo up; test -z "$(/usr/sbin/ip -4 route show)$(/usr/sbin/ip -6 route show)"; if test -n "$3"; then /usr/sbin/ip addr add "$3" dev lo; fi; exec /bin/sh -c "$2"',
            'route-free-dialer', readlinkSync('/proc/self/ns/net'), command, sourceCidr])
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

async function withListener(family, host, port, fn, { v6only = false, accepts = 1 } = {}) {
    const child = spawn('/usr/bin/python3', ['-I', '-B', '-S', '-c', `
import socket,sys
with socket.socket(int(sys.argv[1]), socket.SOCK_STREAM) as s:
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(sys.argv[4]))
    s.settimeout(5)
    s.bind((sys.argv[2], int(sys.argv[3])))
    s.listen(1)
    print("READY", flush=True)
    for _ in range(int(sys.argv[5])):
        c,_=s.accept()
        with c:
            c.settimeout(5)
            print(c.recv(64).hex() or "EMPTY", flush=True)
`, String(family), host, String(port), String(Number(v6only)), String(accepts), 'run', '-config', '/usr/local/etc/xray/config.json']);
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
    test('native TCP tests in a fresh loopback-only namespace', { timeout: 45000 }, async () => {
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
        assert.match(transcript, /# pass 16\b/);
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
    const v6Source = '2001:db8:1658::4', v4 = '192.0.2.21', v4Source = '192.0.2.22';
    ip(['-6', 'addr', 'add', `${v6Source}/128`, 'dev', 'lo', 'nodad']);
    for (const ipv4 of [v4, v4Source]) ip(['-4', 'addr', 'add', `${ipv4}/32`, 'dev', 'lo']);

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

    const boundWire = (command, opts) => wire(command, opts, { xrayFixture: true });
    const dualOptions = (listener, dialer, family, number, previousBindings = []) => ({
        listener, dialer, family, port: number, verify, previousBindings,
        address: family === 6 ? address : v4, sourceAddress: family === 6 ? v6Source : v4Source,
    });

    test('real IPv4 and IPv6 prove the same owned dual-stack wildcard, including mapped IPv4 acceptance', async () => {
        const listener = await endpoint('listener', boundWire), dialer = await endpoint('dialer', wire);
        const number = port + 6;
        await withListener(10, '::', number, async child => {
            for (const family of [6, 4]) {
                const empty = once(child.stdout, 'data');
                assert.equal(await proveIpv6Pair(dualOptions(listener, dialer, family, number, [['main', '0.0.0.0']])), true);
                assert.equal(String((await empty)[0]), 'EMPTY\n');
            }
        }, { accepts: 2 });
    });

    test('an IPv4-only wildcard or IPv6-only listener leaves the other family available for a real challenge', async () => {
        const listener = await endpoint('listener', boundWire), dialer = await endpoint('dialer', wire);
        for (const [family, bind, previous, number] of [[4, '0.0.0.0', '0.0.0.0', port + 7], [6, address, address, port + 8]]) {
            await withListener(family === 4 ? 2 : 10, bind, number, async child => {
                const other = family === 4 ? 6 : 4;
                const otherBindings = family === 4 ? [['main', previous]] : [];
                assert.equal(await proveIpv6Pair(dualOptions(listener, dialer, other, number, otherBindings)), true);
                const empty = once(child.stdout, 'data');
                assert.equal(await proveIpv6Pair(dualOptions(listener, dialer, family, number, [['main', previous]])), true);
                assert.equal(String((await empty)[0]), 'EMPTY\n');
            }, { v6only: true });
        }
    });

    test('an invalid owner, missing expected listener or incorrect challenge is a hard refusal', async () => {
        const dialer = await endpoint('dialer', unexpected);
        const listener = await endpoint('listener', boundWire), foreignListener = await endpoint('foreign', wire);
        const number = port + 9;
        const input = dualOptions(listener, dialer, 4, number, [['main', v4]]);
        await assert.rejects(proveIpv6Pair(input), pathProbeError);
        await withListener(2, v4, number, async () => {
            await assert.rejects(proveIpv6Pair({ ...input, previousBindings: [['bridge', v4]] }), pathProbeError);
            await assert.rejects(proveIpv6Pair({ ...input, previousBindings: [] }), pathProbeError);
            await assert.rejects(proveIpv6Pair({ ...input, listener: foreignListener }), pathProbeError);
        });
        const wrongChallenge = await endpoint('wrong', (command, opts) => {
            const frame = JSON.parse(opts.stdin);
            frame[4] = '00'.repeat(32);
            return wire(command, { ...opts, stdin: JSON.stringify(frame) });
        });
        await assert.rejects(proveIpv6Pair({ ...input, dialer: wrongChallenge, previousBindings: [] }), pathProbeError);
    });

    test('physical connection failures on exact source binds are classified by family and the temporary endpoint is reaped', async () => {
        const listener = await endpoint('listener', wire);
        for (const [family, sourceCidr, number] of [[6, `${v6Source}/128`, port + 10], [4, `${v4Source}/32`, port + 11]]) {
            const dialer = await endpoint('dialer', (command, opts) => wire(command, opts, { noRoute: true, sourceCidr }));
            const input = dualOptions(listener, dialer, family, number);
            await assert.rejects(proveIpv6Pair(input), { code: `REBUILD_IPV${family}_TCP_UNAVAILABLE` });
            await withListener(family === 6 ? 10 : 2, input.address, number, () => {});
        }
    });

    test('an owned listener disappearing during a failed dial cannot become a degraded path', async () => {
        const listener = await endpoint('listener', boundWire);
        const number = port + 12;
        await withListener(2, v4, number, async child => {
            const dialer = await endpoint('dialer', async (command, opts) => {
                const closed = once(child, 'close');
                child.kill();
                await closed;
                return wire(command, opts);
            });
            await assert.rejects(proveIpv6Pair(dualOptions(listener, dialer, 4, number, [['main', v4]])), pathProbeError);
        });
    });
}
