'use strict';

const { randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { isIPv4 } = require('node:net');
const { join } = require('node:path');
const { canonicalIpv6, isGlobalIpv6 } = require('../utils/netAddress');

const addressRequired = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const probeUnavailable = 'REBUILD_IPV6_PROBE_UNAVAILABLE';
const tcpUnavailable = 'REBUILD_IPV6_TCP_UNAVAILABLE';
const pathProbeUnavailable = 'REBUILD_PATH_PROBE_UNAVAILABLE';
const pathTcpUnavailable = family => `REBUILD_IPV${family}_TCP_UNAVAILABLE`;
const fail = code => Object.assign(new Error(code), { code });

const hostProgram = readFileSync(join(__dirname, 'rebuildIpv6Wire.py'), 'utf8');
const quoted = "'" + hostProgram.replaceAll("'", "'\\''") + "'";
const command = `exec /usr/bin/timeout -k 1s 6s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -S -c ${quoted}`;
const portValid = port => Number.isInteger(port) && port > 0 && port < 65536;
const listenReady = /^LISTENING\n(?![\s\S])/;
const dialReady = /^CONNECTED ([a-f0-9:]{2,39}) ([1-9]\d{0,4})\n(?![\s\S])/;
const pathDialReady = /^CONNECTED ([a-f0-9:.]{2,39}) ([1-9]\d{0,4})\n(?![\s\S])/;
const xrayReceipt = /^XRAY ([1-9]\d{0,19}) ([1-9]\d{0,19}) ([1-9]\d{0,19})\n(?![\s\S])/;
const validProfile = profile => ['main', 'bridge'].includes(profile);

function isDualPathAddress(family, address) {
    if (family === 6) return isGlobalIpv6(address) && canonicalIpv6(address) === address;
    if (family !== 4 || typeof address !== 'string' || !isIPv4(address)) return false;
    const first = Number(address.split('.')[0]);
    return first > 0 && first < 224;
}

function execute(exec, frame, observeStderr) {
    return exec(command, { stdin: JSON.stringify(frame), timeout: 8000, maxOutputBytes: 256, observeStderr });
}

function result(reply, stdout = 'OK\n', stderr = '', family) {
    if (reply?.code === 0 && reply.stdout === stdout && reply.stderr === stderr) return;
    if (reply?.stdout === '' && reply.stderr === stderr) {
        if (reply.code === 71 && (family === undefined || family === 6)) throw fail(addressRequired);
        if (reply.code === 72) throw fail(family === undefined ? tcpUnavailable : pathTcpUnavailable(family));
    }
    throw fail(family === undefined ? probeUnavailable : pathProbeUnavailable);
}

// The pinned channel reports readiness before exit. The final result must
// still include the same complete readiness frame and a successful exit.
async function rendezvous(exec, frame, pattern, verify, next, family, checkFailure) {
    let publish, stderr = '';
    const ready = new Promise(resolve => { publish = resolve; });
    const pending = execute(exec, frame, chunk => {
        if (stderr.length > 256) return;
        stderr += chunk.toString('ascii');
        const match = pattern.exec(stderr);
        if (match) publish(match);
    });
    try {
        const match = await Promise.race([ready, pending.then(reply => {
            result(reply, 'OK\n', '', family);
            throw fail(family === undefined ? probeUnavailable : pathProbeUnavailable);
        })]);
        await verify();
        await next(match);
        result(await pending, 'OK\n', match[0], family);
    } catch (error) {
        // Also wait on lock loss or dial failure. The probe has an independent
        // host deadline even if the SSH channel is gone and cannot be drained.
        const [terminal] = await Promise.allSettled([pending]);
        await checkFailure?.(error, terminal);
        throw error;
    }
}

async function provePath(listen, dial, {family, address, port, sourceAddress, previousBindings}, locked) {
    const target = [address, port];
    const inspect = () => execute(listen, ['path-inspect', ...target, previousBindings]);
    const inspected = await inspect();
    if (inspected?.code === 0 && inspected.stdout === 'FRESH\n' && inspected.stderr === '') {
        const proof = [randomBytes(32).toString('hex'), randomBytes(32).toString('hex')];
        await rendezvous(listen, ['path-listen', ...target, ...proof], listenReady, locked, async () => {
            result(await execute(dial, ['path-dial', ...target, sourceAddress, ...proof]), 'OK\n', '', family);
        }, family, (error, terminal) => {
            if (error?.code !== pathTcpUnavailable(family)) return;
            if (terminal.status === 'rejected') throw terminal.reason;
            const reply = terminal.value;
            if (reply?.code !== 73 || reply.stdout !== '' || reply.stderr !== 'LISTENING\n') {
                throw fail(pathProbeUnavailable);
            }
        });
        return;
    }
    const owner = xrayReceipt.exec(inspected?.stdout)?.slice(1);
    result(inspected, owner && inspected.stdout, '', family);
    if (!owner) throw fail(pathProbeUnavailable);
    await rendezvous(dial, ['path-connect', ...target, sourceAddress], pathDialReady, locked, async ([, source, digits]) => {
        const sourcePort = Number(digits);
        if (source !== sourceAddress || !portValid(sourcePort)) throw fail(pathProbeUnavailable);
        result(await execute(listen, ['path-attribute', ...target, source, sourcePort, owner, previousBindings]), 'OK\n', '', family);
    }, family, async error => {
        if (error?.code === pathTcpUnavailable(family)) {
            // A listener exiting during the dial can look like a network
            // refusal. Only degrade when the same listener is still owned.
            await locked();
            const after = await inspect();
            if (after?.code !== 0 || after.stdout !== inspected.stdout || after.stderr !== '') throw fail(pathProbeUnavailable);
        }
    });
}

function createIpv6PairProof(transports) {
    return async function proveIpv6Pair(input) {
        return provePair(transports, input ?? {});
    };
}

async function provePair(transports, input) {
    const {listener, dialer, address, port, verify, existing, previousIpv4Profile, family, sourceAddress, previousBindings} = input;
    const dual = family !== undefined;
    const unavailable = dual ? pathProbeUnavailable : probeUnavailable;
    if (!isDualPathAddress(dual ? family : 6, address) || (dual && !isDualPathAddress(family, sourceAddress))) {
        throw fail(!dual || family === 6 ? addressRequired : unavailable);
    }
    const openListener = transports.get(listener), openDialer = transports.get(dialer);
    const validBindings = Array.isArray(previousBindings) && previousBindings.length <= 2 && previousBindings.every(binding =>
        Array.isArray(binding) && binding.length === 2 && validProfile(binding[0]) && [address, '0.0.0.0', '::'].includes(binding[1]));
    if (!portValid(port) || listener === dialer || !openListener || !openDialer || typeof verify !== 'function' ||
        (dual ? !validBindings : typeof existing !== 'boolean' ||
            (previousIpv4Profile !== undefined && (existing || !validProfile(previousIpv4Profile))))) throw fail(unavailable);
    const locked = async () => {
        if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
    };
    await locked();
    try {
        // Any extra SSH admission ends before the first temporary TCP socket
        // exists. Reuse enrolled sessions where the caller already has them.
        await openListener(locked, listen => openDialer(locked, async dial => {
            if (dual) return provePath(listen, dial, input, locked);
            const target = [address, port];
            const legacy = previousIpv4Profile ? [previousIpv4Profile] : [];
            const inspected = existing || legacy.length ? await execute(listen, ['inspect', ...target, ...legacy]) : null;
            // A genuine IPv4-only socket leaves the IPv6 port free. The fresh
            // challenge must then bind the exact address and port successfully.
            const fresh = legacy.length && inspected?.code === 0 && inspected.stdout === 'FRESH\n' && inspected.stderr === '';
            if (existing || legacy.length && !fresh) {
                const owner = xrayReceipt.exec(inspected?.stdout)?.slice(1);
                result(inspected, owner && inspected.stdout);
                if (!owner) throw fail(probeUnavailable);
                await rendezvous(dial, ['connect', ...target], dialReady, locked, async ([, source, digits]) => {
                    const sourcePort = Number(digits);
                    if (canonicalIpv6(source) !== source || !portValid(sourcePort)) throw fail(probeUnavailable);
                    result(await execute(listen, ['attribute', ...target, source, sourcePort, ...owner, ...legacy]));
                });
            } else {
                const proof = [randomBytes(32).toString('hex'), randomBytes(32).toString('hex')];
                await rendezvous(listen, ['listen', ...target, ...proof], listenReady, locked, async () => {
                    result(await execute(dial, ['dial', ...target, ...proof]));
                });
            }
        }));
    } catch (error) {
        // Prefer explicit loss of lock to a contemporaneous network refusal.
        if ([addressRequired, unavailable, dual ? pathTcpUnavailable(family) : tcpUnavailable].includes(error?.code)) await locked();
        throw error;
    }
    await locked();
    return true;
}

module.exports = { createIpv6PairProof, isDualPathAddress };
