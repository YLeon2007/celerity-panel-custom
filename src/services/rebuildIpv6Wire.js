'use strict';

const { randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { canonicalIpv6, isGlobalIpv6 } = require('../utils/netAddress');

const addressRequired = 'REBUILD_IPV6_ADDRESS_REQUIRED';
const probeUnavailable = 'REBUILD_IPV6_PROBE_UNAVAILABLE';
const tcpUnavailable = 'REBUILD_IPV6_TCP_UNAVAILABLE';
const fail = code => Object.assign(new Error(code), { code });

const hostProgram = readFileSync(join(__dirname, 'rebuildIpv6Wire.py'), 'utf8');
const quoted = "'" + hostProgram.replaceAll("'", "'\\''") + "'";
const command = `exec /usr/bin/timeout -k 1s 6s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -S -c ${quoted}`;
const portValid = port => Number.isInteger(port) && port > 0 && port < 65536;
const listenReady = /^LISTENING\n(?![\s\S])/;
const dialReady = /^CONNECTED ([a-f0-9:]{2,39}) ([1-9]\d{0,4})\n(?![\s\S])/;
const xrayReceipt = /^XRAY ([1-9]\d{0,19}) ([1-9]\d{0,19}) ([1-9]\d{0,19})\n(?![\s\S])/;

function execute(exec, frame, observeStderr) {
    return exec(command, { stdin: JSON.stringify(frame), timeout: 8000, maxOutputBytes: 256, observeStderr });
}

function result(reply, stdout = 'OK\n', stderr = '') {
    if (reply?.code === 0 && reply.stdout === stdout && reply.stderr === stderr) return;
    if (reply?.stdout === '' && reply.stderr === stderr) {
        if (reply.code === 71) throw fail(addressRequired);
        if (reply.code === 72) throw fail(tcpUnavailable);
    }
    throw fail(probeUnavailable);
}

// The pinned channel reports readiness before exit. The final result must
// still include the same complete readiness frame and a successful exit.
async function rendezvous(exec, frame, pattern, verify, next) {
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
            result(reply);
            throw fail(probeUnavailable);
        })]);
        await verify();
        await next(match);
        result(await pending, 'OK\n', match[0]);
    } catch (error) {
        // Also wait on lock loss or dial failure. The probe has an independent
        // host deadline even if the SSH channel is gone and cannot be drained.
        await Promise.allSettled([pending]);
        throw error;
    }
}

function createIpv6PairProof(transports) {
    return async function proveIpv6Pair(input) {
        return provePair(transports, input ?? {});
    };
}

async function provePair(transports, { listener, dialer, address, port, verify, existing, previousIpv4Profile }) {
    if (!isGlobalIpv6(address) || canonicalIpv6(address) !== address) throw fail(addressRequired);
    const openListener = transports.get(listener), openDialer = transports.get(dialer);
    if (!portValid(port) || listener === dialer || !openListener || !openDialer ||
        typeof verify !== 'function' || typeof existing !== 'boolean' ||
        (previousIpv4Profile !== undefined && (existing || !['main', 'bridge'].includes(previousIpv4Profile)))) throw fail(probeUnavailable);
    const locked = async () => {
        if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
    };
    await locked();
    try {
        // Any extra SSH admission ends before the first temporary TCP socket
        // exists. Reuse enrolled sessions where the caller already has them.
        await openListener(locked, listen => openDialer(locked, async dial => {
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
        if ([tcpUnavailable, addressRequired, probeUnavailable].includes(error?.code)) await locked();
        throw error;
    }
    await locked();
    return true;
}

module.exports = { createIpv6PairProof };
