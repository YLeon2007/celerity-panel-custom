'use strict';

const { isIP, Socket } = require('node:net');
const { performance } = require('node:perf_hooks');
const { getSystemErrorName } = require('node:util');
const { Client } = require('ssh2');
const { CONNECT_TIMEOUT_MS } = require('./rebuildSshLimits');

const unconfirmed = 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED';
const busy = 'REBUILD_UNREACHABLE_PROBE_BUSY';
const refusal = code => Object.assign(new Error(code), { code });
const noRouteOrConnectTimeout = new Set(['EHOSTUNREACH', 'ENETUNREACH', 'ETIMEDOUT']);
// Separate, fail-fast slots: importing NodeSSH just for its shared queue would
// start the pool/logger. Never queue, pool, or retry these KEX observations.
const MAX_ACTIVE = 3;
let active = 0;

function literalHost(value) {
    if (typeof value !== 'string' || value.length > 45 || value.includes('%')) return;
    const family = isIP(value);
    if (family === 4) {
        const first = Number(value.split('.', 1)[0]);
        if (first > 0 && first < 224) return value;
    } else if (family === 6) {
        const host = new URL(`http://[${value}]/`).hostname.slice(1, -1);
        // No wildcard, IPv4-mapped, multicast or zone-dependent link-local dial.
        if (host !== '::' && !/^(?:::ffff:|ff|fe[89ab][0-9a-f]:)/.test(host)) return host;
    }
}

function confirmedDialError(error, host, port) {
    // Node's Socket reports ExceptionWithHostPort for a failed connect. Do not
    // reinterpret even a correctly named timeout from any other source/phase.
    return error instanceof Error && error.syscall === 'connect' && error.address === host && error.port === port
        && error.level === undefined && noRouteOrConnectTimeout.has(error.code)
        && Number.isSafeInteger(error.errno) && error.errno < 0 && getSystemErrorName(error.errno) === error.code;
}

function observe(host, port, deadline) {
    return new Promise(resolve => {
        let socket, phase = 'setup', outcome, settled = false;
        const inTime = () => performance.now() < deadline;
        const timer = setTimeout(() => { finish(); complete(); }, Math.max(1, Math.ceil(deadline - performance.now())));
        function complete(result) {
            if (settled) return;
            settled = true;
            phase = 'closing';
            clearTimeout(timer);
            resolve(inTime() ? result : undefined);
        }
        function finish(result) {
            if (phase === 'closing' || settled) return;
            phase = 'closing';
            outcome = result;
            // Own and force-close the original socket. Client.destroy() alone
            // may skip a non-writable socket. Errors never escape this scope.
            try { socket.destroy(); } catch { complete(); }
        }
        const incomplete = () => finish();
        function startKex() {
            try {
                if (phase !== 'dial' || !inTime() || literalHost(socket.remoteAddress) !== host
                    || socket.remotePort !== port) return incomplete();
                phase = 'kex';
                const client = new Client();
                let sawKey = false;
                client.on('error', incomplete).once('end', incomplete).once('close', incomplete).once('ready', incomplete);
                client.once('handshake', () => finish(sawKey && inTime() ? 'reachable' : undefined));
                client.connect({
                    sock: socket,
                    username: '', // Required by ssh2, never sent.
                    readyTimeout: 0, // One outer deadline covers both phases and cleanup.
                    authHandler: () => false,
                    hostVerifier(key) {
                        // Allow KEX signature validation, not trust in the offered
                        // identity. Close in 'handshake', before ssh2 starts auth.
                        if (phase !== 'kex' || !inTime() || !Buffer.isBuffer(key) || key.length === 0) {
                            incomplete();
                            return false;
                        }
                        sawKey = true;
                        return true;
                    },
                });
            } catch { incomplete(); }
        }
        try {
            socket = new Socket();
            socket.on('error', error => {
                if (phase === 'closing' || settled) return;
                try {
                    if (phase === 'dial' && inTime() && confirmedDialError(error, host, port)) return finish('unreachable');
                } catch { /* Non-native or malformed error: inconclusive. */ }
                incomplete();
            });
            socket.once('close', hadError => complete(hadError && outcome === 'reachable' ? undefined : outcome));
            socket.once('end', incomplete).once('connect', startKex);
            if (!inTime()) return incomplete();
            phase = 'dial';
            socket.connect({ host, port, family: isIP(host), autoSelectFamily: false });
        } catch { incomplete(); }
    });
}

// The caller supplies a current inventory card, not a request-selected target.
// Reachability only: a successful KEX grants no identity or mutation authority.
async function probeUnreachableEndpoint(node, options = {}) {
    const started = performance.now();
    let host, port, timeoutMs;
    try {
        if (!node || typeof node !== 'object' || Array.isArray(node)) throw refusal(unconfirmed);
        if (!options || typeof options !== 'object' || Array.isArray(options)) throw refusal(unconfirmed);
        const { ip, ssh, type } = node;
        host = literalHost(ip);
        if (type !== undefined && type !== 'xray' && type !== 'hysteria') throw refusal(unconfirmed);
        if (ssh !== undefined && (!ssh || typeof ssh !== 'object' || Array.isArray(ssh))) throw refusal(unconfirmed);
        ({ port = 22 } = ssh ?? {});
        ({ timeoutMs = CONNECT_TIMEOUT_MS } = options);
    } catch { throw refusal(unconfirmed); }
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535
        || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > CONNECT_TIMEOUT_MS) throw refusal(unconfirmed);
    if (active >= MAX_ACTIVE) throw refusal(busy);
    active++;
    try {
        const result = await observe(host, port, started + timeoutMs);
        if (result !== undefined) return result;
    } catch { /* Never forward endpoint values or raw transport diagnostics. */ }
    finally { active--; }
    throw refusal(unconfirmed);
}

module.exports = { probeUnreachableEndpoint };
