'use strict';

const { createHmac, randomBytes } = require('node:crypto');
const { Resolver } = require('node:dns/promises');
const { isIP } = require('node:net');
const { performance } = require('node:perf_hooks');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { isGlobalIpv6 } = require('../utils/netAddress');

const snapshotTtl = 60_000;
const warningTtl = 600_000;
const maxConcurrent = 4;
const maxQueued = 16;
const slotWaitMs = 3_000;
const snapshots = new Map(), active = new Map(), queued = new Map(), warnings = new Map();
const resolving = new Map();
const maxResolving = 16;
const fingerprintKey = randomBytes(32);
const fingerprint = text => createHmac('sha256', fingerprintKey).update(text).digest('hex');

const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;

function canonicalAddress(ip) {
    const family = isIP(ip);
    if (!family || ip.includes('%')) return null;
    // ss may print the peer as IPv4, dotted mapped IPv6 or hex mapped IPv6.
    return new URL(`http://[${family === 4 ? `::ffff:${ip}` : ip}]/`).hostname;
}

function dialerHostname(value) {
    if (typeof value !== 'string' || value.length > 254) return null;
    const name = value.replace(/\.$/, '').toLowerCase();
    const labels = name.split('.');
    return name.length <= 253 && labels.length >= 2 && /[a-z]/.test(labels.at(-1)) &&
        labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? `${name}.` : null;
}

const validDialerAddress = value => Boolean(canonicalAddress(value) || dialerHostname(value));

function natLiteral(address) {
    const mapped = /^\[::ffff:([a-f0-9]{1,4}):[a-f0-9]{1,4}\]$/.exec(address);
    if (!mapped) return false;
    const firstTwo = Number.parseInt(mapped[1], 16);
    const a = firstTwo >> 8, b = firstTwo & 255;
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127);
}

async function resolveDialer(name) {
    const known = resolving.get(name);
    if (known) return known;
    if (resolving.size >= maxResolving) return null;
    const resolver = new Resolver({ timeout: 1000, tries: 1 });
    const work = Promise.allSettled([resolver.resolve4(name), resolver.resolve6(name)]).then(answers => {
        const peers = new Set();
        let complete = true;
        for (const answer of answers) {
            if (answer.status === 'rejected') {
                if (!['ENODATA', 'ENOTFOUND'].includes(answer.reason?.code)) complete = false;
                continue;
            }
            for (const ip of answer.value) {
                const address = canonicalAddress(ip);
                if (address) peers.add(fingerprint(address));
                else complete = false;
            }
        }
        return peers.size ? { peers, fallback: complete } : null;
    }).finally(() => resolving.delete(name));
    resolving.set(name, work);
    return work;
}

function socketEndpoint(endpoint) {
    const match = /^(\[[^\]]+\]|[^\[\]]+):([0-9]{1,5})$/.exec(endpoint);
    if (!match) return null;
    const [, address, digits] = match;
    const ip = address.startsWith('[') ? address.slice(1, -1) : address;
    const port = Number(digits);
    const host = canonicalAddress(ip);
    return validPort(port) ? { host, port } : null;
}

function parseSnapshot(stdout) {
    const ports = new Map();
    let listeners, peer;
    for (const line of stdout.split('\n')) {
        // With a single state filter, ss can omit the State column. Reset
        // attribution on each row; the peer port is not the listener port.
        const row = /^\s*(?:([A-Z][A-Z0-9-]*)\s+)?\d+\s+\d+\s+(\S+)\s+(\S+)(?=\s|$)/.exec(line);
        if (row) {
            const local = !row[1] || row[1] === 'ESTAB' ? socketEndpoint(row[2]) : null;
            const host = local ? socketEndpoint(row[3])?.host : undefined;
            peer = host ? fingerprint(host) : null;
            listeners = [];
            if (local) {
                const keys = [local.port];
                if (isGlobalIpv6(local.host?.slice(1, -1))) keys.push(socketKey(local.port, local.host));
                for (const key of keys) {
                    let peers = ports.get(key);
                    if (!peers) ports.set(key, peers = new Map());
                    // An unrecognized peer cannot prove uniqueness.
                    if (!peers.has(peer)) peers.set(peer, null);
                    listeners.push(peers);
                }
            }
        } else if (!/^\s+\S/.test(line)) {
            peer = undefined;
        }
        if (!peer) continue;
        const details = row ? line.slice(row[0].length) : line;
        const rtt = /(?:^|\s)rtt:(\d+(?:\.\d+)?)\/(\d+(?:\.\d+)?)(?=\s|$)/.exec(details);
        if (rtt) {
            const srtt = Number(rtt[1]);
            if (srtt > 0 && Number.isFinite(srtt) && Number.isFinite(Number(rtt[2]))) {
                for (const peers of listeners) {
                    if (srtt < (peers.get(peer) ?? Infinity)) peers.set(peer, srtt);
                }
            }
        }
        // ss -i emits one tcp_info line (or appends it inline).
        if (!row || details.trim()) peer = undefined;
    }
    return ports;
}

const socketKey = (port, host) => `${port}:${fingerprint(host)}`;

function minimumSrtt(stdout, port, dialerIp, listenerIp) {
    const dialer = canonicalAddress(dialerIp);
    if (typeof stdout !== 'string' || !validPort(port) || !dialer) return null;
    if (listenerIp !== undefined && (!isGlobalIpv6(listenerIp) || !isGlobalIpv6(dialerIp))) return null;
    const key = listenerIp === undefined ? port : socketKey(port, canonicalAddress(listenerIp));
    return parseSnapshot(stdout).get(key)?.get(fingerprint(dialer)) ?? null;
}

function captureCard(node) {
    const { machineId, sshHostKeySha256 } = mainCardIdentity(node);
    const { ip, ssh: { port, username, privateKey, password } } = node;
    if (typeof ip !== 'string' || !ip || (port != null && !validPort(port))
        || [username, privateKey, password].some(value => value != null && typeof value !== 'string')
        || (!privateKey && !password) || (sshHostKeySha256 && (!port || !username))) throw new Error('Invalid RTT card');
    const key = fingerprint(JSON.stringify([ip, port, username, privateKey, password, sshHostKeySha256, machineId]));
    return { key, card: { _id: node._id, ip, ssh: { port, username, privateKey, password }, sshHostKeySha256 } };
}

function forget(map, id) {
    clearTimeout(map.get(id)?.timer);
    map.delete(id);
}

function remember(map, id, fields, ttl) {
    forget(map, id);
    const expires = performance.now() + ttl;
    const timer = setTimeout(() => map.delete(id), ttl + 1); // Avoid early eviction from timer rounding.
    timer.unref();
    map.set(id, { ...fields, expires, timer });
}

function warnUnavailable(id) {
    if (warnings.get(id)?.expires > performance.now()) return;
    remember(warnings, id, {}, warningTtl);
    // Never attach stderr, raw exception text, endpoints, or credentials.
    try { require('../utils/logger').warn('[ReverseTcpRtt] SSH TCP RTT unavailable'); }
    catch { /* Diagnostics must not block an advisory read. */ }
}

async function loadSnapshot(id, key, card) {
    try {
        const NodeSSH = require('./nodeSSH');
        // Lower bound on capture time. Neither waiting for the slot nor a
        // later cache hit may timestamp an older snapshot as a fresh sample.
        const capturedAt = Date.now();
        const { code, stdout, stderr } = await new NodeSSH(card).readTcpInfo();
        if (code !== 0 || stderr.trim()) throw new Error('RTT snapshot unavailable');
        const ports = parseSnapshot(stdout);
        const snapshot = { key, ports, capturedAt };
        remember(snapshots, id, snapshot, snapshotTtl);
        return snapshot;
    } catch {
        warnUnavailable(id);
        remember(snapshots, id, { key, ports: null }, snapshotTtl);
        return null;
    }
}

function startSnapshot(id, entry) {
    active.set(id, entry);
    entry.resolve(loadSnapshot(id, entry.key, entry.card).finally(() => {
        active.delete(id);
        for (const [nextId, next] of queued) {
            if (active.size >= maxConcurrent) break;
            forget(queued, nextId);
            // The completion microtask can run before a due timer. Never
            // dispatch an expired entry, even in that ordering.
            if (performance.now() >= next.deadline) next.resolve(null);
            else startSnapshot(nextId, next);
        }
    }));
}

function admitSnapshot(id, key, card) {
    if (active.size >= maxConcurrent && queued.size >= maxQueued) return null;
    let resolve;
    const work = new Promise(done => { resolve = done; });
    const entry = { key, card, resolve, work };
    if (active.size < maxConcurrent) startSnapshot(id, entry);
    else {
        entry.deadline = performance.now() + slotWaitMs;
        entry.timer = setTimeout(() => {
            queued.delete(id);
            resolve(null);
        }, slotWaitMs);
        queued.set(id, entry);
    }
    return entry;
}

function result(snapshot, port, dialer) {
    const peers = snapshot?.ports?.get(port);
    if (!peers) return null;
    let matched = false, latencyMs = Infinity;
    for (const key of dialer.peers) {
        if (!peers.has(key)) continue;
        matched = true;
        latencyMs = Math.min(latencyMs, peers.get(key) ?? Infinity);
    }
    if (!matched && dialer.fallback && peers.size === 1 && !peers.has(null)) {
        latencyMs = peers.values().next().value ?? Infinity;
    }
    return Number.isFinite(latencyMs) ? { latencyMs, latencyObservedAt: new Date(snapshot.capturedAt) } : null;
}

async function readReverseTcpRttSample(node, port, dialerIp, listenerIp) {
    const literal = canonicalAddress(dialerIp), name = literal ? null : dialerHostname(dialerIp);
    if (!validPort(port) || (!literal && !name) || (!node?.ssh?.password && !node?.ssh?.privateKey)) return null;
    const exact = listenerIp !== undefined;
    if (exact && (!isGlobalIpv6(listenerIp) || !isGlobalIpv6(dialerIp))) return null;
    const keyOfSocket = exact ? socketKey(port, canonicalAddress(listenerIp)) : port;
    const id = String(node._id ?? node.id ?? '');
    if (!id) return null;
    try {
        const { key, card } = captureCard(node);
        const dialer = literal ? { peers: [fingerprint(literal)], fallback: !exact && natLiteral(literal) } : await resolveDialer(name);
        if (!dialer || (!literal && captureCard(node).key !== key)) return null;
        const cached = snapshots.get(id);
        if (cached) {
            if (cached.key === key && performance.now() < cached.expires) return result(cached, keyOfSocket, dialer);
            forget(snapshots, id);
        }
        const pending = active.get(id) ?? queued.get(id) ?? admitSnapshot(id, key, card);
        if (!pending || pending.key !== key) return null;
        const snapshot = await pending.work;
        if (snapshot && captureCard(node).key === key) return result(snapshot, keyOfSocket, dialer);
        return null;
    } catch {
        warnUnavailable(id);
        return null;
    }
}

async function readReverseTcpRtt(node, port, dialerIp) {
    return (await readReverseTcpRttSample(node, port, dialerIp))?.latencyMs ?? null;
}

module.exports = { minimumSrtt, readReverseTcpRtt, readReverseTcpRttSample, validDialerAddress };
