'use strict';

const { createHmac, randomBytes } = require('node:crypto');
const { isIP } = require('node:net');
const { performance } = require('node:perf_hooks');
const { mainCardIdentity } = require('./rebuildMainAuthority');

const snapshotTtl = 60_000;
const warningTtl = 600_000;
const maxConcurrent = 4;
const maxQueued = 16;
const slotWaitMs = 3_000;
const snapshots = new Map(), active = new Map(), queued = new Map(), warnings = new Map();
const fingerprintKey = randomBytes(32);
const fingerprint = text => createHmac('sha256', fingerprintKey).update(text).digest('hex');

const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;

function canonicalAddress(ip) {
    const family = isIP(ip);
    if (!family || ip.includes('%')) return null;
    // ss may print the peer as IPv4, dotted mapped IPv6 or hex mapped IPv6.
    return new URL(`http://[${family === 4 ? `::ffff:${ip}` : ip}]/`).hostname;
}

function socketEndpoint(endpoint) {
    const match = /^(\[[^\]]+\]|[^\[\]]+):([0-9]{1,5})$/.exec(endpoint);
    if (!match) return null;
    const [, address, digits] = match;
    const ip = address.startsWith('[') ? address.slice(1, -1) : address;
    const port = Number(digits);
    const host = canonicalAddress(ip);
    return host && validPort(port) ? { host, port } : null;
}

function parseSnapshot(stdout) {
    const ports = new Map();
    let local, peer;
    for (const line of stdout.split('\n')) {
        // With a single state filter, ss can omit the State column. Reset
        // attribution on each row; the peer port is not the listener port.
        const row = /^\s*(?:([A-Z][A-Z0-9-]*)\s+)?\d+\s+\d+\s+(\S+)\s+(\S+)(?=\s|$)/.exec(line);
        if (row) {
            local = !row[1] || row[1] === 'ESTAB' ? socketEndpoint(row[2])?.port : undefined;
            peer = local ? socketEndpoint(row[3])?.host : undefined;
        } else if (!/^\s+\S/.test(line)) {
            local = peer = undefined;
        }
        if (!peer) continue;
        const details = row ? line.slice(row[0].length) : line;
        const rtt = /(?:^|\s)rtt:(\d+(?:\.\d+)?)\/(\d+(?:\.\d+)?)(?=\s|$)/.exec(details);
        if (rtt) {
            const srtt = Number(rtt[1]);
            if (srtt > 0 && Number.isFinite(srtt) && Number.isFinite(Number(rtt[2]))) {
                let peers = ports.get(local);
                if (!peers) ports.set(local, peers = new Map());
                // Preserve dialer attribution without retaining socket addresses,
                // peer ports, raw output or unrelated TCP_INFO fields.
                const key = fingerprint(peer);
                if (srtt < (peers.get(key) ?? Infinity)) peers.set(key, srtt);
            }
        }
        // ss -i emits one tcp_info line (or appends it inline).
        if (!row || details.trim()) local = peer = undefined;
    }
    return ports;
}

function minimumSrtt(stdout, port, dialerIp) {
    const dialer = canonicalAddress(dialerIp);
    if (typeof stdout !== 'string' || !validPort(port) || !dialer) return null;
    return parseSnapshot(stdout).get(port)?.get(fingerprint(dialer)) ?? null;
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

function result(snapshot, port, peer) {
    const latencyMs = snapshot?.ports?.get(port)?.get(peer);
    return latencyMs === undefined ? null : { latencyMs, latencyObservedAt: new Date(snapshot.capturedAt) };
}

async function readReverseTcpRttSample(node, port, dialerIp) {
    const dialer = canonicalAddress(dialerIp);
    if (!validPort(port) || !dialer || (!node?.ssh?.password && !node?.ssh?.privateKey)) return null;
    const id = String(node._id ?? node.id ?? '');
    if (!id) return null;
    try {
        const { key, card } = captureCard(node);
        const peer = fingerprint(dialer);
        const cached = snapshots.get(id);
        if (cached) {
            if (cached.key === key && performance.now() < cached.expires) return result(cached, port, peer);
            forget(snapshots, id);
        }
        const pending = active.get(id) ?? queued.get(id) ?? admitSnapshot(id, key, card);
        if (!pending || pending.key !== key) return null;
        const snapshot = await pending.work;
        if (snapshot && captureCard(node).key === key) return result(snapshot, port, peer);
        return null;
    } catch {
        warnUnavailable(id);
        return null;
    }
}

async function readReverseTcpRtt(node, port, dialerIp) {
    return (await readReverseTcpRttSample(node, port, dialerIp))?.latencyMs ?? null;
}

module.exports = { minimumSrtt, readReverseTcpRtt, readReverseTcpRttSample };
