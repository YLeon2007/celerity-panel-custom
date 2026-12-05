'use strict';

const { createHmac, randomBytes } = require('node:crypto');
const { isIP } = require('node:net');
const { performance } = require('node:perf_hooks');
const { mainCardIdentity } = require('./rebuildMainAuthority');

const snapshotTtl = 60_000;
const warningTtl = 600_000;
const maxConcurrent = 2;
const snapshots = new Map(), active = new Map(), warnings = new Map();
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
        const { code, stdout, stderr } = await new NodeSSH(card).readTcpInfo();
        if (code !== 0 || stderr.trim()) throw new Error('RTT snapshot unavailable');
        const ports = parseSnapshot(stdout);
        remember(snapshots, id, { key, ports }, snapshotTtl);
        return ports;
    } catch {
        warnUnavailable(id);
        remember(snapshots, id, { key, ports: null }, snapshotTtl);
        return null;
    }
}

async function readReverseTcpRtt(node, port, dialerIp) {
    const dialer = canonicalAddress(dialerIp);
    if (!validPort(port) || !dialer || (!node?.ssh?.password && !node?.ssh?.privateKey)) return null;
    const id = String(node._id ?? node.id ?? '');
    if (!id) return null;
    try {
        const { key, card } = captureCard(node);
        const peer = fingerprint(dialer);
        const cached = snapshots.get(id);
        if (cached) {
            if (cached.key === key && performance.now() < cached.expires) return cached.ports?.get(port)?.get(peer) ?? null;
            forget(snapshots, id);
        }
        let pending = active.get(id);
        if (pending && pending.key !== key) return null;
        if (!pending) {
            // Zero-length queue: coalesce an exact card, but shed other work
            // under load rather than delay authenticated health publication.
            if (active.size >= maxConcurrent) return null;
            const work = loadSnapshot(id, key, card).finally(() => active.delete(id));
            pending = { key, work };
            active.set(id, pending);
        }
        const ports = await pending.work;
        if (ports && captureCard(node).key === key) return ports.get(port)?.get(peer) ?? null;
        return null;
    } catch {
        warnUnavailable(id);
        return null;
    }
}

module.exports = { minimumSrtt, readReverseTcpRtt };
