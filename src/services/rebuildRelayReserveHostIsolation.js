'use strict';

const { Resolver } = require('node:dns/promises');
const { isIP } = require('node:net');
const { performance } = require('node:perf_hooks');
const { canonicalIpv6 } = require('../utils/netAddress');

const DNS_BUDGET_MS = 2000;
const FIELD_NAMES = ['ip', 'ipv6'];
const HOST_LABEL = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i;
const NUMERIC_IPV4 = /^(?:\d+|0x[a-f\d]+)(?:\.(?:\d+|0x[a-f\d]+)){0,3}\.?$/i;

function canonicalAddress(raw) {
    let address = raw.trim();
    if (address.startsWith('[') && address.endsWith(']')) address = address.slice(1, -1);
    if (isIP(address) === 4) return address;
    if (isIP(address) !== 6) return '';
    const canonical = canonicalIpv6(address.split('%', 1)[0]);
    const mapped = /^::ffff:([a-f\d]{1,4}):([a-f\d]{1,4})$/.exec(canonical);
    if (!mapped) return canonical;
    const high = parseInt(mapped[1], 16);
    const low = parseInt(mapped[2], 16);
    return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

async function resolveFamily(query, family) {
    try {
        const rows = await query();
        if (!Array.isArray(rows) || rows.some(address => isIP(address) !== family)) {
            return { reason: 'DNS_INVALID_REPLY' };
        }
        return { addresses: rows.map(canonicalAddress) };
    } catch (error) {
        if (error?.code === 'ENODATA') return { addresses: [] };
        if (error?.code === 'ETIMEOUT' || error?.code === 'ECANCELLED') return { reason: 'DNS_TIMEOUT' };
        if (error?.code === 'ENOTFOUND') return { reason: 'DNS_NOT_FOUND' };
        return { reason: family === 4 ? 'DNS_A_FAILED' : 'DNS_AAAA_FAILED' };
    }
}

async function resolveNames(names) {
    if (!names.size) return new Map();
    const resolver = new Resolver({ timeout: DNS_BUDGET_MS, tries: 1 });
    const results = new Map();
    let timer;
    try {
        // A and AAAA for all distinct names share a deadline, including retries inside DNS.
        const expiresAt = performance.now() + DNS_BUDGET_MS;
        const deadline = new Promise(resolve => { timer = setTimeout(resolve, DNS_BUDGET_MS); });
        const work = Promise.all([...names].map(async name => {
            const [v4, v6] = await Promise.all([
                resolveFamily(() => resolver.resolve4(name), 4),
                resolveFamily(() => resolver.resolve6(name), 6),
            ]);
            const addresses = [...(v4.addresses ?? []), ...(v6.addresses ?? [])];
            const reason = performance.now() >= expiresAt ? 'DNS_TIMEOUT' :
                v4.reason || v6.reason || (addresses.length ? null : 'DNS_NO_ADDRESS');
            results.set(name, { addresses, reason });
        }));
        await Promise.race([work, deadline]);
        return results;
    } finally {
        clearTimeout(timer);
        resolver.cancel();
    }
}

async function physicalHostConflict(targets, machineIds, outside) {
    const identities = new Set(machineIds);
    const matchesIdentity = value => typeof value === 'string' && identities.has(value.trim().toLowerCase());
    for (const card of outside) {
        if (matchesIdentity(card.machineId) || matchesIdentity(card.ssh?.machineId)) {
            return { reason: 'MACHINE_ID_COLLISION', nodeId: String(card._id) };
        }
    }

    const names = new Set();
    const collect = cards => cards.flatMap(card => FIELD_NAMES.flatMap(field => {
        const raw = card[field];
        const nodeId = String(card._id);
        if (raw == null || (typeof raw === 'string' && raw.trim() === '')) return [];
        if (typeof raw !== 'string') return [{ nodeId, field, reason: 'INVALID_ADDRESS' }];
        const address = canonicalAddress(raw);
        if (address) return [{ nodeId, field, address }];
        const trimmed = raw.trim();
        // System address lookup can interpret older numeric IPv4 spellings as literals.
        if (NUMERIC_IPV4.test(trimmed)) {
            try {
                const numeric = new URL(`http://${trimmed}/`).hostname;
                if (isIP(numeric) === 4) return [{ nodeId, field, address: numeric }];
            } catch { /* malformed numeric address */ }
            return [{ nodeId, field, reason: 'INVALID_ADDRESS' }];
        }
        const name = trimmed.toLowerCase().replace(/\.$/, '');
        if (name.length > 253 || !name.split('.').every(label => HOST_LABEL.test(label))) {
            return [{ nodeId, field, reason: 'INVALID_ADDRESS' }];
        }
        names.add(name);
        return [{ nodeId, field, name }];
    }));
    const scopeEntries = collect(targets);
    const outsideEntries = collect(outside);
    const answers = await resolveNames(names);
    const scopeAddresses = new Set();
    const groups = [[scopeEntries, true], [outsideEntries, false]];
    for (const [entries, inScope] of groups) {
        for (const { nodeId, field, address, name, reason: invalid } of entries) {
            const answer = name ? answers.get(name) ?? { reason: 'DNS_TIMEOUT' } : { addresses: [address] };
            const reason = invalid || answer.reason;
            if (reason) return { reason, nodeId, field };
            for (const value of answer.addresses) {
                if (inScope) scopeAddresses.add(value);
                else if (scopeAddresses.has(value)) return { reason: 'ADDRESS_COLLISION', nodeId, field };
            }
        }
    }
    return null;
}

module.exports = { physicalHostConflict };