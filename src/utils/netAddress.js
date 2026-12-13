'use strict';
const {isIPv6} = require('node:net');

// Address syntax only. Rebuild separately verifies the actual TCP path.
function isGlobalIpv6(value) {
    return typeof value === 'string' && /^[23][a-f\d]{3}:/i.test(value) && !value.includes('%') && isIPv6(value);
}

function canonicalIpv6(value) {
    if (typeof value !== 'string' || value.includes('%') || !isIPv6(value)) return '';
    return new URL(`http://[${value}]/`).hostname.slice(1, -1);
}

function normalizeIpv6Input(raw) {
    if (raw == null || (typeof raw === 'string' && !raw.trim())) return {value: '', error: null};
    if (typeof raw !== 'string' || !isGlobalIpv6(raw.trim())) return {value: '', error: 'REBUILD_INVALID_IPV6'};
    return {value: canonicalIpv6(raw.trim()), error: null};
}

const IPV6_ADDR_LIST_COMMAND = 'LC_ALL=C ip -6 -o addr show scope global';
function parseGlobalIpv6Addrs(output, {stableOnly = true} = {}) {
    const found = new Set();
    for (const line of String(output || '').split('\n')) {
        if (stableOnly && /\b(temporary|deprecated|tentative|dadfailed|preferred_lft 0sec)\b/.test(line)) continue;
        const match = /\binet6\s+([a-f\d:]+)\/(\d{1,3})(?=\s|$)/i.exec(line);
        if (match && Number(match[2]) <= 128 && isGlobalIpv6(match[1])) found.add(canonicalIpv6(match[1]));
    }
    return [...found];
}

module.exports = {isGlobalIpv6, canonicalIpv6, normalizeIpv6Input, parseGlobalIpv6Addrs, IPV6_ADDR_LIST_COMMAND};
