'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { createPrivateKey, createPublicKey } = require('node:crypto');
const x25519Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');

function publicFromPrivate(value) {
    try {
        const raw = Buffer.from(value, 'base64url');
        if (raw.length !== 32 || raw.toString('base64url') !== value) return undefined;
        return createPublicKey(createPrivateKey({ key: Buffer.concat([x25519Prefix, raw]),
            format: 'der', type: 'pkcs8' })).export({ format: 'jwk' }).x;
    } catch { return undefined; }
}

const get = (row, path) => path.reduce((value, key) => value?.[key], row);
const safeTag = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?![\s\S])/.test(value) ? value : null;
const port = value => Number.isInteger(value) && value > 0 && value <= 65535 ? value : null;
const host = value => typeof value === 'string' && value.length <= 253 && /^[A-Za-z0-9.-]+(?![\s\S])/.test(value) ? value : null;
function dest(value) {
    const match = typeof value === 'string' && /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})(?![\s\S])/.exec(value);
    return match && match[1].length <= 253 && port(Number(match[2])) ? value : null;
}
const sni = value => Array.isArray(value) && value.length <= 32 && value.every(host) ? value : host(value);
const enumOf = (...values) => value => values.includes(value) ? value : null;
const changed = () => 'changed';
const reality = key => ['streamSettings', 'realitySettings', key];
const tls = key => ['streamSettings', 'tlsSettings', key];
const fields = [
    ['tag', ['tag'], safeTag],
    ['port', ['port'], port, true],
    ['protocol', ['protocol'], enumOf('vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'dokodemo-door')],
    ['transport', ['streamSettings', 'network'], enumOf('tcp', 'raw', 'ws', 'grpc', 'httpupgrade', 'xhttp', 'splithttp', 'kcp', 'quic')],
    ['security', ['streamSettings', 'security'], enumOf('none', 'reality', 'tls')],
    ['dest', reality('dest'), dest, true],
    ['sni', reality('serverNames'), sni, true],
    ['sni', tls('serverName'), sni, true],
    ['privateKey', reality('privateKey'), changed, true],
    ['publicKey', reality('publicKey'), changed],
    // Short IDs are published to subscribers but are still authentication
    // material. Do not include their values in an operator report.
    ['shortIds', reality('shortIds'), changed, true],
];
const flow = row => Array.isArray(row?.settings?.clients)
    ? [...new Set(row.settings.clients.map(c => c.flow || ''))].sort() : undefined;
const publicFlow = value => value?.map(enumOf('', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443')) ?? null;

function summarize(before, after, mismatchTags = []) {
    const a = new Map(), b = new Map();
    for (const [rows, map] of [[before, a], [after, b]]) for (const row of rows) {
        if (!map.has(row.tag)) map.set(row.tag, []);
        map.get(row.tag).push(row);
    }
    const mismatches = new Set(mismatchTags);
    const dropped = [...a.keys()].filter(tag => !b.has(tag)), added = [...b.keys()].filter(tag => !a.has(tag));
    // Pair one unambiguous rename for display only. Never approve a rename:
    // cc-agent persists clients using the configured tag and flow.
    const rename = dropped.length === 1 && added.length === 1;
    const tags = [...new Set([...a.keys(), ...b.keys(), ...mismatches])].filter(tag => !rename || tag !== added[0]);
    const inbounds = [], patch = [], replacements = new Map();
    let admissible = true;
    for (const tag of tags) {
        const oldRows = a.get(tag) ?? [], nextTag = rename && tag === dropped[0] ? added[0] : tag;
        const newRows = b.get(nextTag) ?? [], mismatch = mismatches.has(nextTag);
        if (equal(oldRows, newRows) && !mismatch) continue;
        const old = oldRows[0], next = newRows[0], changes = [];
        const rest = old && structuredClone(old), edits = [], paths = [];
        let safe = !mismatch && oldRows.length === 1 && newRows.length === 1 &&
            old.protocol === 'vless' && next.protocol === 'vless' && safeTag(nextTag) !== null;
        const emit = (field, before, after, project) => changes.push({ field, before: project(before), after: project(after) });
        for (const [field, path, project, writable] of fields) {
            const x = get(old, path), y = get(next, path);
            if (equal(x, y)) continue;
            emit(field, x, y, project);
            // Keep tag, flow, account identity, listener address, certificate
            // and transport semantics fixed. The stock agent uses these same
            // tag/flow pairs to reconcile users after Xray restarts.
            const parent = get(rest, path.slice(0, -1));
            if (!writable || y === undefined || !parent || (field !== 'port' && path[1] === 'realitySettings' &&
                (old?.streamSettings?.security !== 'reality' || next?.streamSettings?.security !== 'reality')) ||
                (project(y) === null) || (field === 'privateKey' && !publicFromPrivate(y))) { safe = false; continue; }
            parent[path.at(-1)] = y;
            edits.push([field, x, y]);
            paths.push([path, y]);
        }
        const x = flow(old), y = flow(next);
        if (!equal(x, y)) emit('flow', x, y, publicFlow);
        const previousPublic = publicFromPrivate(get(old, reality('privateKey')));
        const candidatePublic = publicFromPrivate(get(next, reality('privateKey')));
        if ((mismatch || previousPublic !== candidatePublic) && !changes.some(c => c.field === 'publicKey')) {
            emit('publicKey', undefined, undefined, changed);
        }
        if (!safe || !equal(rest, next) || !edits.length) admissible = false;
        else replacements.set(tag, paths);
        // An out-of-contract, secret-bearing or account-roster-only change is
        // still reported for this inbound, with no private values or paths.
        inbounds.push({ tag: safeTag(next?.tag ?? old?.tag ?? tag), port: port(next?.port ?? old?.port), changes });
        patch.push([tag ?? null, edits]);
    }
    return { inbounds, patch, admissible, matchesProfile(old, next) {
        const amended = structuredClone(old);
        for (const inbound of amended?.inbounds ?? []) {
            const edits = replacements.get(inbound.tag);
            if (!edits) continue;
            for (const [path, value] of edits) get(inbound, path.slice(0, -1))[path.at(-1)] = value;
        }
        return equal(amended, next);
    } };
}

module.exports = { summarize, publicFromPrivate };
