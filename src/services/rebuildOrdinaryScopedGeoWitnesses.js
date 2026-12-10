'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { isIP } = require('node:net');
const { join } = require('node:path');
const { inflateSync } = require('node:zlib');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedPathObservations } = require('./rebuildOrdinaryScopedPathProof');
const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { geoReplyChecks } = require('./rebuildOrdinaryScopedGeoReplyChecks');

const ordinary = () => process.env.NODE_ENV === 'production' && process.env.C3_REBUILD_CHAIN_APPLY === undefined;
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_GEO_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_GEO_UNPROVED' });
const need = condition => { if (!condition) throw failure(); };
const sha = data => createHash('sha256').update(data).digest('hex');
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
const pageSize = 48000;
const geoRefusals = new Map(geoReplyChecks.map(check => [`${check}\n`, `GEO_REPLY:${check}`]));
const domain = [[1, 0xffffffff]];
const encodeIP = address => address.split('.').reduce((n, byte) => n * 256 + Number(byte), 0);
const decodeIP = n => [24, 16, 8, 0].map(shift => n >>> shift & 255).join('.');
const loopback = encodeIP('127.0.0.1');
const geoRule = /^rebuild-policy-(?:(?:portal|transit)-[a-f0-9]{8}-)?geo-\d+-ip$/;
const plannerFields = new Set(['type', 'ruleTag', 'inboundTag', 'outboundTag', 'ip', 'domain']);

function country(selector) {
    if (!selector.startsWith('geoip:')) return;
    const code = selector.slice(6);
    if (/^(private|[a-z]{2})(?![\s\S])/i.test(code)) return code.toUpperCase();
}

function literal(selector) {
    const [address, length, extra] = selector.split('/');
    const family = isIP(address);
    const bits = length === undefined ? (family === 4 ? 32 : 128) : Number(length);
    need(family && extra === undefined && (length === undefined || /^[0-9]{1,3}$/.test(length)) && bits <= (family === 4 ? 32 : 128));
    if (family === 6) {
        // Go net.ParseIP normalizes mapped IPv6 addresses to IPv4.
        need(!new URL(`http://[${address}]/`).hostname.startsWith('[::ffff:'));
        return [];
    }
    const span = 2 ** (32 - bits);
    const start = Math.floor(encodeIP(address) / span) * span;
    return [[start, start + span - 1]];
}

function union(ranges) {
    const merged = [];
    for (const [start, stop] of ranges.sort((a, b) => a[0] - b[0])) {
        const last = merged.at(-1);
        if (last && start <= last[1] + 1) last[1] = Math.max(last[1], stop);
        else merged.push([start, stop]);
    }
    return merged;
}

// For an intersection, walk both sorted lists once. For a difference, emit
// only the parts of each left-hand interval before/between right-hand matches.
function combine(left, right, subtract = false) {
    const out = [];
    let j = 0;
    for (const [low, high] of left) {
        let start = low;
        while (j < right.length && right[j][1] < start) j++;
        while (j < right.length && right[j][0] <= high) {
            const [a, b] = right[j];
            if (subtract && start < a) out.push([start, a - 1]);
            if (!subtract) out.push([Math.max(start, a), Math.min(high, b)]);
            start = b + 1;
            if (start > high) break;
            j++;
        }
        if (subtract && start <= high) out.push([start, high]);
    }
    return out;
}

function scopesFor(config) {
    const rules = config.routing.rules;
    const tags = new Set([...config.inbounds.map(row => row.tag), ...rules.flatMap(rule => rule.inboundTag ?? [])]);
    return [...tags].flatMap(tag => {
        const applicable = rules.filter(rule => !rule.inboundTag || rule.inboundTag.includes(tag));
        const fallback = applicable.findIndex(rule => !rule.ip && !rule.domain);
        // The planner itself refuses an unsupported route chain if it is in
        // scope. Other inbounds need no witnesses for this route shape.
        if (fallback < 0 || applicable.some(rule => rule.type !== 'field' ||
            Object.keys(rule).some(key => !plannerFields.has(key)))) return [];
        return [applicable.slice(0, fallback).filter(rule => rule.ip)];
    });
}

function observations(images, proof) {
    const profiles = new Map(proof.openingPins.map(pin => [`${pin.nodeId}:${pin.profile}`, { pin, scopes: new Map(), codes: new Set() }]));
    for (const [phase, rows] of [images.before, images.prepared, images.switched, images.after].entries()) {
        rows.forEach(({ nodeId, profile, bytes }, ordinal) => {
            need(Buffer.isBuffer(bytes) && sha(bytes) === proof.phaseDigests[phase][ordinal]);
            const host = profiles.get(`${nodeId}:${profile}`);
            for (const scope of scopesFor(JSON.parse(bytes))) {
                const pattern = JSON.stringify(scope.map(({ ruleTag, outboundTag, ip, domain }) => [ruleTag, outboundTag, ip, domain]));
                if (host.scopes.has(pattern)) continue;
                host.scopes.set(pattern, scope);
                for (const rule of scope) {
                    need(Array.isArray(rule.ip) && rule.ip.length > 0 && !rule.domain);
                    for (const selector of rule.ip) {
                        const code = country(selector);
                        if (code) host.codes.add(code);
                        else literal(selector);
                    }
                }
            }
        });
    }
    return profiles.values();
}

async function readCountries(profile, execute) {
    const result = new Map();
    const { nodeId, profile: kind, sha256, generation } = profile.pin;
    const check = (condition, code) => { if (!condition) throw markNativeFailure(failure(), code, nodeId); };
    let seal;
    for (const code of [...profile.codes].sort()) {
        const chunks = [];
        let length;
        for (let page = 0; length === undefined || page * pageSize < length; page++) {
            const binding = randomBytes(16).toString('hex');
            const reply = JSON.parse(await execute([binding, kind, [sha256, generation], code, page]));
            check(Array.isArray(reply) && reply.length === 4 && reply[0] === binding &&
                typeof reply[1] === 'string' && /^[0-9a-f]{64}$/.test(reply[1]) &&
                Number.isSafeInteger(reply[2]) && reply[2] > 0 && reply[2] <= 8 * pageSize && typeof reply[3] === 'string', 'GEO_PAGE');
            seal ??= reply[1];
            length ??= reply[2];
            check(seal === reply[1] && length === reply[2], 'GEO_SEAL');
            const chunk = Buffer.from(reply[3], 'base64');
            check(chunk.length === Math.min(pageSize, length - page * pageSize) && chunk.toString('base64') === reply[3], 'GEO_CHUNK');
            chunks.push(chunk);
        }
        let bytes;
        try { bytes = inflateSync(Buffer.concat(chunks, length), { maxOutputLength: 8 << 20 }); }
        catch { throw markNativeFailure(failure(), 'GEO_RANGES', nodeId); }
        check(bytes.length % 8 === 0, 'GEO_RANGES');
        const ranges = [];
        for (let i = 0; i < bytes.length; i += 8) {
            const p = [bytes.readUInt32BE(i), bytes.readUInt32BE(i + 4)];
            check(p[0] <= p[1] && (!i || ranges.at(-1)[1] + 1 < p[0]), 'GEO_RANGES');
            ranges.push(p);
        }
        result.set(code, ranges);
    }
    return result;
}

function constrain(scopes, countries, matches, fallbacks) {
    const contains = (ranges, n) => ranges.some(([lo, hi]) => lo <= n && n <= hi);
    const probes = [[loopback, loopback]];
    const rangesFor = selector => countries.get(country(selector)) ?? literal(selector);
    const byRule = new Map();
    for (const scope of scopes.values()) {
        let covered = [];
        const reachable = [];
        for (const { ip, ruleTag, outboundTag } of scope) {
            if (!geoRule.test(ruleTag ?? '') && ip.includes('geoip:private')) {
                need(contains(countries.get('PRIVATE'), loopback) &&
                    (reachable.find(row => contains(row.ranges, loopback))?.outboundTag ?? outboundTag) === outboundTag);
            }
            if (geoRule.test(ruleTag ?? '')) {
                const shadow = union(reachable.filter(row => row.outboundTag !== outboundTag).flatMap(row => row.ranges));
                for (const selector of ip) {
                    const eligible = combine(combine(matches.get(selector) ?? domain, rangesFor(selector)), shadow, true);
                    const witnesses = combine(eligible, probes, true);
                    need(witnesses.length);
                    matches.set(selector, witnesses);
                }
            }
            if (!byRule.has(ip)) byRule.set(ip, union(ip.flatMap(rangesFor)));
            const ranges = byRule.get(ip);
            reachable.push({ outboundTag, ranges: combine(ranges, covered, true) });
            covered = union([...covered, ...ranges]);
        }
        if (covered.length) fallbacks.push(covered);
    }
}

// This is a preflight for the planner's literal TestRoute contexts. The caller
// still owns writer exclusion and the later RPCs against the serving routers.
async function prepareOrdinaryScopedGeoWitnesses({ images, transports, verify } = {}) {
    let nodeId = images?.plannerInput?.portalId, step = 'GEO_INPUT';
    try {
        const input = images?.plannerInput;
        const proof = getOrdinaryScopedStageProof(input);
        need(ordinary() && proof && transports instanceof Map && transports.size === input.nodes.length && typeof verify === 'function');
        const authority = async transport => {
            step = 'GEO_OWNER';
            need(ordinary() && await verify() === true);
            step = 'GEO_CONNECTION';
            need(!transport || await transport.verifyMainConnection() === true);
            step = 'GEO_OWNER';
            need(ordinary());
        };
        step = 'GEO_SOURCE';
        const source = readFileSync(join(__dirname, 'rebuildOrdinaryScopedGeoWitnesses.py'), 'utf8');
        need(source.length > 0 && source.length <= 16384 &&
            sha(source) === '62509e941e62e6047f9b03b93a95d4033c6043de47075f7a4e21877a46e34a72');
        const prefix = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(source)}`;
        step = 'GEO_IMAGES';
        const profiles = observations(input, proof);
        const matches = new Map(), fallbacks = [[[loopback, loopback]]];
        const hosts = new Map(transports);
        step = 'GEO_PEER';
        need(input.nodes.every(({ id }) => {
            nodeId = id;
            return typeof hosts.get(id)?.observeMain === 'function' && typeof hosts.get(id)?.verifyMainConnection === 'function';
        }));
        nodeId = input.portalId;
        need(new Set(hosts.values()).size === hosts.size);
        await authority();
        for (const profile of profiles) {
            nodeId = profile.pin.nodeId;
            const transport = hosts.get(nodeId);
            const countries = await readCountries(profile, async request => {
                await authority(transport);
                step = 'GEO_EXEC';
                const reply = await transport.observeMain(`${prefix} ${Buffer.from(JSON.stringify(request)).toString('base64')}`);
                await authority(transport);
                step = 'GEO_REPLY';
                if (reply?.code === 70 && reply.stderr === '') {
                    const diagnostic = reply.stdout === 'geo-asset-owner\n' ? 'GEO_ASSET_OWNER' : geoRefusals.get(reply.stdout);
                    if (diagnostic) throw markNativeFailure(failure(), diagnostic, nodeId);
                }
                need(reply?.code === 0 && reply.stderr === '' && typeof reply.stdout === 'string' && Buffer.byteLength(reply.stdout) <= 65536);
                step = 'GEO_PAGE';
                return reply.stdout;
            });
            step = 'GEO_CONSTRAINT';
            constrain(profile.scopes, countries, matches, fallbacks);
        }
        nodeId = input.portalId;
        step = 'GEO_FALLBACK';
        const available = fallbacks.reduce((left, right) => combine(left, right, true), domain);
        need(available.length);
        const preferred = ['192.0.2.1', '198.51.100.1', '203.0.113.1'].map(encodeIP);
        const fallbackIP = decodeIP(preferred.find(ip => available.some(([lo, hi]) => lo <= ip && ip <= hi)) ?? available[0][0]);
        const geoIPs = Object.freeze(Object.fromEntries([...matches.keys()].sort().map(selector => [selector, decodeIP(matches.get(selector)[0][0])])));
        const witnesses = Object.freeze({ fallbackIP, geoIPs });
        await authority();
        step = 'GEO_PATH_PLAN';
        planOrdinaryScopedPathObservations(input, witnesses);
        return witnesses;
    } catch (error) { throw markNativeFailure(failure(), step, nodeId, error); }
}

module.exports = { prepareOrdinaryScopedGeoWitnesses };
