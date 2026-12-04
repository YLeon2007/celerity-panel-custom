'use strict';

const { createHash } = require('node:crypto');
const { isIPv4 } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { BSON } } = require('mongoose');
const { transactOnce } = require('./rebuildRelayInstallTransaction');

const field = 'rebuildAppliedAccountMap';
const inletPrefix = 'relay-l2tp-x-';
const rulePrefix = 'rebuild-account-exit-';
const id = /^[a-f0-9]{24}(?![\s\S])/;
const sha = /^[a-f0-9]{64}(?![\s\S])/;
const backup = /^[a-f0-9]{32}(?![\s\S])/;
const fail = code => Object.assign(new Error(code), { code });
const plain = value => value != null && Object.getPrototypeOf(value) === Object.prototype;
const bytes = row => JSON.stringify(row);
const digest = row => createHash('sha256').update(bytes(row)).digest('hex');
const sameBytes = (a, b) => equal(a,b) && bytes(a) === bytes(b);
const portOK = port => Number.isSafeInteger(port) && port >= 32000 && port < 32768;
const ipNumber = ip => ip.split('.').reduce((n, x) => n * 256 + Number(x), 0);
const hasAccountProfile = config => (config?.inbounds ?? []).some(row => row?.tag?.startsWith?.(inletPrefix)) ||
    (config?.routing?.rules ?? []).some(row => row?.ruleTag?.startsWith?.(rulePrefix) ||
        Array.isArray(row?.inboundTag) && row.inboundTag.some(tag => tag?.startsWith?.(inletPrefix)) || row?.inboundTag?.startsWith?.(inletPrefix));

// No sorting or deduplication on read. The persisted sequence is the CAS
// preimage, and malformed/present-null is not the legacy absent field.
function validatedAccountMap(rows) {
    if (!Array.isArray(rows) || rows.length > 2048 || Reflect.ownKeys(rows).length !== rows.length + 1) return;
    let last = -1;
    const result = [];
    for (let i = 0; i < rows.length; i++) {
        if (!Object.hasOwn(rows, i)) return;
        const row = rows[i];
        if (!plain(row) || Reflect.ownKeys(row).length !== 2 || !Object.hasOwn(row,'ipAddress') || !Object.hasOwn(row,'port') ||
            typeof row.ipAddress !== 'string' || !isIPv4(row.ipAddress) || !portOK(row.port)) return;
        const current = ipNumber(row.ipAddress);
        if (current <= last) return;
        last = current;
        result.push({ ipAddress: row.ipAddress, port: row.port });
    }
    return result;
}

function singleAccountMapChange(before, after) {
    const left = new Map(before.map(row => [row.ipAddress, row.port]));
    const right = new Map(after.map(row => [row.ipAddress, row.port]));
    let changed = 0;
    for (const ip of new Set([...left.keys(), ...right.keys()])) {
        if (left.get(ip) !== right.get(ip) && ++changed > 1) return false;
    }
    return changed === 1;
}

// A name alone is not ownership. Check the exact generated inlet shape,
// scope all account rules to that one inlet, and never subtract from a
// different area of the profile. The receiver must still prove the installed
// predecessor and the live TCP+UDP sockets of its original MAIN invocation.
function profileEntrances(config) {
    if (!plain(config) || !Array.isArray(config.inbounds) || !Array.isArray(config.outbounds) || !Array.isArray(config.routing?.rules)) return;
    const targets = new Set(config.outbounds.map(row => row?.tag).filter(tag => typeof tag === 'string'));
    const inlets = new Map(), ports = new Set(), allPorts = new Set(), allTags = new Set(), ruleTags = new Set();
    for (const row of config.inbounds) {
        if (!plain(row) || typeof row.tag !== 'string' || allTags.has(row.tag)) return;
        allTags.add(row.tag);
        // A native VLESS reverse listener exposes the client's reverse tag as
        // an outbound target. The dialer's settings.reverse.tag is an ingress.
        if (row.protocol === 'vless' && Array.isArray(row.settings?.clients)) {
            for (const client of row.settings.clients) {
                if (plain(client) && plain(client.reverse) && typeof client.reverse.tag === 'string' && client.reverse.tag) {
                    targets.add(client.reverse.tag);
                }
            }
        }
        if (!row.tag.startsWith(inletPrefix)) { allPorts.add(row.port); continue; }
        const { tag, port } = row;
        if (!/^[a-f0-9]{24}(?:-no-geo)?(?![\s\S])/.test(tag.slice(inletPrefix.length)) || !portOK(port) || ports.has(port) ||
            !equal(row, { tag, listen: '0.0.0.0', port, protocol: 'dokodemo-door',
                settings: { network: 'tcp,udp', followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } },
                sniffing: { enabled: true, destOverride: ['http','tls','quic'], routeOnly: true } })) return;
        ports.add(port);
        inlets.set(tag,{ port, rules: [] });
    }
    if ([...ports].some(port => allPorts.has(port))) return;
    const scope = new Map();
    for (const rule of config.routing.rules) {
        if (!plain(rule)) return;
        const tagged = typeof rule.ruleTag === 'string' && rule.ruleTag.startsWith(rulePrefix);
        const inbound = Array.isArray(rule.inboundTag) ? rule.inboundTag : [rule.inboundTag];
        const relevant = inbound.some(tag => typeof tag === 'string' && tag.startsWith(inletPrefix));
        if (!tagged && !relevant) continue;
        const [tag] = inbound;
        const outlet = inlets.get(tag);
        if (!tagged || !outlet || !Array.isArray(rule.inboundTag) || inbound.length !== 1 || rule.type !== 'field' ||
            typeof rule.outboundTag !== 'string' || !targets.has(rule.outboundTag) || ruleTags.has(rule.ruleTag)) return;
        const prefix = rulePrefix + tag.slice(inletPrefix.length) + '-';
        if (!rule.ruleTag.startsWith(prefix)) return;
        const suffix = rule.ruleTag.slice(prefix.length);
        if (!/^(?:(?:guard|deny)-[0-9]+|geo-[0-9]+-(?:domain|ip)|default)(?![\s\S])/.test(suffix)) return;
        if (outlet.default || suffix === 'default' && Object.keys(rule).length !== 4) return;
        if (suffix === 'default') outlet.default = true;
        if (suffix.startsWith('guard-') && rule.outboundTag === 'rebuild-l2tp-block' && rule.ip?.includes('geoip:private')) outlet.privateGuard = true;
        outlet.rules.push(rule);
        ruleTags.add(rule.ruleTag);
        scope.set(rule, tag);
    }
    if ([...inlets.values()].some(row => !row.default || !row.privateGuard)) return;
    const subtract = tags => ({ ...config, inbounds: config.inbounds.filter(row => !tags.has(row.tag)),
        routing: { ...config.routing, rules: config.routing.rules.filter(rule => !tags.has(scope.get(rule))) } });
    return { inlets, ports, subtract };
}

function planAccountApply(beforeProfiles, afterProfiles, maps) {
    if (!(maps instanceof Map) || maps.size !== 1 || !Array.isArray(beforeProfiles) || !Array.isArray(afterProfiles) ||
        beforeProfiles.length !== afterProfiles.length) return;
    const [[nodeId, mapsForNode]] = maps;
    if (typeof nodeId !== 'string' || !id.test(nodeId) || !plain(mapsForNode)) return;
    const before = validatedAccountMap(mapsForNode.before), after = validatedAccountMap(mapsForNode.after);
    if (!before || !after || !before.length && !after.length) return;
    const records = new Map(beforeProfiles.map(row => [`${row.nodeId}:${row.profile}`, row]));
    if (records.size !== beforeProfiles.length) return;
    let oldMain, main;
    for (const row of afterProfiles) {
        const key = `${row.nodeId}:${row.profile}`, previous = records.get(key);
        if (!previous) return;
        records.delete(key);
        if (row.nodeId === nodeId && row.profile === 'main') { oldMain = previous.config; main = row.config; }
        else if (!sameBytes(previous.config, row.config) || hasAccountProfile(row.config)) return;
    }
    const left = profileEntrances(oldMain), right = profileEntrances(main);
    if (!left || !right) return;
    // No empty or orphan entrance is implicitly adopted. To prepare two
    // entrances use an account on each, then move a third while both stay used.
    if (!equal(new Set(before.map(r => r.port)), left.ports) || !equal(new Set(after.map(r => r.port)), right.ports)) return;
    const added = new Set([...right.inlets.keys()].filter(tag => !left.inlets.has(tag)));
    const removed = new Set([...left.inlets.keys()].filter(tag => !right.inlets.has(tag)));
    if (added.size && removed.size || !sameBytes(left.subtract(removed), right.subtract(added))) return;
    const profiles = added.size || removed.size;
    if (!profiles && (!sameBytes(oldMain, main) || !equal(before,after) && !singleAccountMapChange(before,after))) return;
    const addedPorts = [...added].map(tag => right.inlets.get(tag).port).sort((a,b) => a-b);
    const removedPorts = [...removed].map(tag => left.inlets.get(tag).port).sort((a,b) => a-b);
    if (addedPorts.some(port => left.ports.has(port)) || removedPorts.some(port => right.ports.has(port))) return;
    return { nodeId, kind: profiles ? 'profiles' : equal(before,after) ? 'unchanged' : 'map-only', before, after,
        beforeMainSha256: digest(oldMain), afterMainSha256: digest(main), addedPorts, removedPorts,
        // No newly mapped source before the listener belongs to the new MAIN.
        // Remove all references to retiring ports before profile publication.
        beforeProfileMap: before.filter(row => !removedPorts.includes(row.port)) };
}

function observedAccountMap(proof, rows, profileSha256, backupId) {
    if (typeof profileSha256 !== 'string' || !sha.test(profileSha256) || typeof backupId !== 'string' || !backup.test(backupId) ||
        !plain(proof) || Reflect.ownKeys(proof).length !== 5 ||
        !['ok','backupId','profileSha256','rows','generation'].every(key => Object.hasOwn(proof,key)) ||
        proof.ok !== true || proof.backupId !== backupId || proof.profileSha256 !== profileSha256 ||
        typeof proof.generation !== 'string' || !sha.test(proof.generation)) return false;
    const expected = validatedAccountMap(rows);
    return !!expected && equal(validatedAccountMap(proof.rows), expected);
}

// Keep the State publication inside the existing acknowledged majority
// settlement boundary. Never publish desired drafts or materialize a field
// for a stock Apply. The typed full-row CAS guards against non-panel writers.
async function prepareAccountMapSettlement(State, state, rows) {
    const refused = () => fail('REBUILD_L2TP_STATE_TRANSITION');
    if (!State.schema?.path(field) || !State.collection || !validatedAccountMap(rows)) throw refused();
    const typed = { promoteValues: false, bsonRegExp: true };
    const read = session => State.collection.findOne({ _id: state._id }, { raw: true, timeoutMS: 5000,
        ...(session ? { session } : { readPreference: 'primary', readConcern: { level: 'majority' } }) });
    const before = await read();
    if (!Buffer.isBuffer(before)) throw refused();
    const original = BSON.deserialize(before);
    const exact = BSON.deserialize(before, typed);
    if (!BSON.serialize(exact).equals(before) || Object.entries(state).some(([key,value]) => !equal(original[key],value)) ||
        Object.hasOwn(original,field) !== Object.hasOwn(state,field)) throw refused();
    const post = { ...exact };
    if (rows.length) post[field] = rows;
    else delete post[field]; // restore the legacy absent field on last withdrawal
    const validated = State.hydrate(BSON.deserialize(BSON.serialize(post)));
    if (validated.validateSync([field]) || (rows.length && !equal(validatedAccountMap(validated.toObject()[field]),rows)) ||
        (!rows.length && Object.hasOwn(validated.toObject(),field))) throw refused();
    const update = rows.length ? { $set: { [field]: rows } } : { $unset: { [field]: '' } };
    const image = row => BSON.serialize(Object.fromEntries(Object.keys(row).sort().map(key => [key,row[key]])));
    const expected = image(post);
    const verifyPost = async session => {
        const raw = await read(session);
        if (!Buffer.isBuffer(raw) || !expected.equals(image(BSON.deserialize(raw,typed)))) throw refused();
    };
    let used = false;
    return async (verify, apply) => {
        if (used) throw refused();
        used = true;
        try {
            await transactOnce(State, State, async session => {
                await verify();
                // Pin the actual transaction snapshot before any attempted
                // remote mutation. A standalone Mongo refuses at this read.
                const current = await read(session);
                if (!Buffer.isBuffer(current) || !before.equals(current)) throw refused();
                await apply();
                await verify();
                const ack = await State.collection.updateMany({ _id: state._id,
                    $expr: { $eq: ['$$ROOT', { $literal: exact }] } }, update, { session, collation: { locale: 'simple' } });
                if (ack?.acknowledged !== true || ack.matchedCount !== 1 || ack.modifiedCount !== 1) throw refused();
                await verifyPost(session);
                await verify();
            });
        } catch (error) {
            // A matching majority view after an ambiguous commit does not
            // create acknowledgement or authorize reuse of this settlement.
            try { await verifyPost(); } catch { /* only an observation */ }
            throw error;
        }
        await verifyPost();
    };
}

async function applyAccountMapOnce({ plan, proof, backupId, verify, retain, mutate, observe, settle, dispose }) {
    const refused = () => fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
    const { beforeMainSha256: profileSha256 } = plan;
    const before = validatedAccountMap(plan.before), after = validatedAccountMap(plan.after);
    if (plan.kind !== 'map-only' || plan.afterMainSha256 !== profileSha256 || !before || !after ||
        !singleAccountMapChange(before,after) || !observedAccountMap(proof,before,profileSha256,backupId)) throw refused();
    await applyAccountOnce({ verify, retain, settle, dispose, dispatch: assertActive =>
        publishAccountMap({before,after,profileSha256,proof,backupId,mutate,observe,assertActive}) });
}

// Ordinary listener withdrawal must prove its preliminary map publication
// exactly like a map-only Apply, before it may proceed to MAIN staging.
async function publishAccountMap({before,after,profileSha256,proof,backupId,mutate,observe,assertActive}) {
    const refused = () => fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
    if (!singleAccountMapChange(before,after) || !observedAccountMap(proof,before,profileSha256,backupId)) throw refused();
    const {generation} = proof;
    const ack = await mutate({profileSha256,before:validatedAccountMap(before),after:validatedAccountMap(after),generation});
    if (!observedAccountMap(ack,after,profileSha256,backupId) || ack.generation === generation) throw refused();
    const successor = ack.generation;
    await assertActive();
    const readback = await observe({profileSha256,rows:validatedAccountMap(after)});
    if (!observedAccountMap(readback,after,profileSha256,backupId) || readback.generation !== successor) throw refused();
}

// Both kinds settle the same one-shot State CAS under the original owner.
// No host dispatch before the transaction has read its exact preimage.
async function applyAccountOnce({ verify, retain, settle, dispose, dispatch }) {
    const refused = () => fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
    const verifyOwner = async () => { if (await verify() === false) throw refused(); };
    let phase = 'ready';
    try {
        await settle(async () => {
            if (phase !== 'ready') throw refused();
            phase = 'checking';
            await verifyOwner();
            if (phase !== 'checking') throw refused();
            // There is no replay path after this call, including malformed/late ACK.
            phase = 'attempted';
            const assertActive = async () => {
                if (phase !== 'attempted') throw refused();
                await verifyOwner();
                if (phase !== 'attempted') throw refused();
            };
            await dispatch(assertActive);
            await assertActive();
            phase = 'observed';
        });
        if (phase !== 'observed') throw refused();
        await dispose();
        await verifyOwner();
    } catch (error) {
        const dispatched = phase === 'attempted' || phase === 'observed';
        phase = 'closed';
        if (!dispatched) throw error;
        retain();
        // A lost writer ACK is not replaceable by the read-only frame: the
        // settled rename can be visible before its parent fsync completes.
        throw Object.assign(fail('REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'), { remoteOutcomeUncertain: true, retryAllowed: false });
    }
}

module.exports = { field, hasAccountProfile, validatedAccountMap, singleAccountMapChange, planAccountApply, observedAccountMap, applyAccountMapOnce,
    publishAccountMap, applyAccountOnce, prepareAccountMapSettlement };
