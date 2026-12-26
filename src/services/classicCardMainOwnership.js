'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');

// Private additive metadata. No config fragments, endpoint, names or clients
// are stored. Array order (including the ACL roster) is significant.
const COLLECTION = 'c3classiccardmainownership';
const READ = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const WRITE = { writeConcern: { w: 'majority' }, timeoutMS: 5000 };
const SECTIONS = ['inbounds', 'outbounds', 'rules'];
const MAX_ROWS = 2048;
const HEX = /^[0-9a-f]{64}(?![\s\S])/;
const NAMED_IMAGE = /^[0-9a-f]{64}:[0-9a-f]{64}(?![\s\S])/;
const NODE_ID = /^[0-9a-f]{24}(?![\s\S])/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/;
const reserved = tag => /^(?:API(?:_INBOUND)?$|direct$|block$|blackhole$|freedom$|portal-|bridge(?:-|$)|tunnel(?:-|$)|conn-|fwd-|cascade-|down-balancer$|relay-l2tp-)/.test(tag);
const named = tag => typeof tag === 'string' && tag.length > 0 && !reserved(tag);
const privateGuard = { type: 'field', ip: ['geoip:private'], outboundTag: 'block' };
const catchAll = row => row.ruleTag === 'acl-catch-all';
const empty = () => ({ inbounds: [], outbounds: [], rules: [] });
const log = event => require('../utils/logger').warn(`[Classic MAIN card] ${event}`);
class CardConflict extends Error {
    constructor(reason) {
        super(`Classic MAIN card conflict: ${reason}`);
        this.code = 'CLASSIC_APPLIED_CARD_CONFLICT';
    }
}

function canonical(value) {
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    if (value !== null && typeof value === 'object') return `{${Object.keys(value).sort()
        .map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
    return JSON.stringify(value);
}
function digest(kind, value) {
    return createHash('sha256').update(`c3-classic-card-main-v1:${kind}\0`).update(canonical(value)).digest('hex');
}
function image(section, row) {
    if (section === 'rules') return digest(section, row);
    const key = tagKey(row.tag);
    if (section === 'inbounds' && row.settings) {
        const { clients, ...settings } = row.settings;
        return key + digest(section, { ...row, settings });
    }
    return key + digest(section, row);
}
const tagKey = tag => `${digest('tag', tag ?? null)}:`;
function endpoint(node) {
    return digest('endpoint', [node.ip, node.ssh?.port || 22, node.ssh?.username || 'root',
        node.machineId || node.ssh?.machineId || '', node.sshHostKeySha256 || node.ssh?.hostKeySha256 || '']);
}
function baseRows(base) {
    // generateXrayConfigWithApi: API listener/rule first; direct/block first
    // outbounds. Never derive ownership from live/cascade/L2TP sections.
    return { inbounds: base.inbounds.slice(1).filter(row => row.protocol === 'vless' && named(row.tag)),
        outbounds: base.outbounds.slice(2).filter(row => ['socks', 'http'].includes(row.protocol) && named(row.tag)),
        rules: base.routing.rules.slice(1).filter(row => (['direct', 'block'].includes(row.outboundTag) || named(row.outboundTag))
            && !equal(row, privateGuard) && !row.inboundTag?.some(tag => !named(tag))) };
}
const hashes = (section, rows) => rows.map(row => image(section, row));
const cardSections = config => [hashes('inbounds', config.inbounds || []), hashes('outbounds', config.outbounds),
    hashes('rules', config.routing.rules)];
const counts = values => values.reduce((map, value) => map.set(value, (map.get(value) || 0) + 1), new Map());
const validHex = value => typeof value === 'string' && HEX.test(value);
function validRoster(rows) {
    return rows && Object.keys(rows).length === SECTIONS.length && SECTIONS.every(section =>
        Array.isArray(rows[section]) && rows[section].length <= MAX_ROWS && rows[section].every(value =>
            typeof value === 'string' && (section === 'rules' ? HEX : NAMED_IMAGE).test(value)));
}
function union(a, b) {
    return Object.fromEntries(SECTIONS.map(section => {
        const result = [...a[section]], oldCounts = counts(result), seen = new Map();
        for (const entry of b[section]) {
            const n = (seen.get(entry) || 0) + 1;
            seen.set(entry, n);
            if (n > (oldCounts.get(entry) || 0)) result.push(entry);
        }
        return [section, result];
    }));
}

function dependsOn(config, section, tag) {
    if (section === 'inbounds') return config.routing.rules.some(rule => rule.inboundTag?.includes(tag));
    if (config.routing.rules.some(rule => rule.outboundTag === tag)) return true;
    if (config.outbounds.some(row => row.proxySettings?.tag === tag || row.streamSettings?.sockopt?.dialerProxy === tag)
        || config.inbounds?.some(row => row.streamSettings?.sockopt?.dialerProxy === tag)) return true;
    const selects = prefixes => prefixes?.some(prefix => typeof prefix === 'string' && tag.startsWith(prefix));
    return config.routing.balancers?.some(row => row.fallbackTag === tag || selects(row.selector))
        || selects(config.observatory?.subjectSelector) || selects(config.burstObservatory?.subjectSelector);
}

const barePrivate = row => !row.inboundTag?.length && row.type === 'field' && equal(row.ip, ['geoip:private']);

// Stock's generic finisher can move even a foreign catch-all or collapse a
// foreign unscoped private-IP rule. If the non-card stock routing content is
// otherwise unchanged, keep the live order. Explicit cascade composition
// still gets its stock ordering when it adds or removes actual rules.
function spliceAcl(config, liveRules, dropLive, stockRules, desired, roster, legacy, blocked) {
    const live = liveRules.filter(rule => !dropLive(rule));
    const ordinary = rules => counts(hashes('rules', rules.filter(rule => !barePrivate(rule))));
    const preserved = equal(ordinary(live), ordinary(stockRules));
    if (!preserved && live.some(rule => barePrivate(rule) && !stockRules.some(row => equal(row, rule)))) {
        throw new CardConflict('foreign private-IP rule during cascade change');
    }
    const kept = preserved ? live : stockRules;
    const allForeign = new Set(hashes('rules', [...live, ...stockRules]));
    const emitted = [];
    for (const row of desired) {
        const key = image('rules', row);
        // An identical unowned ACL is not permission to move or claim it.
        if (allForeign.has(key)) continue;
        emitted.push(row);
        roster.push(key);
    }
    const desiredKeys = hashes('rules', desired);
    const desiredBlocked = desiredKeys.filter(key => blocked.has(key));
    const finish = rules => {
        if (desiredBlocked.length) {
            const comparable = new Set([...roster, ...desiredBlocked]);
            // Ambiguous copies aren't ours to count or move. Their position
            // relative to desired, proven rows must already meet card order.
            const order = keys => keys.filter(key => comparable.has(key))
                .filter((key, i, rows) => !blocked.has(key) || i === 0 || rows[i - 1] !== key);
            if (!equal(order(hashes('rules', rules)), order(desiredKeys))) {
                throw new CardConflict('desired ACL order crosses an ambiguous rule');
            }
        }
        config.routing.rules = rules;
    };
    if (preserved && !legacy) {
        const desiredOwned = new Set(roster);
        const stays = rule => dropLive(rule) && desiredOwned.has(image('rules', rule));
        const guard = liveRules.findIndex(row => equal(row, privateGuard));
        const guardUnchanged = guard >= 0 ? !liveRules.slice(0, guard).some(stays)
            : !stockRules.some(row => equal(row, privateGuard));
        if (guardUnchanged && equal(hashes('rules', liveRules.filter(stays)), roster)) {
            // No insertion or permutation is required. Remove only retired
            // entries and keep every other rule at its existing priority.
            return finish(liveRules.filter(rule => !dropLive(rule) || stays(rule)));
        }
    }
    const rules = [...kept];
    const first = liveRules.findIndex(dropLive), last = liveRules.findLastIndex(dropLive);
    let insertAt = rules.length;
    if (!legacy && first !== -1 && emitted.length) {
        // No single ordered block can retain both priorities when an existing
        // non-card rule is wedged between previously published ACL entries.
        if (liveRules.slice(first, last + 1).some(rule => !dropLive(rule))) {
            throw new CardConflict('foreign rule interleaved with published ACL');
        }
        if (preserved) insertAt = first;
        else {
            // Explicit cascade changes keep their stock protection order. The
            // replacement block must not jump over surviving foreign rules.
            const right = new Set(hashes('rules', liveRules.slice(last + 1)));
            const left = new Set(hashes('rules', liveRules.slice(0, first)));
            const keys = hashes('rules', kept);
            const rightAt = keys.findIndex(key => right.has(key));
            if (rightAt >= 0) insertAt = rightAt;
            if (keys.slice(insertAt).some(key => left.has(key) || !right.has(key))) {
                throw new CardConflict('stock cascade order conflicts with the published ACL');
            }
        }
    }
    let guard = rules.findIndex(row => equal(row, privateGuard));
    if (guard === -1 && stockRules.some(row => equal(row, privateGuard))) {
        // Fresh Setup has no global guard. Add the stock guard before the new
        // block, without an unrelated normalization of retained rules.
        rules.splice(insertAt, 0, privateGuard);
        guard = insertAt;
        insertAt++;
    }
    if (emitted.length && insertAt <= guard) {
        // Changing priority relative to a foreign rule is not a repair for an
        // already interleaved or manually reordered profile.
        if (insertAt < guard) throw new CardConflict('foreign rule between ACL and private guard');
        insertAt = guard + 1;
    }
    rules.splice(insertAt, 0, ...emitted);
    finish(rules);
}

function plan(current, stock, base, old, legacy, unconfirmed) {
    const desired = baseRows(base);
    if (!current) return { config: stock, roster: Object.fromEntries(SECTIONS.map(section =>
        [section, hashes(section, desired[section])])), blocked: [] }; // Setup's exact fresh candidate.

    const config = structuredClone(stock), roster = empty(), removed = [];
    for (const section of ['inbounds', 'outbounds']) {
        const before = current[section] || [];
        const generated = base[section].slice(section === 'inbounds' ? 1 : 2);
        if (generated.some(row => !named(row.tag)) || new Set(generated.map(row => row.tag)).size !== generated.length) {
            throw new CardConflict('duplicate or reserved card tag');
        }
        const known = new Set(old[section]);
        const targets = new Set(desired[section].map(row => row.tag));
        const unique = (rows, tag) => rows.filter(row => row.tag === tag).length === 1;
        for (const row of before) {
            if (!named(row.tag) || targets.has(row.tag) || !known.has(image(section, row))) continue;
            if (!unique(before, row.tag) || !unique(config[section], row.tag)) return null;
            const index = config[section].findIndex(value => equal(value, row));
            // Never remove the implicit default outbound if MAIN was edited.
            if (index < (section === 'outbounds' ? 1 : 0)) return null;
            config[section].splice(index, 1);
            removed.push([section, row.tag]);
        }
        for (const row of desired[section]) {
            if (!unique(desired[section], row.tag) || !unique(config[section], row.tag)
                || !config[section].some(value => equal(value, row))) continue;
            const sameTag = before.filter(value => value.tag === row.tag);
            const next = image(section, row);
            if (sameTag.length === 0 || sameTag.length === 1 && known.has(image(section, sameTag[0]))) roster[section].push(next);
            else if (sameTag.length === 1 && image(section, sameTag[0]) !== next) {
                // The ordinary primary is refreshed from the card even on
                // legacy installations. A previously observed and now edited
                // tag, or a foreign extra/proxy with changed bytes, is not.
                const primary = section === 'inbounds' && row === base.inbounds[1] && sameTag[0] === before[1];
                if (!primary || old[section].some(entry => entry.startsWith(tagKey(row.tag)))) throw new CardConflict('unrecognized local tag');
                roster[section].push(next);
            }
        }
    }

    const liveRules = current.routing.rules;
    const beforeCounts = counts(hashes('rules', liveRules));
    const ownedCounts = counts(old.rules);
    const desiredHashes = new Set(hashes('rules', desired.rules));
    // Quarantine only the ambiguous key, not the whole profile. Never infer
    // ownership of an equal-looking occurrence from a mismatching live count,
    // or from an unacknowledged change in multiplicity even if counts match.
    const blocked = new Set(unconfirmed.filter(key => beforeCounts.has(key)));
    for (const [key, count] of ownedCounts) {
        if (beforeCounts.has(key) && beforeCounts.get(key) !== count) blocked.add(key);
    }
    const dropLive = rule => {
        const key = image('rules', rule);
        return !blocked.has(key) && (ownedCounts.has(key) || legacy && catchAll(rule));
    };
    // Stock appends each missing base ACL once (and moves catch-alls across
    // the private guard). Strip those additions and the provably owned old
    // rows, leaving the stock protection/cascade/foreign sequence untouched.
    const stockRules = config.routing.rules.filter(rule => {
        const key = image('rules', rule);
        return !dropLive(rule) && !(desiredHashes.has(key) && !beforeCounts.has(key));
    });
    spliceAcl(config, liveRules, dropLive, stockRules, desired.rules, roster.rules, legacy, blocked);
    // Carry the historical budget, not the observed ambiguous multiplicity.
    // Because these live entries were retained as foreign, spliceAcl cannot
    // claim them again on an unrelated successful publish.
    roster.rules.push(...old.rules.filter(key => blocked.has(key)));
    if (removed.some(([section, tag]) => dependsOn(config, section, tag))) return null;
    return { config, roster, blocked: [...blocked] };
}

async function storeExact(collection, previous, next) {
    const ack = previous === null ? await collection.insertOne(next, WRITE)
        : await collection.replaceOne({ _id: next._id, revision: previous.revision }, next, WRITE);
    if (ack?.acknowledged !== true || (previous === null ? ack.insertedId !== next._id
        : ack.matchedCount !== 1 || ack.modifiedCount !== 1)) throw new Error('unconfirmed card record');
    if (!equal(await collection.findOne({ _id: next._id }, READ), next)) throw new Error('unconfirmed card readback');
}

// Called inside the original MAIN writer's exclusion. Caller keeps its stock
// candidate on a metadata error and calls confirm only on its native write
// ACK; health, restarts and a visible file after a lost ACK are not substitutes.
async function prepareCardMain({ node, base, stock = base, current }) {
    try {
        const _id = String(node._id);
        if (!NODE_ID.test(_id) || typeof node.ip !== 'string' || !node.ip) throw new Error('invalid card identity');
        const target = endpoint(node);
        const collection = require('mongoose').connection.db.collection(COLLECTION);
        const previous = await collection.findOne({ _id }, READ);
        if (previous !== null && (previous?._id !== _id || previous.version !== 1 || !validHex(previous.target)
            || typeof previous.revision !== 'string' || !UUID.test(previous.revision) || !validRoster(previous.roster)
            || typeof previous.legacyPending !== 'boolean' || previous.uncertainRules !== undefined && (
                !Array.isArray(previous.uncertainRules) || previous.uncertainRules.length > MAX_ROWS
                || !previous.uncertainRules.every(key => validHex(key) && previous.roster.rules.includes(key))))) {
            throw new Error('invalid card record');
        }
        const sameTarget = previous?.target === target;
        const old = sameTarget ? previous.roster : empty();
        const legacyPending = previous === null || sameTarget && previous.legacyPending;
        const legacy = current !== undefined && legacyPending;
        const uncertain = sameTarget ? previous.uncertainRules ?? [] : [];
        const proposed = plan(current, stock, base, old, legacy, uncertain);
        if (!proposed) {
            log('existing references or duplicates prevent card cleanup; using stock');
            return null;
        }
        const { config, roster, blocked } = proposed;
        const oldCounts = counts(old.rules), nextCounts = counts(roster.rules);
        const pending = union(old, roster);
        const uncertainRules = [...new Set([...blocked, ...uncertain, ...pending.rules.filter(key => {
            const a = oldCounts.get(key) || 0, b = nextCounts.get(key) || 0;
            return a !== b && Math.max(a, b) > 1;
        })])];
        const prepared = { _id, version: 1, target, revision: randomUUID(), legacyPending, roster: pending, uncertainRules };
        if (!validRoster(prepared.roster) || !validRoster(roster)) throw new Error('card roster limit exceeded');
        if (legacy) log('legacy MAIN: retaining unmarked rules and unknown listeners/outbounds');
        if (sameTarget && !legacyPending && equal(old, roster) && equal(uncertain, blocked)) return { config };
        // The stock agent can flush an older whole-file snapshot on shutdown.
        // An upload ACK closes our write, not that earlier independent one.
        const needsReadback = !!node.xray?.agentToken && (!equal(prepared.roster, roster)
            || legacyPending && (!current || current.routing.rules.some(catchAll)
                && !equal(cardSections(current), cardSections(config))));
        const expected = needsReadback ? cardSections(config) : undefined;
        await storeExact(collection, previous, prepared);
        return { config, needsReadback, async confirm(observed) {
            try {
                if (expected && (!observed || !equal(cardSections(observed), expected))) return;
                await storeExact(collection, prepared, { ...prepared, revision: randomUUID(), legacyPending: false,
                    roster, uncertainRules: blocked });
            } catch { log('post-publication record unavailable; not retrying MAIN'); }
        } };
    } catch (error) {
        if (error instanceof CardConflict) throw error;
        log('ownership unavailable; using stock MAIN');
        return null;
    }
}

module.exports = { prepareCardMain };
