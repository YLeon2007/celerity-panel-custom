'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { cutoverOwner, nodeLockVerifier } = require('./rebuildLocks');
const { reserveOrdinaryCutover } = require('./rebuildTransitCutoverJournal');

const maxFile = 8 << 20;
const sha = data => createHash('sha256').update(data).digest('hex');
const hex = (value, n) => typeof value === 'string' && value.length === n && /^[a-f0-9]+$/.test(value);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const plain = values => values && Object.getPrototypeOf(values) === Object.prototype;
const need = ok => { if (!ok) throw new Error('REBUILD_ORDINARY_SCOPED_UNPROVED'); };
const unknown = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN'), {
    code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN', remoteOutcomeUncertain: true, retryAllowed: false,
});
const plans = new WeakMap(), used = new WeakSet();
const profiles = ['main', 'bridge'];
const slot = (id, profile) => `${id}:${profile}`;

function parse(raw) {
    const text = raw.toString('utf8'), value = JSON.parse(text);
    // Stock serialization plus whitespace/key order; reject duplicate members,
    // invalid encoding and spellings which would silently normalize values.
    need(plain(value) && Buffer.from(text).equals(raw) && JSON.stringify(value) ===
        text.replace(/"(?:[^"\\]|\\[\s\S])*"|[ \t\r\n]+/g, part => part[0] === '"' ? part : ''));
    return value;
}

function collect(rows, nodes) {
    need(Array.isArray(rows) && rows.length === 2 * nodes.size);
    const map = new Map();
    let size = 0;
    for (const { nodeId, profile, bytes } of rows) {
        const key = slot(nodeId, profile);
        need(nodes.has(nodeId) && profiles.includes(profile) && !map.has(key) && Buffer.isBuffer(bytes) &&
            bytes.length > 0 && bytes.length <= maxFile && (size += bytes.length) <= 64 << 20);
        const raw = Buffer.from(bytes);
        map.set(key, { raw, digest: sha(raw), config: parse(raw) });
    }
    return map;
}

function split({ inbounds, outbounds, routing, ...rest }) {
    const { rules, ...router } = routing;
    return { fixed: { rest, router }, inbounds, outbounds, rules };
}

function selectedDelta(previous, next, names, property, mode) {
    need(Array.isArray(previous) && Array.isArray(next));
    const index = rows => {
        const byTag = new Map();
        for (const row of rows) {
            need(plain(row));
            const name = row[property];
            if (name === undefined && property === 'ruleTag') continue;
            need(tag(name) && !byTag.has(name));
            byTag.set(name, row);
        }
        return byTag;
    };
    const old = index(previous), desired = index(next);
    const changing = new Set([...old.keys(), ...desired.keys()].filter(name => !equal(old.get(name), desired.get(name))));
    need([...changing].every(name => names.includes(name) && (mode === 'replace' ||
        (mode === 'add' ? !old.has(name) : !desired.has(name)))));
    need(equal(previous.filter(row => !changing.has(row[property])), next.filter(row => !changing.has(row[property]))));
    return changing;
}

// Evidence input, not a user request or a topology operation classifier. The
// caller supplies all four images built from one authoritative composition and
// explicit composer-owned tags, plus a digest of the exact admission inputs.
function planOrdinaryScopedActivation(input) {
    try {
        const { portalId, inboundTag, ruleTag, receiverId, admissionSha256 } = input;
        need(tag(inboundTag) && tag(ruleTag) && hex(admissionSha256, 64) && Array.isArray(input.nodes) &&
            input.nodes.length >= 2 && input.nodes.length <= 128);
        const nodes = new Map();
        for (const { id, role, direct } of input.nodes) {
            need(hex(id, 24) && !nodes.has(id) && ['portal', 'relay', 'bridge'].includes(role) &&
                (direct === undefined || (role === 'relay' && hex(direct, 64))));
            nodes.set(id, Object.freeze({ id, role, direct }));
        }
        need(nodes.get(portalId)?.role === 'portal' && nodes.get(receiverId)?.role === 'relay');
        const [before, prepared, switched, after] = ['before', 'prepared', 'switched', 'after'].map(key => collect(input[key], nodes));
        const owned = new Map();
        need(Array.isArray(input.ownership) && input.ownership.length <= nodes.size);
        for (const { id, inbounds, outbounds, rules } of input.ownership) {
            need(nodes.has(id) && !owned.has(id) && [inbounds, outbounds, rules].every(list =>
                Array.isArray(list) && list.length <= 128 && new Set(list).size === list.length && list.every(tag)));
            need(id !== portalId || equal(rules, [ruleTag]));
            owned.set(id, { inbounds, outbounds, rules });
        }
        const steps = [], actual = [];
        function phase(name, source, target, order) {
            need(Array.isArray(order) && new Set(order).size === order.length);
            const changed = new Set();
            for (const [id, { role }] of nodes) {
                const a = source.get(slot(id, 'main')), b = target.get(slot(id, 'main'));
                need(source.get(slot(id, 'bridge')).raw.equals(target.get(slot(id, 'bridge')).raw));
                if (a.digest === b.digest) continue;
                need(!equal(a.config, b.config) && owned.has(id) && (name === 'cutover' ? id === portalId :
                    role === 'relay' || name === 'retire' && id === portalId));
                const x = split(a.config), y = split(b.config), scope = owned.get(id);
                need(equal(x.fixed, y.fixed) && equal(x.outbounds[0], y.outbounds[0]));
                const mode = name === 'retire' ? 'remove' : 'add';
                const inlets = selectedDelta(x.inbounds, y.inbounds, scope.inbounds, 'tag', mode);
                const outlets = selectedDelta(x.outbounds, y.outbounds, scope.outbounds, 'tag', mode);
                const rules = selectedDelta(x.rules, y.rules, scope.rules, 'ruleTag', name === 'cutover' ? 'replace' : mode);
                if (role === 'relay') {
                    const affectedRules = (name === 'retire' ? x : y).rules.filter(row => rules.has(row.ruleTag));
                    need(affectedRules.every(row => Array.isArray(row.inboundTag) && row.inboundTag.length > 0 &&
                        row.inboundTag.every(tag => inlets.has(tag))));
                }
                if (name === 'retire') {
                    // Never prune a channel created in this attempt.
                    const boot = split(before.get(slot(id, 'main')).config);
                    for (const [removed, rows, prop] of [[inlets, boot.inbounds, 'tag'], [outlets, boot.outbounds, 'tag'],
                        [rules, boot.rules, 'ruleTag']]) need([...removed].every(tag => rows.some(row => row[prop] === tag)));
                    need(y.rules.every(row => !outlets.has(row.outboundTag) &&
                        (!Array.isArray(row.inboundTag) || !row.inboundTag.some(tag => inlets.has(tag)))));
                }
                if (id === receiverId && name === 'prepare') need(inlets.size > 0);
                if (id === portalId) {
                    need(inlets.size === 0 && x.inbounds.some(row => row.tag === inboundTag));
                    if (name === 'cutover') {
                        const prior = x.rules.find(row => row.ruleTag === ruleTag), next = y.rules.find(row => row.ruleTag === ruleTag);
                        const override = row => plain(row) && row.type === 'field' && equal(row.inboundTag, [inboundTag]) &&
                            tag(row.outboundTag) && Object.keys(row).length === 4;
                        need(rules.has(ruleTag) && override(next) && (!prior || override(prior)) &&
                            (next.outboundTag !== prior?.outboundTag) && y.outbounds.some(row => row.tag === next.outboundTag));
                    } else need(rules.size === 0);
                }
                changed.add(id);
            }
            need(changed.size === order.length && order.every(id => changed.has(id)));
            for (const nodeId of order) {
                const id = `step-${steps.length + 1}`, key = slot(nodeId, 'main');
                const a = source.get(key), b = target.get(key);
                const step = Object.freeze({ id, nodeId, phase: name, beforeSha256: a.digest, afterSha256: b.digest });
                steps.push(step);
                actual.push({ step, before: a.raw, desired: b.raw });
            }
        }
        need(input.prepareOrder?.includes(receiverId));
        phase('prepare', before, prepared, input.prepareOrder);
        phase('cutover', prepared, switched, [portalId]);
        phase('retire', switched, after, input.retireOrder);
        need(steps.length <= 128);
        const roster = [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id));
        const planDigest = sha(JSON.stringify(['rebuild-ordinary-scoped-v1', admissionSha256, portalId, receiverId, inboundTag, ruleTag,
            roster, [...before].map(([key, file]) => [key, file.digest]).sort(), steps]));
        const plan = Object.freeze({ planDigest, steps: Object.freeze(steps) });
        plans.set(plan, { roster, before, after, actual });
        return plan;
    } catch { return undefined; }
}

const receiptPin = value => {
    need(plain(value) && Reflect.ownKeys(value).length === 2 && hex(value.sha256, 64) && tag(value.generation));
    return Object.freeze({ sha256: value.sha256, generation: value.generation });
};

async function activateOrdinaryScoped({ plan, journal, artifacts, adapter, verify, retain, settleBusiness, verifyBusiness }) {
    const admitted = plans.get(plan), owner = cutoverOwner(retain);
    if (!admitted || owner?.nonStale !== true || used.has(plan) || process.env.C3_REBUILD_CHAIN_APPLY !== undefined ||
        adapter?.protocol !== 'ordinary-scoped-exact-v1' ||
        !['verifyScope', 'readProfile', 'readDirect', 'provePath', 'dispatch', 'verifyNative', 'close'].every(k => typeof adapter[k] === 'function') ||
        typeof verify !== 'function' || typeof settleBusiness !== 'function' || typeof verifyBusiness !== 'function') throw unknown();
    used.add(plan);
    const { roster, before, after, actual } = admitted;
    const owns = roster.map(({ id }) => nodeLockVerifier(id));
    const operationId = randomUUID();
    const identity = Object.freeze({ scope: operationId, operationId, fenceId: randomUUID(), planDigest: plan.planDigest });
    const manifest = Object.freeze({ ...identity, steps: plan.steps });
    let reservation, closeAttempted = false, promoted = false, scopeLost = false;
    const current = () => process.env.C3_REBUILD_CHAIN_APPLY === undefined && owns.every(check => check());
    const verifyLocal = async () => {
        need(current() && await (reservation ? reservation.verify() : verify()) !== false && current());
    };
    const check = async () => {
        try {
            need(!scopeLost);
            await verifyLocal();
            need(await adapter.verifyScope(identity) === true);
            await verifyLocal();
            need(!scopeLost);
        } catch (error) {
            scopeLost = true;
            throw error;
        }
    };
    const close = async () => {
        need(!closeAttempted);
        closeAttempted = true;
        need(await adapter.close() === true);
    };
    const latest = new Map();
    const observe = async (nodeId, profile) => receiptPin(await adapter.readProfile(nodeId, profile));
    const get = (nodeId, profile) => latest.get(slot(nodeId, profile));
    const artifactCtx = id => ({ plan: manifest, step: { id } });
    const seal = (id, side, raw) => {
        need(Buffer.isBuffer(raw) && raw.length > 0);
        const sealed = artifacts.seal(artifactCtx(id), side, raw);
        need(artifacts.read(artifactCtx(id), side, sealed).equals(raw));
        return sealed;
    };
    const open = (id, side, pin) => artifacts.read(artifactCtx(id), side, pin);
    const checkEstate = async (estate, tx) => {
        for (const { id } of roster) for (const profile of profiles) {
            const key = slot(id, profile), read = await observe(id, profile);
            need(read.sha256 === estate.get(key).digest && (!tx || equal(read, get(id, profile))));
            if (!tx) latest.set(key, read);
        }
    };
    const checkPins = async () => {
        for (const { id } of roster) for (const profile of profiles) {
            need(equal(await observe(id, profile), get(id, profile)));
        }
    };
    const checkDirect = async () => {
        for (const { id, direct } of roster) if (direct !== undefined) need(await adapter.readDirect(id) === direct);
    };
    let result;
    try {
        // Whole-cohort DIRECT check, including observational peers. Do not
        // infer DIRECT absence from a legacy feature flag or a failed read.
        await check();
        await checkDirect();
        await checkEstate(before);
        await check();
        promoted = true; // a lost promotion ACK is not ordinary handback
        reservation = await owner.promote(identity, roster.map(({ id }) => id));
        const { final, assertTail } = await reserveOrdinaryCutover(journal, manifest, async tx => {
            const record = event => tx.record(event);
            const barrier = async phase => {
                await check();
                await checkPins();
                const evidence = await adapter.provePath(phase, identity, Object.freeze(Object.fromEntries(latest)));
                const proof = seal(`proof-${phase}`, 'confirmed', evidence);
                await checkPins();
                await check();
                record({ type: 'barrier', phase, proof });
            };
            const step = async ({ step: planned, before, desired }, inverse) => {
                const { id, phase, nodeId } = planned;
                const direction = inverse ? 'rollback' : 'forward', key = slot(nodeId, 'main');
                await check();
                const expected = get(nodeId, 'main');
                need(equal(await observe(nodeId, 'main'), expected));
                const idFor = inverse ? `${id}-inverse` : id;
                const preimage = inverse ? open(id, 'desired', inverse.desired) : before;
                const candidate = inverse ? open(id, 'before', inverse.before) : desired;
                const [sourceSha, targetSha] = inverse ? [planned.afterSha256, planned.beforeSha256] :
                    [planned.beforeSha256, planned.afterSha256];
                need(sha(preimage) === expected.sha256 && expected.sha256 === sourceSha && sha(candidate) === targetSha);
                // Bind the exact incoming generation as well as bytes, incl.
                // the refusal and inverse preconditions, before any handoff.
                const generation = seal(idFor, 'confirmed', Buffer.from(JSON.stringify(expected)));
                const saved = record({ type: 'intent', direction, stepId: id,
                    before: seal(idFor, 'before', preimage), desired: seal(idFor, 'desired', candidate), generation });
                const ctx = Object.freeze({ identity, phase, nodeId, stepId: id, direction });
                let live = true, duplicate = false, attempt, native, receipt, returned;
                async function submit(effect) {
                    if (!live || attempt || typeof effect !== 'function') { duplicate = true; return; }
                    attempt = (async () => {
                        if (!inverse && id === 'step-1') {
                            await checkPins();
                            await checkDirect();
                        }
                        await check();
                        need(live && !duplicate);
                        tx.assertCurrent();
                        const opened = saved.pending;
                        const original = open(idFor, 'before', opened.before), target = open(idFor, 'desired', opened.desired);
                        need(sha(original) === sourceSha && sha(target) === targetSha);
                        native = await effect(Object.freeze({ before: original, desired: target,
                            expected: receiptPin(JSON.parse(open(idFor, 'confirmed', opened.generation))), journalHead: saved.head }));
                        return receipt = Object.freeze({});
                    })();
                    return attempt;
                }
                // Keep detached rejection handled and join the original work.
                const handoff = effect => { const pending = submit(effect); pending.catch(() => {}); return pending; };
                try { returned = await adapter.dispatch(ctx, handoff); }
                finally { live = false; if (attempt) await attempt.catch(() => {}); }
                need(!duplicate && receipt && returned === receipt);
                await check();
                const verdict = await adapter.verifyNative(ctx, native);
                need(!duplicate && plain(verdict) && ['applied', 'refused'].includes(verdict.outcome));
                const pin = receiptPin(verdict.pin);
                need(equal(await observe(nodeId, 'main'), pin) && Buffer.isBuffer(verdict.evidence) && verdict.evidence.length > 0);
                if (verdict.outcome === 'refused') need(!inverse && equal(pin, expected));
                else need(pin.sha256 === sha(candidate) && pin.generation !== expected.generation);
                const evidenceId = `${idFor}-result`;
                const proof = seal(evidenceId, 'confirmed', Buffer.concat([Buffer.from(JSON.stringify(pin) + '\n'), verdict.evidence]));
                await check();
                need(!duplicate);
                if (verdict.outcome === 'refused') {
                    record({ type: 'refused', proof });
                    return false;
                }
                record({ type: 'ack', confirmed: proof });
                latest.set(key, pin);
                return true;
            };
            let status = 'applied';
            for (const row of actual) {
                if (row.step.phase === 'cutover') await barrier('prepared');
                if (!await step(row)) {
                    const { confirmed } = tx.state();
                    for (const ack of confirmed.slice().reverse()) {
                        const original = actual.find(row => row.step.id === ack.step.id);
                        await step(original, ack);
                    }
                    status = confirmed.length ? 'rolled-back' : 'refused';
                    break;
                }
                if (row.step.phase === 'cutover') await barrier('cutover');
            }
            await check();
            await checkEstate(status === 'applied' ? after : before, tx);
            const terminalPhase = status === 'applied' ? 'final' : 'restored';
            const complete = Object.freeze(Object.fromEntries(latest));
            const evidence = await adapter.provePath(terminalPhase, identity, complete);
            await checkPins();
            need(Buffer.isBuffer(evidence) && evidence.length > 0);
            const proof = seal('terminal', 'confirmed', Buffer.concat([Buffer.from(JSON.stringify(complete) + '\n'), evidence]));
            await check();
            const final = record({ type: 'finish', status, proof });
            return { final, assertTail: tx.bindTail() };
        });
        need(final?.version === 4 && final.terminalProof);
        const pins = open('terminal', 'confirmed', final.terminalProof);
        const mainPins = Object.freeze(Object.fromEntries(Object.entries(JSON.parse(pins.subarray(0, pins.indexOf(10))))
            .filter(([key]) => key.endsWith(':main')).map(([key, value]) => [key.slice(0, 24), receiptPin(value).sha256])));
        const terminal = Object.freeze({ identity, status: final.status, head: final.head, mainPins });
        const exactTail = () => {
            assertTail();
            need(open('terminal', 'confirmed', final.terminalProof).equals(pins));
        };
        exactTail();
        await check();
        if (final.status === 'applied') need(await settleBusiness(terminal, check) === true);
        const business = async () => { need(await verifyBusiness(terminal) === true); };
        await reservation.settle(async () => {
            exactTail();
            // Settlement may advance DB bindings. Do not rebase native pins
            // or consult the pre-settlement DB verifier after it.
            await verifyLocal();
            need(!scopeLost);
            await checkPins();
            await verifyLocal();
            await business();
            await close();
            await business();
            exactTail();
            return true;
        }, async () => {
            exactTail();
            await business();
            exactTail();
            return true;
        });
        result = { status: final.status, retryAllowed: false };
    } catch {
        if (!promoted) {
            try {
                await close();
                await verifyLocal();
                return { status: 'not-dispatched', retryAllowed: false };
            } catch { /* Unacknowledged close/ownership is not clean handback. */ }
        }
        retain();
        throw unknown();
    } finally {
        if (!closeAttempted) {
            try { await close(); }
            catch { /* The primary unknown and retained fence still stand. */ }
        }
    }
    return result;
}

module.exports = { planOrdinaryScopedActivation, activateOrdinaryScoped };
