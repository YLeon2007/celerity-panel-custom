'use strict';

const { beginMainWrite, confirmMainWrite, MARK_UNCONFIRMED } = require('./mainDrift');

const { AsyncLocalStorage } = require('node:async_hooks');
const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { cutoverOwner, nodeLockVerifier } = require('./rebuildLocks');
const { reserveOrdinaryCutover } = require('./rebuildTransitCutoverJournal');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { activationNotDispatched, markScopeFailure, scopeFailureDetail, scopedUnknownCode } = require('./rebuildOrdinaryScopedRefusals');
const { cutoverFailureDetail } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { takeInitialReadRefusal } = require('./rebuildOrdinaryScopedAdapter');
const { projectInitialReadRefusal } = require('./rebuildOrdinaryScopedJournal');
const { validMainMetadata } = require('./rebuildOrdinaryLifecycle');
const { readNodesSerial } = require('./rebuildOrdinaryScopedReadBatch');

const sha = data => createHash('sha256').update(data).digest('hex');
const hex = (value, n) => typeof value === 'string' && value.length === n && /^[a-f0-9]+$/.test(value);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const plain = values => values && Object.getPrototypeOf(values) === Object.prototype;
const need = ok => { if (!ok) throw new Error('REBUILD_ORDINARY_SCOPED_UNPROVED'); };
const unknown = () => Object.assign(new Error(scopedUnknownCode), {
    code: scopedUnknownCode, remoteOutcomeUncertain: true, retryAllowed: false,
});
const plans = new WeakMap(), used = new WeakSet();
// The existing business adapter builds its own plan and forwards no telemetry
// fields. Join only this call, not its plan, artifacts, or durable identity.
const progressScope = new AsyncLocalStorage();
const withOrdinaryScopedProgress = (progress, displayName, run) =>
    progress?.advance ? progressScope.run({ progress, displayName }, run) : run();
const profiles = ['main', 'bridge'];
const slot = (id, profile) => `${id}:${profile}`;

function collect(rows, digests) {
    const map = new Map();
    for (const [i, { nodeId, profile, bytes }] of rows.entries()) {
        const raw = Buffer.from(bytes), digest = sha(raw);
        need(digest === digests[i]);
        map.set(slot(nodeId, profile), { raw, digest });
    }
    return map;
}

// The producer has verified the complete stock profiles and exact scoped
// deltas. A detached image roster or caller-supplied tags carry no authority.
function planOrdinaryScopedActivation(input) {
    try {
        const proof = getOrdinaryScopedStageProof(input);
        need(proof && process.env.C3_REBUILD_CHAIN_APPLY === undefined);
        const { nodes, portalId, prepareOrder, retireOrder, admissionSha256 } = input;
        const roster = nodes.slice().sort((a, b) => a.id.localeCompare(b.id));
        const [before, prepared, switched, after] = [input.before, input.prepared, input.switched, input.after]
            .map((rows, i) => collect(rows, proof.phaseDigests[i]));
        const opening = new Map(proof.openingPins.map(({ nodeId, profile, sha256, generation }) => {
            const key = slot(nodeId, profile);
            need(before.get(key).digest === sha256);
            return [key, Object.freeze({ sha256, generation })];
        }));
        const steps = [], actual = [];
        function phase(name, source, target, order) {
            const changed = new Set();
            for (const { id, role } of roster) {
                need(source.get(slot(id, 'bridge')).raw.equals(target.get(slot(id, 'bridge')).raw));
                if (source.get(slot(id, 'main')).digest === target.get(slot(id, 'main')).digest) continue;
                need(name === 'cutover' ? id === portalId : id === portalId || role === 'relay');
                changed.add(id);
            }
            need(changed.size === order.length && new Set(order).size === order.length && order.every(id => changed.has(id)));
            for (const nodeId of order) {
                const key = slot(nodeId, 'main'), a = source.get(key), b = target.get(key);
                const step = Object.freeze({ id: `step-${steps.length + 1}`, nodeId, phase: name,
                    beforeSha256: a.digest, afterSha256: b.digest });
                steps.push(step);
                actual.push({ step, before: a.raw, desired: b.raw });
            }
        }
        phase('prepare', before, prepared, prepareOrder);
        phase('cutover', prepared, switched, [portalId]);
        phase('retire', switched, after, retireOrder);
        need(steps.length <= 128);
        const planDigest = sha(JSON.stringify(['rebuild-ordinary-scoped-v2', admissionSha256, steps]));
        const plan = Object.freeze({ planDigest, steps: Object.freeze(steps) });
        plans.set(plan, { roster, before, after, opening, actual });
        return plan;
    } catch { return undefined; }
}

const receiptPin = value => {
    need(plain(value) && Reflect.ownKeys(value).length === 2 && hex(value.sha256, 64) && tag(value.generation));
    return Object.freeze({ sha256: value.sha256, generation: value.generation });
};

function preimagePin(value, expected) {
    const { metadata, ...pin } = value;
    need(equal(receiptPin(pin), expected) && validMainMetadata(metadata));
    return { ...expected, metadata: Object.freeze([...metadata]) };
}

async function activateOrdinaryScoped({ plan, journal, artifacts, adapter, verify, retain, settleBusiness, verifyBusiness,
    operationId = randomUUID(), readNodes = readNodesSerial }) {
    const admitted = plans.get(plan), owner = cutoverOwner(retain);
    if (!admitted || owner?.nonStale !== true || used.has(plan) || process.env.C3_REBUILD_CHAIN_APPLY !== undefined ||
        adapter?.protocol !== 'ordinary-scoped-exact-v1' ||
        !['verifyScope', 'readProfile', 'readMainPreimage', 'readDirect', 'provePath', 'dispatch', 'verifyNative', 'close'].every(k => typeof adapter[k] === 'function') ||
        typeof verify !== 'function' || typeof settleBusiness !== 'function' || typeof verifyBusiness !== 'function') throw unknown();
    used.add(plan);
    const { roster, before, after, opening, actual } = admitted;
    const lastForward = new Map(actual.map(({ step }) => [step.nodeId, step.id]));
    const { progress, displayName } = progressScope.getStore() ?? {};
    const order = progress && new Map(actual.map(({ step }, i) => [step.id, i + 1]));
    progress?.plan?.(['prepare', ...actual.flatMap(({ step }) => step.phase === 'cutover'
        ? ['traffic', 'publish', 'verify', 'traffic'] : ['publish', 'verify']), 'traffic', 'settle', 'finish']);
    const nodes = new Set(roster.map(({ id }) => id));
    const portalId = plan.steps.find(step => step.phase === 'cutover').nodeId;
    const owns = roster.map(({ id }) => nodeLockVerifier(id));

    const identity = Object.freeze({ scope: operationId, operationId, fenceId: randomUUID(), planDigest: plan.planDigest });
    const manifest = Object.freeze({ ...identity, steps: plan.steps });
    let reservation, closeAttempted = false, closed = false, promoted = false, scopeLost = false;
    let detail;
    let terminalStage, forwardDriftTicket, forwardMarkFailed, inverseMarkRefusal;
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
            if (!promoted) detail = scopeFailureDetail(error) ?? { code: 'SCOPE:AUTHORITY' };
            throw error;
        }
    };
    const close = async () => {
        need(!closeAttempted);
        closeAttempted = true;
        need(await adapter.close() === true);
        closed = true;
    };
    const latest = new Map();
    const mainConfirmations = new Map();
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
    const openingReadErrors = new WeakMap();
    const openingRead = async (diagnostic, verifyRead) => {
        try { return await verifyRead(); }
        catch (error) {
            if (promoted) throw error;
            const wrapped = new Error('REBUILD_ORDINARY_SCOPED_UNPROVED');
            openingReadErrors.set(wrapped, { error, diagnostic });
            throw wrapped;
        }
    };
    const checkEstate = async (estate, tx) => {
        const observations = await readNodes(nodes, async id => {
            const pins = [];
            for (const profile of profiles) {
                const key = slot(id, profile), diagnostic = { code: 'ESTATE', nodeId: id, profile, pinDiff: 'read' };
                await openingRead(diagnostic, async () => {
                    const read = await observe(id, profile);
                    const expected = tx ? get(id, profile) : opening.get(key);
                    const matches = read.sha256 === estate.get(key).digest && equal(read, expected);
                    if (!matches && !promoted) {
                        const digestMatches = read.sha256 === estate.get(key).digest && read.sha256 === expected.sha256;
                        const generationMatches = read.generation === expected.generation;
                        diagnostic.pinDiff = digestMatches ? 'generation' : generationMatches ? 'digest' : 'digest-and-generation';
                    }
                    need(matches);
                    pins.push([key, read]);
                });
            }
            return pins;
        });
        if (!tx) for (const pins of observations) for (const [key, read] of pins) latest.set(key, read);
    };
    const checkPins = async () => {
        await readNodes(nodes, async id => {
            for (const profile of profiles) need(equal(await observe(id, profile), get(id, profile)));
        });
    };
    const directPeers = new Map(roster.filter(({ direct }) => direct !== undefined).map(({ id, direct }) => [id, direct]));
    const checkDirect = async () => {
        await readNodes(directPeers.keys(), id => openingRead({ code: 'DIRECT', nodeId: id }, async () => {
            need(await adapter.readDirect(id) === directPeers.get(id));
        }));
    };
    let result;
    try {
        // Whole-cohort DIRECT check, including observational peers. Do not
        // infer DIRECT absence from a legacy feature flag or a failed read.
        await check();
        await checkDirect();
        await checkEstate(before);
        await check();
        if (journal.read(operationId) !== null) {
            detail = { code: 'OPERATION_ID' };
            need(false);
        }
        // The borrowed owner has proved the opening estate. Require the whole
        // actual MAIN writer group before promotion, not one mark per step.
        try { forwardDriftTicket = await beginMainWrite([...lastForward.keys()], { source: 'apply', operationId }); }
        catch (error) { forwardMarkFailed = true; throw error; }
        if (forwardDriftTicket) await verifyLocal();
        promoted = true; // a lost promotion ACK is not ordinary handback
        detail = undefined;
        reservation = await owner.promote(identity, roster.map(({ id }) => id));
        const { final, assertTail, undispatched } = await reserveOrdinaryCutover(journal, manifest, async tx => {
            const record = event => tx.record(event);
            let intentStarted = false, initialReadRefusal;
            const openingSsh = error => {
                const failure = scopeFailureDetail(error);
                if (!intentStarted && failure?.code === 'SCOPE:SSH' && nodes.has(failure.nodeId)) return failure;
            };
            const recordFailure = event => {
                try { record(event); }
                catch { /* A failed append leaves the promoted fence in place. */ }
            };
            const diagnose = async (kind, phase, run, planned, direction) => {
                try { return await run(); }
                catch (error) {
                    if (openingSsh(error)) throw error;
                    detail = cutoverFailureDetail(kind, phase, error, planned?.nodeId ?? portalId,
                        id => planned ? id === planned.nodeId : nodes.has(id));
                    const failure = { type: 'failure', detail, ...(planned && { stepId: planned.id, direction }) };
                    if (initialReadRefusal?.error === error && projectInitialReadRefusal(detail, planned)) {
                        initialReadRefusal.failure = failure;
                    } else recordFailure(failure);
                    if (planned && detail.action) {
                        try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.ordinary_scoped.step_failed',
                            operationId, stepId: planned.id, direction, ...detail })); }
                        catch { /* Logging cannot change the retained outcome. */ }
                    }
                    throw error;
                }
            };
            const barrier = phase => diagnose('BARRIER', phase, async () => {
                progress?.advance?.('traffic');
                await check();
                await checkPins();
                const evidence = await adapter.provePath(phase, identity, Object.freeze(Object.fromEntries(latest)));
                const proof = seal(`proof-${phase}`, 'confirmed', evidence);
                await checkPins();
                await check();
                record({ type: 'barrier', phase, proof });
            });
            const perform = async ({ step: planned, before, desired }, inverse) => {
                const { id, phase, nodeId } = planned;
                const direction = inverse ? 'rollback' : 'forward', key = slot(nodeId, 'main');
                await check();
                const expected = get(nodeId, 'main');
                const opening = preimagePin(await adapter.readMainPreimage(nodeId), expected);
                const idFor = inverse ? `${id}-inverse` : id;
                const preimage = inverse ? open(id, 'desired', inverse.desired) : before;
                const candidate = inverse ? open(id, 'before', inverse.before) : desired;
                const [sourceSha, targetSha] = inverse ? [planned.afterSha256, planned.beforeSha256] :
                    [planned.beforeSha256, planned.afterSha256];
                need(sha(preimage) === expected.sha256 && expected.sha256 === sourceSha && sha(candidate) === targetSha);
                // Seal metadata from the same descriptor as the incoming hash
                // and generation, before any step can stop the agent.
                const generation = seal(idFor, 'confirmed', Buffer.from(JSON.stringify(opening)));
                const intent = { type: 'intent', direction, stepId: id,
                    before: seal(idFor, 'before', preimage), desired: seal(idFor, 'desired', candidate), generation };
                intentStarted = true; // A failed append can still leave a durable intent.
                const saved = record(intent);
                const ctx = Object.freeze({ identity, phase, nodeId, stepId: id, direction });
                if (inverse) progress?.inverse?.(displayName?.(nodeId), order.get(id), actual.length);
                else progress?.advance?.('publish', displayName?.(nodeId), order.get(id), actual.length);
                let live = true, duplicate = false, attempt, native, receipt, returned, driftTicket;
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
                        const incoming = preimagePin(JSON.parse(open(idFor, 'confirmed', opened.generation)), expected);
                        if (inverse) {
                            try { driftTicket = await beginMainWrite([nodeId], { source: 'apply', operationId }); }
                            catch (error) { inverseMarkRefusal = error; throw error; }
                            if (driftTicket) {
                                await check();
                                need(live && !duplicate);
                                tx.assertCurrent();
                            }
                        }
                        native = await effect(Object.freeze({ before: original, desired: target,
                            expected, metadata: incoming.metadata,
                            expectedBridge: get(nodeId, 'bridge'), journalHead: saved.head }));
                        return receipt = Object.freeze({});
                    })();
                    return attempt;
                }
                // Keep detached rejection handled and join the original work.
                const handoff = effect => { const pending = submit(effect); pending.catch(() => {}); return pending; };
                if (!inverse && id === 'step-1') {
                    await checkPins();
                    await checkDirect();
                    await check();
                }
                try {
                    try { returned = await adapter.dispatch(ctx, handoff); }
                    finally { live = false; if (attempt) await attempt.catch(() => {}); }
                } catch (error) {
                    if (!inverse && id === 'step-1' && !scopeLost && !duplicate && attempt && !receipt &&
                        takeInitialReadRefusal(adapter, ctx, error, saved.head)) {
                        initialReadRefusal = { error, intentHead: saved.head };
                    }
                    throw error;
                }
                need(!duplicate && receipt && returned === receipt);
                if (!inverse) progress?.advance?.('verify', displayName?.(nodeId), order.get(id), actual.length);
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
                // Do not spend the group revision on an intermediate image.
                const ticket = inverse ? driftTicket : id === lastForward.get(nodeId) && forwardDriftTicket;
                if (ticket) mainConfirmations.set(nodeId, { ticket, candidate });
                return true;
            };
            const step = (row, inverse) => diagnose('STEP', row.step.phase, () => perform(row, inverse), row.step,
                inverse ? 'rollback' : 'forward');
            let status = 'applied';
            try {
                for (const row of actual) {
                    if (row.step.phase === 'cutover') await barrier('prepared');
                    if (!await step(row)) {
                        await checkPins();
                        await check();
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
            } catch (error) {
                const readFailure = initialReadRefusal?.error === error && initialReadRefusal?.failure;
                const undispatched = readFailure ? readFailure.detail : openingSsh(error);
                if (!undispatched) throw error;
                detail = undispatched;
                try {
                    await verifyLocal();
                    await close(); // All opened hold-only channels must acknowledge drain.
                    await verifyLocal();
                    const final = record(readFailure ? { type: 'initial-read-refused', stepId: readFailure.stepId,
                        intentHead: initialReadRefusal.intentHead, detail: undispatched } : { type: 'no-dispatch' });
                    return { final, assertTail: tx.bindTail(), undispatched };
                } catch (error) {
                    if (readFailure) recordFailure(readFailure);
                    throw error;
                }
            }
            const terminalPhase = status === 'applied' ? 'final' : 'restored';
            if (status === 'applied') progress?.advance?.('traffic');
            const final = await diagnose('BARRIER', terminalPhase, async () => {
                await check();
                await checkEstate(status === 'applied' ? after : before, tx);
                const complete = Object.freeze(Object.fromEntries(latest));
                const evidence = await adapter.provePath(terminalPhase, identity, complete);
                await checkPins();
                need(Buffer.isBuffer(evidence) && evidence.length > 0);
                const proof = seal('terminal', 'confirmed', Buffer.concat([Buffer.from(JSON.stringify(complete) + '\n'), evidence]));
                await check();
                return record({ type: 'finish', status, proof });
            });
            return { final, assertTail: tx.bindTail() };
        });
        if (undispatched) {
            await reservation.settleNoDispatch(journal, final.head, async () => current() && closed, assertTail);
            return activationNotDispatched(undispatched);
        }
        need(final?.version === 4 && final.terminalProof);
        const pins = open('terminal', 'confirmed', final.terminalProof);
        const mainPins = Object.freeze(Object.fromEntries(Object.entries(JSON.parse(pins.subarray(0, pins.indexOf(10))))
            .filter(([key]) => key.endsWith(':main')).map(([key, value]) => [key.slice(0, 24), receiptPin(value).sha256])));
        const terminal = Object.freeze({ identity, status: final.status, head: final.head, mainPins });
        const exactTail = () => {
            assertTail();
            need(open('terminal', 'confirmed', final.terminalProof).equals(pins));
        };
        terminalStage = 'post-finish-authority';
        exactTail();
        await check();
        terminalStage = 'settle-business';
        if (final.status === 'applied') {
            progress?.advance?.('settle');
            need(await settleBusiness(terminal, check) === true);
        }
        const business = async () => {
            terminalStage = 'verify-business';
            need(await verifyBusiness(terminal) === true);
            terminalStage = 'settle-reservation';
        };
        terminalStage = 'settle-reservation';
        await reservation.settle(async () => {
            exactTail();
            // Settlement may advance DB bindings. Do not rebase native pins
            // or consult the pre-settlement DB verifier after it.
            await verifyLocal();
            need(!scopeLost);
            await checkPins();
            await verifyLocal();
            await business();
            terminalStage = 'close';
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
        if (final.status === 'applied') progress?.advance?.('finish');
        result = { status: final.status, retryAllowed: false };
    } catch (error) {
        const readFailure = openingReadErrors.get(error);
        if (readFailure) {
            detail = readFailure.diagnostic;
            error = readFailure.error;
        }
        if (terminalStage) {
            try { require('../utils/logger').warn(JSON.stringify({
                event: 'rebuild.ordinary_scoped.post_finish_refused', operationId, phase: terminalStage,
            })); } catch { /* Preserve the original retained outcome. */ }
        }
        if (!promoted) {
            try {
                await close();
                await verifyLocal();
                if (forwardMarkFailed) return { status: 'not-dispatched', retryAllowed: false,
                    failure: { phase: null, reason: MARK_UNCONFIRMED } };
                const refusal = scopeFailureDetail(error);
                return activationNotDispatched(refusal?.code === 'SCOPE:SSH' ? refusal : detail);
            } catch { /* Unacknowledged close/ownership is not clean handback. */ }
        }
        retain();
        if (inverseMarkRefusal) throw Object.assign(inverseMarkRefusal, { remoteOutcomeUncertain: true, retryAllowed: false });
        throw markScopeFailure(unknown(), detail);
    } finally {
        if (!closeAttempted) {
            try { await close(); }
            catch { /* The primary unknown and retained fence still stand. */ }
        }
    }
    // MAIN confirmations are diagnostic. Do not spend the held-wire budget
    // waiting for Mongo; only the last acknowledged image per node is useful.
    // The ticket CAS still prevents a late confirmation replacing a new mark.
    await Promise.all([...mainConfirmations].map(([nodeId, { ticket, candidate }]) =>
        confirmMainWrite(ticket, nodeId, candidate, 'readback')));
    return result;
}

module.exports = { planOrdinaryScopedActivation, activateOrdinaryScoped, withOrdinaryScopedProgress };
