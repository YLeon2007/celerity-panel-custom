'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal, TextDecoder } = require('node:util');
const { readRecoverableCutover } = require('./rebuildTransitCutoverJournal');
const { scopedHistory, matchesImage } = require('./rebuildOrdinaryScopedRecoveryHistory');
const { readMainOpening } = require('./rebuildTransitMainApply');
const { recoveryRefusal, recoveryReason, recoveryFailure, recoveryPhase, recoveryUnknown } = require('./rebuildMainRecoveryDiagnostics');

const collectionName = 'c3_rebuild_main_recovery';
const lockName = 'c3_rebuild_locks';
const read = { readPreference: 'primary', readConcern: { level: 'majority' }, collation: { locale: 'simple' }, timeoutMS: 5000 };
const write = { writeConcern: { w: 'majority' }, timeoutMS: 5000 };
const identities = ['scope', 'operationId', 'fenceId', 'planDigest'];
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/;
const sha = /^[a-f0-9]{64}(?![\s\S])/;
const node = /^[a-f0-9]{24}(?![\s\S])/;
const MAX_MAIN = 8 * 1024 * 1024;
const valid = (re, value) => typeof value === 'string' && re.test(value);
const plain = value => value && Object.getPrototypeOf(value) === Object.prototype;
const own = (value, keys) => plain(value) && Reflect.ownKeys(value).length === keys.length &&
    keys.every(key => Object.hasOwn(Object.getOwnPropertyDescriptor(value, key) ?? {}, 'value'));
const json = data => JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data));
const encode = value => Buffer.from(JSON.stringify(value));
const digest = data => createHash('sha256').update(data).digest('hex');
function need(condition, reason = 'evidence-missing') {
    if (!condition) throw recoveryRefusal(reason);
}
const sameImage = (left, right) => left.bytes.equals(right.bytes) && equal(left.metadata, right.metadata);
const imagePin = image => ({ sha256: digest(image.bytes), metadata: image.metadata });
const publicProfiles = nodes => nodes.map(nodeId => ({ nodeId, label: 'main' }));
const mismatch = nodeId => { throw recoveryRefusal('mismatch', publicProfiles([nodeId])); };

function rawMain(data) {
    need(Buffer.isBuffer(data) && data.length > 0 && data.length <= MAX_MAIN);
    const config = json(data);
    need(plain(config) && Array.isArray(config.inbounds));
    return data;
}

function mainImage(value, withRuntime) {
    need(own(value, ['data', 'metadata', 'generation', ...(withRuntime ? ['xray'] : [])]));
    const { data, metadata, generation } = value;
    const scalar = /^(0|[1-9][0-9]{0,24})(?![\s\S])/;
    need(Array.isArray(metadata) && metadata.length === 3 && metadata.every(n => Number.isSafeInteger(n) && n >= 0) &&
        Array.isArray(generation) && generation.length === 3 && generation.every(n => valid(scalar, n)) &&
        typeof data === 'string' && data.length <= 4 * Math.ceil(MAX_MAIN / 3));
    const bytes = withRuntime ? readMainOpening(encode(value)).bytes : Buffer.from(data, 'base64');
    need(bytes.toString('base64') === data);
    return { bytes: rawMain(bytes), metadata: Object.freeze([...metadata]), generation: Object.freeze([...generation]) };
}

function readState(journal, identity, durable = false) {
    const state = readRecoverableCutover(journal, identity, durable);
    need(state.version === 4 || state.status !== 'applied');
    return state;
}

function appliedEvidence(state, artifacts, roster) {
    need(state.version === 4 && state.status === 'applied' && !state.pending && !state.refusal &&
        state.restored.length === 0 && state.confirmed.length === state.plan.steps.length, 'history:applied');
    const stepNodes = Object.fromEntries(state.plan.steps.map(step => [step.id, step.nodeId]));
    const { chains } = scopedHistory(state, artifacts, stepNodes, roster);
    const raw = artifacts.read({ plan: state.plan, step: { id: 'terminal' } }, 'confirmed', state.terminalProof);
    const newline = raw.indexOf(10);
    need(newline > 0 && newline < raw.length - 1, 'history:applied');
    const pins = json(raw.subarray(0, newline)), proof = json(raw.subarray(newline + 1));
    const pinPattern = /^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/;
    need(own(pins, roster.flatMap(id => [`${id}:main`, `${id}:bridge`])) &&
        Object.values(pins).every(pin => own(pin, ['sha256', 'generation']) && valid(sha, pin.sha256) &&
            valid(pinPattern, pin.generation)) && proof.evidenceKind === 'serving-router-observations' &&
        proof.phase === 'final' && valid(sha, proof.binding) && Array.isArray(proof.hosts) &&
        proof.hosts.length === roster.length && proof.hosts.every(row => Array.isArray(row) && row.length === 2 &&
            valid(node, row[0]) && valid(sha, row[1])) && equal(proof.hosts.map(row => row[0]).sort(), roster), 'history:applied');
    for (const [id, chain] of chains) {
        const last = chain.images.at(-1);
        need(last.generation === pins[`${id}:main`].generation &&
            digest(last.bytes) === pins[`${id}:main`].sha256, 'history:applied');
    }
    return { pins, chains };
}

const forwardEntries = ({ confirmed, pending }) => [...confirmed, ...(pending?.direction === 'forward' ? [pending] : [])];

// Each node's authenticated images form a chain. ACKs cap the chain at the
// last proven inverse, even if an older and a newer boundary have equal bytes.
function history(state, artifacts, stepNodes, roster) {
    const { plan, pending, restored } = state;
    need(own(stepNodes, plan.steps.map(step => step.id)) && plan.steps.every(step => roster.includes(stepNodes[step.id])));
    const authenticate = (entry, side, pin) => artifacts.read({ plan, step: entry.step }, side, pin);
    const snapshot = (entry, side, pin, runtime) => mainImage(json(authenticate(entry, side, pin)), runtime);
    const publication = (entry, direction) => {
        const before = snapshot(entry, `publication-${direction}-before`, entry.publication.before, false);
        const bytes = rawMain(authenticate(entry, `publication-${direction}-desired`, entry.publication.desired));
        return { before, after: { bytes, metadata: before.metadata } };
    };
    const steps = [], chains = new Map(), byId = new Map();
    const entries = forwardEntries(state);
    need(entries.length > 0);
    for (const entry of entries) {
        const { id } = entry.step, nodeId = stepNodes[id];
        const opening = snapshot(entry, 'before', entry.artifacts.before, true);
        rawMain(authenticate(entry, 'desired', entry.artifacts.desired));
        const pair = entry.publication ? publication(entry, 'forward') : { before: opening };
        need(equal(pair.before.metadata, opening.metadata));
        if (entry.artifacts.confirmed) {
            need(pair.after && sameImage(pair.after, snapshot(entry, 'confirmed', entry.artifacts.confirmed, true)));
        }
        const chain = chains.get(nodeId) ?? { images: [pair.before], cap: 0 };
        need(sameImage(chain.images.at(-1), pair.before));
        chains.set(nodeId, chain);
        const index = chain.images.length;
        const row = { stepId: id, nodeId, index, ...pair, pendingForward: entry === pending };
        byId.set(id, row);
        if (pair.after) {
            need(!sameImage(pair.before, pair.after));
            chain.images.push(pair.after);
            chain.cap = index;
            steps.push(row);
        }
    }
    for (const entry of [...restored, ...(pending?.direction === 'rollback' ? [pending] : [])]) {
        const original = byId.get(entry.step.id);
        need(original?.after);
        if (entry.publication) {
            const inverse = publication(entry, 'rollback');
            need(sameImage(original.after, inverse.before) && sameImage(original.before, inverse.after));
        }
        if (entry.confirmed) {
            need(entry.publication && sameImage(original.before, snapshot(entry, 'confirmed', entry.confirmed, true)));
            chains.get(original.nodeId).cap = original.index - 1;
        }
    }
    if (state.terminalProof) {
        const terminal = { step: { id: 'terminal-rollback' } };
        need(state.status === 'rolled-back' && authenticate(terminal, 'confirmed', state.terminalProof).length > 0);
    }
    return { steps: steps.reverse(), chains };
}

function checkedObservation(value, nodeId) {
    need(plain(value), `observe:${nodeId}:shape`);
    need(['ready', 'stopped'].includes(value.agent), `observe:${nodeId}:agent`);
    need(value.loaded === true, `observe:${nodeId}:loaded`);
    need(value.nodeId === undefined || value.nodeId === nodeId, `observe:${nodeId}:node`);
    try {
        const snapshot = structuredClone(value.snapshot);
        return { ...mainImage(snapshot, true), snapshot, agent: value.agent, canStart: value.canStart === true };
    } catch { throw recoveryRefusal(`observe:${nodeId}:snapshot`); }
}

function action(kind, stepId, nodeId, expected, target, preimageGeneration) {
    const keep = image => Object.freeze({ bytes: Buffer.from(image.bytes), metadata: image.metadata });
    return Object.freeze({ kind, stepId, nodeId, expected: keep(expected), target: keep(target),
        ...(preimageGeneration && { preimageGeneration }) });
}

/**
 * db is the Mongoose connection. journal and artifacts are the stock stores for
 * the same directory and key used by the retained owner. prepare is private and
 * must authenticate the legacy plan association and the unchanged business
 * publication under that owner's fence. Prepare joins any resources it acquires
 * before throwing. It returns { stepNodes, observe, open, close }. The node map
 * covers every plan step. observe(nodeId) is independently
 * joined, with {snapshot, agent: 'ready'|'stopped', loaded: true, canStart?}.
 * snapshot is stock MAIN {data: canonical base64, metadata, generation, xray};
 * loaded proves Xray uses those exact bytes. Ready includes agent reconciliation.
 * canStart also proves an idle, safely startable agent with a supported native
 * start-only path. A bridge unable to prove any part withholds that result.
 *
 * open(steps, verify) is read-only and obtains the needed native exclusions as
 * a group. It returns {apply(step, currentSnapshot, currentAgent)}. The steps are ordered and each
 * specifies {kind: 'restore'|'start', stepId, nodeId, expected, target}, with
 * expected/target {bytes: Buffer, metadata}. For each effect the bridge must
 * enforce verify and exact host identity, runtime (including the observation's
 * agent state) and file CAS, preserve target bytes and metadata, and join its
 * native actions before returning true. An uncertain result throws or refuses.
 * close() joins and disposes even a partially opened bridge, returning true.
 */
function createMainCutoverResolution({ db, locks, journal, artifacts, prepare, prepareApplied, warn }) {
    const get = id => db.db.collection(collectionName).findOne({ _id: id }, read);
    async function persist(row, reason) {
        try { await db.db.collection(collectionName).insertOne(row, write); }
        catch { /* A majority read decides a lost receipt acknowledgment. */ }
        need(equal(await recoveryPhase(reason, () => get(row._id)), row), reason);
    }

    async function terminalResult(id, row) {
        need(own(row, ['_id', 'version', 'kind', 'identity', 'head', 'status', 'nodes', 'finishedAt']) &&
            row._id === id && row.kind === 'terminal' && row.version === 1 && ['rolled-back', 'not-dispatched', 'applied'].includes(row.status) &&
            own(row.identity, identities) && row.identity.scope === id && row.identity.operationId === id &&
            valid(uuid, row.identity.fenceId) && valid(sha, row.identity.planDigest) && valid(sha, row.head) &&
            row.finishedAt instanceof Date && Number.isFinite(+row.finishedAt) &&
            Array.isArray(row.nodes) && row.nodes.length > 0 && row.nodes.length <= 128 &&
            row.nodes.every((value, index) => valid(node, value) && (!index || row.nodes[index - 1] < value)));
        const state = readState(journal, row.identity, true);
        need((row.status === 'applied') === (state.status === 'applied'));
        need(state.head === row.head && (row.status !== 'not-dispatched' || state.version === 4 && !state.restored.length));
        if (row.status === 'applied') await recoveryPhase('history:applied', () => appliedEvidence(state, artifacts, row.nodes));
        const lock = await db.collection(lockName).findOne({ _id: 'apply' }, read);
        need(lock === null || (plain(lock) && lock._id === 'apply' &&
            lock.cutover?.operationId !== id && lock.cutover?.scope !== id), 'release-unconfirmed');
        return { operationId: id, status: row.status === 'applied' ? 'succeeded' : row.status,
            applyOutcome: row.status, profiles: publicProfiles(row.nodes) };
    }

    async function recoverApplied(id, { identity, roster, commitApplied, proveBusiness, businessPublished }, state, verify, report) {
        const evidence = await recoveryPhase('history:applied', () => appliedEvidence(state, artifacts, roster));
        need(typeof prepareApplied === 'function' && typeof commitApplied === 'function', 'prepare:applied');
        const bridge = await recoveryPhase('prepare:applied', () => prepareApplied({
            identity, roster, state, verify, evidence, proveBusiness, businessPublished,
        }));
        let failed = true;
        const samples = new Map();
        try {
            need(['observe', 'close', 'settle'].every(key => typeof bridge?.[key] === 'function'), 'prepare:bridge-contract');
            for (const [index, nodeId] of roster.entries()) {
                report('resolve-observe', index + 1, roster.length);
                await verify();
                const result = await recoveryPhase(`observe:${nodeId}:reply`, () => bridge.observe(nodeId));
                const last = evidence.chains.get(nodeId)?.images.at(-1);
                if (!Buffer.isBuffer(result?.mainBytes) || digest(result.mainBytes) !== evidence.pins[`${nodeId}:main`].sha256 ||
                    !equal(result.main, evidence.pins[`${nodeId}:main`]) || !equal(result.bridge, evidence.pins[`${nodeId}:bridge`]) ||
                    (last && !last.bytes.equals(result.mainBytes))) mismatch(nodeId);
                samples.set(nodeId, result);
                await verify();
            }
            if (bridge.confirm) await recoveryPhase('prepare:applied', () => bridge.confirm(samples));
            failed = false;
        } finally {
            try { need(await recoveryPhase('bridge:close', () => bridge?.close()) === true, 'bridge:close'); }
            catch (error) { if (!failed) throw error; }
        }
        const terminal = { _id: id, version: 1, kind: 'terminal', identity, head: state.head,
            status: 'applied', nodes: roster, finishedAt: new Date() };
        let attempted = false;
        let settleFailure;
        try {
            await recoveryPhase('business:settle', () => bridge.settle({ terminal, complete: update => {
                need(!attempted && typeof update === 'function', 'business:settle');
                attempted = true;
                return commitApplied(async session => {
                    need(await update(session) === true, 'business:settle');
                    const claim = await db.db.collection(collectionName).insertOne(terminal, { session, timeoutMS: 5000 });
                    need(claim?.acknowledged === true, 'receipt:terminal');
                });
            } }));
        } catch (error) {
            if (!attempted) throw error;
            settleFailure = error;
        }
        need(attempted, 'receipt:terminal');
        // The terminal and the exact owner deletion share the transaction.
        // Read back that exact terminal to decide a lost commit acknowledgement.
        const row = await recoveryPhase('receipt:terminal', () => get(id));
        if (!equal(row, terminal) && settleFailure) throw settleFailure;
        need(equal(row, terminal), 'receipt:terminal');
        return terminalResult(id, row);
    }

    async function recover(id, owner, report) {
        const { identity, roster, verify: verifyOwner, release } = owner;
        const prior = await recoveryPhase('receipt:read', () => get(id));
        if (prior !== null) return terminalResult(id, prior);
        need(identity.scope === id && identity.operationId === id);
        const state = await recoveryPhase('history:read', () => readState(journal, identity, true));
        const verify = () => recoveryPhase('owner-head', async () => {
            need(await verifyOwner() === true && readRecoverableCutover(journal, identity).head === state.head, 'owner-head');
            return true;
        });
        await verify();
        if (state.status === 'applied') return recoverApplied(id, owner, state, verify, report);
        let bridgeLive = true, bridge, nodes, failed = false;
        let restored = state.restored.length > 0;
        const verifyBridge = async () => {
            need(bridgeLive && await verify() && bridgeLive, 'bridge-liveness');
            return true;
        };
        try {
            bridge = await recoveryPhase('prepare:callback', () => prepare({ identity, roster, verify: verifyBridge, state: structuredClone(state) }));
            need(['observe', 'open', 'close'].every(method => typeof bridge?.[method] === 'function'), 'prepare:bridge-contract');
            const scoped = state.version === 4;
            const { chains, steps, pendingPins, legacyPending } = await recoveryPhase('history:chain', () =>
                (scoped ? scopedHistory : history)(state, artifacts, bridge.stepNodes, roster));
            nodes = [...chains.keys()].sort();
            const images = new Map(), positions = new Map(), work = [], reconciled = [];
            const observe = async nodeId => {
                await verify();
                const reply = await recoveryPhase(`observe:${nodeId}:reply`, () => bridge.observe(nodeId));
                const image = checkedObservation(reply, nodeId);
                await verify();
                return image;
            };
            // All touched nodes must be classified before any host window opens.
            for (const [index, nodeId] of nodes.entries()) {
                report('resolve-observe', index + 1, nodes.length);
                images.set(nodeId, await observe(nodeId));
            }
            const receipt = (kind, work) => ({ _id: `${id}:${kind}:${work.kind}:${work.stepId}`, version: 1, kind, operationId: id,
                head: state.head, nodeId: work.nodeId, action: work.kind, stepId: work.stepId,
                expected: imagePin(work.expected), target: imagePin(work.target) });
            const progress = async step => {
                const intent = receipt('intent', step), done = receipt('done', step);
                const reason = `receipt:${step.nodeId}:progress`;
                const [opened, closed] = await recoveryPhase(reason, async () => [await get(intent._id), await get(done._id)]);
                need((opened === null || equal(opened, intent)) && (closed === null || (opened !== null && equal(closed, done))), reason);
                return { opened, closed, done };
            };
            const pending = new Map();
            const inverse = row => action('restore', row.stepId, row.nodeId, row.after, row.before,
                row.preimageGeneration ?? (row.pendingForward ? row.before.generation : undefined));
            if (legacyPending) {
                const { nodeId, stepId, before, after, pin, bind } = legacyPending;
                const reason = `pending:${nodeId}:history`;
                const saved = await recoveryPhase(reason, () => get(`${id}:intent:restore:${stepId}`));
                let metadata;
                if (saved !== null) {
                    // This exact receipt is published only after historical
                    // proof and native preflight. Resume after the DIRECT
                    // manifest has already advanced, without reading live mode.
                    metadata = saved.target?.metadata;
                    need(Array.isArray(metadata) && metadata.length === 3 &&
                        equal(saved, receipt('intent', action('restore', stepId, nodeId,
                            { bytes: after, metadata }, { bytes: before, metadata }))), reason);
                } else if (images.get(nodeId).bytes.equals(after) && bridge.readHistoricalMain) {
                    await verify();
                    metadata = await recoveryPhase(reason, () => bridge.readHistoricalMain(nodeId, pin));
                    await verify();
                }
                if (metadata !== undefined) steps.unshift(bind(metadata));
            }
            for (const row of steps) {
                const result = await progress(inverse(row));
                if (result.closed) {
                    restored = true;
                    const chain = chains.get(row.nodeId);
                    chain.cap = Math.min(chain.cap, row.index - 1);
                } else if (result.opened) {
                    need(!pending.has(row.nodeId), `pending:${row.nodeId}:duplicate`);
                    pending.set(row.nodeId, { index: row.index, done: result.done });
                }
            }
            for (const [nodeId, chain] of chains) {
                const image = images.get(nodeId);
                const started = pending.get(nodeId);
                const pin = pendingPins?.get(nodeId);
                // A later, unacknowledged forward candidate cannot shadow an
                // earlier inverse whose intent is already durable.
                const cap = started && pin?.forwardIndex ? Math.min(chain.cap, started.index) : chain.cap;
                const position = chain.images.findLastIndex((candidate, index) => index <= cap && matchesImage(image, candidate));
                if (position < 0) mismatch(nodeId);
                if (scoped) {
                    const original = !started && chain.cap === chain.images.length - 1;
                    const liveGeneration = image.generation.join(':');
                    if (image.agent !== 'ready') mismatch(nodeId);
                    if (original && pin) {
                        if (position === pin.forwardIndex) {
                            if (equal(image.generation.slice(0, 2), pin.generation.split(':').slice(0, 2))) mismatch(nodeId);
                        } else if (!image.bytes.equals(pin.bytes) || liveGeneration !== pin.generation) mismatch(nodeId);
                    } else if (original && position > 0 && chain.images[position].generation !== liveGeneration) mismatch(nodeId);
                }
                if (started) {
                    need(position === started.index - 1 && image.agent === 'ready', `pending:${nodeId}:state`);
                    restored = true;
                    reconciled.push(started.done);
                }
                positions.set(nodeId, position);
            }
            for (const row of steps) {
                if (row.index <= positions.get(row.nodeId)) work.push(inverse(row));
            }
            for (const [nodeId, chain] of chains) {
                if (scoped) continue;
                const image = images.get(nodeId);
                const start = action('start', `initial-${nodeId}`, nodeId, chain.images[0], chain.images[0]);
                const old = await progress(start);
                if (positions.get(nodeId) !== 0) {
                    need(!old.opened, `start:${nodeId}:intent-position`);
                    continue;
                }
                if (image.agent === 'ready') {
                    if (old.opened && !old.closed) reconciled.push(old.done);
                    continue;
                }
                need(!old.opened && image.canStart && state.status !== 'rolled-back', `start:${nodeId}:unsafe`);
                work.push(start);
            }
            need(state.status !== 'rolled-back' || work.length === 0);
            for (const row of reconciled) { await verify(); await persist(row, `receipt:${row.nodeId}:reconcile`); }
            if (work.length) {
                restored = true;
                await verify();
                const opened = await recoveryPhase('bridge:open', () => bridge.open(Object.freeze(work), verifyBridge));
                need(typeof opened?.apply === 'function', 'bridge:apply-contract');
                // Join all native holds before handing off the first mutation.
                for (const nodeId of nodes) {
                    const fresh = await observe(nodeId);
                    const previous = images.get(nodeId);
                    need(equal(fresh.snapshot, previous.snapshot) && fresh.agent === previous.agent &&
                        fresh.canStart === previous.canStart, `observe:${nodeId}:drift`);
                }
                for (const [index, step] of work.entries()) {
                    report('resolve-rollback', index + 1, work.length);
                    const previous = images.get(step.nodeId);
                    const current = await observe(step.nodeId);
                    need(equal(current.snapshot, previous.snapshot) && current.agent === previous.agent &&
                        sameImage(current, step.expected) && (step.kind !== 'start' ||
                            (current.agent === 'stopped' && current.canStart)), `bridge:${step.nodeId}:before-apply`);
                    await verify();
                    await persist(receipt('intent', step), `receipt:${step.nodeId}:intent`);
                    await verify();
                    const applyReason = `bridge:${step.nodeId}:apply`;
                    need(await recoveryPhase(applyReason, () => opened.apply(step, current.snapshot, current.agent)) === true, applyReason);
                    const after = await observe(step.nodeId);
                    need(after.agent === 'ready' && sameImage(after, step.target), `bridge:${step.nodeId}:after-apply`);
                    await persist(receipt('done', step), `receipt:${step.nodeId}:done`);
                    images.set(step.nodeId, after);
                }
            }
            for (const [index, nodeId] of nodes.entries()) {
                report('resolve-final', index + 1, nodes.length);
                const chain = chains.get(nodeId);
                const final = await observe(nodeId);
                need(final.agent === 'ready' && matchesImage(final, chain.images[0]), `final:${nodeId}:image`);
                const reason = `final:${nodeId}:authority`;
                if (bridge.verifyFinal) need(await recoveryPhase(reason, () => bridge.verifyFinal(nodeId, final.snapshot)) === true, reason);
            }
        } catch (error) {
            failed = true;
            throw error;
        } finally {
            try {
                if (typeof bridge?.close === 'function') {
                    need(await recoveryPhase('bridge:close', () => bridge.close()) === true, 'bridge:close');
                }
            } catch (error) {
                if (!failed) throw error;
            } finally { bridgeLive = false; }
        }
        const notDispatched = state.version === 4 && !restored && state.confirmed.length === 0;
        const terminal = { _id: id, version: 1, kind: 'terminal', identity, head: state.head,
            status: notDispatched ? 'not-dispatched' : 'rolled-back', nodes, finishedAt: new Date() };
        // The append-only receipt consumes release authorization. A subsequent
        // request only reads it and the retained row after an ambiguous delete.
        let releaseProofFailure;
        const authorizeRelease = async () => {
            try {
                await verify();
                await persist(terminal, 'receipt:terminal');
                return await verify();
            } catch (error) {
                releaseProofFailure = error;
                throw error;
            }
        };
        try {
            need(await release(authorizeRelease) === true, 'release-unconfirmed');
        } catch (error) {
            throw releaseProofFailure ?? recoveryFailure(error, 'release:dispatch');
        }
        return terminalResult(id, terminal);
    }

    return Object.freeze({ async getTerminal(id) {
        const row = valid(uuid, id) && await get(id);
        try { if (row) return await terminalResult(id, row); }
        catch { /* An unreleased owner remains unknown. */ }
        return { operationId: id, status: 'unknown', applyOutcome: 'unknown' };
    }, async resolve(id, onProgress) {
        const report = (...phase) => {
            try { onProgress?.(...phase); } catch { /* Progress is advisory. */ }
        };
        const unknown = (reason, profiles) => recoveryUnknown(valid(uuid, id) ? id : null, reason, profiles, warn);
        if (!valid(uuid, id)) return unknown('evidence-missing');
        try {
            const prior = await recoveryPhase('receipt:read', () => get(id));
            if (prior !== null) return await recoveryPhase('receipt:terminal-read', () => terminalResult(id, prior));
            return await locks.withMainCutoverRecovery(db, id, owner => recover(id, owner, report));
        } catch (error) {
            // Release and receipt writes can lose their ACK. Read back the exact
            // terminal and old owner, including when a concurrent Resolve won.
            try {
                const row = await get(id);
                if (row !== null) return await terminalResult(id, row);
            } catch (failure) { return unknown(recoveryReason(failure) ?? 'receipt:recheck'); }
            if (error?.code === 'REBUILD_BUSY') return unknown('busy');
            if (error?.code === 'REBUILD_LOCK_LOST') return unknown('owner-acquire');
            if (error?.code === 'REBUILD_MAIN_CUTOVER_NOT_RETAINED' || error?.code === 'REBUILD_MAIN_PROOF_UNCONFIRMED' ||
                error?.code === 'REBUILD_CUTOVER_ARTIFACT_UNPROVED' || error?.code === 'REBUILD_CUTOVER_JOURNAL_UNCERTAIN' ||
                error?.code === 'REBUILD_MAIN_PLAN_UNPROVED') return unknown('evidence-missing');
            const refusal = recoveryFailure(error, 'resolve:unexpected');
            return unknown(recoveryReason(refusal), refusal.profiles);
        }
    } });
}

module.exports = { createMainCutoverResolution, collectionName, forwardEntries };
