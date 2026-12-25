'use strict';
const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { beginMainWrite, confirmMainWrite, readMainForDrift } = require('./mainDrift');

const MAX_MAIN = 8 * 1024 * 1024;
const MAX_FRAME = 8 * Math.ceil(MAX_MAIN / 3) + 1024;
const LIFETIME = 30 * 60 * 1000;
const DRAIN_TIMEOUT = 5000;
const AUTHORITY = 'REBUILD_MAIN_ROLLBACK_AUTHORITY';
const PHASE = 'REBUILD_MAIN_ROLLBACK_PHASE';
const UNKNOWN = 'REBUILD_MAIN_ROLLBACK_UNCONFIRMED';
const DRAIN = 'SSH_HELD_DRAIN_UNCONFIRMED';
const STEP = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}(?![\s\S])/;
const DECIMAL = /^(0|[1-9][0-9]{0,24})(?![\s\S])/;
const INVOCATION = /^(?!0{32})[a-f0-9]{32}(?![\s\S])/;
const own = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const sha = input => createHash('sha256').update(input).digest('hex');
const match = (pattern, value) => typeof value === 'string' && pattern.test(value);
const unitGeneration = value => Array.isArray(value) && value.length === 2 && Number.isSafeInteger(value[0]) &&
    value[0] > 0 && match(INVOCATION, value[1]);
const error = (code, action) => Object.assign(new Error(code), { code, retryAllowed: false, ...(action && { action }) });
function requireFact(condition, code = UNKNOWN) {
    if (!condition) throw error(code);
}

const imageKeys = ['data', 'metadata', 'generation'];
function readImage(value, withRuntime = false) {
    requireFact(own(value, withRuntime ? [...imageKeys, 'xray'] : imageKeys));
    const { data, metadata, generation, xray } = value;
    requireFact(typeof data === 'string' && Array.isArray(metadata) && metadata.length === 3 &&
        [...metadata].every(n => Number.isSafeInteger(n) && n >= 0) && Array.isArray(generation) &&
        generation.length === 3 && [...generation].every(n => match(DECIMAL, n)));
    if (withRuntime) requireFact(unitGeneration(xray));
    // Stock publication hashes JSON in this key order. Individual phases
    // compare data with exact canonical base64 from the pinned raw buffers.
    return Object.freeze({ data, metadata: Object.freeze([...metadata]), generation: Object.freeze([...generation]),
        ...(withRuntime && { xray: Object.freeze([...xray]) }) });
}

const imageOf = ({ data, metadata, generation }) => ({ data, metadata, generation });
const isImageBytes = bytes => Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_MAIN;

function bindSteps(steps) {
    requireFact(Array.isArray(steps) && steps.length > 0 && steps.length <= 128, AUTHORITY);
    const ids = new Set();
    const bound = [];
    for (const row of steps) {
        const fields = ['stepId', 'before', 'current'];
        requireFact((own(row, fields) || own(row, [...fields, 'startOnly']) ||
            own(row, [...fields, 'preimageGeneration'])) && match(STEP, row.stepId) && !ids.has(row.stepId) &&
            isImageBytes(row.before) && isImageBytes(row.current), AUTHORITY);
        const { startOnly, preimageGeneration } = row;
        requireFact(!Object.hasOwn(row, 'startOnly') || (startOnly === true && row.before.equals(row.current)), AUTHORITY);
        requireFact(!Object.hasOwn(row, 'preimageGeneration') || (bound.length === 0 && Array.isArray(preimageGeneration) &&
            preimageGeneration.length === 3 && [...preimageGeneration].every(n => match(DECIMAL, n))), AUTHORITY);
        const previous = bound.at(-1);
        requireFact(!previous || previous.target.equals(row.current), AUTHORITY);
        const target = Buffer.from(row.before);
        const current = previous?.target ?? Buffer.from(row.current);
        ids.add(row.stepId);
        bound.push({ stepId: row.stepId, current, target, currentSha256: previous?.targetSha256 ?? sha(current),
            targetSha256: sha(target), ...(startOnly && { startOnly }), ...(preimageGeneration && { preimageGeneration }) });
    }
    return bound;
}

// The caller supplies authenticated plaintext for one host in inverse order,
// owns durable intent and retains its locks until independent settlement.
// verifyBeforeFrame runs at transport handoff. verify runs on each validated
// reply while the receiver is held. Control frames use a null stepId. Both
// hooks must be bounded and return true. They must not reenter this adapter.
// The stock receiver owns the 30-second readiness wait in reconcile.
async function openMainRollbackWire({ transport, bootstrap, steps, verifyOwner, verify, scopedStop,
    verifyBeforeFrame = () => true, timeout = LIFETIME } = {}) {
    const open = scopedStop ? transport?.openOrdinaryScopedMainWindow : transport?.openMainWindow;
    requireFact(typeof open === 'function' && typeof verifyOwner === 'function' &&
        typeof verify === 'function' && typeof verifyBeforeFrame === 'function' &&
        Number.isInteger(timeout) && timeout > 0 && timeout <= LIFETIME &&
        own(bootstrap, ['machineId', 'managed', 'direct', 'routes']) && (bootstrap.direct === null ||
            own(bootstrap.direct, ['nodeId', 'backupId', 'network'])), AUTHORITY);
    const bound = bindSteps(steps);
    requireFact(!scopedStop || bound.every(row => !row.startOnly && /^step-[1-9][0-9]*$/.test(row.stepId)), AUTHORITY);
    const nodeId = scopedStop?.nodeId ?? bootstrap.direct?.nodeId ?? require('./rebuildTransport').mainWriterNode(transport);
    const rollbackBootstrap = structuredClone({ ...bootstrap, rollbackOnly: true,
        ...(scopedStop && { scopedStop }),
        rollbackSteps: bound.map(({ current, target, preimageGeneration, ...pin }) => ({ ...pin,
            ...(bootstrap.direct && preimageGeneration && { preimageGeneration }) })) });
    requireFact(Buffer.byteLength(JSON.stringify(rollbackBootstrap)) <= 16384, AUTHORITY);

    let state = 'opening';
    let channel, frame, postVerification, drain;
    let position = 0, lastSnapshot, opening, stopHash;
    const active = () => state !== 'aborted' && state !== 'failed' && state !== 'finished';

    function abort() {
        if (state === 'finished') return Promise.resolve();
        state = 'aborted';
        drain ??= (async () => {
            let timer;
            // The stock SSH drain joins its pre-frame verifier. Join our
            // separate post-frame hook before handing the channel back.
            const post = postVerification?.catch(() => {});
            try {
                await Promise.race([Promise.all([channel.abortAndDrain(), post]), new Promise((_, reject) => {
                    timer = setTimeout(() => reject(error(DRAIN)), DRAIN_TIMEOUT);
                })]);
            } catch { throw error(DRAIN); }
            finally { clearTimeout(timer); }
        })();
        return drain;
    }

    async function send(action, stepId, fields, validate) {
        const event = Object.freeze({ action, stepId });
        try {
            requireFact(active() && !frame, PHASE);
            frame = event;
            const response = await channel.request({ action, ...fields });
            requireFact(active() && own(response, ['ok', 'value']) && response.ok === true);
            const value = validate(response.value);
            postVerification = Promise.resolve().then(() => active() && verify(Object.freeze({ ...event, value })));
            requireFact(await postVerification === true && active());
            return value;
        } catch {
            if (state !== 'aborted') state = 'failed';
            throw error(UNKNOWN, action);
        } finally {
            frame = postVerification = undefined;
        }
    }

    const expectNull = value => { requireFact(value === null); return null; };
    try {
        channel = await open.call(transport, { timeout, maxFrameBytes: MAX_FRAME, attestExit: true,
            bootstrap: rollbackBootstrap, verifyOwner,
            async verifyBeforeFrame(encoded) {
                const event = frame;
                if (scopedStop && (!event || JSON.parse(encoded).action !== event.action || !await verifyOwner())) return false;
                return !!event && active() && await verifyBeforeFrame(event) === true && active() && frame === event;
            },
        });
        requireFact(['request', 'finish', 'abortAndDrain'].every(method => typeof channel?.[method] === 'function'));
        await send('hold', null, undefined, expectNull);
    } catch (cause) {
        if (channel) await abort();
        throw error(cause?.code === DRAIN ? DRAIN : UNKNOWN, 'hold');
    }
    state = 'idle';

    async function preflight(stepId) {
        const step = bound[position];
        requireFact(state === 'idle' && !opening && step && stepId === step.stepId, PHASE);
        state = 'reading';
        opening = await readMainForDrift(nodeId, () => send('read', stepId, { stepId, direction: 'rollback' }, value => {
            if (scopedStop) {
                requireFact(own(value, [...imageKeys, 'xray', 'agent', 'bridge']));
                const { agent, bridge, ...main } = value;
                requireFact(unitGeneration(agent) && own(bridge, ['sha256', 'metadata', 'generation', 'invocationId']) &&
                    match(/^[a-f0-9]{64}(?![\s\S])/, bridge.sha256) && Array.isArray(bridge.metadata) && bridge.metadata.length === 3 &&
                    bridge.metadata.every(n => Number.isSafeInteger(n) && n >= 0) && Array.isArray(bridge.generation) &&
                    bridge.generation.length === 3 && bridge.generation.every(n => match(DECIMAL, n)) &&
                    (bridge.invocationId === null || match(INVOCATION, bridge.invocationId)));
                const snapshot = readImage(main, true);
                stopHash = sha(JSON.stringify(['rebuild-main-stop-before-v1',
                    [sha(step.current), snapshot.metadata, snapshot.generation, snapshot.xray],
                    [bridge.sha256, bridge.metadata, bridge.generation, bridge.invocationId], agent]));
                value = main;
            }
            const snapshot = readImage(value, true);
            requireFact(snapshot.data === step.current.toString('base64') && (!lastSnapshot || equal(snapshot, lastSnapshot)));
            return snapshot;
        }), snapshot => Buffer.from(snapshot.data, 'base64'));
        requireFact(active(), UNKNOWN);
        state = 'idle';
        return opening;
    }

    async function restore(step, read) {
        const { stepId } = step;
        const target = step.target.toString('base64');
        await send('stop', stepId, scopedStop ? { beforeSha256: stopHash } : undefined, expectNull);
        const captured = await send('capture', stepId, { target }, value => {
            requireFact(own(value, ['before', 'desired']));
            const before = readImage(value.before);
            requireFact(equal(before, imageOf(read)) && value.desired === target);
            return Object.freeze({ before, desired: target });
        });
        const written = await send('publish', stepId, { beforeSha256: sha(JSON.stringify(captured.before)),
            desiredSha256: step.targetSha256 }, value => {
            const image = readImage(value);
            requireFact(image.data === target && equal(image.metadata, captured.before.metadata) &&
                !equal(image.generation.slice(0, 2), captured.before.generation.slice(0, 2)));
            return image;
        });
        return send('restart', stepId, undefined, value => {
            const snapshot = readImage(value, true);
            requireFact(equal(imageOf(snapshot), written) && snapshot.xray[1] !== read.xray[1]);
            return snapshot;
        });
    }

    async function rollback(stepId) {
        const step = bound[position];
        requireFact(state === 'idle' && step && stepId === step.stepId, PHASE);
        const read = opening ?? await preflight(stepId);
        state = 'step';
        opening = undefined;
        // Start-only recovery may also flush MAIN. Neither path can reuse the
        // preceding writer's drift generation.
        let driftTicket;
        try {
            driftTicket = await beginMainWrite([nodeId], { source: 'apply', operationId: scopedStop?.operationId });
        } catch (err) {
            if (active()) state = 'failed';
            throw err;
        }
        requireFact(active(), UNKNOWN);
        const expected = step.startOnly ? read : await restore(step, read);
        await send('start', stepId, undefined, expectNull);
        const expectReady = value => {
            const snapshot = readImage(value, true);
            requireFact(equal(snapshot, expected));
            return snapshot;
        };
        await send('reconcile', stepId, undefined, expectReady);
        const snapshot = await send('verify', stepId, undefined, expectReady);
        if (driftTicket) await confirmMainWrite(driftTicket, nodeId, Buffer.from(snapshot.data, 'base64'), 'readback');
        requireFact(active(), UNKNOWN);
        lastSnapshot = snapshot;
        position++;
        state = 'idle';
        return Object.freeze({ stepId, currentSha256: step.currentSha256, targetSha256: step.targetSha256, snapshot });
    }

    async function finish() {
        requireFact(state === 'idle' && !opening && position === bound.length, PHASE);
        state = 'finishing';
        await send('release', null, undefined, expectNull);
        try {
            requireFact(active());
            await channel.finish();
            requireFact(active());
            state = 'finished';
            return true;
        } catch {
            if (state !== 'aborted') state = 'failed';
            throw error(UNKNOWN, 'finish');
        }
    }

    return Object.freeze({ preflight, rollback, finish, abort });
}

module.exports = { openMainRollbackWire };
