'use strict';

const { markScopeFailure, scopeFailureDetail, verifyScopedConnection } = require('./rebuildOrdinaryScopedRefusals');
const { readNodesSerial } = require('./rebuildOrdinaryScopedReadBatch');
const { nativeDetailForError, markNativeFailure, markScopedStepFailure, markScopedReceiverRefusal } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual: equal } = require('node:util');
const { observeProfilePins, observeMainPreimage } = require('./rebuildOrdinaryLifecycle');
const { takeTerminalRead } = require('./sshHeldExec');

const MAX_MAIN = 8 << 20;
const MAX_FRAME = 8 * Math.ceil(MAX_MAIN / 3) + 1024;
const MAX_EVIDENCE = 65536;
const MAX_TIMEOUT = 30 * 60 * 1000;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = value => Buffer.from(JSON.stringify(value));
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const nodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const { scopedMode: ordinary } = require('./rebuildMode');
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(k => Object.hasOwn(Object.getOwnPropertyDescriptor(value, k) ?? {}, 'value'));
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_ADAPTER_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_ADAPTER_UNPROVED' });
const need = ok => { if (!ok) throw failure(); };
const initialReadRefusals = new WeakMap();

function takeInitialReadRefusal(adapter, ctx, error, head) {
    const proof = initialReadRefusals.get(ctx);
    if (!proof || proof.adapter !== adapter || proof.error !== error || proof.head !== head) return false;
    initialReadRefusals.delete(ctx);
    return true;
}

function image(value, runtime) {
    need(exact(value, ['data', 'metadata', 'generation', ...(runtime ? ['xray'] : [])]));
    const { data, metadata, generation, xray } = value;
    need(typeof data === 'string' && data.length <= 4 * Math.ceil(MAX_MAIN / 3));
    const bytes = Buffer.from(data, 'base64');
    need(bytes.length > 0 && bytes.length <= MAX_MAIN && bytes.toString('base64') === data);
    need(Array.isArray(metadata) && metadata.length === 3 && metadata.every(n => Number.isSafeInteger(n) && n >= 0));
    need(Array.isArray(generation) && generation.length === 3 && generation.every(n =>
        typeof n === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(n)));
    if (runtime) need(Array.isArray(xray) && xray.length === 2 && Number.isSafeInteger(xray[0]) && xray[0] > 0 &&
        typeof xray[1] === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(xray[1]) && !/^0+$/.test(xray[1]));
    // The held receiver hashes this compact JSON in this key order.
    return Object.freeze({ data, metadata: Object.freeze([...metadata]), generation: Object.freeze([...generation]),
        ...(runtime && { xray: Object.freeze([...xray]) }) });
}

const pin = (sha256, generation) => Object.freeze({ sha256, generation: generation.join(':') });
const nativeGeneration = value => Array.isArray(value) && value.length === 3 && value.every(n =>
    typeof n === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(n));
const invocation = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value) && !/^0+$/.test(value);
const runtime = value => Array.isArray(value) && value.length === 2 && Number.isSafeInteger(value[0]) && value[0] > 0 && invocation(value[1]);
const metadata = value => Array.isArray(value) && value.length === 3 && value.every(n => Number.isSafeInteger(n) && n >= 0);

/**
 * Prepare the transport side of activateOrdinaryScoped with the same plan and
 * journal. Inputs are trusted request-local capabilities, never request data.
 * Each peer is {transport, direct, bootstrap}. `transport` is the original
 * pinned reader, `direct` an independently admitted stable authority digest
 * or null for proven absence, and `bootstrap` belongs to touched MAIN only.
 *
 * openGuardedWindow(id, transport, options) opens the scoped native receiver
 * on that exact connection, with the provided open/frame verifiers and strict
 * exit attestation. The held bootstrap binds the native guarded STOP to the
 * original journal identity. The native receipt and subsequent idle check
 * are both mandatory for every certified refusal.
 *
 * verifyAuthority reproves the live caller and outside writer exclusion.
 * readDirectAuthority independently observes the stable authority, including
 * on untouched peers. verifyReconciled must supply bounded proof bytes of
 * native runtime and exact managed users for the supplied snapshot. proveRoute
 * authenticates the phase's actual path across the full roster. verifyRelease
 * proves authorization on the original scope after the terminal journal and
 * required business readback, where the pre-settlement DB predicate may have
 * advanced. The caller owns the original SSH connections and business CAS.
 */
function createOrdinaryScopedAdapter({ plan, journal, peers, timeout, verifyAuthority, readDirectAuthority,
    openGuardedWindow, verifyReconciled, proveRoute, verifyRelease, verifyOpening, readNodes = readNodesSerial }) {
    need(ordinary() && digest(plan?.planDigest) && Array.isArray(plan.steps) && plan.steps.length > 0 &&
        typeof journal?.read === 'function' && peers instanceof Map && peers.size > 1 && peers.size <= 128 &&
        Number.isInteger(timeout) && timeout > 0 && timeout <= MAX_TIMEOUT &&
        [verifyAuthority, readDirectAuthority, openGuardedWindow, verifyReconciled, proveRoute, verifyRelease].every(fn => typeof fn === 'function'));
    const steps = new Map(plan.steps.map(step => [step.id, Object.freeze({ ...step })]));
    need(steps.size === plan.steps.length && [...steps.values()].every(step => peers.has(step.nodeId)));
    const touched = new Set([...steps.values()].map(step => step.nodeId));
    const hosts = new Map();
    for (const [id, { transport, direct, bootstrap }] of peers) {
        need(nodeId(id) && (direct === null || digest(direct)) && typeof transport?.verifyMainConnection === 'function' &&
            typeof transport.observeMain === 'function' && (touched.has(id) || bootstrap === undefined));
        hosts.set(id, { id, transport, direct, bootstrap });
    }
    need(new Set([...hosts.values()].map(host => host.transport)).size === hosts.size);
    const windows = [...hosts.values()].filter(host => touched.has(host.id));
    let identity, deadline, acquisition, active, pendingVerdict, terminal, releaseHead, closing, poisoned = false;
    const attempted = new Set();
    const live = () => need(!poisoned && ordinary() && performance.now() < deadline);
    const connection = async host => need(await verifyScopedConnection(host.transport, host.id) === true);
    const readJournal = () => {
        const tail = journal.read(identity.scope);
        need(tail?.version === 4 && digest(tail.head) && Object.keys(identity).every(k => tail.plan[k] === identity[k]));
        return tail;
    };
    const checkTerminal = () => {
        const tail = readJournal();
        const statuses = terminal.phase === 'final' ? ['applied'] : ['refused', 'rolled-back'];
        need(!tail.pending && tail.terminalProof && statuses.includes(tail.status));
        releaseHead ??= tail.head;
        need(releaseHead === tail.head);
    };
    const authority = async release => {
        live();
        if (release) checkTerminal();
        need(await (release ? verifyRelease(identity, terminal) : verifyAuthority(identity)) === true);
        live();
    };
    const scopeAuthority = async () => {
        try { await authority(false); }
        catch (error) { throw markScopeFailure(failure(), scopeFailureDetail(error) ?? { code: 'SCOPE:AUTHORITY' }); }
    };
    const directRead = async host => {
        await connection(host);
        const observed = await readDirectAuthority(host.id, host.transport);
        await connection(host);
        live();
        need(observed === host.direct);
        return observed;
    };
    const checkIntent = ({ ctx, head }) => {
        const tail = readJournal();
        need(tail.head === head && equal(tail.pending?.step, steps.get(ctx.stepId)) && tail.pending.direction === ctx.direction);
    };
    async function verifyFrame(host, encoded) {
        const frame = host.frame;
        if (!frame) return false;
        let failed = 'frame-binding';
        try {
            if (frame.encoded !== encoded) { frame.frameCheck ??= failed; return false; }
            failed = 'authority';
            await authority(frame.release);
            failed = 'connection';
            await connection(host);
            failed = 'liveness';
            live();
            failed = 'frame-state';
            need(host.frame === frame && (!closing || frame.release));
            if (frame.intent) {
                failed = 'active-intent';
                need(active === frame.intent);
                failed = 'journal-intent';
                checkIntent(frame.intent);
            }
            failed = 'terminal-journal';
            if (frame.release) checkTerminal();
            frame.verified = true;
            return true;
        } catch (error) {
            frame.frameCheck ??= failed;
            throw error;
        }
    }
    async function send(host, action, fields, intent, release = false, progress) {
        live();
        need(host.channel && !host.frame && (!closing || release));
        const request = { action, ...fields };
        const frame = host.frame = { encoded: JSON.stringify(request), intent, release };
        try {
            let reply;
            try { reply = await host.channel.request(request); }
            catch (error) {
                if (action !== 'read' || !(reply = takeTerminalRead(error, request))) throw error;
            }
            live();
            need(host.frame === frame);
            if (action === 'stop' && exact(reply, ['ok', 'reason', 'bindingSha256']) && reply.ok === false &&
                reply.reason === 'REBUILD_MAIN_STOP_NO_EFFECT' && digest(reply.bindingSha256)) return reply;
            if (!(exact(reply, ['ok', 'value']) && reply.ok === true)) {
                const error = markScopedReceiverRefusal(failure(), reply);
                // A transport rejection may carry diagnostics, but only a
                // complete reply to this verified frame carries proof.
                if (action === 'read' && progress && frame.verified && !frame.frameCheck &&
                    (exact(reply, ['ok', 'reason']) || exact(reply, ['ok', 'reason', 'checkId']) && typeof reply.checkId === 'string') &&
                    reply.ok === false && reply.reason === 'REBUILD_MAIN_RUNTIME_UNPROVED') {
                    progress.readRefusal = { error, checkId: reply.checkId };
                }
                throw error;
            }
            return reply.value;
        } catch (error) {
            if (progress) progress.frameCheck = frame.frameCheck;
            throw error;
        } finally { host.frame = undefined; }
    }
    const control = async (host, action, intent, release) => need(await send(host, action, undefined, intent, release) === null);

    async function acquire() {
        for (const host of windows) {
            await scopeAuthority();
            let reason = 'CONNECTION';
            try {
                await connection(host);
                live();
                host.openStarted = true;
                reason = 'OPEN';
                host.channel = await openGuardedWindow(host.id, host.transport, {
                    bootstrap: { ...host.bootstrap, scopedStop: { ...identity, nodeId: host.id } },
                    timeout: Math.floor(deadline - performance.now()), maxFrameBytes: MAX_FRAME, attestExit: true,
                    async verifyOwner() { await authority(false); await connection(host); return !closing; },
                    verifyBeforeFrame: encoded => verifyFrame(host, encoded),
                    noteFrameCheckFailure(encoded, check) {
                        if (host.frame?.encoded === encoded) host.frame.frameCheck ??= check;
                    },
                });
                reason = 'CHANNEL';
                need(['request', 'finish', 'abortAndDrain'].every(k => typeof host.channel?.[k] === 'function'));
                reason = 'HOLD';
                await control(host, 'hold');
            } catch (error) {
                throw markScopeFailure(failure(), scopeFailureDetail(error) ?? { code: 'SCOPE:ACQUIRE', nodeId: host.id, reason });
            }
        }
    }

    async function runStep(ctx, host, operands, progress) {
        try { return await exchangeStep(ctx, host, operands, progress); }
        catch (error) {
            const wrapped = markScopedStepFailure(failure(), host.id, progress, error);
            if (progress.readRefusal?.error === error) progress.readRefusal.error = wrapped;
            throw wrapped;
        }
    }

    async function exchangeStep(ctx, host, { before, desired, expected, metadata: expectedMetadata, expectedBridge, journalHead }, progress) {
        need(Buffer.isBuffer(before) && Buffer.isBuffer(desired) && digest(journalHead));
        const step = steps.get(ctx.stepId);
        const [source, target] = ctx.direction === 'forward' ? [step.beforeSha256, step.afterSha256] : [step.afterSha256, step.beforeSha256];
        need(sha(before) === source && expected.sha256 === source && sha(desired) === target);
        const intent = active = { ctx, head: journalHead };
        const frame = (action, fields) => {
            progress.action = action;
            return send(host, action, fields, intent, false, progress);
        };
        const guarded = await frame('read', { stepId: ctx.stepId, direction: ctx.direction });
        need(exact(guarded, ['data', 'metadata', 'generation', 'xray', 'agent', 'bridge']));
        const { agent, bridge, ...main } = guarded;
        need(runtime(agent) && exact(bridge, ['sha256', 'metadata', 'generation', 'invocationId']) &&
            digest(bridge.sha256) && metadata(bridge.metadata) && nativeGeneration(bridge.generation) &&
            (bridge.invocationId === null || invocation(bridge.invocationId)) &&
            equal(pin(bridge.sha256, bridge.generation), expectedBridge));
        const snapshot = image(main, true);
        const { xray, ...original } = snapshot;
        need(original.data === before.toString('base64') && equal(pin(source, original.generation), expected) &&
            equal(original.metadata, expectedMetadata));
        const beforeSha256 = sha(json(['rebuild-main-stop-before-v1', [source, original.metadata, original.generation, xray],
            [bridge.sha256, bridge.metadata, bridge.generation, bridge.invocationId], agent]));
        const binding = sha(json(['rebuild-main-stop-no-effect-v1', identity.scope, identity.operationId, identity.fenceId,
            identity.planDigest, ctx.nodeId, ctx.stepId, ctx.direction, beforeSha256]));
        host.stopAttempted = true;
        const stopped = await frame('stop', { beforeSha256 });
        let verdict;
        if (stopped !== null) {
            need(ctx.direction === 'forward' && stopped.bindingSha256 === binding);
            verdict = { outcome: 'refused', pin: expected, evidence: json({ journalHead, beforeSha256, result: stopped }) };
        } else {
            const capture = await frame('capture', { target: desired.toString('base64') });
            need(exact(capture, ['before', 'desired']) && equal(image(capture.before, false), original) &&
                capture.desired === desired.toString('base64'));
            const written = image(await frame('publish', { beforeSha256: sha(json(original)), desiredSha256: target }), false);
            need(written.data === capture.desired && equal(written.metadata, original.metadata) &&
                !equal(written.generation.slice(0, 2), original.generation.slice(0, 2)));
            const restarted = image(await frame('restart'), true);
            const { xray: next, ...publication } = restarted;
            need(next[1] !== xray[1] && equal(publication, written));
            need(await frame('start') === null);
            const reconciled = image(await frame('reconcile'), true);
            need(equal(reconciled, restarted));
            progress.action = 'verify-reconciled';
            await authority(false);
            const proved = await verifyReconciled(ctx, reconciled, host.transport);
            need(Buffer.isBuffer(proved) && proved.length > 0 && proved.length <= MAX_EVIDENCE);
            const evidence = Buffer.from(proved);
            progress.action = 'verify';
            await authority(false);
            need(equal(image(await frame('verify'), true), reconciled));
            const result = json({ journalHead, beforeSha256, metadata: written.metadata, generation: written.generation,
                xray: next, runtimeProofSha256: sha(evidence) });
            verdict = { outcome: 'applied', pin: pin(target, written.generation),
                evidence: Buffer.concat([result, Buffer.from('\n'), evidence]) };
        }
        // Native verify/refusal is provisional until that per-step session
        // has disposed and the original receiver re-enters the held idle state.
        need(await frame('check') === null);
        active = undefined;
        const token = Object.freeze({});
        pendingVerdict = { ctx, token, verdict };
        return token;
    }

    async function dispose() {
        let clean = true;
        try { await acquisition; }
        catch { /* Every opened channel is still drained below. */ }
        const mayHaveEffects = windows.some(host => host.stopAttempted);
        for (const host of windows) {
            if (!host.channel) {
                // The opening contract must join failure. A thrown open does
                // not itself tell us whether that local join was acknowledged.
                if (host.openStarted) clean = false;
                continue;
            }
            if (terminal && !poisoned && !active && !pendingVerdict && clean) {
                try {
                    await control(host, 'release', undefined, true);
                    await host.channel.finish();
                    live();
                    checkTerminal();
                    continue;
                } catch { clean = false; }
            } else if (mayHaveEffects) clean = false;
            try { await host.channel.abortAndDrain(); }
            catch { clean = false; }
        }
        return clean;
    }

    const adapter = Object.freeze({
        protocol: 'ordinary-scoped-exact-v1',
        async verifyScope(candidate) {
            need(!closing && candidate?.planDigest === plan.planDigest);
            if (!identity) { identity = candidate; deadline = performance.now() + timeout; }
            need(candidate === identity);
            await scopeAuthority();
            // This authority read precedes the Apply engine's separate DIRECT check.
            await readNodes(hosts.keys(), async id => {
                try { await directRead(hosts.get(id)); }
                catch (error) { throw markScopeFailure(failure(), scopeFailureDetail(error) ?? { code: 'SCOPE:DIRECT', nodeId: id }); }
            });
            await scopeAuthority();
            acquisition ??= (async () => {
                await acquire();
                try { if (verifyOpening) need(await verifyOpening(identity) === true); }
                catch (error) {
                    const nodeId = nativeDetailForError(error)?.nodeId;
                    throw markScopeFailure(failure(), { code: 'SCOPE:OPENING', ...(hosts.has(nodeId) && { nodeId }) });
                }
            })();
            await acquisition;
            await scopeAuthority();
            return true;
        },
        async readProfile(id, profile) {
            live();
            need(!closing && hosts.has(id) && ['main', 'bridge'].includes(profile));
            const host = hosts.get(id);
            await connection(host);
            const [[sha256, generation]] = await observeProfilePins(host.transport, profile === 'bridge');
            live();
            return pin(sha256, generation);
        },
        async readMainPreimage(id) {
            live();
            const host = hosts.get(id);
            need(!closing && host?.channel);
            await connection(host);
            const opening = await observeMainPreimage(host.transport);
            live();
            return opening;
        },
        async readDirect(id) {
            need(!closing && hosts.get(id)?.direct);
            return directRead(hosts.get(id));
        },
        async dispatch(ctx, submit) {
            live();
            const step = steps.get(ctx.stepId), key = `${ctx.direction}:${ctx.stepId}`;
            need(!closing && !active && !pendingVerdict && !terminal && !attempted.has(key) && ctx.identity === identity &&
                step?.phase === ctx.phase && step.nodeId === ctx.nodeId && ['forward', 'rollback'].includes(ctx.direction));
            attempted.add(key);
            let ready = true, progress;
            try {
                return await submit(async operands => {
                    need(ready && !closing);
                    ready = false;
                    progress = { action: 'read' };
                    return runStep(ctx, hosts.get(ctx.nodeId), operands, progress);
                });
            } catch (error) {
                poisoned = true;
                const wrapped = markNativeFailure(failure(), undefined, undefined, error);
                const refusal = progress?.readRefusal;
                if (refusal && refusal.error === error &&
                    (refusal.checkId === undefined || nativeDetailForError(wrapped)?.checkId === refusal.checkId) &&
                    ctx.direction === 'forward' && ctx.stepId === 'step-1' && active?.ctx === ctx && !closing &&
                    attempted.size === 1 && !windows.some(host => host.stopAttempted)) {
                    initialReadRefusals.set(ctx, { adapter, error: wrapped, head: active.head });
                }
                throw wrapped;
            } finally { ready = false; }
        },
        async verifyNative(ctx, token) {
            live();
            need(!closing && pendingVerdict?.ctx === ctx && pendingVerdict.token === token);
            const { verdict } = pendingVerdict;
            pendingVerdict = undefined;
            return verdict;
        },
        async provePath(phase, candidate, pins) {
            need(!closing && !active && !pendingVerdict && !terminal && candidate === identity &&
                ['prepared', 'cutover', 'final', 'restored'].includes(phase) &&
                exact(pins, [...hosts.keys()].flatMap(id => [`${id}:main`, `${id}:bridge`])));
            await authority(false);
            const proof = await proveRoute(phase, identity, pins);
            need(Buffer.isBuffer(proof) && proof.length > 0 && proof.length <= MAX_EVIDENCE);
            const evidence = Buffer.from(proof);
            await authority(false);
            if (phase === 'final' || phase === 'restored') terminal = Object.freeze({ phase, pins, evidenceSha256: sha(evidence) });
            return evidence;
        },
        close() {
            closing ??= Promise.resolve().then(dispose);
            return closing;
        },
    });
    return adapter;
}

module.exports = { createOrdinaryScopedAdapter, takeInitialReadRefusal };
