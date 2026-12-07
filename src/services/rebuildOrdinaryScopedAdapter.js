'use strict';

const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual: equal } = require('node:util');
const { observeProfilePins } = require('./rebuildOrdinaryLifecycle');

const MAX_MAIN = 8 << 20;
const MAX_FRAME = 8 * Math.ceil(MAX_MAIN / 3) + 1024;
const MAX_EVIDENCE = 65536;
const MAX_TIMEOUT = 30 * 60 * 1000;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = value => Buffer.from(JSON.stringify(value));
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const nodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const ordinary = () => process.env.NODE_ENV === 'production' && process.env.C3_REBUILD_CHAIN_APPLY === undefined;
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(k => Object.hasOwn(Object.getOwnPropertyDescriptor(value, k) ?? {}, 'value'));
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_ADAPTER_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_ADAPTER_UNPROVED' });
const need = ok => { if (!ok) throw failure(); };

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

/**
 * Prepare the transport side of activateOrdinaryScoped with the same plan and
 * journal. Inputs are trusted request-local capabilities, never request data.
 * Each peer is {transport, direct, bootstrap}. `transport` is the original
 * pinned reader, `direct` an independently admitted stable authority digest
 * or null for proven absence, and `bootstrap` belongs to touched MAIN only.
 *
 * openGuardedWindow(id, transport, options) opens the scoped native receiver
 * on that exact connection, with the provided open/frame verifiers and strict
 * exit attestation. The historical openMainWindow alone cannot supply it.
 * Stock phases retain their frame grammar except STOP. Scoped STOP accepts
 * {action, binding, beforeSha256, generation}. Generation is the three native
 * decimal components joined by colons. Immediately before any stop
 * effect native must CAS the exact MAIN hash/generation against its retained
 * read under the same hold. The ACK value is {outcome:'stopped', binding}.
 * A forward no-effect certificate is the closed value {outcome:'refused',
 * binding, noEffect:true, noPendingJob:true}. The host must dispose the read
 * and return to idle under the original hold so a subsequent check can join
 * it. The binding covers the operation, direction, exact images, and intent.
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
    openGuardedWindow, verifyReconciled, proveRoute, verifyRelease }) {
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
    const connection = async host => need(await host.transport.verifyMainConnection() === true);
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
        if (!frame || frame.encoded !== encoded) return false;
        await authority(frame.release);
        await connection(host);
        live();
        need(host.frame === frame && (!closing || frame.release));
        if (frame.intent) {
            need(active === frame.intent);
            checkIntent(frame.intent);
        }
        if (frame.release) checkTerminal();
        return true;
    }
    async function send(host, action, fields, intent, release = false) {
        live();
        need(host.channel && !host.frame && (!closing || release));
        const request = { action, ...fields };
        const frame = host.frame = { encoded: JSON.stringify(request), intent, release };
        try {
            const reply = await host.channel.request(request);
            live();
            need(host.frame === frame && exact(reply, ['ok', 'value']) && reply.ok === true);
            return reply.value;
        } finally { host.frame = undefined; }
    }
    const control = async (host, action, intent, release) => need(await send(host, action, undefined, intent, release) === null);

    async function acquire() {
        for (const host of windows) {
            await authority(false);
            await connection(host);
            live();
            host.openStarted = true;
            host.channel = await openGuardedWindow(host.id, host.transport, {
                bootstrap: host.bootstrap, timeout: Math.floor(deadline - performance.now()), maxFrameBytes: MAX_FRAME, attestExit: true,
                async verifyOwner() { await authority(false); await connection(host); return !closing; },
                verifyBeforeFrame: encoded => verifyFrame(host, encoded),
            });
            need(['request', 'finish', 'abortAndDrain'].every(k => typeof host.channel?.[k] === 'function'));
            await control(host, 'hold');
        }
    }

    async function runStep(ctx, host, { before, desired, expected, journalHead }) {
        need(Buffer.isBuffer(before) && Buffer.isBuffer(desired) && digest(journalHead));
        const step = steps.get(ctx.stepId);
        const [source, target] = ctx.direction === 'forward' ? [step.beforeSha256, step.afterSha256] : [step.afterSha256, step.beforeSha256];
        need(sha(before) === source && expected.sha256 === source && sha(desired) === target);
        const intent = active = { ctx, head: journalHead };
        const frame = (action, fields) => send(host, action, fields, intent);
        const snapshot = image(await frame('read'), true);
        const { xray, ...original } = snapshot;
        need(original.data === before.toString('base64') && equal(pin(source, original.generation), expected));
        const binding = sha(json(['ordinary-scoped-stop-v1', identity.scope, identity.operationId, identity.fenceId, identity.planDigest,
            ctx.phase, ctx.nodeId, ctx.stepId, ctx.direction, journalHead, source, expected.generation, target]));
        host.stopAttempted = true;
        const stopped = await frame('stop', { binding, beforeSha256: source, generation: expected.generation });
        let verdict;
        if (exact(stopped, ['outcome', 'binding', 'noEffect', 'noPendingJob']) && stopped.outcome === 'refused') {
            need(ctx.direction === 'forward' && stopped.binding === binding && stopped.noEffect === true && stopped.noPendingJob === true);
            verdict = { outcome: 'refused', pin: expected, evidence: json({ binding, result: stopped }) };
        } else {
            need(exact(stopped, ['outcome', 'binding']) && stopped.outcome === 'stopped' && stopped.binding === binding);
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
            await authority(false);
            const proved = await verifyReconciled(ctx, reconciled, host.transport);
            need(Buffer.isBuffer(proved) && proved.length > 0 && proved.length <= MAX_EVIDENCE);
            const evidence = Buffer.from(proved);
            await authority(false);
            need(equal(image(await frame('verify'), true), reconciled));
            const result = json({ binding, result: stopped, metadata: written.metadata, generation: written.generation,
                xray: next, runtimeProofSha256: sha(evidence) });
            verdict = { outcome: 'applied', pin: pin(target, written.generation),
                evidence: Buffer.concat([result, Buffer.from('\n'), evidence]) };
        }
        // Native verify/refusal is provisional until that per-step session
        // has disposed and the original receiver re-enters the held idle state.
        await control(host, 'check', intent);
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

    return Object.freeze({
        protocol: 'ordinary-scoped-exact-v1',
        async verifyScope(candidate) {
            need(!closing && candidate?.planDigest === plan.planDigest);
            if (!identity) { identity = candidate; deadline = performance.now() + timeout; }
            need(candidate === identity);
            await authority(false);
            for (const host of hosts.values()) await directRead(host);
            await authority(false);
            acquisition ??= acquire();
            await acquisition;
            await authority(false);
            return true;
        },
        async readProfile(id, profile) {
            live();
            need(!closing && hosts.has(id) && ['main', 'bridge'].includes(profile));
            const [[sha256, generation]] = await observeProfilePins(hosts.get(id).transport, profile === 'bridge');
            live();
            return pin(sha256, generation);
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
            let ready = true;
            try {
                return await submit(async operands => {
                    need(ready && !closing);
                    ready = false;
                    return runStep(ctx, hosts.get(ctx.nodeId), operands);
                });
            } catch {
                poisoned = true;
                throw failure();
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
}

module.exports = { createOrdinaryScopedAdapter };
