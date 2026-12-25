'use strict';
const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal, TextDecoder } = require('node:util');
const { createScopedCutoverExecutor, readMainCutover, cutoverPhaseOrder } = require('./rebuildTransitCutoverJournal');
const { cutoverOwner, nodeLockVerifier } = require('./rebuildLocks');
const { authorityReason, projectManagerChecks } = require('./rebuildMainManagerChecks');
const { reconcileReason, projectReconcileCheck } = require('./rebuildMainReconcileChecks');
const { logTerminalCheck, terminalCheck: check, terminalCheckSync: checkSync } = require('./rebuildMainTerminalChecks');
const { logMainFenceCheck, fenceFact, fenceProbe, fencePredicateFact } = require('./rebuildMainFenceChecks');
const { mainSteps } = require('./rebuildOperationProgress');
const { beginMainWrite, confirmMainWrite, readMainForDrift, MARK_UNCONFIRMED } = require('./mainDrift');

const MAX = 8 * 1024 * 1024;
const MAX_FRAME = 8 * Math.ceil(MAX / 3) + 1024;
const MAX_AGENT = 65536;
const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const TAG = /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/;

const bytes = value => Buffer.from(JSON.stringify(value));
const sha = value => createHash('sha256').update(value).digest('hex');
const mainPlanDigest = (roster, rows) => sha(bytes([roster, rows.map(({ id, nodeId, phase, before, after, managed, authoritySha256, agentConfig }) =>
    [id, nodeId, phase, sha(before), sha(after), managed, authoritySha256,
        ...(agentConfig ? [[agentConfig.tag, agentConfig.beforeSha256, agentConfig.digest, agentConfig.successor]] : [])])]));
const own = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const match = (re, value) => typeof value === 'string' && re.test(value);
const error = code => Object.assign(new Error(code), { code });
const need = (okay, code = 'REBUILD_MAIN_PROOF_UNCONFIRMED') => { if (!okay) throw error(code); };
const unresolved = (failure, fencePredicate) => Object.assign(error('REBUILD_MAIN_CUTOVER_UNRESOLVED'), {
    failure: failure ?? null, retryAllowed: false, ...(fencePredicate && { fencePredicate }),
});
const drift = 'REBUILD_MAIN_CAS_UNPROVED';
const directReceiptReasons = [
    'REBUILD_DIRECT_RECEIPT_UNPROVED', 'REBUILD_DIRECT_RECEIPT_LAYOUT_UNSUPPORTED',
    'REBUILD_DIRECT_RECEIPT_REQUIRES_NETWORK', 'REBUILD_DIRECT_RECEIPT_MAIN_DRIFT',
    'REBUILD_DIRECT_RECEIPT_WRITER_EXCLUSION_UNPROVED', 'REBUILD_DIRECT_RECEIPT_FINAL_UNPROVED',
    'REBUILD_DIRECT_RECEIPT_WRITE_UNCONFIRMED',
];
const json = data => JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data));
function raw(data, limit = MAX) {
    need(typeof data === 'string' && 0 < data.length && data.length <= 4 * Math.ceil(limit / 3));
    const decoded = Buffer.from(data, 'base64');
    need(decoded.length <= limit && decoded.toString('base64') === data);
    return decoded;
}
function filePin(metadata, generation) {
    need(Array.isArray(metadata) && metadata.length === 3 && metadata.every(n => Number.isSafeInteger(n) && n >= 0));
    need(Array.isArray(generation) && generation.length === 3 && generation.every(n => match(/^(0|[1-9][0-9]{0,24})(?![\s\S])/, n)));
    return { metadata: Object.freeze([...metadata]), generation: Object.freeze([...generation]) };
}
function configPin(value) {
    need(own(value, ['sha256', 'metadata', 'generation']) && match(SHA, value.sha256));
    return Object.freeze({ sha256: value.sha256, ...filePin(value.metadata, value.generation) });
}
function image(value, withRuntime, rollover = false, limit = MAX) {
    need(own(value, ['data', 'metadata', 'generation', ...(withRuntime ? ['xray'] : []), ...(rollover ? ['agentConfig'] : [])]));
    const { data, metadata, generation, xray, agentConfig } = value;
    raw(data, limit);
    if (withRuntime) need(Array.isArray(xray) && xray.length === 2 && Number.isSafeInteger(xray[0]) && xray[0] > 0 &&
        match(/^[a-f0-9]{32}(?![\s\S])/, xray[1]) && !/^0+$/.test(xray[1]));
    return Object.freeze({ data, ...filePin(metadata, generation), ...(rollover ? { agentConfig: configPin(agentConfig) } : {}),
        ...(withRuntime ? { xray: Object.freeze([...xray]) } : {}) });
}
function agentRoster(data) {
    const cfg = json(data);
    need(match(TAG, cfg?.inbound_tag) && Array.isArray(cfg.inbounds) && 0 < cfg.inbounds.length && cfg.inbounds.length <= 16 &&
        cfg.inbounds.every(row => own(row, ['tag', 'flow']) && match(TAG, row.tag) && ['', 'xtls-rprx-vision'].includes(row.flow)) &&
        cfg.inbounds[0].tag === cfg.inbound_tag && new Set(cfg.inbounds.map(row => row.tag)).size === cfg.inbounds.length, drift);
    return { primary: cfg.inbound_tag, flows: new Map(cfg.inbounds.map(({ tag, flow }) => [tag, flow])) };
}
function normalizeAgentConfig(value, managed) {
    need(own(value, ['tag', 'beforeSha256', 'after']) && match(TAG, value.tag) && match(SHA, value.beforeSha256) &&
        Buffer.isBuffer(value.after) && 0 < value.after.length && value.after.length <= MAX_AGENT, drift);
    const after = Buffer.from(value.after), digest = sha(after), { primary, flows } = agentRoster(after);
    const successor = [...flows.keys()].sort(), tag = value.tag;
    need(tag !== primary && managed.includes(primary) && managed.length <= 16 && digest !== value.beforeSha256 &&
        equal(managed.filter(t => t !== tag), successor.filter(t => t !== tag)) && managed.includes(tag) !== successor.includes(tag), drift);
    return { tag, beforeSha256: value.beforeSha256, after, digest, successor, flows: [...flows] };
}

function publicationBefore(value, rollover) {
    if (!rollover) return { main: image(value, false) };
    need(own(value, ['data', 'metadata', 'generation', 'agentConfig']));
    const { agentConfig, ...main } = value;
    return { main: image(main, false), agent: image(agentConfig, false, false, MAX_AGENT) };
}

function publicationDesired(value, rollover) {
    if (!rollover) return { main: raw(value) };
    need(own(value, ['data', 'agentConfig']));
    return { main: raw(value.data), agent: raw(value.agentConfig, MAX_AGENT) };
}
function separated(data, managed) {
    const topology = json(data), byTag = new Map();
    need(Array.isArray(topology?.inbounds));
    for (const row of topology.inbounds) {
        if (!managed.includes(row?.tag)) continue;
        need(!byTag.has(row.tag) && Array.isArray(row.settings?.clients), drift);
        byTag.set(row.tag, row.settings.clients);
        delete row.settings.clients;
    }
    need(byTag.size === managed.length, drift);
    return { topology, clients: managed.map(tag => byTag.get(tag)) };
}
function sameTopology(a, b, managed) {
    return equal(separated(a, managed).topology, separated(b, managed).topology);
}

// cc-agent's persister renders the pinned per-inbound Flow, not User.Flow
// from the panel request. Compare every managed array to the exact submitted
// roster before relying on stock /sync's zero-delta ACK.
function stockSyncIsNoop(data, managed, flows, users) {
    if (!(flows instanceof Map) || flows.size !== managed.length) return false;
    const expect = new Map();
    const ids = new Set();
    for (const user of users) {
        if (!own(user, ['id', 'email', 'flow']) || typeof user.email !== 'string' || user.email.length === 0 ||
            typeof user.id !== 'string' || user.id.length === 0 || typeof user.flow !== 'string' ||
            expect.has(user.email) || ids.has(user.id)) return false;
        expect.set(user.email, user.id);
        ids.add(user.id);
    }
    return separated(data, managed).clients.every((rows, i) => {
        const flow = flows.get(managed[i]);
        if (typeof flow !== 'string' || rows.length !== expect.size) return false;
        const seen = new Set();
        for (const row of rows) {
            if (!row || typeof row.email !== 'string' || typeof row.id !== 'string' || !expect.has(row.email) ||
                expect.get(row.email) !== row.id || seen.has(row.email) ||
                (Object.hasOwn(row, 'flow') ? row.flow : '') !== flow) return false;
            seen.add(row.email);
        }
        return true;
    });
}
const alwaysUnknown = new Set([
    'REBUILD_AGENT_STOP_UNCONFIRMED', 'REBUILD_AGENT_EXCLUSION_UNPROVED', 'REBUILD_AGENT_START_UNCONFIRMED',
    reconcileReason, 'REBUILD_MAIN_PUBLICATION_UNCONFIRMED', 'REBUILD_MAIN_RESTART_UNCONFIRMED',
    'REBUILD_MAIN_RUNTIME_UNPROVED', 'REBUILD_MAIN_LOCK_UNPROVED', authorityReason,
    'REBUILD_MAIN_WIRE_SETTLEMENT', 'REBUILD_CUTOVER_ARTIFACT_UNPROVED',
    'REBUILD_NODE_USER_SYNC_UNCONFIRMED', 'REBUILD_NODE_USER_SYNC_PREPARE_FAILED', 'REBUILD_NODE_USER_SYNC_FENCE_UNPROVED', drift,
    'REBUILD_NODE_USER_SYNC_PAYLOAD_UNPROVED',
    ...directReceiptReasons,
]);
const wireChecks = new WeakMap();
const wireReconcileChecks = new WeakMap();
// Only private DIRECT receipt diagnostics, never attached to a returned error.
const directChecks = new Set([
    'install-owner', 'runtime-boot', 'profile-pin', 'ppp-observer', 'runtime-sample', 'runtime-epoch',
    'unit-dependencies', 'bridge-unit', 'framework-files', 'kernel-policy', 'live-sockets', 'receipt-boundary',
]);
async function request(channel, action, fields, note) {
    const response = await channel.request({ action, ...fields });
    const refused = () => note?.(action === 'hold' ? 'host-hold' : 'host-held-check');
    if (own(response, ['ok', 'reason']) && response.ok === false && alwaysUnknown.has(response.reason)) {
        refused();
        throw error(response.reason);
    }
    if (own(response, ['ok', 'reason', 'checkId']) && response.ok === false && response.reason === 'REBUILD_DIRECT_RECEIPT_UNPROVED' &&
        directChecks.has(response.checkId) && ['read', 'capture', 'verify'].includes(action)) {
        try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.direct_receipt.refused', action, checkId: response.checkId })); }
        catch { /* Diagnostics do not change the refusal or its settlement. */ }
        throw error(response.reason);
    }
    if (action === 'reconcile' && own(response, ['ok', 'reason', 'checkId']) && response.ok === false && response.reason === reconcileReason) {
        const checkId = projectReconcileCheck(response.checkId);
        if (checkId) {
            const refusal = error(reconcileReason);
            wireReconcileChecks.set(refusal, checkId);
            try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_reconcile.refused', action, checkId })); }
            catch { /* Diagnostics do not change the refusal or its settlement. */ }
            throw refusal;
        }
    }
    if (own(response, ['ok', 'reason', 'checks']) && response.ok === false && response.reason === authorityReason) {
        const checks = projectManagerChecks(response.checks);
        if (checks) {
            refused();
            const refusal = error(authorityReason);
            wireChecks.set(refusal, checks);
            throw refusal;
        }
    }
    need(own(response, ['ok', 'value']) && response.ok === true);
    return response.value;
}

// Private panel-side composition. All callbacks are trusted, bounded bindings,
// never request arguments. `openWindow` must attach each exact admitted node to
// an operation-scoped HostMainWire under one pinned SSH connection and verify
// before each write. A step may dispose its own session but never the flock.
// `verifySnapshot` independently binds live host/agent identity and profile
// evidence; a wire reply alone cannot ACK. `readAgentManagedFlows` returns
// the independently verified per-tag flow of the exact running agent for this
// snapshot; a config read without process/endpoint proof does not qualify.
// `settle` publishes graph state only
// for an applied terminal proof and must not replay ambiguous commits.
async function runJournaledMainApply({ journal, artifacts, retain, transitions, heldNodeIds, verifyFence,
    terminalAuthority = verifyFence, openWindow, verifySnapshot, verifyAgentEndpoint, readAgentManagedFlows, syncNodeUsers,
    prove, verifyTerminal, settle, verifyPublication, warnCommittedPeers, observe, progress, displayName }) {
    const owner = cutoverOwner(retain);
    need(owner && Array.isArray(transitions) && transitions.length > 0 && transitions.length <= 128 &&
        [verifyFence, terminalAuthority, openWindow, verifySnapshot, verifyAgentEndpoint, readAgentManagedFlows, syncNodeUsers,
            prove, verifyTerminal, settle, verifyPublication, observe]
            .every(fn => typeof fn === 'function'), 'REBUILD_MAIN_AUTHORITY_UNPROVED');
    need(Array.isArray(heldNodeIds) && heldNodeIds.length > 0 && heldNodeIds.length <= 128 &&
        new Set(heldNodeIds).size === heldNodeIds.length && heldNodeIds.every(id => match(/^[a-f0-9]{24}(?![\s\S])/, id)),
        'REBUILD_MAIN_AUTHORITY_UNPROVED');
    const roster = [...heldNodeIds].sort();
    const phases = cutoverPhaseOrder(transitions[0]?.phase);
    const rows = new Map(), nodeFences = new Map(roster.map(id => [id, nodeLockVerifier(id)])), steps = [];
    let rank = 0;
    for (const { id, nodeId, phase, before, after, managed, authoritySha256, agentConfig } of transitions) {
        const next = phases.indexOf(phase);
        need(match(/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}(?![\s\S])/, id) && !rows.has(id) && next >= rank &&
            nodeFences.has(nodeId) && match(SHA, authoritySha256) &&
            Array.isArray(managed) && managed.length > 0 && managed.length <= 64 && new Set(managed).size === managed.length &&
            managed.every(tag => match(TAG, tag)));
        rank = next;
        const row = { id, nodeId, phase, before: bytes(before), after: bytes(after), managed: [...managed].sort(), authoritySha256 };
        need([row.before, row.after].every(data => data.length > 0 && data.length <= MAX));
        if (agentConfig !== undefined) {
            const cfg = row.agentConfig = normalizeAgentConfig(agentConfig, row.managed);
            need(transitions.length === 1 && phase === 'prepare');
            const absent = cfg.successor.includes(cfg.tag) ? before : after;
            need(Array.isArray(absent?.inbounds) && !absent.inbounds.some(r => r?.tag === cfg.tag), drift);
            const retained = (data, roster) => separated(data, roster).topology.inbounds
                .filter(row => row?.tag !== cfg.tag && roster.includes(row?.tag));
            need(equal(retained(row.before, row.managed), retained(row.after, cfg.successor)), drift);
        }
        need(!equal(separated(row.before, row.managed).topology,
            separated(row.after, row.agentConfig?.successor ?? row.managed).topology));
        rows.set(id, row);
        steps.push(Object.freeze({ id, phase, window: 'main-agent' }));
    }
    const operationId = randomUUID(), fenceId = randomUUID();
    // The panel fences the complete roster. Only nodes with a MAIN step
    // enter the host writer protocol; the caller observes the remaining peers.
    const lastForward = new Map([...rows.values()].map(row => [row.nodeId, row.id]));
    const writerRoster = roster.filter(nodeId => lastForward.has(nodeId));
    const plan = Object.freeze({ scope: operationId, operationId, fenceId, steps: Object.freeze(steps),
        planDigest: mainPlanDigest(roster, [...rows.values()]) });
    const { steps: _, ...identity } = plan;
    const ownsNodes = () => [...nodeFences.values()].every(owns => owns());
    need(ownsNodes() && await verifyFence(plan) === true && ownsNodes(), 'REBUILD_MAIN_AUTHORITY_UNPROVED');
    const reservation = await owner.promote(identity, roster);
    const order = progress && new Map(steps.map((step, i) => [step.id, i + 1]));
    const trace = (ctx, phase) => {
        progress?.advance?.(phase, displayName?.(rows.get(ctx.step.id).nodeId), order.get(ctx.step.id), steps.length);
    };
    // The caller opened prepare. Count each checked native checkpoint, each
    // independent witness (including the terminal one), and business settlement.
    if (progress?.plan) {
        // Keep the progress plan aligned with the journal's forward proof gate:
        // it runs after prepare (or portal/selector withdrawal), once only.
        const proofAt = steps.findIndex(({ phase }) => !['prepare', 'withdraw-portal', 'withdraw-selector'].includes(phase));
        const remaining = steps.flatMap((_, i) => [...(i === proofAt ? ['traffic'] : []), ...mainSteps, 'verify']);
        if (proofAt === -1) remaining.push('traffic');
        progress.plan(['prepare', ...remaining, 'verify', 'settle', 'finish']);
    }
    let active, failure, fencePredicate, terminal, revoked = false, drain, committedReleaseHead;
    const fact = (state, ctx) => state && equal(state.plan, plan) && equal(ctx.plan, plan);
    function current(ctx, durable = false) {
        const state = journal.read(plan.scope, durable);
        need(fact(state, ctx), 'REBUILD_MAIN_AUTHORITY_UNPROVED');
        return state;
    }
    const fenced = async (ctx, diagnostic, note) => {
        let checkId = 'revoked-before';
        let predicate = 'panel-cutover-live-before';
        const windowCheck = () => `${diagnostic}-window-${checkId}`;
        const tested = value => {
            fencePredicateFact(note, predicate, value);
            return diagnostic ? fenceFact(windowCheck(), value) : value;
        };
        try {
            if (!tested(!revoked)) return false;
            checkId = 'node-locks-before';
            predicate = 'panel-cutover-nodes-before';
            if (!tested(ownsNodes())) return false;
            checkId = 'reservation';
            predicate = 'lock-cutover-reservation';
            if (!tested(await reservation.verify(note) === true)) return false;
            checkId = 'authority';
            predicate = 'panel-cutover-authority';
            if (!tested(await verifyFence(ctx.plan, diagnostic, note) === true)) return false;
            checkId = 'revoked-after';
            predicate = 'panel-cutover-live-after';
            if (!tested(!revoked)) return false;
            checkId = 'node-locks-after';
            predicate = 'panel-cutover-nodes-after';
            return tested(ownsNodes());
        } catch (err) {
            note?.(`${predicate}-unavailable`);
            if (diagnostic) logMainFenceCheck(windowCheck());
            throw err;
        }
    };
    function seal(ctx, side, data) { return artifacts.seal(ctx, side, data); }
    function pub(ctx, side) { return `publication-${ctx.direction}-${side}`; }
    function reopen(ctx, side, pin) { return artifacts.read(ctx, side, pin); }
    function history(ctx, row) {
        const pins = [...ctx.history.confirmed, ...ctx.history.restored];
        const latest = pins.findLast(entry => rows.get(entry.step.id)?.nodeId === row.nodeId);
        if (!latest) return null;
        return readConfirmed(latest);
    }
    function readConfirmed(entry) {
        return image(json(reopen({ plan, step: entry.step }, 'confirmed', entry.confirmed ?? entry.artifacts?.confirmed)), true,
            !!rows.get(entry.step.id)?.agentConfig);
    }
    const hosts = new Map();
    let acquired;
    const lockError = 'REBUILD_MAIN_LOCK_UNPROVED';
    async function frame(host, ctx, action, fields, checkpoint, diagnostic, note) {
        need(fencePredicateFact(note, 'host-frame-ready', host.channel && !host.closed && !host.failed && !host.flight), lockError);
        const flight = host.flight = { ctx, action, checkpoint, diagnostic, note };
        try { return await request(host.channel, action, fields, note); }
        catch (err) {
            host.failed = true;
            // The journal may reduce a failed check to its outcome without the exception.
            if (wireChecks.has(err) || wireReconcileChecks.has(err)) remember(ctx, err);
            throw err;
        }
        finally { if (host.flight === flight) host.flight = undefined; }
    }
    async function control(host, action, ctx = { plan }, diagnostic, note) {
        try { need(await frame(host, ctx, action, undefined, undefined, diagnostic, note) === null, lockError); }
        catch (err) {
            note?.(action === 'hold' ? 'host-hold-unavailable' : 'host-held-check-unavailable');
            throw err;
        }
    }
    function frameState(ctx, note) {
        let state;
        try { state = journal.read(plan.scope); }
        catch (err) { note?.('host-frame-journal-unavailable'); throw err; }
        need(fencePredicateFact(note, 'host-frame-journal', fact(state, ctx)), 'REBUILD_MAIN_AUTHORITY_UNPROVED');
        return state;
    }
    function acquire(ctx, note) {
        return acquired ??= (async () => {
            for (const nodeId of writerRoster) {
                need(await fenced(ctx, undefined, note), lockError);
                const host = { nodeId, openNote: note };
                hosts.set(nodeId, host);
                const rollover = [...rows.values()].some(row => row.nodeId === nodeId && row.agentConfig);
                try { host.channel = await openWindow(nodeId, { maxFrameBytes: MAX_FRAME + (rollover ? 8 * Math.ceil(MAX_AGENT / 3) : 0), plan,
                    verifyOwner: () => fenced(ctx, host.flight?.diagnostic, host.flight?.note ?? host.openNote), async verifyBeforeFrame() {
                        const flight = host.flight;
                        const note = flight?.note;
                        if (!fencePredicateFact(note, 'host-frame-ready', flight && !host.failed && !host.closed)) return false;
                        const { ctx: next, checkpoint } = flight;
                        const state = frameState(next, note);
                        const pending = state.pending;
                        if (checkpoint && (active?.host !== host || pending?.step.id !== next.step.id ||
                            pending.direction !== next.direction || pending.checkpoint !== checkpoint)) {
                            note?.('host-frame-checkpoint');
                            return false;
                        }
                        return await fenced(next, flight.diagnostic, note) &&
                            fencePredicateFact(note, 'host-frame-in-flight', host.flight === flight) &&
                            fencePredicateFact(note, 'host-frame-journal-head', frameState(next, note).head === state.head);
                    }, async verifyCommittedRelease() {
                        const flight = host.flight;
                        const head = committedReleaseHead;
                        if (!head) return undefined; // Precommit and rollback use the normal frame fence.
                        if (flight?.action !== 'release' || !ownsNodes() || revoked ||
                            host.failed || host.closed || active || await reservation.verify() !== true) return false;
                        const state = current(flight.ctx);
                        return !revoked && ownsNodes() && host.flight === flight && !host.closed && !host.failed && !active &&
                            committedReleaseHead === head && state.status === 'applied' && !state.pending && state.head === head;
                    },
                }, note); }
                catch (err) { note?.('host-window-open-unavailable'); throw err; }
                finally { host.openNote = undefined; }
                await control(host, 'hold', ctx, undefined, note);
            }
            return true;
        })();
    }
    async function confirmHolds(ctx = { plan }) {
        need(hosts.size === writerRoster.length && !active && await fenced(ctx), lockError);
        await confirmIdlePeers(ctx);
        need(await fenced(ctx), lockError);
        return true;
    }
    async function confirmIdlePeers(ctx, diagnostic, note) {
        // The active peer checks its original flock inside each phase. Never
        // interleave a check frame into that peer's step state machine.
        for (const host of hosts.values()) if (active?.host !== host) {
            try { await control(host, 'check', ctx, diagnostic, note); }
            catch (err) {
                // A nested owner check can have refused a different peer.
                // Report this phase, not the frame recipient as the culprit.
                if (diagnostic === 'pre-ack') logMainFenceCheck('pre-ack-held-frames');
                throw err;
            }
        }
    }
    async function terminalFence(ctx) {
        await check('terminal-node-authority', () => need(!revoked && ownsNodes(), lockError));
        await check('terminal-reservation-authority', async () => need(await reservation.verify() === true, lockError));
        if (await terminalAuthority(ctx.plan) !== true) {
            logTerminalCheck('terminal-authority-result');
            throw error(lockError);
        }
        checkSync('terminal-node-authority', () => need(!revoked && ownsNodes(), lockError));
    }
    async function confirmTerminalHolds(ctx = { plan }) {
        checkSync('terminal-writer-roster', () => need(hosts.size === writerRoster.length && !active, lockError));
        await terminalFence(ctx);
        await check('terminal-host-hold', () => confirmIdlePeers(ctx));
        await terminalFence(ctx);
        return true;
    }
    async function releaseHolds(committed) {
        if (!committed) await confirmTerminalHolds();
        else checkSync('terminal-writer-roster', () => need(hosts.size === writerRoster.length && !active, lockError));
        for (const host of hosts.values()) {
            await check('terminal-host-release-ack', () => control(host, 'release'));
            await check('terminal-host-release-finish', () => host.channel.finish());
            host.closed = true;
        }
        return true;
    }
    function drainHolds() {
        revoked = true;
        return drain ??= Promise.allSettled([...hosts.values()].filter(host => host.channel && !host.closed)
            .map(async host => { await host.channel.abortAndDrain(); })).then(results => {
            if (results.some(result => result.status === 'rejected')) {
                reservation.blockHandback();
                return false;
            }
            return true;
        });
    }
    async function discardRead() {
        if (!active) return;
        const prior = active;
        need(prior.readAcknowledged && !prior.stopSent, lockError);
        await control(prior.host, 'discard-read', prior.ctx);
        active = undefined;
    }
    async function open(ctx, inverse) {
        const row = rows.get(ctx.step.id), host = hosts.get(row?.nodeId);
        need(!active && row && host);
        const rollback = ctx.direction === 'rollback', cfg = row.agentConfig;
        const sourceManaged = rollback && cfg ? cfg.successor : row.managed;
        const targetManaged = !rollback && cfg ? cfg.successor : row.managed;
        const desiredAgent = cfg && (rollback ? raw(inverse?.agent?.data, MAX_AGENT) : cfg.after);
        const beforeSha256 = cfg && (rollback ? cfg.digest : cfg.beforeSha256);
        if (rollback && cfg) need(sha(desiredAgent) === cfg.beforeSha256, drift);
        active = { row, host, ctx, sourceManaged, targetManaged, desiredAgent };
        const baseline = await readMainForDrift(row.nodeId, async () => {
            const result = image(await send(ctx, undefined, 'read', cfg ? { agentConfigTag: cfg.tag,
                agentConfigBeforeSha256: beforeSha256, agentConfigTarget: desiredAgent.toString('base64') } : undefined), true, !!cfg);
            active.readAcknowledged = true;
            return result;
        }, result => raw(result.data));
        if (cfg) need(baseline.agentConfig.sha256 === beforeSha256, drift);
        const latest = history(ctx, row);
        if (latest) need(equal(baseline, latest), drift);
        const expected = rollback ? raw(latest?.data) : row.before;
        need(sameTopology(raw(baseline.data), expected, sourceManaged), drift);
        need(await verifySnapshot(row.nodeId, 'before', baseline, ctx) === true);
        active.baseline = baseline;
        return baseline;
    }
    async function send(ctx, checkpoint, action, fields) {
        need(active && active.ctx.step.id === ctx.step.id && active.ctx.direction === ctx.direction);
        if (action === 'stop') active.stopSent = true;
        if (action === 'stop') {
            const diagnose = reason => {
                try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_stop.unknown', phase: 'agent-stop', reason })); }
                catch { /* Diagnostics do not change the journal outcome. */ }
            };
            try {
                const value = await frame(active.host, ctx, action, fields, checkpoint);
                if (value !== null) diagnose('invalid-stop-ack');
                return value;
            } catch (err) {
                const code = err?.code;
                diagnose(alwaysUnknown.has(code) ? code : code === 'REBUILD_MAIN_PROOF_UNCONFIRMED' ? 'invalid-reply'
                    : ['ETIMEDOUT','ESOCKETTIMEDOUT'].includes(code) ? 'transport-timeout' : 'no-confirmed-reply');
                throw err;
            }
        }
        return frame(active.host, ctx, action, fields, checkpoint);
    }
    function remember(ctx, err) {
        if (failure) return;
        let phase = null;
        try { phase = current(ctx).pending?.checkpoint ?? null; } catch { /* Journal authority lost. */ }
        const reason = alwaysUnknown.has(err?.code) ? err.code : 'REBUILD_MAIN_PROOF_UNCONFIRMED';
        const checks = reason === authorityReason && wireChecks.get(err);
        const checkId = reason === reconcileReason && phase === 'agent-reconcile' && wireReconcileChecks.get(err);
        failure = Object.freeze({ phase, reason, ...(checks && { checks }), ...(checkId && { checkId }) });
    }
    let verified, forwardDriftTicket, inverseDriftTicket;
    async function mark(nodeIds, source) {
        try { return await beginMainWrite(nodeIds, { source, operationId }); }
        catch (err) {
            failure ??= Object.freeze({ phase: null, reason: MARK_UNCONFIRMED });
            throw err;
        }
    }
    const executor = createScopedCutoverExecutor({ journal, adapter: {
        async verifyFence(ctx, diagnostic, note) {
            if (!await fenced(ctx, diagnostic, note)) return false;
            try {
                await acquire(ctx, note);
                await confirmIdlePeers(ctx, diagnostic, note);
                return await fenced(ctx, diagnostic, note);
            } catch (err) {
                if (err?.code === 'SSH_HELD_DRAIN_UNCONFIRMED') reservation.blockHandback();
                remember(ctx, err);
                return false;
            }
        },
        async capture(ctx) {
            try {
                const baseline = await open(ctx);
                // Use the first existing checked MAIN read, under all writer
                // holds. Later peers keep their stock read/STOP order; do not
                // wait for their individual read to invalidate their baseline.
                if (ctx.step.id === steps[0].id) forwardDriftTicket = await mark(writerRoster,
                    active.row.agentConfig ? 'membership' : 'apply');
                return { before: seal(ctx, 'before', bytes(baseline)), desired: seal(ctx, 'desired', active.row.after) };
            } catch (err) { remember(ctx, err); await discardRead(); throw err; }
        },
        async captureMainPublication(ctx) {
            const target = active?.target;
            need(target, drift);
            const capture = await send(ctx, 'agent-stop', 'capture', { target: target.toString('base64') });
            need(own(capture, ['before', 'desired']));
            const { row, baseline, sourceManaged, targetManaged, desiredAgent } = active;
            const cfg = row.agentConfig;
            const { main: before, agent } = publicationBefore(capture.before, !!cfg);
            const { main: desired, agent: next } = publicationDesired(capture.desired, !!cfg);
            const source = separated(raw(before.data), sourceManaged), result = separated(desired, targetManaged);
            need(equal(before.metadata, baseline.metadata) && sameTopology(raw(before.data), raw(baseline.data), sourceManaged) &&
                sameTopology(desired, target, targetManaged), drift);
            if (cfg) {
                const { data, ...pin } = agent;
                need(equal({ sha256: sha(raw(data, MAX_AGENT)), ...pin }, baseline.agentConfig) && next.equals(desiredAgent), drift);
                const { primary, flows } = agentRoster(next);
                need(targetManaged.every((tag, i) => {
                    const j = sourceManaged.indexOf(tag);
                    const expected = j >= 0 ? source.clients[j] : source.clients[sourceManaged.indexOf(primary)].map(({ id, email }) => ({
                        id, email, level: 0, ...(flows.get(tag) ? { flow: flows.get(tag) } : {}),
                    }));
                    return equal(result.clients[i], expected);
                }), drift);
            } else need(equal(result.clients, source.clients), drift);
            return { before: seal(ctx, pub(ctx, 'before'), bytes(cfg ? { ...before, agentConfig: agent } : before)),
                desired: seal(ctx, pub(ctx, 'desired'), cfg ? bytes({ data: capture.desired.data, agentConfig: capture.desired.agentConfig }) : desired) };
        },
        async dispatch(ctx, submit) {
            verified = inverseDriftTicket = undefined;
            const cfg = rows.get(ctx.step.id).agentConfig;
            try {
                if (ctx.direction === 'rollback') {
                    progress?.inverse?.(displayName?.(rows.get(ctx.step.id).nodeId), order.get(ctx.step.id), steps.length);
                    const original = ctx.history.confirmed.find(entry => entry.step.id === ctx.step.id);
                    const inverse = publicationBefore(json(reopen(ctx, 'publication-forward-before', original?.publication?.before)), !!cfg);
                    await open(ctx, inverse);
                    active.target = raw(inverse.main.data);
                    need(sameTopology(active.target, active.row.before, active.row.managed), drift);
                    // A fresh inverse can also flush MAIN at STOP. It needs
                    // its own revision even when this host finished forward.
                    inverseDriftTicket = await mark([active.row.nodeId], cfg ? 'membership' : 'apply');
                } else {
                    need(equal(active.baseline, image(json(reopen(ctx, 'before', ctx.artifacts.before)), true, !!cfg)), drift);
                    active.target = reopen(ctx, 'desired', ctx.artifacts.desired);
                    need(active.target.equals(active.row.after), drift);
                }
                return await submit(async checkpoint => {
                    // Only the original checkpoint can advance protocol
                    // authority. A successful trace here means the panel
                    // got and checked that phase reply, not a durable ACK of
                    // the transition or a business COMMIT.
                    const traced = !progress || ctx.direction !== 'forward' ? checkpoint : async (phase, predecessor, action) => {
                        trace(ctx, phase);
                        const reply = await checkpoint(phase, predecessor, action);
                        return reply;
                    };
                    let written, restarted;
                    let prev = await traced('agent-stop', null, async current =>
                        need(await send(current, 'agent-stop', 'stop') === null));
                    prev = await traced('main-publication', prev, async current => {
                        const before = reopen(current, pub(current, 'before'), current.publication.before);
                        const desired = reopen(current, pub(current, 'desired'), current.publication.desired);
                        written = image(await send(current, 'main-publication', 'publish', { beforeSha256: sha(before), desiredSha256: sha(desired) }), false, !!cfg);
                        const { main: old, agent } = publicationBefore(json(before), !!cfg);
                        const target = cfg ? publicationDesired(json(desired), true) : { main: desired };
                        need(raw(written.data).equals(target.main) && equal(written.metadata, old.metadata) &&
                            !equal(written.generation.slice(0, 2), old.generation.slice(0, 2)), drift);
                        if (cfg) need(written.agentConfig.sha256 === sha(target.agent) && equal(written.agentConfig.metadata, agent.metadata) &&
                            !equal(written.agentConfig.generation.slice(0, 2), agent.generation.slice(0, 2)), drift);
                    });
                    prev = await traced('xray-restart', prev, async current => {
                        restarted = image(await send(current, 'xray-restart', 'restart'), true, !!cfg);
                        const { xray, ...main } = restarted;
                        need(equal(main, written) && xray[1] !== active.baseline.xray[1]);
                    });
                    prev = await traced('agent-start', prev, async current =>
                        need(await send(current, 'agent-start', 'start') === null));
                    return traced('agent-reconcile', prev, async current => {
                        const settled = image(await send(current, 'agent-reconcile', 'reconcile'), true, !!cfg);
                        need(equal(settled, restarted), drift);
                        const nodeId = active.row.nodeId;
                        const readSyncJournal = checkId => {
                            try { return journal.read(plan.scope); }
                            catch (err) { logMainFenceCheck(checkId); throw err; }
                        };
                        const verifySyncFence = async target => {
                            const state = readSyncJournal('sync-journal-read');
                            return fenceFact('sync-journal-plan', !!fact(state, current)) &&
                                fenceFact('sync-journal-step', state.pending?.step.id === ctx.step.id) &&
                                fenceFact('sync-journal-direction', state.pending.direction === ctx.direction) &&
                                fenceFact('sync-journal-checkpoint', state.pending.checkpoint === 'agent-reconcile') &&
                                await fenced(current, 'sync') &&
                                await fenceProbe('sync-agent-endpoint', async () => await verifyAgentEndpoint(nodeId, target, settled, current) === true) &&
                                await fenced(current, 'sync') &&
                                fenceFact('sync-journal-head', readSyncJournal('sync-journal-reread')?.head === state.head);
                        };
                        let payloadProofs = 0, provedUsers;
                        const ack = await syncNodeUsers(nodeId, { verifyFence: verifySyncFence,
                            async verifyPayload(target, users) {
                                if (!fenceFact('sync-payload-immutable', Array.isArray(users) && Object.isFrozen(users) && users.every(Object.isFrozen)) ||
                                    !fenceFact('sync-payload-identity', payloadProofs <= 1 && (payloadProofs !== 1 || provedUsers === users)) ||
                                    !await verifySyncFence(target)) return false;
                                const flows = await fenceProbe('sync-agent-managed-flows', () => readAgentManagedFlows(nodeId, target, settled, current));
                                let noop;
                                try { noop = stockSyncIsNoop(raw(settled.data), active.targetManaged, flows, users); }
                                catch (err) { logMainFenceCheck('sync-payload-noop'); throw err; }
                                if (!fenceFact('sync-payload-noop', noop) || !await verifySyncFence(target)) return false;
                                provedUsers = users;
                                payloadProofs++;
                                return true;
                            },
                        });
                        need(fenceFact('sync-zero-delta-ack', payloadProofs === 2 && own(ack, ['added', 'removed', 'errors', 'total']) &&
                            ack.errors === 0 && ack.added === 0 && ack.removed === 0 && ack.total === provedUsers.length),
                            'REBUILD_NODE_USER_SYNC_UNCONFIRMED');
                        verified = image(await send(current, 'agent-reconcile', 'verify'), true, !!cfg);
                        need(equal(verified, settled), drift);
                        const host = active.host;
                        active = undefined;
                        // The idle check joins local step disposal but does not
                        // release the operation's original host flock.
                        await control(host, 'check', current);
                        return verified;
                    });
                });
            } catch (err) {
                remember(ctx, err);
                if (active && !active.stopSent) await discardRead();
                throw err;
            }
        },
        async verify(ctx, reply) {
            if (ctx.direction === 'forward') trace(ctx, 'verify');
            const nodeId = rows.get(ctx.step.id).nodeId;
            need(verified && reply === verified && await confirmHolds(ctx) &&
                await verifySnapshot(nodeId, 'after', verified, ctx) === true && await confirmHolds(ctx));
            const confirmed = seal(ctx, 'confirmed', bytes(verified));
            const ticket = ctx.direction === 'rollback' ? inverseDriftTicket
                : ctx.step.id === lastForward.get(nodeId) && forwardDriftTicket;
            if (ticket) await confirmMainWrite(ticket, nodeId, raw(verified.data), 'readback');
            if (ctx.direction === 'rollback') progress?.success?.();
            return confirmed;
        },
        async prove(ctx) {
            progress?.advance?.('traffic');
            return await confirmHolds(ctx) && await prove(ctx) === true && await confirmHolds(ctx);
        },
        async verifyTerminal(ctx) {
            if (ctx.direction === 'forward') progress?.advance?.('verify');
            const latest = checkSync('terminal-reopen-step-acks', () => {
                const latest = new Map();
                for (const entry of [...ctx.confirmed, ...ctx.restored]) {
                    latest.set(rows.get(entry.step.id).nodeId, readConfirmed(entry));
                }
                return latest;
            });
            await confirmTerminalHolds(ctx);
            const evidence = await verifyTerminal(ctx, latest);
            await confirmTerminalHolds(ctx);
            if (evidence === false) {
                logTerminalCheck('terminal-proof-mismatch');
                return false;
            }
            const pin = checkSync('terminal-seal-proof', () => {
                need(Buffer.isBuffer(evidence) && evidence.length > 0);
                return seal(ctx, 'confirmed', evidence);
            });
            terminal = { ctx, pin, latest };
            return pin;
        },
        observe,
    } });
    try {
        const result = await executor.execute(plan);
        fencePredicate = result.fencePredicate;
        if (result.status === 'applied' || result.status === 'rolled-back') {
            const readTerminal = expectedHead => checkSync('terminal-journal-proof', () => {
                const state = current({ plan }, true);
                need(terminal && equal(state.terminalProof, terminal.pin) && state.status === result.status && !state.pending &&
                    (expectedHead === undefined || state.head === expectedHead));
                return state;
            });
            const final = readTerminal();
            const reopenTerminal = () => checkSync('terminal-reopen-proof', () => reopen(terminal.ctx, 'confirmed', final.terminalProof));
            const exactTail = () => {
                readTerminal(final.head);
                reopenTerminal();
                return true;
            };
            reopenTerminal();
            const pins = checkSync('terminal-publication-pins', () =>
                new Map([...terminal.latest].map(([node, snapshot]) => [node, sha(raw(snapshot.data))])));
            await confirmTerminalHolds();
            if (result.status === 'applied') progress?.advance?.('settle');
            const settled = await settle(result.status, pins, plan, confirmTerminalHolds);
            checkSync('terminal-settlement-result', () => need(settled === true));
            await reservation.settle(async () => {
                const committed = result.status === 'applied';
                if (committed) {
                    // A terminal host receipt alone never grants this phase.
                    // It is entered only by the original acknowledged publisher.
                    await verifyPublication(result.status);
                    exactTail();
                    committedReleaseHead = final.head;
                }
                try { await releaseHolds(committed); }
                finally {
                    committedReleaseHead = undefined;
                    if (committed) warnCommittedPeers?.();
                }
                await verifyPublication(result.status);
                if (!committed) await terminalFence({ plan });
                return exactTail();
            }, async () => {
                // The original writer has finished and readers are closed.
                // No host I/O here: only the exact stored business result
                // and durable terminal tail can authorize deletion now.
                exactTail();
                await verifyPublication(result.status);
                return exactTail();
            });
            if (result.status === 'applied') progress?.advance?.('finish');
        } else if (result.status === 'not-dispatched' && readMainCutover(journal, identity).noDispatch) {
            const final = current({ plan });
            await reservation.settleNoDispatch(journal, final.head, async () => {
                // Failed host checks need not answer another control frame.
                // Join the original LOCAL writer; only the journal (not
                // disconnect or a host status) proves zero dispatch.
                return await drainHolds() && ownsNodes();
            });
        } else throw unresolved(failure, fencePredicate);
        return { ...result, failure: failure ?? null };
    } catch (err) {
        remember({ plan }, err);
        throw unresolved(failure, fencePredicate);
    } finally {
        await drainHolds();
    }
}

function readMainOpening(data) {
    const snapshot = image(json(data), true);
    const config = raw(snapshot.data);
    return { bytes: config, config: json(config) };
}

module.exports = { runJournaledMainApply, normalizeAgentConfig, stockSyncIsNoop, mainPlanDigest, readMainOpening, sameTopology };
