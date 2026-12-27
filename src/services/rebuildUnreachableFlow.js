'use strict';

const { createHash, randomBytes, randomUUID } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { withNodes, nodeLockVerifier } = require('./rebuildLocks');
const { MAX_MAIN_PROOF_BYTES } = require('./rebuildSshLimits');

const TTL_MS = 120_000, MAX_TICKETS = 256, MAX_PREVIEWS = 8;
const MAX_SCOPE = 128, MAX_INVENTORY = 2048, MAX_ROWS = 50;
const ID = /^[a-f0-9]{24}(?![\s\S])/;
const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const ACTOR = /^[a-zA-Z0-9_.@-]{1,64}(?![\s\S])/;
const KIND = /^[a-zA-Z0-9_.:-]{1,128}(?![\s\S])/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/;
const invalid = 'REBUILD_INVALID_REQUEST', lost = 'REBUILD_LOCK_LOST';
const scopeUnproved = 'REBUILD_UNREACHABLE_SCOPE_UNPROVED', changed = 'REBUILD_PREVIEW_CHANGED';
const inUse = 'REBUILD_UNREACHABLE_IN_USE', invalidToken = 'REBUILD_UNREACHABLE_TOKEN_INVALID';
const dependenciesUnproved = 'REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE';
const probeUnknown = 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED', probeBusy = 'REBUILD_UNREACHABLE_PROBE_BUSY';
const applyUnknown = 'REBUILD_UNREACHABLE_APPLY_UNKNOWN', settlementUnknown = 'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN';
const commitCleanup = 'REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED';
const hostRefused = 'REBUILD_UNREACHABLE_HOST_REFUSED', applyRefused = 'REBUILD_UNREACHABLE_APPLY_REFUSED';
const closeLost = 'REBUILD_UNREACHABLE_OBSERVER_CLOSE_UNCONFIRMED';
const hostCloseLost = 'REBUILD_UNREACHABLE_HOST_CLOSE_UNCONFIRMED';
const hostOutcomeUnknown = 'REBUILD_UNREACHABLE_HOST_OUTCOME_UNKNOWN';

class Refusal extends Error {
    constructor(code) { super(code); this.code = code; }
}
const fail = code => { throw new Refusal(code); };
const need = (yes, code) => { if (!yes) fail(code); };
const match = (re, value) => typeof value === 'string' && re.test(value);
const plain = value => value != null && Object.getPrototypeOf(value) === Object.prototype;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const pin = value => sha(JSON.stringify(value));
const accepted = result => result === true || result === undefined;
const text = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max &&
    value.isWellFormed() && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
const roster = (items, max) => Array.isArray(items) && items.length <= max;
const nodeIdOf = value => value instanceof ObjectId ? value.toHexString() : value;
const settlementRefusals = new Set(['REBUILD_LINK_CHANGED', changed, inUse, lost,
    'REBUILD_UNREACHABLE_SETTLEMENT_INVALID', 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE']);
const hostRefusals = new Set([lost, changed, inUse, 'REBUILD_DISABLED', 'REBUILD_XRAY_VERSION_UNKNOWN',
    'REBUILD_L2TP_BINDING_MISMATCH', 'REBUILD_L2TP_BINDING_CHANGED', 'REBUILD_MAIN_AUTHORITY_UNPROVED',
    'REBUILD_UNREACHABLE_HOST_UNAVAILABLE', 'REBUILD_UNREACHABLE_HOST_UNSUPPORTED', 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE',
    ...['SCOPE_UNPROVED', 'DEPENDENCY', 'UNSUPPORTED_ROLES', 'APPLIED_UNPROVED', 'SHARED_TOPOLOGY',
        'SHARED_CREDENTIAL', 'PROJECTION_UNPROVED', 'PROFILE_UNPROVED', 'OBSERVATION_MISMATCH',
        'ARTIFACT_UNPROVED', 'LISTENER_SHARED', 'RULE_UNPROVED', 'REFERENCE_REMAINS', 'HOST_AUTHORITY_UNPROVED',
        'MAIN_HOST_AUTHORITY_UNPROVED', 'BRIDGE_RUNTIME_UNSUPPORTED', 'HOST_PREFLIGHT_UNPROVED',
        'HOST_PREIMAGE_CHANGED', 'HOST_SESSION_UNAVAILABLE'].map(s => `REBUILD_UNREACHABLE_${s}`)]);
const lockRefusals = new Set([lost, 'REBUILD_BUSY', 'REBUILD_LOCK_RELEASE_UNCONFIRMED', 'REBUILD_L2TP_ACCOUNT_APPLY_PENDING']);
const safeCode = (error, allowed, fallback) => allowed.has(error?.code) ? error.code : fallback;

function request(linkId, options, confirming) {
    const fields = confirming ? ['actor', 'sessionId', 'token', 'panelOnly'] : ['actor', 'sessionId'];
    need(match(ID, linkId) && plain(options) && Reflect.ownKeys(options).every(key => fields.includes(key) &&
        Object.hasOwn(Object.getOwnPropertyDescriptor(options, key), 'value')), invalid);
    const { actor, sessionId, token, panelOnly } = options;
    need(Object.hasOwn(options, 'actor') && match(ACTOR, actor) &&
        (!Object.hasOwn(options, 'sessionId') || text(sessionId, 256)), invalid);
    if (confirming) {
        need(Object.hasOwn(options, 'token') && match(SHA, token) &&
            (!Object.hasOwn(options, 'panelOnly') || typeof panelOnly === 'boolean'), invalid);
    }
    return { actor, principal: pin([actor, Object.hasOwn(options, 'sessionId') ? sessionId : null]), token,
        panelOnly: Object.hasOwn(options, 'panelOnly') && panelOnly === true };
}

function scopedSnapshot(value, linkId) {
    const { before, nodeIds, ends, graph, revision, inputDigest, consentDigest } = value ?? {};
    need(value?.linkId === linkId && Buffer.isBuffer(before) && before.length >= 5 && before.length <= 1024 * 1024 &&
        roster(ends, 2) && ends.length === 2 && roster(nodeIds, MAX_SCOPE) && nodeIds.length >= 2 &&
        roster(graph?.nodes, MAX_INVENTORY) && roster(graph?.links, MAX_INVENTORY) &&
        (revision !== undefined || inputDigest !== undefined) &&
        (revision === undefined || text(revision, 256) || Number.isSafeInteger(revision) && revision >= 0) &&
        (inputDigest === undefined || match(SHA, inputDigest)) &&
        (consentDigest === undefined || match(SHA, inputDigest) && match(SHA, consentDigest)), scopeUnproved);
    const ids = [...nodeIds].sort();
    need(ids.every(id => match(ID, id)) && new Set(ids).size === ids.length, scopeUnproved);
    const sortedEnds = ['source', 'target'].map(side => {
        const end = ends.find(end => end?.side === side);
        need(match(ID, end?.nodeId) && ids.includes(end.nodeId) && text(end.name, 128) &&
            end.node && typeof end.node === 'object' && !Array.isArray(end.node) &&
            (end.node._id === undefined || nodeIdOf(end.node._id) === end.nodeId), scopeUnproved);
        return { nodeId: end.nodeId, side, name: end.name, node: end.node };
    });
    const [source, target] = sortedEnds.map(e => e.nodeId);
    const bytes = Buffer.from(before);
    let row;
    try { row = BSON.deserialize(bytes, { promoteValues: false, bsonRegExp: true }); }
    catch { fail(scopeUnproved); }
    need(source !== target && [row._id, row.portalNode, row.bridgeNode].every(id => id instanceof ObjectId) &&
        [linkId, source, target].every((id, i) => id === [row._id, row.portalNode, row.bridgeNode][i].toHexString()) &&
        BSON.serialize(row).equals(bytes), scopeUnproved);
    // `revision`/`inputDigest` pins the complete private inputs, not just the
    // anchor's display revision. Independently bind the exact raw CAS operand.
    const beforeSha256 = sha(bytes);
    const identity = [linkId, ids, sortedEnds.map(({ nodeId, side, name }) => [nodeId, side, name]), revision ?? null];
    const scopeSha256 = pin([...identity, inputDigest ?? null, beforeSha256]);
    // The stock consent digest already includes the selected link. This pin
    // is used only before the first locked capture, never as a CAS operand.
    const consentSha256 = consentDigest === undefined ? scopeSha256 : pin([...identity, consentDigest]);
    return { before: bytes, beforeSha256, scopeSha256, consentSha256, nodeIds: Object.freeze(ids), ends: sortedEnds, graph };
}

function dependenciesView(rows) {
    need(roster(rows, MAX_ROWS), dependenciesUnproved);
    return Array.from(rows, row => {
        need(plain(row) && match(KIND, row.kind), dependenciesUnproved);
        const view = { kind: row.kind };
        if (row.id !== undefined) {
            need(match(ID, row.id) || ['pending', 'singleton'].includes(row.id), dependenciesUnproved);
            view.id = row.id;
        }
        for (const key of ['name', 'label']) if (row[key] !== undefined) {
            need(text(row[key], 128), dependenciesUnproved);
            view[key] = row[key];
        }
        return view;
    });
}

const WARNING_KINDS = new Set(['relay-exit-retained', 'relay-exit-lost', 'relay-exit-partial', 'relay-exit-uncertain', 'relay-draft-unchanged']);
function warningsView(rows, nodeIds) {
    need(roster(rows, MAX_ROWS), dependenciesUnproved);
    const seen = new Set();
    return Array.from(rows, row => {
        need(plain(row) && WARNING_KINDS.has(row.kind) && match(ID, row.nodeId) && nodeIds.includes(row.nodeId)
            && !seen.has(row.nodeId) && text(row.nodeName, 128), dependenciesUnproved);
        const { kind, nodeId, nodeName } = row;
        seen.add(nodeId);
        return { kind, nodeId, nodeName };
    }).sort((a, b) => a.nodeId.localeCompare(b.nodeId));
}

function inspectPlan(plan, nodeId) {
    const unproved = 'REBUILD_UNREACHABLE_PROFILE_UNPROVED';
    need(plan?.nodeId === nodeId && roster(plan.changes, MAX_ROWS) && plan.changes.length > 0, unproved);
    const changes = Array.from(plan.changes, row => {
        need(plain(row) && ['relay', 'bridge'].includes(row.role) && ['main', 'bridge'].includes(row.profile) &&
            ['inbound', 'outbound', 'routing-rule'].includes(row.type), unproved);
        const view = { role: row.role, profile: row.profile, type: row.type };
        for (const key of ['tag', 'outboundTag']) if (row[key] !== undefined) {
            need(match(KIND, row[key]), unproved);
            view[key] = row[key];
        }
        if (row.inboundTags !== undefined) {
            need(roster(row.inboundTags, MAX_ROWS) && [...row.inboundTags].every(tag => match(KIND, tag)), unproved);
            view.inboundTags = [...row.inboundTags];
        }
        return view;
    });
    const images = [plan.baseline, plan.candidate].map(pair => ['main', 'bridge'].map(profile => {
        const { bytes, sha256 } = pair?.[profile] ?? {};
        need(match(SHA, sha256) && typeof bytes === 'string' && bytes.length > 0 && bytes.length <= MAX_MAIN_PROOF_BYTES &&
            bytes.isWellFormed() && Buffer.byteLength(bytes) <= MAX_MAIN_PROOF_BYTES && sha(bytes) === sha256, unproved);
        return sha256;
    }));
    need(images[0].some((digest, i) => digest !== images[1][i]), unproved);
    const generation = plan.generation;
    need(generation === undefined || match(SHA, generation), unproved);
    return { changes, planSha256: pin([nodeId, images, generation ?? null, changes]) };
}

/**
 * Share a single flow per panel runtime. preview(linkId, {actor, sessionId?});
 * confirm(linkId, {actor, sessionId?, token, panelOnly?}). Authenticated actor
 * and optional session ID are server-supplied; route validates the raw body.
 * snapshot must provide complete, bounded and read-only admission inputs, and
 * a pinned revision/inputDigest covering the inventory, endpoint identities,
 * probe inputs and planner inputs, including for panel-only. An optional
 * consentDigest covers the same inputs except allowlisted health observations;
 * after locked capture only exact inputs are accepted. If any of these cannot
 * be proved, snapshot throws. All dependency writers must honor the exclusion.
 * probe returns exactly 'reachable' or 'unreachable' after disposing its own
 * observer. Without openHost, removal is panel-only and a reachable endpoint
 * is returned only as a hint for a separate stock Preview/Apply.
 * An injected openHost is read-only until apply; it owns cleanup if open fails
 * (report HOST_CLOSE_UNCONFIRMED if that cleanup is not acknowledged).
 * Its plan may also pin a SHA-256 `generation` for the exact host preimage.
 * Host apply MUST await beforeEffect() before first possible mutating dispatch
 * (including staging), use verify at handoffs, and return true only after its
 * original ACK + independent profile/runtime isolation proof. close must drain
 * the original observer/writer, never retry/compensate a mutation.
 * persistIntent(record, {verify, retain}) returns true only on acknowledged
 * durable publication, never inferred from a later lookup. Bind records to the
 * original owner and operationId, no TTL while pending, no replay/adoption.
 * Phases: apply-intent (one-side only) -> settlement-intent -> settled; certain
 * panel-only pre-COMMIT refusals finalize as refused. Persist no secrets or raw
 * inputs. The original non-stale singleton is retained on ambiguity; recovery
 * is not provided here. settle is the existing createUnreachableSettlement API.
 */
function createUnreachableFlow({ locks, gate, snapshot, probe, getDependencies, openHost, settle, invalidate,
    persistIntent, mongoOnlyPanel = false, clock = () => performance.now() }) {
    if (![locks?.run, gate, snapshot, probe, getDependencies, settle, invalidate, persistIntent, clock]
        .every(fn => typeof fn === 'function') || (openHost !== undefined && typeof openHost !== 'function')) {
        throw new TypeError('Incomplete unreachable removal adapters');
    }
    const tickets = new Map();
    let previews = 0;

    async function enabled() {
        try { if (accepted(await gate())) return; } catch { /* Admission fails closed. */ }
        fail('REBUILD_DISABLED');
    }
    async function capture(linkId, session) {
        try { return scopedSnapshot(await snapshot(linkId, session ? { session } : {}), linkId); }
        catch (error) {
            fail(error instanceof Refusal ? error.code : safeCode(error, new Set(['REBUILD_LINK_NOT_FOUND', 'REBUILD_LINK_CHANGED', scopeUnproved]), scopeUnproved));
        }
    }
    async function classify(scope) {
        const observed = await Promise.allSettled(scope.ends.map(async ({ node }) => probe(node)));
        if (observed.some(result => result.status !== 'fulfilled' || !['reachable', 'unreachable'].includes(result.value))) {
            fail(observed.every(result => result.status === 'fulfilled' ? ['reachable', 'unreachable'].includes(result.value) :
                result.reason?.code === probeBusy) ? probeBusy : probeUnknown);
        }
        const skipped = scope.ends.filter((_, index) => observed[index].value === 'unreachable')
            .map(({ nodeId, side, name }) => ({ nodeId, side, name }));
        return { skipped, mode: ['ordinary', 'one-side', 'panel-only'][skipped.length],
            reachable: skipped.length === 1 ? scope.ends.find(end => end.nodeId !== skipped[0].nodeId) : undefined };
    }
    async function dependenciesFor(linkId, scope, session) {
        try {
            const result = await getDependencies({ linkId, nodeIds: scope.nodeIds, session });
            // Older injected scanners return only the dependency array.
            if (Array.isArray(result)) return { dependencies: dependenciesView(result), warnings: [] };
            need(plain(result), dependenciesUnproved);
            return { dependencies: dependenciesView(result.dependencies), warnings: warningsView(result.warnings, scope.nodeIds) };
        }
        catch { fail(dependenciesUnproved); }
    }
    async function readHost(side, scope, linkId, verify, use, onCloseLost) {
        let host, result, failure;
        try {
            await verify();
            // The dependency scanner, not snapshot metadata, certifies clear.
            host = await openHost(side.node, { verify, graph: { ...scope.graph, dependencies: Object.freeze([]) }, linkId });
            need(typeof host?.close === 'function' && typeof host?.apply === 'function', hostRefused);
            result = await use(host, inspectPlan(host.plan, side.nodeId));
        } catch (error) {
            if (error?.code === hostCloseLost) { onCloseLost?.(); failure = new Refusal(closeLost); }
            else failure = error instanceof Refusal ? error : new Refusal(safeCode(error, hostRefusals, hostRefused));
        }
        if (host != null) {
            try { need(accepted(await host.close()), closeLost); }
            catch { onCloseLost?.(); failure ??= new Refusal(closeLost); }
        }
        if (failure) throw failure;
        return result;
    }
    const prune = now => { for (const [token, ticket] of tickets) if (now >= ticket.expires) tickets.delete(token); };

    async function preview(linkId, options, progress) {
        const { principal } = request(linkId, options, false);
        need(previews < MAX_PREVIEWS, probeBusy);
        previews++;
        try {
            await enabled();
            const scope = await capture(linkId);
            progress?.advance?.('probe-endpoints');
            const { mode, skipped, reachable } = await classify(scope);
            const skippedIds = skipped.map(end => end.nodeId);
            const report = { mode, linkId, skipped, changes: [], dependencies: [],
                ...(!openHost && reachable && { skipped: skippedIds,
                    skippedEndpoints: skipped.map(({ nodeId, name }) => ({ nodeId, name })),
                    applyNodeId: reachable.nodeId, applyNodeName: reachable.name }) };
            if (mode === 'ordinary') {
                progress?.plan?.(['probe-endpoints', 'finish']);
                progress?.advance?.('finish');
                return report;
            }
            progress?.advance?.('recheck');
            const { dependencies, warnings } = await dependenciesFor(linkId, scope);
            report.dependencies = dependencies;
            if (warnings.length) report.warnings = warnings;
            if (report.dependencies.length) return report;
            const verify = async () => {
                need((await capture(linkId)).consentSha256 === scope.consentSha256, changed);
                await enabled();
                return true;
            };
            const inspectHost = openHost && reachable;
            progress?.plan?.(['recheck', ...(inspectHost ? ['profiles', 'recheck'] : []), 'finish']);
            if (inspectHost) progress?.advance?.('profiles', reachable.name);
            const plan = inspectHost ? await readHost(reachable, scope, linkId, verify, (_, observed) => observed) : undefined;
            if (plan) report.changes = plan.changes;
            if (inspectHost) progress?.advance?.('recheck');
            await verify();
            const now = clock();
            prune(now);
            need(tickets.size < MAX_TICKETS, probeBusy);
            // Never store a host/channel, profile, inventory card, or BSON in a ticket.
            const token = randomBytes(32).toString('hex');
            tickets.set(token, { principal, expires: now + TTL_MS, linkId, mode, nodeIds: scope.nodeIds,
                consentSha256: scope.consentSha256, warningsSha256: pin(warnings), skipped: skippedIds,
                applyNodeId: reachable?.nodeId, planSha256: plan?.planSha256 });
            progress?.advance?.('finish');
            return { ...report, token };
        } finally { previews--; }
    }

    async function confirm(linkId, options, progress) {
        const { actor, principal, token, panelOnly } = request(linkId, options, true);
        prune(clock());
        const ticket = tickets.get(token);
        need(ticket && ticket.linkId === linkId && ticket.principal === principal &&
            (ticket.mode === 'panel-only') === panelOnly, invalidToken);
        tickets.delete(token); // Exact consumption before the first await (including lock contention).
        await enabled();
        const operationId = randomUUID();
        const mongoOnly = mongoOnlyPanel === true && openHost === undefined && ticket.mode === 'panel-only';
        let committed = false;
        try {
            const outcome = await locks.run(async (ownerVerify, retain) => withNodes(ticket.nodeIds, async () => {
                need(typeof ownerVerify === 'function' && typeof retain === 'function', lost);
                const proof = require('./rebuildMongoOnlyLocks').mongoOnlyWriter(retain);
                need(!mongoOnly || proof, lost);
                const nodeFences = ticket.nodeIds.map(nodeLockVerifier);
                let phase, closeUnconfirmed = false;
                const verify = async () => {
                    await enabled();
                    try { if (accepted(await ownerVerify()) && nodeFences.every(owns => owns())) return true; }
                    catch { /* Do not leak lock-store errors. */ }
                    fail(lost);
                };
                const freshTicket = () => need(clock() < ticket.expires, invalidToken);
                const checkedCapture = async (session, compare) => {
                    await verify();
                    const scope = await capture(linkId, session);
                    need(compare(scope), changed);
                    await verify();
                    return scope;
                };
                const unused = async (scope, session) => {
                    const { dependencies, warnings } = await dependenciesFor(linkId, scope, session);
                    if (dependencies.length) return false;
                    need(pin(warnings) === ticket.warningsSha256, changed);
                    return true;
                };
                try {
                    freshTicket();
                    progress?.advance?.('recheck');
                    const scope = await checkedCapture(undefined, scope => scope.consentSha256 === ticket.consentSha256);
                    require('./rebuildInFlight').noteNodes(ticket.nodeIds);
                    // Once locked, demand the full confirmed BSON image at
                    // every host/transaction checkpoint, even for telemetry.
                    const current = session => checkedCapture(session, value => value.scopeSha256 === scope.scopeSha256);
                    progress?.advance?.('probe-endpoints');
                    const { mode, skipped, reachable } = await classify(scope);
                    const skippedIds = skipped.map(end => end.nodeId);
                    need(mode === ticket.mode && reachable?.nodeId === ticket.applyNodeId &&
                        skippedIds.length === ticket.skipped.length && skippedIds.every((id, i) => id === ticket.skipped[i]), changed);
                    progress?.advance?.('recheck');
                    need(await unused(await current()), inUse);
                    const writerEnd = openHost && reachable;
                    progress?.plan?.(['recheck', ...(writerEnd ? ['profiles', 'publish'] : []), 'settle', 'finish']);
                    // For settlement and audit, `skipped` means no host cleanup
                    // was done, not that the endpoint was necessarily offline.
                    const cleanupSkipped = writerEnd ? skippedIds : scope.ends.map(end => end.nodeId);
                    const operation = Object.freeze({ version: 1, operationId, action: 'remove-unreachable',
                        linkId, nodeIds: ticket.nodeIds, skipped: Object.freeze(cleanupSkipped), mode: writerEnd ? mode : 'panel-only',
                        beforeSha256: scope.beforeSha256, scopeSha256: scope.scopeSha256,
                        ...(ticket.planSha256 && { planSha256: ticket.planSha256 }) });
                    const record = async (next, { auditId, beforePublish } = {}) => {
                        await verify();
                        beforePublish?.();
                        phase = next; // Lost intent acknowledgement is not permission to dispatch or to clear it.
                        const row = Object.freeze({ ...operation, phase, ...(auditId && { auditId }) });
                        // The new pending/committed Mongo proof is the only
                        // persistent intent for this lane. Leave the original
                        // remote-capable phases and recovery format alone.
                        if (!proof) need(await persistIntent(row, { verify, retain }) === true, lost);
                        await verify();
                    };
                    const verifyHost = async () => { await current(); return true; };
                    if (writerEnd) progress?.advance?.('profiles', writerEnd.name);
                    if (writerEnd) await readHost(writerEnd, scope, linkId, verifyHost, async (host, plan) => {
                        need(plan.planSha256 === ticket.planSha256, changed);
                        let live = true, task, granted = false, duplicate = false;
                        const mayGrant = () => {
                            need(live && !duplicate, applyUnknown);
                            freshTicket();
                        };
                        const beforeEffect = () => {
                            if (!live || task) {
                                duplicate = true;
                                const rejected = Promise.reject(new Refusal(applyUnknown));
                                rejected.catch(() => {});
                                return rejected;
                            }
                            task = (async () => {
                                mayGrant();
                                need(await unused(await current()), inUse);
                                await record('apply-intent', { beforePublish: mayGrant });
                                mayGrant();
                                granted = true;
                            })();
                            task.catch(() => {}); // Drain even a contract-violating detached caller.
                            return task;
                        };
                        try {
                            let ack;
                            try {
                                progress?.advance?.('publish', writerEnd.name);
                                ack = await host.apply({ beforeEffect, verify: verifyHost });
                            }
                            catch (error) {
                                fail(error instanceof Refusal ? error.code : [applyUnknown, hostOutcomeUnknown].includes(error?.code) ? applyUnknown :
                                    safeCode(error, hostRefusals, applyRefused));
                            }
                            need(ack === true && granted && !duplicate, applyUnknown);
                            await verify();
                        } finally {
                            live = false;
                            // If apply returned with the callback still in flight,
                            // revoke it and join before disposal or lock handback.
                            await task?.catch(() => {});
                        }
                    }, () => { closeUnconfirmed = true; });
                    if (writerEnd) phase = 'applied';
                    progress?.advance?.('settle');
                    need(await unused(await current()), inUse);
                    await record('settlement-intent', { beforePublish: writerEnd ? undefined : freshTicket });
                    let ack;
                    try {
                        ack = await settle({ before: scope.before, skipped: [...cleanupSkipped],
                            completed: writerEnd ? [writerEnd.nodeId] : [], operator: actor, verify,
                            assertUnused: session => unusedInTransaction(session), ...(proof && { proof }) });
                    } catch (error) {
                        if (error?.code === commitCleanup) { committed = true; fail(commitCleanup); }
                        if (!writerEnd && settlementRefusals.has(error?.code)) {
                            await record('refused');
                            return { refusal: error.code }; // Require acknowledged lock deletion before exposing it.
                        }
                        fail(settlementUnknown);
                    }
                    need(ack?.removed === true && ack.mode === (writerEnd ? 'one-sided' : 'panel-only') && match(UUID, ack.auditId),
                        settlementUnknown);
                    committed = true;
                    await record('settled', { auditId: ack.auditId });
                    return { outcome: writerEnd ? 'deleted' : 'panel-only', deleted: linkId,
                        ...(!writerEnd && reachable && { applyNodeId: reachable.nodeId }) };

                    async function unusedInTransaction(session) {
                        need(session != null, scopeUnproved);
                        return unused(await current(session), session);
                    }
                } catch (error) {
                    if (committed || phase || closeUnconfirmed || error?.code === applyUnknown) {
                        retain();
                        fail(committed ? commitCleanup : ['applied', 'settlement-intent', 'refused'].includes(phase) ? settlementUnknown :
                            phase || error?.code === applyUnknown ? applyUnknown : closeLost);
                    }
                    // A thrown callback error would mask an unacknowledged
                    // lock release. Project definite refusals only after run.
                    return { refusal: error instanceof Refusal ? error.code : scopeUnproved };
                }
            }), { allowStaleUnlock: false, ...(mongoOnly && { mongoOnly }), heldOperation: { kind: 'remove-unreachable', operationId } });
            if (outcome?.refusal) fail(outcome.refusal);
            progress?.advance?.('finish');
            return outcome;
        } catch (error) {
            if (committed) fail(commitCleanup);
            fail(error instanceof Refusal ? error.code : safeCode(error, lockRefusals, lost));
        } finally {
            if (committed) {
                try { await invalidate(); } catch { /* Cache disposal does not undo commit or authorize resubmission. */ }
            }
        }
    }

    return { preview, confirm };
}

module.exports = { createUnreachableFlow };
