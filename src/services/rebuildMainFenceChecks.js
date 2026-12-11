'use strict';

const { mainObserveDetailForError } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const peerFencePredicates = new Map([
    ['closed', 'panel-peer-closed'], ['attested', 'panel-peer-attestation'],
    ['runtimeUnsafe', 'panel-peer-runtime-safe'], ['binding', 'panel-peer-binding-unproved'],
    ['connection', 'panel-peer-connection-unproved'],
]);

// Durable and public vocabulary. An unavailable input is not a false fact.
// Do not add wire values, error properties, peer IDs or a historical default.
const fencePredicates = new Set([
    'panel-cutover-live-before', 'panel-cutover-nodes-before', 'panel-cutover-live-after', 'panel-cutover-nodes-after',
    'lock-cutover-reservation', 'lock-cutover-reservation-unavailable',
    'panel-cutover-authority', 'panel-cutover-authority-unavailable',
    'panel-lock-authority', 'panel-lock-authority-unavailable', 'panel-lock-nodes', 'panel-lock-root',
    'panel-provider-authority', 'panel-provider-authority-unavailable', 'panel-peer-authority', 'panel-peer-authority-unavailable',
    ...peerFencePredicates.values(),
    'authority-env-before', 'authority-scope-cas', 'authority-scope-cas-unavailable',
    'authority-apply-binding', 'authority-apply-binding-unavailable', 'authority-env-after',
    'host-window-open-unavailable', 'host-hold', 'host-hold-unavailable', 'host-held-check', 'host-held-check-unavailable',
    'host-frame-ready', 'host-frame-journal', 'host-frame-journal-unavailable', 'host-frame-checkpoint',
    'host-frame-in-flight', 'host-frame-journal-head',
]);
const projectFencePredicate = value => fencePredicates.has(value) ? value : undefined;
function fencePredicateFact(note, id, value) {
    if (!value) note?.(id);
    return value;
}

// Keep the usual C3DIAG event/checkId envelope; this additional field is
// emitted only for the exact invocation that produced the journal stop.
function logFencePredicate(value) {
    const fencePredicate = projectFencePredicate(value);
    if (!fencePredicate) return;
    try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_fence.refused', checkId: fencePredicate, fencePredicate })); }
    catch { /* Diagnostics must not change settlement. */ }
}

// Only source-defined IDs cross this log boundary; never log the exception or
// the value being checked. Keep both false and thrown errors unchanged.
function logMainFenceCheck(checkId, error) {
    const observation = checkId === 'observe-transport' ? mainObserveDetailForError(error) : undefined;
    try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_fence.refused', checkId, ...observation })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

function fenceFact(checkId, value) {
    if (!value) logMainFenceCheck(checkId);
    return value;
}

async function fenceProbe(checkId, fn, note) {
    try { return fenceFact(checkId, fencePredicateFact(note, checkId, await fn())); }
    catch (err) { note?.(`${checkId}-unavailable`); logMainFenceCheck(checkId); throw err; }
}

const preAckPeerChecks = new Set(['closed', 'attested', 'runtimeUnsafe', 'binding', 'connection']);
function logPreAckPeer(nodeId, predicate) {
    if (typeof nodeId !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId)) return;
    try { require('../utils/logger').warn(JSON.stringify({
        event: 'rebuild.main_pre_ack.peer_refused', checkId: 'panel-peer-authority',
        nodeTail: nodeId.slice(-4), predicate: preAckPeerChecks.has(predicate) ? predicate : 'verify',
    })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

module.exports = { logMainFenceCheck, fenceFact, fenceProbe, logPreAckPeer, projectFencePredicate, fencePredicateFact, logFencePredicate,
    projectPeerFencePredicate: issue => peerFencePredicates.get(issue) };
