'use strict';

const { nativeDetailForError } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const reasonKey = Symbol('main recovery refusal');
const nodeId = /^[a-f0-9]{24}(?![\s\S])/;
const fixed = new Set([
    'busy', 'evidence-missing', 'mismatch', 'release-unconfirmed', 'owner-head', 'owner-acquire', 'bridge-liveness',
    'prepare:callback', 'prepare:artifact-key', 'prepare:state', 'prepare:scope', 'prepare:cards', 'prepare:db-fence', 'prepare:transports',
    'prepare:accounts', 'prepare:core-versions', 'prepare:composition', 'prepare:tunnel-trust', 'prepare:profiles',
    'prepare:plan', 'prepare:direct', 'prepare:authority', 'prepare:bridge', 'prepare:bridge-contract',
    'bridge:open', 'bridge:apply-contract', 'bridge:close', 'history:read', 'history:chain', 'history:applied',
    'prepare:applied', 'business:settle', 'business:preimage',
    'receipt:read', 'receipt:terminal', 'receipt:terminal-read', 'receipt:recheck', 'release:dispatch',
    'resolve:entry', 'resolve:projection', 'resolve:unexpected',
]);
const nodeChecks = {
    observe: new Set(['shape', 'agent', 'loaded', 'node', 'snapshot', 'reply', 'exec', 'decode', 'wire-reply',
        'fence', 'proof', 'managed', 'profile', 'health', 'resample', 'drift']),
    pending: new Set(['duplicate', 'state', 'history']),
    start: new Set(['intent-position', 'unsafe']),
    bridge: new Set(['open-wire', 'preflight', 'before-apply', 'apply', 'after-apply']),
    receipt: new Set(['progress', 'intent', 'done', 'reconcile']),
    final: new Set(['image', 'authority']),
};

function projectRecoveryReason(value) {
    if (typeof value !== 'string' || value.length > 80) return;
    if (fixed.has(value)) return value;
    const [group, id, check, ...rest] = value.split(':');
    if (!nodeId.test(id ?? '') || rest.length) return;
    if ((group === 'observe-target' && check === undefined) ||
        (Object.hasOwn(nodeChecks, group) && nodeChecks[group].has(check))) return value;
}

function recoveryRefusal(reason, profiles) {
    return { [reasonKey]: projectRecoveryReason(reason) ?? 'resolve:unexpected', profiles };
}

function recoveryReason(error) {
    if (error?.[reasonKey]) return error[reasonKey];
    const detail = nativeDetailForError(error);
    if (!detail || !nodeId.test(detail.nodeId ?? '')) return;
    if (detail.code === 'MAIN_OBSERVE_TARGET') return `observe-target:${detail.nodeId}`;
    const nativeChecks = { MAIN_OBSERVE_EXEC: 'exec', MAIN_OBSERVE_REPLY: 'wire-reply', MAIN_OBSERVE_DECODE: 'decode' };
    const check = nativeChecks[detail.code];
    if (check) return `observe:${detail.nodeId}:${check}`;
}

function recoveryFailure(error, fallback) {
    if (error?.[reasonKey]) return error;
    const refusal = recoveryRefusal(recoveryReason(error) ?? fallback);
    // The bridge must still distinguish unjoined SSH teardown from a refusal.
    if (error?.code === 'SSH_HELD_DRAIN_UNCONFIRMED') refusal.code = error.code;
    return refusal;
}

async function recoveryPhase(reason, action) {
    try { return await action(); }
    catch (error) { throw recoveryFailure(error, reason); }
}

function recoveryUnknown(operationId, reason, profiles, warn = record => require('../utils/logger').warn(JSON.stringify(record))) {
    const safe = projectRecoveryReason(reason) ?? 'resolve:unexpected';
    try { warn({ event: 'rebuild.main_recovery.refused', operationId, reason: safe }); }
    catch { /* Diagnostic logging must not change operator-visible settlement. */ }
    return { operationId, status: 'unknown', applyOutcome: 'unknown', reason: safe, ...(profiles && { profiles }) };
}

module.exports = { projectRecoveryReason, recoveryRefusal, recoveryReason, recoveryFailure, recoveryPhase, recoveryUnknown };