'use strict';

const { createHmac } = require('node:crypto');
const { projectOperationTransitRefusal } = require('./rebuildOrdinaryScopedRefusals');
const { createOperationTiming } = require('./rebuildOperationTiming');
const { projectReserveActivationDiagnostic } = require('./rebuildReserveActivationDiagnostic');
const mainSteps = Object.freeze(['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile']);
const resolveSteps = Object.freeze(['resolve-prepare', 'resolve-observe', 'resolve-rollback', 'resolve-final']);
const steps = Object.freeze(['snapshot', 'servers', 'prepare', 'keys', 'publish', 'verify', 'finish', 'account-activation', ...mainSteps, 'rollback']);
const kinds = Object.freeze(['apply', 'delete', 'preview']);
const statuses = Object.freeze(['running', 'succeeded', 'failed', 'unknown']);
const results = Object.freeze(['started', 'succeeded', 'failed', 'unknown']);
const errors = Object.freeze(['refused', 'readback-mismatch', 'rolled-back', 'unconfirmed']);
const maxEvents = 2048;
const unit = n => Number.isSafeInteger(n) && n >= 0 && n <= 1_000_000;
const initial = () => projectStage({ step: 'snapshot', index: 1, count: 1 });

function sessionBinding(sessionId, actor, secret) {
    return createHmac('sha256', secret).update(JSON.stringify(['rebuild-journal-v1', sessionId, actor])).digest('hex');
}

// Use only real inventory labels, never a fallback to a selector or endpoint.
// Drop an unsafe label whole; replacing punctuation can turn paths into names.
function label(value) {
    return typeof value === 'string' && value.length <= 120 && value === value.trim() &&
        /^[\p{L}\p{M}\p{N} _().-]+(?![\s\S])/u.test(value) &&
        !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(value) ? value : null;
}
function projectStage(value) {
    if (!value) return;
    const { step, index, count, nodeName } = value;
    if (steps.includes(step) && unit(index) && unit(count) && index >= 1 && index <= count) {
        return { step, nodeName: label(nodeName), index, count };
    }
}

// This observer is request-owned, not a writer or admission gate. It never
// awaits persistence in a host phase. Only the route can record the outcome.
function createProgress(save, now, { timed = false, monotonicNow } = {}) {
    let current = initial(), started = true, status = 'running', error, transitRefusal, reserveActivationFailure, mismatch = false;
    let completed = 0, total = 0, revision = 0, scheduled = 0, draining;
    const events = [{ at: now(), ...current, result: 'started' }];
    const timing = timed ? createOperationTiming(monotonicNow) : undefined;
    function changed(result) {
        if (result) {
            events.push({ at: now(), ...current, result, ...(error && { error }) });
            if (events.length > maxEvents) events.shift();
        }
        revision++;
        draining ??= Promise.resolve().then(async () => {
            while (scheduled !== revision) {
                scheduled = revision;
                try {
                    await save({ status, current, completed: total ? completed : 0, total,
                        events: [...events], ...(error && { error }), ...(transitRefusal && { transitRefusal }),
                        ...(reserveActivationFailure && { reserveActivationFailure }), revision, updatedAt: now() });
                } catch { /* Advisory I/O does not change the write receipt. */ }
            }
            draining = undefined;
        });
    }
    function start(step, nodeName, index = 1, count = 1) {
        const next = projectStage({ step, nodeName, index, count });
        if (status !== 'running' || started || !next) return;
        current = next;
        started = true;
        changed('started');
    }
    function success() {
        if (status !== 'running' || !started) return;
        if (current.step !== 'rollback' && (!total || completed < total)) completed++;
        started = false;
        changed('succeeded');
    }
    function plan(remaining) {
        if (status === 'running' && !total && unit(remaining) && remaining > 0 && unit(completed + remaining)) {
            total = completed + remaining;
            changed();
        }
    }
    return {
        start, success, plan,
        ...(timing && { timing }),
        heartbeat() { if (status === 'running') changed(); },
        readbackMismatch() { mismatch = true; },
        reserveActivationFailure(value) {
            if (status !== 'running' || reserveActivationFailure) return;
            reserveActivationFailure = projectReserveActivationDiagnostic(value);
            if (reserveActivationFailure) changed();
        },
        inverse(nodeName, index, count) {
            // Abandon the forward unit without recording it as successful.
            started = false;
            start('rollback', nodeName, index, count);
        },
        async finish(disposition, refusal) {
            if (status !== 'running') return;
            if (disposition === 'succeeded') {
                // Untapped success paths still record the original receipt,
                // but don't invent completion of an unobserved graph phase.
                if (current.step !== 'finish') { started = false; start('finish'); }
                if (!total) plan(1);
                success();
                status = 'succeeded';
                changed();
            } else {
                const settled = disposition === 'refused' || disposition === 'rolled-back';
                status = settled ? 'failed' : 'unknown';
                error = settled ? disposition : mismatch ? 'readback-mismatch' : 'unconfirmed';
                transitRefusal = projectOperationTransitRefusal(refusal, disposition);
                changed(status);
            }
            if (timing) {
                const at = now();
                events.push(...timing.finish().map(event => ({ at, ...event })));
                if (events.length > maxEvents) events.splice(0, events.length - maxEvents);
            }
            await draining;
        },
    };
}

module.exports = { mainSteps, resolveSteps, steps, kinds, statuses, results, errors, maxEvents, unit, initial,
    projectStage, sessionBinding, createProgress };
