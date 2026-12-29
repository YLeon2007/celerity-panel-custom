'use strict';

const { createHmac } = require('node:crypto');
const { projectOperationTransitRefusal } = require('./rebuildOrdinaryScopedRefusals');
const { createOperationTiming } = require('./rebuildOperationTiming');
const { projectReserveActivationDiagnostic } = require('./rebuildReserveActivationDiagnostic');
const { createSetupLog } = require('./setupOperationLog');
const mainSteps = Object.freeze(['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile']);
const resolveSteps = Object.freeze(['resolve-prepare', 'resolve-observe', 'resolve-rollback', 'resolve-final']);
const weights = Object.freeze({ snapshot: 1, servers: 3, prepare: 2, keys: 1, publish: 5, verify: 2, finish: 1,
    'account-activation': 4, 'agent-stop': 2, 'main-publication': 5, 'xray-restart': 5, 'agent-start': 2,
    'agent-reconcile': 3, rollback: 0, recheck: 2, profiles: 5, controller: 3, 'wait-paths': 4, traffic: 3,
    settle: 2, 'applied-profile-snapshot': 5, 'draft-save': 2, 'probe-endpoints': 3, 'ssh-connect': 2, identity: 2, 'core-install': 5, 'node-config': 3,
    'service-start': 4, 'agent-install': 5, 'l2tp-preflight': 2, 'l2tp-reserve': 1, 'l2tp-packages': 5,
    'l2tp-prepare': 3, 'l2tp-install': 4, 'l2tp-cleanup': 2, 'l2tp-restart': 4, 'l2tp-verify': 3,
    'l2tp-remove': 4, 'l2tp-recover': 4, 'l2tp-accounts': 3, 'l2tp-admission': 2, 'l2tp-retire': 3 });
const steps = Object.freeze(Object.keys(weights));
const kinds = Object.freeze(['apply', 'delete', 'preview', 'chain-draft', 'link-draft', 'reserve-draft',
    'unreachable-preview', 'unreachable-confirm', 'node-setup', 'l2tp-install', 'l2tp-remove',
    'l2tp-cancel', 'l2tp-recover', 'l2tp-accounts', 'l2tp-admission', 'l2tp-retire']);
const statuses = Object.freeze(['running', 'succeeded', 'failed', 'unknown']);
const results = Object.freeze(['started', 'succeeded', 'failed', 'unknown']);
const errors = Object.freeze(['refused', 'readback-mismatch', 'rolled-back', 'unconfirmed']);
const maxEvents = 2048;
const unit = n => Number.isSafeInteger(n) && n >= 0 && n <= 1_000_000;
const initial = step => projectStage({ step: steps.includes(step) ? step : 'snapshot', index: 1, count: 1 });

function sessionBinding(sessionId, actor, secret, purpose = 'rebuild-journal-v1') {
    return createHmac('sha256', secret).update(JSON.stringify([purpose, sessionId, actor])).digest('hex');
}

const isSetupNodeId = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);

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

function projectWork(row) {
    const { stepNumber, stepCount, completedWeight, totalWeight } = row.work ?? {};
    const known = unit(stepNumber) && unit(stepCount) && stepNumber > 0 && stepNumber <= stepCount &&
        unit(completedWeight) && unit(totalWeight) && totalWeight > 0 && completedWeight <= totalWeight;
    return {
        stepNumber: unit(stepNumber) && stepNumber > 0 ? stepNumber : null,
        stepCount: known ? stepCount : null,
        completedWeight: known ? completedWeight : null,
        totalWeight: known ? totalWeight : null,
        percent: known ? Math.min(row.status === 'succeeded' ? 100 : 99, Math.floor(100 * completedWeight / totalWeight)) : null,
    };
}

// This observer is request-owned, not a writer or admission gate. It never
// awaits persistence in a host phase. Only the route can record the outcome.
function createProgress(save, now, { timed = false, monotonicNow, firstStep, setup = false } = {}) {
    let current = initial(firstStep), startedAt = now(), started = true, status = 'running', error, transitRefusal, reserveActivationFailure, mismatch = false;
    let completed = 0, completedWeight = 0, total = 0, revision = 0, scheduled = 0, draining;
    let roster, cursor = 0, stepCount, totalWeight, invalidPlan = false;
    const work = () => ({ stepNumber: stepCount && !invalidPlan ? Math.min(completed + 1, stepCount) : completed + 1,
        ...(stepCount && !invalidPlan && { stepCount, completedWeight, totalWeight }) });
    const events = [{ at: startedAt, ...current, result: 'started' }];
    const setupLog = setup ? createSetupLog(now) : undefined;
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
                    await save({ status, current: { ...current, startedAt }, work: work(), completed: total ? Math.min(completed, total) : 0, total,
                        events: [...events], ...(error && { error }), ...(transitRefusal && { transitRefusal }),
                        ...(setupLog && { setupLog: setupLog.snapshot() }),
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
        startedAt = now();
        if (roster && step !== 'rollback' && roster[cursor] !== step) invalidPlan = true;
        started = true;
        changed('started');
    }
    function success() {
        if (status !== 'running' || !started) return;
        if (current.step !== 'rollback') {
            completed++;
            completedWeight += weights[current.step];
            if (roster) cursor++;
        }
        started = false;
        changed('succeeded');
    }
    function plan(remaining) {
        if (Array.isArray(remaining)) {
            if (status !== 'running' || stepCount || invalidPlan || !remaining.length || !unit(remaining.length + completed) ||
                remaining.some(step => !steps.includes(step) || step === 'rollback') || remaining.at(-1) !== 'finish') return;
            if (started && remaining[0] !== current.step) return;
            const proposedWeight = remaining.reduce((sum, step) => sum + weights[step], completedWeight);
            if (!unit(proposedWeight)) return;
            roster = [...remaining];
            stepCount = completed + roster.length;
            totalWeight = proposedWeight;
            total = stepCount;
            changed();
            return;
        }
        if (status === 'running' && !total && unit(remaining) && remaining > 0 && unit(completed + remaining)) {
            total = completed + remaining;
            changed();
        }
    }
    function advance(step, nodeName, index = 1, count = 1) {
        if (!projectStage({ step, nodeName, index, count })) return;
        success();
        start(step, nodeName, index, count);
    }
    return {
        start, success, plan, advance,
        ...(setupLog && { log(code, fileBytes) { if (status === 'running' && setupLog.append(code, fileBytes)) changed(); } }),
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
                if (current.step !== 'finish') {
                    if (roster && current.step !== 'rollback') advance('finish');
                    else { started = false; start('finish'); }
                }
                if (!total) plan(1); // Legacy counters only; no weighted plan is invented.
                success();
                if (roster && cursor !== roster.length) invalidPlan = true;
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
    projectStage, projectWork, sessionBinding, isSetupNodeId, createProgress, inventoryLabel:label };
