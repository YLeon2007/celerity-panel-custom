'use strict';

const { projectCutoverFailureDetail } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const exact = (row, keys) => row && Object.getPrototypeOf(row) === Object.prototype &&
    Reflect.ownKeys(row).length === keys.length && keys.every(key => Object.hasOwn(row, key));
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(value);
const need = ok => { if (!ok) throw new Error('REBUILD_ORDINARY_SCOPED_JOURNAL_INVALID'); };
const pin = value => {
    need(exact(value, ['id', 'sha256']) && uuid(value.id) && sha(value.sha256));
    return value;
};
const phases = ['prepare', 'cutover', 'retire'];

function projectInitialReadRefusal(value, step) {
    const detail = projectCutoverFailureDetail(value);
    if (detail && ['prepare', 'cutover'].includes(step?.phase) &&
        detail.code === `STEP:${step.phase}:NATIVE_STEP:${step.nodeId}` && detail.nodeId === step.nodeId &&
        detail.action === 'read' && detail.reason === 'REBUILD_MAIN_RUNTIME_UNPROVED' &&
        exact(value, ['code', 'nodeId', 'action', 'reason', ...(detail.checkId ? ['checkId'] : [])])) return detail;
}

// Opening no-dispatch still requires zero intents. A refused initial read
// has a dedicated terminal event, bound to its original durable intent.
function advanceOrdinaryScoped(state, event, scope) {
    if (state === null) {
        need(exact(event, ['type', 'version', 'plan']) && event.type === 'start' && event.version === 4);
        const plan = event.plan;
        need(exact(plan, ['scope', 'operationId', 'fenceId', 'planDigest', 'steps']) &&
            plan.scope === scope && plan.operationId === scope && uuid(scope) && uuid(plan.fenceId) && sha(plan.planDigest) &&
            Array.isArray(plan.steps) && plan.steps.length >= 1 && plan.steps.length <= 128);
        let previous = -1;
        for (const [i, step] of plan.steps.entries()) {
            need(exact(step, ['id', 'phase', 'nodeId', 'beforeSha256', 'afterSha256']) && step.id === `step-${i + 1}` &&
                typeof step.nodeId === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(step.nodeId) && phases.indexOf(step.phase) >= 0 &&
                phases.indexOf(step.phase) >= previous && sha(step.beforeSha256) && sha(step.afterSha256) && step.beforeSha256 !== step.afterSha256);
            previous = phases.indexOf(step.phase);
        }
        // An already installed receiver path can start at cutover. Its
        // prepared barrier is still required before the first intent.
        need(plan.steps.filter(step => step.phase === 'cutover').length === 1);
        return { plan, version: 4, status: 'interrupted', confirmed: [], restored: [], barriers: [], pending: null, refusal: null };
    }
    need(['interrupted', 'unknown'].includes(state.status) && !state.failure);
    const next = state.plan.steps[state.confirmed.length];
    const inverse = state.confirmed[state.confirmed.length - state.restored.length - 1];
    switch (event.type) {
    case 'no-dispatch':
        need(exact(event, ['type']) && state.status === 'interrupted' && !state.pending && !state.refusal &&
            !state.confirmed.length && !state.restored.length && state.barriers.every(barrier => barrier.phase === 'prepared'));
        state.status = 'not-dispatched';
        break;
    case 'initial-read-refused': {
        const { pending, barriers, confirmed, restored, refusal } = state;
        need(exact(event, ['type', 'stepId', 'intentHead', 'detail']) && state.status === 'unknown' &&
            !confirmed.length && !restored.length && !refusal && pending?.direction === 'forward' &&
            pending.step === next && next.id === 'step-1' && event.stepId === next.id &&
            sha(event.intentHead) && pending.intentHead === event.intentHead && barriers.length === phases.indexOf(next.phase));
        const detail = projectInitialReadRefusal(event.detail, next);
        need(detail);
        state.initialReadRefusal = { stepId: event.stepId, intentHead: event.intentHead, detail };
        state.pending = null;
        state.status = 'not-dispatched';
        break;
    }
    case 'barrier':
        need(exact(event, ['type', 'phase', 'proof']) && !state.pending && !state.refusal);
        need(state.barriers.length === 0 ? event.phase === 'prepared' && next?.phase === 'cutover' :
            state.barriers.length === 1 && event.phase === 'cutover' && state.confirmed.at(-1)?.step.phase === 'cutover');
        state.barriers.push({ phase: event.phase, proof: pin(event.proof) });
        break;
    case 'intent': {
        need(exact(event, ['type', 'direction', 'stepId', 'before', 'desired', 'generation']) && !state.pending);
        let step;
        if (event.direction === 'forward') {
            need(!state.refusal && next && state.barriers.length === phases.indexOf(next.phase));
            step = next;
        } else {
            need(event.direction === 'rollback' && state.refusal && inverse);
            step = inverse.step;
        }
        need(step.id === event.stepId);
        state.pending = { step, direction: event.direction, before: pin(event.before), desired: pin(event.desired), generation: pin(event.generation) };
        // Pins checksum the sealed packet. Plaintext is authenticated and
        // compared to the planned SHA when the original writer reopens it.
        need(new Set([state.pending.before.id, state.pending.desired.id, state.pending.generation.id]).size === 3);
        state.status = 'unknown';
        break;
    }
    case 'ack': {
        need(state.pending && exact(event, ['type', 'confirmed']));
        const entry = { ...state.pending, confirmed: pin(event.confirmed) };
        (entry.direction === 'forward' ? state.confirmed : state.restored).push(entry);
        state.pending = null;
        state.status = 'interrupted';
        break;
    }
    case 'refused':
        need(!state.refusal && state.pending?.direction === 'forward' && exact(event, ['type', 'proof']));
        state.refusal = { ...state.pending, proof: pin(event.proof) };
        state.pending = null;
        state.status = 'interrupted';
        break;
    case 'failure': {
        const detail = projectCutoverFailureDetail(event.detail);
        need(detail && exact(event.detail, Object.keys(detail)));
        const [kind, phase] = detail.code.split(':', 2);
        if (kind === 'STEP') {
            need(exact(event, ['type', 'detail', 'stepId', 'direction']));
            const step = event.direction === 'forward' && !state.refusal ? next
                : event.direction === 'rollback' && state.refusal ? inverse?.step : undefined;
            need(step && step.id === event.stepId && step.phase === phase && step.nodeId === detail.nodeId &&
                (!detail.action || state.pending) &&
                (state.pending ? state.pending.step.id === step.id && state.pending.direction === event.direction
                    : event.direction === 'rollback' || state.barriers.length === phases.indexOf(phase)));
            state.failure = { detail, stepId: event.stepId, direction: event.direction };
        } else {
            need(exact(event, ['type', 'detail']) && !state.pending);
            switch (phase) {
            case 'prepared': need(!state.refusal && state.barriers.length === 0 && next?.phase === 'cutover'); break;
            case 'cutover': need(!state.refusal && state.barriers.length === 1 && state.confirmed.at(-1)?.step.phase === 'cutover'); break;
            case 'final': need(!state.refusal && state.barriers.length === 2 && !next); break;
            case 'restored': need(state.refusal && !inverse); break;
            }
            state.failure = { detail };
        }
        // Diagnostics leave any pending intent and previously verified prefix intact.
        state.status = 'unknown';
        break;
    }
    case 'finish':
        need(!state.pending && exact(event, ['type', 'status', 'proof']));
        if (event.status === 'applied') need(!next && !state.refusal && state.barriers.length === 2);
        else if (event.status === 'rolled-back') need(state.refusal && state.confirmed.length && !inverse);
        else need(event.status === 'refused' && state.refusal && !state.confirmed.length);
        state.status = event.status;
        state.terminalProof = pin(event.proof);
        break;
    default: need(false);
    }
    return state;
}

module.exports = { advanceOrdinaryScoped, projectInitialReadRefusal };
