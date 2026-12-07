'use strict';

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

// A distinct dialect: a native refusal is not the legacy no-dispatch record.
// No cold resume, inverse, or release-ticket path consumes these records.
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
    need(['interrupted', 'unknown'].includes(state.status));
    const next = state.plan.steps[state.confirmed.length];
    const inverse = state.confirmed[state.confirmed.length - state.restored.length - 1];
    switch (event.type) {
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

module.exports = { advanceOrdinaryScoped };
