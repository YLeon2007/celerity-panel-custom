'use strict';

const { composeRebuildProfiles } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { planSerialScopedTransition } = require('./rebuildTransitActivationPlan');
const { readMainCutover } = require('./rebuildTransitCutoverJournal');
const { mainPlanDigest, readMainOpening, sameTopology } = require('./rebuildTransitMainApply');

const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const NODE = /^[a-f0-9]{24}(?![\s\S])/;
const TAG = /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/;
const MAX_MAIN = 8 * 1024 * 1024;
const MAX_CANDIDATE_STATES = 256;
const match = (pattern, value) => typeof value === 'string' && pattern.test(value);
const bytes = value => Buffer.from(JSON.stringify(value));
const keys = ['scope', 'operationId', 'fenceId', 'planDigest'];
const refused = () => Object.assign(new Error('REBUILD_MAIN_PLAN_UNPROVED'), { code: 'REBUILD_MAIN_PLAN_UNPROVED' });
const need = ok => { if (!ok) throw refused(); };

function matchesTopology(a, b, managed) {
    try { return sameTopology(a, b, managed); }
    catch { return false; }
}

// All inputs are private and read-only. identity and heldNodeIds come from the
// retained owner. before is the full parsed MAIN/BRIDGE roster, observed or
// historical. composition and appliedLinks are the stock prepared desired
// inputs and applied receipts. peers pins the stock authority and the managed
// tags per writer. An optional openingStepNodes proposes associations from an
// independent stock replay or retained Preview context. It cannot authorize one.
// The result proves the association at this journal head only. The caller still
// owns exclusion, fresh host proofs, and the durable recovery transaction.
function bindLegacyMainPlan({ journal, artifacts, identity, head, heldNodeIds, composition, appliedLinks, before,
    peers, openingStepNodes } = {}) {
    try {
        need(match(SHA, head) && readMainCutover(journal, identity).head === head);
        const state = journal.read(identity.scope);
        need(state?.head === head && keys.every(key => state.plan[key] === identity[key]));
        const { plan } = state;
        need(Array.isArray(heldNodeIds) && heldNodeIds.length > 0 && heldNodeIds.length <= 128 &&
            heldNodeIds.every(node => match(NODE, node)) && new Set(heldNodeIds).size === heldNodeIds.length);
        const roster = [...heldNodeIds].sort(), nodes = new Set(roster);
        need(Array.isArray(composition?.affectedNodeIds) && composition.affectedNodeIds.length === roster.length &&
            new Set(composition.affectedNodeIds).size === roster.length && composition.affectedNodeIds.every(node => nodes.has(node)) &&
            Array.isArray(appliedLinks) && Array.isArray(before) && before.length === 2 * roster.length && peers instanceof Map);
        const profiles = new Set();
        for (const row of before) {
            need(nodes.has(row.nodeId) && ['main', 'bridge'].includes(row.profile));
            profiles.add(`${row.nodeId}:${row.profile}`);
        }
        need(profiles.size === before.length);
        const pins = new Map();
        for (const node of roster) {
            const peer = peers.get(node);
            need(match(SHA, peer?.authoritySha256));
            if (peer.managed === undefined) continue; // untouched peer
            const { managed, authoritySha256 } = peer;
            need(Array.isArray(managed) && managed.length > 0 && managed.length <= 64 &&
                new Set(managed).size === managed.length && managed.every(value => match(TAG, value)));
            pins.set(node, { managed: [...managed].sort(), authoritySha256 });
        }
        need(new Set(roster.map(node => peers.get(node).authoritySha256)).size === roster.length);

        const entries = [...state.confirmed];
        if (state.pending?.direction === 'forward') entries.push(state.pending);
        // In rollback the corresponding forward capture is already in confirmed.
        const captures = new Map(entries.map(({ step, artifacts: pin }) => {
            const ctx = { plan, step };
            const opening = readMainOpening(artifacts.read(ctx, 'before', pin.before));
            const desired = artifacts.read(ctx, 'desired', pin.desired);
            need(Buffer.isBuffer(desired) && desired.length > 0 && desired.length <= MAX_MAIN);
            return [step.id, { opening, desired }];
        }));
        const after = composeRebuildProfiles(composition);
        const replay = opening => planSerialScopedTransition({ before: opening, after, composition, appliedLinks,
            allowMainRestart: true });
        function schedule(opening) {
            let steps;
            try { steps = replay(opening); }
            catch (error) {
                if (error?.code === 'REBUILD_SCOPE_STAGE_UNPROVED') return;
                throw error;
            }
            if (steps.length === plan.steps.length && steps.every(({ id, phase }, i) =>
                id === plan.steps[i].id && phase === plan.steps[i].phase)) return steps;
        }
        function verify(steps, proposed) {
            if (!steps) return;
            const rows = [];
            for (const step of steps) {
                if (proposed?.has(step.id) && proposed.get(step.id) !== step.nodeId) return;
                const peer = pins.get(step.nodeId);
                if (!peer) return;
                const preimage = bytes(step.before), target = bytes(step.after), capture = captures.get(step.id);
                if ([preimage, target].some(data => data.length === 0 || data.length > MAX_MAIN)) return;
                // The writer seals exact planner target bytes. Its raw capture
                // may contain different managed users or JSON formatting.
                if (capture && (!capture.desired.equals(target) ||
                    !matchesTopology(capture.opening.bytes, preimage, peer.managed))) return;
                rows.push({ ...step, ...peer, before: preimage, after: target });
            }
            if (mainPlanDigest(roster, rows) === plan.planDigest) return Object.freeze(Object.fromEntries(
                rows.map(({ id, nodeId }) => [id, nodeId])));
        }
        function withCapturedOpenings(proposed) {
            const opening = new Map();
            for (const [stepId, capture] of captures) {
                const node = proposed.get(stepId);
                need(nodes.has(node));
                if (!opening.has(node)) opening.set(node, capture.opening.config);
            }
            return verify(schedule(before.map(row => row.profile === 'main' && opening.has(row.nodeId)
                ? { ...row, config: opening.get(row.nodeId) } : row)), proposed);
        }
        function recoverFromCaptures() {
            const latest = new Map(before.filter(row => row.profile === 'main').map(row => [row.nodeId, bytes(row.config)]));
            const pending = [...captures].reverse();
            const proposed = new Map();
            let remaining = MAX_CANDIDATE_STATES;
            // Rewind only in memory. A topology match identifies a candidate
            // whether the step published, never dispatched, or was restored.
            // The writer never recorded the node in the artifact itself.
            function search(index) {
                if (remaining-- <= 0) return;
                if (index === pending.length) return withCapturedOpenings(proposed);
                const [stepId, capture] = pending[index];
                for (const node of roster) {
                    if (remaining <= 0) return;
                    const peer = pins.get(node), current = latest.get(node);
                    if (!peer || (!matchesTopology(current, capture.opening.bytes, peer.managed) &&
                        !matchesTopology(current, capture.desired, peer.managed))) continue;
                    proposed.set(stepId, node);
                    latest.set(node, capture.opening.bytes);
                    const result = search(index + 1);
                    if (result) return result;
                    latest.set(node, current);
                    proposed.delete(stepId);
                }
            }
            return search(0);
        }

        let proposed;
        if (openingStepNodes !== undefined) {
            need(openingStepNodes && Object.getPrototypeOf(openingStepNodes) === Object.prototype);
            proposed = new Map(Object.entries(openingStepNodes));
            need([...proposed].every(([id, node]) => nodes.has(node) && plan.steps.some(step => step.id === id)) &&
                [...captures.keys()].every(id => proposed.has(id)));
        }
        // First try an exact historical roster, since a later capture can differ
        // from the planner preimage in its managed client arrays.
        const initial = schedule(before);
        let stepNodes = verify(initial, proposed);
        if (!stepNodes && captures.size > 0) {
            if (!proposed && initial) proposed = new Map(initial.map(({ id, nodeId }) => [id, nodeId]));
            if (proposed) stepNodes = withCapturedOpenings(proposed);
            if (!stepNodes && openingStepNodes === undefined) stepNodes = recoverFromCaptures();
        }
        need(stepNodes && readMainCutover(journal, identity).head === head);
        return Object.freeze({ ...Object.fromEntries(keys.map(key => [key, plan[key]])), head, stepNodes });
    } catch { throw refused(); }
}

module.exports = { bindLegacyMainPlan };
