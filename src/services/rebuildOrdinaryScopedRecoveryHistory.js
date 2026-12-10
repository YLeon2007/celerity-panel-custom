'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal, TextDecoder } = require('node:util');
const { recoveryRefusal } = require('./rebuildMainRecoveryDiagnostics');

const digest = data => createHash('sha256').update(data).digest('hex');
const json = data => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
const generation = /^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/;
const need = ok => { if (!ok) throw recoveryRefusal('history:chain'); };
const matchesImage = (image, expected) => expected.bytes
    ? image.bytes.equals(expected.bytes) && equal(image.metadata, expected.metadata)
    : digest(image.bytes) === expected.sha256;

// V4 explicitly binds nodes in the plan. Open the original bytes, expected
// generation and native ACK under their original artifact namespaces.
function scopedHistory(state, artifacts, stepNodes, roster) {
    const { plan, confirmed, restored, pending, refusal } = state;
    need(Object.keys(stepNodes).length === plan.steps.length &&
        plan.steps.every(step => stepNodes[step.id] === step.nodeId && roster.includes(step.nodeId)));
    const open = (id, side, pin) => artifacts.read({ plan, step: { id } }, side, pin);
    const chains = new Map(), steps = [], byId = new Map(), pendingPins = new Map();
    const metadataByNode = new Map();
    function bindPin(value, expected) {
        need(value && Object.keys(value).length === 2 && value.sha256 === expected &&
            typeof value.generation === 'string' && generation.test(value.generation));
        return value.generation;
    }
    function operands(entry) {
        const { step, direction } = entry, inverse = direction === 'rollback';
        const id = inverse ? `${step.id}-inverse` : step.id;
        const before = open(id, 'before', entry.before), after = open(id, 'desired', entry.desired);
        need(digest(before) === (inverse ? step.afterSha256 : step.beforeSha256) &&
            digest(after) === (inverse ? step.beforeSha256 : step.afterSha256));
        const incoming = bindPin(json(open(id, 'confirmed', entry.generation)), digest(before));
        return { id, before, after, incoming };
    }
    function ack(entry, pair) {
        const raw = open(`${pair.id}-result`, 'confirmed', entry.confirmed);
        const head = raw.indexOf(10), tail = raw.indexOf(10, head + 1);
        need(head > 0 && tail > head + 1 && tail < raw.length - 1);
        const outgoing = bindPin(json(raw.subarray(0, head)), digest(pair.after));
        const { journalHead, beforeSha256, metadata, generation: writerGeneration, xray, runtimeProofSha256 } = json(raw.subarray(head + 1, tail));
        need(journalHead === entry.intentHead && /^[a-f0-9]{64}(?![\s\S])/.test(beforeSha256) &&
            Array.isArray(xray) && xray.length === 2 && Number.isSafeInteger(xray[0]) && xray[0] > 0 &&
            /^(?!0{32})[a-f0-9]{32}(?![\s\S])/.test(xray[1]));
        need(Array.isArray(metadata) && metadata.length === 3 && metadata.every(n => Number.isSafeInteger(n) && n >= 0) &&
            Array.isArray(writerGeneration) && writerGeneration.join(':') === outgoing && outgoing !== pair.incoming &&
            runtimeProofSha256 === digest(raw.subarray(tail + 1)));
        const prior = metadataByNode.get(entry.step.nodeId);
        need(!prior || equal(prior, metadata));
        metadataByNode.set(entry.step.nodeId, metadata);
        return { outgoing, metadata };
    }
    const last = new Map();
    for (const { nodeId, beforeSha256, afterSha256 } of plan.steps) {
        if (!chains.has(nodeId)) chains.set(nodeId, { images: [{ sha256: beforeSha256 }], cap: 0 });
        else need(last.get(nodeId) === beforeSha256);
        last.set(nodeId, afterSha256);
    }
    for (const entry of confirmed) {
        const { id, nodeId } = entry.step, pair = operands(entry);
        const { metadata, outgoing } = ack(entry, pair), chain = chains.get(nodeId);
        const previous = chain.images.at(-1);
        if (previous.generation) need(previous.generation === pair.incoming);
        const before = { bytes: pair.before, metadata, generation: pair.incoming };
        need(matchesImage(before, previous));
        chain.images[chain.cap] = before;
        const after = { bytes: pair.after, metadata, generation: outgoing };
        chain.images.push(after);
        const row = { stepId: id, nodeId, index: ++chain.cap, before, after };
        byId.set(id, row);
        steps.push(row);
    }
    for (const entry of restored) {
        const row = byId.get(entry.step.id), pair = operands(entry), chain = chains.get(row.nodeId);
        need(chain.cap === row.index && row.after.bytes.equals(pair.before) && row.before.bytes.equals(pair.after) &&
            chain.images[chain.cap].generation === pair.incoming);
        const { metadata, outgoing } = ack(entry, pair);
        chain.images[--chain.cap] = { bytes: pair.after, metadata, generation: outgoing };
    }
    // An unacknowledged intent must still be at its incoming pin. An ACK or
    // separate durable recovery receipt is needed to explain a later change.
    for (const entry of [refusal, pending].filter(Boolean)) {
        const { nodeId } = entry.step, pair = operands(entry), chain = chains.get(nodeId);
        if (entry === refusal && restored.some(row => row.step.nodeId === nodeId)) continue;
        const current = chain.images[chain.cap];
        need(matchesImage({ bytes: pair.before, metadata: metadataByNode.get(nodeId) }, current) &&
            (!current.generation || current.generation === pair.incoming));
        pendingPins.set(nodeId, { sha256: digest(pair.before), generation: pair.incoming });
    }
    if (state.terminalProof) need(open('terminal', 'confirmed', state.terminalProof).length > 0);
    return { chains, steps: steps.reverse(), pendingPins };
}

module.exports = { scopedHistory, matchesImage };
