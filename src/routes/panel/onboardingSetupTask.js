'use strict';

const { createHmac, randomUUID } = require('node:crypto');
const Settings = require('../../models/settingsModel');
const { SESSION_SECRET } = require('../../../config');
const { operationId, panelOperationSession } = require('../../services/panelOperationObserver');
const { sessionBinding, isSetupNodeId } = require('../../services/rebuildOperationProgress');

const key = 'deployment.setupTask';
const writing = { writeConcern: { w: 'majority' }, timeoutMS: 5000 };
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const unfinished = { _id: 'settings', 'deployment.completed': { $ne: true } };
const unavailable = () => Object.assign(new Error('Wizard outcome unconfirmed'), { code: 'WIZARD_SETUP_UNAVAILABLE' });
const busy = () => Object.assign(new Error('Wizard already pending'), { code: 'WIZARD_SETUP_BUSY' });
const active = new Map();
const path = id => `/panel/wizard/progress/${id}`;
const ownerFor = req => panelOperationSession(req) && req.get('Authorization') === undefined
    && req.get('X-API-Key') === undefined ? sessionBinding(req.sessionID, req.session.adminUsername, SESSION_SECRET, 'onboarding-setup-v1') : null;

async function readDeployment() {
    const row = await primary(Settings.findById('settings').select('deployment.completed +deployment.setupTask')).lean();
    return row?.deployment ?? {};
}

// Use one CAS for every ownership/phase change; the private nonce readback is
// also the receipt when delivery is lost. Never treat absence as rollback.
async function replace(expected, payload, extra = {}, rev = randomUUID()) {
    const next = { ...payload, rev };
    const predicate = expected ? { [`${key}.id`]: expected.id, [`${key}.owner`]: expected.owner,
        [`${key}.rev`]: expected.rev } : { [key]: { $exists: false } };
    for (let attempt = 0; attempt < 3; attempt++) {
        try {
            const ack = await Settings.updateOne({ ...unfinished, ...predicate }, { $set: { [key]: next, ...extra } }, writing);
            const current = (await readDeployment()).setupTask;
            if (current?.id === next.id && current.owner === next.owner && current.rev === next.rev) return current;
            if (ack.acknowledged === true && ack.matchedCount === 0 && current?.rev !== expected?.rev) throw busy();
        } catch (error) { if (error?.code === 'WIZARD_SETUP_BUSY') throw error; }
        try {
            const current = (await readDeployment()).setupTask;
            if (current?.id === next.id && current.owner === next.owner && current.rev === next.rev) return current;
        } catch { /* Bounded same-CAS retry, not a new claim. */ }
    }
    throw unavailable();
}

const stagingPin = nodes => createHmac('sha256', SESSION_SECRET).update(JSON.stringify(nodes.map(node => [
    node.type, node.ip, node.port, node.domain, node.ssh.port, node.ssh.username,
    node.xray && Object.fromEntries(Object.entries(node.xray).filter(([field]) => field !== 'agentToken')),
]))).digest('hex');
const newTask = (owner, staged) => ({ id: randomUUID(), owner, staged, phase: 'staging', nodes: [], started: new Date().toISOString() });
const lookup = async (req, nodeRequired = false) => {
    const owner = ownerFor(req), { taskId, nodeId } = req.params;
    if (!owner || !operationId(taskId) || (nodeRequired && !isSetupNodeId(nodeId))) return null;
    const { completed, setupTask: task } = await readDeployment();
    if (task?.id !== taskId || task.owner !== owner || ['staging', 'abandoned'].includes(task.phase)
        || (completed && task.phase !== 'succeeded')
        || (nodeRequired && !task.nodes.some(row => row.id === nodeId))) return null;
    return task;
};
const stepNames = new Set(['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'service-start', 'agent-install', 'verify', 'finish',
    'stage-cards', 'starter-access', 'verify-access', 'complete-onboarding']);
const displayName = (value, fallback) => typeof value === 'string' && value.length <= 120 && value === value.trim()
    && /^[\p{L}\p{M}\p{N} _().-]+(?![\s\S])/u.test(value) && !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i.test(value)
    ? value : fallback;
const safeCode = code => typeof code === 'string' && /^(?:SETUP_IDENTITY|REBUILD|WIZARD)_[A-Z0-9_]{1,64}(?![\s\S])/.test(code) ? code : undefined;
const linksFor = links => Array.isArray(links) ? links.slice(0, 5).filter(link => isSetupNodeId(link?.id))
    .map(({ id, name }) => ({ id, name: typeof name === 'string' && name.length <= 96 && name.trim() &&
        !/[<>\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(name) ? name : id })) : undefined;
const workFor = (status, step, startedAt) => ({ stepNumber: step.index, stepCount: step.count,
    startedAt, percent: status === 'succeeded' ? 100 : null });

function monitor(task, start = 'snapshot', node) {
    let current, startedAt, events = [], plan;
    const started = new Date().toISOString();
    const move = (step, result) => {
        if (!stepNames.has(step)) return;
        const index = plan?.indexOf(step) ?? -1;
        current = { step, index: index < 0 ? 1 : index + 1, count: index < 0 ? 1 : plan.length, ...(node && { nodeName: node.name }) };
        startedAt = new Date().toISOString();
        events = [...events.slice(-15), { at: startedAt, ...current, result }];
    };
    const runtime = { journal: status => ({ operationId: task.id, kind: 'onboarding-wizard', status, current,
        work: workFor(status, current, startedAt ?? started), events }) };
    const attempts = active.get(task.id) ?? new Map();
    attempts.set(task.rev, runtime);
    active.set(task.id, attempts);
    move(start, 'started');
    const close = () => {
        attempts.delete(task.rev);
        if (!attempts.size) active.delete(task.id);
    };
    return { setPlan(steps) {
        if (Array.isArray(steps) && steps.length && steps.every(step => stepNames.has(step))) plan = steps.slice();
    }, plan(steps) { this.setPlan(steps); }, advance(step) { move(step, 'started'); },
    finish(result) { move(current.step, result === 'refused' ? 'failed' : result); },
    snapshot() { return { current, events }; }, close };
}

function view(task) {
    const attempts = active.get(task.id);
    const exact = attempts?.get(task.rev);
    const live = !!exact;
    const nodes = task.nodes.map(({ id, type, name, state, code, links }) => ({ id, type, name, state: !live && state === 'running' ? 'unknown' : state,
        ...(safeCode(code) && { code }), ...(links?.length && { links }) }));
    const ready = task.phase === 'ready' && nodes.every(node => node.state === 'succeeded');
    // Keep the terminal installer receipt and the start of final publication
    // in one visible running interval. The old progress scope is still active
    // while the new CAS receipt is being handed back to this process.
    const completing = !!attempts?.size && (ready || ['finalizing', 'publishing'].includes(task.phase));
    const interrupted = task.phase === 'unknown' || (task.phase === 'finalizing' && !completing)
        || nodes.some(node => node.state === 'unknown');
    const state = task.phase === 'succeeded' ? 'succeeded' : interrupted ? 'unknown' : live || completing ? 'running'
        : ready || task.phase === 'publishing' ? 'failed' : 'awaiting';
    const status = state === 'awaiting' ? 'running' : state;
    const step = state === 'succeeded' || task.phase === 'publishing' ? 'complete-onboarding'
        : task.phase === 'finalizing' || ready ? 'starter-access' : 'stage-cards';
    const current = { step, index: 1, count: 1 };
    const latest = exact ?? (completing ? [...attempts.values()].at(-1) : undefined);
    const saved = task.phase === 'ready' || task.phase === 'unknown' ? task.journal : undefined;
    const progress = latest ? latest.journal(status) : { operationId: task.id, kind: 'onboarding-wizard', status, current: saved?.current ?? current,
        work: workFor(status, saved?.current ?? current, task.started),
        events: saved?.events ?? [{ at: task.started, ...current, result: status === 'running' ? 'started' : status }] };
    return { taskId: task.id, state, nodes, progress,
        ...((ready || task.phase === 'publishing') && !completing && { finishRetryAllowed: true }),
        ...(state === 'succeeded' && { subscription: task.subscription }) };
}

module.exports = { key, unfinished, writing, primary, ownerFor, lookup, readDeployment, replace, stagingPin, newTask, path, monitor, view,
    displayName, safeCode, linksFor, unavailable, busy, active };