'use strict';

const { createHmac, randomUUID } = require('node:crypto');
const Settings = require('../../models/settingsModel');
const { SESSION_SECRET } = require('../../../config');
const { operationId, setupReadSession } = require('../../services/panelOperationObserver');
const { sessionBinding, isSetupNodeId, unit, results } = require('../../services/rebuildOperationProgress');
const { createSetupLog, projectSetupLog, isoTime } = require('../../services/setupOperationLog');
const { CONFLICT_CODE } = require('../../services/hyUserCreation');

const key = 'deployment.setupTask';
const writing = { writeConcern: { w: 'majority' }, timeoutMS: 5000 };
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const unfinished = { _id: 'settings', 'deployment.completed': { $ne: true } };
const unavailable = () => Object.assign(new Error('Wizard outcome unconfirmed'), { code: 'WIZARD_SETUP_UNAVAILABLE' });
const busy = () => Object.assign(new Error('Wizard already pending'), { code: 'WIZARD_SETUP_BUSY' });
const active = new Map();
const path = id => `/panel/wizard/progress/${id}`;
const ownerFor = req => setupReadSession(req)
    ? sessionBinding(req.sessionID, req.session.adminUsername, SESSION_SECRET, 'onboarding-setup-v1') : null;
const observers = new Map();
const observerKey = (id, owner) => `${id}:${owner}`;

function observe(req, listener) {
    const owner = ownerFor(req), { taskId } = req.params;
    if (!owner || !operationId(taskId)) return;
    const key = observerKey(taskId, owner), group = observers.get(key) ?? new Set();
    if (group.size >= 8 || (!group.size && observers.size >= 128)) return;
    group.add(listener);
    observers.set(key, group);
    return () => {
        group.delete(listener);
        if (!group.size && observers.get(key) === group) observers.delete(key);
    };
}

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
    ...(startedAt && { startedAt }), percent: status === 'succeeded' ? 100 : null });

function projectStage(value) {
    const { step, index, count, nodeName } = value ?? {};
    if (stepNames.has(step) && unit(index) && unit(count) && index >= 1 && index <= count) {
        const name = displayName(nodeName);
        return { step, index, count, ...(name && { nodeName: name }) };
    }
}

function projectProgress(task, status, journal, fallback, startedAt) {
    const current = projectStage(journal?.current) ?? projectStage(fallback) ?? { step: 'stage-cards', index: 1, count: 1 };
    const events = (Array.isArray(journal?.events) ? journal.events.slice(-16) : []).flatMap(event => {
        const stage = projectStage(event), at = isoTime(event?.at), result = event?.result;
        return stage && at && results.includes(result) ? [{ at, ...stage, result }] : [];
    });
    const started = isoTime(task.started);
    if (!events.length && started) events.push({ at: started, ...current, result: status === 'running' ? 'started' : status });
    return { operationId: task.id, kind: 'onboarding-wizard', status, current,
        work: workFor(status, current, isoTime(startedAt) ?? started), events,
        setupLog: projectSetupLog(journal?.setupLog ?? task.journal?.setupLog) };
}

function monitor(task, start = 'snapshot', node) {
    let current, startedAt, events = [], plan, finished = false;
    let logAt;
    const clock = () => logAt;
    const setupLog = createSetupLog(clock, task.journal?.setupLog);
    const nodeLog = node && createSetupLog(clock, node.setupLog);
    const move = (step, result) => {
        if (!stepNames.has(step)) return;
        const index = plan?.indexOf(step) ?? -1;
        current = { step, index: index < 0 ? 1 : index + 1, count: index < 0 ? 1 : plan.length, ...(node && { nodeName: node.name }) };
        startedAt = new Date().toISOString();
        events = [...events.slice(-15), { at: startedAt, ...current, result }];
    };
    const snapshot = () => ({ current, events, setupLog: setupLog.snapshot() });
    const runtime = { owner: task.owner, journal(status, scopedNode) {
        const dto = projectProgress(task, status, snapshot(), current, startedAt);
        if (scopedNode && status === 'running' && isSetupNodeId(node?.id)) dto.setupNode = { id: node.id, ...runtime.nodeProgress() };
        return dto;
    },
        ...(node && { nodeId: node.id, nodeProgress() {
            const step = current.step;
            const index = plan?.indexOf(step) ?? -1;
            return { setupLog: nodeLog.snapshot(), setupStage: { step, ...(index >= 0 && unit(plan.length) && { index: index + 1, count: plan.length }) } };
        } }) };
    const attempts = active.get(task.id) ?? new Map();
    attempts.set(task.rev, runtime);
    active.set(task.id, attempts);
    move(start, 'started');
    const close = () => {
        finished = true;
        attempts.delete(task.rev);
        if (!attempts.size) active.delete(task.id);
    };
    return { setPlan(steps) {
        if (Array.isArray(steps) && steps.length && steps.every(step => stepNames.has(step))) plan = steps.slice();
    }, plan(steps) { this.setPlan(steps); }, advance(step) { move(step, 'started'); },
    log(code, fileBytes) {
        if (finished) return;
        logAt = new Date();
        if (!setupLog.append(code, fileBytes)) return;
        nodeLog?.append(code, fileBytes);
        const group = observers.get(observerKey(task.id, task.owner));
        if (group?.size) {
            const running = runtime.journal('running', true);
            for (const listener of group) listener(running);
        }
    },
    finish(result) { finished = true; move(current.step, result === 'refused' ? 'failed' : result); },
    snapshot, nodeLog: () => nodeLog?.snapshot(), close };
}

function view(task) {
    const attempts = active.get(task.id);
    const owned = [...(attempts?.values() ?? [])].filter(attempt => attempt.owner === task.owner);
    const runtime = attempts?.get(task.rev);
    const exact = runtime?.owner === task.owner ? runtime : undefined;
    const live = !!exact;
    const nodes = task.nodes.map(({ id, type, name, state, code, links, setupLog }) => {
        // A completing (previous revision) monitor can keep the aggregate
        // meter alive, but never supplies another node's history or stage.
        const observed = state === 'running' && exact?.nodeId === id ? exact.nodeProgress() : undefined;
        const entries = projectSetupLog(observed?.setupLog ?? setupLog);
        return { id, type, name, state: !live && state === 'running' ? 'unknown' : state,
            ...(safeCode(code) && { code }), ...(links?.length && { links }),
            ...(entries.length && { setupLog: entries }), ...(observed && { setupStage: observed.setupStage }) };
    });
    const ready = task.phase === 'ready' && nodes.every(node => node.state === 'succeeded');
    // Keep the terminal installer receipt and the start of final publication
    // in one visible running interval. The old progress scope is still active
    // while the new CAS receipt is being handed back to this process.
    const completing = !!owned.length && (ready || ['finalizing', 'publishing'].includes(task.phase));
    const interrupted = task.phase === 'unknown' || (task.phase === 'finalizing' && !completing)
        || nodes.some(node => node.state === 'unknown');
    const state = task.phase === 'succeeded' ? 'succeeded' : interrupted ? 'unknown' : live || completing ? 'running'
        : ready || task.phase === 'publishing' ? 'failed' : 'awaiting';
    const status = state === 'awaiting' ? 'running' : state;
    const step = state === 'succeeded' || task.phase === 'publishing' ? 'complete-onboarding'
        : task.phase === 'finalizing' || ready ? 'starter-access' : 'stage-cards';
    const current = { step, index: 1, count: 1 };
    const latest = exact ?? (completing ? owned.at(-1) : undefined);
    const saved = task.phase === 'ready' || task.phase === 'unknown' ? task.journal : undefined;
    const progress = latest ? latest.journal(status, latest === exact) : projectProgress(task, status, saved, current);
    return { taskId: task.id, state, nodes, progress,
        ...((ready || task.phase === 'publishing') && !completing && { finishRetryAllowed: true }),
        ...(ready && !completing && task.finishCode === CONFLICT_CODE && { finishCode: CONFLICT_CODE }),
        ...(state === 'succeeded' && { subscription: task.subscription }) };
}

module.exports = { key, unfinished, writing, primary, ownerFor, lookup, readDeployment, replace, stagingPin, newTask, path, monitor, view,
    displayName, safeCode, linksFor, unavailable, busy, active, observe };