'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { operationId, panelOperationSession } = require('./panelOperationObserver');
const { sessionBinding } = require('./rebuildOperationProgress');
const { operationFiles } = require('../../updater/operationFiles');
const classicSettings = require('../classicSettings');

const stages = Object.freeze({
    'update-check': ['fetch-releases', 'read-updater-status'],
    backup: ['dump', 'archive', 's3', 's3-rotation', 'rotation'],
    restore: ['upload', 'fetch', 'extract-validate', 'restore', 'cleanup'],
    'reset-traffic': ['reset-user-traffic', 'reenable-traffic-users', 'invalidate-traffic-cache'],
    'reset-stats': ['delete-stat-snapshots', 'invalidate-stats-cache'],
    'flush-cache': ['flush-redis-cache'],
    'purge-access-logs': ['truncate-access-events', 'clear-access-log-spool', 'reset-access-log-counters'],
    'bulk-delete-users': ['delete-users'],
});
const statuses = ['running', 'succeeded', 'failed', 'unknown', 'rolled-back'];
const retention = 7 * 24 * 60 * 60 * 1000;
const count = n => Number.isSafeInteger(n) && n >= 0 && n <= 1_000_000_000;
const date = stamp => new Date(stamp).toISOString();
const beginStage = step => ({ step, index: 1, count: 1 });
const isKind = kind => typeof kind === 'string' && Object.hasOwn(stages, kind);
const hasStep = (kind, step) => isKind(kind) && stages[kind].includes(step);
const directory = path.join(classicSettings?.stateDirectory ?? path.resolve(__dirname, '../../data'), 'maintenance-progress');

function maintenanceBinding(req) {
    try {
        if (panelOperationSession(req) && req.get('X-API-Key') === undefined && req.get('Authorization') === undefined) {
            return sessionBinding(req.sessionID, req.session.adminUsername, require('../../config').SESSION_SECRET);
        }
    } catch { /* No status access without an authenticated same-origin browser. */ }
}

function operationIdFromRequest(req) {
    const id = req.get?.('X-Rebuild-Operation-Id');
    return operationId(id) && req.get('X-Rebuild-Operation-Journal') === '1' && maintenanceBinding(req) ? id : undefined;
}

// Progress survives a Mongo replacement and a backend restart. It cannot
// start/replay work and has its own retention, unlike updater admission files.
function createMaintenanceProgressStore(dir, now = Date.now) {
    const files = operationFiles(dir);
    const instance = randomUUID();
    let nextSweep = 0;
    async function sweep() {
        const root = await fs.opendir(dir);
        for await (const entry of root) {
            if (!entry.isFile() || !operationId(entry.name.slice(0, 36)) || !/^(-|[a-z0-9]){36}(\.state)?\.json$/.test(entry.name)) continue;
            const filename = path.join(dir, entry.name);
            try {
                const stat = await fs.lstat(filename);
                if (stat.isFile() && stat.mtimeMs < now() - retention) await fs.unlink(filename);
            } catch { /* Concurrent cleanup/write; never affect an operation. */ }
        }
    }
    function track(id, binding, kind, { firstStep, plan } = {}) {
        if (!operationId(id) || typeof binding !== 'string' || !hasStep(kind, firstStep)) return;
        const started = now();
        const opening = { operationId: id, kind, binding, instance, started, step: firstStep };
        try { files.admit(id, opening); } catch { return; }
        if (started >= nextSweep) {
            nextSweep = started + 60 * 60 * 1000;
            void sweep().catch(() => {});
        }
        const validPlan = Array.isArray(plan) && plan.length > 0 && plan[0]?.[0] === firstStep &&
            plan.every(row => Array.isArray(row) && hasStep(kind, row[0]) && count(row[1]) && row[1] > 0);
        let roster = validPlan ? plan.map(row => [...row]) : null;
        const total = roster?.reduce((sum, row) => sum + row[1], 0);
        if (!count(total)) roster = null;
        let step = firstStep, stepSince = started, status = 'running', ordinal = 0, weight = 0, completed = false;
        let unitDone = 0, unitTotal = null, lastPublished = started, stepFailed = false;
        const events = [{ at: date(started), ...beginStage(step), result: 'started' }];
        function publish(result) {
            const t = now();
            if (result) {
                events.push({ at: date(t), ...beginStage(step), result });
                if (events.length > 16) events.shift();
            }
            lastPublished = t;
            const d = unitTotal ?? (roster ? total : null);
            const n = unitTotal === null ? weight : unitDone;
            const work = {
                stepNumber: roster && unitTotal === null ? ordinal + 1 : null,
                stepCount: roster && unitTotal === null ? roster.length : null,
                completedWeight: d === null ? null : n, totalWeight: d,
                startedAt: date(stepSince), percent: d === null ? null : Math.min(status === 'succeeded' ? 100 : 99, Math.floor(100 * n / d)),
            };
            try { files.publish(id, { operationId: id, kind, status, current: beginStage(step), work, events }); }
            catch { /* Advisory writes cannot change the business result. */ }
        }
        publish();
        return {
            operationId: id, binding,
            stage(next) {
                if (status !== 'running' || !hasStep(kind, next) || next === step) return;
                if (roster && roster[++ordinal]?.[0] !== next) roster = null;
                if (roster && !completed) roster = null;
                step = next; stepSince = now(); completed = false;
                publish('started');
            },
            complete() {
                if (status !== 'running' || completed) return;
                completed = true;
                if (roster) weight += roster[ordinal][1];
                publish('succeeded');
            },
            failStep() {
                if (status !== 'running' || completed) return;
                stepFailed = true;
                publish('failed');
            },
            units(done, expected) {
                if (status !== 'running' || !count(done) || !count(expected) || expected === 0 || done > expected
                    || (unitTotal !== null && (expected !== unitTotal || done < unitDone))) return;
                const first = unitTotal === null;
                unitDone = done; unitTotal = expected;
                if (first || now() - lastPublished >= 250 || done === expected) publish();
            },
            finish(outcome) {
                if (status !== 'running' || !statuses.includes(outcome) || outcome === 'running') return;
                status = stepFailed && outcome === 'succeeded' ? 'failed' : outcome;
                publish(status === 'rolled-back' ? 'failed' : status);
            },
        };
    }
    function read(id, binding, kind) {
        if (!operationId(id) || !binding || !isKind(kind)) return null;
        try {
            const opening = files.admission(id);
            if (opening?.operationId !== id || opening?.kind !== kind || opening?.binding !== binding
                || !hasStep(kind, opening.step) || !Number.isSafeInteger(opening.started) || opening.started < now() - retention) return null;
            const row = files.state(id);
            if (!row || row.operationId !== id || row.kind !== kind || !statuses.includes(row.status) || !hasStep(kind, row.current?.step)) {
                return { operationId: id, kind, status: opening.instance === instance ? 'running' : 'unknown',
                    current: beginStage(opening.step), work: { percent: null, startedAt: date(opening.started) }, events: [] };
            }
            if (row.status === 'running' && opening.instance !== instance) return { ...row, status: 'unknown' };
            return row;
        } catch { return null; }
    }
    return { track, read };
}

const store = createMaintenanceProgressStore(directory);
const observeMaintenance = (req, kind, options) => store.track(operationIdFromRequest(req), maintenanceBinding(req), kind, options);
const readMaintenance = (req, id, kind) => store.read(id, maintenanceBinding(req), kind);

// The admission is not optional when the journal/header is absent. Existing
// progress methods still report their own disposition, independent of the live
// marker; callers must finish the latter in their business/cleanup finally.
const admitMaintenance = (req, kind) => require('./panelAdminAdmission').startPanelOperation(req, kind);

module.exports = { createMaintenanceProgressStore, maintenanceBinding, operationIdFromRequest, observeMaintenance, readMaintenance, admitMaintenance };
