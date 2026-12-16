'use strict';

const { createHash } = require('node:crypto');
const { appliedGroupSubject } = require('./rebuildPathStatus');

const appliedStatuses = ['deployed', 'online', 'offline'];
const families = [6, 4];
const eligible = { active: true, lifecycle: null, rebuildDelete: { $ne: true },
    status: { $in: appliedStatuses }, 'rebuildAppliedPathGroup.version': 1 };
const projection = { _id: 1, active: 1, status: 1, rebuildApplied: 1, rebuildAppliedPathGroup: 1, rebuildApplyEpoch: 1 };

function pathObservationSubject(row) {
    if (row?.active !== true || row.lifecycle || row.rebuildDelete || row.rebuildApplied === null
        || !appliedStatuses.includes(row.status)) return;
    const group = appliedGroupSubject(row);
    if (!group || typeof group.epoch !== 'string' || !/^[a-f0-9]{32}$/.test(group.epoch)) return;
    // appliedGroupSubject validates the version and the complete ordered path
    // roster. Hash the canonical fields so storage order cannot affect identity.
    const generation = createHash('sha256').update(JSON.stringify(['dual-path-v1', group.groupId,
        group.sourceNodeId, group.gatewayNodeId, group.returnDelaySec, group.epoch])).digest('hex');
    return { ...group, generation };
}

function projectPathObservation(row, now, maxAgeMs) {
    const proof = row.rebuildPathObservation;
    const observedAt = proof?.observedAt instanceof Date ? proof.observedAt.getTime() : NaN;
    const expiresAt = observedAt + maxAgeMs;
    if (proof?.version !== 1 || proof.controller !== 'running' || !(observedAt <= now && now < expiresAt)
        || typeof proof.generation !== 'string' || proof.generation !== pathObservationSubject(row)?.generation
        || !Array.isArray(proof.paths) || proof.paths.length !== families.length) return;
    const paths = families.map(family => proof.paths.find(path => path?.family === family && path.pathId === `v${family}`));
    if (!paths.every(path => path && [true, false, null].includes(path.ok))) return;
    const active = paths.find(path => path.pathId === proof.activePathId && path.family === proof.activeFamily && path.ok === true);
    const timing = { lastHealthCheck: proof.observedAt, observationExpiresAt: expiresAt };
    if (active) return { status: 'online', tunnelState: 'up', activeFamily: active.family, ...timing };
    if (paths.every(path => path.ok === false)) return { status: 'offline', tunnelState: 'down', ...timing };
}

function fromReading(subject, { status, checkedAt }) {
    const sampled = status.controller === 'running' && status.observedAt && status.paths.some(path => path.ok !== null);
    const observedAt = sampled ? new Date(status.observedAt) : checkedAt;
    const activeFamily = sampled ? status.activeFamily : null;
    const controller = sampled ? 'running' : status.controller === 'stopped' ? 'stopped' : 'unknown';
    return { version: 1, generation: subject.generation, observedAt, controller,
        activePathId: activeFamily === null ? null : `v${activeFamily}`, activeFamily,
        paths: families.map(family => ({ pathId: `v${family}`, family,
            ok: sampled ? status.paths.find(path => path.family === family)?.ok ?? null : null })) };
}

function createPathObservationSweep({ Link, readSource, withIdleSource }) {
    const batchSize = 50, concurrency = 5, maxTimeMS = 2000;
    let cursor;
    const page = range => Link.collection.find({ ...eligible, ...range }, { projection, sort: { _id: 1 },
        limit: batchSize, maxTimeMS, readPreference: 'primary', readConcern: { level: 'majority' } }).toArray();
    async function sample(sourceNodeId, group, allowed) {
        const readings = await readSource(sourceNodeId, group.map(({ subject }) => subject), allowed);
        for (const { row, subject } of group) {
            const reading = readings.get(subject.groupId);
            const proof = reading && fromReading(subject, reading);
            if (!proof) continue;
            const update = { rebuildPathObservation: proof };
            await Link.validate(update, ['rebuildPathObservation']);
            if (!allowed()) return;
            // Exact raw BSON receipt and epoch fence an in-flight read against
            // Apply, including a re-apply of the same group. No timestamps or
            // business state are written by this display-only publisher.
            await Link.collection.updateOne({ ...eligible, _id: row._id, rebuildApplyEpoch: subject.epoch,
                rebuildApplied: { $not: { $type: 'null' } }, rebuildAppliedPathGroup: row.rebuildAppliedPathGroup,
                'rebuildAppliedPathGroup.0': { $exists: false },
                $or: [{ 'rebuildPathObservation.generation': { $ne: subject.generation } },
                    { 'rebuildPathObservation.observedAt': { $lt: proof.observedAt } }],
            }, { $set: update }, { maxTimeMS, timeoutMS: maxTimeMS });
        }
    }
    return async function sweepPaths() {
        let rows = await page(cursor ? { _id: { $gt: cursor } } : {});
        if (!rows.length && cursor) rows = await page({});
        cursor = rows.length === batchSize ? rows.at(-1)._id : undefined;
        const bySource = new Map();
        for (const row of rows) {
            const subject = pathObservationSubject(row);
            if (!subject) continue;
            if (!bySource.has(subject.sourceNodeId)) bySource.set(subject.sourceNodeId, []);
            bySource.get(subject.sourceNodeId).push({ row, subject });
        }
        const groups = [...bySource];
        for (let i = 0; i < groups.length; i += concurrency) {
            await Promise.allSettled(groups.slice(i, i + concurrency).map(([source, group]) =>
                withIdleSource(source, allowed => sample(source, group, allowed))));
        }
    };
}

module.exports = { createPathObservationSweep, pathObservationSubject, projectPathObservation };
