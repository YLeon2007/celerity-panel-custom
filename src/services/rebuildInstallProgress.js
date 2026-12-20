'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const operationScope = new AsyncLocalStorage();

// Only guarded panel handlers install this context. Service calls from other
// ingress points and nested work of a different kind do not adopt the journal.
function withL2tpProgress(kind, observer, run) {
    if (!observer) return run();
    const scope = { kind, observer, active: true };
    return operationScope.run(scope, async () => {
        try { return await run(); }
        finally { scope.active = false; }
    });
}

function l2tpProgress(kind) {
    const scope = operationScope.getStore();
    if (!scope?.active || scope.kind !== kind) return undefined;
    const report = (method, ...args) => {
        if (!scope.active) return;
        try { scope.observer[method](...args); } catch { /* Advisory. */ }
    };
    return { plan: steps => report('plan', steps), advance: (step, name) => report('advance', step, name) };
}

const ranges = Object.freeze({ preflight: [0, 0], reserve: [10, 10], preparePackages: [20, 49],
    prepare: [50, 50], install: [65, 65], foreignCleanup: [70, 70], restart: [80, 80], verify: [92, 92], unknown: [10, 92],
    installed: [100, 100] });
const validPercent = (stage, percent) => typeof stage === 'string' && Object.hasOwn(ranges, stage) && Number.isInteger(percent)
    && percent >= ranges[stage][0] && percent <= ranges[stage][1];
function publicProgress(row) {
    const p = row?.installProgress;
    if (!p || Object.getPrototypeOf(p) !== Object.prototype || Object.keys(p).length !== 3
        || !['stage', 'percent', 'at'].every(k => Object.hasOwn(p, k)) || typeof p.stage !== 'string'
        || !validPercent(p.stage, p.percent) || !(p.at instanceof Date) || !Number.isFinite(p.at.getTime())) return null;
    // A stale/forged presentation field cannot announce completion.
    if ((p.stage === 'installed' ? row.status !== 'installed' : row.status !== 'installing') || p.stage === 'preflight') return null;
    return { stage: p.stage, percent: p.percent, at: p.at.toISOString() };
}

module.exports = { stages: Object.freeze(Object.keys(ranges).filter(stage => stage !== 'preflight')), validPercent, publicProgress, withL2tpProgress, l2tpProgress };
