'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');

const scope = new AsyncLocalStorage();
const counters = Object.freeze(['ssh-connect', 'ssh-retry', 'ssh-reuse', 'ssh-join', 'attest-machine']);
const substeps = Object.freeze(['route-proof', 'stage-images', 'native-readiness', 'python-probe',
    'xray-restart', 'xray-readiness', 'xray-restart-rpc', 'profile-activation-rpc']);
const metrics = Object.freeze([...counters, ...substeps]);
const types = Object.freeze(['timing', 'timing-summary', 'operation-timing']);
const duration = value => Number.isSafeInteger(value) && value >= 0;
const nodePattern = /^[a-f0-9]{24}(?![\s\S])/;
const elapsed = (clock, started) => Math.max(0, Math.round(clock() - started));

function projectTiming(event) {
    if (!event || !duration(event.durationMs) || !types.includes(event.type)) return;
    const { type, metric, nodeId, durationMs, count, errors, incomplete, failed } = event;
    if (incomplete !== undefined && incomplete !== true) return;
    const flag = incomplete ? { incomplete: true } : {};
    if (type === 'operation-timing') return { type, durationMs, ...flag };
    if (nodeId !== undefined && (typeof nodeId !== 'string' || !nodePattern.test(nodeId))) return;
    const base = { type, metric, ...(nodeId !== undefined && { nodeId }), durationMs, ...flag };
    if (type === 'timing' && substeps.includes(metric) && typeof failed === 'boolean') return { ...base, failed };
    if (type === 'timing-summary' && metrics.includes(metric) && duration(count) && count > 0 && duration(errors) && errors <= count)
        return { ...base, count, errors };
}

function createOperationTiming(clock = () => performance.now()) {
    const started = clock(), samples = [], totals = new Map();
    let closed = false, truncated = false;
    return {
        clock,
        add(metric, id, ms, failed, incomplete) {
            if (closed || !metrics.includes(metric) || !duration(ms)) return;
            const nodeId = typeof id === 'string' && nodePattern.test(id) ? id : undefined;
            const key = `${metric}:${nodeId ?? ''}`;
            let total = totals.get(key);
            if (!total && totals.size < 768) {
                total = { type: 'timing-summary', metric, ...(nodeId && { nodeId }), durationMs: 0, count: 0, errors: 0 };
                totals.set(key, total);
            }
            if (total) {
                total.durationMs += ms;
                total.count++;
                total.errors += Number(failed);
                if (incomplete) total.incomplete = true;
            } else truncated = true;
            if (substeps.includes(metric)) {
                if (samples.length < 384) samples.push({ type: 'timing', metric, ...(nodeId && { nodeId }), durationMs: ms,
                    failed, ...(incomplete && { incomplete: true }) });
                else truncated = true;
            }
        },
        finish() {
            closed = true;
            return [...samples, ...totals.values(), { type: 'operation-timing', durationMs: elapsed(clock, started),
                ...(truncated && { incomplete: true }) }];
        },
    };
}

function withOperationTiming(observer, fn) {
    return observer?.timing ? scope.run(observer.timing, fn) : fn();
}

const hasOperationTiming = () => Boolean(scope.getStore());

// The held channel still verifies and parses the original complete reply.
// Extract only the optional diagnostic from the known restart ACK envelope.
function observeMainRestart(channel, node, requested) {
    return Object.freeze({ ...channel, async request(frame) {
        if (frame?.action !== 'restart') return channel.request(frame);
        const fallback = startMetric('xray-restart-rpc', node, { incomplete: true });
        try {
            const reply = await channel.request(frame);
            if (requested && reply?.ok === true && Object.hasOwn(reply, 'value') &&
                Object.keys(reply).length === 3 && Object.hasOwn(reply, 'restartTiming')) {
                const { restartTiming, ...original } = reply;
                const timing = scope.getStore();
                const { restartMs, readinessMs } = restartTiming ?? {};
                if (timing && restartTiming && Object.keys(restartTiming).length === 2 &&
                    [restartMs, readinessMs].every(ms => duration(ms) && ms <= 1_800_000)) {
                    const id = node?._id?.toString();
                    timing.add('xray-restart', id, restartMs, false, false);
                    timing.add('xray-readiness', id, readinessMs, false, false);
                } else fallback?.();
                return original;
            }
            fallback?.(reply?.ok !== true);
            return reply;
        } catch (error) {
            fallback?.(true);
            throw error;
        }
    } });
}

function startMetric(metric, node, { incomplete = false, retry = false } = {}) {
    const timing = scope.getStore();
    if (!timing) return;
    const id = typeof node === 'string' ? node : node?._id?.toString();
    const started = timing.clock();
    let recorded = false;
    return (failed = false) => {
        if (recorded) return;
        recorded = true;
        const ms = elapsed(timing.clock, started);
        timing.add(metric, id, ms, failed, incomplete);
        if (retry) timing.add('ssh-retry', id, ms, failed, false);
    };
}

function measure(metric, node, fn, options) {
    const done = startMetric(metric, node, options);
    if (!done) return fn();
    const success = value => { done(options?.success ? !options.success(value) : false); return value; };
    const failure = error => { done(true); throw error; };
    try {
        const result = fn();
        return result instanceof Promise ? result.then(success, failure) : success(result);
    } catch (error) { return failure(error); }
}

module.exports = { types, metrics, nodePattern, projectTiming, createOperationTiming, withOperationTiming, hasOperationTiming,
    startMetric, measure, observeMainRestart };