'use strict';

const reasons = new WeakMap();
const connectionFailures = new WeakSet();

function markExecFailure(error, reason) {
    if (reason === 'timeout' || reason === 'output-limit') reasons.set(error, reason);
    return error;
}

const execFailureReason = error => reasons.get(error);

function markExecConnectionFailure(error) {
    if (error && (typeof error === 'object' || typeof error === 'function')) connectionFailures.add(error);
    return error;
}

const isExecConnectionFailure = error => connectionFailures.has(error);

module.exports = { markExecFailure, execFailureReason, markExecConnectionFailure, isExecConnectionFailure };