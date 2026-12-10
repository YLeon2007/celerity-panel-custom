'use strict';

const reasons = new WeakMap();

function markExecFailure(error, reason) {
    if (reason === 'timeout' || reason === 'output-limit') reasons.set(error, reason);
    return error;
}

const execFailureReason = error => reasons.get(error);

module.exports = { markExecFailure, execFailureReason };