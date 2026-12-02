'use strict';

// Only the authenticated DIRECT reply paths mint these diagnostics. Neither
// an error.code nor a caller-supplied checkId attests what happened on a host.
const checks = new WeakMap();
const mainReattestCheckId = error => checks.get(error);

function targetDirectRefusal(error) {
    checks.set(error, 'target-direct-reattest');
    return error;
}

function noteDirectCheckRefusal(error) {
    checks.set(error, 'neighbor-direct-check');
}

function preserveDirectCheckRefusal(original, wrapped) {
    if (mainReattestCheckId(original) === 'neighbor-direct-check') noteDirectCheckRefusal(wrapped);
    return wrapped;
}

module.exports = { mainReattestCheckId, targetDirectRefusal, noteDirectCheckRefusal, preserveDirectCheckRefusal };
