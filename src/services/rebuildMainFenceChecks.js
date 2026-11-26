'use strict';

// Only source-defined IDs cross this log boundary; never log the exception or
// the value being checked. Keep both false and thrown errors unchanged.
function logMainFenceCheck(checkId) {
    try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_fence.refused', checkId })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

function fenceFact(checkId, value) {
    if (!value) logMainFenceCheck(checkId);
    return value;
}

async function fenceProbe(checkId, fn) {
    try { return fenceFact(checkId, await fn()); }
    catch (err) { logMainFenceCheck(checkId); throw err; }
}

module.exports = { logMainFenceCheck, fenceFact, fenceProbe };
