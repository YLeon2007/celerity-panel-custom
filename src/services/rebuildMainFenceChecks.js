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

const preAckPeerChecks = new Set(['closed', 'attested', 'runtimeUnsafe', 'binding', 'connection']);
function logPreAckPeer(nodeId, predicate) {
    if (typeof nodeId !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId)) return;
    try { require('../utils/logger').warn(JSON.stringify({
        event: 'rebuild.main_pre_ack.peer_refused', checkId: 'panel-peer-authority',
        nodeTail: nodeId.slice(-4), predicate: preAckPeerChecks.has(predicate) ? predicate : 'verify',
    })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

module.exports = { logMainFenceCheck, fenceFact, fenceProbe, logPreAckPeer };
