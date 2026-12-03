'use strict';

// Call sites supply only source-defined IDs. No exception, state, peer, or
// artifact data crosses this log boundary. Logging is never settlement proof.
function logTerminalCheck(checkId) {
    try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_terminal.refused', checkId })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

const peerPredicates = new Set(['closed', 'attested', 'runtimeUnsafe', 'binding', 'connection']);
function logTerminalPeer(nodeId, predicate, committed = false) {
    if (typeof nodeId !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId) || !peerPredicates.has(predicate)) return;
    try {
        require('../utils/logger').warn(JSON.stringify({
            event: committed ? 'rebuild.main_terminal.peer_unconfirmed' : 'rebuild.main_terminal.peer_refused',
            checkId: 'panel-peer-authority', nodeTail: nodeId.slice(-4), predicate,
        }));
    } catch { /* The logger cannot grant or revoke authority. */ }
}

async function terminalCheck(checkId, fn) {
    try { return await fn(); }
    catch (err) { logTerminalCheck(checkId); throw err; }
}

function terminalCheckSync(checkId, fn) {
    try { return fn(); }
    catch (err) { logTerminalCheck(checkId); throw err; }
}

module.exports = { logTerminalCheck, logTerminalPeer, terminalCheck: terminalCheck, terminalCheckSync };
