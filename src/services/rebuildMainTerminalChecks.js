'use strict';

// Call sites supply only source-defined IDs. No exception, state, peer, or
// artifact data crosses this log boundary. Logging is never settlement proof.
function logTerminalCheck(checkId) {
    try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.main_terminal.refused', checkId })); }
    catch { /* Diagnostics must not change the outcome. */ }
}

async function terminalCheck(checkId, fn) {
    try { return await fn(); }
    catch (err) { logTerminalCheck(checkId); throw err; }
}

function terminalCheckSync(checkId, fn) {
    try { return fn(); }
    catch (err) { logTerminalCheck(checkId); throw err; }
}

module.exports = { logTerminalCheck, terminalCheck, terminalCheckSync };
