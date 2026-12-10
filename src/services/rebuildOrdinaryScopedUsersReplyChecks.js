'use strict';

// Exact labels emitted by the embedded managed-users observer on exit 70.
const usersReplyChecks = Object.freeze([
    'users-input', 'users-listener', 'users-rpc-exec', 'users-rpc-decode', 'users-count',
    'users-roster', 'users-roster-resample', 'users-listener-resample', 'users-encode',
]);

module.exports = { usersReplyChecks };