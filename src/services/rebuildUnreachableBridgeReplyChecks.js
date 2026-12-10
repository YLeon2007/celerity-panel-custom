'use strict';

// Exact labels emitted by the one-end BRIDGE receiver on exit 70.
const bridgeReplyChecks = Object.freeze([
    'bridge-input', 'bridge-request', 'bridge-lock', 'bridge-machine', 'bridge-vault', 'bridge-boot',
    'bridge-manager-idle', 'bridge-unit', 'bridge-neighbor-units', 'bridge-fragment', 'bridge-binary',
    'bridge-main-file', 'bridge-file', 'bridge-process', 'bridge-cgroup', 'bridge-listeners',
    'bridge-unit-resample', 'bridge-observation', 'bridge-preimage', 'bridge-candidate', 'bridge-stage',
    'bridge-validator', 'bridge-stage-resample', 'bridge-publish', 'bridge-publication-proof',
    'bridge-stop', 'bridge-process-death', 'bridge-readback-proof', 'bridge-cleanup', 'bridge-reply',
]);

module.exports = { bridgeReplyChecks };