'use strict';

// Exact stdout labels emitted by the Python observer on exit 70. The
// historical geo-asset-owner refusal has its own diagnostic code.
const geoReplyChecks = Object.freeze([
    'geo-request-entry', 'geo-request-decode', 'geo-request-binding',
    'geo-request-country', 'geo-request-page', 'geo-request-profile',
    'geo-unit-exec', 'geo-unit-reply', 'geo-unit-properties', 'geo-unit-state',
    'geo-unit-job', 'geo-unit-invocation', 'geo-unit-pid', 'geo-unit-resample',
    'geo-pidfd', 'geo-pidfd-state', 'geo-proc-exe', 'geo-proc-cmdline', 'geo-proc-exe-generation',
    'geo-proc-root', 'geo-proc-mount-ns', 'geo-proc-start-ticks', 'geo-proc-birth',
    'geo-proc-environ', 'geo-proc-asset-alias', 'geo-proc-resample',
    'geo-config-file-open', 'geo-config-file-kind', 'geo-config-file-owner', 'geo-config-file-mode',
    'geo-config-file-ctime', 'geo-config-file-size', 'geo-config-file-read', 'geo-config-file-generation',
    'geo-config-opening-pin', 'geo-config-resample',
    'geo-asset-override', 'geo-asset-dir-stat', 'geo-asset-dir-mode', 'geo-asset-dir-ctime',
    'geo-asset-fallback-stat', 'geo-asset-fallback-ctime', 'geo-asset-missing', 'geo-asset-resample',
    'geo-asset-file-stat', 'geo-asset-file-open', 'geo-asset-file-kind', 'geo-asset-file-mode',
    'geo-asset-file-ctime', 'geo-asset-file-size', 'geo-asset-file-read', 'geo-asset-file-generation',
    'geo-project-varint', 'geo-project-field-tag', 'geo-project-field-wire', 'geo-project-field-length',
    'geo-project-group', 'geo-project-group-name', 'geo-project-cidr', 'geo-project-ranges', 'geo-project-country',
    'geo-reply-compress', 'geo-reply-chunk', 'geo-reply-encode',
]);

module.exports = { geoReplyChecks };