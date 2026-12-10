'use strict';

const { geoReplyChecks } = require('./rebuildOrdinaryScopedGeoReplyChecks');
const { usersReplyChecks } = require('./rebuildOrdinaryScopedUsersReplyChecks');
const { bridgeReplyChecks } = require('./rebuildUnreachableBridgeReplyChecks');

// Wire vocabulary. Host output is only matched against exact, source-defined
// observer labels at the respective reader, never copied into this envelope.
const pathReplyChecks = Object.freeze([
    'path-request-entry', 'path-request-decode', 'path-reply-encode',
    'path-lock', 'path-xray-pin', 'path-profile-main', 'path-profile-bridge', 'path-listeners', 'path-api',
    'path-routing', 'path-proof-xz', 'path-proof-exec', 'path-proof-reply', 'path-outbounds', 'path-resample',
]);
const codes = Object.freeze([
    'ADMISSION_INPUT', 'ADMISSION_DEADLINE', 'ADMISSION_OWNER', 'ADMISSION_SNAPSHOT', 'ADMISSION_CONNECTION',
    'ADMISSION_PEER', 'ADMISSION_IDENTITY', 'ADMISSION_IMAGE_MISSING', 'ADMISSION_IMAGE_DIGEST', 'ADMISSION_IMAGE_DECODE',
    'ADMISSION_API', 'MAIN_OBSERVE_EXEC', 'MAIN_OBSERVE_TARGET', 'MAIN_OBSERVE_REPLY', 'MAIN_OBSERVE_DECODE',
    'MAIN_OBSERVE_INIT', 'MAIN_OBSERVE_XRAY_UNIT', 'MAIN_OBSERVE_AGENT_UNIT', 'MAIN_OBSERVE_MAIN_FILE',
    'MAIN_OBSERVE_AGENT_CONFIG', 'MAIN_OBSERVE_LISTENER', 'MAIN_OBSERVE_AGENT_CONFIG_EPOCH', 'MAIN_OBSERVE_AGENT_RECONCILE',
    'MAIN_OBSERVE_FILES_RESAMPLE', 'MAIN_OBSERVE_XRAY_RESAMPLE', 'MAIN_OBSERVE_AGENT_RESAMPLE', 'MAIN_OBSERVE_ENCODE',
    'MAIN_OBSERVE_MAIN_DIGEST', 'MAIN_OBSERVE_AGENT_AUTH', 'MAIN_OBSERVE_AGENT_TLS', 'MAIN_OBSERVE_FLOW_SHAPE',
    'MAIN_OBSERVE_AGENT_CONFIG_PIN', 'MAIN_OBSERVE_AGENT_CONFIG_SEMANTIC', 'MAIN_RUNTIME', 'MAIN_OPENING_PIN',
    'MAIN_OBSERVE_CHANGED', 'MANAGED_TAGS', 'MANAGED_FLOW_INBOUND', 'MANAGED_FLOW_VALUE', 'MANAGED_FLOW_DRIFT',
    'USERS_STOCK_SYNC', 'USERS_INBOUND', 'USERS_CONFIG', 'USERS_CLIENT', 'USERS_FLOW', 'USERS_DUPLICATE',
    'USERS_PHASE_DRIFT', 'USERS_RPC_EXEC', 'USERS_RPC_REPLY', 'USERS_RPC_DECODE', 'USERS_RPC_ROSTER',
    'ROUTING_SERVICE', 'BOOTSTRAP_DIRECT', 'BOOTSTRAP_ROUTES', 'RECONCILE_CONTEXT', 'RECONCILE_ORDER',
    'RECONCILE_SNAPSHOT', 'RECONCILE_GENERATION', 'RECONCILE_CONCURRENT',
    'GEO_INPUT', 'GEO_SOURCE', 'GEO_IMAGES', 'GEO_PEER', 'GEO_OWNER', 'GEO_CONNECTION', 'GEO_EXEC',
    'GEO_REPLY', 'GEO_ASSET_OWNER', 'GEO_PAGE', 'GEO_SEAL', 'GEO_CHUNK', 'GEO_RANGES', 'GEO_CONSTRAINT',
    'GEO_FALLBACK', 'GEO_PATH_PLAN', 'PATH_INPUT', 'PATH_PEER', 'PATH_SOURCE', 'PATH_AUTHORITY',
    'PATH_REQUEST', 'PATH_PIN', 'PATH_ARCH', 'PATH_PROOF', 'PATH_WIRE', 'PATH_EXEC', 'PATH_REPLY',
    ...pathReplyChecks.map(check => `PATH_REPLY:${check}`),
    ...geoReplyChecks.map(check => `GEO_REPLY:${check}`),
    ...usersReplyChecks.map(check => `USERS_RPC_REPLY:${check}`),
    ...bridgeReplyChecks.map(check => `BRIDGE_REPLY:${check}`),
    'PATH_SYSTEMD', 'PATH_DECODE', 'PATH_FLOCK', 'PATH_BINDING', 'PATH_RUNTIME', 'PATH_LISTENERS',
    'PATH_ROUTE_PROOF', 'PATH_BOOKEND', 'NATIVE_INPUT', 'NATIVE_OPENING', 'NATIVE_RESULT',
]);
const allowed = new Set(codes);
const cutoverChecks = new Set(['PATH_UNPROVED', ...codes.filter(code => /^(?:PATH|GEO)_/.test(code))]);
const cutoverPhases = { BARRIER: ['prepared', 'cutover', 'final', 'restored'], STEP: ['prepare', 'cutover', 'retire'] };
const cutoverLabel = /^(BARRIER|STEP):([a-z]+):(.+):([a-f0-9]{24})(?![\s\S])/;
const nodePattern = /^[a-f0-9]{24}(?![\s\S])/;
const pathExecStages = ['arch', 'host', 'rpc'];
const pathExecReasons = ['timeout', 'output-limit', 'ssh'];
const exitReasons = new Set(Array.from({ length: 255 }, (_, i) => `exit:${i + 1}`));
const failures = new WeakMap();

function own(value, key) {
    return value && Object.getOwnPropertyDescriptor(value, key)?.value;
}

function projectNativeDetail(value) {
    const code = own(value, 'code'), nodeId = own(value, 'nodeId');
    if (!allowed.has(code) || typeof nodeId !== 'string' || !nodePattern.test(nodeId)) return;
    if (code === 'PATH_EXEC') {
        const reason = own(value, 'reason'), stage = own(value, 'stage');
        if (pathExecStages.includes(stage) && (pathExecReasons.includes(reason) || exitReasons.has(reason))) {
            return { code, nodeId, reason, stage };
        }
    }
    return { code, nodeId };
}

const nativeDetailForError = error => failures.get(error);

function projectCutoverFailureDetail(value) {
    const code = own(value, 'code'), nodeId = own(value, 'nodeId');
    if (typeof code !== 'string' || code.length > 128) return;
    const match = cutoverLabel.exec(code);
    if (!match) return;
    const [, kind, phase, check, node] = match;
    if (nodeId === node && cutoverPhases[kind].includes(phase) && cutoverChecks.has(check)) return { code, nodeId };
}

function cutoverFailureDetail(kind, phase, error, fallbackNode, acceptNode) {
    const detail = nativeDetailForError(error);
    const trusted = detail && cutoverChecks.has(detail.code) && acceptNode(detail.nodeId);
    const nodeId = trusted ? detail.nodeId : fallbackNode;
    return { code: `${kind}:${phase}:${trusted ? detail.code : 'PATH_UNPROVED'}:${nodeId}`, nodeId };
}

// Keep each caller's original public Error.code when a nested reader is
// wrapped. A plain transport exception cannot supply a diagnostic.
function markNativeFailure(error, code, nodeId, cause, pathExec) {
    const detail = nativeDetailForError(cause) ?? projectNativeDetail({ code, nodeId, ...pathExec });
    if (detail) failures.set(error, Object.freeze(detail));
    return error;
}

module.exports = { nativeDetailCodes: codes, pathReplyChecks, projectNativeDetail, nativeDetailForError, markNativeFailure,
    cutoverFailureDetail, projectCutoverFailureDetail };