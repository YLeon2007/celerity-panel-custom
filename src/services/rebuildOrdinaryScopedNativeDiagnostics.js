'use strict';

const { geoReplyChecks } = require('./rebuildOrdinaryScopedGeoReplyChecks');
const { usersReplyChecks } = require('./rebuildOrdinaryScopedUsersReplyChecks');
const { bridgeReplyChecks } = require('./rebuildUnreachableBridgeReplyChecks');
const { reconcileReason, projectReconcileCheck } = require('./rebuildMainReconcileChecks');
const { authorityReason, projectHoldDetail } = require('./rebuildMainManagerChecks');

// Wire vocabulary. Host output is only matched against exact, source-defined
// observer labels at the respective reader, never copied into this envelope.
const pathReplyChecks = Object.freeze([
    'path-request-entry', 'path-request-decode', 'path-reply-encode',
    'path-lock', 'path-xray-pin', 'path-profile-main', 'path-profile-bridge', 'path-listeners', 'path-api',
    'path-routing', 'path-proof-xz', 'path-proof-exec', 'path-proof-reply', 'path-outbounds', 'path-resample',
]);
const codes = Object.freeze([
    'ADMISSION_INPUT', 'ADMISSION_DEADLINE', 'ADMISSION_OWNER', 'ADMISSION_SNAPSHOT', 'ADMISSION_CONNECTION', 'ADMISSION_CONNECTION_ISSUE',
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
const fenceChecks = new Set(['ADMISSION_DEADLINE', 'ADMISSION_OWNER', 'ADMISSION_SNAPSHOT', 'ADMISSION_CONNECTION', 'ADMISSION_CONNECTION_ISSUE']);
const fencePositions = ['before-observe', 'after-serving'];
const observeChecks = new Set(['MAIN_OBSERVE_EXEC', 'USERS_RPC_EXEC']);
const observeCauses = ['authority', 'attest', 'connection', 'exec-timeout', 'exec-output-limit', 'exec-error'];
// Scope admission is bounded to 30 minutes. Keep the cause if an in-flight
// check takes longer, and omit that elapsed reading instead of clamping it.
const maxObserveElapsedMs = 30 * 60 * 1000;
const reconcileChecks = new Set([...fenceChecks, 'MAIN_RUNTIME', 'ROUTING_SERVICE',
    ...codes.filter(code => /^(?:RECONCILE_|MAIN_OBSERVE_|USERS_RPC_)/.test(code))]);
const cutoverPhases = { BARRIER: ['prepared', 'cutover', 'final', 'restored'], STEP: ['prepare', 'cutover', 'retire'] };
const cutoverLabel = /^(BARRIER|STEP):([a-z]+):(.+):([a-f0-9]{24})(?![\s\S])/;
const nodePattern = /^[a-f0-9]{24}(?![\s\S])/;
const pathExecStages = ['arch', 'host', 'rpc'];
const pathExecReasons = ['timeout', 'output-limit', 'ssh'];
const exitReasons = new Set(Array.from({ length: 255 }, (_, i) => `exit:${i + 1}`));
const failures = new WeakMap();
const mainObserveFailures = new WeakMap();
const nativeStep = 'NATIVE_STEP';
const runtimeReason = 'REBUILD_MAIN_RUNTIME_UNPROVED';
const runtimeChecks = new Set([
    'runtime-deadline', 'runtime-snapshot', 'runtime-routes', 'runtime-plan', 'runtime-proof-file', 'runtime-unit',
    'runtime-pid', 'runtime-process', 'runtime-listener', 'runtime-proof-exec', 'runtime-proof-reply', 'runtime-resample',
    'runtime-xray', 'runtime-agent',
    'runtime-plan-size', 'runtime-proof-input', 'runtime-proof-api', 'runtime-proof-route', 'runtime-proof-users',
]);
const isNativeRead = (check, action) => check === nativeStep && action === 'read';
const stepActions = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'verify-reconciled', 'verify', 'check'];
const frameChecks = ['frame-binding', 'authority', 'connection', 'liveness', 'frame-state', 'active-intent', 'journal-intent',
    'terminal-journal', 'transport-live', 'transport-binding'];
const keepaliveTimeout = 'Keepalive timeout'; // Exact ssh2 client error message.
const transportCodes = new Set(['SSH_HELD_TIMEOUT', 'SSH_HELD_PROTOCOL', 'SSH_HELD_IO', 'SSH_HELD_VERIFY', 'SSH_HELD_REVOKED']);
const directReason = 'REBUILD_DIRECT_RECEIPT_UNPROVED';
const directChecks = new Set(['install-owner', 'runtime-boot', 'profile-pin', 'ppp-observer', 'runtime-sample', 'runtime-epoch',
    'unit-dependencies', 'bridge-unit', 'framework-files', 'kernel-policy', 'live-sockets', 'receipt-boundary']);
// Mirrors _REASONS in rebuildTransitMainWire.py. In particular, the bound
// STOP_NO_EFFECT receipt is a different protocol result, not a diagnostic.
const receiverReasons = new Set([
    'REBUILD_MAIN_WIRE_REQUEST', 'REBUILD_MAIN_WIRE_PHASE', 'REBUILD_MAIN_WIRE_EOF', 'REBUILD_MAIN_WIRE_LIMIT',
    'REBUILD_MAIN_WIRE_SETTLEMENT', 'REBUILD_MAIN_CAS_UNPROVED', directReason,
    'REBUILD_DIRECT_RECEIPT_LAYOUT_UNSUPPORTED', 'REBUILD_DIRECT_RECEIPT_REQUIRES_NETWORK', 'REBUILD_DIRECT_RECEIPT_MAIN_DRIFT',
    'REBUILD_DIRECT_RECEIPT_WRITER_EXCLUSION_UNPROVED', 'REBUILD_DIRECT_RECEIPT_FINAL_UNPROVED', 'REBUILD_DIRECT_RECEIPT_WRITE_UNCONFIRMED',
    'REBUILD_MAIN_LOCK_UNPROVED', 'REBUILD_MAIN_AUTHORITY_UNPROVED', runtimeReason, 'REBUILD_MAIN_SESSION_STATE',
    'REBUILD_MAIN_PUBLICATION_UNCONFIRMED', 'REBUILD_MAIN_RESTART_UNCONFIRMED', 'REBUILD_AGENT_EXCLUSION_UNPROVED',
    'REBUILD_AGENT_MANAGED_PROFILE_UNPROVED', 'REBUILD_AGENT_WINDOW_STATE', 'REBUILD_AGENT_STOP_UNCONFIRMED',
    'REBUILD_AGENT_START_UNCONFIRMED', reconcileReason,
]);
const receiverRefusals = new WeakMap();
const holdDetails = new WeakMap();
const holdDetailForError = error => holdDetails.get(error);

function own(value, key) {
    try { return value && Object.getOwnPropertyDescriptor(value, key)?.value; }
    catch { return undefined; }
}

const isKeepaliveTimeout = error => own(error, 'message') === keepaliveTimeout;

function receiverCheck(reason, checkId) {
    if (reason === reconcileReason) return projectReconcileCheck(checkId);
    if (reason === directReason && directChecks.has(checkId)) return checkId;
    if (reason === runtimeReason && runtimeChecks.has(checkId)) return checkId;
}

function projectRuntimeHold(checkId) {
    if (runtimeChecks.has(checkId)) return { checkId };
}

function markScopedReceiverRefusal(error, reply) {
    if (!reply || Object.getPrototypeOf(reply) !== Object.prototype || own(reply, 'ok') !== false) return error;
    const keys = Reflect.ownKeys(reply), reason = own(reply, 'reason');
    if (!receiverReasons.has(reason)) return error;
    if (reason === authorityReason && keys.length === 3 && (keys.includes('checkId') || keys.includes('checks'))) {
        const detail = projectHoldDetail(own(reply, 'checkId'), own(reply, 'checks'));
        if (detail) holdDetails.set(error, Object.freeze(detail));
    } else if (!keys.every(key => ['ok', 'reason', 'checkId'].includes(key))) return error;
    const checkId = receiverCheck(reason, own(reply, 'checkId'));
    if (reason === runtimeReason && checkId) holdDetails.set(error, Object.freeze({ checkId }));
    receiverRefusals.set(error, { reason, ...(checkId && { checkId }) });
    return error;
}

function projectReconciledFields(value, check) {
    const fence = own(value, 'fence');
    if (fenceChecks.has(check) && fencePositions.includes(fence)) return { fence };
    const observeCause = own(value, 'observeCause');
    if (observeChecks.has(check) && observeCauses.includes(observeCause)) {
        const elapsedMs = own(value, 'elapsedMs');
        return { observeCause, ...(Number.isSafeInteger(elapsedMs) && elapsedMs >= 0 && elapsedMs <= maxObserveElapsedMs && { elapsedMs }) };
    }
}

function markMainObserveFailure(error, observeCause, elapsedMs) {
    const fields = projectReconciledFields({ observeCause, elapsedMs }, 'MAIN_OBSERVE_EXEC');
    if (fields && error && (typeof error === 'object' || typeof error === 'function')) mainObserveFailures.set(error, Object.freeze(fields));
    return error;
}

const mainObserveDetailForError = error => mainObserveFailures.get(error);

function stepCheck(check, action) {
    return cutoverChecks.has(check) || (action === 'verify-reconciled' && reconcileChecks.has(check));
}

function projectStepFields(value, check) {
    const action = own(value, 'action'), reason = own(value, 'reason'), checkId = own(value, 'checkId');
    const transportCode = own(value, 'transportCode'), frameCheck = own(value, 'frameCheck');
    const allowsCheck = reason !== runtimeReason || isNativeRead(check, action);
    if (!stepActions.includes(action) || (reason !== undefined && !receiverReasons.has(reason)) ||
        (checkId !== undefined && (!allowsCheck || receiverCheck(reason, checkId) !== checkId)) ||
        (transportCode !== undefined && transportCode !== keepaliveTimeout && !transportCodes.has(transportCode)) ||
        (frameCheck !== undefined && !frameChecks.includes(frameCheck))) return;
    return { action, ...(reason && { reason }), ...(checkId && { checkId }), ...(transportCode && { transportCode }),
        ...(frameCheck && { frameCheck }), ...(action === 'verify-reconciled' && projectReconciledFields(value, check)) };
}

function markScopedStepFailure(error, nodeId, { action, frameCheck }, cause) {
    const refusal = receiverRefusals.get(cause);
    const rawCode = own(cause, 'code');
    const transportCode = isKeepaliveTimeout(cause) ? keepaliveTimeout
        : transportCodes.has(rawCode) ? rawCode : undefined;
    const previous = nativeDetailForError(cause);
    const code = previous?.nodeId === nodeId && stepCheck(previous.code, action) ? previous.code : nativeStep;
    const stepRefusal = refusal?.reason === runtimeReason && !isNativeRead(code, action) ? { reason: runtimeReason } : refusal;
    const fields = projectStepFields({ ...(code !== nativeStep && previous), action, ...stepRefusal, transportCode,
        frameCheck: frameChecks.includes(frameCheck) ? frameCheck : undefined }, code);
    if (fields && typeof nodeId === 'string' && nodePattern.test(nodeId)) failures.set(error, Object.freeze({ code, nodeId, ...fields }));
    return error;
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
    return { code, nodeId, ...projectReconciledFields(value, code) };
}

const nativeDetailForError = error => failures.get(error);

function projectCutoverFailureDetail(value) {
    const code = own(value, 'code'), nodeId = own(value, 'nodeId');
    if (typeof code !== 'string' || code.length > 128) return;
    const match = cutoverLabel.exec(code);
    if (!match) return;
    const [, kind, phase, check, node] = match;
    if (nodeId !== node || !cutoverPhases[kind].includes(phase)) return;
    const action = own(value, 'action');
    if (kind === 'STEP' && (check === nativeStep || (action !== undefined && stepCheck(check, action)))) {
        const fields = projectStepFields(value, check);
        if (fields) return { code, nodeId, ...fields };
        return;
    }
    if (cutoverChecks.has(check)) return { code, nodeId };
}

function projectRuntimeReadDetail(value, { beforeDispatch = false } = {}) {
    const detail = projectCutoverFailureDetail(value);
    if (detail?.action !== 'read' || detail.reason !== runtimeReason) return;
    const phases = beforeDispatch ? ['prepare', 'cutover'] : cutoverPhases.STEP;
    if (!phases.some(phase => detail.code === `STEP:${phase}:${nativeStep}:${detail.nodeId}`)) return;
    if (beforeDispatch) {
        // Require exactly the projected own fields, with checkId absent for legacy readers.
        if (detail.transportCode || detail.frameCheck) return;
        try {
            const keys = Object.keys(detail), supplied = Reflect.ownKeys(value);
            if (supplied.length !== keys.length || !keys.every(key => supplied.includes(key))) return;
        } catch { return; }
    }
    return detail;
}

function cutoverFailureDetail(kind, phase, error, fallbackNode, acceptNode) {
    const detail = nativeDetailForError(error);
    const trusted = detail && (cutoverChecks.has(detail.code) ||
        (kind === 'STEP' && (detail.code === nativeStep || stepCheck(detail.code, detail.action)))) && acceptNode(detail.nodeId);
    const nodeId = trusted ? detail.nodeId : fallbackNode;
    return { code: `${kind}:${phase}:${trusted ? detail.code : 'PATH_UNPROVED'}:${nodeId}`, nodeId,
        ...(kind === 'STEP' && trusted && detail.action && projectStepFields(detail, detail.code)) };
}

// Keep each caller's original public Error.code when a nested reader is
// wrapped. A plain transport exception cannot supply a diagnostic.
function markNativeFailure(error, code, nodeId, cause, fields) {
    const detail = nativeDetailForError(cause) ?? projectNativeDetail({ code, nodeId, ...fields, ...mainObserveDetailForError(cause) });
    if (detail) failures.set(error, Object.freeze(detail));
    return error;
}

module.exports = { nativeDetailCodes: codes, pathReplyChecks, projectNativeDetail, nativeDetailForError, markNativeFailure,
    markMainObserveFailure, mainObserveDetailForError, holdDetailForError, projectRuntimeHold,
    cutoverFailureDetail, projectCutoverFailureDetail, projectRuntimeReadDetail,
    markScopedStepFailure, markScopedReceiverRefusal, isKeepaliveTimeout, keepaliveTimeout };