'use strict';

const { projectNativeDetail, projectCutoverFailureDetail, projectRuntimeReadDetail, projectRuntimeHold } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { projectHoldDetail } = require('./rebuildMainManagerChecks');

// Public vocabulary only. Never project a host error code, message, or payload.
const steps = [
    'MODE', 'REQUEST', 'STOCK_DEPENDENCIES', 'ENCRYPTION_KEY', 'NATIVE_READER', 'CONFIRMATION_REQUIRED',
    'SCOPE_MISSING', 'ANCHOR', 'COMPONENT_SCOPE', 'REMOVED_LINKS', 'MEMBERSHIP', 'PROTECTED_CLIENTS', 'CLIENT_SAFETY',
    'ACCOUNT_EXITS', 'ACCOUNT_MAPS', 'ACCOUNT_SCOPE', 'CLIENT_AUTHORITY', 'DATABASE', 'LINK_KEYS', 'EXACT_PROFILES',
    'PREDECESSOR', 'RELAY_PEERS', 'BUSINESS_READINESS', 'AUTHORITY_OBSERVATION', 'DIRECT_AUTHORITY',
    'PROFILE_PINS', 'PROFILE_PREIMAGE', 'PROFILE_GENERATION', 'STAGE_IMAGES', 'NATIVE_READINESS', 'PATH_READINESS',
    'WINDOW_READINESS', 'INSPECTION',
];
const ordinaryScopedReasons = Object.freeze(Object.fromEntries(steps.map(step => [step, `REBUILD_ORDINARY_SCOPED_${step}`])));
const portalIdentityRequired = 'REBUILD_PORTAL_IDENTITY_REQUIRED';
const peerIdentityRequired = 'REBUILD_SCOPED_PEER_IDENTITY_REQUIRED';
const pythonStdlibMissing = 'REBUILD_NODE_PYTHON_STDLIB_MISSING';
const allowlist = new Set([...Object.values(ordinaryScopedReasons), portalIdentityRequired, peerIdentityRequired, pythonStdlibMissing]);
const isOrdinaryScopedRefusal = reason => allowlist.has(reason);
const activationRefusalCode = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
const scopedUnknownCode = 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN';
const scopeCodes = Object.freeze(['SCOPE:AUTHORITY', 'SCOPE:DIRECT', 'SCOPE:ACQUIRE', 'SCOPE:OPENING', 'SCOPE:BUSINESS_VERIFY', 'SCOPE:SSH']);
const acquisitionReasons = Object.freeze(['CONNECTION', 'OPEN', 'CHANNEL', 'HOLD']);
const activationDetailCodes = Object.freeze(['SCOPE', 'DIRECT', 'ESTATE', 'BUSINESS', 'PATH_PLAN', 'PREVIEW_CHANGED', 'OPERATION_ID', ...scopeCodes]);
const pinDiffs = Object.freeze(['read', 'digest', 'generation', 'digest-and-generation']);
const nodePattern = /^[a-f0-9]{24}(?![\s\S])/;
function own(value, key) {
    try { return value && Object.getOwnPropertyDescriptor(value, key)?.value; }
    catch { return undefined; }
}
const scopeFailures = new WeakMap();

function projectNativeTransitRefusal(value) {
    const code = own(value, 'code'), source = own(value, 'detail');
    if (code === pythonStdlibMissing) {
        const nodeId = own(source, 'nodeId');
        if (own(source, 'code') === code && typeof nodeId === 'string' && nodePattern.test(nodeId))
            return { code, detail: { code, nodeId } };
    } else if (code === ordinaryScopedReasons.NATIVE_READINESS) {
        const detail = projectNativeDetail(source);
        if (detail) return { code, detail };
    } else if (code === ordinaryScopedReasons.WINDOW_READINESS) {
        const detail = projectScopeDetail(source);
        if (detail) return { code, detail };
    }
}

function projectTransitRefusal(value) {
    const refusal = own(value, 'code');
    if (refusal !== activationRefusalCode && refusal !== scopedUnknownCode) return projectNativeTransitRefusal(value);
    const detail = own(value, 'detail'), code = own(detail, 'code');
    if (scopeCodes.includes(code)) {
        const projected = projectScopeDetail(detail);
        if (projected) return { code: refusal, detail: projected };
        return;
    }
    if (refusal === scopedUnknownCode) {
        const projected = projectCutoverFailureDetail(detail);
        if (projected) return { code: refusal, detail: projected };
        return;
    }
    if (!activationDetailCodes.includes(code)) {
        const projected = projectRuntimeReadDetail(detail, { beforeDispatch: true });
        if (projected) return { code: activationRefusalCode, detail: projected };
        return;
    }
    if (code !== 'DIRECT' && code !== 'ESTATE') return { code: activationRefusalCode, detail: { code } };
    const nodeId = own(detail, 'nodeId');
    if (typeof nodeId !== 'string' || !nodePattern.test(nodeId)) return;
    if (code === 'DIRECT') return { code: activationRefusalCode, detail: { code, nodeId } };
    const profile = own(detail, 'profile'), pinDiff = own(detail, 'pinDiff');
    if (['main', 'bridge'].includes(profile) && pinDiffs.includes(pinDiff)) {
        return { code: activationRefusalCode, detail: { code, nodeId, profile, pinDiff } };
    }
}

function projectScopeDetail(detail) {
    const code = own(detail, 'code'), nodeId = own(detail, 'nodeId');
    if (code === 'SCOPE:AUTHORITY' || code === 'SCOPE:BUSINESS_VERIFY') return { code };
    if (code === 'SCOPE:OPENING' && nodeId === undefined) return { code };
    if (typeof nodeId !== 'string' || !nodePattern.test(nodeId)) return;
    if (code === 'SCOPE:DIRECT' || code === 'SCOPE:OPENING' || code === 'SCOPE:SSH') return { code, nodeId };
    const reason = own(detail, 'reason');
    if (code === 'SCOPE:ACQUIRE' && acquisitionReasons.includes(reason)) {
        const checks = reason === 'OPEN' && (Object.hasOwn(detail, 'checkId')
            ? !Object.hasOwn(detail, 'check') && !Object.hasOwn(detail, 'checks') && projectRuntimeHold(own(detail, 'checkId'))
            : projectHoldDetail(own(detail, 'check'), own(detail, 'checks')));
        return { code, nodeId, reason, ...checks };
    }
}

function activationNotDispatched(detail) {
    return { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: projectTransitRefusal({ code: activationRefusalCode, detail }) };
}

function markScopeFailure(error, detail) {
    const projected = projectScopeDetail(detail) ?? (own(error, 'code') === scopedUnknownCode && projectCutoverFailureDetail(detail));
    if (projected && !scopeFailures.has(error)) scopeFailures.set(error, Object.freeze(projected));
    return error;
}

const scopeFailureDetail = error => scopeFailures.get(error);
async function verifyScopedConnection(transport, nodeId) {
    let issue;
    try { return await transport.verifyMainConnection(value => { issue = value; }); }
    catch (error) {
        // The pinned transport reports this after its binding check. A raw
        // exception code or failed authority check carries no SSH evidence.
        if (issue === 'connection') markScopeFailure(error, { code: 'SCOPE:SSH', nodeId });
        throw error;
    }
}
const scopedUnknownRefusalForError = error => own(error, 'code') === scopedUnknownCode &&
    projectTransitRefusal({ code: scopedUnknownCode, detail: scopeFailureDetail(error) });

function projectOperationTransitRefusal(value, disposition) {
    const refusal = projectTransitRefusal(value);
    if (!refusal) return;
    if (disposition === (refusal.code === scopedUnknownCode ? 'unknown' : 'refused')) return refusal;
}

module.exports = { ordinaryScopedReasons, isOrdinaryScopedRefusal, portalIdentityRequired, peerIdentityRequired, pythonStdlibMissing,
    projectNativeTransitRefusal, projectTransitRefusal, projectOperationTransitRefusal, activationRefusalCode, activationDetailCodes, pinDiffs,
    activationNotDispatched, acquisitionReasons, markScopeFailure, scopeFailureDetail, verifyScopedConnection,
    scopedUnknownCode, scopedUnknownRefusalForError };
