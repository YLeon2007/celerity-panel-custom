'use strict';

const { projectNativeDetail } = require('./rebuildOrdinaryScopedNativeDiagnostics');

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
const allowlist = new Set([...Object.values(ordinaryScopedReasons), portalIdentityRequired, peerIdentityRequired]);
const isOrdinaryScopedRefusal = reason => allowlist.has(reason);
const activationRefusalCode = 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED';
const activationDetailCodes = Object.freeze(['SCOPE', 'DIRECT', 'ESTATE', 'BUSINESS', 'PATH_PLAN', 'PREVIEW_CHANGED']);
const pinDiffs = Object.freeze(['read', 'digest', 'generation', 'digest-and-generation']);
const nodePattern = /^[a-f0-9]{24}(?![\s\S])/;
const own = (value, key) => value && Object.getOwnPropertyDescriptor(value, key)?.value;
const directFailures = new WeakMap();

function projectNativeTransitRefusal(value) {
    if (!value || Object.getOwnPropertyDescriptor(value, 'code')?.value !== ordinaryScopedReasons.NATIVE_READINESS) return;
    const detail = projectNativeDetail(Object.getOwnPropertyDescriptor(value, 'detail')?.value);
    if (detail) return { code: ordinaryScopedReasons.NATIVE_READINESS, detail };
}

function projectTransitRefusal(value) {
    if (own(value, 'code') !== activationRefusalCode) return projectNativeTransitRefusal(value);
    const detail = own(value, 'detail'), code = own(detail, 'code');
    if (!activationDetailCodes.includes(code)) return;
    if (code !== 'DIRECT' && code !== 'ESTATE') return { code: activationRefusalCode, detail: { code } };
    const nodeId = own(detail, 'nodeId');
    if (typeof nodeId !== 'string' || !nodePattern.test(nodeId)) return;
    if (code === 'DIRECT') return { code: activationRefusalCode, detail: { code, nodeId } };
    const profile = own(detail, 'profile'), pinDiff = own(detail, 'pinDiff');
    if (['main', 'bridge'].includes(profile) && pinDiffs.includes(pinDiff)) {
        return { code: activationRefusalCode, detail: { code, nodeId, profile, pinDiff } };
    }
}

function activationNotDispatched(detail) {
    return { status: 'not-dispatched', retryAllowed: false,
        transitRefusal: projectTransitRefusal({ code: activationRefusalCode, detail }) };
}

function scopedDirectFailure(error, nodeId) {
    directFailures.set(error, nodeId);
    return error;
}

module.exports = { ordinaryScopedReasons, isOrdinaryScopedRefusal, portalIdentityRequired, peerIdentityRequired,
    projectNativeTransitRefusal, projectTransitRefusal, activationRefusalCode, activationDetailCodes, pinDiffs,
    activationNotDispatched, scopedDirectFailure, directFailureNode: error => directFailures.get(error) };
