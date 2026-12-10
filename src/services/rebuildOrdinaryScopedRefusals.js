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

function projectNativeTransitRefusal(value) {
    if (!value || Object.getOwnPropertyDescriptor(value, 'code')?.value !== ordinaryScopedReasons.NATIVE_READINESS) return;
    const detail = projectNativeDetail(Object.getOwnPropertyDescriptor(value, 'detail')?.value);
    if (detail) return { code: ordinaryScopedReasons.NATIVE_READINESS, detail };
}

module.exports = { ordinaryScopedReasons, isOrdinaryScopedRefusal, portalIdentityRequired, peerIdentityRequired, projectNativeTransitRefusal };
