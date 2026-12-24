'use strict';

const stages = Object.freeze([
    'recheck', 'controller-inspect-before', 'sibling-before', 'direct-runtime-completion', 'profile-attest-before',
    'direct-attest-before', 'direct-stage', 'direct-publish', 'direct-readback',
    'profile-replace', 'profile-readback', 'profile-inspect-read', 'profile-inspect-runtime',
    'profile-attest-after', 'profiles-attest', 'controller-inspect-after', 'controller-apply',
    'controller-ready', 'carriers-ready', 'final-attest', 'settle',
]);
const codes = Object.freeze([
    'REBUILD_SHORT_LINK_SCOPE_UNPROVED', 'REBUILD_LOCK_LOST', 'REBUILD_PREVIEW_CHANGED',
    'REBUILD_PATHS_UNAVAILABLE', 'REBUILD_READBACK_MISMATCH', 'REBUILD_FAMILY_PROFILE_INVALID',
    'REBUILD_FAMILY_PROFILE_REFUSED', 'REBUILD_FAMILY_PROFILE_BUSY',
    'REBUILD_FAMILY_PROFILE_APPLIED_UNVERIFIED', 'REBUILD_FAMILY_PROFILE_OUTCOME_UNKNOWN',
    'REBUILD_PATH_CONTROLLER_UNAVAILABLE', 'REBUILD_PATH_CONTROLLER_FAILED', 'REBUILD_PATH_GROUP_INVALID',
    'REBUILD_MAIN_AUTHORITY_UNPROVED', 'REBUILD_OPERATION_STALE', 'REBUILD_L2TP_ORDINARY_SCOPED_AUTHORITY_UNPROVED',
    'REBUILD_L2TP_SCOPED_RUNTIME_IO', 'REBUILD_L2TP_XRAY_BUSCTL_FAILED', 'UNCLASSIFIED',
]);
const roles = Object.freeze(['portal', 'reserve', 'gateway']);
const fields = Object.freeze(['bootId', 'generation', 'config', 'running', 'enabled', 'release']);
const familyInspectStages = Object.freeze(['input', 'machine', 'host-lock', 'main-writer', 'unit', 'preimage', 'hot-preflight']);
const familyReplaceRefusalStages = Object.freeze([
    ...familyInspectStages, 'family-delta', 'primary-probe', 'stage', 'xray-test', 'publish',
]);
const hotReserveStages = Object.freeze([
    'hot-verify-before', 'hot-inbounds', 'hot-reverse', 'hot-rules', 'hot-verify-after', 'hot-readback',
]);

function projectReserveActivationDiagnostic({ stage, code, role, profile, controllerDiff, detail } = {}) {
    if (!stages.includes(stage)) return;
    const changes = fields.filter(field => Array.isArray(controllerDiff) && controllerDiff.includes(field));
    let detailStages = [];
    if (stage === 'profile-inspect-runtime') detailStages = familyInspectStages;
    if (stage === 'profile-replace' && role === 'portal') {
        detailStages = code === 'REBUILD_FAMILY_PROFILE_REFUSED' ? familyReplaceRefusalStages : hotReserveStages;
    }
    return { stage, code: codes.includes(code) ? code : 'UNCLASSIFIED',
        ...(roles.includes(role) && { role }), ...(['main', 'bridge'].includes(profile) && { profile }),
        ...(detailStages.some(value => detail === `STEP:${value}`) && { detail }),
        ...(changes.length && { controllerDiff: changes }) };
}

module.exports = { projectReserveActivationDiagnostic, familyInspectStages, familyReplaceRefusalStages, hotReserveStages };