'use strict';

const { t } = require('../middleware/i18n');
const { MARK_UNCONFIRMED } = require('./mainDrift');

const versionUnknown = 'REBUILD_XRAY_VERSION_UNKNOWN';
const sshFailures = new WeakMap();
const dialErrors = new Set(['ETIMEDOUT', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH']);
const objectId = /^[a-f\d]{24}(?![\s\S])/i;
const publicName = /^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u;

// Only called for a failure of the initial, ordinary ssh.connect(), not
// exec, pinning, auth or the version parser. This is not removal probe proof.
function coreVersionConnectionError(node, cause) {
    const error = Object.assign(new Error(versionUnknown), { code: versionUnknown });
    try {
        if (cause?.level !== 'client-timeout' && !(cause?.syscall === 'connect' && dialErrors.has(cause.code))) return error;
        const nodeId = String(node._id ?? '');
        if (!objectId.test(nodeId)) return error;
        const name = typeof node.name === 'string' && node.name.length <= 160 ? node.name.trim() : '';
        sshFailures.set(error, Object.freeze({ nodeId: nodeId.toLowerCase(), ...(publicName.test(name) && { nodeName: name }) }));
    } catch { /* An inconclusive failure remains an unknown version. */ }
    return error;
}

function operationSshFailureForError(error) { return sshFailures.get(error); }
function markIncidentLink(error, link) {
    const ssh = sshFailures.get(error);
    if (ssh && link?.active === true && !link.rebuildDelete && [link.portalNode, link.bridgeNode].some(id => String(id) === ssh.nodeId)) {
        sshFailures.set(error, Object.freeze({ ...ssh, incidentLinkId: String(link._id) }));
    }
}

// The public UI vocabulary is the exact English catalogue, not a pattern
// that would expose arbitrary error codes or exception text.
const operationCodes = new Set(Object.keys(require('../locales/en.json').network.rebuildPreview.operationErrors));
const protocolCodes = new Set([
    'REBUILD_APPLY_STATUS_FULL', 'REBUILD_LISTENER_COLLISION', 'REBUILD_INVALID_EXIT',
    'REBUILD_UNREACHABLE_HOST_PREIMAGE_CHANGED', 'REBUILD_NODE_DELETE_UNAVAILABLE', 'REBUILD_NODE_DEPENDENCIES_IN_USE',
    'INVALID_KCP_LINK_SETTINGS', 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED',
    'REBUILD_KCP_UDP_PORT_CONFLICT', 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED',
    'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED', 'REBUILD_PORTAL_EXIT_INVALID',
    'REBUILD_PORTAL_EXIT_AMBIGUOUS', 'REBUILD_PORTAL_EXIT_UNSUPPORTED', 'REBUILD_EXIT_IN_USE',
    'REBUILD_TLS_SERVER_NAME_REQUIRED', 'REBUILD_TLS_NAME_MISMATCH',
    'REBUILD_TLS_TRUST_UNVERIFIED', 'REBUILD_TLS_CERT_UNREADABLE',
    'REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY', 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED',
    'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED', 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION',
    'REBUILD_L2TP_ACCOUNT_PORTS_UNCONFIRMED', 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY',
    'REBUILD_L2TP_DIRECT_RUNTIME_REATTEST_REQUIRED', 'REBUILD_L2TP_INSTALL_RECOVERY_BLOCKED',
    'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED', 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE',
    'REBUILD_SHORT_LINK_SCOPE_UNPROVED',
    'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', 'REBUILD_MAIN_CUTOVER_ROLLED_BACK',
    'REBUILD_MAIN_CUTOVER_UNRESOLVED', 'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED',
    'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED', 'REBUILD_MAIN_CUTOVER_RELEASE_UNCONFIRMED',
    'REBUILD_RETIRE_NEIGHBOR_REFUSED', 'REBUILD_NEIGHBOR_UNAVAILABLE',
    'REBUILD_GRAPH_COMMITTED_CLEANUP_FAILED',
    'REBUILD_UNREACHABLE_DISABLED', 'REBUILD_UNREACHABLE_IN_USE',
    'REBUILD_UNREACHABLE_TOKEN_INVALID', 'REBUILD_UNREACHABLE_SCOPE_UNPROVED',
    'REBUILD_UNREACHABLE_PROBE_BUSY', 'REBUILD_UNREACHABLE_PROBE_UNCONFIRMED',
    'REBUILD_UNREACHABLE_PROFILE_UNPROVED', 'REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE',
    'REBUILD_UNREACHABLE_MAIN_HOST_AUTHORITY_UNPROVED', 'REBUILD_UNREACHABLE_HOST_AUTHORITY_UNPROVED',
    'REBUILD_UNREACHABLE_OBSERVER_CLOSE_UNCONFIRMED', 'REBUILD_UNREACHABLE_HOST_UNAVAILABLE',
    'REBUILD_UNREACHABLE_HOST_UNSUPPORTED', 'REBUILD_UNREACHABLE_HOST_REFUSED',
    'REBUILD_UNREACHABLE_HOST_CLOSE_UNCONFIRMED', 'REBUILD_UNREACHABLE_HOST_OUTCOME_UNKNOWN',
    'REBUILD_UNREACHABLE_APPLY_REFUSED', 'REBUILD_UNREACHABLE_APPLY_UNKNOWN',
    'REBUILD_UNREACHABLE_SETTLEMENT_INVALID', 'REBUILD_UNREACHABLE_SETTLEMENT_UNAVAILABLE',
    'REBUILD_UNREACHABLE_SETTLEMENT_UNKNOWN', 'REBUILD_UNREACHABLE_COMMITTED_CLEANUP_FAILED',
]);

const publicOperationErrorCode = code => operationCodes.has(code) || protocolCodes.has(code) ? code : 'REBUILD_FAILED';

function operationErrorMessage(code, lang, ssh) {
    if (code === versionUnknown && ssh) {
        const key = ssh.removeHint ? 'unreachableRemove' : 'unreachable';
        return t(`network.rebuildPreview.coreSsh.${key}`, lang)
            .replace('{nodeName}', () => ssh.nodeName ?? t('network.rebuildPreview.coreSsh.unnamedNode', lang));
    }
    if (!operationCodes.has(code)) return undefined;
    return t(code === 'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED' ? 'network.bridgePlaceholderUnproved'
        : `network.rebuildPreview.operationErrors.${code}`, lang);
}

// Public copy only. A mark refusal does not certify operation-wide non-dispatch
// or handback; those remain the caller's independent responsibility.
function projectMainDriftRefusal(code, translate) {
    if (code === MARK_UNCONFIRMED) return { code, message: translate(`network.rebuildPreview.operationErrors.${code}`) };
}

module.exports = { coreVersionConnectionError, operationSshFailureForError, markIncidentLink, publicOperationErrorCode,
    operationErrorMessage, projectMainDriftRefusal };