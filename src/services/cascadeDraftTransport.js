'use strict';

const { KCP_INPUT_FIELDS, sanitizeKcpInput, sanitizeIpVersionInput,
    cascadeDialAddress, cascadeListenRole, isIpv6Link } = require('../utils/cascadeTransport');

const INVALID_KCP_LINK_SETTINGS = 'INVALID_KCP_LINK_SETTINGS';
const invalidKcp = message => Object.assign(new Error(message), { code: INVALID_KCP_LINK_SETTINGS });

function readKcpFields(input = {}) {
    for (const key of KCP_INPUT_FIELDS) {
        if (!Object.hasOwn(input, key)) continue;
        const value = input[key];
        // An empty optional control is an omission, not a reset. Reject
        // structured JSON and booleans before the upstream numeric coercion.
        if (value == null || value === '') continue;
        if (typeof value !== 'string' && (key === 'kcpHeader' || typeof value !== 'number')) {
            throw invalidKcp(`${key} has an invalid type`);
        }
    }
    const { fields, error } = sanitizeKcpInput(input);
    if (error) throw invalidKcp(error);
    return fields;
}

function assertKcpSecurity(transport, security) {
    if (transport === 'kcp' && security !== 'none' && security !== 'tls') {
        throw invalidKcp('mKCP requires none or TLS security');
    }
}

function readIpVersionFields(input) {
    const { fields, error } = sanitizeIpVersionInput(input);
    if (error) throw Object.assign(new Error(error), { code: error });
    return fields;
}

function assertDraftIpVersion(link, portal, bridge) {
    if (isIpv6Link(link)) cascadeDialAddress(link, cascadeListenRole(link.mode) === 'bridge' ? bridge : portal);
}

function publicCascadeLink(link) {
    if (!link) return link;
    // Exit selectors are projected explicitly by Rebuild-aware callers.
    const { kcpPassword: _serverOwned, rebuildExit: _desiredExit, rebuildAppliedExit: _appliedExit,
        rebuildRelayReserve: _desiredReserve, rebuildAppliedRelayReserve: _appliedReserve, rebuildRelayReserveFor: _reserveOwner,
        rebuildRelayPrimaryProbe: _primaryProbe, rebuildPathObservation: _pathObservation,
        ...fields } = typeof link.toJSON === 'function' ? link.toJSON() : link;
    return { ...fields, ipVersion: fields.ipVersion === undefined ? 4 : fields.ipVersion };
}

module.exports = { INVALID_KCP_LINK_SETTINGS, readKcpFields, assertKcpSecurity, readIpVersionFields,
    assertDraftIpVersion, publicCascadeLink };
