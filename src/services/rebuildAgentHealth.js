'use strict';

const { setTimeout: pause } = require('node:timers/promises');

const requestBudgetMs = 4_000;
const transientCodes = new Set([
    'ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'ECONNABORTED', 'AGENT_OBSERVATION_TIMEOUT',
]);
const tlsDisconnectMessage = 'Client network socket disconnected before secure TLS connection was established';
const diagnosticCodes = new Set([
    ...transientCodes, 'TLS_DISCONNECTED', 'AGENT_HTTP_ERROR', 'ERR_CANCELED', 'ETIMEDOUT', 'EHOSTUNREACH',
    'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'EPROTO', 'ERR_TLS_CERT_ALTNAME_INVALID',
    'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN',
    'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNCLASSIFIED',
]);
const reasonPrefix = 'agent-health:';

function transientWithoutReply(error) {
    if (error?.response || error?.request?.res || error?.httpStatus != null) return false;
    return transientCodes.has(error?.code) || error?.message === tlsDisconnectMessage;
}

function healthFailureReason(error) {
    const code = diagnosticCodes.has(error?.code) ? error.code
        : error?.message === tlsDisconnectMessage ? 'TLS_DISCONNECTED' : 'UNCLASSIFIED';
    return reasonPrefix + code;
}

function projectAgentHealthReason(value) {
    if (typeof value === 'string' && value.startsWith(reasonPrefix) &&
        diagnosticCodes.has(value.slice(reasonPrefix.length))) return value;
}

// Recovery samples allow one retry. Post-start readiness polls within the
// caller's original monotonic deadline, including guards and retry pauses.
async function observeAgentHealth(sync, card, { guard, deadline = Infinity, onRequestFailure }) {
    const attempts = deadline === Infinity ? 2 : Infinity;
    for (let attempt = 1; attempt <= attempts && performance.now() < deadline; attempt++) {
        await guard();
        const timeout = Math.min(requestBudgetMs, Math.floor(deadline - performance.now()));
        if (timeout <= 0) return false;
        try {
            const reply = await sync._sendAgentRequest(card, 'GET', '/health', null, { timeout });
            return reply?.status === 200 && performance.now() < deadline;
        } catch (error) {
            onRequestFailure?.(healthFailureReason(error));
            if (attempt === attempts || !transientWithoutReply(error)) throw error;
            const remaining = deadline - performance.now();
            if (remaining <= 0) return false;
            await pause(Math.min(100, remaining));
        }
    }
    return false;
}

module.exports = { observeAgentHealth, projectAgentHealthReason };