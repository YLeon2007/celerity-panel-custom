'use strict';

const { setTimeout: pause } = require('node:timers/promises');

const requestBudgetMs = 4_000;

function transientWithoutReply(error) {
    if (error?.response || error?.request?.res || error?.httpStatus != null) return false;
    // Axios's request timer can fire before the absolute AbortSignal deadline.
    return error?.code === 'ECONNREFUSED' || error?.code === 'AGENT_OBSERVATION_TIMEOUT' ||
        (error?.code === 'ECONNABORTED' && error.isAxiosError === true && Boolean(error.request));
}

// Recovery samples allow one retry. Post-start readiness polls within the
// caller's original monotonic deadline, including guards and retry pauses.
async function observeAgentHealth(sync, card, { guard, deadline = Infinity }) {
    const attempts = deadline === Infinity ? 2 : Infinity;
    for (let attempt = 1; attempt <= attempts && performance.now() < deadline; attempt++) {
        await guard();
        const timeout = Math.min(requestBudgetMs, Math.floor(deadline - performance.now()));
        if (timeout <= 0) return false;
        try {
            const reply = await sync._sendAgentRequest(card, 'GET', '/health', null, { timeout });
            return reply?.status === 200 && performance.now() < deadline;
        } catch (error) {
            if (attempt === attempts || !transientWithoutReply(error)) throw error;
            const remaining = deadline - performance.now();
            if (remaining <= 0) return false;
            await pause(Math.min(100, remaining));
        }
    }
    return false;
}

module.exports = { observeAgentHealth };