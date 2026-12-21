'use strict';

const http = require('node:http');
const https = require('node:https');

const CONNECT_ERRORS = new Set([
    'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE', 'EAI_AGAIN', 'ENOTFOUND',
]);
const OTHER_CODES = new Set(['ECONNABORTED', 'ERR_BAD_RESPONSE', 'ERR_CANCELED', 'AGENT_HTTP_ERROR']);
const isTlsCode = code => typeof code === 'string' && /^(ERR_(?:TLS|SSL)_[A-Z0-9_]+|EPROTO)$/.test(code);

function agentPollErrorCode(error) {
    const code = error?.code;
    if (CONNECT_ERRORS.has(code) || OTHER_CODES.has(code)) return code;
    return isTlsCode(code) ? 'TLS' : 'POLL_FAILED';
}

function gatedAgent(useTls, timeout) {
    const agent = useTls ? new https.Agent({ keepAlive: false, rejectUnauthorized: false })
        : new http.Agent({ keepAlive: false });
    const create = agent.createConnection;
    const readyEvent = useTls ? 'secureConnect' : 'connect';
    let notDispatched;
    let pending;

    // The HTTP request cannot flush even one byte until the Agent callback
    // lends it the socket. ClientRequest.res, finish and bytesWritten alone
    // cannot distinguish a lost response from a read that already reset stats.
    agent.createConnection = function (options, callback) {
        const socket = create.call(this, options);
        pending = socket;
        const timer = setTimeout(() => socket.destroy(Object.assign(new Error('Agent connect timeout'), {
            code: 'ETIMEDOUT',
        })), timeout).unref();
        const settle = error => {
            clearTimeout(timer);
            pending = undefined;
            socket.off('error', onError).off('close', onClose).off(readyEvent, onReady);
            if (error) notDispatched = error;
            callback(error, error ? undefined : socket);
        };
        const onError = error => settle(error);
        const onClose = () => settle(Object.assign(new Error('Agent closed before connect'), { code: 'ECONNRESET' }));
        const onReady = () => settle(null);
        socket.once('error', onError).once('close', onClose).once(readyEvent, onReady);
        // Deliberately return no socket to Node's HTTP Agent before readiness.
    };

    return {
        agent,
        canRetry(error) {
            return !!notDispatched && !!error.request && !error.request.res && !error.response &&
                (error === notDispatched || error.cause === notDispatched) &&
                (CONNECT_ERRORS.has(notDispatched.code) || isTlsCode(notDispatched.code));
        },
        close() { pending?.destroy(); agent.destroy(); },
    };
}

async function requestAgentPoll(axios, options, useTls) {
    for (let attempt = 0; ; ++attempt) {
        const gate = gatedAgent(useTls, options.timeout);
        try {
            return await axios({ ...options, proxy: false, [useTls ? 'httpsAgent' : 'httpAgent']: gate.agent });
        } catch (error) {
            if (attempt !== 0 || !gate.canRetry(error)) throw error;
        } finally {
            gate.close();
        }
    }
}

module.exports = { agentPollErrorCode, requestAgentPoll };