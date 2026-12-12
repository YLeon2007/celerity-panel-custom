'use strict';

const { constants } = require('node:buffer');
const { performance } = require('node:perf_hooks');
const { MAX_MAIN_PREAMBLE_BYTES } = require('./rebuildSshLimits');
const { keepaliveTimeout, isKeepaliveTimeout, markScopedReceiverRefusal } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const error = (code, message) => Object.assign(new Error(`SSH held exec ${message}`), { code: `SSH_HELD_${code}` });
const revoked = () => error('REVOKED', 'was revoked');
const timedOut = () => error('TIMEOUT', 'timed out');
const protocol = () => error('PROTOCOL', 'received unexpected channel output or status');
const limit = () => error('LIMIT', 'frame exceeds its byte limit');
const io = () => error('IO', 'channel I/O failed');
const drainUnconfirmed = () => error('DRAIN_UNCONFIRMED', 'local socket or verifier was not joined');
const ignoreError = () => {};
const terminalReads = new WeakMap();

function takeTerminalRead(error, request) {
    const record = terminalReads.get(error);
    if (!record || record.request !== request) return;
    terminalReads.delete(error);
    return record.reply;
}

function deferred() {
    const result = {};
    result.promise = new Promise((resolve, reject) => { Object.assign(result, { resolve, reject }); });
    return result;
}

function heldOptions(command, options) {
    const { timeout, maxFrameBytes, maxReplyBytes = maxFrameBytes, verifyBeforeFrame, preamble,
        attestExit = false, scopedMainDiagnostics = false } = options ?? {};
    if (typeof command !== 'string' || !command || !Number.isInteger(timeout) || timeout < 1 || timeout > 0x7fffffff
        || !Number.isSafeInteger(maxFrameBytes) || maxFrameBytes < 2 || maxFrameBytes > constants.MAX_LENGTH
        || !Number.isSafeInteger(maxReplyBytes) || maxReplyBytes < 2 || maxReplyBytes > maxFrameBytes
        || typeof verifyBeforeFrame !== 'function' || typeof attestExit !== 'boolean'
        || typeof scopedMainDiagnostics !== 'boolean' || (scopedMainDiagnostics && !attestExit) || (preamble !== undefined &&
            (!Buffer.isBuffer(preamble) || preamble.length < 1 || preamble.length > MAX_MAIN_PREAMBLE_BYTES))) {
        throw error('OPTIONS', 'requires a command, finite timeout, frame byte limit and verifier');
    }
    return { timeout, maxFrameBytes, verifyBeforeFrame, ...(preamble !== undefined && { preamble }),
        ...(attestExit && { attestExit }), ...(scopedMainDiagnostics && { scopedMainDiagnostics }),
        ...(maxReplyBytes !== maxFrameBytes && { maxReplyBytes }) };
}

// The caller owns the pin and gives us the original client/socket pair, not a
// way to dial. A failed exchange is terminal, not evidence of no remote effect.
// The lifetime budget starts at open, and the frame limit includes its LF.
// stderr is not a side channel: any bytes there invalidate the exchange.
// The private strict protocol requires canonical JSON and an actual SSH
// exit-status event; a close code by itself is not an exit attestation.
function openHeldExec(command, { timeout, maxFrameBytes, maxReplyBytes = maxFrameBytes, verifyBeforeFrame, preamble, attestExit,
    scopedMainDiagnostics }, {
    client, socket, assertConnection, signal, onTerminal,
}) {
    const deadline = performance.now() + timeout;
    const opened = deferred();
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    const unlisten = [];
    let phase = 'opening', terminalError, stream, timer, startupTimer, pending, sending, finished = false;
    let input, used = 0;
    let stdoutEnded = false, stderrEnded = false, channelClosed = false, eofWritten = false, exitObserved = false;

    function listen(target, event, callback) {
        target.on(event, callback);
        unlisten.push(() => target.off(event, callback));
    }

    function drainErrors(channel) {
        channel?.on('error', ignoreError);
        channel?.stderr?.on('error', ignoreError);
    }

    function closeChannel(channel) {
        if (!channel || client._sock !== socket) return;
        // ssh2 destroy() calls end() first. Abort must not deliberately send EOF.
        try { channel.close(); } catch { /* the original socket is also destroyed */ }
    }

    function stop(failure) {
        if (phase === 'done') return;
        phase = 'done';
        terminalError = failure || revoked();
        clearTimeout(timer);
        clearTimeout(startupTimer);
        signal.removeEventListener('abort', abort);
        drainErrors(stream);
        for (const detach of unlisten.splice(0)) detach();
        onTerminal(failure);
        const operation = pending;
        pending = input = undefined;
        if (failure) {
            closeChannel(stream);
            // Covers an unacknowledged exec or a close the peer never answers.
            try { socket.destroy(); } catch { /* preserve the original failure */ }
            opened.reject(failure);
            operation?.reject(failure);
        } else {
            finished = true;
            operation.resolve();
        }
        stream = undefined;
    }

    function abort() { stop(revoked()); }

    function clientError(cause) {
        const failure = revoked();
        if (scopedMainDiagnostics && isKeepaliveTimeout(cause)) failure.message = keepaliveTimeout;
        stop(failure);
    }

    function terminalProtocol(receiverEnd = false) {
        const failure = protocol();
        // EOF/exit may arrive in the same event-loop turn as the complete
        // refusal frame. Keep its allowlisted fields on the rejected request.
        if (scopedMainDiagnostics) {
            markScopedReceiverRefusal(failure, pending?.reply);
            // Same-turn EOF can overtake the microtask in maybeReply. Keep
            // the complete canonical negative frame, never a partial read or
            // a failed write. The channel itself still fails and is drained.
            if (receiverEnd && phase === 'settling' && pending.written && pending.readRequest &&
                pending.reply?.ok === false && pending.reply.reason === 'REBUILD_MAIN_RUNTIME_UNPROVED' && quiet()) {
                terminalReads.set(failure, { request: pending.readRequest, reply: pending.reply });
            }
        }
        stop(failure);
    }

    // Revocation fences a late affirmative verifier, but does not join it.
    // Handback needs both local joins, never an ACK from the remote helper.
    function abortAndDrain() {
        const sendDone = sending;
        if (!sendDone && (finished || socket.closed === true)) { abort(); return Promise.resolve(); }
        return new Promise((resolve, reject) => {
            const closed = deferred();
            if (finished || socket.closed === true) closed.resolve();
            else socket.once('close', closed.resolve);
            const limit = setTimeout(() => {
                socket.off('close', closed.resolve);
                closed.resolve(); // drop the close wait even on timed-out joins
                reject(drainUnconfirmed());
            }, 5000);
            void Promise.all([closed.promise, sendDone]).then(() => { clearTimeout(limit); resolve(); });
            abort();
        });
    }

    function live() {
        if (phase === 'done') return false;
        if (performance.now() >= deadline) { stop(timedOut()); return false; }
        try { assertConnection(); } catch { abort(); return false; }
        return true;
    }

    function quiet() {
        if (!live()) return false;
        if (stream.readableLength || stream.stderr.readableLength) { stop(protocol()); return false; }
        return true;
    }

    function writable() {
        if (!quiet()) return false;
        if (stream.destroyed || stream.writableEnded || stream.readableEnded || stream.stderr.readableEnded) {
            stop(protocol());
            return false;
        }
        return true;
    }

    function maybeReply(operation) {
        if (phase !== 'reply' || !operation.written) return;
        phase = 'settling';
        queueMicrotask(() => {
            if (!quiet()) return;
            pending = undefined;
            phase = 'idle';
            operation.resolve(operation.reply);
        });
    }

    function stdout(bytes) {
        if (!bytes.length || !live()) return;
        if (phase !== 'reading' || !Buffer.isBuffer(bytes)) return stop(protocol());
        const lf = bytes.indexOf(0x0a);
        const count = lf < 0 ? bytes.length : lf;
        // Reserve one byte for LF even when it hasn't arrived yet.
        if (used + count >= maxReplyBytes) return stop(limit());
        if (lf >= 0 && lf !== bytes.length - 1) return stop(protocol());
        if (!input || used + count > input.length) {
            const next = Buffer.allocUnsafe(Math.min(maxReplyBytes - 1, Math.max(256, used + count, (input?.length ?? 0) * 2)));
            input?.copy(next, 0, 0, used);
            input = next;
        }
        bytes.copy(input, used, 0, count);
        used += count;
        if (lf < 0) return;
        try {
            const text = decoder.decode(input.subarray(0, used));
            pending.reply = JSON.parse(text);
            if (attestExit && JSON.stringify(pending.reply) !== text) return stop(protocol());
        }
        catch { return stop(protocol()); }
        input = undefined;
        used = 0;
        phase = 'reply';
        maybeReply(pending);
    }

    function maybeFinish() {
        if (phase !== 'finishing' || !channelClosed || !stdoutEnded || !stderrEnded || !eofWritten) return;
        queueMicrotask(() => { if (quiet()) stop(); });
    }

    function end(which) {
        if (phase !== 'finishing') return terminalProtocol(true);
        if (which === 'stdout') stdoutEnded = true;
        else stderrEnded = true;
        maybeFinish();
    }

    async function request(frame) {
        if (!live()) throw terminalError;
        if (phase !== 'idle') throw error('BUSY', 'is busy');
        const operation = pending = deferred();
        if (scopedMainDiagnostics && frame?.action === 'read') operation.readRequest = frame;
        phase = 'verifying';
        // Publish the join handle before calling the verifier, even if it
        // synchronously revokes the channel before its first await.
        const done = deferred();
        sending = done.promise;
        function joined() {
            if (sending === done.promise) sending = undefined;
            done.resolve();
        }
        void send(frame, operation).catch(() => stop(io())).then(joined, joined);
        return operation.promise;
    }

    async function send(frame, operation) {
        let json;
        try { json = JSON.stringify(frame); } catch { /* invalid frame */ }
        if (!writable()) return;
        if (typeof json !== 'string') return stop(protocol());
        if (Buffer.byteLength(json) >= maxFrameBytes) return stop(limit());
        const bytes = Buffer.from(`${json}\n`);
        let allowed;
        try { allowed = await verifyBeforeFrame(json); } catch { /* verifier did not affirm */ }
        if (!live()) return;
        if (allowed !== true) return stop(error('VERIFY', 'frame verifier did not affirm'));
        if (!writable()) return;
        phase = 'reading'; // Latch handoff before entering the writer.
        try {
            stream.write(bytes, failure => {
                if (phase === 'done') return;
                if (failure) return stop(io());
                operation.written = true;
                maybeReply(operation);
            });
        } catch { stop(io()); }
    }

    async function finish() {
        if (!live()) throw terminalError;
        if (phase !== 'idle') throw error('BUSY', 'is busy');
        if (!writable()) throw terminalError;
        const operation = pending = deferred();
        phase = 'finishing';
        try {
            stream.end(failure => {
                if (phase === 'done') return;
                if (failure) return stop(io());
                eofWritten = true;
                maybeFinish();
            });
        } catch { stop(io()); }
        return operation.promise;
    }

    timer = setTimeout(() => stop(timedOut()), timeout);
    if (preamble !== undefined) startupTimer = setTimeout(() => stop(timedOut()), Math.min(timeout, 44000));
    try {
        signal.addEventListener('abort', abort, { once: true });
        for (const event of ['end', 'close', 'error']) {
            listen(client, event, event === 'error' ? clientError : abort);
            listen(socket, event, abort);
        }
        listen(socket, 'finish', abort);
        if (signal.aborted) abort();
        if (live()) client.exec(command, (failure, channel) => {
            if (phase === 'done') {
                drainErrors(channel);
                closeChannel(channel);
                return;
            }
            stream = channel;
            if (failure || !stream?.stderr) return stop(io());
            listen(stream, 'error', () => stop(io()));
            listen(stream.stderr, 'error', () => stop(io()));
            listen(stream, 'exit', (code, signalName) => {
                if (phase !== 'finishing' || code !== 0 || signalName) terminalProtocol(code === 1 && !signalName);
                else if (exitObserved && attestExit) stop(protocol());
                else exitObserved = true;
            });
            listen(stream, 'close', (code, signalName) => {
                if (phase !== 'finishing' || code !== 0 || signalName || (attestExit && !exitObserved)) return terminalProtocol();
                channelClosed = true;
                maybeFinish();
            });
            listen(stream, 'end', () => end('stdout'));
            listen(stream.stderr, 'end', () => end('stderr'));
            listen(stream.stderr, 'data', bytes => { if (bytes.length) stop(protocol()); });
            listen(stream, 'data', stdout);
            const ready = () => {
                if (!writable()) return;
                phase = 'idle';
                opened.resolve(Object.freeze({ request, finish, abort, abortAndDrain }));
            };
            queueMicrotask(() => {
                if (!writable()) return;
                if (preamble === undefined) return ready();
                try {
                    stream.write(preamble, failure => {
                        clearTimeout(startupTimer);
                        if (failure) return stop(io());
                        ready();
                    });
                } catch { stop(io()); }
            });
        });
    } catch { stop(io()); }
    return opened.promise.catch(async failure => {
        // The caller may never have received the channel. Join the opening
        // failure's disposal and distinguish a failed join.
        await abortAndDrain();
        throw failure;
    });
}

module.exports = { heldOptions, openHeldExec, takeTerminalRead };
