/**
 * SSH service for Hysteria node management
 *
 * Uses SSHPool for connection reuse.
 * Falls back to direct connection if pool unavailable.
 *
 * Direct mode is hardened against avalanches (issue #70):
 * - Global concurrency cap: at most MAX_CONCURRENT_DIRECT handshakes at once,
 *   bounding CPU usage from DH key-exchange on weak hardware.
 * - Bounded retries with exponential backoff (mirrors sshPoolService).
 *
 * Configuration:
 * - readyTimeout / maxRetries are inherited from sshPool settings, so the
 *   admin tunes both pool and direct paths from one place in the UI.
 * - MAX_CONCURRENT_DIRECT is an expert-only CPU safety cap, exposed as the
 *   SSH_DIRECT_MAX_CONCURRENT env var (default 3). Not surfaced in the UI to
 *   avoid foot-guns: setting it too high re-introduces the avalanche risk.
 *
 * Note: We intentionally do NOT share clients across NodeSSH instances via
 * in-flight dedup. Each instance owns its directClient and ends it on
 * disconnect(); sharing would let one instance close the socket out from
 * under another. Same-node parallel SSH is rare in this codebase (cascade
 * health-check, sync, etc. iterate distinct nodes), and the semaphore alone
 * is sufficient to prevent the avalanche described in issue #70.
 */

const { Client } = require('ssh2');
const { AsyncResource } = require('node:async_hooks');
const { performance } = require('node:perf_hooks');
const { createHash, timingSafeEqual } = require('node:crypto');
// An advisory-only caller must not initialize the management singleton.
const managementPool = () => require('./sshPoolService');
const logger = require('../utils/logger');
const cryptoService = require('./cryptoService');
const {
    createExecStdinError,
    discardLateExecStream,
    hasExecStdin,
    writeExecStdin,
} = require('./sshExecStdin');
const { markExecFailure, execFailureReason, markExecConnectionFailure, isExecConnectionFailure } = require('./sshExecFailure');
const { heldOptions, openHeldExec } = require('./sshHeldExec');
const { writeSftpFile, grantConfigAccess } = require('./sftpWrite');

// Hard cap to keep CPU usage bounded on weak hardware (1 vCPU).
// Each SSH handshake involves DH key-exchange which is CPU-heavy on Node.js.
const MAX_CONCURRENT_DIRECT = (() => {
    const raw = parseInt(process.env.SSH_DIRECT_MAX_CONCURRENT, 10);
    return (Number.isFinite(raw) && raw > 0) ? raw : 3;
})();

// Fallback defaults used only until sshPool.config is populated.
const FALLBACK_READY_TIMEOUT_MS = 15000;
const FALLBACK_MAX_RETRIES = 2;

function getDirectReadyTimeoutMs() {
    // sshPool.config.connectTimeout is stored in milliseconds (defaults 15000).
    const t = managementPool().config?.connectTimeout;
    return (Number.isFinite(t) && t > 0) ? t : FALLBACK_READY_TIMEOUT_MS;
}

function getDirectMaxRetries() {
    const r = managementPool().config?.maxRetries;
    return (Number.isFinite(r) && r >= 0) ? r : FALLBACK_MAX_RETRIES;
}

function discardPendingClient(client) {
    // ssh2's Client.destroy() is a no-op once the read side has ended.
    // Force disposal of the socket this fresh, non-pooled client owns.
    try { client?._sock?.destroy(); } catch { /* Preserve the admission failure. */ }
}

// Only the explicit DIRECT MAIN action requires an acknowledged disposal.
// Wait on the original socket, not just Client.end()'s synchronous return.
function closePinnedSocket(client, socket) {
    return new Promise((resolve, reject) => {
        const finish = clean => {
            clearTimeout(timer);
            socket.off('close', onClose).off('error', onError);
            client.off('error', onError);
            if (clean) resolve();
            else reject(new Error('SSH pinned disposal unconfirmed'));
        };
        let failed = false;
        const onError = () => { failed = true; };
        const onClose = hadError => finish(hadError === false && !failed);
        const timer = setTimeout(() => finish(false), 5000);
        socket.once('close', onClose).on('error', onError);
        client.on('error', onError);
        try { client.end(); } catch { finish(false); }
    });
}

// BRIDGE only: witness the original socket from dial, including before ready.
// Neither Client.end() / destroy() returning nor socket.destroyed proves close.
function watchBridgeSocket(client, socket) {
    let failed = false;
    const onError = () => { failed = true; };
    const closed = new Promise(resolve => {
        socket.on('error', onError).once('close', hadError => {
            socket.off('error', onError);
            resolve(hadError === false && socket.destroyed);
        });
    });
    return async graceful => {
        let clean = false, timer;
        const deadline = performance.now() + 5000;
        // Admission protocol errors do not imply failed socket cleanup.
        // A new client error during graceful close does.
        if (graceful) client.on('error', onError);
        try {
            if (client._sock !== socket) throw new Error();
            if (!socket.destroyed) {
                if (graceful && !socket.readableEnded && !socket.writableEnded) client.end();
                else socket.destroy();
            }
            clean = await Promise.race([closed, new Promise(resolve => { timer = setTimeout(resolve, 5000, false); })])
                && !failed && client._sock === socket && performance.now() < deadline;
        } catch { /* A late clean close must not erase a failed close request. */ }
        finally {
            clearTimeout(timer);
            if (graceful) client.off('error', onError);
            if (!clean && !socket.destroyed) {
                try { socket.destroy(); } catch { /* Best effort on the original socket only. */ }
            }
        }
        if (!clean) throw new Error('SSH BRIDGE disposal unconfirmed');
        return true;
    };
}

const { startMetric, measure } = require('./rebuildOperationTiming');

class NodeSSH {
    #hostKeyOptions;
    #identityEpoch;
    #cardId;
    #verifiedDirectClient = null;
    #pendingDirect = null;
    #oneShotExec = null;
    #pendingStdin = new Set();
    #pendingHeld = null;

    constructor(node, options) {
        this.#hostKeyOptions = options === undefined ? undefined : managementPool().hostKeyOptions(node, options);
        this.node = node;
        if (this.#hostKeyOptions) {
            this.#cardId = (node._id ?? node.id)?.toString();
            this.#identityEpoch = managementPool().identityEpoch(this.#cardId, this.#hostKeyOptions);
        }
        this.usePool = true;
        this.directClient = null;
    }

    /**
     * Connect to node via SSH (via pool or direct)
     */
    async connect() {
        this.#assertIdentityEpoch();
        managementPool().hostKeyOptions(this.node, this.#hostKeyOptions);
        if (this.usePool) {
            try {
                await managementPool().getConnection(this.node, this.#hostKeyOptions);
                return;
            } catch (error) {
                if (error?.code === 'SSH_IDENTITY_INVALIDATED') throw error;
                // A failed pinned pool handshake must never downgrade or silently
                // try another transport. Only an explicitly disabled pool may use
                // the equally pinned direct path. Legacy callers retain fallback.
                if (this.#hostKeyOptions && error?.message !== 'SSH Pool disabled') throw error;
                if (error && error.message === 'SSH Pool disabled') {
                    logger.debug(`[SSH] Pool disabled, using direct for ${this.node.name}`);
                } else {
                    logger.warn(`[SSH] Pool error for ${this.node.name} (${error?.message || 'unknown'}), falling back to direct`);
                }
                this.usePool = false;
            }
        }

        return this.connectDirect();
    }

    /**
     * Direct connection (used when pool is disabled or temporarily failing).
     * A global semaphore caps simultaneous handshakes so a burst of callers
     * cannot saturate CPU during network instability.
     */
    async connectDirect() {
        this.#assertIdentityEpoch();
        managementPool().hostKeyOptions(this.node, this.#hostKeyOptions);
        if (this.#hostKeyOptions) this.disconnect();
        await NodeSSH._acquireDirectSlot();
        try {
            this.directClient = await this._connectDirectWithRetry();
            this.#verifiedDirectClient = this.directClient;
            this.#assertIdentityEpoch();
        } finally {
            NodeSSH._releaseDirectSlot();
        }
    }

    /** One pinned admission, including time spent in the direct-slot queue. */
    async connectDirectOnce(timeout, allow, retry = false) {
        return this.#connectDirectOnce(timeout, true, allow, true, undefined, retry);
    }

    // A fresh BRIDGE read session owns its dial even if admission never reaches
    // ready. It has no caller-selected command, stdin, or held writer channel.
    bridgeBindingSession(timeout, allow) {
        if (typeof allow !== 'function') throw new Error('SSH BRIDGE admission requires a verifier');
        let started = false, exec, dispose, closing;
        const live = () => {
            if (closing || exec?.verifyConnection() !== true) throw new Error('SSH BRIDGE session is not live');
            return true;
        };
        const close = () => closing ??= Promise.resolve().then(async () => {
            if (!started) return true;
            this.#pendingDirect?.abort();
            this.#oneShotExec = null;
            const client = this.directClient;
            try { return dispose ? await dispose(Boolean(exec)) : true; }
            finally {
                if (this.directClient === client) this.directClient = null;
                if (this.#verifiedDirectClient === client) this.#verifiedDirectClient = null;
                exec = undefined;
            }
        });
        return Object.freeze({
            open: async () => {
                if (started || closing) throw new Error('SSH BRIDGE admission already used');
                started = true;
                try {
                    const pinned = await this.#connectDirectOnce(timeout, true, allow, true, (client, socket) => {
                        dispose = watchBridgeSocket(client, socket);
                    });
                    if (closing) throw new Error('SSH BRIDGE admission closed');
                    exec = pinned;
                    live();
                } catch (error) {
                    // Keep the admission failure; close() retains its own
                    // result so the observer can distinguish cleanup refusal.
                    try { await close(); } catch { /* Sticky, checked by caller. */ }
                    throw error;
                }
            },
            async readMachineId() {
                live();
                return exec('/usr/bin/head -c 34 /etc/machine-id', { timeout: 10000, maxOutputBytes: 34 });
            },
            verifyConnection: live,
            close,
        });
    }

    // Ordinary MAIN Apply retains the same card-based authentication policy
    // as legacy Apply. If its caller provided a DB pin it still governs KEX.
    async connectApplyOnce(timeout, retry = false) {
        return this.#connectDirectOnce(timeout, false, undefined, true, undefined, retry);
    }

    // Health checks on ordinary cards use the existing node credential policy,
    // but never use pooled credentials, retry authentication, or submit stdin.
    async connectObserverOnce(allow) {
        if (typeof allow !== 'function') throw new Error('SSH observation requires an admission check');
        const exec = await this.#connectDirectOnce(10000, false, allow);
        // The caller owns the command allowlist; do not expose stdin or a
        // verifier override on this bounded observer channel.
        return command => exec(command, { timeout: 8500, maxOutputBytes: 8192 });
    }

    // A single stdin-free observation under one budget: queue, connect,
    // exec acknowledgement and output. Require a pinned socket; don't touch the pool.
    async execObserverOnce(command, { timeout, maxOutputBytes, allow, verify }) {
        if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 5000
            || !Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1
            || (allow !== undefined && typeof allow !== 'function') || (verify !== undefined && typeof verify !== 'function')) {
            throw new Error('Invalid SSH observation limits');
        }
        if (this.#pendingDirect || this.directClient) throw new Error('SSH observation requires a fresh client');
        const deadline = performance.now() + timeout;
        const remaining = () => {
            const ms = Math.floor(deadline - performance.now());
            if (ms <= 0) throw new Error('SSH observation timed out');
            return ms;
        };
        this.usePool = false;
        const exec = await this.#connectDirectOnce(remaining(), true, allow && (() => allow() === true), false);
        const client = this.directClient;
        let timer;
        try {
            if (verify && await Promise.race([verify(), new Promise(resolve => { timer = setTimeout(resolve, remaining(), false); })]) !== true) {
                throw new Error('SSH observation is no longer admitted');
            }
            if (allow && allow() !== true) throw new Error('SSH observation is no longer admitted');
            const result = await exec(command, { timeout: remaining(), maxOutputBytes });
            if (performance.now() >= deadline) throw new Error('SSH observation timed out');
            return result;
        } finally {
            clearTimeout(timer);
            this.#oneShotExec = null;
            this.#verifiedDirectClient = this.directClient = null;
            discardPendingClient(client);
        }
    }

    // Advisory RTT only: a fixed command on an owned, one-use connection.
    // No settings, management semaphore, retry, keepalive or pool borrower.
    async readTcpInfo() {
        if (this.#hostKeyOptions || this.#pendingDirect || this.directClient) throw new Error('RTT requires a fresh SSH client');
        const { sshHostKeySha256: pin } = require('./rebuildMainAuthority').mainCardIdentity(this.node);
        const { ip: host, ssh } = this.node;
        const port = ssh?.port || 22, username = ssh?.username || 'root';
        if (pin && (typeof host !== 'string' || !host || !Number.isSafeInteger(ssh?.port)
            || ssh.port < 1 || ssh.port > 65535 || typeof ssh.username !== 'string' || !ssh.username)) {
            throw new Error('Invalid pinned RTT endpoint');
        }
        const timeout = 5000;
        const config = { host, port, username, readyTimeout: timeout };
        if (pin) {
            const expected = Buffer.from(pin, 'hex');
            config.hostVerifier = key => Buffer.isBuffer(key)
                && timingSafeEqual(createHash('sha256').update(key).digest(), expected);
        }
        const controller = this.#pendingDirect = new AbortController();
        const deadline = performance.now() + timeout;
        const timer = setTimeout(() => controller.abort(), timeout);
        let client;
        this.usePool = false;
        try {
            client = await this.#openClient(config, controller.signal);
            clearTimeout(timer);
            controller.signal.throwIfAborted();
            if (performance.now() >= deadline) throw new Error('RTT SSH ready timeout');
            this.directClient = client;
            const socket = client._sock;
            const assertConnection = () => {
                controller.signal.throwIfAborted();
                if (this.usePool || this.directClient !== client || !socket || client._sock !== socket
                    || socket.destroyed || socket.readableEnded || socket.writableEnded) {
                    throw new Error('RTT SSH connection unavailable');
                }
            };
            // The command gets its own five-second budget, including the ACK.
            return await this.#exec('ss -Htni state established', {
                timeout, maxOutputBytes: 1024 * 1024,
            }, undefined, assertConnection);
        } finally {
            clearTimeout(timer);
            this.#pendingDirect = null;
            this.directClient = null;
            discardPendingClient(client);
        }
    }

    async #connectDirectOnce(timeout, requirePin, allow, hold = requirePin, captureBridgeSocket, retry = false) {
        managementPool().hostKeyOptions(this.node, this.#hostKeyOptions);
        if (this.usePool || (requirePin && !this.#hostKeyOptions) || this.#pendingDirect || this.directClient) {
            throw new Error(requirePin ? 'SSH one-shot admission requires a fresh pinned direct client'
                : 'SSH one-shot observation requires a fresh direct client');
        }
        const controller = this.#pendingDirect = new AbortController();
        const { signal } = controller;
        const deadline = performance.now() + timeout;
        let opening = false;
        const expire = () => controller.abort(Object.assign(new Error('SSH admission timed out'), {
            code: opening ? 'SSH_ADMISSION_TIMEOUT' : 'SSH_ADMISSION_QUEUE_TIMEOUT',
        }));
        const checkDeadline = () => {
            if (performance.now() >= deadline) expire();
            signal.throwIfAborted();
        };
        const timer = setTimeout(expire, timeout);
        let acquired = false, client;
        try {
            await NodeSSH._acquireDirectSlot(signal);
            acquired = true;
            checkDeadline();
            if (allow && await allow() !== true) throw new Error('SSH observation is no longer admitted');
            checkDeadline();
            opening = true;
            client = await this._openDirectClient(signal, hold, captureBridgeSocket, retry);
            checkDeadline();
            this.directClient = this.#verifiedDirectClient = client;
            // A machine-attested sequence must use this client, not whichever
            // verified client happens to be current when the next exec starts.
            const socket = client._sock;
            const revoke = () => {
                client.off('end', revoke).off('close', revoke).off('error', revoke);
                if (this.#oneShotExec === exec) this.#oneShotExec = null;
            };
            const assertConnection = () => {
                try {
                    this.#assertPinnedEndpoint();
                    if (this.usePool || this.#oneShotExec !== exec || this.directClient !== client
                        || client._sock !== socket || socket?.destroyed || socket?.readableEnded || socket?.writableEnded) {
                        throw new Error('SSH one-shot connection is no longer active');
                    }
                } catch (error) { throw markExecConnectionFailure(error); }
            };
            const exec = (command, options, verify) => this.#exec(command, options, verify, assertConnection);
            if (hold) Object.defineProperty(exec, 'verifyConnection', { value() { assertConnection(); return true; } });
            if (hold && !captureBridgeSocket) {
                if (this.#hostKeyOptions) {
                    // The reusable attestation is valid only on this admitted
                    // host-key-verified client and its original live socket.
                    Object.defineProperty(exec, 'verifyAttestationConnection', { value() {
                        assertConnection();
                        if (socket?.writable !== true) throw new Error('SSH attestation socket is unavailable');
                        return true;
                    } });
                }
                Object.defineProperty(exec, 'dispose', { value: async () => {
                    try {
                        assertConnection();
                        if (!socket || this.#pendingStdin.size || this.#pendingHeld) throw new Error('SSH pinned client is not quiescent');
                        this.#oneShotExec = null; // Revoke before asking the peer to close.
                        await closePinnedSocket(client, socket);
                        if (client._sock !== socket || this.directClient !== client) throw new Error('SSH pinned client changed during disposal');
                    } catch (error) {
                        try { socket?.destroy(); } catch { /* Preserve failure to prove disposal. */ }
                        throw error;
                    } finally {
                        revoke();
                        if (this.directClient === client) this.directClient = null;
                        if (this.#verifiedDirectClient === client) this.#verifiedDirectClient = null;
                    }
                } });
                let heldUsed = false;
                Object.defineProperty(exec, 'openHeld', {
                    value: async (command, options) => {
                        const limits = heldOptions(command, options);
                        assertConnection();
                        if (!socket || heldUsed) throw new Error('SSH held exec requires an unused original socket');
                        heldUsed = true;
                        const controller = this.#pendingHeld = new AbortController();
                        return measure('ssh-reuse', this.node, () => openHeldExec(command, limits, {
                            client, socket, assertConnection, signal: controller.signal,
                            onTerminal: failure => {
                                if (this.#pendingHeld === controller) this.#pendingHeld = null;
                                if (failure) revoke();
                            },
                        }));
                    },
                });
            }
            client.on('end', revoke).on('close', revoke).on('error', revoke);
            return this.#oneShotExec = exec;
        } catch (error) {
            if (!captureBridgeSocket) discardPendingClient(client);
            throw error;
        } finally {
            clearTimeout(timer);
            this.#pendingDirect = null;
            if (acquired) NodeSSH._releaseDirectSlot();
        }
    }

    /**
     * Open a single SSH client with bounded retries and exponential backoff.
     * Mirrors the retry pattern in sshPoolService.createConnection.
     */
    async _connectDirectWithRetry(attempt = 0) {
        const maxRetries = getDirectMaxRetries();
        try {
            return await this._openDirectClient(undefined, false, undefined, attempt > 0);
        } catch (err) {
            if (attempt < maxRetries) {
                const delay = Math.pow(2, attempt) * 500;
                logger.warn(`[SSH] ${this.node.name}: direct retry ${attempt + 1}/${maxRetries} in ${delay}ms (${err.message})`);
                await new Promise(r => setTimeout(r, delay));
                return this._connectDirectWithRetry(attempt + 1);
            }
            logger.error(`[SSH] Direct connection failed for ${this.node.name}: ${err.message}`);
            throw err;
        }
    }

    /** Reachability only, under the caller's direct slot and deadline. */
    static probeDirectKex(host, port, signal) {
        return new Promise((resolve, reject) => {
            const client = new Client();
            let settled = false;
            const finish = (complete, value) => {
                if (settled) return;
                settled = true;
                client.off('end', onIncomplete).off('close', onIncomplete).off('ready', onIncomplete)
                    .off('error', onError).on('error', () => {}); // Drain errors during/after disposal.
                signal.removeEventListener('abort', onAbort);
                discardPendingClient(client);
                complete(value);
            };
            const onError = error => finish(reject, error);
            const onIncomplete = () => onError(Object.assign(new Error('SSH KEX observation unavailable'), { code: 'SSH_KEX_UNAVAILABLE' }));
            const onAbort = () => onError(signal.reason);
            client.on('end', onIncomplete).on('close', onIncomplete).on('ready', onIncomplete).on('error', onError);
            signal.addEventListener('abort', onAbort, { once: true });
            if (signal.aborted) return onAbort();
            try {
                client.connect({
                    host, port, username: '', readyTimeout: 0, // ssh2 requires a string; it never goes on the wire.
                    authHandler: () => false, // No USERAUTH, including the default 'none' request.
                    hostVerifier(key) {
                        // An offered key is enough for reachability, not identity.
                        // Stop here; never accept, fingerprint or retain the key.
                        if (Buffer.isBuffer(key) && key.length > 0) finish(resolve);
                        else onIncomplete();
                        return false;
                    },
                });
            } catch (error) { onError(error); }
        });
    }

    /**
     * One handshake attempt. Resolves with a ready Client or rejects.
     */
    async _openDirectClient(signal, keepOriginal = false, captureBridgeSocket, retry = false) {
        this.#assertIdentityEpoch();
        return this.#openClient({
            host: this.node.ip,
            port: this.node.ssh?.port || 22,
            username: this.node.ssh?.username || 'root',
            readyTimeout: getDirectReadyTimeoutMs(),
            // Held DIRECT/MAIN capabilities cannot reconnect. Keep the
            // original SSH transport live through idle gaps, and let ssh2
            // report a dead connection normally (no replacement client).
            ...(keepOriginal && { keepaliveInterval: 12000, keepaliveCountMax: 3 }),
            ...managementPool().hostKeyConfig(this.node, this.#hostKeyOptions),
        }, signal, captureBridgeSocket, retry);
    }

    #openClient(config, signal, captureBridgeSocket, retry) {
        return new Promise((resolve, reject) => {
            const client = new Client();

            let rejectedKey = false;
            if (signal && config.hostVerifier) {
                const verify = config.hostVerifier;
                config.hostVerifier = key => {
                    const accepted = verify(key);
                    rejectedKey ||= !accepted;
                    return accepted;
                };
            }

            if (this.node.ssh?.privateKey) {
                config.privateKey = cryptoService.decryptPrivateKey(this.node.ssh.privateKey);
            } else if (this.node.ssh?.password) {
                config.password = cryptoService.decryptSafe(this.node.ssh.password);
            } else {
                reject(new Error('SSH: no key or password provided'));
                return;
            }

            let dial;
            if (signal) {
                let settled = false;
                const ignoreError = () => {}; // The disposed socket can still report a late error.
                const cleanup = () => {
                    if (settled) return false;
                    settled = true;
                    client.off('ready', onReady).off('end', onClosed).off('close', onClosed)
                        .off('error', onError).on('error', ignoreError);
                    signal.removeEventListener('abort', onAbort);
                    return true;
                };
                const onReady = () => { if (cleanup()) { dial?.(); resolve(client); } };
                const onError = error => {
                    if (!cleanup()) return; // Revoke readiness before destroying the pending socket.
                    dial?.(true);
                    if (!captureBridgeSocket) discardPendingClient(client);
                    reject(rejectedKey ? Object.assign(new Error('SSH host key changed'), { code: 'SSH_HOST_KEY_MISMATCH' }) : error);
                };
                const onClosed = () => onError(Object.assign(new Error('SSH closed before ready'), { code: 'SSH_CLOSED_BEFORE_READY' }));
                const onAbort = () => onError(signal.reason);
                client.on('ready', onReady).on('end', onClosed).on('close', onClosed).on('error', onError);
                signal.addEventListener('abort', onAbort, { once: true });
                if (signal.aborted) return onAbort();
                dial = startMetric('ssh-connect', this.node, { retry });
                try { client.connect(config); } catch (error) { onError(error); }
                finally {
                    // ssh2 sets _sock in connect(), before asynchronous socket
                    // events. Capture it even if connect() threw after setup.
                    if (captureBridgeSocket && client._sock) captureBridgeSocket(client, client._sock);
                }
                return;
            }

            let settled = false;
            const fail = error => {
                if (settled) return;
                settled = true;
                dial?.(true);
                clearTimeout(deadline);
                discardPendingClient(client);
                reject(error);
            };
            const closed = () => fail(new Error('SSH closed before ready'));
            const deadline = setTimeout(() => fail(new Error('SSH handshake timed out')), config.readyTimeout);
            client.on('ready', () => {
                if (settled) return;
                settled = true;
                dial?.();
                clearTimeout(deadline);
                logger.info(`[SSH] Connected (direct) to ${this.node.name} (${this.node.ip})`);
                resolve(client);
            }).on('error', fail).once('end', closed).once('close', closed);
            dial = startMetric('ssh-connect', this.node, { retry });
            try { client.connect(config); } catch (error) { fail(error); }
        });
    }

    /**
     * Acquire a slot from the global direct-connection semaphore.
     * Blocks (queues) when MAX_CONCURRENT_DIRECT handshakes are already in flight.
     */
    static _acquireDirectSlot(signal) {
        if (NodeSSH._activeDirect < MAX_CONCURRENT_DIRECT) {
            NodeSSH._activeDirect++;
            return Promise.resolve();
        }
        if (!signal) return new Promise(resolve => NodeSSH._waitQueue.push(resolve));
        return new Promise((resolve, reject) => {
            const take = () => {
                signal.removeEventListener('abort', cancel);
                resolve();
            };
            const cancel = () => {
                const index = NodeSSH._waitQueue.indexOf(take);
                if (index !== -1) NodeSSH._waitQueue.splice(index, 1);
                reject(signal.reason);
            };
            if (signal.aborted) return cancel();
            NodeSSH._waitQueue.push(take);
            signal.addEventListener('abort', cancel, { once: true });
        });
    }

    /**
     * Release a slot and wake the next waiter, if any.
     */
    static _releaseDirectSlot() {
        const next = NodeSSH._waitQueue.shift();
        if (next) {
            // Slot count stays the same: we hand it to the next waiter.
            next();
        } else {
            NodeSSH._activeDirect = Math.max(0, NodeSSH._activeDirect - 1);
        }
    }

    /**
     * Close connection
     */
    disconnect() {
        this.#pendingDirect?.abort();
        this.#oneShotExec = null;
        this.#verifiedDirectClient = null;
        this.#pendingHeld?.abort();
        for (const revoke of this.#pendingStdin) revoke();
        if (this.directClient) {
            this.directClient.end();
            this.directClient = null;
        }
        // Pool connections are NOT closed - they are reused
    }

    #assertIdentityEpoch() {
        if (this.#hostKeyOptions && (this.#cardId !== (this.node._id ?? this.node.id)?.toString()
            || this.#identityEpoch !== managementPool().identityEpoch(this.#cardId, this.#hostKeyOptions))) {
            this.disconnect();
            throw Object.assign(new Error('SSH connection identity invalidated'), { code: 'SSH_IDENTITY_INVALIDATED' });
        }
    }

    #assertPinnedEndpoint() {
        this.#assertIdentityEpoch();
        managementPool().hostKeyOptions(this.node, this.#hostKeyOptions);
        if (this.#hostKeyOptions && !this.usePool
            && (!this.directClient || this.directClient !== this.#verifiedDirectClient)) {
            throw new Error('SSH pinned connection is not verified');
        }
    }

    /**
     * Execute command on remote server. An optional local verifier gates stdin
     * on a pinned direct channel; it may throw, reject or return false to refuse.
     */
    async exec(command, options = {}, verifyBeforeStdin) {
        return this.#exec(command, options, verifyBeforeStdin);
    }

    // Ordinary stopped-agent recovery only. The exec request can outlive a
    // timeout during channel open; the fixed shell is inert without its permit.
    async execMembershipRecovery(command, options, verify, verifyCurrent) {
        const stdin = options?.stdin;
        if (typeof verify !== 'function' || typeof verifyCurrent !== 'function' || !hasExecStdin(options) || typeof stdin !== 'string' ||
            !/^[a-z0-9-]{1,63}\n(?![\s\S])/.test(stdin)) throw new Error('Invalid membership recovery exec');
        const execOptions = { ...options, stdin };
        this.#assertPinnedEndpoint();
        const { ip, ssh } = this.node;
        const port = ssh?.port || 22, username = ssh?.username || 'root';
        const pooled = this.usePool;
        const client = pooled ? await managementPool().getConnection(this.node, this.#hostKeyOptions) : this.directClient;
        const socket = client?._sock;
        const assertConnection = () => {
            this.#assertPinnedEndpoint();
            if (this.usePool !== pooled || this.node.ip !== ip || (this.node.ssh?.port || 22) !== port ||
                (this.node.ssh?.username || 'root') !== username || !socket?.writable || socket.destroyed ||
                socket.readableEnded || socket.writableEnded || client._sock !== socket ||
                (!pooled && this.directClient !== client) || client.config?.host !== ip ||
                client.config?.port !== port || client.config?.username !== username) {
                throw Object.assign(new Error('REBUILD_MEMBERSHIP_AGENT_CONNECTION_CHANGED'), { code: 'REBUILD_MEMBERSHIP_AGENT_CONNECTION_CHANGED' });
            }
        };
        assertConnection();
        if (await verify() !== true) throw Object.assign(new Error('REBUILD_LOCK_LOST'), { code: 'REBUILD_LOCK_LOST' });
        return this.#exec(command, execOptions, verify, assertConnection, client, verifyCurrent);
    }

    async #exec(command, options = {}, verifyBeforeStdin, assertConnection, recoveryClient, verifyRecoveryCurrent) {
        const recovering = recoveryClient !== undefined;
        const guarded = !recovering && !this.usePool && verifyBeforeStdin !== undefined;
        const watched = guarded || assertConnection;
        let stdinAttempted = false;
        const asFailure = error => {
            // This certifies no payload was submitted, not that the exec
            // request or a stdin-free command did not reach the peer. Never
            // certify recovery, including refusals before the permit write.
            if (guarded && assertConnection && !stdinAttempted) {
                const refusal = markExecFailure(createExecStdinError(), execFailureReason(error));
                stdinNotAttempted.add(refusal);
                return refusal;
            }
            return error;
        };
        try { if (assertConnection) assertConnection(); else this.#assertPinnedEndpoint(); }
        catch (error) { throw asFailure(guarded ? createExecStdinError() : error); }
        if (this.usePool && !recovering) {
            return managementPool().exec(this.node, command, options, this.#hostKeyOptions);
        }

        const includesStdin = hasExecStdin(options);
        if (guarded && (!includesStdin || !this.#hostKeyOptions || typeof verifyBeforeStdin !== 'function')) {
            throw asFailure(createExecStdinError());
        }
        const client = recoveryClient ?? this.directClient;

        return new Promise((resolve, reject) => {
            if (!client) {
                reject(asFailure(includesStdin ? createExecStdinError() : new Error('SSH not connected')));
                return;
            }

            let settled = false;
            const reuse = !this.usePool ? startMetric('ssh-reuse', this.node) : undefined;
            let stdinController = null;
            let pendingStream;
            const revoke = () => settle(markExecConnectionFailure(createExecStdinError()));
            const stopWatchingHandoff = () => {
                if (!this.#pendingStdin.delete(revoke)) return;
                client.off('end', revoke).off('close', revoke).off('error', revoke);
            };
            const settle = (error, result) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                stdinController?.cancel();
                if (watched) {
                    stopWatchingHandoff();
                    discardLateExecStream(pendingStream);
                    pendingStream = undefined;
                }
                reuse?.(Boolean(error));
                if (error) reject(asFailure(error));
                else resolve(result);
            };
            // Match the explicit runner exec budget without changing the legacy
            // direct default. Neither a timeout nor a late reply permits replay.
            const execTimeout = options.timeout;
            const deadline = watched && execTimeout ? performance.now() + Number(execTimeout) : Infinity;
            const timeoutError = () => markExecFailure(includesStdin
                ? createExecStdinError() : new Error(`Exec timeout (${execTimeout}ms)`), 'timeout');
            const failHandoff = error => {
                const failure = markExecFailure(createExecStdinError(), execFailureReason(error));
                if (isExecConnectionFailure(error)) markExecConnectionFailure(failure);
                settle(failure);
            };
            const assertHandoff = () => {
                if (assertConnection) assertConnection(); else this.#assertPinnedEndpoint();
                if (!recovering && (this.usePool || client !== this.directClient)) {
                    throw createExecStdinError();
                }
                if (performance.now() >= deadline) throw timeoutError();
            };
            const timer = execTimeout ? setTimeout(() => settle(timeoutError()), execTimeout) : undefined;
            // The pooled socket callback may belong to a different request.
            // Re-enter the current Apply's scope for both authority checks;
            // the lease verifier still rejects a revoked or released lease.
            const recoverInApplyScope = recovering ? AsyncResource.bind(fn => fn(), 'RebuildMembershipRecovery') : null;
            try {
                if (watched) {
                    this.#pendingStdin.add(revoke);
                    client.on('end', revoke).on('close', revoke).on('error', revoke);
                }
                client.exec(command, (err, stream) => {
                    reuse?.(Boolean(err));
                    if (settled) {
                        discardLateExecStream(stream);
                        return;
                    }
                    if (err) {
                        settle(includesStdin ? createExecStdinError() : err);
                        return;
                    }

                    let stdout = '';
                    let stderr = '';
                    let outputBytes = 0;
                    const withinOutputLimit = data => {
                        if (!assertConnection || options.maxOutputBytes === undefined) return true;
                        outputBytes += Buffer.byteLength(data);
                        if (outputBytes <= options.maxOutputBytes) return true;
                        settle(markExecFailure(new Error('SSH exec output exceeded its limit'), 'output-limit'));
                        return false;
                    };
                    let stdinComplete = !includesStdin;
                    if (watched) pendingStream = stream;
                    let channelClosed = false, exitCode;
                    let stderrEnded = !assertConnection || stream.stderr.readableEnded === true;
                    const finish = () => {
                        if (!channelClosed || !stderrEnded) return;
                        if (assertConnection) {
                            try { assertHandoff(); } catch (error) { return failHandoff(error); }
                        }
                        settle(null, { code: exitCode, stdout, stderr });
                    };

                    stream
                        .on('close', (code) => {
                            pendingStream = undefined;
                            if (!stdinComplete) {
                                settle(createExecStdinError());
                                return;
                            }
                            channelClosed = true;
                            exitCode = code;
                            finish();
                        })
                        .on('data', (data) => {
                            if (withinOutputLimit(data)) stdout += data.toString();
                        })
                        .on('error', (error) => {
                            settle(includesStdin ? createExecStdinError() : error);
                        })
                        .stderr.on('data', (data) => {
                            if (withinOutputLimit(data)) {
                                stderr += data.toString();
                                if (assertConnection && !settled && typeof options.observeStderr === 'function') {
                                    try { options.observeStderr(data); } catch { /* advisory; result is unchanged */ }
                                }
                            }
                        }).on('end', () => {
                            // ssh2 can emit the channel close before stderr EOF.
                            stderrEnded = true;
                            finish();
                        }).on('error', (error) => {
                            settle(includesStdin ? createExecStdinError() : error);
                        });

                    const startStdin = () => {
                        // Latch before entering the writer: even a synchronous
                        // error from stream.write cannot prove zero bytes.
                        stdinAttempted = true;
                        stdinController = writeExecStdin(stream, options.stdin, {
                            onComplete() {
                                stdinComplete = true;
                            },
                            onError(error) {
                                settle(error);
                            },
                        });
                    };
                    if (guarded || recovering) {
                        const handoff = async () => {
                            try {
                                assertHandoff();
                                const allowed = await verifyBeforeStdin();
                                if (settled) return;
                                if (recovering ? allowed !== true : allowed === false) return revoke();
                                // The reader or local lease can be lost while
                                // awaiting the last authority read. No await
                                // from these final checks to the permit write.
                                if (recovering && verifyRecoveryCurrent() !== true) return revoke();
                                assertHandoff();
                                if (!assertConnection) {
                                    stopWatchingHandoff();
                                    pendingStream = undefined;
                                }
                                startStdin();
                            } catch (error) { failHandoff(error); }
                        };
                        if (recovering) void recoverInApplyScope(handoff);
                        else void handoff();
                    } else if (includesStdin) {
                        if (assertConnection) {
                            try { assertHandoff(); } catch (error) { return failHandoff(error); }
                        }
                        startStdin();
                    }
                });
            } catch (error) {
                settle(includesStdin ? createExecStdinError() : error);
            }
        });
    }

    /**
     * Write file to remote server
     */
    async writeFile(remotePath, content) {
        this.#assertPinnedEndpoint();
        if (this.usePool) {
            await managementPool().writeFile(this.node, remotePath, content, this.#hostKeyOptions);
        } else {
            if (!this.directClient) throw new Error('SSH not connected');
            const sftp = await new Promise((resolve, reject) => {
                this.directClient.sftp((err, channel) => err ? reject(err) : resolve(channel));
            });
            await writeSftpFile(sftp, remotePath, content, this.node);
            logger.info(`[SSH] Written file ${remotePath} to ${this.node.name}`);
        }
        await grantConfigAccess(remotePath, command => this.exec(command));
    }

    /**
     * Read file from remote server
     */
    async readFile(remotePath) {
        this.#assertPinnedEndpoint();
        if (this.usePool) {
            return managementPool().readFile(this.node, remotePath, this.#hostKeyOptions);
        }
        
        // Legacy direct read
        return new Promise((resolve, reject) => {
            if (!this.directClient) {
                reject(new Error('SSH not connected'));
                return;
            }
            
            this.directClient.sftp((err, sftp) => {
                if (err) {
                    reject(err);
                    return;
                }
                
                let content = '';
                const readStream = sftp.createReadStream(remotePath);
                
                readStream
                    .on('data', (data) => {
                        content += data.toString();
                    })
                    .on('close', () => {
                        resolve(content);
                    })
                    .on('error', (err) => {
                        reject(err);
                    });
            });
        });
    }

    /**
     * Check Hysteria service status
     * Performs multiple checks to ensure service is actually running
     */
    async checkHysteriaStatus() {
        try {
            // Wait for service to stabilize after restart
            await new Promise(resolve => setTimeout(resolve, 3000));
            
            // Check 1: systemctl is-active
            const result = await this.exec('systemctl is-active hysteria-server 2>/dev/null || systemctl is-active hysteria 2>/dev/null || echo "unknown"');
            const status = result.stdout.trim();
            
            logger.debug(`[SSH] ${this.node.name} hysteria status: ${status}`);
            
            if (status !== 'active') {
                return false;
            }
            
            // Check 2: Verify service didn't crash immediately after start
            // Check journal for errors in last 10 seconds
            const journalCheck = await this.exec(`
                journalctl -u hysteria-server -u hysteria --since "10 seconds ago" --no-pager 2>/dev/null | grep -iE "(fatal|error|failed|panic)" | head -5
            `);
            
            if (journalCheck.stdout.trim()) {
                logger.warn(`[SSH] ${this.node.name} has errors in journal: ${journalCheck.stdout.trim()}`);
                return false;
            }
            
            // Check 3: Verify the process is actually listening on the expected port
            const port = this.node.port || 443;
            const portCheck = await this.exec(`ss -ulnp | grep -E ":${port}\\s" | head -1`);
            
            if (!portCheck.stdout.trim()) {
                logger.warn(`[SSH] ${this.node.name} is not listening on port ${port}`);
                return false;
            }
            
            logger.debug(`[SSH] ${this.node.name} all checks passed, service is healthy`);
            return true;
        } catch (error) {
            logger.warn(`[SSH] ${this.node.name} status check failed: ${error.message}`);
            return false;
        }
    }

    /**
     * Restart Hysteria service
     */
    async restartHysteria() {
        try {
            let result = await this.exec('systemctl restart hysteria-server 2>/dev/null || systemctl restart hysteria 2>/dev/null');
            
            if (result.code !== 0) {
                logger.error(`[SSH] Hysteria restart error on ${this.node.name}: ${result.stderr}`);
                return false;
            }
            
            logger.info(`[SSH] Hysteria restarted on ${this.node.name}`);
            return true;
        } catch (error) {
            logger.error(`[SSH] Restart error: ${error.message}`);
            return false;
        }
    }

    /**
     * Reload Hysteria config
     */
    async reloadHysteria() {
        try {
            const result = await this.exec('systemctl restart hysteria-server 2>&1 || systemctl restart hysteria 2>&1');
            
            logger.debug(`[SSH] ${this.node.name} restart output: ${result.stdout} ${result.stderr}`);
            
            await new Promise(resolve => setTimeout(resolve, 3000));
            
            const statusResult = await this.exec('systemctl is-active hysteria-server 2>/dev/null || systemctl is-active hysteria 2>/dev/null');
            const isActive = statusResult.stdout.trim() === 'active';
            
            if (isActive) {
                logger.info(`[SSH] Hysteria restarted and running on ${this.node.name}`);
            return true;
            } else {
                // Try to get logs for diagnostics
                const logsResult = await this.exec('journalctl -u hysteria-server -n 10 --no-pager 2>/dev/null || journalctl -u hysteria -n 10 --no-pager 2>/dev/null');
                logger.error(`[SSH] Hysteria failed to start on ${this.node.name}. Logs: ${logsResult.stdout}`);
                return false;
            }
        } catch (error) {
            logger.error(`[SSH] Restart error: ${error.message}`);
            return false;
        }
    }

    /**
     * Upload file content to a remote path (alias for writeFile)
     */
    async uploadContent(content, remotePath) {
        // Ensure parent directory exists
        const dir = remotePath.substring(0, remotePath.lastIndexOf('/'));
        if (dir) {
            await this.exec(`mkdir -p ${dir} 2>/dev/null || true`);
        }
        return this.writeFile(remotePath, content);
    }

    /**
     * Update config on node
     */
    async updateConfig(configContent) {
        try {
            const configPath = this.node.paths?.config || '/etc/hysteria/config.yaml';
            
            await this.exec(`cp ${configPath} ${configPath}.bak 2>/dev/null || true`);
            await this.writeFile(configPath, configContent);
            
            const checkResult = await this.exec(`/usr/local/bin/hysteria check -c ${configPath} 2>&1 || true`);
            
            // If check failed - rollback
            if (checkResult.stdout.includes('error') || checkResult.stderr.includes('error')) {
                logger.error(`[SSH] Config error on ${this.node.name}: ${checkResult.stdout}`);
                await this.exec(`mv ${configPath}.bak ${configPath}`);
                return false;
            }
            
            return await this.reloadHysteria();
        } catch (error) {
            logger.error(`[SSH] Config update error: ${error.message}`);
            return false;
        }
    }

    /**
     * Setup port hopping via iptables
     */
    async setupPortHopping(portRange) {
        try {
            const mainPort = this.node.port || 443;
            const [startPort, endPort] = portRange.split('-').map(Number);
            
            const script = `
# Clear old rules
iptables -D INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT 2>/dev/null || true
ip6tables -D INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT 2>/dev/null || true
iptables -t nat -D PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
ip6tables -t nat -D PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true

# Clear legacy interface-specific rules
for iface in eth0 eth1 ens3 ens5 enp0s3 eno1; do
    iptables -t nat -D PREROUTING -i $iface -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
    ip6tables -t nat -D PREROUTING -i $iface -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
done

# Open hop range in firewall before redirecting it
iptables -C INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT
ip6tables -C INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p udp --dport ${startPort}:${endPort} -j ACCEPT 2>/dev/null || true

# Add new rules (no interface binding)
iptables -t nat -C PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || iptables -t nat -A PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort}
ip6tables -t nat -C PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || ip6tables -t nat -A PREROUTING -p udp --dport ${startPort}:${endPort} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true

# Open ports in UFW
if command -v ufw &> /dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow ${startPort}:${endPort}/udp 2>/dev/null || true
fi

# Save rules
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save 2>/dev/null
elif command -v iptables-save &> /dev/null; then
    mkdir -p /etc/iptables
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
fi

echo "Port hopping: ${startPort}-${endPort} -> ${mainPort}"
`;
            
            await this.exec(script);
            
            logger.info(`[SSH] Port hopping configured on ${this.node.name}: ${portRange} -> ${mainPort}`);
            return true;
        } catch (error) {
            logger.error(`[SSH] Port hopping setup error: ${error.message}`);
            return false;
        }
    }
    
    /**
     * Get current network speed (bytes/sec)
     */
    async getNetworkSpeed() {
        try {
            const getNetStats = async () => {
                const result = await this.exec(`cat /proc/net/dev | grep -E '(eth|ens|enp|eno)' | head -1`);
                const line = result.stdout.trim();
                
                if (!line) return null;
                
                const data = line.replace(/^[^:]+:\s*/, '');
                const parts = data.trim().split(/\s+/);
                
                const rxBytes = parseInt(parts[0]) || 0;
                const txBytes = parseInt(parts[8]) || 0;
                
                return { rx: rxBytes, tx: txBytes, time: Date.now() };
            };
            
            const stats1 = await getNetStats();
            if (!stats1) {
                return { success: false, error: 'Network interface not found' };
            }
            
            await new Promise(resolve => setTimeout(resolve, 1000));
            
            const stats2 = await getNetStats();
            if (!stats2) {
                return { success: false, error: 'Network interface not found' };
            }
            
            const timeDiff = (stats2.time - stats1.time) / 1000;
            const rxSpeed = Math.round((stats2.rx - stats1.rx) / timeDiff);
            const txSpeed = Math.round((stats2.tx - stats1.tx) / timeDiff);
            
            return { 
                success: true, 
                rx: rxSpeed,
                tx: txSpeed,
            };
        } catch (error) {
            logger.error(`[SSH] Network speed error on ${this.node.name}: ${error.message}`);
            return { success: false, error: error.message };
        }
    }
    
    /**
     * Check if TLS certificate files exist and are valid on the node.
     * Also detects incomplete chains (CA-issued leaf without intermediates) so
     * that ensureCertificates() can re-upload from the panel — this self-heals
     * nodes provisioned before the issue #63 fix where /etc/hysteria/cert.pem
     * contained only the leaf certificate.
     * @returns {Object} { exists: boolean, valid: boolean, error?: string }
     */
    async checkCertificates() {
        try {
            const certPath = this.node.paths?.cert || '/etc/hysteria/cert.pem';
            const keyPath = this.node.paths?.key || '/etc/hysteria/key.pem';
            
            // Self-signed certs (used when node has no domain) are 1-cert and that's
            // fine — they're identified by issuer == subject. CA-issued leaf-only
            // certs are reported as INCOMPLETE_CHAIN so they get re-uploaded.
            const result = await this.exec(`
if [ -f "${certPath}" ] && [ -s "${certPath}" ] && [ -f "${keyPath}" ] && [ -s "${keyPath}" ]; then
    if openssl x509 -in "${certPath}" -noout 2>/dev/null; then
        CERT_COUNT=$(grep -c "BEGIN CERTIFICATE" "${certPath}" 2>/dev/null || echo 0)
        SUBJECT=$(openssl x509 -in "${certPath}" -noout -subject 2>/dev/null | sed 's/^subject= *//')
        ISSUER=$(openssl x509 -in "${certPath}" -noout -issuer 2>/dev/null | sed 's/^issuer= *//')
        if [ "$CERT_COUNT" -lt 2 ] && [ "$SUBJECT" != "$ISSUER" ]; then
            echo "INCOMPLETE_CHAIN"
        else
            echo "VALID"
            openssl x509 -in "${certPath}" -noout -enddate 2>/dev/null | grep notAfter
        fi
    else
        echo "INVALID"
    fi
else
    echo "MISSING"
fi
            `);
            
            const output = result.stdout.trim();
            
            if (output.includes('INCOMPLETE_CHAIN')) {
                logger.warn(`[SSH] ${this.node.name}: TLS chain incomplete (leaf only) — will re-upload from panel`);
                return { exists: true, valid: false, error: 'Incomplete TLS chain (intermediates missing)' };
            } else if (output.includes('VALID')) {
                return { exists: true, valid: true };
            } else if (output.includes('INVALID')) {
                return { exists: true, valid: false, error: 'Certificate is invalid or corrupted' };
            } else {
                return { exists: false, valid: false, error: 'Certificate files missing' };
            }
        } catch (error) {
            logger.error(`[SSH] Certificate check error on ${this.node.name}: ${error.message}`);
            return { exists: false, valid: false, error: error.message };
        }
    }

    /**
     * Upload TLS certificates to the node
     * @param {string} cert - Certificate content (PEM)
     * @param {string} key - Private key content (PEM)
     * @returns {boolean} Success status
     */
    async uploadCertificates(cert, key) {
        try {
            const certPath = this.node.paths?.cert || '/etc/hysteria/cert.pem';
            const keyPath = this.node.paths?.key || '/etc/hysteria/key.pem';
            
            await this.exec('mkdir -p /etc/hysteria');
            
            await this.writeFile(certPath, cert);
            await this.writeFile(keyPath, key);
            
            await this.exec(`
chmod 644 ${certPath}
chmod 600 ${keyPath}
if id "hysteria" &>/dev/null; then
    chown hysteria:hysteria ${certPath} ${keyPath}
fi
            `);
            
            logger.info(`[SSH] Certificates uploaded to ${this.node.name}`);
            return true;
        } catch (error) {
            logger.error(`[SSH] Certificate upload error on ${this.node.name}: ${error.message}`);
            return false;
        }
    }

    /**
     * Ensure valid certificates exist on the node
     * If useTlsFiles is true and certs are missing/invalid, tries to copy from panel
     * @param {Object} panelCerts - { cert, key } from panel, or null
     * @returns {Object} { success: boolean, action: string, error?: string }
     */
    async ensureCertificates(panelCerts) {
        const certStatus = await this.checkCertificates();
        
        if (certStatus.exists && certStatus.valid) {
            return { success: true, action: 'existing' };
        }
        
        if (!panelCerts || !panelCerts.cert || !panelCerts.key) {
            return { 
                success: false, 
                action: 'failed', 
                error: 'Certificates missing on node and panel certs not available' 
            };
        }
        
        logger.info(`[SSH] ${this.node.name}: certificates ${certStatus.exists ? 'invalid' : 'missing'}, uploading from panel`);
        
        const uploaded = await this.uploadCertificates(panelCerts.cert, panelCerts.key);
        
        if (uploaded) {
            return { success: true, action: 'uploaded' };
        } else {
            return { success: false, action: 'failed', error: 'Failed to upload certificates' };
        }
    }

    /**
     * Get system stats from node
     */
    async getSystemStats() {
        try {
            const result = await this.exec(`
echo "===CPUSAMPLE==="
head -1 /proc/stat
echo "===LOADAVG==="
cat /proc/loadavg
echo "===CORES==="
nproc
echo "===MEM==="
free -b | grep -E "^Mem:"
echo "===DISK==="
df -B1 / | tail -1
echo "===UPTIME==="
cat /proc/uptime | cut -d' ' -f1
            `);
            
            const output = result.stdout || '';
            const lines = output.split('\n');
            
            let cpu = { percent: 0, load1: 0, load5: 0, load15: 0, cores: 1 };
            let mem = { total: 0, used: 0, free: 0, percent: 0 };
            let disk = { total: 0, used: 0, free: 0, percent: 0 };
            let uptime = 0;

            let curSample = null;
            let section = '';
            for (const line of lines) {
                if (line.includes('===CPUSAMPLE===')) { section = 'cpusample'; continue; }
                if (line.includes('===LOADAVG===')) { section = 'loadavg'; continue; }
                if (line.includes('===CORES===')) { section = 'cores'; continue; }
                if (line.includes('===MEM===')) { section = 'mem'; continue; }
                if (line.includes('===DISK===')) { section = 'disk'; continue; }
                if (line.includes('===UPTIME===')) { section = 'uptime'; continue; }

                if (section === 'cpusample' && line.startsWith('cpu ')) {
                    const parts = line.trim().split(/\s+/).slice(1).map(Number);
                    const idle = (parts[3] || 0) + (parts[4] || 0);
                    const total = parts.reduce((a, b) => a + b, 0);
                    curSample = { idle, total };
                }

                if (section === 'loadavg' && line.trim()) {
                    const parts = line.trim().split(/\s+/);
                    cpu.load1 = parseFloat(parts[0]) || 0;
                    cpu.load5 = parseFloat(parts[1]) || 0;
                    cpu.load15 = parseFloat(parts[2]) || 0;
                }
                
                if (section === 'cores' && line.trim()) {
                    cpu.cores = parseInt(line.trim()) || 1;
                }
                
                if (section === 'mem' && line.trim()) {
                    // Mem: total used free shared buff/cache available
                    const parts = line.trim().split(/\s+/);
                    const total = parseInt(parts[1]) || 0;
                    const used = parseInt(parts[2]) || 0;
                    const free = parseInt(parts[3]) || 0;
                    mem = {
                        total,
                        used,
                        free,
                        percent: total > 0 ? Math.round((used / total) * 100) : 0,
                    };
                }
                
                if (section === 'disk' && line.trim()) {
                    // /dev/xxx 123456 78901 45678 50% /
                    const parts = line.trim().split(/\s+/);
                    const total = parseInt(parts[1]) || 0;
                    const used = parseInt(parts[2]) || 0;
                    const free = parseInt(parts[3]) || 0;
                    disk = {
                        total,
                        used,
                        free,
                        percent: total > 0 ? Math.round((used / total) * 100) : 0,
                    };
                }
                
                if (section === 'uptime' && line.trim()) {
                    uptime = Math.floor(parseFloat(line.trim()) || 0);
                }
            }
            
            const nodeKey = this.node._id?.toString() || this.node.ip;
            const prev = NodeSSH._cpuSamples.get(nodeKey);
            if (curSample && prev) {
                const dIdle = curSample.idle - prev.idle;
                const dTotal = curSample.total - prev.total;
                cpu.percent = dTotal > 0 ? Math.min(Math.round((1 - dIdle / dTotal) * 100), 100) : 0;
            } else {
                cpu.percent = Math.min(Math.round((cpu.load1 / cpu.cores) * 100), 100);
            }
            if (curSample) NodeSSH._cpuSamples.set(nodeKey, curSample);

            return { success: true, cpu, mem, disk, uptime };
        } catch (error) {
            logger.error(`[SSH] System stats error on ${this.node.name}: ${error.message}`);
            return { success: false, error: error.message };
        }
    }
}

NodeSSH._cpuSamples = new Map();

// Direct-connection semaphore (issue #70 hardening).
// _activeDirect: number of handshakes currently in progress.
// _waitQueue:    resolvers blocked by the semaphore, FIFO.
NodeSSH._activeDirect = 0;
NodeSSH._waitQueue = [];

const stdinNotAttempted = new WeakSet();
module.exports = NodeSSH;
module.exports.invalidateIdentityConnections = (nodeId, oldPin) => {
    require('./nodeSetupIdentity').invalidateSetupConnections(nodeId, oldPin);
    return managementPool().invalidateIdentityConnections(nodeId, oldPin);
};
module.exports.execStdinWasNotAttempted = error => stdinNotAttempted.has(error);
