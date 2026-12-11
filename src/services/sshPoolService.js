/**
 * SSH Connection Pool Service
 * 
 * Optimizations:
 * - Connection reuse (saves ~200-500ms on handshake)
 * - Lazy connection (created on first request)
 * - Auto-cleanup of idle connections (memory release)
 * - Keepalive to maintain connections through NAT
 * - Auto-reconnect on disconnect
 * - Graceful shutdown
 */

const { Client } = require('ssh2');
const { createHash, timingSafeEqual } = require('node:crypto');

function pinError() {
    const error = new Error('SSH host-key pin or selected endpoint is invalid');
    error.code = 'SSH_HOST_KEY_PIN_INVALID';
    return error;
}

const invalidated = () => Object.assign(new Error('SSH connection identity invalidated'), { code: 'SSH_IDENTITY_INVALIDATED' });
const cardKey = node => (node._id ?? node.id)?.toString();

// This is an internal server-authority option, never a field read from node/DB.
// Canonical digest: lowercase 64-character hex SHA-256 of the raw SSH public
// key blob (ssh2 hostVerifier receives a Buffer when hostHash is not set).
function hostKeyOptions(node, options) {
    if (options === undefined) return undefined;
    const endpoint = options?.expectedEndpoint;
    if (!/^[a-f0-9]{64}$/.test(options?.expectedHostKeySha256)
        || typeof options.expectedHostKeySha256 !== 'string'
        || !endpoint || typeof endpoint.ip !== 'string' || !endpoint.ip
        || !Number.isSafeInteger(endpoint.port) || endpoint.port < 1 || endpoint.port > 65535
        || typeof endpoint.username !== 'string' || !endpoint.username
        || node?.ip !== endpoint.ip || node.ssh?.port !== endpoint.port
        || node.ssh?.username !== endpoint.username) throw pinError();
    return Object.freeze({
        expectedHostKeySha256: options.expectedHostKeySha256,
        expectedEndpoint: Object.freeze({ ip: endpoint.ip, port: endpoint.port, username: endpoint.username }),
    });
}

function hostKeyConfig(node, options) {
    const pin = hostKeyOptions(node, options);
    if (!pin) return {};
    const expected = Buffer.from(pin.expectedHostKeySha256, 'hex');
    return {
        hostVerifier(key) {
            return Buffer.isBuffer(key)
                && timingSafeEqual(createHash('sha256').update(key).digest(), expected);
        },
    };
}
const logger = require('../utils/logger');
const cryptoService = require('./cryptoService');
const {
    createExecStdinError,
    discardLateExecStream,
    hasExecStdin,
    writeExecStdin,
} = require('./sshExecStdin');

class SSHPool {
    constructor() {
        // Connection pool: nodeId -> { client, meta }
        this.connections = new Map();
        this.identityEpochs = new Map();
        this.invalidatedClients = new WeakSet();
        
        // Default settings (will be updated from DB)
        this.config = {
            enabled: true,
            maxIdleTime: 2 * 60 * 1000,      // 2 min idle → close
            keepAliveInterval: 30000,         // keepalive every 30 sec
            connectTimeout: 15000,            // connection timeout
            maxRetries: 2,                    // reconnect attempts
            cleanupInterval: 30000,           // idle check every 30 sec
        };
        
        this.settingsLoaded = false;
        this.draining = false;
        
        // Cleanup timer
        this.cleanupTimer = setInterval(() => this.cleanup(), this.config.cleanupInterval);
        
        // The application owns signal handling. Closing here would run before
        // index.js can fence admission and join supervised remote invocations.
        
        logger.info('[SSHPool] Initialized');
    }
    
    /**
     * Load settings from database
     */
    async loadSettings() {
        try {
            const Settings = require('../models/settingsModel');
            const settings = await Settings.get();
            
            if (settings?.sshPool) {
                this.config.enabled = settings.sshPool.enabled !== false;
                this.config.maxIdleTime = (settings.sshPool.maxIdleTime || 120) * 1000;
                this.config.keepAliveInterval = (settings.sshPool.keepAliveInterval || 30) * 1000;
                this.config.connectTimeout = (settings.sshPool.connectTimeout || 15) * 1000;
                this.config.maxRetries = settings.sshPool.maxRetries || 2;
                
                logger.info(`[SSHPool] Settings loaded: enabled=${this.config.enabled}, idle=${settings.sshPool.maxIdleTime}s`);
            }
            
            this.settingsLoaded = true;
        } catch (error) {
            logger.warn(`[SSHPool] Failed to load settings: ${error.message}`);
        }
    }
    
    /**
     * Check if pool is enabled
     */
    isEnabled() {
        return this.config.enabled;
    }
    
    /**
     * Get or create connection
     * @param {Object} node - node object with ssh credentials
     * @returns {Client} - SSH client
     */
    connectionKey(node, options) {
        const nodeId = cardKey(node);
        const pin = hostKeyOptions(node, options);
        return pin ? `pinned:${JSON.stringify([nodeId, pin.expectedEndpoint, pin.expectedHostKeySha256])}` : nodeId;
    }

    identityEpoch(cardId, pin) {
        return this.identityEpochs.get(cardId)?.get(pin?.expectedHostKeySha256);
    }

    assertIdentityConnection(client) {
        if (this.invalidatedClients.has(client)) throw invalidated();
        return client;
    }

    invalidateIdentityConnections(nodeId, oldPin) {
        const cardId = String(nodeId);
        if (!this.identityEpochs.has(cardId)) this.identityEpochs.set(cardId, new Map());
        const epochs = this.identityEpochs.get(cardId);
        const epoch = Symbol();
        // Legacy nodeId-only entries and all endpoints for the superseded pin.
        epochs.set(undefined, epoch);
        epochs.set(oldPin, epoch);
        for (const [key, entry] of this.connections) {
            if (entry.cardId !== cardId || (entry.pin && entry.pin.expectedHostKeySha256 !== oldPin)) continue;
            this.invalidatedClients.add(entry.client);
            this.removeConnection(key, 'identity invalidated', invalidated());
        }
    }

    async getConnection(node, options) {
        // Snapshot authority before any await; never adopt fields from the node.
        const pin = hostKeyOptions(node, options);
        const cardId = cardKey(node);
        const epoch = this.identityEpoch(cardId, pin);
        const verify = client => {
            if (cardKey(node) !== cardId || this.identityEpoch(cardId, pin) !== epoch) throw invalidated();
            return this.assertIdentityConnection(client);
        };
        // Load settings on first request
        if (!this.settingsLoaded) {
            await this.loadSettings();
        }
        
        verify();
        // If pool disabled, throw to trigger direct connection
        if (!this.config.enabled) {
            throw new Error('SSH Pool disabled');
        }
        
        const nodeId = this.connectionKey(node, pin);
        const existing = this.connections.get(nodeId);
        if (pin && existing && (existing.pin?.expectedHostKeySha256 !== pin.expectedHostKeySha256
            || JSON.stringify(existing.pin?.expectedEndpoint) !== JSON.stringify(pin.expectedEndpoint))) {
            throw pinError();
        }
        
        // 1. Handshake in progress for this node - reuse the same promise
        //    (issue #70: prevents parallel handshakes during the race window
        //    between createConnection() and its 'ready' handler).
        if (existing && existing.connecting && existing.promise) {
            return verify(await existing.promise);
        }
        
        // 2. Alive connection - reuse.
        if (existing && existing.client && existing.client._sock?.writable) {
            existing.lastUsed = Date.now();
            existing.useCount++;
            return existing.client;
        }
        
        // 3. Dead connection - cleanup before creating a new one.
        if (existing) {
            this.removeConnection(nodeId, 'dead');
        }
        
        // createConnection registers its own placeholder (with client identity)
        // so all event handlers can verify they are still the active attempt.
        return verify(await this.createConnection(node, 0, pin));
    }
    
    /**
     * Create new SSH connection.
     *
     * Registers a placeholder { connecting, client, promise } in this.connections
     * BEFORE calling .connect(). All event handlers verify that the registered
     * entry still references THIS specific Client instance before mutating
     * this.connections — this prevents late 'close'/'end' events from a prior
     * (already-terminated) connection from clobbering a newly-registered
     * placeholder for the same nodeId.
     */
    createConnection(node, retryCount = 0, options) {
        const pin = hostKeyOptions(node, options);
        const nodeId = this.connectionKey(node, pin);
        const cardId = cardKey(node);
        const epoch = this.identityEpoch(cardId, pin);
        const nodeName = node.name || nodeId;
        
        let resolveOuter;
        let rejectOuter;
        const outerPromise = new Promise((resolve, reject) => {
            resolveOuter = resolve;
            rejectOuter = reject;
        });
        
        const client = new Client();
        
        const ownsSlot = () => this.connections.get(nodeId)?.client === client;
        const ownsIdentity = () => cardKey(node) === cardId && this.identityEpoch(cardId, pin) === epoch;
        let retryTimer, retrying = false;
        const rejectAttempt = error => {
            clearTimeout(timeout);
            clearTimeout(retryTimer);
            rejectOuter(error);
        };
        // Covers cases where ssh2 emits no error event.
        const timeout = setTimeout(() => {
            if (ownsSlot()) this.removeConnection(nodeId, 'connect timeout',
                new Error(`Connection timeout (${this.config.connectTimeout}ms)`));
        }, this.config.connectTimeout);

        const sshConfig = {
            host: node.ip,
            port: node.ssh?.port || 22,
            username: node.ssh?.username || 'root',
            readyTimeout: this.config.connectTimeout,
            keepaliveInterval: this.config.keepAliveInterval,
            keepaliveCountMax: 3,
            ...hostKeyConfig(node, pin),
        };
        
        if (node.ssh?.privateKey) {
            sshConfig.privateKey = cryptoService.decryptPrivateKey(node.ssh.privateKey);
        } else if (node.ssh?.password) {
            sshConfig.password = cryptoService.decryptSafe(node.ssh.password);
        } else {
            clearTimeout(timeout);
            rejectOuter(new Error('SSH: no key or password'));
            return outerPromise;
        }
        
        // Register placeholder with client identity so every handler
        // can verify ownership before mutating this.connections.
        this.connections.set(nodeId, {
            connecting: true,
            cardId,
            pin,
            rejectAttempt,
            client,
            promise: outerPromise,
            lastUsed: Date.now(),
        });
        
        client
            .on('ready', () => {
                clearTimeout(timeout);
                if (!ownsSlot() || !ownsIdentity() || retrying) {
                    try { client._sock?.destroy(); } catch { /* The client is unreachable from the pool. */ }
                    if (ownsSlot() && !ownsIdentity()) this.removeConnection(nodeId, 'identity changed', invalidated());
                    return;
                }
                this.connections.set(nodeId, { client, cardId, pin, nodeName, host: node.ip,
                    createdAt: Date.now(), lastUsed: Date.now(), useCount: 1 });
                logger.info(`[SSHPool] ✓ Connected: ${nodeName} (${node.ip}) [pool: ${this.connections.size}]`);
                resolveOuter(client);
            })
            .on('error', err => {
                clearTimeout(timeout);
                if (!ownsSlot() || retrying) return;
                if (ownsIdentity() && this.connections.get(nodeId).connecting && retryCount < this.config.maxRetries) {
                    const delay = Math.pow(2, retryCount) * 500;
                    logger.warn(`[SSHPool] ${nodeName}: retry ${retryCount + 1}/${this.config.maxRetries} in ${delay}ms`);
                    // The pending borrowers remain revocable throughout backoff.
                    retrying = true;
                    retryTimer = setTimeout(() => {
                        if (!ownsSlot()) return;
                        if (!ownsIdentity()) {
                            this.removeConnection(nodeId, 'identity changed', invalidated());
                            return;
                        }
                        this.connections.delete(nodeId);
                        try { this.createConnection(node, retryCount + 1, pin).then(resolveOuter, rejectOuter); }
                        catch (error) { rejectOuter(error); }
                    }, delay);
                } else {
                    this.removeConnection(nodeId, 'connect error', err);
                }
            })
            .on('close', () => {
                // Late 'close' from a terminated connection must not
                // clobber a newly-registered attempt for the same nodeId.
                const cur = this.connections.get(nodeId);
                if (cur && cur.client === client && !retrying) {
                    this.removeConnection(nodeId, 'closed');
                }
            })
            .on('end', () => {
                const cur = this.connections.get(nodeId);
                if (cur && cur.client === client && !retrying) {
                    this.removeConnection(nodeId, 'ended');
                }
            });
        
        // ssh2's .connect() can throw synchronously on invalid configs
        // (bad host, unparseable key). Without this guard the outerPromise
        // would stay pending and the placeholder would leak until cleanup.
        try {
            client.connect(sshConfig);
        } catch (err) {
            clearTimeout(timeout);
            const cur = this.connections.get(nodeId);
            if (cur && cur.client === client) {
                this.connections.delete(nodeId);
            }
            rejectOuter(err);
        }
        
        return outerPromise;
    }
    
    /**
     * Remove connection from pool
     */
    removeConnection(nodeId, reason = 'unknown', error = new Error('SSH connection closed')) {
        const conn = this.connections.get(nodeId);
        if (conn) {
            this.connections.delete(nodeId);
            conn.rejectAttempt?.(error);
            try {
                if (error.code === 'SSH_IDENTITY_INVALIDATED' && conn.client._sock) conn.client._sock.destroy();
                else conn.client.end();
            } catch (e) {}
            logger.debug(`[SSHPool] Removed: ${conn.nodeName || nodeId} (${reason})`);
        }
    }
    
    /**
     * Execute command with auto-reconnect
     */
    async exec(node, command, options = {}, connectionOptions) {
        const pin = hostKeyOptions(node, connectionOptions);
        const includesStdin = hasExecStdin(options);
        let client;
        try {
            client = this.assertIdentityConnection(await this.getConnection(node, pin));
        } catch (error) {
            throw includesStdin ? createExecStdinError() : error;
        }
        const nodeId = this.connectionKey(node, pin);
        
        return new Promise((resolve, reject) => {
            const execTimeout = options.timeout || 30000;
            let settled = false;
            let stdinController = null;

            const settle = (error, result) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                stdinController?.cancel();
                if (error) reject(error);
                else resolve(result);
            };

            const timer = setTimeout(() => {
                settle(includesStdin
                    ? createExecStdinError()
                    : new Error(`Exec timeout (${execTimeout}ms): ${command.substring(0, 50)}`));
            }, execTimeout);
            
            try {
                client.exec(command, (err, stream) => {
                    if (settled) {
                        discardLateExecStream(stream);
                        return;
                    }
                    if (err) {
                        // Connection broken - remove from pool
                        if (this.connections.get(nodeId)?.client === client) this.removeConnection(nodeId, 'exec error');
                        settle(includesStdin ? createExecStdinError() : err);
                        return;
                    }

                    let stdout = '';
                    let stderr = '';
                    let stdinComplete = !includesStdin;

                    stream
                        .on('close', (code) => {
                            if (!stdinComplete) {
                                settle(createExecStdinError());
                                return;
                            }
                            settle(null, { code, stdout, stderr });
                        })
                        .on('data', (data) => {
                            stdout += data.toString();
                        })
                        .on('error', (error) => {
                            settle(includesStdin ? createExecStdinError() : error);
                        })
                        .stderr.on('data', (data) => {
                            stderr += data.toString();
                        }).on('error', (error) => {
                            settle(includesStdin ? createExecStdinError() : error);
                        });

                    if (includesStdin) {
                        stdinController = writeExecStdin(stream, options.stdin, {
                            onComplete() {
                                stdinComplete = true;
                            },
                            onError(error) {
                                settle(error);
                            },
                        });
                    }
                });
            } catch (error) {
                settle(includesStdin ? createExecStdinError() : error);
            }
        });
    }
    
    /**
     * Write file via SFTP
     */
    async writeFile(node, remotePath, content, connectionOptions) {
        const pin = hostKeyOptions(node, connectionOptions);
        const client = this.assertIdentityConnection(await this.getConnection(node, pin));
        const nodeId = this.connectionKey(node, pin);
        
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    if (this.connections.get(nodeId)?.client === client) this.removeConnection(nodeId, 'sftp error');
                    reject(err);
                    return;
                }
                
                const writeStream = sftp.createWriteStream(remotePath);
                let writeComplete = false;
                let closed = false;
                let settled = false;
                const complete = (error) => {
                    if (settled) return;
                    if (error) {
                        settled = true;
                        reject(error);
                    } else if (writeComplete && closed) {
                        settled = true;
                        logger.debug(`[SSHPool] Written: ${remotePath}`);
                        resolve();
                    }
                };

                writeStream
                    .on('close', () => {
                        closed = true;
                        complete();
                    })
                    .on('error', complete);

                // ssh2 can suppress a failed WRITE's error event while closing
                // successfully. Require the WRITE callback as well as CLOSE.
                writeStream.write(content, (error) => {
                    if (!error) writeComplete = true;
                    complete(error);
                });
                writeStream.end();
            });
        });
    }
    
    /**
     * Read file via SFTP
     */
    async readFile(node, remotePath, connectionOptions) {
        const pin = hostKeyOptions(node, connectionOptions);
        const client = this.assertIdentityConnection(await this.getConnection(node, pin));
        const nodeId = this.connectionKey(node, pin);
        
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    if (this.connections.get(nodeId)?.client === client) this.removeConnection(nodeId, 'sftp error');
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
     * Check if connection exists in pool and is alive
     */
    hasConnection(nodeId) {
        const conn = this.connections.get(nodeId?.toString());
        return conn && conn.client._sock?.writable;
    }
    
    /**
     * Close specific connection
     */
    async close(nodeId) {
        this.removeConnection(nodeId?.toString(), 'manual');
    }
    
    /**
     * Preserve worker dependencies while the application fences and joins work.
     */
    beginDrain() {
        // Admission is fenced by the application lifecycle. Existing admitted
        // workers may still need more connections/commands to finish their job.
        this.draining = true;
        clearInterval(this.cleanupTimer);
    }

    cleanup() {
        if (this.draining) return;
        const now = Date.now();
        let cleaned = 0;
        
        for (const [nodeId, conn] of this.connections) {
            const idleTime = now - conn.lastUsed;
            
            if (idleTime > this.config.maxIdleTime) {
                this.removeConnection(nodeId, `idle ${Math.round(idleTime / 1000)}s`);
                cleaned++;
            }
        }
        
        if (cleaned > 0) {
            logger.info(`[SSHPool] Cleanup: ${cleaned} idle connections removed [pool: ${this.connections.size}]`);
        }
    }
    
    /**
     * Close all connections
     */
    closeAll() {
        logger.info(`[SSHPool] Shutting down (${this.connections.size} connections)`);
        
        clearInterval(this.cleanupTimer);
        
        for (const nodeId of this.connections.keys()) this.removeConnection(nodeId, 'shutdown');
    }
    
    /**
     * Pool statistics
     */
    getStats() {
        const now = Date.now();
        const connections = [];
        
        for (const [nodeId, conn] of this.connections) {
            connections.push({
                nodeId,
                name: conn.nodeName || nodeId,
                host: conn.host || '',
                alive: conn.client?._sock?.writable || false,
                connecting: !!conn.connecting,
                idleMs: now - (conn.lastUsed || now),
                useCount: conn.useCount || 0,
                uptimeMs: conn.createdAt ? now - conn.createdAt : 0,
            });
        }
        
        return {
            enabled: this.config.enabled,
            total: this.connections.size,
            config: {
                maxIdleTimeSec: this.config.maxIdleTime / 1000,
                keepAliveIntervalSec: this.config.keepAliveInterval / 1000,
                connectTimeoutSec: this.config.connectTimeout / 1000,
                maxRetries: this.config.maxRetries,
            },
            connections,
        };
    }
    
    /**
     * Reload settings from database
     */
    async reloadSettings() {
        this.settingsLoaded = false;
        await this.loadSettings();
    }
}

// Singleton (settings loaded from DB on first use)
module.exports = new SSHPool();
module.exports.hostKeyOptions = hostKeyOptions;
module.exports.hostKeyConfig = hostKeyConfig;
