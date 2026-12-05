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
const { performance } = require('node:perf_hooks');

function observerBinding(node) {
    return createHash('sha256').update(JSON.stringify([node.ip, node.ssh?.port || 22,
        node.ssh?.username || 'root', node.ssh?.privateKey || node.ssh?.password])).digest('hex');
}

function pinError() {
    const error = new Error('SSH host-key pin or selected endpoint is invalid');
    error.code = 'SSH_HOST_KEY_PIN_INVALID';
    return error;
}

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
    async loadSettings(readOnly = false) {
        try {
            const Settings = require('../models/settingsModel');
            const settings = readOnly ? await Settings.findById('settings') : await Settings.get();
            
            if (settings?.sshPool) {
                this.config.enabled = settings.sshPool.enabled !== false;
                this.config.maxIdleTime = (settings.sshPool.maxIdleTime || 120) * 1000;
                this.config.keepAliveInterval = (settings.sshPool.keepAliveInterval || 30) * 1000;
                this.config.connectTimeout = (settings.sshPool.connectTimeout || 15) * 1000;
                this.config.maxRetries = settings.sshPool.maxRetries || 2;
                
                logger.info(`[SSHPool] Settings loaded: enabled=${this.config.enabled}, idle=${settings.sshPool.maxIdleTime}s`);
            }
            
            // Do not preempt ordinary callers' existing settings initialization.
            if (!readOnly || settings) this.settingsLoaded = true;
        } catch (error) {
            if (readOnly) throw error;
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
        const nodeId = node._id?.toString() || node.id;
        const pin = hostKeyOptions(node, options);
        return pin ? `pinned:${JSON.stringify([nodeId, pin.expectedEndpoint, pin.expectedHostKeySha256])}` : nodeId;
    }

    async getConnection(node, options, readOnlyDeadline) {
        // Snapshot authority before any await; never adopt fields from the node.
        const pin = hostKeyOptions(node, options);
        // Load settings on first request
        if (!this.settingsLoaded) {
            if (readOnlyDeadline === undefined) await this.loadSettings();
            else await this.loadSettings(true);
        }
        if (readOnlyDeadline !== undefined && (this.draining || performance.now() >= readOnlyDeadline)) {
            throw new Error('Pooled SSH observation unavailable');
        }
        
        // If pool disabled, throw to trigger direct connection
        if (!this.config.enabled) {
            throw new Error('SSH Pool disabled');
        }
        
        const nodeId = this.connectionKey(node, pin);
        const existing = this.connections.get(nodeId);
        if (readOnlyDeadline !== undefined && existing && existing.binding !== observerBinding(node)) {
            throw new Error('Pooled SSH observation endpoint changed');
        }
        if (pin && existing && (existing.pin?.expectedHostKeySha256 !== pin.expectedHostKeySha256
            || JSON.stringify(existing.pin?.expectedEndpoint) !== JSON.stringify(pin.expectedEndpoint))) {
            throw pinError();
        }
        
        // 1. Handshake in progress for this node - reuse the same promise
        //    (issue #70: prevents parallel handshakes during the race window
        //    between createConnection() and its 'ready' handler).
        if (existing && existing.connecting && existing.promise) {
            return existing.promise;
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
        return readOnlyDeadline === undefined ? this.createConnection(node, 0, pin)
            : this.createConnection(node, 0, pin, readOnlyDeadline);
    }

    async borrowObserver(node, deadline) {
        const key = this.connectionKey(node);
        const binding = observerBinding(node);
        const client = await this.getConnection(node, undefined, deadline);
        const entry = this.connections.get(key);
        const socket = client._sock;
        const verify = () => {
            if (this.draining || !this.config.enabled || performance.now() >= deadline
                || !entry || entry.client !== client || entry.binding !== binding || this.connections.get(key) !== entry
                || observerBinding(node) !== binding || !socket || client._sock !== socket
                || !socket.writable || socket.destroyed || socket.readableEnded || socket.writableEnded) {
                throw new Error('Pooled SSH observation unavailable');
            }
        };
        verify();
        return { client, verify };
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
    createConnection(node, retryCount = 0, options, readOnlyDeadline) {
        const pin = hostKeyOptions(node, options);
        const nodeId = this.connectionKey(node, pin);
        const nodeName = node.name || nodeId;
        const binding = observerBinding(node);
        const connectTimeout = readOnlyDeadline === undefined ? this.config.connectTimeout
            : Math.min(this.config.connectTimeout, Math.floor(readOnlyDeadline - performance.now()));
        if (readOnlyDeadline !== undefined && connectTimeout < 1) throw new Error('Pooled SSH observation timed out');
        
        let resolveOuter;
        let rejectOuter;
        const outerPromise = new Promise((resolve, reject) => {
            resolveOuter = resolve;
            rejectOuter = reject;
        });
        
        const client = new Client();
        
        // Connection timeout (covers cases where ssh2 emits no error event)
        const timeout = setTimeout(() => {
            try {
                if (readOnlyDeadline === undefined) client.end();
                else client.destroy();
            } catch (e) {}
            rejectOuter(new Error(`Connection timeout (${connectTimeout}ms)`));
        }, connectTimeout);
        
        const sshConfig = {
            host: node.ip,
            port: node.ssh?.port || 22,
            username: node.ssh?.username || 'root',
            readyTimeout: connectTimeout,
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
            pin,
            binding,
            client,
            promise: outerPromise,
            lastUsed: Date.now(),
        });
        
        client
            .on('ready', () => {
                clearTimeout(timeout);
                if (readOnlyDeadline !== undefined && (this.draining || performance.now() >= readOnlyDeadline
                    || this.connections.get(nodeId)?.client !== client)) {
                    client.destroy();
                    rejectOuter(new Error('Pooled SSH observation unavailable'));
                    return;
                }

                // Promote placeholder to full meta only if WE are still
                // the registered attempt for this nodeId.
                const cur = this.connections.get(nodeId);
                if (!cur || cur.client === client) {
                    this.connections.set(nodeId, {
                        client,
                        pin,
                        binding,
                        nodeId,
                        nodeName,
                        host: node.ip,
                        createdAt: Date.now(),
                        lastUsed: Date.now(),
                        useCount: 1,
                    });
                }
                
                logger.info(`[SSHPool] ✓ Connected: ${nodeName} (${node.ip}) [pool: ${this.connections.size}]`);
                resolveOuter(client);
            })
            .on('error', async (err) => {
                clearTimeout(timeout);
                
                // Identity-aware delete: never touch another attempt's entry.
                const cur = this.connections.get(nodeId);
                if (cur && cur.client === client) {
                    this.connections.delete(nodeId);
                }
                
                if (readOnlyDeadline !== undefined) {
                    rejectOuter(err);
                } else if (retryCount < this.config.maxRetries) {
                    const delay = Math.pow(2, retryCount) * 500;
                    logger.warn(`[SSHPool] ${nodeName}: retry ${retryCount + 1}/${this.config.maxRetries} in ${delay}ms`);
                    
                    await new Promise(r => setTimeout(r, delay));
                    
                    try {
                        const newClient = await this.createConnection(node, retryCount + 1, pin);
                        resolveOuter(newClient);
                    } catch (retryErr) {
                        rejectOuter(retryErr);
                    }
                } else {
                    logger.error(`[SSHPool] ✗ Failed: ${nodeName} - ${err.message}`);
                    rejectOuter(err);
                }
            })
            .on('close', () => {
                // Late 'close' from a terminated connection must not
                // clobber a newly-registered attempt for the same nodeId.
                const cur = this.connections.get(nodeId);
                if (cur && cur.client === client) {
                    this.removeConnection(nodeId, 'closed');
                }
            })
            .on('end', () => {
                const cur = this.connections.get(nodeId);
                if (cur && cur.client === client) {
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
    removeConnection(nodeId, reason = 'unknown') {
        const conn = this.connections.get(nodeId);
        if (conn) {
            try {
                conn.client.end();
            } catch (e) {}
            this.connections.delete(nodeId);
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
            client = await this.getConnection(node, pin);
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
                        this.removeConnection(nodeId, 'exec error');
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
        const client = await this.getConnection(node, pin);
        const nodeId = this.connectionKey(node, pin);
        
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    this.removeConnection(nodeId, 'sftp error');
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
        const client = await this.getConnection(node, pin);
        const nodeId = this.connectionKey(node, pin);
        
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    this.removeConnection(nodeId, 'sftp error');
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
        
        for (const [nodeId, conn] of this.connections) {
            try {
                conn.client.end();
            } catch (e) {}
        }
        
        this.connections.clear();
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

