/**
 * Broadcast Terminal Service
 * Executes commands on multiple nodes in parallel via SSH exec.
 */

const { Client } = require('ssh2');
const logger = require('../utils/logger');
const cryptoService = require('./cryptoService');

const DEFAULT_TIMEOUT_MS = 60000;
const MAX_COMMAND_LENGTH = 4096;

class BroadcastSession {
    /**
     * @param {import('ws').WebSocket} ws
     */
    constructor(ws, { signal } = {}) {
        this.ws = ws;
        this.signal = signal;
        this.onRevoke = () => this.destroy();
        signal?.addEventListener('abort', this.onRevoke, { once: true });
        this.active = new Map();
        this.running = null;
        this.closed = false;
    }

    /**
     * Send JSON message to the client WebSocket.
     */
    _send(payload) {
        if (this._live()) {
            this.ws.send(JSON.stringify(payload));
        }
    }

    _live() {
        return !this.closed && !this.signal?.aborted && this.ws.readyState === 1;
    }

    /**
     * Build ssh2 connection config from a node document.
     */
    _buildConfig(node) {
        const config = {
            host: node.ip,
            port: node.ssh?.port || 22,
            username: node.ssh?.username || 'root',
            readyTimeout: 15000,
        };
        if (node.ssh?.privateKey) {
            config.privateKey = cryptoService.decryptPrivateKey(node.ssh.privateKey);
        } else if (node.ssh?.password) {
            config.password = cryptoService.decryptSafe(node.ssh.password);
        } else {
            throw new Error('SSH credentials not configured');
        }
        return config;
    }

    /**
     * Execute a command on a single node, streaming output back to the client.
     */
    _execOnNode(node, command, timeoutMs) {
        return new Promise((resolve) => {
            const nodeId = node._id.toString();
            const startedAt = Date.now();
            const conn = new Client();
            let settled = false, stream, timer;
            const live = () => !settled && this._live();
            const onData = data => { if (live()) this._send({ type: 'output', nodeId, data: data.toString('utf8'), stream: 'stdout' }); };
            const onErrorData = data => { if (live()) this._send({ type: 'output', nodeId, data: data.toString('utf8'), stream: 'stderr' }); };
            const onClose = code => {
                if (live()) this._send({ type: 'exit', nodeId, code: code ?? 0, durationMs: Date.now() - startedAt });
                finish(code === 0);
            };

            const finish = (success) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                if (this.active.get(nodeId) === cancel) this.active.delete(nodeId);
                if (stream) {
                    stream.off('data', onData);
                    stream.stderr.off('data', onErrorData);
                    stream.off('close', onClose);
                    try { stream.close(); } catch (_) {}
                }
                try {
                    if (this.signal?.aborted) conn.destroy();
                    else conn.end();
                } catch (_) {}
                resolve({ nodeId, success });
            };
            const cancel = () => finish(false);
            this.active.set(nodeId, cancel); // Include connections opening or awaiting exec callbacks.
            if (!live()) return cancel();

            this._send({ type: 'node-status', nodeId, name: node.name, ip: node.ip, status: 'connecting' });

            let config;
            try {
                config = this._buildConfig(node);
            } catch (err) {
                this._send({ type: 'node-status', nodeId, name: node.name, ip: node.ip, status: 'error', error: err.message });
                return finish(false);
            }

            conn.once('ready', () => {
                if (!live()) return cancel();
                this._send({ type: 'node-status', nodeId, name: node.name, ip: node.ip, status: 'connected' });

                try {
                    conn.exec(command, (err, opened) => {
                        if (!live()) {
                            try { opened?.close(); } catch (_) {}
                            return cancel();
                        }
                        if (err) return onError(err);
                        stream = opened;
                        timer = setTimeout(() => {
                            if (live()) this._send({ type: 'exit', nodeId, code: -1, durationMs: Date.now() - startedAt, timedOut: true });
                            finish(false);
                        }, timeoutMs);
                        stream.on('data', onData);
                        stream.stderr.on('data', onErrorData);
                        stream.once('close', onClose);
                    });
                } catch (error) { onError(error); }
            });

            const onError = (err) => {
                if (live()) {
                    logger.warn(`[Broadcast] SSH error on ${node.name}: ${err.message}`);
                    this._send({ type: 'node-status', nodeId, name: node.name, ip: node.ip, status: 'error', error: err.message });
                }
                finish(false);
            };
            conn.on('error', onError);
            conn.once('close', cancel);
            try { conn.connect(config); } catch (error) { onError(error); }
        });
    }

    /**
     * Execute a command on the provided list of nodes in parallel.
     * @param {object[]} nodes - Array of node documents (already filtered for SSH creds)
     * @param {string} command
     * @param {number} [timeoutMs]
     */
    async exec(nodes, command, timeoutMs = DEFAULT_TIMEOUT_MS) {
        if (!this._live()) return;
        if (this.running) {
            this._send({ type: 'error', message: 'Another command is already running' });
            return;
        }

        if (!command || command.length > MAX_COMMAND_LENGTH) {
            this._send({ type: 'error', message: 'Invalid command' });
            return;
        }

        const run = Symbol();
        this.running = run;
        logger.info(`[Broadcast] exec on ${nodes.length} nodes: ${command.substring(0, 100)}`);

        const results = await Promise.allSettled(
            nodes.map((node) => this._execOnNode(node, command, timeoutMs))
        );

        const summary = results.reduce(
            (acc, r) => {
                const val = r.status === 'fulfilled' ? r.value : { success: false };
                val.success ? acc.success++ : acc.failed++;
                acc.total++;
                return acc;
            },
            { total: 0, success: 0, failed: 0 }
        );

        if (this.running === run) {
            this._send({ type: 'done', summary });
            this.running = null;
        }
    }

    /**
     * Cancel all running streams (sends SIGINT / closes streams).
     */
    cancel() {
        this.running = null;
        for (const close of this.active.values()) close();
        logger.info('[Broadcast] Cancelled');
    }

    /**
     * Tear down all connections on WebSocket close.
     */
    destroy() {
        if (this.closed) return;
        this.closed = true;
        this.signal?.removeEventListener('abort', this.onRevoke);
        this.cancel();
    }
}

module.exports = BroadcastSession;
