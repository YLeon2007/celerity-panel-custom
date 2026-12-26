/** WebSocket SSH Terminal Service */

const { Client } = require('ssh2');
const logger = require('../utils/logger');
const cryptoService = require('./cryptoService');

class SSHTerminalManager {
    constructor() {
        this.sessions = new Map();
    }

    async createSession(sessionId, node, ws, { signal } = {}) {
        if (signal?.aborted || ws.readyState !== 1) throw new Error('Terminal closed');
        const config = {
            host: node.ip,
            port: node.ssh?.port || 22,
            username: node.ssh?.username || 'root',
            readyTimeout: 30000,
        };
        if (node.ssh?.privateKey) config.privateKey = cryptoService.decryptPrivateKey(node.ssh.privateKey);
        else if (node.ssh?.password) config.password = cryptoService.decryptSafe(node.ssh.password);
        else throw new Error('SSH credentials not configured');

        return new Promise((resolve, reject) => {
            const conn = new Client();
            const entry = { conn, stream: null, node, close, live };
            let closed = false;
            const send = payload => { if (live()) ws.send(JSON.stringify(payload)); };
            const output = data => send({ type: 'output', data: data.toString('utf8') });
            const streamClosed = () => {
                send({ type: 'closed', reason: 'Stream closed' });
                close();
            };
            function live() { return !closed && !signal?.aborted && ws.readyState === 1; }
            const manager = this;
            function close(error) {
                if (closed) return;
                closed = true;
                if (manager.sessions.get(sessionId) === entry) manager.sessions.delete(sessionId);
                signal?.removeEventListener('abort', aborted);
                if (entry.stream) {
                    entry.stream.off('data', output);
                    entry.stream.stderr.off('data', output);
                    entry.stream.off('close', streamClosed);
                    try { entry.stream.close(); } catch { /* Connection also closes below. */ }
                }
                try {
                    if (signal?.aborted) conn.destroy();
                    else conn.end();
                } catch { /* Cleanup must still settle. */ }
                reject(error || new Error('Terminal closed'));
            }
            const aborted = () => close();
            this.sessions.set(sessionId, entry);
            signal?.addEventListener('abort', aborted, { once: true });
            conn.once('ready', () => {
                if (!live()) return close();
                logger.info(`[SSH Terminal] Connected to ${node.name} (${node.ip})`);
                try {
                    conn.shell({ term: 'xterm-256color', cols: 120, rows: 30 }, (err, stream) => {
                        if (!live()) {
                            try { stream?.close(); } catch { /* The connection is already closing. */ }
                            return close();
                        }
                        if (err) return close(err);
                        entry.stream = stream;
                        stream.on('data', output);
                        stream.stderr.on('data', output);
                        stream.once('close', streamClosed);
                        resolve({ conn, stream });
                    });
                } catch (error) { close(error); }
            });
            conn.on('error', close);
            conn.once('close', close);
            try { conn.connect(config); } catch (error) { close(error); }
        });
    }

    write(sessionId, data) {
        const session = this.sessions.get(sessionId);
        if (session?.live() && session.stream) session.stream.write(data);
    }

    resize(sessionId, cols, rows) {
        const session = this.sessions.get(sessionId);
        if (session?.live() && session.stream) session.stream.setWindow(rows, cols, 0, 0);
    }

    closeSession(sessionId) {
        this.sessions.get(sessionId)?.close();
    }

    getSession(sessionId) {
        return this.sessions.get(sessionId);
    }
}

module.exports = new SSHTerminalManager();
