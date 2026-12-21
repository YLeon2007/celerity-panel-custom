'use strict';

const { createHash } = require('node:crypto');
const { setupReadSession } = require('../../services/panelOperationObserver');

const eventId = /^[a-f0-9]{64}(?![\s\S])/;
const maxSnapshotBytes = 2 * 1024 * 1024;

function setupOperationJournal(read) {
    return async (req, res) => {
        res.set('Cache-Control', 'private, no-store');
        res.set('Referrer-Policy', 'no-referrer');
        res.removeHeader('Access-Control-Allow-Origin');
        res.removeHeader('Access-Control-Allow-Credentials');
        let unavailable = false;
        let snapshot;
        try { if (setupReadSession(req)) snapshot = await read(req); }
        catch { unavailable = true; }
        finally { delete req.session; }
        if (unavailable) return res.status(503).end();
        return snapshot ? res.json(snapshot) : res.status(404).end();
    };
}

// Poll only the existing read model; no subscribers, history, or install
// authority. No poll is scheduled while a read or a socket drain is pending.
function setupOperationEvents(read, { pollMs = 750, heartbeatMs = 15_000, lifetimeMs = 60_000 } = {}) {
    return (req, res) => {
        res.set('Cache-Control', 'private, no-store, no-transform');
        res.set('Referrer-Policy', 'no-referrer');
        res.removeHeader('Access-Control-Allow-Origin');
        res.removeHeader('Access-Control-Allow-Credentials');
        const store = req.sessionStore;
        const end = status => {
            // This exact read must not save or prolong the session it observes.
            delete req.session;
            if (!res.headersSent) res.status(status);
            res.end();
        };
        if (!setupReadSession(req) || typeof store?.get !== 'function') return end(404);
        const sessionId = req.sessionID, actor = req.session.adminUsername;
        const liveSession = () => new Promise(resolve => store.get(sessionId, (error, session) => {
            resolve(!error && session?.authenticated === true && session.adminUsername === actor);
        }));
        const last = req.get('Last-Event-ID');
        let previous = typeof last === 'string' && last.length === 64 && eventId.test(last) ? last : undefined;
        let stopped = false, poll, lastWrite = performance.now();
        const lifetime = setTimeout(() => stop(503), lifetimeMs).unref();
        function cleanup() {
            stopped = true;
            clearTimeout(lifetime);
            clearTimeout(poll);
            res.off('drain', schedule);
            res.off('drain', endTerminal);
        }
        function stop(status) {
            if (stopped) return;
            cleanup();
            if (res.writableNeedDrain) res.destroy();
            else end(status);
        }
        function schedule() {
            if (!stopped) poll = setTimeout(pollOnce, pollMs).unref();
        }
        res.once('close', cleanup);
        async function pollOnce() {
            try {
                const snapshot = await read(req);
                if (stopped) return;
                if (!snapshot || !await liveSession()) return stop(404);
                if (stopped) return;
                if (req.method === 'HEAD') return stop(200);
                const json = JSON.stringify(snapshot);
                if (Buffer.byteLength(json) > maxSnapshotBytes) return stop(503);
                const id = createHash('sha256').update(json).digest('hex');
                if (!res.headersSent) {
                    // no-transform also disables the root compression middleware.
                    res.set({ 'Content-Type': 'text/event-stream; charset=utf-8', 'X-Accel-Buffering': 'no' });
                    res.flushHeaders();
                }
                let frame;
                if (id !== previous) {
                    previous = id;
                    frame = `id: ${id}\nevent: setup-progress\ndata: ${json}\n\n`;
                } else if (performance.now() - lastWrite >= heartbeatMs) {
                    frame = ': heartbeat\n\n';
                }
                if (frame) {
                    lastWrite = performance.now();
                    if (!res.write(frame)) {
                        res.once('drain', snapshot.status === 'running' ? schedule : endTerminal);
                        return;
                    }
                }
                if (snapshot.status !== 'running') return stop(200);
                schedule();
            } catch {
                stop(503);
            }
        }
        function endTerminal() { stop(200); }
        void pollOnce();
    };
}

module.exports = { setupOperationEvents, setupOperationJournal };
