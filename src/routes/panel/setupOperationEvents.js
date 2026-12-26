'use strict';

const { createHash } = require('node:crypto');
const { setupReadSession } = require('../../services/panelOperationObserver');
const { acquireResponseLease, binding, getStoredSession } = require('../../services/panelAdminSessions');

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

// The scoped read remains authoritative. A source can also wake the stream
// and retain one running snapshot per connection between durable reads.
function setupOperationEvents(read, { pollMs = 750, heartbeatMs = 15_000, lifetimeMs = 60_000, subscribe } = {}) {
    return async (req, res) => {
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
        let lease;
        try { lease = await acquireResponseLease(req, res); }
        catch { return end(503); }
        if (!lease || lease.signal.aborted || res.destroyed) { lease?.close(); return end(404); }
        const liveSession = async () => {
            const stored = binding(await getStoredSession(store, lease.sid));
            // An admitted kept SID is advanced by revocation itself. Redis
            // may still hold its old version while the same-SID save runs.
            return !!stored && stored.id === lease.pin.id && stored.username === lease.pin.username && stored.version <= lease.pin.version;
        };
        const last = req.get('Last-Event-ID');
        let previous = typeof last === 'string' && last.length === 64 && eventId.test(last) ? last : undefined;
        let stopped = false, poll, pending, unsubscribe, lastWrite = performance.now();
        const lifetime = setTimeout(() => stop(503), lifetimeMs).unref();
        const revoked = () => stop(404);
        function cleanup() {
            stopped = true;
            clearTimeout(lifetime);
            clearTimeout(poll);
            pending = undefined;
            unsubscribe?.();
            unsubscribe = undefined;
            res.off('drain', schedule);
            res.off('drain', endTerminal);
            res.off('close', cleanup);
            lease.signal.removeEventListener('abort', revoked);
            lease.close();
        }
        function stop(status) {
            if (stopped) return;
            cleanup();
            if (res.writableNeedDrain) res.destroy();
            else end(status);
        }
        function schedule(now = false) {
            if (!stopped) poll = setTimeout(pollOnce, pending || now ? 0 : pollMs).unref();
        }
        res.once('close', cleanup);
        lease.signal.addEventListener('abort', revoked, { once: true });
        if (req.method !== 'HEAD') unsubscribe = subscribe?.(req, snapshot => {
            if (stopped || snapshot?.status !== 'running') return;
            pending = snapshot;
            if (poll) {
                clearTimeout(poll);
                schedule();
            }
        });
        function writeSnapshot(snapshot) {
            const json = JSON.stringify(snapshot);
            if (Buffer.byteLength(json) > maxSnapshotBytes) { stop(503); return false; }
            const id = createHash('sha256').update(json).digest('hex');
            if (id === previous) return true;
            previous = id;
            lastWrite = performance.now();
            if (res.write(`id: ${id}\nevent: setup-progress\ndata: ${json}\n\n`)) return true;
            res.once('drain', snapshot.status === 'running' ? schedule : endTerminal);
            return false;
        }
        async function pollOnce() {
            poll = undefined;
            try {
                const queuedAtRead = pending;
                const snapshot = await read(req);
                if (stopped) return;
                if (!snapshot || !await liveSession()) return stop(404);
                if (stopped) return;
                if (req.method === 'HEAD') return stop(200);
                const json = JSON.stringify(snapshot);
                if (Buffer.byteLength(json) > maxSnapshotBytes) return stop(503);
                if (!res.headersSent) {
                    // no-transform also disables the root compression middleware.
                    res.set({ 'Content-Type': 'text/event-stream; charset=utf-8', 'X-Accel-Buffering': 'no' });
                    res.flushHeaders();
                }
                const queued = pending;
                pending = undefined;
                if (queued && !writeSnapshot(queued)) return;
                const before = previous;
                // The read supersedes updates already queued when it started.
                // If a source update arrived during the read, refresh once
                // more before publishing an ambiguous running projection.
                const raced = !!queued && queued !== queuedAtRead && snapshot.status === 'running';
                if (!raced && !writeSnapshot(snapshot)) return;
                if (previous === before && !queued && performance.now() - lastWrite >= heartbeatMs) {
                    lastWrite = performance.now();
                    if (!res.write(': heartbeat\n\n')) {
                        res.once('drain', snapshot.status === 'running' ? schedule : endTerminal);
                        return;
                    }
                }
                if (snapshot.status !== 'running') return stop(200);
                schedule(raced);
            } catch {
                stop(503);
            }
        }
        function endTerminal() { stop(200); }
        void pollOnce();
    };
}

module.exports = { setupOperationEvents, setupOperationJournal };
