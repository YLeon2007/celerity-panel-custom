'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { performance } = require('node:perf_hooks');

// Advisory only. Never consulted by a writer for permission, retry or locking.
// The stock singleton covers durable ownership; this covers a live process
// before the first insert and between the last DB ACK and handler settlement.
const localReceiptTtl = 15 * 60_000;
const isId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
const resourceId = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/i.test(id);
const journals = new WeakSet();
const ownsJournal = observer => journals.has(observer);
const markJournal = observer => { try { journals.add(observer); } catch { /* Advisory only. */ } };

function createInFlight(now = () => performance.now()) {
    let generation = 0n, failedUntil = 0, overflowUntil = 0;
    const live = new Set(), retained = new Set();
    const context = new AsyncLocalStorage();
    const fault = () => {
        try { failedUntil = Math.max(failedUntil, now() + localReceiptTtl); }
        catch { failedUntil = Math.max(failedUntil, performance.now() + localReceiptTtl); }
        generation++;
    };
    const prune = at => {
        for (const row of retained) if (row.expires <= at) retained.delete(row);
    };

    function begin(kind, { requireWriterStart = false } = {}) {
        try {
            const row = { kind };
            live.add(row);
            generation++;
            const flight = {
                writerStarted() {
                    if (live.has(row)) row.writerStarted = true;
                },
                selectLink(id) {
                    if (live.has(row) && resourceId(id)) row.link = id.toLowerCase();
                },
                scopeNodes(ids) {
                    try {
                        if (!live.has(row) || row.unproved) return;
                        if (!Array.isArray(ids) || !ids.length || ids.length > 512 || !ids.every(resourceId)) {
                            row.unproved = true;
                        } else {
                            row.nodes ??= new Set();
                            for (const id of ids) row.nodes.add(id.toLowerCase());
                            row.unproved = row.nodes.size > 512;
                        }
                        if (row.unproved) row.nodes = undefined;
                    } catch { row.unproved = true; row.nodes = undefined; }
                },
                identify(req, id, status, binding, observer) {
                    try {
                        if (live.has(row) && isId(id) && ['apply', 'journal'].includes(status) && !req.apiKey &&
                            req.session?.authenticated === true && typeof req.sessionID === 'string' && req.sessionID &&
                            typeof req.session.adminUsername === 'string' && req.session.adminUsername) {
                            Object.assign(row, { id, status, binding, observer, sessionId: req.sessionID, actor: req.session.adminUsername });
                        }
                    } catch { /* A bad observer cannot prevent the original request. */ }
                },
                finish(unknown = false) {
                    try {
                        if (!live.delete(row)) return;
                        generation++;
                        // Writer entry is necessary, not proof of an effect.
                        if (!unknown || (requireWriterStart && !row.writerStarted)) return;
                        const at = now();
                        prune(at);
                        row.expires = at + localReceiptTtl;
                        // An overflow never silently evicts an unsettled operation.
                        if (retained.size < 512) retained.add(row);
                        else overflowUntil = Math.max(overflowUntil, row.expires);
                    } catch { fault(); }
                },
            };
            return flight;
        } catch { fault(); }
    }

    function confirmed(kind, id, req, { journal = false } = {}) {
        try {
            if (req.apiKey || req.session?.authenticated !== true) return;
            for (const row of retained) if (row.kind === kind && row.id === id && (!journal ||
                row.status === 'journal' && ownsJournal(row.observer)) &&
                row.sessionId === req.sessionID && row.actor === req.session.adminUsername) {
                retained.delete(row);
            }
        } catch { fault(); }
    }

    // Freeze membership at the sample, but defer matching unknowns until the
    // reader has assembled the requested component. Nothing here is public.
    function capture() {
        const at = now();
        prune(at);
        const sampled = generation, failed = failedUntil > at, overflow = overflowUntil > at;
        const running = live.size > 0, rows = [...(running ? live : retained)];
        return (owner, matches = () => true) => {
            const relevant = running ? rows : rows.filter(row => matches(row.unproved ? {} : { nodes: row.nodes, link: row.link }));
            const code = failed ? 'inventory-incomplete' : running ? 'operation-running'
                : relevant.length || overflow ? 'operation-unknown' : undefined;
            let own;
            if (code && !failed && owner?.sessionId && owner.actor) {
                for (const row of relevant) if (row.id && row.sessionId === owner.sessionId && row.actor === owner.actor) {
                    own = { id: row.id, kind: row.kind, status: row.status, binding: row.binding, observer: row.observer };
                    break;
                }
            }
            return { generation: sampled, code, own };
        };
    }
    return { begin, confirmed, capture, snapshot: (owner, matches) => capture()(owner, matches),
        observing: (flight, work) => flight ? context.run(flight, work) : work(),
        noteWriterStarted: () => context.getStore()?.writerStarted(),
        noteNodes: ids => context.getStore()?.scopeNodes(ids) };
}

module.exports = { ...createInFlight(), createInFlight, localReceiptTtl, ownsJournal, markJournal };
