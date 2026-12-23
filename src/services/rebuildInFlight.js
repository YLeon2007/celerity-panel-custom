'use strict';

// Advisory only. Never consulted by a writer for permission, retry or locking.
// The stock singleton covers durable ownership; this covers a live process
// before the first insert and between the last DB ACK and handler settlement.
const localReceiptTtl = 15 * 60_000;
const isId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);
const journals = new WeakSet();
const ownsJournal = observer => journals.has(observer);
const markJournal = observer => { try { journals.add(observer); } catch { /* Advisory only. */ } };

function createInFlight(now = Date.now) {
    let generation = 0n, failed = false, overflowUntil = 0;
    const live = new Set(), retained = new Set();
    const prune = at => {
        for (const row of retained) if (row.expires <= at) { retained.delete(row); generation++; }
    };

    function begin(kind) {
        try {
            const row = { kind };
            live.add(row);
            generation++;
            return {
                identify(req, id, status, binding, observer) {
                    try {
                        if (live.has(row) && isId(id) && ['apply', 'journal'].includes(status) && !req.apiKey &&
                            req.session?.authenticated === true && typeof req.sessionID === 'string' && req.sessionID &&
                            typeof req.session.adminUsername === 'string' && req.session.adminUsername) {
                            Object.assign(row, { id, status, binding, observer, sessionId: req.sessionID, actor: req.session.adminUsername });
                        }
                    } catch { /* A bad observer cannot prevent the original request. */ }
                },
                finish(unknown = false, ttl = localReceiptTtl) {
                    try {
                        if (!live.delete(row)) return;
                        generation++;
                        if (!unknown) return;
                        const at = now();
                        prune(at);
                        row.expires = at + ttl;
                        // An overflow never silently evicts an unsettled operation.
                        if (retained.size < 512) retained.add(row);
                        else overflowUntil = Math.max(overflowUntil, row.expires);
                    } catch { failed = true; }
                },
            };
        } catch { failed = true; }
    }

    function confirmed(kind, id, req, { journal = false } = {}) {
        try {
            if (req.apiKey || req.session?.authenticated !== true) return;
            for (const row of retained) if (row.kind === kind && row.id === id && (!journal ||
                row.status === 'journal' && ownsJournal(row.observer)) &&
                row.sessionId === req.sessionID && row.actor === req.session.adminUsername) {
                retained.delete(row);
                generation++;
            }
        } catch { failed = true; }
    }

    function snapshot(owner) {
        const at = now();
        prune(at);
        const rows = live.size ? live : retained;
        const code = failed ? 'inventory-incomplete' : live.size ? 'operation-running'
            : retained.size || overflowUntil > at ? 'operation-unknown' : undefined;
        let own;
        if (code && !failed && owner?.sessionId && owner.actor) {
            for (const row of rows) if (row.id && row.sessionId === owner.sessionId && row.actor === owner.actor) {
                own = { id: row.id, kind: row.kind, status: row.status, binding: row.binding, observer: row.observer };
                break;
            }
        }
        return { generation, code, own };
    }
    return { begin, confirmed, snapshot };
}

module.exports = { ...createInFlight(), createInFlight, localReceiptTtl, ownsJournal, markJournal };
