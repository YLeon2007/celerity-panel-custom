'use strict';

const { makeLocks } = require('./rebuildLocks');
const { isRebuildEnabled } = require('./rebuildMode');

const serializeLinkHealth = () => isRebuildEnabled() && process.env.C3_REBUILD_REMOVE_UNREACHABLE === '1';
const failure = code => Object.assign(new Error(code), { code });
const unconfirmed = 'REBUILD_HEALTH_PUBLICATION_UNCONFIRMED';
const publicationFailed = error => [unconfirmed, 'REBUILD_LOCK_LOST', 'REBUILD_LOCK_RELEASE_UNCONFIRMED'].includes(error?.code);

let publicationTail = Promise.resolve();
let activeApply;
const paused = new Map();
const postApplyGraceMs = 75_000;
const activeDisplayLeaseMs = 45_000; // Bounded if the map stops polling.

// Only entered from the ordinary Apply's existing lock callback. Preview,
// unrelated owners and a retained lock with no running Apply are not Apply.
async function duringHealthApply(work) {
    if (!serializeLinkHealth()) return work();
    const apply = { start: Date.now() };
    activeApply = apply;
    try { return await work(); }
    finally {
        apply.ended = Date.now();
        if (activeApply === apply) activeApply = undefined;
    }
}

const freshAtStart = (sample, apply) => sample.at <= apply.start && apply.start < sample.expires;

function pausedLinkHealth(sample, now = Date.now()) {
    if (!sample || !serializeLinkHealth() || sample.at > now) return undefined;
    const entry = paused.get(sample.id);
    let until = entry?.key === sample.key && entry.apply.ended !== undefined ? entry.apply.ended + postApplyGraceMs : 0;
    if (activeApply && activeApply.start <= now && freshAtStart(sample, activeApply)) {
        // Fresh before this Apply; once expired, require a real blocked
        // publish for this sample, not just a coincidental busy indicator.
        const blocked = entry?.key === sample.key && entry.apply === activeApply;
        until = Math.max(until, Math.min(now + activeDisplayLeaseMs, blocked ? Infinity : sample.expires));
    }
    if (until > now) return { status: sample.status, checkedAt: sample.at,
        latencyMs: (sample.latencyAt ?? -Infinity) <= now && now <= (sample.latencyExpiresAt ?? Infinity) ? sample.latencyMs : null, until };
}

// Serialize only final DB publications, not probes. The local queue keeps
// parallel cron samples from repeatedly starving one another on the singleton.
// Never wait for another Rebuild owner or re-enter it (including held callers).
function publishLinkHealth(write, sample) {
    const work = publicationTail.then(async () => {
        let entered = false;
        const apply = activeApply;
        try {
            return await makeLocks().runLinkHealth(async (verify, retain) => {
                entered = true;
                // Return the pre-write refusal through run so a lost release
                // acknowledgement is not hidden by a callback exception.
                try { await verify(); } catch { return { lost: true }; }
                try { return { value: await write() }; }
                catch (error) {
                    // The command may have landed (or still be in flight).
                    // Keep the marked health owner; never replay this sample.
                    retain();
                    try { const { code, name } = error ?? {}; require('../utils/logger').warn(`[Rebuild] Link health write failed: code=${Number.isSafeInteger(code) || [unconfirmed, 'ECONNRESET', 'ETIMEDOUT', 'EPIPE'].includes(code) ? code : name === 'CastError' ? 'CAST_ERROR' : 'UNKNOWN'}`); } catch { /* Diagnostics must not change the rejection. */ }
                    throw failure(unconfirmed);
                }
            });
        } catch (error) {
            if (!entered && error?.code === 'REBUILD_BUSY') {
                if (sample && apply && apply === activeApply && freshAtStart(sample, apply)) {
                    paused.delete(sample.id);
                    paused.set(sample.id, { key: sample.key, apply });
                    if (paused.size > 4096) paused.delete(paused.keys().next().value);
                }
                return null;
            }
            if (publicationFailed(error)) throw error;
            throw failure(unconfirmed);
        }
    });
    publicationTail = work.catch(() => {});
    return work.then(result => {
        if (result?.lost) throw failure('REBUILD_LOCK_LOST');
        if (sample && result?.value?.matchedCount === 1 && paused.get(sample.id)?.key === sample.key) paused.delete(sample.id);
        return result?.value ?? null;
    });
}

function checkedHealthWrite(result) {
    if (result?.acknowledged !== true) throw failure(unconfirmed);
    return result;
}

module.exports = { serializeLinkHealth, publishLinkHealth, publicationFailed, checkedHealthWrite, duringHealthApply, pausedLinkHealth };
