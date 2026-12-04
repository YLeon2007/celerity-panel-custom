'use strict';

const { makeLocks } = require('./rebuildLocks');
const { isRebuildEnabled } = require('./rebuildMode');

const serializeLinkHealth = () => isRebuildEnabled() && process.env.C3_REBUILD_REMOVE_UNREACHABLE === '1';
const failure = code => Object.assign(new Error(code), { code });
const unconfirmed = 'REBUILD_HEALTH_PUBLICATION_UNCONFIRMED';
const publicationFailed = error => [unconfirmed, 'REBUILD_LOCK_LOST', 'REBUILD_LOCK_RELEASE_UNCONFIRMED'].includes(error?.code);

let publicationTail = Promise.resolve();

// Serialize only final DB publications, not probes. The local queue keeps
// parallel cron samples from repeatedly starving one another on the singleton.
// Never wait for another Rebuild owner or re-enter it (including held callers).
function publishLinkHealth(write) {
    const work = publicationTail.then(async () => {
        let entered = false;
        try {
            return await makeLocks().run(async (verify, retain) => {
                entered = true;
                // Return the pre-write refusal through run so a lost release
                // acknowledgement is not hidden by a callback exception.
                try { await verify(); } catch { return { lost: true }; }
                try { return { value: await write() }; }
                catch {
                    // The command may have landed (or still be in flight).
                    // Keep the ordinary stale-eligible owner; never replay.
                    retain();
                    throw failure(unconfirmed);
                }
            });
        } catch (error) {
            if (!entered && error?.code === 'REBUILD_BUSY') return null;
            if (publicationFailed(error)) throw error;
            throw failure(unconfirmed);
        }
    });
    publicationTail = work.catch(() => {});
    return work.then(result => {
        if (result?.lost) throw failure('REBUILD_LOCK_LOST');
        return result?.value ?? null;
    });
}

function checkedHealthWrite(result) {
    if (result?.acknowledged !== true) throw failure(unconfirmed);
    return result;
}

module.exports = { serializeLinkHealth, publishLinkHealth, publicationFailed, checkedHealthWrite };
