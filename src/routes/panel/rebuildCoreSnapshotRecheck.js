'use strict';

const { requirePanelCsrf } = require('./csrf');
const { setupReadSession } = require('../../services/panelOperationObserver');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { hex, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_UNKNOWN,
    CORE_SNAPSHOT_UNREACHABLE, coreMismatchName, validMismatchName } = require('../../services/rebuildCoreSnapshotStatus');

const PATH = /^\/nodes\/([a-f0-9]{24})\/recheck-core-snapshot(?![\s\S])/;
const allowed = new Set([CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_UNKNOWN,
    CORE_SNAPSHOT_UNREACHABLE, 'REBUILD_BUSY']);
const resultKey = 'coreSnapshotRecheckResult';

function takeCoreSnapshotRecheckResult(req, nodeId) {
    if (!setupReadSession(req) || !hex(nodeId, 24)) return;
    const result = req.session[resultKey];
    if (result?.nodeId !== nodeId || (result.status !== 'reattested' && !allowed.has(result.status))) return;
    delete req.session[resultKey];
    const { status, mismatchName } = result;
    return { status, ...(status === CORE_SNAPSHOT_MISMATCH && validMismatchName(mismatchName) && { mismatchName }) };
}

function mountCoreSnapshotRecheck(router, {
    enabled = isRebuildEnabled,
    recheck = input => require('../../services/rebuildCoreReattestation').recheckCoreSnapshot(input),
} = {}) {
    router.post(PATH, (req, res, next) => {
        res.set('Cache-Control', 'no-store');
        if (!enabled()) return res.sendStatus(404);
        if (!setupReadSession(req)) return res.sendStatus(403);
        next();
    }, requirePanelCsrf, async (req, res) => {
        if (req.url.includes('?') || !req.is('application/x-www-form-urlencoded') ||
            Object.keys(req.body ?? {}).length !== 1 || typeof req.body?._csrf !== 'string') return res.sendStatus(400);
        const nodeId = req.params[0];
        let status, mismatchName;
        try { status = (await recheck({ nodeId })).status === 'reattested' ? 'reattested' : CORE_SNAPSHOT_UNKNOWN; }
        catch (error) {
            status = allowed.has(error?.code) ? error.code : CORE_SNAPSHOT_UNKNOWN;
            if (status === CORE_SNAPSHOT_MISMATCH) mismatchName = coreMismatchName(error);
        }
        req.session[resultKey] = { nodeId, status, ...(mismatchName && { mismatchName }) };
        return res.redirect(303, `/panel/nodes/${nodeId}`);
    });
}

module.exports = { mountCoreSnapshotRecheck, takeCoreSnapshotRecheckResult };
