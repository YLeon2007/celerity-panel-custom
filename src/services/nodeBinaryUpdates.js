'use strict';

const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { createProgress, projectWork, isSetupNodeId } = require('./rebuildOperationProgress');
const { isVersion, versionOfTag, resolveBinaryRelease } = require('./nodeBinaryUpdatesRelease');

const active = new Set(['queued', 'running']);
const kinds = ['xray', 'agent'];
const maxNodes = 32;
const reasons = new Set([
    'ALREADY_CURRENT', 'REBUILD_BUSY', 'CANARY_NOT_VERIFIED', 'NODE_INELIGIBLE', 'IDENTITY_UNBOUND',
    'UNSUPPORTED_LAYOUT', 'BASELINE_UNVERIFIED', 'RELEASE_UNAVAILABLE', 'ASSET_INVALID', 'STAGE_FAILED',
    'CANDIDATE_REJECTED', 'UPDATE_REVERTED', 'REMOTE_UNCONFIRMED', 'ROLLBACK_UNCONFIRMED',
    'LOCK_UNCONFIRMED', 'PANEL_INTERRUPTED', 'AFTER_FAILURE', 'SNAPSHOT_REVIEW_REQUIRED',
]);
const outcomes = new Set(['skipped', 'succeeded', 'failed', 'rolled-back', 'unknown']);
const fail = code => Object.assign(new Error(code), { code });
const projectName = value => typeof value === 'string' && value.length <= 120 && /^[\p{L}\p{M}\p{N} ._()#–—-]+(?![\s\S])/u.test(value) ? value : null;
const validOperationId = id => typeof id === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(id);

function parseRequest(body) {
    if (!body || Object.getPrototypeOf(body) !== Object.prototype ||
        Object.keys(body).some(key => !['kind','nodeIds','canaryId','targetVersion'].includes(key)) ||
        !kinds.includes(body.kind) || !Array.isArray(body.nodeIds) || !body.nodeIds.length || body.nodeIds.length > maxNodes ||
        !body.nodeIds.every(isSetupNodeId) || new Set(body.nodeIds).size !== body.nodeIds.length ||
        !isSetupNodeId(body.canaryId) || !body.nodeIds.includes(body.canaryId) ||
        (Object.hasOwn(body, 'targetVersion') && !versionOfTag(body.targetVersion))) throw fail('INVALID_REQUEST');
    return { kind: body.kind, ids: [body.canaryId, ...body.nodeIds.filter(id => id !== body.canaryId)],
        targetVersion: versionOfTag(body.targetVersion) };
}

function project(row, running) {
    if (!row) return null;
    const interrupted = active.has(row.status) && !running;
    return { operationId: row._id, kind: row.kind, status: interrupted ? 'unknown' : row.status,
        progress: row.status === 'succeeded' ? 100 : Math.min(99, row.progress ?? 0),
        rows: row.rows.map(item => ({ nodeId: item.nodeId, nodeName: projectName(item.nodeName),
            currentVersion: isVersion(item.currentVersion) ? item.currentVersion : null,
            targetVersion: isVersion(item.targetVersion) ? item.targetVersion : null,
            status: interrupted && active.has(item.status) ? (item.status === 'running' ? 'unknown' : 'stopped') : item.status,
            reason: interrupted && active.has(item.status) ? 'PANEL_INTERRUPTED' : reasons.has(item.reason) ? item.reason : null })) };
}

function createNodeBinaryUpdates({ store, loadRoster, resolveRelease = resolveBinaryRelease,
    withNode, updateNode, reattest,
    enabled = () => true, now = Date.now }) {
    let busy = false, workerId;
    const latest = async (owner, id) => {
        const row = await store.get(owner, id);
        return project(row?.owner === owner && (!id || row._id === id) ? row : null, row?._id === workerId);
    };
    const finishTail = (op, reason) => {
        for (const row of op.rows) if (row.status === 'queued') Object.assign(row, { status:'stopped', reason });
    };
    async function run(op, request) {
        let measured = 0;
        const progress = createProgress(async snapshot => { measured = projectWork(snapshot).percent ?? measured; }, now, { firstStep:'prepare' });
        progress.plan(['prepare', ...op.rows.map(() => 'verify'), 'finish']);
        let current = op.rows[0];
        const save = () => store.save({ ...op, progress: Math.min(99, measured) });
        const resolve = async () => {
            const release = await resolveRelease(op.kind, request.targetVersion);
            if (!isVersion(release?.version) || (request.targetVersion && release.version !== request.targetVersion)) throw fail('RELEASE_UNAVAILABLE');
            const cached = new Map();
            // All selected hosts share a frozen image per architecture. Do
            // not refetch an asset/checksum between canary and later nodes.
            const once = (key,call) => {
                if (!cached.has(key)) cached.set(key,Promise.resolve().then(call));
                return cached.get(key);
            };
            return { version:release.version, digest:arch => once(arch,() => release.digest(arch)),
                artifact:(arch,sha) => once(`${arch}:${sha}`,() => release.artifact(arch,sha)) };
        };
        try {
            op.status = 'running';
            // Stage a release once. Its immutable asset choices are shared by all nodes.
            let release;
            try { release = await resolve(); }
            catch (error) { throw fail(error?.code === 'ASSET_INVALID' ? 'ASSET_INVALID' : 'RELEASE_UNAVAILABLE'); }
            if (!isVersion(release?.version)) throw fail('RELEASE_UNAVAILABLE');
            for (const row of op.rows) row.targetVersion = release.version;
            for (const [index, row] of op.rows.entries()) {
                current = row;
                progress.advance('verify', row.nodeName, index + 1, op.rows.length);
                row.status = 'running';
                await save(); // durable intent before acquiring the shared writer or reaching SSH
                let stop = false;
                try {
                    const result = await withNode(row.nodeId, op._id, async (node, verify, arm, componentNodeIds, finishSnapshot) => {
                        const outcome = await updateNode({ kind:op.kind, node, release, verify, arm, operationId:op._id });
                        if (op.kind === 'xray' && outcome?.status === 'succeeded' && outcome.previousCore && outcome.currentCore &&
                            outcome.previousCore.digest !== outcome.currentCore.digest) {
                            // Borrow the already-held writer and exact component. The hook must not reacquire it.
                            try {
                                await verify();
                                const snapshot = await (finishSnapshot ?? reattest)?.({ nodeId:row.nodeId, previousCore:outcome.previousCore,
                                    currentCore:outcome.currentCore, operationId:op._id, componentNodeIds, verify });
                                if (!['reattested','succeeded','not-applicable','unchanged','verified'].includes(snapshot?.status)) {
                                    return { ...outcome, reason:'SNAPSHOT_REVIEW_REQUIRED' };
                                }
                            } catch { return { ...outcome, reason:'SNAPSHOT_REVIEW_REQUIRED' }; }
                        }
                        return outcome;
                    },op.kind);
                    if (!outcomes.has(result?.status)) throw fail('REMOTE_UNCONFIRMED');
                    stop = result.stop === true;
                    Object.assign(row, { currentVersion: result.currentVersion ?? null, status:result.status,
                        reason: reasons.has(result.reason) ? result.reason : null });
                } catch (error) {
                    if (error?.code === 'REBUILD_BUSY') Object.assign(row, { status:'skipped', reason:'REBUILD_BUSY' });
                    else Object.assign(row, { status:'unknown', reason:'LOCK_UNCONFIRMED' });
                }
                const canaryUnproved = index === 0 && row.status === 'skipped' && row.reason !== 'ALREADY_CURRENT';
                if (stop || canaryUnproved || !['skipped','succeeded'].includes(row.status)) {
                    finishTail(op, canaryUnproved ? 'CANARY_NOT_VERIFIED' : 'AFTER_FAILURE');
                    op.status = row.status === 'unknown' || stop ? 'unknown' : 'failed';
                    break;
                }
                await save(); // do not start another node on a lost result-write ACK
            }
            if (op.status === 'running') op.status = 'succeeded';
            await progress.finish(op.status === 'failed' ? 'refused' : op.status);
            await save();
        } catch (error) {
            if (['RELEASE_UNAVAILABLE','ASSET_INVALID'].includes(error?.code)) {
                Object.assign(current, { status:'failed', reason:error.code });
                op.status = 'failed';
            } else {
                if (current.status === 'running') Object.assign(current, { status:'unknown', reason:'PANEL_INTERRUPTED' });
                op.status = 'unknown';
            }
            finishTail(op, 'AFTER_FAILURE');
            // Do not retry ambiguous state writes. The durable running record reads as unknown.
            if (op.status === 'failed') await save();
        }
    }
    return {
        current: owner => latest(owner),
        get: (owner, id) => latest(owner, id),
        async start(owner, body, admit) {
            const request = parseRequest(body);
            if (!enabled()) throw fail('UPDATE_UNAVAILABLE');
            if (busy) throw fail('UPDATE_BUSY');
            const nodes = await loadRoster(request.ids);
            const roster = new Map(nodes.map(node => [String(node._id), node]));
            if (request.ids.some(id => !roster.has(id))) throw fail('INVALID_NODES');
            const op = { _id:randomUUID(), owner, kind:request.kind, status:'queued', createdAt:new Date(now()), progress:0,
                rows: request.ids.map(nodeId => ({ nodeId, nodeName: projectName(roster.get(nodeId).name), currentVersion:null,
                    targetVersion:request.targetVersion ?? null, status:'queued', reason:null })) };
            const claim = async finish => {
                if (busy) throw fail('UPDATE_BUSY');
                busy = true;
                try {
                    await store.insert(op);
                    workerId = op._id;
                    const accepted = project(op, true);
                    setImmediate(() => { void run(op,request).catch(() => {}).finally(() => {
                        workerId = undefined;
                        busy = false;
                        finish?.();
                    }); });
                    return accepted;
                } catch (error) { busy = false; throw error; }
            };
            return admit ? (await admit(claim)).claimed : claim();
        },
    };
}

const collectionName = 'c3_node_binary_updates';
function createMongoStore(collection) {
    const read = { readPreference:'primary', readConcern:{ level:'majority' }, timeoutMS:5000 };
    const write = { writeConcern:{ w:'majority' }, timeoutMS:5000 };
    return {
        async insert(row) {
            const ack = await collection().insertOne(row, write);
            if (ack?.acknowledged !== true || ack.insertedId !== row._id) throw fail('UPDATE_UNAVAILABLE');
            if (!isDeepStrictEqual(await collection().findOne({ _id:row._id, owner:row.owner },read),row)) throw fail('UPDATE_UNAVAILABLE');
        },
        async save({ _id, owner, status, rows, progress }) {
            const ack = await collection().updateMany({ _id, owner, status:{ $in:['queued','running'] } }, { $set:{ status, rows, progress } }, write);
            if (ack?.acknowledged !== true || ack.matchedCount !== 1) throw fail('UPDATE_UNAVAILABLE');
            const stored = await collection().findOne({ _id, owner },read);
            if (stored?.status !== status || stored.progress !== progress || !isDeepStrictEqual(stored.rows,rows)) throw fail('UPDATE_UNAVAILABLE');
        },
        get: (owner, id) => collection().findOne({ owner, ...(id && { _id:id }) }, { ...read, sort:{ createdAt:-1, _id:-1 } }),
    };
}

function createDefaultUpdates() {
    const Node = require('../models/hyNodeModel');
    const { validateRebuildMode } = require('./rebuildMode');
    return createNodeBinaryUpdates({ enabled: validateRebuildMode,
        store: createMongoStore(() => Node.db.collection(collectionName)),
        loadRoster: ids => Node.find({ _id:{ $in:ids } }).select('_id name').read('primary').readConcern('majority').maxTimeMS(5000).lean(),
        withNode: require('./nodeBinaryUpdatesLock').withUpdateNode,
        updateNode: require('./nodeBinaryUpdatesRemote').updateRemoteNode,
    });
}
module.exports = { createNodeBinaryUpdates, createDefaultUpdates, createMongoStore, parseRequest, validOperationId };
