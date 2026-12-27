'use strict';
const { isDeepStrictEqual } = require('node:util');
const { makeLocks, withIdleNodes, nodeLockVerifier, applyWriterVerifier } = require('./rebuildLocks');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { retirementScope } = require('./rebuildCoordinator');

const fail = code => Object.assign(new Error(code), { code });
const requestRead = { readPreference:'primary', readConcern:{ level:'majority' }, timeoutMS:5000 };
const limit = 4096;
const validId = id => /^[a-f0-9]{24}(?![\s\S])/.test(id);
const selectors = { ip:1, type:1, cascadeRole:1, role:1, active:1, useCustomConfig:1,
    ssh:1, machineId:1, sshHostKeySha256:1, setupIdentityTrustSource:1, 'xray.agentToken':1, 'xray.agentPort':1, 'xray.agentTls':1 };

function snapshotModule() {
    let file;
    try { file = require.resolve('./rebuildCoreReattestation'); }
    catch (error) { if (error.code === 'MODULE_NOT_FOUND') return null; throw error; }
    return require(file);
}

function createUpdateNodeLock({ Node, Link, locks, enabled, checkAccounts, loadSnapshot = snapshotModule }) {
    const readComponent = async id => {
        const rows = await Link.collection.find({}, { ...requestRead, projection:{ portalNode:1, bridgeNode:1, source:1, target:1,
            active:1, rebuildDelete:1, lifecycle:1, rebuildApplied:1, tunnelUuid:1, 'rebuildAppliedRelayReserve.nodeId':1 } })
            .limit(limit + 1).toArray();
        if (rows.length > limit) throw fail('UNSUPPORTED_LAYOUT');
        const expanded = rows.flatMap(row => {
            const reserve = row.rebuildAppliedRelayReserve?.nodeId;
            return reserve ? [row, { portalNode:row.portalNode, bridgeNode:reserve, active:true }] : [row];
        });
        const { nodes } = retirementScope(expanded,id);
        if (nodes.some(node => !validId(node)) || nodes.length > 128) throw fail('UNSUPPORTED_LAYOUT');
        return nodes;
    };
    return async function withUpdateNode(id, operationId, work, kind) {
        if (!enabled() || Link.db !== Node.db) throw fail('REBUILD_LOCK_LOST');
        let result, retainedSnapshot = false;
        try {
            return await locks().run(async (_verify, retain, pin) => {
                const owner = applyWriterVerifier(Node.db);
                const _id = new Node.base.Types.ObjectId(id);
                const card = () => Node.collection.findOne({ _id }, { ...requestRead, projection:selectors });
                await owner();
                const initial = await card();
                if (!initial || initial.active !== true || initial.type !== 'xray' || initial.useCustomConfig === true)
                    return { status:'skipped', reason:'NODE_INELIGIBLE' };
                const identity = mainCardIdentity(initial);
                if (!identity.machineId || !identity.sshHostKeySha256 || !(initial.ssh?.privateKey || initial.ssh?.password))
                    return { status:'skipped', reason:'IDENTITY_UNBOUND' };
                const alias = () => Node.collection.findOne({ _id:{ $ne:_id }, type:{ $ne:'virtual' }, $or:[
                    { ip:initial.ip }, { machineId:identity.machineId }, { 'ssh.machineId':identity.machineId },
                    { sshHostKeySha256:identity.sshHostKeySha256 }, { 'ssh.hostKeySha256':identity.sshHostKeySha256 },
                ] }, { ...requestRead, projection:{ _id:1 } });
                if (await alias() !== null) return { status:'skipped', reason:'UNSUPPORTED_LAYOUT' };
                try { await checkAccounts(Node.db); }
                catch (error) {
                    if (error?.code === 'REBUILD_L2TP_ACCOUNTS_BLOCKED') return { status:'skipped', reason:'REBUILD_BUSY' };
                    throw error;
                }
                const component = await readComponent(id);
                const run = scope => withIdleNodes(component, async () => {
                    const owns = component.map(nodeLockVerifier);
                    const verify = async () => {
                        if (!enabled() || !owns.every(test => test())) throw fail('REBUILD_LOCK_LOST');
                        await owner();
                        if (!isDeepStrictEqual(initial, await card()) || await alias() !== null) throw fail('REBUILD_LOCK_LOST');
                        await owner();
                        if (!owns.every(test => test())) throw fail('REBUILD_LOCK_LOST');
                    };
                    if (!isDeepStrictEqual(component, await readComponent(id))) throw fail('REBUILD_LOCK_LOST');
                    await verify();
                    let armed = false;
                    const arm = async () => {
                        if (armed) throw fail('REBUILD_LOCK_LOST');
                        await verify();
                        await pin(operationId,component);
                        armed = true;
                    };
                    try {
                        const reattest = scope ? async input => {
                            try { return await scope.reattestAfterCoreUpdate({ ...input, selectedIdentity:identity }); }
                            catch (error) {
                                if (error?.code === 'CORE_SNAPSHOT_UNKNOWN' || error?.code === 'REBUILD_CORE_SNAPSHOT_UNKNOWN') retainedSnapshot = true;
                                throw error;
                            }
                        } : undefined;
                        result = await work(initial,verify,arm,component,reattest);
                        if (armed && result?.status === 'unknown') { retain(); throw fail('UPDATE_RETAINED'); }
                        await verify();
                        return result;
                    } catch (error) {
                        if (armed) retain();
                        throw error;
                    }
                });
                // The snapshot service acquires its exact applied-component queues
                // before we acquire any additional preservation queues; no lock
                // is taken a second time or released around the binary mutation.
                const snapshot = kind === 'xray' ? loadSnapshot() : null;
                try {
                    if (snapshot?.withCoreUpdateSnapshotScope) {
                        return await snapshot.withCoreUpdateSnapshotScope({ nodeId:id, retain, Link, Node },run);
                    }
                    if (kind === 'xray' && component.length > 1) return { status:'failed', reason:'SNAPSHOT_REVIEW_REQUIRED' };
                    return await run(kind === 'xray' ? { reattestAfterCoreUpdate:async () => ({ status:'not-applicable' }) } : undefined);
                } catch (error) {
                    if (error?.code === 'REBUILD_BUSY' && !result) return { status:'skipped', reason:'REBUILD_BUSY' };
                    throw error;
                }
            }, { allowStaleUnlock:false, reclaimHealthOrphan:false, binaryUpdate:true,
                heldOperation:{ kind:'binary-update', operationId } });
        } catch (error) {
            if (error?.code === 'UPDATE_RETAINED' && result?.status === 'unknown') return result;
            if (retainedSnapshot && result?.status === 'succeeded') return { ...result, reason:'SNAPSHOT_REVIEW_REQUIRED', stop:true };
            throw error;
        }
    };
}
let instance;
function withUpdateNode(...args) {
    return (instance ??= createUpdateNodeLock({ Node:require('../models/hyNodeModel'), Link:require('../models/cascadeLinkModel'),
        locks:makeLocks, enabled:require('./rebuildMode').validateRebuildMode,
        checkAccounts:require('./rebuildRelayAccountsStore').assertNoPendingRelayAccounts }))(...args);
}
module.exports = { withUpdateNode, createUpdateNodeLock };
