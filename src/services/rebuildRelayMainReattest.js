'use strict';

const { randomUUID } = require('node:crypto');
const { isIP } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { withNodes } = require('./rebuildLocks');
const { read } = require('./rebuildRelayBackendStore');
const { readTopology } = require('./rebuildRelayBackend');
const { installedNetwork } = require('./rebuildRelayRemove');
const { readRelayAuthority, captureRelayEffect, identityChanged } = require('./rebuildRelayEffectAuthority');
const { mainReattestCheckId } = require('./rebuildRelayMainReattestDiagnostics');

const fail = code => Object.assign(new Error(code), { code });
const unknown = () => Object.assign(fail('REBUILD_L2TP_MAIN_REATTEST_OUTCOME_UNKNOWN'), { retryAllowed: false });
const notApplied = () => fail('REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
const notOwned = () => fail('REBUILD_L2TP_MAIN_REATTEST_NOT_OWNED');
const nodeFields = 'ip domain active type cascadeRole useCustomConfig ssh.port ssh.username ssh.password ssh.privateKey';
const ownerFields = 'node status desiredState routingMode routingVersion routeGroup operationId activePathKey appliedTopologyRevision '
    + 'pppDriftQueueFence replacementFence backupId secretRevision clientCidr tproxyPort fwmark routeTable '
    + '+pskEncrypted +rebuildInstallToken +rebuildMachineId';

async function reattestRelayMain({ Link, Node, State, locks, env, relayGrantStore, createRelayDirect,
    assertNoRelayAccountIntent, previewSettled }, id) {
    if (typeof id !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(id)) throw fail('REBUILD_INVALID_REQUEST');
    // A pending cutover owns this same singleton. Never adopt, unlock or join it.
    const result = await locks.run(async (verify, retain) => {
        if (typeof retain !== 'function') throw fail('REBUILD_LOCK_LOST');
        const verifyLock = async () => {
            if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
        };
        const getNode = async () => {
            const row = await read(Node.findById(id).select(nodeFields));
            if (String(row?._id) !== id || row.type !== 'xray' || row.active !== true
                || row.cascadeRole !== 'relay' || row.useCustomConfig) throw notOwned();
            return row;
        };
        const getState = () => read(State.findOne({ node: id }).select(ownerFields));
        const topologyFor = node => readTopology(Node, Link, node, env.PANEL_DOMAIN, { requireSettled: true });

        await verifyLock();
        const node = await getNode();
        const topology = await topologyFor(node);
        const { appliedMain, component, edited, linkVersion } = topology;
        try {
            return await withNodes(edited.length ? component : [id], attest);
        } catch (error) {
            // Project a definitive refusal only after acknowledged lock release.
            // The lock intentionally preserves thrown callback errors on release failure.
            if (mainReattestCheckId(error)) return error;
            throw error;
        }

        async function attest() {
            const authority = await readRelayAuthority(env, relayGrantStore);
            const binding = captureRelayEffect(env, relayGrantStore, authority, id, node);
            if (!binding.listMode && !isIP(node.ip)) throw notOwned();
            const state = await getState();
            const network = installedNetwork(state, id, binding.binding.machineId);
            if (state.backupId.length !== 32 || !/^[a-f0-9]{32}$/.test(state.backupId)) throw notOwned();
            const fence = Object.freeze({ ...binding, async check() {
                const current = await getNode();
                await binding.check(current);
                if (!equal(node, current)) throw identityChanged();
            } });
            const verifyHandoff = async () => {
                await verifyLock();
                await assertNoRelayAccountIntent();
                if (!equal(await topologyFor(await getNode()), topology)) throw notApplied();
                if (!equal(await getState(), state)) throw notOwned();
                await fence.check();
                await verifyLock();
            };
            await verifyHandoff();
            if (edited.length) {
                // The marker records history, not a difference. Use the same full
                // MAIN/BRIDGE comparison as Preview, for this exact draft snapshot.
                // This internal Preview cannot repair runtime metadata or Apply.
                const preview = await previewSettled(edited[0], verify, appliedMain);
                if (!preview.allowed || !preview.previewId.startsWith(linkVersion)
                    || !equal(preview.nodes.map(n => n.nodeId).sort(), component)
                    || preview.nodes.some(n => n.profiles.some(p => p.change !== 'unchanged' || p.protectedChanged))) {
                    throw notApplied();
                }
                await verifyHandoff();
            }
            const remote = await createRelayDirect({ node, env, fence });
            // The action is one-shot and owns the original connection through disposal.
            try {
                if (await remote.reattestMain({ nodeId: id, backupId: state.backupId, network, appliedMain }, verifyHandoff) !== true) throw unknown();
                try { await verifyLock(); } catch { throw unknown(); }
                return { status: 'reattested' };
            } catch (error) {
                if (error?.remoteOutcomeUncertain !== true && error?.code !== 'REBUILD_L2TP_MAIN_REATTEST_OUTCOME_UNKNOWN') throw error;
                retain();
                throw unknown();
            }
        }
    }, { allowStaleUnlock: false, heldOperation: { kind: 'main-reattest', operationId: randomUUID() } });
    if (mainReattestCheckId(result)) throw result;
    return result;
}

module.exports = { reattestRelayMain };
