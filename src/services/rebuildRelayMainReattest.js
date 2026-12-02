'use strict';

const { isIP } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { withNode } = require('./rebuildLocks');
const { read } = require('./rebuildRelayBackendStore');
const { readTopology } = require('./rebuildRelayBackend');
const { installedNetwork } = require('./rebuildRelayRemove');
const { readRelayAuthority, captureRelayEffect, identityChanged } = require('./rebuildRelayEffectAuthority');

const fail = code => Object.assign(new Error(code), { code });
const unknown = () => Object.assign(fail('REBUILD_L2TP_MAIN_REATTEST_OUTCOME_UNKNOWN'), { retryAllowed: false });
const notApplied = () => fail('REBUILD_L2TP_TOPOLOGY_NOT_APPLIED');
const notOwned = () => fail('REBUILD_L2TP_MAIN_REATTEST_NOT_OWNED');
const nodeFields = 'ip domain active type cascadeRole useCustomConfig ssh.port ssh.username ssh.password ssh.privateKey';
const ownerFields = 'node status desiredState routingMode routingVersion routeGroup operationId activePathKey appliedTopologyRevision '
    + 'pppDriftQueueFence replacementFence backupId secretRevision clientCidr tproxyPort fwmark routeTable '
    + '+pskEncrypted +rebuildInstallToken +rebuildMachineId';

async function reattestRelayMain({ Link, Node, State, locks, env, relayGrantStore, createRelayDirect, assertNoRelayAccountIntent }, id) {
    if (typeof id !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(id)) throw fail('REBUILD_INVALID_REQUEST');
    // A pending cutover owns this same singleton. Never adopt, unlock or join it.
    return locks.run((verify, retain) => withNode(id, async () => {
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
        const authority = await readRelayAuthority(env, relayGrantStore);
        const binding = captureRelayEffect(env, relayGrantStore, authority, id, node);
        if (!binding.listMode && !isIP(node.ip)) throw notOwned();
        const state = await getState();
        const network = installedNetwork(state, id, binding.binding.machineId);
        if (state.backupId.length !== 32 || !/^[a-f0-9]{32}$/.test(state.backupId)) throw notOwned();
        const { appliedMain, topologyWitness } = await topologyFor(node);
        const fence = Object.freeze({ ...binding, async check() {
            const current = await getNode();
            await binding.check(current);
            if (!equal(node, current)) throw identityChanged();
        } });
        const verifyHandoff = async () => {
            await verifyLock();
            await assertNoRelayAccountIntent();
            const current = await getNode();
            const topology = await topologyFor(current);
            if (topology.appliedMain !== appliedMain || !equal(topology.topologyWitness, topologyWitness)) throw notApplied();
            if (!equal(await getState(), state)) throw notOwned();
            await fence.check();
            await verifyLock();
        };
        await verifyLock();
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
    }), { allowStaleUnlock: false });
}

module.exports = { reattestRelayMain };
