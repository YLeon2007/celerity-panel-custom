'use strict';

const { isIP } = require('node:net');
const { isDeepStrictEqual } = require('node:util');
const { captureRelayEffect } = require('../../services/rebuildRelayEffectAuthority');
const { assertNoPendingRelayAccounts } = require('../../services/rebuildRelayAccountsStore');
const { projectRelayChap } = require('../../services/rebuildRelayAccountInventory');
const { readSessionCensus } = require('../../services/rebuildRelayCounts');
const { FOLLOW_RELAY_MODE, FOLLOW_RELAY_VERSION } = require('../../modules/relay-l2tp/domain/l2tpRoutingSelection');

const stateFields = '_id node status desiredState routingMode routingVersion routeGroup operationId activePathKey'
    + ' appliedTopologyRevision pppDriftQueueFence replacementFence secretRevision backupId rebuildInstallToken rebuildMachineId'
    + ' installedAt updatedAt clientCidr localAddress poolStart poolEnd pskEncrypted tproxyPort fwmark routeTable';
const nodeFields = '_id ip type active cascadeRole useCustomConfig ssh.port ssh.username ssh.password ssh.privateKey';
const accountFields = '_id relayNode login ip enabled syncStatus syncOperationId desiredRevision appliedRevision passwordEncrypted';
const nativeRead = { readPreference: 'primary', readConcern: { level: 'majority' }, projection: { _id: 1 },
    maxTimeMS: 5000, timeoutMS: 5000 };
const read = query => query.read('primary').readConcern('majority').maxTimeMS(5000).setOptions({ timeoutMS: 5000 }).lean();
const unavailable = () => new Error('L2TP census unavailable');
const hex = (value, length) => typeof value === 'string' && value.length === length && /^[a-f0-9]+(?![\s\S])/.test(value);

function ownedState(state, id, machineId) {
    return !!state && hex(String(state._id), 24) && String(state.node) === id
        && state.status === 'installed' && state.desiredState === 'installed' && state.routingMode === FOLLOW_RELAY_MODE
        && state.routingVersion === FOLLOW_RELAY_VERSION && state.routeGroup == null && state.operationId == null
        && (state.activePathKey == null || state.activePathKey === '') && state.appliedTopologyRevision == null
        && (state.pppDriftQueueFence ?? 0) === 0 && (state.replacementFence ?? 0) === 0 && state.secretRevision === 1
        && hex(state.backupId, 32) && state.rebuildMachineId === machineId
        && typeof state.rebuildInstallToken === 'string'
        && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(state.rebuildInstallToken)
        && state.installedAt instanceof Date && Number.isFinite(state.installedAt.getTime());
}

async function observeRelaySessions(id, checkSession, signal) {
    const Node = require('../../models/hyNodeModel');
    const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
    const { createRelayGrantStore } = require('../../services/rebuildRelayGrantStore');
    const { createRelayDirect } = require('../../services/rebuildRelayDirect');
    const env = process.env;
    if (Node.db !== State.db) throw unavailable();
    const db = Node.db;
    const store = createRelayGrantStore({ db, env });
    const inventory = async () => {
        if (!await checkSession()) throw unavailable();
        const [node, rows, grants, apply] = await Promise.all([
            read(Node.findById(id).select(nodeFields)),
            read(State.find({ node: id }).select(stateFields).limit(2)),
            store.snapshot({ nodeIds: [id] }),
            db.collection('c3_rebuild_locks').findOne({ _id: 'apply' }, nativeRead),
            assertNoPendingRelayAccounts(db),
        ]);
        if (signal.aborted || apply !== null || String(node?._id) !== id || node.active !== true || node.type !== 'xray'
            || node.cascadeRole !== 'relay' || node.useCustomConfig || rows.length !== 1
            || !['db', 'env'].includes(grants.sourceFor(id))) throw unavailable();
        return { node, state: rows[0], grants };
    };
    const { node, state, grants } = await inventory();
    const bound = captureRelayEffect(env, store, grants, id, node);
    if ((!bound.listMode && !isIP(node.ip)) || !ownedState(state, id, bound.binding.machineId)) throw unavailable();
    const chapKey = env.ENCRYPTION_KEY;
    const accounts = async () => {
        // The singleton's original block is proved by the install receipt.
        // List enrollments must prove the current managed block (e.g. after
        // account changes). Only the original pinned DIRECT reader gets this
        // stock projection; no account material enters the HTTP response.
        if (!bound.listMode) return undefined;
        const User = require('../../modules/relay-l2tp/models/l2tpUserModel');
        if (User.db !== db || signal.aborted || env.ENCRYPTION_KEY !== chapKey) throw unavailable();
        return read(User.find({ relayNode: id }).select(accountFields).sort('_id').limit(2049));
    };
    const rows = await accounts();
    const currentUsers = bound.listMode ? projectRelayChap(state, rows, chapKey) : undefined;
    const check = async () => {
        const [current, currentRows] = await Promise.all([inventory(), accounts()]);
        if (!isDeepStrictEqual(current.node, node) || !isDeepStrictEqual(current.state, state)
            || !isDeepStrictEqual(currentRows, rows) || (bound.listMode && env.ENCRYPTION_KEY !== chapKey)) throw unavailable();
        await bound.check(current.node, current.grants);
        if (!await checkSession()) throw unavailable();
    };
    const { backupId, clientCidr, tproxyPort, fwmark, routeTable } = state;
    const input = { nodeId: id, backupId, network: { clientCidr, tproxyPort, fwmark, routeTable },
        ...(currentUsers && { currentUsers }) };
    const remote = createRelayDirect({ node, env, fence: { ...bound, check } });
    const onAbort = () => { void Promise.resolve().then(() => remote.close()).catch(() => {}); };
    signal.addEventListener('abort', onAbort, { once: true });
    let census;
    try {
        // No writer-lock callback: DIRECT's runtime-reattest fallback stops
        // before its write. Only the pinned read and machine attestation run.
        census = await readSessionCensus(remote, input);
    } finally {
        signal.removeEventListener('abort', onAbort);
        await remote.close();
    }
    if (census?.activeSessions == null) return null;
    await check();
    return census.activeSessions;
}

module.exports = { observeRelaySessions };
