'use strict';

const { Types: { ObjectId } } = require('mongoose');
const { GRANTS, RETIRED, legacyBinding } = require('./rebuildRelayGrantStore');
const { relayListKey, parseRelayBindingList } = require('./rebuildRelayAuthorization');
const { REBUILD_LOCK_COLLECTION } = require('./rebuildLocks');

const BUSY = 'PORTAL_IDENTITY_BUSY';
const IN_USE = 'PORTAL_IDENTITY_IN_USE';
const refusal = (code, types) => Object.assign(new Error(code), { code, detail: { bindings: [...types].sort() } });
const hex = (value, length) => typeof value === 'string' && value.length === length && /^[0-9a-f]+$/i.test(value);
const id = value => {
    const text = value instanceof ObjectId ? value.toHexString() : value;
    if (!hex(text, 24)) throw new Error('Invalid stored node reference');
    return text.toLowerCase();
};
const plain = row => row != null && Object.getPrototypeOf(row) === Object.prototype;
const present = (row, names) => names.some(name => Object.hasOwn(row, name));
const refs = values => ({ $in: values.flatMap(value => [new ObjectId(value), new RegExp(`^${value}$`, 'i')]) });
const digest = value => new RegExp(`^${value}$`, 'i');
const terminal = (field, values) => ({ $in: [`$${field}`, values] });
const not = expression => ({ $expr: { $not: [expression] } });
const topologyTerminalStatuses = ['succeeded', 'failed', 'rolled_back'];
const terminalTopology = terminal('status', topologyTerminalStatuses);
const terminalL2tp = terminal('status', ['succeeded', 'failed', 'rolled_back', 'cancelled']);
const limit = 1024;
const options = { readPreference: 'primary', readConcern: { level: 'majority' },
    collation: { locale: 'simple' }, maxTimeMS: 3500, timeoutMS: 5000 };
const anyField = (fields, value) => fields.map(field => ({ [field]: value }));

function cascadeDependencies(nodeIds, rebuild) {
    return {
        $or: anyField(['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener',
            'rebuildRelayReserve.nodeId', 'rebuildAppliedRelayReserve.nodeId'], refs(nodeIds)),
        // Only the explicit, unambiguous Rebuild draft is not an installed
        // dependency. `pending` alone also occurs during legacy writes and
        // edits; inactive and delete-in-progress rows can still own MAIN.
        ...(rebuild && { $nor: [{ $expr: { $and: [{ $eq: ['$status', 'pending'] }, { $eq: ['$active', true] },
            { $eq: [{ $type: '$rebuildApplied' }, 'null'] }] },
            ...Object.fromEntries(['lifecycle', 'rebuildDelete', 'rebuildApplyEpoch', 'rebuildAppliedMainSha256',
                'rebuildAppliedExit', 'rebuildAppliedPathGroup', 'rebuildAppliedRelayReserve', 'rebuildKcpApplied']
                .map(key => [key, { $exists: false }])) }] }),
    };
}

function pathValues(row, path) {
    const [field, ...rest] = path.split('.');
    if (!plain(row)) throw new Error('Invalid stored record');
    const value = row[field];
    if (value === undefined) return [];

    if (!rest.length) return [value];
    if (value === null) return [];
    return Array.isArray(value)
        ? value.flatMap(item => pathValues(item, rest.join('.')))
        : pathValues(value, rest.join('.'));
}

function referenceIds(row, scalars, lists = []) {
    return [...scalars.flatMap(path => pathValues(row, path).filter(value => value !== null)),
        ...lists.flatMap(path => pathValues(row, path).flatMap(value => {
            if (!Array.isArray(value)) throw new Error('Invalid stored reference list');
            return value;
        }))].map(id);
}

// Caller holds the strict Rebuild apply writer and the target-node writer through
// CAS/readback. Classic topology/L2TP writers use separate transactions and are
// disabled in the strict Rebuild process. External maintenance writers must be
// quiescent as well; snapshot reads alone could not fence a concurrent insert.
async function assertReplaceAllowed(connection, { nodeId, machineId, sshHostKeySha256 } = {}, host) {
    if (!hex(nodeId, 24) || nodeId !== nodeId.toLowerCase() || !hex(machineId, 32) || !hex(sshHostKeySha256, 64)) {
        throw refusal(BUSY, ['identity-reference']);
    }
    const busy = new Set(), inUse = new Set(), scope = new Set([nodeId]);
    const collection = connection?.db ?? connection;
    const samePhysical = (machinePath, pinPath) => [
        ...(machinePath ? anyField([machinePath], digest(machineId)) : []),
        ...(pinPath ? anyField([pinPath], digest(sshHostKeySha256)) : []),
    ];
    const identity = (nodePath, machinePath, pinPath) => ({
        $or: [{ [nodePath]: refs([...scope]) }, ...samePhysical(machinePath, pinPath)],
    });
    async function read(name, filter, fields, count = limit) {
        const projection = Object.fromEntries(['_id', ...fields.split(' ').filter(Boolean)].map(field => [field, 1]));
        const rows = await collection.collection(name).find(filter, { ...options, projection, limit: count + 1 }).toArray();
        if (!Array.isArray(rows) || rows.length > count || !rows.every(plain)) throw new Error('Stored reference read incomplete');
        return rows;
    }
    async function check(type, action) {
        try { await action(); } catch { busy.add(type); }
    }
    async function witness(name, type, filter, result) {
        await check(type, async () => {
            const row = await collection.collection(name).findOne(filter, { ...options, projection: { _id: 1 } });
            if (row === null) return;
            if (!plain(row) || !Object.hasOwn(row, '_id')) throw new Error('Invalid witness');
            result.add(type);
        });
    }

    await check('node-card-alias', async () => {
        const aliases = await read('hynodes', { $or: [...samePhysical('machineId', 'sshHostKeySha256'),
            ...samePhysical('ssh.machineId', 'ssh.hostKeySha256')] }, '');
        for (const row of aliases) {
            // The selected card is handled by the caller's raw BSON CAS. A
            // separate string-keyed row with the same text is still a card.
            if (row._id instanceof ObjectId && id(row._id) === nodeId) continue;
            inUse.add('node-card-alias');
            scope.add(id(row._id));
        }
    });
    await witness(GRANTS, 'relay-grant', identity('nodeId', 'machineId', 'sshHostKeySha256'), inUse);
    await check('relay-environment', async () => {
        const env = process.env;
        const configured = Object.hasOwn(env, relayListKey)
            ? parseRelayBindingList(env[relayListKey], () => new Error('Malformed relay authority'), { checkUniqueness: false })
            : [legacyBinding(env)].filter(Boolean);
        for (const row of configured) {
            if (!scope.has(row.nodeId) && row.machineId !== machineId && row.sshHostKeySha256 !== sshHostKeySha256) continue;
            const retirement = await read(RETIRED, { _id: refs([row.nodeId]) }, '');
            if (!retirement.length) inUse.add('relay-environment');
            else if (retirement.length !== 1 || retirement[0]._id !== row.nodeId) throw new Error('Malformed retirement');
        }
    });
    // A classic owner row is still used for future adoption/re-entry. An
    // immutable enrollment remains a reservation even after owner handback.
    await witness('topologyconfigowners', 'topology-owner', identity('node', 'nodeIdentity.machineId', 'nodeIdentity.sshHostKeySha256'), inUse);
    await witness('topologyexecutionenrollments', 'topology-enrollment', identity('nodeId', 'nodeIdentity.machineId', 'nodeIdentity.sshHostKeySha256'), inUse);

    const relayOperations = new Set();
    await check('relay-state', async () => {
        for (const row of await read('relayl2tpstates', identity('node', 'rebuildMachineId'),
            'node status desiredState routeGroup backupId rebuildInstallToken rebuildMachineId operationId')) {
            id(row.node);
            if (row.operationId != null) relayOperations.add(id(row.operationId));
            if (row.status === 'not_installed' && row.desiredState === 'absent' && row.routeGroup == null
                && row.rebuildInstallToken === undefined && row.rebuildMachineId === undefined
                && (row.backupId === '' || row.backupId === undefined)) continue;
            (['installed', 'degraded', 'drifted'].includes(row.status) && row.desiredState === 'installed' ? inUse : busy).add('relay-state');
        }
    });

    await witness('l2tpusers', 'relay-account', { relayNode: refs([...scope]) }, inUse);
    await check('cascade-link', async () => {
        const siblings = host === undefined ? [] : await read('hynodes', { ip: host }, '', 128);
        await witness('cascadelinks', 'cascade-link', cascadeDependencies([...new Set([...scope,
            ...siblings.map(row => id(row._id))])], true), inUse);
    });
    // Progress rows do not have a complete node roster. While such work is
    // unresolved, disjointness from this card cannot be established.
    await witness('rebuild_operations', 'rebuild-operation', { status: { $in: ['running', 'unknown'] } }, busy);
    await witness(REBUILD_LOCK_COLLECTION, 'rebuild-writer', { _id: 'apply', $or: anyField([
        'cutover', 'installRecovery', 'installRecoveryClaim', 'membershipOperation', 'membershipNodes', 'removeUnreachable',
    ], { $exists: true }) }, busy);
    await witness('nodeoperationlocks', 'node-operation-lock', { node: refs([...scope]) }, busy);
    await check('remote-admission', async () => {
        const rows = await read('remoteadmissions', not(terminal('phase', ['completed'])), 'nodeId');
        if (rows.some(row => scope.has(id(row.nodeId)))) busy.add('remote-admission');
    });
    await check('membership-operation', async () => {
        const rows = await read('c3_rebuild_membership_operations', not(terminal('status', ['succeeded', 'not-dispatched'])),
            'evidence.version evidence.nodeId evidence.peers');
        for (const { evidence } of rows) {
            if (evidence?.version !== 1 || !Array.isArray(evidence.peers) || !evidence.peers.length
                || evidence.peers.some(peer => !Array.isArray(peer) || peer.length !== 2)) throw new Error('Unknown membership scope');
            if ([id(evidence.nodeId), ...evidence.peers.map(([peer]) => id(peer))].some(value => scope.has(value))) busy.add('membership-operation');
        }
    });

    // Use extant link/group rows for legacy operations with indirect scope;
    // selected operations carry their own frozen resourceNodeIds and snapshots.
    const inspect = async (nodeIds, linkIds = [], groupIds = []) => {
        if (nodeIds.some(value => scope.has(value))) return true;
        for (const key of new Set(groupIds)) {
            const groups = await read('cascaderoutegroups', { _id: refs([key]) }, 'paths.linkIds', 1);
            if (groups.length !== 1) return true;
            linkIds.push(...referenceIds(groups[0], [], ['paths.linkIds']));
        }
        for (const key of new Set(linkIds)) {
            const links = await read('cascadelinks', { _id: refs([key]) }, 'portalNode bridgeNode source target rebuildApplied.listener', 1);
            if (links.length !== 1) {
                if (!nodeIds.length) return true;
                continue; // The operation's own frozen roster is still available.
            }
            const endpoints = referenceIds(links[0], ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener']);
            if (!endpoints.length || endpoints.some(value => scope.has(value))) return true;
        }
        return !nodeIds.length && !linkIds.length;
    };
    const l2tpNodes = ['node', 'plan.relayId', 'plan.nextHopNodeId'];
    const l2tpGroups = ['routeGroupId', 'plan.routeGroupId'];
    await check('l2tp-operation', async () => {
        const rows = await read('l2tpoperations', not(terminalL2tp), [...l2tpNodes, ...l2tpGroups].join(' '));
        for (const row of rows) {
            if ((relayOperations.size && relayOperations.has(id(row._id))) ||
                await inspect(referenceIds(row, l2tpNodes), [], referenceIds(row, l2tpGroups))) busy.add('l2tp-operation');
        }
    });
    await check('topology-intent', async () => {
        const payloadNodes = ['payload.portalNode', 'payload.bridgeNode', 'payload.source', 'payload.target'];
        const rows = await read('topologycreateintents', not(terminal('status', ['succeeded', 'failed'])),
            ['version', 'resourceNodeIds', 'linkId', 'createdLinkId', ...payloadNodes].join(' '));
        for (const row of rows) {
            const nodes = referenceIds(row, payloadNodes, ['resourceNodeIds']);
            if (row.version === 1 ? new Set(nodes).size < 2 || nodes.some(value => scope.has(value))
                : row.version !== 2 || !nodes.length || await inspect(nodes, referenceIds(row, ['linkId', 'createdLinkId']))) {
                busy.add('topology-intent');
            }
        }
    });
    await check('topology-reservation', async () => {
        const [row] = await read('cascadetopologystates', {}, 'classicLifecycleAttempt.phase classicLifecycleAttempt.nodeIds remoteDrain replacementReservation', 1);
        if (!row) return;
        if (row._id !== 'singleton' || present(row, ['remoteDrain', 'replacementReservation'])) busy.add('topology-reservation');
        if (Object.hasOwn(row, 'classicLifecycleAttempt')) {
            const attempt = row.classicLifecycleAttempt;
            const nodes = referenceIds(attempt, [], ['nodeIds']);
            if (attempt.phase !== 'dispatching' || nodes.length !== 2 || new Set(nodes).size !== 2
                || nodes.some(value => scope.has(value))) busy.add('topology-reservation');
        }
    });
    await check('topology-operation', async () => {
        const snapshots = ['baselineTopology', 'effectiveTopology', 'fullTopology'];
        const nodes = ['ownerNodeId', 'nodes.node', 'selectedOwnerPins.node', 'installedPath.ownerNodeId', 'pppWait.relayNode',
            'v2Terminal.bindings.nodeId', ...snapshots.flatMap(key => [`${key}.nodes.id`, `${key}.links.source`, `${key}.links.target`])];
        const nodeLists = ['resourceNodeIds'];
        const links = ['linkId', 'oldLinkId', ...snapshots.map(key => `${key}.links.id`)];
        const linkLists = ['linkIds', 'oldPathLinkIds', 'newPathLinkIds', 'installedPath.oldPathLinkIds', 'installedPath.newPathLinkIds'];
        const groups = ['groupId', 'installedPath.groupId'];
        const unsettled = not({ $and: [terminalTopology, { $or: [{ $eq: ['$heldTopologyAdmission', false] },
            { $eq: [{ $type: '$heldTopologyAdmission' }, 'missing'] }] }] });
        const filters = { $or: [unsettled, { 'v2Terminal.state': 'closing' }] };
        const fields = [...nodes, ...nodeLists, ...links, ...linkLists, ...groups,
            'selectedOwnerPins.nodeIdentity.machineId', 'selectedOwnerPins.nodeIdentity.sshHostKeySha256',
            'v2Terminal.ownerFences.nodeIdentity.machineId', 'v2Terminal.ownerFences.nodeIdentity.sshHostKeySha256'];
        for (const row of await read('topologyoperations', filters, fields.join(' '))) {
            if (fields.slice(-4).some((path, index) => pathValues(row, path).some(value =>
                digest(index % 2 ? sshHostKeySha256 : machineId).test(value))) ||
                await inspect(referenceIds(row, nodes, nodeLists), referenceIds(row, links, linkLists), referenceIds(row, groups))) {
                busy.add('topology-operation');
            }
        }
    });
    await check('topology-binding', async () => {
        const bindings = await read('topologyexecutionbindings',
            identity('nodeId', 'nodeIdentity.machineId', 'nodeIdentity.sshHostKeySha256'), 'operationId');
        const keys = new Set(bindings.map(row => id(row.operationId)));
        if (!keys.size) return;
        const operations = await read('topologyoperations', { _id: refs([...keys]) }, 'status heldTopologyAdmission v2Terminal.state');
        for (const row of operations) {
            if (!keys.delete(id(row._id)) || !topologyTerminalStatuses.includes(row.status)
                || (row.heldTopologyAdmission !== undefined && row.heldTopologyAdmission !== false)
                || (Object.hasOwn(row, 'v2Terminal') && row.v2Terminal?.state !== 'proven')) busy.add('topology-binding');
        }
        if (keys.size) busy.add('topology-binding');
    });
    // Legacy membership resolution joins advisory rebuild_operations to exact
    // retained apply-lock evidence. MAIN recovery/publication receipts and
    // grant audit are historical. The execution binding's operation decides
    // whether the immutable binding is historical.
    if (busy.size) throw refusal(BUSY, busy);
    if (inUse.size) throw refusal(IN_USE, inUse);
}

module.exports = { assertReplaceAllowed, cascadeDependencies };
