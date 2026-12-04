'use strict';

const { mongo: { BSON, ObjectId } } = require('mongoose');
const { APPLIED_ACCOUNT_MAP, validAppliedAccountMap } = require('./rebuildAccountExitGuard');
const { collectionName: accountsDirectory } = require('./rebuildRelayDirectory');
const { GRANTS, RETIRED, legacyBinding } = require('./rebuildRelayGrantStore');
const { relayListKey, parseRelayBindingList } = require('./rebuildRelayAuthorization');

const UNAVAILABLE = 'REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE';
const fail = code => Object.assign(new Error(code), { code });
const requireProof = value => { if (!value) throw fail(UNAVAILABLE); };
const plain = value => value != null && Object.getPrototypeOf(value) === Object.prototype;
const hex = /^[a-f0-9]{24}(?![\s\S])/i;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/i;
const compare = (a, b) => (a > b) - (a < b);
const limit = 16384;

function id(value) {
    const text = value instanceof ObjectId ? value.toHexString() : value;
    requireProof(typeof text === 'string' && hex.test(text));
    return text.toLowerCase();
}
const ref = value => value == null ? undefined : id(value);
function list(value) {
    if (value === undefined) return [];
    requireProof(Array.isArray(value));
    return value;
}
function record(value) {
    requireProof(plain(value));
    return value;
}
function marker(value) {
    requireProof(value == null || plain(value));
    return value != null;
}
function toggle(value) {
    requireProof(value === undefined || typeof value === 'boolean');
    return value === true;
}

// Read raw BSON so malformed-but-present values can't become schema defaults or
// inheritance. Check the exact codec round-trip before promoting int32/double
// for the existing map validator. This also refuses duplicate keys/Undefined.
function decode(bytes) {
    requireProof(Buffer.isBuffer(bytes) && bytes.length >= 5 && bytes.length <= 1024 * 1024);
    const exact = BSON.deserialize(bytes, { promoteValues: false, bsonRegExp: true });
    requireProof(BSON.serialize(exact).equals(bytes));
    return record(BSON.deserialize(bytes, { bsonRegExp: true }));
}

function exit(value, account = false) {
    if (value == null) return null;
    record(value);
    requireProof(Object.hasOwn(value, 'nodeId') && Object.keys(value).every(key => key === 'nodeId' || key === 'relayGeo')
        && (typeof value.relayGeo === 'boolean' || (!account && !Object.hasOwn(value, 'relayGeo'))));
    if (value.nodeId === null && !account) return null; // explicit portal clear
    return { node: id(value.nodeId), geo: value.relayGeo ?? true };
}

// Match the same desired/applied identity that retirement treats as shared;
// the value is never part of a blocker or exception.
function tunnelIdentity(value) {
    if (value == null || value === '') return undefined;
    requireProof(typeof value === 'string');
    return uuid.test(value) ? value.toLowerCase() : value;
}

function link(row) {
    const from = ref(row.portalNode), to = ref(row.bridgeNode);
    const source = ref(row.source), target = ref(row.target);
    const applied = marker(row.rebuildApplied) ? row.rebuildApplied : null;
    const lifecycle = marker(row.lifecycle) ? row.lifecycle : null;
    const listener = ref(applied?.listener);
    return { id: id(row._id), from: from ?? source, to: to ?? target, canonical: [from, to],
        ends: new Set([from, to, source, target, listener].filter(Boolean)),
        ambiguous: (from && source && from !== source) || (to && target && to !== target),
        desired: exit(row.rebuildExit), applied: exit(row.rebuildAppliedExit), listener,
        receipt: !!applied, identities: [tunnelIdentity(row.tunnelUuid), tunnelIdentity(applied?.uuid)].filter(Boolean),
        active: row.active === undefined || toggle(row.active),
        deleted: toggle(row.rebuildDelete) || lifecycle?.state === 'deleting',
        unapplied: row.rebuildApplied === null, geo: marker(row.geoRouting) && toggle(row.geoRouting.enabled) };
}

function closure(start, graph) {
    const seen = new Set([start]);
    for (const node of seen) for (const next of graph.get(node) ?? []) seen.add(next);
    return seen;
}

// Veto all plausible paths through the selected physical limb, not just loss
// of reachability. An alternate path does not prove existing MAINs switched.
// The compiler allows a geo-only last leg to a pinned exit, but not a geo-only
// intermediate leg. relayGeo can also take a separate branch at the last relay.
function paths(edges, selected, applied = false) {
    const incoming = new Map(), outgoing = new Map(), lastHops = new Map();
    const append = (map, key, value) => {
        if (!map.has(key)) map.set(key, []);
        map.get(key).push(value);
    };
    for (const edge of edges) {
        if (edge.id === selected.id) continue;
        if (applied || !edge.geo) {
            append(incoming, edge.to, edge.from);
            append(outgoing, edge.from, edge.to);
        }
        append(lastHops, edge.from, edge.to);
    }
    const upstream = closure(selected.from, incoming);
    const downstream = new Set([selected.to]);
    if (applied || !selected.geo) {
        for (const node of closure(selected.to, outgoing)) {
            for (const target of lastHops.get(node) ?? []) downstream.add(target);
        }
    }
    const geoAtSource = new Set(lastHops.get(selected.from) ?? []);
    return {
        upstream,
        pin(start, selector) {
            return selector && upstream.has(start) && (downstream.has(selector.node)
                || (selector.geo && (applied || selected.geo) && geoAtSource.has(selector.node)));
        },
    };
}

const notTerminal = (path, values) => ({ $expr: { $not: [{ $in: [`$${path}`, values] }] } });
const commonTerminal = ['succeeded', 'failed', 'rolled_back'];
// Terminal status is not proof of release. Only a scalar false or a genuinely
// absent legacy marker can make a terminal row historical; never use a query
// predicate that treats array members as scalar equality.
const unsettledTopologyOperation = { $expr: { $not: [{ $and: [
    { $in: ['$status', commonTerminal] },
    { $or: [{ $eq: ['$heldTopologyAdmission', false] }, { $eq: [{ $type: '$heldTopologyAdmission' }, 'missing'] }] },
] }] } };
const fields = values => Object.fromEntries(['_id', ...values.split(' ').filter(Boolean)].map(key => [key, 1]));
// Default collection names are those of the shipped models. Accept explicit
// models for these collections when the caller uses a custom model binding.
const modelNames = {
    RouteGroup: 'cascaderoutegroups', TopologyOperation: 'topologyoperations', TopologyIntent: 'topologycreateintents',
    L2tpOperation: 'l2tpoperations', RemoteAdmission: 'remoteadmissions', TopologyState: 'cascadetopologystates',
    TopologyConfigOwner: 'topologyconfigowners', TopologyExecutionEnrollment: 'topologyexecutionenrollments',
    NodeOperationLock: 'nodeoperationlocks',
};

/**
 * Returns getDependencies({ linkId, nodeIds, session? }) -> Promise<Blocker[]>.
 * nodeIds is the two stored physical endpoints, in either order. `[]` means a
 * complete observed census. Any unproved read or ambiguous BSON rejects with
 * REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE, never with driver error detail.
 * A Blocker is a stable {kind,id} with a normalized ObjectId. Global
 * singleton blockers use the requested link/node ID; remote admissions use their
 * resource node ID (not the admission token). No login, address, host
 * snapshot or credentials are returned.
 *
 * getDependencies.assertNodeDeleteDependencies({nodeId,session?}) resolves
 * undefined when clear, or throws REBUILD_NODE_DEPENDENCIES_IN_USE with
 * .dependencies, or REBUILD_NODE_DELETE_UNAVAILABLE. This is an additional
 * post-link guard, not an alternative to the existing node/state authority,
 * retirement checks, and transactional delete. It performs no writes.
 *
 * Use an active caller-owned primary snapshot transaction for settlement; the
 * scanner never creates a transaction and never reads ahead of that session.
 * No session is for Preview (sequential primary/majority reads, not one common
 * snapshot). The caller must hold all relevant writer exclusion through commit;
 * Mongo snapshot transactions alone do not prevent dependency insert phantoms.
 */
function createUnreachableDependencies({ Link, Node, State, L2tpUser, env = process.env, ...models }) {
    async function scan({ linkId, nodeIds, session, nodeDelete }) {
        const connection = Link?.db;
        requireProof(connection?.db && [Node, State, L2tpUser].every(model => model?.db === connection));
        function collection(model) {
            requireProof(model?.db === connection && typeof model.collection?.name === 'string' && model.collection.name);
            return model.collection.name;
        }
        const names = Object.fromEntries(Object.entries(modelNames).map(([key, name]) => [key, models[key] ? collection(models[key]) : name]));
        const options = session === undefined ? { readPreference: 'primary', readConcern: { level: 'majority' } } : { session };
        function checkSession() {
            if (session === undefined) return;
            const txn = session?.transaction?.options;
            requireProof(session?.inTransaction?.() === true && !session.hasEnded && session.client === connection.getClient()
                && txn?.readConcern?.level === 'snapshot' && (txn.readPreference?.mode ?? txn.readPreference ?? 'primary') === 'primary');
        }
        let totalBytes = 0;
        async function read(name, projection = '', filter = {}) {
            checkSession();
            const cursor = connection.db.collection(name).find(filter, { ...options, raw: true, collation: { locale: 'simple' },
                projection: fields(projection), limit: limit + 1, batchSize: 128, maxTimeMS: 5000, timeoutMS: 5000 });
            const rows = [];
            for await (const bytes of cursor) {
                requireProof(Buffer.isBuffer(bytes) && rows.length < limit);
                totalBytes += bytes.length;
                requireProof(totalBytes <= 16 * 1024 * 1024);
                rows.push(decode(bytes));
            }
            checkSession();
            return rows;
        }
        requireProof(Array.isArray(nodeIds) && (nodeDelete ? nodeIds.length === 1 : nodeIds.length >= 2 && nodeIds.length <= 128));
        const nodes = new Set(nodeIds.map(id));
        requireProof(nodes.size === nodeIds.length);
        const node = nodeDelete ? nodes.values().next().value : undefined;
        const targetId = nodeDelete ? undefined : id(linkId);
        const anchor = node ?? targetId;
        const blockers = new Map();
        const add = (kind, id) => blockers.set(`${kind}:${id}`, { kind, id });
        const links = (await read(collection(Link), 'portalNode bridgeNode source target active rebuildDelete lifecycle '
            + 'geoRouting rebuildExit rebuildAppliedExit rebuildApplied tunnelUuid')).map(link);
        requireProof(new Set(links.map(edge => edge.id)).size === links.length);
        let desiredPaths, appliedPaths;
        if (!nodeDelete) {
            const selected = links.find(edge => edge.id === targetId);
            requireProof(selected && selected.canonical.every(endpoint => nodes.has(endpoint)));
            for (const edge of links) {
                requireProof(edge.from && edge.to && edge.from !== edge.to && !edge.ambiguous);
                // A moved listener cannot identify the old path. Keep the
                // node-delete witness below, but do not infer any link path.
                if (edge.receipt) requireProof(edge.ends.size === 2 && edge.listener);
            }
            const desired = links.filter(edge => edge.active && !edge.deleted);
            const hasApplied = edge => !edge.unapplied || !!edge.applied;
            desiredPaths = paths(desired, selected);
            // The applied receipt does not store the previous geo policy.
            // A draft geo edit cannot exclude a formerly unrestricted path.
            appliedPaths = paths(links.filter(hasApplied), selected, true);
            for (const edge of links) {
                if (edge.id === targetId) {
                    if (edge.deleted) add('link-removal-pending', edge.id);
                    // The ingress's *own* scoped selector can require cleanup
                    // on downstream relays, beyond the physical endpoints.
                    if (edge.desired) add('portal-desired-exit', edge.id);
                    if (edge.applied) add('portal-applied-exit', edge.id);
                    continue;
                }
                const pinnedDesired = desiredPaths.pin(edge.to, edge.desired);
                const pinnedApplied = appliedPaths.pin(edge.to, edge.applied);
                if (pinnedDesired) add('portal-desired-exit', edge.id);
                if (pinnedApplied) add('portal-applied-exit', edge.id);
                const shared = edge.identities.some(identity => selected.identities.includes(identity));
                const usesStockRoute = !pinnedDesired && !pinnedApplied &&
                    ((edge.active && !edge.deleted && !edge.desired && desiredPaths.upstream.has(edge.to))
                    || (hasApplied(edge) && !edge.applied && appliedPaths.upstream.has(edge.to)));
                if (shared || usesStockRoute) add('dependent-link', edge.id);
            }
        } else {
            for (const edge of links) {
                requireProof(edge.from && edge.to);
                if (edge.ends.has(node)) add('incident-link', edge.id);
                if (edge.desired?.node === node) add('portal-desired-exit', edge.id);
                if (edge.applied?.node === node) add('portal-applied-exit', edge.id);
            }
        }

        const groups = new Set();
        for (const row of await read(names.RouteGroup, 'paths')) {
            const groupId = id(row._id);
            const members = list(row.paths).flatMap(path => list(record(path).linkIds).map(id));
            if (members.includes(targetId) || (nodeDelete && links.some(edge => members.includes(edge.id) && edge.ends.has(node)))) {
                groups.add(groupId);
                add('route-group', groupId); // disabled paths and inactive rows still reference the link
            }
        }
        const usedRelays = new Set([...nodes, ...(desiredPaths?.upstream ?? []), ...(appliedPaths?.upstream ?? [])]);
        const affectedOperations = new Set();
        for (const row of await read(collection(State), `node status desiredState routeGroup operationId ${APPLIED_ACCOUNT_MAP}`)) {
            const state = id(row._id), owner = id(row.node), group = ref(row.routeGroup);
            if (Object.hasOwn(row, APPLIED_ACCOUNT_MAP)) {
                const map = row[APPLIED_ACCOUNT_MAP];
                requireProof(validAppliedAccountMap(map));
                // Applied rows contain only IP/port, not the old destination.
                // Never join them to the account's current (mutable) selector.
                if (map.length && (nodeDelete || usedRelays.has(owner))) add('account-applied-map', state);
            }
            if (groups.has(group)) usedRelays.add(owner);
            if (usedRelays.has(owner)) {
                const operation = ref(row.operationId);
                if (operation) affectedOperations.add(operation);
                if ((row.status !== undefined && row.status !== 'not_installed') || row.desiredState === 'installed' || (nodeDelete && group)) {
                    add('relay-state', state);
                }
            }
        }
        // Both legacy and list-mode routing policy is in relay-local replicas,
        // not in the directory's logical account IDs, passwords or enablement.
        const replicaFilter = nodeDelete ? {} : { rebuildExit: { $exists: true } };
        for (const row of await read(collection(L2tpUser), 'relayNode rebuildExit', replicaFilter)) {
            const account = id(row._id), owner = id(row.relayNode), pin = exit(row.rebuildExit, true);
            if (nodeDelete && owner === node) add('relay-account', account);
            if (nodeDelete ? pin?.node === node : desiredPaths.pin(owner, pin) || appliedPaths.pin(owner, pin)) add('account-desired-exit', account);
        }
        for (const row of await read(accountsDirectory)) {
            requireProof(row._id === 'directory' || row._id === 'pending');
            if (row._id === 'pending') add('relay-accounts-pending', anchor); // global fence by design
        }

        const matchesNodes = refs => refs.some(value => usedRelays.has(id(value)));
        const matchesLinks = refs => refs.some(value => id(value) === targetId);
        const refs = (row, keys) => keys.map(key => row[key]).filter(value => value != null);
        const arrays = (row, keys) => keys.flatMap(key => list(row[key]));
        const pending = async (name, kind, projection, filter, matches, identity = row => id(row._id)) => {
            for (const row of await read(name, projection, filter)) {
                if (matches(row)) add(kind, identity(row));
            }
        };
        for (const row of await read(names.TopologyState, 'classicLifecycleAttempt replacementReservation remoteDrain')) {
            requireProof(row._id === 'singleton');
            // These reservations are global; their records do not identify a
            // narrower write scope. Counters/lastSettlement are not intents.
            if (marker(row.replacementReservation) || marker(row.remoteDrain)) add('topology-reservation', anchor);
            if (marker(row.classicLifecycleAttempt)) {
                const attempt = row.classicLifecycleAttempt;
                if (matchesLinks([id(attempt.linkId), ...list(attempt.baselineLinkIds)]) || matchesNodes(list(attempt.nodeIds))) {
                    add('topology-attempt', id(attempt.linkId));
                }
            }
        }
        await pending(names.TopologyIntent, 'topology-intent', 'linkId createdLinkId resourceNodeIds', notTerminal('status', ['succeeded', 'failed']), row =>
            matchesLinks(refs(row, ['linkId', 'createdLinkId'])) || matchesNodes(list(row.resourceNodeIds)) ||
            (!row.linkId && !row.createdLinkId && !list(row.resourceNodeIds).length));
        const snapshots = ['baselineTopology', 'effectiveTopology', 'fullTopology'];
        const snapshotFields = snapshots.flatMap(key => ['links.id', 'links.source', 'links.target', 'nodes.id'].map(path => `${key}.${path}`)).join(' ');
        await pending(names.TopologyOperation, 'topology-operation', 'linkId oldLinkId linkIds oldPathLinkIds newPathLinkIds groupId '
            + 'ownerNodeId resourceNodeIds nodes.node installedPath.groupId installedPath.ownerNodeId '
            + `installedPath.oldPathLinkIds installedPath.newPathLinkIds pppWait.relayNode ${snapshotFields}`,
            unsettledTopologyOperation, row => {
                const links = snapshots.flatMap(key => list(row[key]?.links)).map(record);
                const installed = row.installedPath ?? {};
                const linkIds = [...refs(row, ['linkId', 'oldLinkId']), ...arrays(row, ['linkIds', 'oldPathLinkIds', 'newPathLinkIds']),
                    ...arrays(installed, ['oldPathLinkIds', 'newPathLinkIds']), ...links.flatMap(link => refs(link, ['id']))];
                const nodeIds = [...refs(row, ['ownerNodeId']), ...list(row.resourceNodeIds),
                    ...list(row.nodes).flatMap(node => refs(record(node), ['node'])), ...refs(installed, ['ownerNodeId']),
                    ...refs(row.pppWait ?? {}, ['relayNode']), ...links.flatMap(link => refs(link, ['source', 'target'])),
                    ...snapshots.flatMap(key => list(row[key]?.nodes).flatMap(node => refs(record(node), ['id'])))];
                return matchesLinks(linkIds) || matchesNodes(nodeIds) || groups.has(ref(row.groupId)) || groups.has(ref(installed.groupId))
                    || (!linkIds.length && !nodeIds.length);
            });
        await pending(names.L2tpOperation, 'l2tp-operation', 'node routeGroupId plan.nextHopNodeId plan.relayId plan.routeGroupId',
            notTerminal('status', [...commonTerminal, 'cancelled']), row => matchesNodes([id(row.node), ...refs(row.plan ?? {}, ['relayId', 'nextHopNodeId'])])
                || groups.has(ref(row.routeGroupId)) || groups.has(ref(row.plan?.routeGroupId)) || affectedOperations.has(id(row._id)));
        await pending(names.RemoteAdmission, 'remote-admission', 'nodeId', notTerminal('phase', ['completed']),
            row => matchesNodes([row.nodeId]), row => id(row.nodeId));

        const authorityScope = nodeDelete ? nodes : usedRelays;
        const authorityRef = { $in: [...authorityScope].flatMap(key => [new ObjectId(key), new RegExp(`^${key}$`, 'i')]) };
        for (const row of await read(names.TopologyConfigOwner, 'node owner', { node: authorityRef })) {
            requireProof(authorityScope.has(id(row.node)) && ['classic', 'topology'].includes(row.owner));
            const ownerId = id(row._id);
            // Classic inventory (including handback history) isn't ownership
            // by topology. The separate lock/operation/alias checks still apply.
            if (row.owner === 'topology') add('topology-config-owner', ownerId);
        }
        for (const row of await read(names.NodeOperationLock, 'node', { node: authorityRef })) {
            requireProof(authorityScope.has(id(row.node)));
            // Stock lock acquisition is insert-only, not lease-expiry takeover.
            // Until explicitly released, even an expired row occupies the slot.
            add('node-operation-lock', id(row._id));
        }

        if (nodeDelete) {
            for (const row of await read(names.TopologyExecutionEnrollment, 'nodeId', { nodeId: authorityRef })) {
                requireProof(id(row.nodeId) === node && typeof row._id === 'string' && uuid.test(row._id));
                // Handback changes config ownership, not the immutable node
                // alias reservation. It roots the card, not a particular link.
                add('topology-execution-enrollment', node);
            }
            for (const row of await read(GRANTS, 'nodeId')) {
                if (id(row.nodeId) === node) add('relay-grant', node);
            }
            const configured = Object.hasOwn(env, relayListKey)
                ? parseRelayBindingList(env[relayListKey], () => fail(UNAVAILABLE), { checkUniqueness: false }).some(row => row.nodeId === node)
                : legacyBinding(env)?.nodeId === node;
            if (configured) {
                const retired = await read(RETIRED);
                if (!retired.some(row => id(row._id) === node)) add('relay-enrollment', node);
            }
        }
        return [...blockers.values()].sort((a, b) => compare(a.kind, b.kind) || compare(a.id, b.id));
    }

    async function getDependencies(args) {
        try { return await scan({ linkId: args.linkId, nodeIds: args.nodeIds, session: args.session, nodeDelete: false }); }
        catch { throw fail(UNAVAILABLE); }
    }
    getDependencies.getDependencies = getDependencies;
    getDependencies.assertNodeDeleteDependencies = async args => {
        let dependencies;
        try { dependencies = await scan({ nodeIds: [args.nodeId], session: args.session, nodeDelete: true }); }
        catch { throw fail('REBUILD_NODE_DELETE_UNAVAILABLE'); }
        if (dependencies.length) throw Object.assign(fail('REBUILD_NODE_DEPENDENCIES_IN_USE'), { dependencies });
    };
    return getDependencies;
}

module.exports = { createUnreachableDependencies };
