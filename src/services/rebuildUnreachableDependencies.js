'use strict';

const { mongo: { BSON, ObjectId } } = require('mongoose');
const { APPLIED_ACCOUNT_MAP, validAppliedAccountMap } = require('./rebuildAccountExitGuard');
const { collectionName: accountsDirectory } = require('./rebuildRelayDirectory');
const { GRANTS, RETIRED, legacyBinding } = require('./rebuildRelayGrantStore');
const { relayListKey, parseRelayBindingList } = require('./rebuildRelayAuthorization');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { FOLLOW_RELAY_MODE, selectL2tpRoutingMode } = require('../modules/relay-l2tp/domain/l2tpRoutingSelection');
const { extraInboundSelectsLink, plainName, validReceipt } = require('./rebuildExit');
const { PIN_FIELD } = require('./rebuildExtraInboundExitStore');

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

// Absence is legacy/unknown. Only a matching receipt proves application, and
// only explicit null identifies an unpublished draft.
const hasApplied = edge => validReceipt(edge.row.rebuildApplied)
    && edge.listener === (edge.row.rebuildApplied.mode === 'reverse' ? edge.from : edge.to);
// A persisted selector also conservatively roots the existing dependency
// checks, but it is not evidence of an applied physical limb.
const hasAppliedReference = edge => !edge.unapplied || !!edge.applied;
const settledStatus = new Set(['deployed', 'online', 'offline']);
const steadyState = status => status === 'installed' || status === 'not_installed';

// PPP uses the outgoing shared policy, not a portal ingress selector. Account
// and legacy group policies keep their separate dependency checks.
async function relayRoutes({ relayIds, links, selected, nodes, readCards }) {
    const outgoing = new Map();
    for (const edge of links) {
        if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
        outgoing.get(edge.from).push(edge);
    }
    const scope = new Set(relayIds), baseline = [], desired = [];
    const editedSources = new Set(), appliedIncoming = new Map();
    for (const from of scope) for (const edge of outgoing.get(from) ?? []) {
        const row = edge.row;
        const desiredSurvivor = edge.id !== selected.id && edge.active && !edge.deleted;
        if (!desiredSurvivor && edge.unapplied) continue;
        requireProof(nodes.has(edge.to) && edge.canonical[0] === edge.from && edge.canonical[1] === edge.to);
        scope.add(edge.to);
        // Ordinary Apply builds from all surviving desired rows, including an
        // alternative not yet applied. It is not evidence for the old path.
        if (desiredSurvivor) desired.push({ _id: edge.id, source: edge.from, target: edge.to,
            mode: row.mode, tunnelProtocol: row.tunnelProtocol, priority: row.priority, geoRouting: row.geoRouting });
        if (edge.unapplied) continue;
        const receipt = row.rebuildApplied;
        requireProof(row.active === true && !edge.deleted && row.lifecycle == null
            && hasApplied(edge));
        if (!appliedIncoming.has(edge.to)) appliedIncoming.set(edge.to, []);
        appliedIncoming.get(edge.to).push(from);
        if (row.rebuildDesiredEdited === true && (settledStatus.has(row.status) || row.status === 'pending')) {
            editedSources.add(from);
            continue;
        }
        requireProof(settledStatus.has(row.status) && row.rebuildDesiredEdited === undefined
            || (settledStatus.has(row.status) || row.status === 'pending') && row.rebuildDesiredEdited === false);
        // The physical receipt doesn't carry old priority or geo policy;
        // only settled policy fields may supplement it.
        baseline.push({ _id: edge.id, source: edge.from, target: edge.to,
            mode: receipt.mode, tunnelProtocol: receipt.protocol,
            priority: row.priority, geoRouting: row.geoRouting });
    }
    const cards = await readCards(scope);
    requireProof([...cards.values()].every(card => card.type === 'xray' && card.active === true && !card.useCustomConfig));
    requireProof(relayIds.every(nodeId => (cards.get(nodeId).role ?? cards.get(nodeId).cascadeRole) === 'relay'));
    const inventory = [...cards.values()];
    const before = compileRebuildGraph({ nodes: inventory, links: baseline });
    const after = compileRebuildGraph({ nodes: inventory, links: desired });
    // A draft edit doesn't invalidate the physical receipt, but that receipt
    // doesn't encode the old geo/priority. Don't infer the old path for any
    // relay that could reach an edited row from its applied graph.
    const uncertain = new Set();
    for (const from of editedSources) for (const node of closure(from, appliedIncoming)) uncertain.add(node);
    // Match the stock order, including closed geo branches and priority ties.
    // Like the compiler's shadow test, use literal selector classes, not
    // speculative overlap inside Xray geodata and domain matching.
    const selectors = { domains: new Set(), geoip: new Set() };
    for (const edge of [...before.byLinkId.values(), ...after.byLinkId.values()]) for (const [key, set] of Object.entries(selectors)) {
        for (const value of edge[key] ?? []) {
            // protections() in l2tpFollowRelay blocks this exact class before
            // the shared routing rules. It is not an internet exit for PPP.
            if (key !== 'geoip' || value !== 'geoip:private') set.add(value);
        }
    }
    requireProof(selectors.domains.size + selectors.geoip.size <= 2048);
    function trace(graph, nodeId, key, value) {
        let node = graph.byNodeId.get(nodeId);
        const path = [];
        while (!node.isExit) {
            const geo = key && node.hasExit && node.geoLinks.find(edge => edge[key].includes(value));
            const edge = geo || node.defaultLink;
            if (!edge || geo && !graph.byNodeId.get(edge.target).hasExit) break;
            path.push(edge.id);
            node = graph.byNodeId.get(edge.target);
        }
        return { path, exit: node.isExit };
    }
    const conditions = [[], ...Object.entries(selectors).flatMap(([key, set]) => [...set].map(value => [key, value]))];
    return new Map(relayIds.map(nodeId => {
        const card = cards.get(nodeId);
        if (uncertain.has(nodeId)) return [nodeId, { uncertain: true, card }];
        let usesSelected = false, changed = false, hadExit = false, anyExit = false, allExit = true;
        for (const args of conditions) {
            const old = trace(before, nodeId, ...args), next = trace(after, nodeId, ...args);
            usesSelected ||= old.path.includes(selected.id);
            hadExit ||= old.exit;
            anyExit ||= next.exit;
            allExit &&= next.exit;
            changed ||= old.exit !== next.exit || old.path.length !== next.path.length || old.path.some((id, i) => id !== next.path[i]);
        }
        return [nodeId, { usesSelected, changed: usesSelected && changed && (hadExit || anyExit),
            warning: allExit ? 'relay-exit-retained' : anyExit ? 'relay-exit-partial' : 'relay-exit-lost', card }];
    }));
}

const notTerminal = (path, values) => ({ $expr: { $not: [{ $in: [`$${path}`, values] }] } });
const commonTerminal = ['succeeded', 'failed', 'rolled_back'];
const l2tpTerminal = [...commonTerminal, 'cancelled'];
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
 * nodeIds includes both physical endpoints (and the stock graph scope). `[]` means a
 * complete observed census. Any unproved read or ambiguous BSON rejects with
 * REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE, never with driver error detail.
 * A Blocker is a stable {kind,id} with a normalized ObjectId. Global
 * singleton blockers use the requested link/node ID; remote admissions use their
 * resource node ID (not the admission token). No login, address, host
 * snapshot or credentials are returned.
 * inspectLinkRemoval takes the same inputs and returns { dependencies, warnings }
 * for the stock Preview and Confirm; getDependencies keeps its array API.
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
    async function scan({ linkId, nodeIds, session, nodeDelete, withWarnings = false, withCoverage = false }) {
        let partial = false;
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
        const { assertRelayReserveFree, fields: reserveFields } = require('./rebuildRelayReserveAdmission');
        const linkRows = await read(collection(Link), 'portalNode bridgeNode source target active rebuildDelete lifecycle '
            + 'geoRouting rebuildExit rebuildAppliedExit rebuildApplied tunnelUuid'
            + (nodeDelete ? '' : ' status priority rebuildDesiredEdited mode tunnelProtocol') + ` ${reserveFields}`);
        const links = linkRows.map(row => nodeDelete ? link(row) : { ...link(row), row });
        try {
            await assertRelayReserveFree(Link, { rows: linkRows, ...(nodeDelete ? { nodeIds: [node] } : { linkIds: [targetId] }) });
        } catch (error) {
            if (error?.code !== 'REBUILD_EXIT_IN_USE') throw error;
            add(nodeDelete ? 'incident-link' : 'dependent-link', anchor);
        }
        requireProof(new Set(links.map(edge => edge.id)).size === links.length);
        let selected, desiredPaths, appliedPaths;
        if (!nodeDelete) {
            selected = links.find(edge => edge.id === targetId);
            requireProof(selected && selected.canonical.every(endpoint => nodes.has(endpoint)));
            for (const edge of links) {
                requireProof(edge.from && edge.to && edge.from !== edge.to && !edge.ambiguous);
                // A moved listener cannot identify the old path. Keep the
                // node-delete witness below, but do not infer any link path.
                if (edge.receipt) requireProof(edge.ends.size === 2 && edge.listener);
            }
            const desired = links.filter(edge => edge.active && !edge.deleted);
            desiredPaths = paths(desired, selected);
            // The applied receipt does not store the previous geo policy.
            // A draft geo edit cannot exclude a formerly unrestricted path.
            appliedPaths = paths(links.filter(hasAppliedReference), selected, true);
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
                    || (hasAppliedReference(edge) && !edge.applied && appliedPaths.upstream.has(edge.to)));
                if (shared || usesStockRoute) add('dependent-link', edge.id);
            }
            // No MAIN preimage is available to the panel-only writer. A
            // cleared desired selector cannot release a potentially applied
            // portal→bridge edge, regardless of which endpoint is reachable.
            const ends = await read(collection(Node), 'role cascadeRole type xray.extraInbounds.exitLinkId',
                { _id: { $in: selected.canonical.map(value => new ObjectId(value)) } });
            const source = ends.find(card => id(card._id) === selected.from);
            const target = ends.find(card => id(card._id) === selected.to);
            requireProof(ends.length === 2 && source && target);
            if (extraInboundSelectsLink(source, new Set([selected.id]))) {
                add('portal-extra-inbound-exit', selected.from);
            } else if ((hasAppliedReference(selected) || settledStatus.has(selected.row.status))
                && source.type === 'xray' && target.type === 'xray'
                && (source.role ?? source.cascadeRole) === 'portal' && (target.role ?? target.cascadeRole) === 'bridge') {
                add('portal-extra-inbound-main-unproved', selected.from);
            }
            // The selected limb can be downstream of the owning portal and
            // is still protected after that portal saves a different choice.
            for (const owner of await read(collection(Node), '', { [PIN_FIELD]: { $in: [selected.id] } })) {
                add('portal-extra-inbound-exit', id(owner._id));
            }
        } else {
            for (const edge of links) {
                requireProof(edge.from && edge.to);
                if (edge.ends.has(node)) add('incident-link', edge.id);
                if (edge.desired?.node === node) add('portal-desired-exit', edge.id);
                if (edge.applied?.node === node) add('portal-applied-exit', edge.id);
            }
        }

        const groups = new Set(), groupPaths = new Map();
        for (const row of await read(names.RouteGroup, 'paths')) {
            const groupId = id(row._id);
            const paths = list(row.paths).map(path => ({ key: record(path).pathKey, links: list(path.linkIds).map(id) }));
            const members = paths.flatMap(path => path.links);
            if (!nodeDelete) {
                requireProof(!groupPaths.has(groupId));
                groupPaths.set(groupId, paths);
            }
            if (members.includes(targetId) || (nodeDelete && links.some(edge => members.includes(edge.id) && edge.ends.has(node)))) {
                groups.add(groupId);
                add('route-group', groupId); // disabled paths and inactive rows still reference the link
            }
        }
        const usedRelays = new Set([...nodes, ...(desiredPaths?.upstream ?? []), ...(appliedPaths?.upstream ?? [])]);
        const affectedOperations = new Set();
        const relayStates = [];
        for (const row of await read(collection(State), `node status desiredState routeGroup operationId ${APPLIED_ACCOUNT_MAP}`
            + (nodeDelete ? '' : ' routingMode routingVersion activePathKey'))) {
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
                if (nodeDelete) {
                    if ((row.status !== undefined && row.status !== 'not_installed') || row.desiredState === 'installed' || (nodeDelete && group)) {
                        add('relay-state', state);
                    }
                } else {
                    relayStates.push({ state, owner, group, operation, activePathKey: row.activePathKey,
                        status: row.status, routingMode: row.routingMode, routingVersion: row.routingVersion });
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
        const unfinished = new Set();
        await pending(names.L2tpOperation, 'l2tp-operation', 'node routeGroupId plan.nextHopNodeId plan.relayId plan.routeGroupId',
            notTerminal('status', l2tpTerminal), row => {
                if (!nodeDelete) unfinished.add(id(row._id));
                return matchesNodes([id(row.node), ...refs(row.plan ?? {}, ['relayId', 'nextHopNodeId'])])
                    || groups.has(ref(row.routeGroupId)) || groups.has(ref(row.plan?.routeGroupId)) || affectedOperations.has(id(row._id));
            });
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
        const warnings = [];
        if (!nodeDelete) {
            const readCards = async scope => {
                const cards = new Map();
                for (const row of await read(collection(Node), 'name role cascadeRole type active useCustomConfig',
                    { _id: { $in: [...scope].map(value => new ObjectId(value)) } })) {
                    const nodeId = id(row._id);
                    requireProof(scope.has(nodeId) && !cards.has(nodeId));
                    cards.set(nodeId, { ...row, _id: nodeId });
                }
                requireProof(cards.size === scope.size);
                return cards;
            };
            const warn = (kind, card) => warnings.push({ kind, nodeId: card._id, nodeName: plainName(card.name) || card._id });
            const candidates = relayStates.filter(relay => selected.ends.has(relay.owner) || appliedPaths.upstream.has(relay.owner) || groups.has(relay.group));
            const unsettled = relay => unfinished.has(relay.operation) || !steadyState(relay.status);
            if (!selected.unapplied && !hasApplied(selected) && !blockers.size) {
                requireProof(!candidates.some(relay => unsettled(relay) || relay.operation || withWarnings && relay.status === 'installed'));
            }
            if (hasApplied(selected)) {
                for (const relay of candidates) if (selected.ends.has(relay.owner) && unsettled(relay)) add('relay-state', relay.state);
                try {
                    requireProof(new Set(candidates.map(relay => relay.owner)).size === candidates.length);
                    const routed = [], usesGroupPath = new Set();
                    for (const relay of candidates) {
                        const nonEndpointCheck = !selected.ends.has(relay.owner) && (unsettled(relay) || relay.operation);
                        const advisory = withWarnings && !blockers.size && relay.status === 'installed' && appliedPaths.upstream.has(relay.owner);
                        if (!nonEndpointCheck && !advisory) continue;
                        if (selectL2tpRoutingMode(relay) === FOLLOW_RELAY_MODE) {
                            if (appliedPaths.upstream.has(relay.owner)) routed.push(relay);
                        } else {
                            const paths = groupPaths.get(relay.group);
                            requireProof(paths);
                            // A legacy group is not a follow-relay graph. Only
                            // its recorded active path can root relay-state.
                            const active = paths.filter(path => path.key === relay.activePathKey);
                            requireProof(typeof relay.activePathKey === 'string' && relay.activePathKey && active.length === 1);
                            if (active[0].links.includes(selected.id)) usesGroupPath.add(relay.owner);
                        }
                    }
                    const routes = routed.length ? await relayRoutes({ relayIds: routed.map(relay => relay.owner),
                        links, selected, nodes, readCards }) : new Map();
                    const terminalRefs = new Set();
                    for (const relay of candidates) {
                        const route = routes.get(relay.owner);
                        if (route?.uncertain && !selected.ends.has(relay.owner)) requireProof(!unsettled(relay) && !relay.operation);
                        if (selected.ends.has(relay.owner) || route?.usesSelected || usesGroupPath.has(relay.owner)) {
                            if (unsettled(relay)) add('relay-state', relay.state);
                            else if (relay.operation) terminalRefs.add(relay.operation);
                        }
                    }
                    if (!blockers.size && terminalRefs.size) {
                        const seen = new Set();
                        const keys = [...terminalRefs].flatMap(key => [new ObjectId(key), new RegExp(`^${key}$`, 'i')]);
                        for (const row of await read(names.L2tpOperation, 'status', { _id: { $in: keys } })) {
                            const key = id(row._id);
                            requireProof(terminalRefs.has(key) && !seen.has(key) && l2tpTerminal.includes(row.status));
                            seen.add(key);
                        }
                        requireProof(seen.size === terminalRefs.size);
                    }
                    if (!blockers.size) for (const relay of routed) {
                        const route = routes.get(relay.owner);
                        if (route.uncertain) warn('relay-exit-uncertain', route.card);
                        else if (route.changed) warn(route.warning, route.card);
                    }
                } catch (error) {
                    // An independent dependency already vetoes removal; do
                    // not replace its explanation with an advisory read error.
                    if (!blockers.size) throw error;
                    partial = true;
                }
            } else if (selected.unapplied && withWarnings && !blockers.size) {
                const sources = candidates.filter(relay => relay.owner === selected.from);
                requireProof(sources.length <= 1);
                if (sources[0]?.status === 'installed') {
                    const cards = await readCards(new Set([selected.from]));
                    const card = cards.get(selected.from);
                    requireProof((card.role ?? card.cascadeRole) === 'relay');
                    warn('relay-draft-unchanged', card);
                }
            }
        }
        const dependencies = [...blockers.values()].sort((a, b) => compare(a.kind, b.kind) || compare(a.id, b.id));
        if (withCoverage) return { dependencies, partial };
        return withWarnings ? { dependencies, warnings: warnings.sort((a, b) => compare(a.nodeId, b.nodeId)) } : dependencies;
    }

    async function getDependencies(args) {
        try { return await scan({ linkId: args.linkId, nodeIds: args.nodeIds, session: args.session, nodeDelete: false }); }
        catch { throw fail(UNAVAILABLE); }
    }
    getDependencies.getDependencies = getDependencies;
    getDependencies.inspectDeletePrecheck = async args => {
        try { return await scan({ linkId: args.linkId, nodeIds: args.nodeIds, nodeDelete: false, withCoverage: true }); }
        catch { throw fail(UNAVAILABLE); }
    };
    getDependencies.inspectLinkRemoval = async args => {
        try { return await scan({ linkId: args.linkId, nodeIds: args.nodeIds, session: args.session, nodeDelete: false, withWarnings: true }); }
        catch { throw fail(UNAVAILABLE); }
    };
    getDependencies.assertNodeDeleteDependencies = async args => {
        let dependencies;
        try { dependencies = await scan({ nodeIds: [args.nodeId], session: args.session, nodeDelete: true }); }
        catch { throw fail('REBUILD_NODE_DELETE_UNAVAILABLE'); }
        if (dependencies.length) throw Object.assign(fail('REBUILD_NODE_DEPENDENCIES_IN_USE'), { dependencies });
    };
    return getDependencies;
}

module.exports = { createUnreachableDependencies };
