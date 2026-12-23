'use strict';

const { performance } = require('node:perf_hooks');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { isRebuildEnabled } = require('./rebuildMode');
const { exitRefusalForError, plainName } = require('./rebuildExit');
const { planRemoval, removalRefusalForError } = require('./rebuildRemovalPlan');
const { createUnreachableDependencies } = require('./rebuildUnreachableDependencies');
const { assertRelayDeleteExitsClear } = require('./rebuildNodeDeleteGuard');
const { ACCOUNT_EXIT_ASSIGNED } = require('./rebuildAccountExitGuard');
const { isPristine, pristineStateFields } = require('./rebuildRelayBackendStore');
const { PIN_FIELD } = require('./rebuildExtraInboundExitStore');
const inFlight = require('./rebuildInFlight');

// Native reads of the shipped collections: do not instantiate writable models,
// initialize collections/indexes, load Settings, or resolve a host transport.
const collections = { node: 'hynodes', link: 'cascadelinks', user: 'hyusers',
    state: 'relayl2tpstates', account: 'l2tpusers', group: 'cascaderoutegroups' };
const roleNames = new Set(['standalone', 'portal', 'bridge', 'relay']);
const nodeFields = 'name cascadeRole role type useCustomConfig flag';
const countryFlag = /^\p{RGI_Emoji_Flag_Sequence}(?![\s\S])/v;
const linkFields = 'name portalNode bridgeNode source target rebuildApplied.listener rebuildRelayReserve.nodeId rebuildAppliedRelayReserve.nodeId active rebuildDelete lifecycle';
const compare = (a, b) => (a > b) - (a < b);
const validId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/i.test(value);
const idOf = value => value instanceof ObjectId ? value.toHexString() : validId(value) ? value.toLowerCase() : null;
const refs = ids => ({ $in: ids.flatMap(id => [new ObjectId(id), new RegExp(`^${id}(?![\\s\\S])`, 'i')]) });
const label = (value, fallback) => plainName(value) || fallback;
const requireProof = condition => { if (!condition) throw new Error('Local inventory incomplete'); };
const hasRemovalMarker = row => row.rebuildDelete === true || row.lifecycle != null;
const limit = 64;
const graphLimit = 512;
const assignmentLimit = 10_000;
const knownDependencies = new Set([
    'account-applied-map', 'account-desired-exit', 'dependent-link', 'incident-link', 'l2tp-operation', 'link-removal-pending',
    'node-operation-lock', 'portal-applied-exit', 'portal-desired-exit', 'portal-extra-inbound-exit', 'portal-extra-inbound-main-unproved',
    'relay-account', 'relay-accounts-pending', 'relay-enrollment', 'relay-grant', 'relay-state', 'remote-admission', 'route-group',
    'topology-attempt', 'topology-config-owner', 'topology-execution-enrollment', 'topology-intent', 'topology-operation', 'topology-reservation',
]);
const linkDependencies = new Set(['incident-link', 'dependent-link', 'link-removal-pending', 'portal-applied-exit', 'portal-desired-exit', 'topology-attempt']);
const hostDependencies = new Set(['portal-extra-inbound-exit', 'portal-extra-inbound-main-unproved', 'relay-enrollment',
    'relay-grant', 'remote-admission', 'topology-execution-enrollment']);
// The stock census does not attribute all of these to a specific action or
// prove their outcome. Do not offer a new removal or fallback over such work.
const unresolvedDependencies = new Set(['link-removal-pending', 'l2tp-operation', 'node-operation-lock', 'relay-accounts-pending',
    'remote-admission', 'topology-attempt', 'topology-intent', 'topology-operation', 'topology-reservation']);
const removalPending = 'link-removal-pending';
const emptyChain = (state = 'none') => ({ state, steps: [] });

function reader(db) {
    const deadline = performance.now() + 4500;
    let projectedBytes = 0;
    function options() {
        const remaining = Math.floor(deadline - performance.now());
        requireProof(remaining > 0);
        return { readPreference: 'primary', readConcern: { level: 'majority' }, collation: { locale: 'simple' },
            timeoutMS: remaining, maxTimeMS: remaining };
    }
    async function rows(name, fields, filter, cap = limit) {
        const projection = Object.fromEntries(['_id', ...fields.split(' ').filter(Boolean)].map(key => [key, 1]));
        const cursor = db.collection(name).find(filter, { ...options(), raw: true, projection,
            sort: { _id: 1 }, limit: cap + 1, batchSize: 8 });
        const result = [];
        for await (const bytes of cursor) {
            requireProof(Buffer.isBuffer(bytes) && bytes.length <= 64 * 1024 && result.length < cap);
            projectedBytes += bytes.length;
            requireProof(projectedBytes <= 1024 * 1024);
            const exact = BSON.deserialize(bytes, { promoteValues: false, bsonRegExp: true });
            requireProof(BSON.serialize(exact).equals(bytes));
            result.push(BSON.deserialize(bytes));
        }
        return result;
    }
    // Reuse the raw, read-only stock dependency census in either mode, but
    // share this request's deadline across its sequential native reads.
    const connection = { db: { collection: name => ({ find: (filter, opts) =>
        db.collection(name).find(filter, { ...opts, ...options() }) }) } };
    const model = name => ({ db: connection, collection: { name: collections[name] } });
    const scan = env => createUnreachableDependencies({ Link: model('link'), Node: model('node'),
        State: model('state'), L2tpUser: model('account'), env });
    // Bind the stock planner's read-only phase to the same total budget as
    // the census. No model registration, sessions, project() or node I/O.
    function castIds(filter) {
        if (filter.$or) return { $or: filter.$or.map(castIds) };
        if (!filter._id) return filter;
        const ids = filter._id;
        return { ...filter, _id: typeof ids === 'string' ? new ObjectId(ids)
            : { $in: ids.$in.map(id => new ObjectId(id)) } };
    }
    const planModel = name => ({ find(filter) {
        let fields;
        const query = {
            select(value) { fields = value.replace(/(^| )\+/g, '$1'); return query; },
            read() { return query; },
            readConcern() { return query; },
            maxTimeMS() { return query; }, // rows() sets the smaller remaining budget.
            lean: () => rows(collections[name], fields, castIds(filter), name === 'link' ? graphLimit : limit),
        };
        return query;
    } });
    const planLink = async id => {
        options();
        const { rows: selected } = await planRemoval({ Link: planModel('link'), Node: planModel('node'), removedIds: [id] });
        options();
        requireProof(selected.length === 1 && idOf(selected[0]._id) === id && selected[0].active === true);
    };
    const findOne = (name, filter, projection) => db.collection(name).findOne(filter, { ...options(), projection });
    const witness = name => ({ collection: { findOne: (filter, { projection }) => findOne(collections[name], filter, projection) } });
    const assertRetireExitsClear = id => assertRelayDeleteExitsClear(witness('state'), witness('account'), id);
    return { rows, scan, planLink, assertRetireExitsClear, checkTime: options, findOne,
        assignments: id => db.collection(collections.user).countDocuments({ nodes: refs([id]) },
        { ...options(), limit: assignmentLimit + 1 }) };
}

function edge(row) {
    const id = idOf(row._id);
    requireProof(id);
    const values = [row.portalNode, row.bridgeNode, row.source, row.target,
        row.rebuildApplied?.listener, row.rebuildRelayReserve?.nodeId, row.rebuildAppliedRelayReserve?.nodeId];
    const [from, to, legacyFrom, legacyTo, listener, desiredReserve, appliedReserve] = values.map(idOf);
    const source = from ?? legacyFrom, target = to ?? legacyTo;
    const ends = new Set([from, to, legacyFrom, legacyTo, listener, desiredReserve, appliedReserve].filter(Boolean));
    const invalid = !(source && target) || (from && legacyFrom && from !== legacyFrom) || (to && legacyTo && to !== legacyTo)
        || values.some(value => value != null && !idOf(value));
    const stockEndpoints = !invalid && row.portalNode instanceof ObjectId && row.bridgeNode instanceof ObjectId && source !== target;
    return { id, source, target, ends, invalid, stockEndpoints,
        ordered: stockEndpoints && ends.size === 2,
        active: row.active === true, pending: hasRemovalMarker(row),
        native: row._id instanceof ObjectId, label: label(row.name, id) };
}

function component(edges, kind, id) {
    const byId = new Map(), at = new Map();
    for (const row of edges) {
        requireProof(!byId.has(row.id));
        byId.set(row.id, row);
        for (const end of row.ends) {
            if (!at.has(end)) at.set(end, []);
            at.get(end).push(row);
        }
    }
    const selected = kind === 'link' ? byId.get(id) : null;
    requireProof(kind === 'node' || selected);
    const nodes = kind === 'node' ? new Set([id]) : new Set(selected.ends);
    const members = new Set(selected ? [selected] : []);
    for (const node of nodes) for (const row of at.get(node) ?? []) {
        members.add(row);
        for (const end of row.ends) nodes.add(end);
        requireProof(members.size <= limit && nodes.size <= limit);
    }
    return { selected, nodes, members, byId, edges: [...members].sort((a, b) => compare(a.id, b.id)), incident: at.get(id) ?? [] };
}

function order(edges) {
    if (!edges.length) return emptyChain();
    const ambiguous = emptyChain('ambiguous');
    const next = new Map(), previous = new Set();
    for (const row of edges) {
        if (!row.ordered || !row.native || !row.active || row.pending || next.has(row.source) || previous.has(row.target)) return ambiguous;
        next.set(row.source, row);
        previous.add(row.target);
    }
    const heads = [...next.keys()].filter(id => !previous.has(id));
    if (heads.length !== 1) return ambiguous;
    const steps = [];
    for (let at = heads[0]; next.has(at);) {
        const row = next.get(at);
        steps.push(row.id);
        if (steps.length > edges.length) return ambiguous;
        at = row.target;
    }
    if (steps.length !== edges.length) return ambiguous;
    return { state: 'ordered', steps: steps.reverse() };
}

function actionableChain(graph, kind, dependencies) {
    const plan = order(graph.edges);
    if (plan.state !== 'ordered') return plan;
    if (kind === 'link') return plan.steps.length > 1 ? plan : emptyChain();
    const incident = new Set(graph.incident.map(row => row.id));
    const steps = plan.steps.slice(0, incident.size);
    // A node is not a request to dismantle its whole component. Only offer
    // the incident tail of a proven path; if any intervening downstream link
    // would need to go first (or another dependency remains), offer no order.
    return steps.length && steps.every(id => incident.has(id))
        && dependencies.every(row => row.kind === 'incident-link' && incident.has(row.id))
        ? { state: 'ordered', steps } : emptyChain('ambiguous');
}

async function nodeDependencies(scan, id) {
    try {
        await scan.assertNodeDeleteDependencies({ nodeId: id });
        return [];
    } catch (error) {
        if (error?.code !== 'REBUILD_NODE_DEPENDENCIES_IN_USE' || !Array.isArray(error.dependencies)) throw error;
        return error.dependencies;
    }
}

async function extraInbounds(read, kind, id, incident) {
    const linkIds = kind === 'node' ? incident.map(row => row.id) : [id];
    const selectors = linkIds.length ? [{ 'xray.extraInbounds.exitLinkId': refs(linkIds) }, { [PIN_FIELD]: refs(linkIds) }] : [];
    if (kind === 'node') {
        selectors.push({ 'xray.extraInbounds.relayExitNodeId': refs([id]) }, { _id: refs([id]), $or: [
            { 'xray.extraInbounds': { $elemMatch: { $or: [
                { exitLinkId: { $ne: null } }, { relayExitNodeId: { $ne: null } },
            ] } } },
            { $expr: { $and: [{ $not: [{ $in: [{ $type: `$${PIN_FIELD}` }, ['missing', 'null']] }] },
                { $ne: [`$${PIN_FIELD}`, []] }] } },
        ] });
    }
    return (await read.rows(collections.node, 'name', { $or: selectors })).map(row => {
        const id = idOf(row._id);
        requireProof(id);
        return { kind: 'portal-extra-inbound-exit', id, label: label(row.name, id) };
    });
}

async function inventory({ read, env, kind, id, noteGraph }) {
    const actions = { standard: false, unreachable: false, retire: false, chain: false };
    const [target] = await read.rows(collections[kind], kind === 'node' ? nodeFields : linkFields, { _id: refs([id]) }, 1);
    const result = { version: 1, target: { kind, id, label: label(target?.name, id), presence: target ? 'present' : 'absent' },
        coverage: 'partial', dependencies: [], blockers: [], hosts: [], links: [], chain: emptyChain(),
        clientImpact: { kind: 'unknown' }, actions };
    if (!target) {
        // This exact lookup is not the outcome of any writer. Do not infer
        // absent dependencies or anything about runtime from an absent row.
        result.blockers.push('target-absent');
        return result;
    }

    const rebuild = isRebuildEnabled(env);
    const relay = kind === 'node' && rebuild && target.cascadeRole === 'relay';
    const addBlocker = code => { if (!result.blockers.includes(code)) result.blockers.push(code); };
    const dependencyRows = new Map(), edgesById = new Map(), cards = new Map();
    function addDependency(row) {
        requireProof(knownDependencies.has(row.kind) && validId(row.id));
        const key = `${row.kind}:${row.id}`;
        // A stock reserve witness can use the node as its public anchor. It
        // is still a dependency, but must not turn into a fake graph edge.
        dependencyRows.set(key, { kind: row.kind, id: row.id, label: label(row.label, row.id) });
    }
    if (kind === 'link' && hasRemovalMarker(target)) addDependency({ kind: removalPending, id, label: result.target.label });
    function addHost(row) {
        const id = idOf(row._id);
        requireProof(id && !cards.has(id));
        const rawRole = row.cascadeRole ?? row.role;
        const role = roleNames.has(rawRole) ? rawRole : 'unknown';
        cards.set(id, label(row.name, id));
        result.hosts.push({ id, label: cards.get(id), role, disposition: 'not-verified',
            ...(typeof row.flag === 'string' && countryFlag.test(row.flag) && { flag: row.flag }) });
        requireProof(row._id instanceof ObjectId && (row.cascadeRole == null || row.role == null || row.cascadeRole === row.role));
    }
    let graph, complete = true;
    const incomplete = () => { complete = false; addBlocker('inventory-incomplete'); };
    if (!(target._id instanceof ObjectId) || (kind === 'node' && rebuild
        && (!roleNames.has(target.cascadeRole) || target.role === 'relay' && !relay))) incomplete();
    if (kind === 'node') {
        try { addHost(target); } catch { incomplete(); }
        if (!relay) {
            try {
                const assigned = await read.assignments(id);
                requireProof(Number.isSafeInteger(assigned) && assigned >= 0 && assigned <= assignmentLimit);
                result.clientImpact = { kind: 'assignments', assigned };
            } catch { incomplete(); }
        }
    }
    try {
        graph = component((await read.rows(collections.link, linkFields, {}, graphLimit)).map(edge), kind, id);
        for (const row of graph.edges) {
            edgesById.set(row.id, row.label);
            if (row.pending) addDependency({ kind: removalPending, id: row.id });
            if (row.invalid || !row.native) incomplete();
            if (!row.invalid) result.links.push({ id: row.id, source: row.source, target: row.target, label: row.label });
        }
        for (const row of graph.incident) addDependency({ kind: 'incident-link', id: row.id });
        const peers = [...graph.nodes].filter(node => kind !== 'node' || node !== id);
        if (peers.length) for (const row of await read.rows(collections.node, nodeFields, { _id: refs(peers) })) addHost(row);
        requireProof([...graph.nodes].every(node => cards.has(node)));
        if (kind === 'link') {
            const observed = edge(target);
            requireProof(!observed.invalid && observed.source === graph.selected.source && observed.target === graph.selected.target
                && observed.ends.size === graph.selected.ends.size && [...observed.ends].every(end => graph.selected.ends.has(end))
                && observed.ordered === graph.selected.ordered && observed.active === graph.selected.active
                && observed.pending === graph.selected.pending);
        }
        noteGraph(graph);
    } catch { incomplete(); }

    try {
        const scan = read.scan(env);
        let stock;
        if (kind === 'node') stock = await nodeDependencies(scan, id);
        else {
            requireProof(graph?.selected?.stockEndpoints);
            // Stock ordinary Preview walks its active/tombstone component;
            // the unreachable snapshot also takes inactive and applied
            // references into account. This bounded inventory is a superset,
            // not just the anchor pair and not stock host-side admission.
            const observation = await scan.inspectDeletePrecheck({ linkId: id, nodeIds: [...graph.nodes].sort(compare) });
            stock = observation.dependencies;
            if (observation.partial) incomplete();
        }
        for (const row of stock) addDependency(row);
    } catch { incomplete(); }
    try {
        for (const row of await extraInbounds(read, kind, id, graph?.incident ?? [])) addDependency(row);
    } catch { incomplete(); }
    if (kind === 'node' && rebuild && !relay && complete && !dependencyRows.size) {
        try {
            // The census can omit a not_installed row. Reuse bare DELETE's
            // pristine-state predicate; only the public ID leaves this check.
            const [row] = await read.rows(collections.state, pristineStateFields, { node: refs([id]) }, 1);
            if (!isPristine(row)) addDependency({ kind: 'relay-state', id: idOf(row._id) });
        } catch { incomplete(); }
    }
    if (relay && complete) {
        try { await read.assertRetireExitsClear(id); }
        catch (error) {
            if (error?.code === ACCOUNT_EXIT_ASSIGNED) addBlocker('retire-preview-unavailable');
            else incomplete();
        }
    }

    const dependencies = [...dependencyRows.values()].sort((a, b) => compare(a.kind, b.kind) || compare(a.id, b.id));
    if (dependencies.length > limit) incomplete();
    const shown = dependencies.slice(0, limit);
    const groupIds = shown.filter(row => row.kind === 'route-group').map(row => row.id);
    let groups = new Map();
    if (groupIds.length) {
        try {
            groups = new Map((await read.rows(collections.group, 'name', { _id: refs(groupIds) }))
                .map(row => [idOf(row._id), label(row.name, idOf(row._id))]));
        } catch { /* Labels are display-only; stable IDs remain usable. */ }
    }
    result.dependencies = shown.map(row => ({ ...row, label: (linkDependencies.has(row.kind) ? edgesById.get(row.id)
        : hostDependencies.has(row.kind) ? cards.get(row.id) : row.kind === 'route-group' ? groups.get(row.id) : undefined) ?? row.label }));
    result.hosts.sort((a, b) => compare(a.id, b.id));
    const unresolved = dependencies.some(row => unresolvedDependencies.has(row.kind));
    let standardLink = kind === 'link' && (!rebuild || graph?.selected.active);
    if (graph?.edges.length && rebuild) {
        result.chain = complete && !unresolved ? actionableChain(graph, kind, dependencies) : emptyChain('ambiguous');
        if (complete && !unresolved) {
            const checked = new Map();
            async function permitted(candidate) {
                if (checked.has(candidate)) return checked.get(candidate);
                try {
                    await read.planLink(candidate);
                    checked.set(candidate, true);
                    return true;
                } catch (error) {
                    // An expired read is incomplete even if its late result
                    // was a typed stock refusal.
                    read.checkTime();
                    if (error?.code !== 'REBUILD_EXIT_IN_USE') throw error;
                    checked.set(candidate, false);
                    const portalNames = (exitRefusalForError(error)?.portalNames ?? [removalRefusalForError(error)?.nodeName])
                        .map(plainName).filter(name => name && !validId(name)).slice(0, 4);
                    (result.exitRefusals ??= []).push({ linkId: candidate, portalNames });
                    return false;
                }
            }
            try {
                const steps = result.chain.steps;
                let first = 0;
                while (first < steps.length && !(await permitted(steps[first]))) first++;
                if (steps.length) result.chain = first < steps.length
                    ? { state: 'ordered', steps: steps.slice(first) } : emptyChain('ambiguous');
                if (standardLink) standardLink = await permitted(id);
            } catch (error) {
                if (error?.code === 'REBUILD_LINK_CHANGED') {
                    complete = false;
                    addBlocker('inventory-changed');
                } else incomplete();
                result.chain = emptyChain('ambiguous');
            }
            if (result.exitRefusals?.length) addBlocker('exit-in-use');
        }
    }
    if (dependencies.some(row => row.kind === removalPending)) addBlocker(removalPending);
    if (kind === 'node' && dependencies.length) addBlocker('bare-delete-dependencies');
    if (relay && !unresolved) {
        addBlocker('retire-required');
        if (target.type !== 'xray' || ![undefined, null, false].includes(target.useCustomConfig)) addBlocker('retire-preview-unavailable');
    }
    if (kind === 'link') {
        if (rebuild && graph && !graph.selected.active) addBlocker('link-preview-unavailable');
        if (!unresolved && rebuild && env.C3_REBUILD_REMOVE_UNREACHABLE === '1' && dependencies.length) addBlocker('unreachable-dependencies');
    }
    // These flags offer UI handoffs only. No common snapshot, owner lock,
    // Preview token, runtime observation or mutation outcome is established here.
    if (complete) result.coverage = 'complete';
    if (complete && !unresolved) {
        // Classic has its own confirmation and revision check. For an
        // ordinary Rebuild handoff the exact link must be a live anchor.
        actions.standard = kind === 'link' ? !!standardLink : !relay && dependencies.length === 0;
        actions.retire = relay && !result.blockers.includes('retire-preview-unavailable');
        actions.unreachable = kind === 'link' && actions.standard && rebuild
            && env.C3_REBUILD_REMOVE_UNREACHABLE === '1' && dependencies.length === 0;
        actions.chain = rebuild && result.chain.state === 'ordered';
        // The successful bare writer only changes panel records. Do not
        // use that description for a blocked/unproved card or as a
        // statement about what is installed on a server.
        if (kind === 'node' && actions.standard) result.hosts.find(host => host.id === id).disposition = 'panel-only';
    }
    return result;
}


function block(result, code) {
    if (!result.blockers.includes(code)) result.blockers.unshift(code);
    if (code === 'inventory-incomplete' || code === 'inventory-changed') result.coverage = 'partial';
    for (const key of Object.keys(result.actions)) result.actions[key] = false;
    for (const host of result.hosts) if (host.disposition === 'panel-only') host.disposition = 'not-verified';
}

async function inspectDeletePrecheck({ db, env, kind, id, owner, reply }) {
    const read = reader(db);
    // Query equality can also match an array element. Ignore only the
    // scalar boolean produced by the stock telemetry lock writer.
    const lock = async () => await read.findOne('c3_rebuild_locks', {
        $expr: { $ne: [{ $ifNull: ['$healthOnly', false] }, true] },
    }, { _id: 1 }) !== null;
    const first = inFlight.capture();
    const firstLock = await lock().catch(() => undefined);
    let graph;
    const result = await inventory({ read, env, kind, id, noteGraph: value => { graph = value; } });
    const matches = ({ nodes, link }) => {
        if (!graph) return true;
        const edge = graph.byId.get(link);
        if (edge && graph.members.has(edge)) return true;
        if (nodes?.size) return [...nodes].some(node => graph.nodes.has(node));
        // An anchor still present in this census can locate its group. A
        // vanished/unproved source alone cannot prove disjointness.
        return !edge || edge.invalid;
    };
    const before = first(owner, matches);
    const middle = inFlight.snapshot(owner, matches);
    const own = middle.own;
    let operation;
    if (own?.status === 'apply') operation = { id: own.id, status: own.status };
    if (own?.status === 'journal' && own.binding && inFlight.ownsJournal(own.observer)) {
        try {
            const row = await read.findOne('rebuild_operations', { _id: own.id, binding: own.binding, kind: own.kind },
                { expiresAt: 1, status: 1 });
            if (row?.expiresAt instanceof Date && row.expiresAt > new Date() && ['running', 'unknown'].includes(row.status)) {
                operation = { id: own.id, status: own.status };
            }
        } catch { /* A status link is optional, and must be known to exist. */ }
    }
    const lastLock = await lock().catch(() => undefined);
    const after = inFlight.snapshot(owner, matches);
    if (firstLock === undefined || lastLock === undefined || [before, middle, after].some(row => row.code === 'inventory-incomplete')) {
        block(result, 'inventory-incomplete');
    } else if (after.code || lastLock) {
        block(result, after.code ?? 'operation-running');
        if (operation && middle.generation === after.generation && after.own?.id === operation.id) result.operation = operation;
    } else if (before.code || middle.code || firstLock || before.generation !== after.generation) {
        block(result, 'inventory-changed');
    }
    // Write the advisory response in this turn of the event loop, without a
    // promise hop between the last generation sample and serialization.
    return reply ? reply(result) : result;
}

module.exports = { validId, inspectDeletePrecheck };
