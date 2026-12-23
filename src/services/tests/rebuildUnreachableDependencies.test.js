'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mongo: { BSON, ObjectId, Binary } } = require('mongoose');
const { createUnreachableDependencies } = require('../rebuildUnreachableDependencies');
const models = {
    Link: require('../../models/cascadeLinkModel'),
    Node: require('../../models/hyNodeModel'),
    State: require('../../modules/relay-l2tp/models/relayL2tpStateModel'),
    L2tpUser: require('../../modules/relay-l2tp/models/l2tpUserModel'),
};
const refs = Object.fromEntries(Object.entries(models).map(([key, model]) => [key, model.collection.name]));
const groups = require('../../modules/relay-l2tp/models/cascadeRouteGroupModel').collection.name;
const operations = require('../../modules/relay-l2tp/models/topologyOperationModel').collection.name;
const intents = require('../../modules/relay-l2tp/models/topologyCreateIntentModel').collection.name;
const jobs = require('../../modules/relay-l2tp/models/l2tpOperationModel').collection.name;
const admissions = require('../../modules/relay-l2tp/models/remoteAdmissionModel').collection.name;
const topology = require('../../modules/relay-l2tp/models/cascadeTopologyStateModel').collection.name;
const configOwners = require('../../models/topologyConfigOwnerModel').collection.name;
const enrollments = require('../../modules/relay-l2tp/models/topologyExecutionEnrollmentModel').collection.name;
const operationLocks = require('../../modules/relay-l2tp/models/nodeOperationLockModel').collection.name;
const directory = require('../rebuildRelayDirectory').collectionName;
const { GRANTS, RETIRED } = require('../rebuildRelayGrantStore');
const oid = n => new ObjectId(n.toString(16).padStart(24, '0'));
const [linkId, relay, exit, portal, ingress, other, reroute, secondRelay] = [161, 162, 163, 164, 165, 166, 167, 168].map(oid);
const row = (_id, portalNode, bridgeNode, extra) => ({ _id, portalNode, bridgeNode, ...extra });
const selected = row(linkId, relay, exit);
const pin = { nodeId: exit, relayGeo: false };
const wants = { linkId, nodeIds: [relay, exit] };
const unavailable = { code: 'REBUILD_UNREACHABLE_DEPENDENCIES_UNAVAILABLE' };
const nodeInUse = 'REBUILD_NODE_DEPENDENCIES_IN_USE';
const secret = 'fixture-secret-must-not-escape';

function project(value, paths) {
    if (Array.isArray(value)) return value.map(row => project(row, paths));
    if (!value || Object.getPrototypeOf(value) !== Object.prototype) return value;
    return Object.fromEntries(Object.entries(value).flatMap(([key, field]) => {
        if (paths.includes(key)) return [[key, field]];
        const nested = paths.filter(path => path.startsWith(`${key}.`)).map(path => path.slice(key.length + 1));
        return nested.length ? [[key, project(field, nested)]] : [];
    }));
}

function matches(doc, filter) {
    const equal = (a, b) => a instanceof ObjectId && b instanceof ObjectId ? a.equals(b) : a === b;
    function expr(term) {
        if (typeof term === 'string' && term.startsWith('$')) return doc[term.slice(1)];
        if (term === null || typeof term !== 'object' || Array.isArray(term)) return term;
        if (term.$type) return Object.hasOwn(doc, term.$type.slice(1)) ? typeof expr(term.$type) : 'missing';
        if (term.$eq) return equal(...term.$eq.map(expr));
        if (term.$not) return !expr(term.$not[0]);
        if (term.$in) return expr(term.$in[1]).includes(expr(term.$in[0]));
        if (term.$and) return term.$and.every(expr);
        if (term.$or) return term.$or.some(expr);
        assert.fail('unexpected aggregation expression');
    }
    return Object.entries(filter).every(([key, value]) => {
        if (key === '$expr') return expr(value);
        if (Object.hasOwn(value, '$exists')) return Object.hasOwn(doc, key) === value.$exists;
        if (value.$in) return [doc[key]].flat().some(field => value.$in.some(candidate => candidate instanceof RegExp
            ? typeof field === 'string' && candidate.test(field) : equal(field, candidate)));
        return equal(doc[key], value);
    });
}

function harness(seed = {}, env = {}) {
    let reads = 0;
    const client = {};
    const data = { [refs.Link]: [selected], [refs.Node]: cards, ...seed };
    const session = { client, inTransaction: () => true, transaction: { options: { readConcern: { level: 'snapshot' } } },
        data: Object.fromEntries(Object.entries(data).map(([name, rows]) => [name, rows.slice()])) };
    const calls = [];
    const fault = {};
    const native = { collection(name) {
        assert.ok([...Object.values(refs), groups, operations, intents, jobs, admissions, topology, directory, GRANTS, RETIRED,
            configOwners, enrollments, operationLocks].includes(name));
        return { find(filter, options) {
            assert.equal(options.raw, true);
            assert.equal(options.collation.locale, 'simple');
            assert.ok(options.timeoutMS > 0);
            assert.ok(options.limit > 0);
            assert.equal(options.projection._id, 1);
            assert.ok(!Object.keys(options.projection).some(key => /password|envelope|candidate|^ssh/i.test(key)));
            if (options.session) {
                assert.equal(options.session, session);
                assert.ok(!Object.hasOwn(options, 'readConcern'));
            } else {
                assert.equal(options.readPreference, 'primary');
                assert.deepEqual(options.readConcern, { level: 'majority' });
            }
            calls.push({ name, filter, projection: options.projection, session: options.session });
            return { async *[Symbol.asyncIterator]() {
                assert.equal(reads++, 0, 'never overlap operations on the caller session');
                try {
                    await Promise.resolve();
                    if (fault.name === name && (!fault.when || fault.when(options))) {
                        if (fault.error) throw fault.error;
                        yield* fault.reply;
                        return;
                    }
                    const source = (options.session?.data ?? data)[name] ?? [];
                    yield* source.filter(doc => Buffer.isBuffer(doc) || matches(doc, filter)).slice(0, options.limit).map(doc => {
                        if (Buffer.isBuffer(doc)) return doc;
                        return BSON.serialize(project(doc, Object.keys(options.projection)));
                    });
                } finally { reads--; }
            } };
        } };
    } };
    const db = { db: native, getClient: () => client };
    const injected = Object.fromEntries(Object.entries(refs).map(([key, name]) => [key, { db, collection: { name } }]));
    const scan = createUnreachableDependencies({ ...injected, env });
    return { scan, session, data, calls, fault, injected };
}
const blocker = (kind, id) => ({ kind, id: String(id).toLowerCase() });

const relayState = { _id: oid(21), node: relay, status: 'installed', desiredState: 'installed',
    routingMode: 'follow-relay', routingVersion: 1 };
const card = (_id, name, cascadeRole) => ({ _id, name, cascadeRole, type: 'xray', active: true, password: secret });
const cards = [card(relay, 'Relay A', 'relay'), card(exit, 'Bridge', 'bridge'), card(other, 'Fallback', 'bridge'),
    card(secondRelay, 'Relay B', 'relay'), card(portal, 'Portal', 'portal')];
const applied = (link, priority = 100) => ({ ...link, priority, active: true, status: 'offline', mode: 'reverse',
    rebuildApplied: { mode: 'reverse', protocol: 'vless', listener: link.portalNode, port: 20443, uuid: String(link._id) } });
const draft = { ...selected, active: true, status: 'pending', rebuildApplied: null };
const assessment = (links, state = [relayState], extra = {}) => harness({ [refs.Link]: links, [refs.State]: state, [refs.Node]: cards, ...extra });
const warning = (kind, nodeId = relay, nodeName = 'Relay A') => ({ kind, nodeId: String(nodeId), nodeName });
const scoped = { ...wants, nodeIds: cards.map(row => row._id) };

test('never-applied draft at an installed source only reports draft unchanged; another installed relay in the component does not root it', async () => {
    const f = assessment([draft, applied(row(ingress, relay, other)), applied(row(reroute, secondRelay, other))],
        [relayState, { ...relayState, _id: oid(22), node: secondRelay }]);
    assert.deepEqual(await f.scan(scoped), []);
    assert.deepEqual(await f.scan.inspectLinkRemoval(scoped), { dependencies: [], warnings: [warning('relay-draft-unchanged')] });
    const connected = assessment([draft, applied(row(ingress, relay, other)), applied(row(reroute, secondRelay, other))],
        [{ ...relayState, node: secondRelay }]);
    assert.deepEqual(await connected.scan.inspectLinkRemoval(scoped), { dependencies: [], warnings: [] });
});

test('never-applied draft still has independent protected checks (dependent-link, route-group and pending operation)', async () => {
    const f = assessment([draft, applied(row(ingress, portal, relay))], [{ ...relayState, status: 'installing', operationId: oid(51) }],
        { [groups]: [{ _id: oid(50), paths: [{ linkIds: [linkId] }] }], [jobs]: [{ _id: oid(51), node: relay, status: 'running' }] });
    assert.deepEqual(await f.scan(scoped), [blocker('dependent-link', ingress), blocker('l2tp-operation', oid(51)), blocker('route-group', oid(50))]);
});

test('applied sole exit is lost; a real lower-priority fallback is retained, and removing an unused fallback has no warning', async () => {
    const fallback = applied(row(ingress, relay, other), 200);
    const unappliedFallback = { ...fallback, rebuildApplied: null, status: 'pending' };
    for (const [links, warnings] of [
        [[applied(selected)], [warning('relay-exit-lost')]],
        [[applied(selected), unappliedFallback], [warning('relay-exit-retained')]],
        [[applied(selected), fallback], [warning('relay-exit-retained')]],
        [[applied(selected, 300), fallback], []],
    ]) {
        const { scan } = assessment(links);
        assert.deepEqual(await scan(scoped), []);
        assert.deepEqual(await scan.inspectLinkRemoval(scoped), { dependencies: [], warnings });
    }
});

test('geo-only selected exit warns only for an applicable unshadowed branch', async () => {
    const geoRouting = { enabled: true, domains: ['example'], geoip: [] };
    const geo = { ...applied(selected), geoRouting };
    const fallback = applied(row(ingress, relay, other), 90);
    assert.deepEqual(await assessment([geo, fallback]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [warning('relay-exit-retained')],
    });
    assert.deepEqual(await assessment([geo, { ...fallback, geoRouting }]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [],
    });
});

test('transitional state blocks for either physical end or a selected applied route, not a merely possible upstream route', async () => {
    const state = blocker('relay-state', relayState._id);
    for (const node of [relay, exit]) {
        assert.deepEqual(await assessment([applied(selected)], [{ ...relayState, node, status: 'removing' }]).scan(scoped), [state]);
    }
    const transit = applied(row(ingress, secondRelay, relay), 200);
    const preferred = applied(row(reroute, secondRelay, other), 100);
    const upstream = [{ ...relayState, node: secondRelay, status: 'installing' }];
    // The independent dependent-link blocker is deliberately not overridden.
    assert.deepEqual(await assessment([applied(selected), transit, preferred], upstream).scan(scoped), [blocker('dependent-link', ingress)]);
    assert.deepEqual(await assessment([applied(selected), transit], upstream).scan(scoped), [blocker('dependent-link', ingress), state]);
    assert.deepEqual(await assessment([applied(selected)], [{ ...relayState, status: 'not_installed' }]).scan(scoped), []);
});

test('a late route read failure preserves stock refusal bytes and marks only advisory coverage partial', async () => {
    const transit = applied(row(ingress, secondRelay, relay), 200);
    const f = assessment([applied(selected), transit], [{ ...relayState, node: secondRelay, status: 'installing' }]);
    f.fault.name = refs.Node;
    let hits = 0;
    f.fault.when = ({ projection }) => { if (projection.active !== 1) return false; hits++; return true; };
    f.fault.error = new Error(secret);
    const dependencies = [blocker('dependent-link', ingress)];
    assert.equal(JSON.stringify(await f.scan(scoped)), JSON.stringify(dependencies));
    assert.equal(JSON.stringify(await f.scan.inspectLinkRemoval(scoped)), JSON.stringify({ dependencies, warnings: [] }));
    assert.equal(hits, 2);
    assert.deepEqual(await f.scan.inspectDeletePrecheck(scoped), { dependencies, partial: true });
    assert.equal(hits, 3);
});

test('an unfinished referenced operation adds relay-state plus the original operation blocker; terminal history does neither', async () => {
    const operationId = oid(51), state = [{ ...relayState, operationId }];
    for (const status of ['running', ['succeeded'], 'succeeded', 'failed', 'rolled_back', 'cancelled']) {
        const { scan } = assessment([applied(selected)], state, { [jobs]: [{ _id: operationId, node: secondRelay, status }] });
        assert.deepEqual(await scan(scoped), status !== 'running' && !Array.isArray(status) ? [] :
            [blocker('l2tp-operation', operationId), blocker('relay-state', relayState._id)]);
    }
    await assert.rejects(assessment([applied(selected)], state).scan(scoped), unavailable);
});

test('removing an applied default exit warns about partial loss when only the geo branch survives', async () => {
    const geo = { ...applied(row(ingress, relay, other)), geoRouting: { enabled: true, domains: ['example'], geoip: [] } };
    assert.deepEqual(await assessment([applied(selected), geo]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [warning('relay-exit-partial')],
    });
});

test('removing an applied default exit does not count the PPP-blocked private geo branch as internet egress', async () => {
    const geo = { ...applied(row(ingress, relay, other)), geoRouting: { enabled: true, domains: [], geoip: ['private'] } };
    assert.deepEqual(await assessment([applied(selected), geo]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [warning('relay-exit-lost')],
    });
});

test('an unapplied edit on a proven limb leaves a warning, not a veto for a steady relay or a false route promise', async () => {
    const edited = { ...applied(selected), status: 'pending', rebuildDesiredEdited: true };
    assert.deepEqual(await assessment([edited]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [warning('relay-exit-uncertain')],
    });
    assert.deepEqual(await assessment([edited], [{ ...relayState, status: 'removing' }]).scan.inspectLinkRemoval(scoped), {
        dependencies: [blocker('relay-state', relayState._id)], warnings: [],
    });
});

test('missing node inventory still fails closed', async () => {
    await assert.rejects(assessment([applied(selected)], [relayState], { [refs.Node]: [cards[0]] }).scan.inspectLinkRemoval(scoped), unavailable);
});

test('follow-relay uses stock choices despite a retained group reference; legacy state without group authority is unproved', async () => {
    const active = applied(selected);
    assert.deepEqual(await assessment([active], [{ ...relayState, routeGroup: oid(50) }]).scan.inspectLinkRemoval(scoped), {
        dependencies: [], warnings: [warning('relay-exit-lost')],
    });
    const { routingMode, routingVersion, ...legacy } = relayState;
    await assert.rejects(assessment([active], [legacy]).scan.inspectLinkRemoval(scoped), unavailable);
    const group = { _id: oid(50), paths: [{ pathKey: 'primary', linkIds: [linkId] }] };
    const grouped = { ...legacy, node: secondRelay, routeGroup: group._id, activePathKey: 'primary', status: 'removing' };
    assert.deepEqual(await assessment([active], [grouped], { [groups]: [group] }).scan(scoped), [
        blocker('relay-state', grouped._id), blocker('route-group', group._id),
    ]);
});

test('a sparse state for an explicitly applied limb cannot establish steady status', async () => {
    assert.deepEqual(await assessment([applied(selected)], [{ _id: relayState._id, node: relay }]).scan(scoped), [
        blocker('relay-state', relayState._id),
    ]);
});

test('a missing selected receipt cannot prove either an applied relay block or a draft', async () => {
    const historical = applied(selected);
    delete historical.rebuildApplied;
    await assert.rejects(assessment([historical], [{ ...relayState, status: 'removing' }]).scan(scoped), unavailable);
    await assert.rejects(assessment([historical]).scan.inspectLinkRemoval(scoped), unavailable);
});

test('a fallback without an exact applied receipt cannot promise an exit', async () => {
    const fallback = applied(row(ingress, relay, other), 200);
    delete fallback.rebuildApplied;
    await assert.rejects(assessment([applied(selected), fallback]).scan.inspectLinkRemoval(scoped), unavailable);
});

test('nodeDelete retains the original installed and desired-state guard and never reads warning cards', async () => {
    for (const row of [relayState, { ...relayState, status: 'not_installed' }]) {
        const { scan, calls } = assessment([], [row]);
        await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: relay }), {
            code: nodeInUse, dependencies: [blocker('relay-state', row._id)],
        });
        assert.ok(!calls.some(call => call.name === refs.Node));
    }
});

test('stock absence, explicit null, empty map and password-only directory are not dependencies', async () => {
    const { scan, calls } = harness({ [refs.Link]: [selected, row(other, oid(81), oid(82), { active: false, rebuildApplied: null })],
        [refs.State]: [{ _id: oid(12), node: relay, status: 'not_installed', rebuildAppliedAccountMap: [] }],
        [refs.L2tpUser]: [{ _id: oid(13), relayNode: relay, rebuildExit: null, passwordEncrypted: secret }],
        [directory]: [{ _id: 'directory', accounts: [{ id: String(exit), passwordEncrypted: secret }] }],
        [groups]: [{ _id: oid(15), paths: [{ linkIds: [] }] }],
        [topology]: [{ _id: 'singleton', replacementEpoch: 4, classicLifecycleLastSettlement: { linkId } }],
    });
    assert.deepEqual(await scan(wants), []);
    assert.ok(calls.some(call => call.name === refs.Link));
    assert.ok(calls.some(call => call.name === directory));
    assert.ok(calls.every(call => call.session === undefined));
});

test('applied portal selector survives desired removal, inactive ingress and absent receipt', async () => {
    const { scan } = harness({ [refs.Link]: [selected, row(ingress, portal, relay,
        { active: false, rebuildExit: null, rebuildAppliedExit: pin })] });
    assert.deepEqual(await scan(wants), [blocker('portal-applied-exit', ingress)]);
});

test('panel-only removal of a direct extra-inbound exit requires both a clear selector and proof of no applied reference', async () => {
    const direct = { ...draft, portalNode: portal };
    const portalCard = cards.find(c => c._id === portal);
    const scanFor = (link, portalExtras, wrongOwnerExtras = []) => assessment([link], [], {
        [refs.Node]: cards.map(card => ({ ...card, xray: { extraInbounds: card === portalCard ? portalExtras : wrongOwnerExtras } })),
    }).scan.inspectLinkRemoval({ ...scoped, linkId });
    const extra = { exitLinkId: linkId, realityPrivateKey: secret };
    assert.deepEqual(await scanFor(direct, [extra]), { dependencies: [blocker('portal-extra-inbound-exit', portal)], warnings: [] });
    assert.deepEqual(await scanFor(direct, [{ exitLinkId: null }], [extra]), { dependencies: [], warnings: [] });
    assert.deepEqual(await scanFor(applied(direct), []), { dependencies: [blocker('portal-extra-inbound-main-unproved', portal)], warnings: [] });
    const legacy = applied(direct);
    delete legacy.rebuildApplied;
    assert.deepEqual(await scanFor(legacy, []), { dependencies: [blocker('portal-extra-inbound-main-unproved', portal)], warnings: [] });
});

test('panel-only removal sees a downstream extra-inbound pin on a non-endpoint portal', async () => {
    const owner = { _id: portal, rebuildExtraInboundRelayExitPins: [String(linkId)] };
    const inventory = cards.filter(row => row._id !== portal);
    const { scan, calls } = assessment([draft], [], { [refs.Node]: [...inventory, owner] });
    const result = await scan.inspectLinkRemoval(scoped);
    assert.ok(result.dependencies.some(row => row.kind === 'portal-extra-inbound-exit' && row.id === String(portal)));
    const guardRead = calls.find(row => row.filter.rebuildExtraInboundRelayExitPins);
    assert.deepEqual(guardRead.projection, { _id: 1 });
});

test('a legacy applied selector continues to root other guards without proving a physical limb', async () => {
    const { scan } = harness({ [refs.Link]: [selected, row(ingress, secondRelay, relay,
        { active: false, rebuildApplied: null, rebuildAppliedExit: { nodeId: other } })],
    [refs.L2tpUser]: [{ _id: oid(44), relayNode: secondRelay, rebuildExit: pin }] });
    assert.deepEqual(await scan(wants), [blocker('account-desired-exit', oid(44))]);
});

test('desired portal path crosses transit and includes requested geo suffix', async () => {
    const entry = row(ingress, portal, secondRelay, { rebuildExit: { nodeId: other, relayGeo: true } });
    const { scan } = harness({ [refs.Link]: [{ ...selected, geoRouting: { enabled: true } }, entry,
        row(oid(16), secondRelay, relay), row(reroute, relay, other)] });
    assert.ok((await scan(wants)).some(x => x.kind === 'portal-desired-exit' && x.id === String(ingress)));
});

test('legacy and catalog-backed replicas block independently of enabled, sync or password; applied maps outlive rows', async () => {
    for (const catalog of [[], [{ _id: 'directory', accounts: [{ id: String(other), passwordEncrypted: secret }] }]]) {
        const { scan } = harness({ [directory]: catalog, [refs.L2tpUser]: [{ _id: other, relayNode: String(relay).toUpperCase(),
            rebuildExit: { ...pin, nodeId: String(exit).toUpperCase() }, enabled: false, passwordEncrypted: secret }],
        [refs.State]: [{ _id: oid(21), node: relay, rebuildAppliedAccountMap: [{ ipAddress: '192.0.2.3', port: 26001 }] }] });
        const blockers = await scan(wants);
        assert.deepEqual(blockers, [blocker('account-applied-map', oid(21)), blocker('account-desired-exit', other)]);
        assert.ok(!JSON.stringify(blockers).includes(secret));
    }
});

test('route groups retain disabled paths; dependent ingress and stock terminal IDs remain distinct', async () => {
    const { scan } = harness({ [refs.Link]: [selected, row(ingress, portal, relay), row(other, relay, oid(29))],
        [groups]: [{ _id: oid(18), paths: [{ enabled: false, linkIds: [String(linkId).toUpperCase()] }] }] });
    assert.deepEqual(await scan(wants), [blocker('dependent-link', ingress), blocker('route-group', oid(18))]);
});

test('pending scopes cover classic topology singleton, intents, jobs, admissions and account fence', async () => {
    const { scan } = harness({ [topology]: [{ _id: 'singleton', classicLifecycleAttempt: { linkId: other,
        baselineLinkIds: [String(linkId)], nodeIds: [String(oid(90)), String(oid(91))] } }],
    [intents]: [{ _id: oid(50), status: 'waiting', linkId }],
    [operations]: [{ _id: oid(51), status: 'rolling_back', oldPathLinkIds: [String(linkId).toUpperCase()] },
        { _id: oid(90), status: 'succeeded', linkId }, { _id: oid(91), status: 'queued', nodeIds: [String(oid(92))],
            resourceNodeIds: [String(oid(92))] }],
    [jobs]: [{ _id: oid(52), status: 'running', node: relay }],
    [admissions]: [{ _id: '87591698-e715-4343-b7b5-f47f33783a10', phase: 'recovery_required', nodeId: String(exit) },
        { _id: '87591698-e715-4343-b7b5-f47f33783a11', phase: 'completed', nodeId: String(exit) }],
    [directory]: [{ _id: 'pending', intentId: secret }] });
    assert.deepEqual(await scan(wants), [blocker('l2tp-operation', oid(52)), blocker('relay-accounts-pending', linkId),
        blocker('remote-admission', exit), blocker('topology-attempt', other), blocker('topology-intent', oid(50)),
        blocker('topology-operation', oid(51))]);
});

test('a shared applied tunnel identity on another component yields only a dependent link ID', async () => {
    const identity = '87591698-e715-4343-b7b5-f47f33783a10';
    const { scan } = harness({ [refs.Link]: [
        { ...selected, tunnelUuid: identity.toUpperCase() },
        row(other, oid(81), oid(82), { active: false, rebuildApplied: { listener: oid(81), uuid: identity } }),
    ] });
    assert.deepEqual(await scan(wants), [blocker('dependent-link', other)]);
});

test('projected operation snapshots, installed paths and malformed terminal arrays cannot hide pending references', async () => {
    const { scan } = harness({ [operations]: [
        { _id: oid(101), status: 'preparing', baselineTopology: { links: [{ id: linkId, tunnelUuid: secret }] } },
        { _id: oid(102), status: 'queued', installedPath: { oldPathLinkIds: [String(linkId).toUpperCase()] } },
        { _id: oid(103), status: ['succeeded'], nodes: [{ node: exit, candidate: secret }] },
        { _id: oid(104), status: 'succeeded', nodes: [{ node: exit, candidate: secret }] },
    ] });
    const observed = await scan(wants);
    assert.deepEqual(observed, [101, 102, 103].map(n => blocker('topology-operation', oid(n))));
    assert.ok(observed.every(({ id }) => /^[a-f0-9]{24}$/.test(id)));
});

test('terminal topology operations still block in scope unless admission is released or a legacy marker is absent', async () => {
    const { scan } = harness({ [operations]: [
        { _id: oid(101), status: 'failed', heldTopologyAdmission: true, resourceNodeIds: [exit] },
        { _id: oid(102), status: 'rolled_back', heldTopologyAdmission: true, linkId },
        { _id: oid(103), status: 'succeeded', heldTopologyAdmission: true, nodes: [{ node: exit }] },
        { _id: oid(104), status: 'succeeded', heldTopologyAdmission: false, resourceNodeIds: [exit] },
        { _id: oid(105), status: 'failed', resourceNodeIds: [exit] },
        { _id: oid(106), status: 'failed', heldTopologyAdmission: true, resourceNodeIds: [other] },
        { _id: oid(107), status: 'succeeded', heldTopologyAdmission: [false], resourceNodeIds: [exit] },
        { _id: oid(108), status: 'failed', heldTopologyAdmission: null, resourceNodeIds: [exit] },
        { _id: oid(109), status: 'queued', heldTopologyAdmission: false, resourceNodeIds: [exit] },
    ] });
    assert.deepEqual(await scan(wants), [101, 102, 103, 107, 108, 109].map(n => blocker('topology-operation', oid(n))));
});

test('snapshot uses the identical active session all the way through and sees late rows on a fresh scan', async () => {
    const { scan, calls, session, data } = harness({ [refs.L2tpUser]: [] });
    data[refs.L2tpUser].push({ _id: other, relayNode: relay, rebuildExit: pin });
    assert.deepEqual(await scan({ ...wants, session }), []);
    assert.ok(calls.length > 3 && calls.every(call => call.session === session));
    assert.deepEqual(await scan(wants), [blocker('account-desired-exit', other)]);
    for (const bad of [null, {}, { ...session, client: {} }, { ...session, inTransaction: () => false },
        { ...session, transaction: { options: { readConcern: { level: 'majority' } } } }]) {
        await assert.rejects(scan({ ...wants, session: bad }), unavailable);
    }
});

test('missing target, conflicting aliases, BSON Undefined, wrong shapes and malformed reads fail closed', async () => {
    const undefinedExit = BSON.serialize({ _id: other, relayNode: relay, rebuildExit: null });
    undefinedExit[undefinedExit.indexOf(Buffer.from('rebuildExit\0')) - 1] = 0x06;
    assert.equal(BSON.deserialize(undefinedExit).rebuildExit, undefined);
    for (const seed of [{ [refs.Link]: [] }, { [refs.Link]: [{ ...selected, source: other }] },
        { [refs.Link]: [selected, row(ingress, portal, relay, { rebuildExit: [null] })] },
        { [refs.L2tpUser]: [undefinedExit] },
        { [refs.L2tpUser]: [{ _id: other, relayNode: relay, rebuildExit: new Binary(exit.id) }] },
        { [refs.State]: [{ _id: other, node: relay, rebuildAppliedAccountMap: null }] }]) {
        await assert.rejects(harness(seed).scan(wants), unavailable);
    }
    for (const reply of [undefined, null, [selected], [Buffer.alloc(5)]]) {
        const { scan, fault } = harness();
        Object.assign(fault, { name: groups, reply });
        await assert.rejects(scan(wants), unavailable);
    }
    const { scan, fault } = harness();
    Object.assign(fault, { name: directory, error: new Error(secret) });
    await assert.rejects(scan(wants), err => err.code === unavailable.code && !err.cause && !err.stack.includes(secret));
});

test('node guard rechecks remaining inactive/tombstoned, alias, applied-listener and reverse exit refs', async () => {
    const { scan, session, calls } = harness({ [refs.Link]: [row(ingress, portal, relay, { rebuildExit: pin, rebuildAppliedExit: pin }),
        row(reroute, portal, relay, { active: false, source: String(exit).toUpperCase(), rebuildDelete: true }),
        row(other, portal, relay, { bridgeNode: relay, rebuildApplied: { listener: exit, uuid: secret } })],
    [refs.L2tpUser]: [{ _id: oid(45), relayNode: relay, rebuildExit: pin }] });
    await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: exit, session }), error => {
        assert.equal(error.code, nodeInUse);
        assert.deepEqual(error.dependencies, [blocker('account-desired-exit', oid(45)), blocker('incident-link', other),
            blocker('incident-link', reroute), blocker('portal-applied-exit', ingress), blocker('portal-desired-exit', ingress)]);
        assert.ok(!JSON.stringify(error).includes(secret));
        return true;
    });
    assert.ok(calls.every(call => call.session === session));
});

test('node guard clears after observed link deletion but blocks enrollment and unattributed applied maps', async () => {
    assert.equal(await harness({ [refs.Link]: [] }).scan.assertNodeDeleteDependencies({ nodeId: exit }), undefined);
    const { scan } = harness({ [refs.Link]: [], [GRANTS]: [{ _id: oid(19), nodeId: String(exit).toUpperCase() }],
        [refs.State]: [{ _id: oid(21), node: relay, rebuildAppliedAccountMap: [{ ipAddress: '192.0.2.3', port: 26001 }] }] });
    await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: exit }), error => error.code === nodeInUse &&
        error.dependencies.some(x => x.kind === 'account-applied-map') && error.dependencies.some(x => x.kind === 'relay-grant'));
});

test('config owners block link removal only for topology-owned resources in scope', async () => {
    const { scan } = harness({ [configOwners]: [
        { _id: oid(110), node: String(exit).toUpperCase(), owner: 'topology', legacyAppliedTopology: { secret } },
        { _id: oid(111), node: relay, owner: 'classic' },
        { _id: oid(112), node: other, owner: 'topology' },
    ] });
    assert.deepEqual(await scan(wants), [blocker('topology-config-owner', oid(110))]);
});

test('stock node delete observes adopted ownership, permanent enrollment and even an expired operation lock', async () => {
    const { scan, calls, session } = harness({ [refs.Link]: [],
        [configOwners]: [{ _id: oid(110), node: exit, owner: 'topology', originalSnapshot: { secret } }],
        [enrollments]: [{ _id: '87591698-e715-4343-b7b5-f47f33783a11', nodeId: String(exit), endpoint: { secret } }],
        [operationLocks]: [{ _id: oid(111), node: exit, owner: secret, leaseUntil: new Date(0), remoteUncertain: false }],
    });
    await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: exit, session }), error => {
        assert.equal(error.code, nodeInUse);
        assert.deepEqual(error.dependencies, [blocker('node-operation-lock', oid(111)),
            blocker('topology-config-owner', oid(110)), blocker('topology-execution-enrollment', exit)]);
        assert.ok(!JSON.stringify(error).includes(secret));
        return true;
    });
    for (const [name, field, projection] of [[configOwners, 'node', { _id: 1, node: 1, owner: 1 }],
        [enrollments, 'nodeId', { _id: 1, nodeId: 1 }], [operationLocks, 'node', { _id: 1, node: 1 }]]) {
        const call = calls.find(call => call.name === name);
        assert.deepEqual(call.projection, projection);
        assert.equal(call.session, session);
        assert.ok(matches({ [field]: String(exit).toUpperCase() }, call.filter));
        assert.ok(!matches({ [field]: other }, call.filter));
        assert.ok(!matches({ [field]: String(other) }, call.filter));
    }
});

test('expired uncertain lock blocks link removal, but an enrollment alone does not own the link', async () => {
    const { scan, calls } = harness({
        [enrollments]: [{ _id: '87591698-e715-4343-b7b5-f47f33783a11', nodeId: String(exit) }],
        [operationLocks]: [{ _id: oid(111), node: exit, leaseUntil: new Date(0), remoteUncertain: true },
            { _id: oid(112), node: other, leaseUntil: new Date('2099-01-01'), remoteUncertain: true }],
    });
    assert.deepEqual(await scan(wants), [blocker('node-operation-lock', oid(111))]);
    assert.ok(!calls.some(call => call.name === enrollments));
});

test('stock node delete clears for classic ownership history and unrelated authority rows', async () => {
    const { scan, data } = harness({ [refs.Link]: [],
        [configOwners]: [{ _id: oid(110), node: exit, owner: 'classic', lastSettledOperation: String(oid(103)) },
            { _id: oid(111), node: other, owner: 'topology' }],
        [enrollments]: [{ _id: '87591698-e715-4343-b7b5-f47f33783a11', nodeId: String(other) }],
        [operationLocks]: [{ _id: oid(112), node: other, remoteUncertain: true }],
        [operations]: [{ _id: oid(113), status: 'failed', heldTopologyAdmission: false, resourceNodeIds: [exit] }],
    });
    assert.equal(await scan.assertNodeDeleteDependencies({ nodeId: exit }), undefined);
    // Handback of the profile does not retire the permanent alias reservation.
    data[enrollments].push({ _id: '87591698-e715-4343-b7b5-f47f33783a12', nodeId: String(exit) });
    await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: exit }), {
        code: nodeInUse, dependencies: [blocker('topology-execution-enrollment', exit)],
    });
});

test('scoped authority matching cannot cast malformed BSON into classic ownership or scalar references', async () => {
    for (const [name, row] of [[configOwners, { _id: oid(110), node: exit, owner: ['classic'] }],
        [configOwners, { _id: oid(110), node: exit }],
        [enrollments, { _id: '87591698-e715-4343-b7b5-f47f33783a11', nodeId: [String(exit)] }],
        [operationLocks, { _id: oid(111), node: [exit] }]]) {
        const { scan } = harness({ [refs.Link]: [], [name]: [row] });
        await assert.rejects(scan.assertNodeDeleteDependencies({ nodeId: exit }), { code: 'REBUILD_NODE_DELETE_UNAVAILABLE' });
    }
});
