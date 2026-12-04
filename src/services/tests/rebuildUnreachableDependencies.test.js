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
    const data = { [refs.Link]: [selected], ...seed };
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
                    if (fault.name === name) {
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

test('stock absence, explicit null, empty map and password-only directory are not dependencies', async () => {
    const { scan, calls } = harness({ [refs.Link]: [selected, row(other, oid(81), oid(82), { active: false, rebuildApplied: null })],
        [refs.State]: [{ _id: oid(12), node: relay, rebuildAppliedAccountMap: [] }],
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
