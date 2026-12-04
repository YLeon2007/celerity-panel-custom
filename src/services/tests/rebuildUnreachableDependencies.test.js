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

function harness(seed = {}, env = {}) {
    let reads = 0;
    const client = {};
    const data = { [refs.Link]: [selected], ...seed };
    const session = { client, inTransaction: () => true, transaction: { options: { readConcern: { level: 'snapshot' } } },
        data: Object.fromEntries(Object.entries(data).map(([name, rows]) => [name, rows.slice()])) };
    const calls = [];
    const fault = {};
    const native = { collection(name) {
        assert.ok([...Object.values(refs), groups, operations, intents, jobs, admissions, topology, directory, GRANTS, RETIRED].includes(name));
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
            calls.push({ name, session: options.session });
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
                    const field = (doc, path) => path.split('.').reduce((value, key) => value?.[key], doc);
                    yield* source.filter(doc => Buffer.isBuffer(doc) || Object.entries(filter).every(([key, value]) => {
                        if (key === '$expr') {
                            const [[path, terminal]] = value.$not.map(term => term.$in);
                            return !terminal.includes(field(doc, path.slice(1)));
                        }
                        if (Object.hasOwn(value, '$exists')) return Object.hasOwn(doc, key) === value.$exists;
                        if (value instanceof RegExp) return typeof doc[key] === 'string' && value.test(doc[key]);
                        return doc[key] === value;
                    })).slice(0, options.limit).map(doc => {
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
