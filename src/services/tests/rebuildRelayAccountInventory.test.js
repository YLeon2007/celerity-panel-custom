'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Types: { ObjectId } } = require('mongoose');
const { inspectAccountSources, isDormantClassicState, readClassicOperations, readRelayAccountExits,
    resolveAccountSources } = require('../rebuildRelayAccountInventory');
const { createStore, isPristine } = require('../rebuildRelayBackendStore');
const { makeDesired } = require('../rebuildRelayBackendDesired');

const targetId = 'a'.repeat(24);
const oid = digit => new ObjectId(digit.repeat(24));
const neighbor = oid('b');
const pointer = oid('c');
const sourceId = oid('d');
const invalid = { code: 'REBUILD_L2TP_ACCOUNT_INVENTORY_INVALID' };
const busy = { code: 'REBUILD_L2TP_ACCOUNT_SOURCE_BUSY' };
const classic = (overrides = {}) => ({ _id: oid('1'), node: neighbor, routingMode: 'route-group',
    status: 'not_installed', desiredState: 'not_installed', routeGroup: oid('2'), operationId: pointer,
    activePathKey: 'historical-path', pskEncrypted: 'synthetic-envelope', secretRevision: 1,
    clientCidr: '10.66.0.0/24', localAddress: '10.66.0.1', poolStart: '10.66.0.10', poolEnd: '10.66.0.250', ...overrides });
const operation = (status, overrides) => ({ _id: pointer, node: neighbor, status, ...overrides });
const inspect = (state, classicOperations, users = []) => inspectAccountSources({ nodeId: targetId, listMode: true,
    rows: { states: Array.isArray(state) ? state : [state], users, ...(classicOperations !== undefined && { classicOperations }) } });
const terminal = ['succeeded', 'failed', 'cancelled', 'rolled_back'];

test('first Install rejects its chosen IP in persisted applied inventory, without seeking an alternate IP', async () => {
    const key = 'synthetic'.repeat(4);
    const { desired } = makeDesired(targetId, [], [], key);
    const states = [classic({ rebuildAppliedAccountMap: [{ ipAddress: desired.poolStart, port: 12346 }] })];
    const inventory = await resolveAccountSources({ nodeId: targetId, rows: { states, users: [], classicOperations: [operation('succeeded')] },
        listMode: true, key, readNode: () => assert.fail('no relay transport or node lookup expected') });
    assert.ok(inventory.appliedAccountIps.has(desired.poolStart));
    assert.throws(() => makeDesired(targetId, inventory.occupied, [], key, inventory), invalid);
});

test('settled State map is optional, private and validates the whole IP and port projection', () => {
    const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
    const field = 'rebuildAppliedAccountMap';
    const doc = value => new State({ node: neighbor, ...value });
    assert.equal(Object.hasOwn(doc().toObject(), field), false);
    assert.equal(State.schema.path(field).options.select, false);
    const row = { ipAddress: '10.66.0.11', port: 12346 };
    for (const map of [[], [row]]) assert.equal(doc({ [field]: map }).validateSync(), undefined);
    for (const map of [null, row, [row, row], [{ ...row, port: '12346' }], [{ ...row, private: true }]]) {
        assert.ok(doc({ [field]: map }).validateSync()?.errors[field]);
    }
});

test('settled historical classic neighbors with terminal operations do not reserve the overlapping pool', () => {
    const fixtureKey = 'synthetic'.repeat(4);
    const { desired: first } = makeDesired(targetId, [], [], fixtureKey);
    const historicalPoolStart = `${first.poolStart.split('.').slice(0, 3).join('.')}.11`;
    for (const desiredState of ['not_installed', 'absent']) {
        for (const status of terminal) {
            const row = classic({ desiredState, clientCidr: first.clientCidr, localAddress: first.poolStart,
                poolStart: historicalPoolStart, poolEnd: first.poolEnd });
            const inventory = inspect(row, [operation(status)]);
            assert.equal(inventory.sources.size, 0);
            assert.deepEqual(inventory.occupied, []);
            assert.deepEqual(inventory.allocations, []);
            const { desired } = makeDesired(targetId, inventory.occupied, [], fixtureKey, inventory);
            assert.equal(desired.clientCidr, first.clientCidr);
            assert.equal(desired.users[0].ipAddress, first.poolStart);
            assert.equal(isDormantClassicState(row), true);
            assert.equal(isPristine(row), false, 'the same retained row is not a fresh Install target');
            assert.equal(row.operationId, pointer, 'inventory did not alter the historical row');
        }
    }
});

test('idle shape is not idle authority: active operations, missing evidence and transitional states block', () => {
    for (const status of ['queued', 'running', 'rolling_back']) {
        assert.equal(isDormantClassicState(classic()), true);
        assert.throws(() => inspect(classic(), [operation(status)]), busy);
        assert.throws(() => inspect(classic(), [operation('succeeded'), operation(status, { _id: oid('f') })]), busy);
    }
    for (const operationId of [pointer, null]) {
        assert.throws(() => inspect(classic({ operationId })), invalid);
        assert.throws(() => inspect(classic({ operationId }), null), invalid);
        assert.deepEqual(inspect(classic({ operationId }), []).occupied, []);
    }
    for (const status of ['queued', 'preflight', 'installing', 'removing', 'drifted', 'error']) {
        const state = classic({ status });
        assert.equal(isDormantClassicState(state), false);
        assert.throws(() => inspect(state, []), busy);
    }
    assert.throws(() => inspect(classic({ desiredState: 'installed' }), []), busy);
    assert.throws(() => inspect(classic({ status: 'installed' }), []), invalid);
});

test('malformed states, operation identities/statuses, and classic replica rows are not silently skipped', () => {
    const fakeId = { toString: () => String(pointer) };
    for (const patch of [{ status: 'unknown' }, { desiredState: undefined }, { routingMode: 'other' },
        { routingVersion: 1 }, { node: fakeId }, { _id: null }, { operationId: fakeId }, { operationId: '' }, { routeGroup: false }]) {
        assert.equal(isDormantClassicState(classic(patch)), false);
        assert.throws(() => inspect(classic(patch), []), invalid);
    }
    for (const evidence of [[operation('done')], [operation(['failed'])], [operation(undefined)],
        [operation('succeeded', { _id: fakeId })], [operation('succeeded', { _id: String(pointer) })],
        [operation('succeeded', { node: sourceId })], [operation('succeeded', { node: String(neighbor) })],
        [operation('succeeded'), operation('succeeded')], [operation('failed', { _id: oid('f') })]]) {
        assert.throws(() => inspect(classic(), evidence), invalid);
    }
    assert.throws(() => inspect(classic(), [], [{ relayNode: neighbor }]), invalid);
    assert.throws(() => inspect(classic({ node: new ObjectId(targetId) }), []), invalid);
    assert.deepEqual(inspect(classic({ node: String(neighbor), operationId: String(pointer) }),
        [operation('succeeded', { node: String(neighbor), _id: String(pointer) })]).occupied, []);
});

const owned = (overrides = {}) => ({ ...classic({ _id: oid('3'), node: sourceId, routeGroup: null,
    operationId: null, activePathKey: '', clientCidr: '10.77.0.0/24', localAddress: '10.77.0.1',
    poolStart: '10.77.0.10', poolEnd: '10.77.0.250' }), routingMode: 'follow-relay', routingVersion: 1,
    desiredState: 'installed', status: 'installed', rebuildMachineId: '4'.repeat(32),
    rebuildInstallToken: '550e8400-e29b-41d4-a716-446655440000', backupId: '5'.repeat(32), installedAt: new Date(0), ...overrides });
const bootstrap = { _id: oid('6'), relayNode: sourceId, login: 'relay-bootstrap', ip: '10.77.0.10', enabled: true,
    passwordEncrypted: 'expected-envelope', syncStatus: 'synced', desiredRevision: 1, appliedRevision: 1 };

const source = String(sourceId);
const pin = { nodeId: targetId, relayGeo: true };
const admitted = state => ({ listMode: true, binding: { nodeId: String(state.node), machineId: state.rebuildMachineId } });
const replica = (digit, patch) => ({ ...bootstrap, _id: oid(digit), login: `fixture-${digit}`, ip: `10.77.0.1${digit}`, ...patch });

function previewInventory(rows, { states = new Map([[source, owned()]]), bindings = new Map([[source, admitted(owned())]]),
    onVerify, onFind, readError, directory = null } = {}) {
    const calls = [];
    const model = { collection: { name: 'l2tpusers' }, db: { collection(name) {
        if (name === 'c3_rebuild_relay_accounts') return { async findOne(filter, options) {
            calls.push('directory');
            assert.deepEqual(filter, { _id: 'directory' });
            assert.deepEqual(options.projection, { _id: 1, version: 1, generation: 1,
                'accounts.id': 1, 'accounts.login': 1, 'accounts.enabled': 1 });
            return directory;
        } };
        assert.equal(name, 'l2tpusers');
        return { async findOne({$expr, ...scope}, options) {
            calls.push('probe');
            assert.deepEqual($expr, {$not:[{$in:[{$type:'$rebuildExit'},['missing','null']]}]});
            assert.deepEqual(options.projection, {_id: 1});
            assert.deepEqual(options.readConcern, {level: 'majority'});
            if(readError)throw readError;
            const row=rows.find(r=>matches(r,scope)&&Object.hasOwn(r,'rebuildExit')&&r.rebuildExit!==null);
            return row?{_id:row._id}:null;
        }, find(filter, options) {
            calls.push('read');
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(options.readConcern, { level: 'majority' });
            assert.deepEqual(Object.keys(options.projection).sort(),
                ['_id', 'appliedRevision', 'desiredRevision', 'enabled', 'ip', 'login', 'rebuildExit', 'relayNode', 'syncOperationId', 'syncStatus']);
            onFind?.(filter, options);
            return { async toArray() {
                if (readError) throw readError;
                return rows.filter(row => matches(row, filter)).slice(0, options.limit)
                    .map(row => Object.fromEntries(Object.entries(row).filter(([key]) => options.projection[key] === 1)));
            } };
        } };
    } } };
    return { calls, read: () => readRelayAccountExits(model, { states, bindings, verifyLock: async () => {
        calls.push('verify');
        return onVerify?.(calls.length);
    } }) };
}

test('Preview reads only bound modern installed replicas, preserves both geo policies, and reserves disabled and inherited IPs', async () => {
    const modern = owned(), singleton = owned({ node: oid('8') });
    const second = owned({ node: oid('7'), rebuildMachineId: '8'.repeat(32), clientCidr: '10.88.0.0/24',
        localAddress: '10.88.0.1', poolStart: '10.88.0.10', poolEnd: '10.88.0.250' });
    const firstRows = [{ ...bootstrap, rebuildExit: pin }, replica('1', {}), replica('2', { rebuildExit: { ...pin, relayGeo: false } }),
        replica('3', { enabled: false, rebuildExit: pin }), replica('4', { rebuildExit: null })];
    const secondRows = firstRows.map(({ rebuildExit, ...row }, i) => ({ ...row, _id: oid('abcde'[i]),
        relayNode: second.node, ip: `10.88.0.${10+i}` }));
    const f = previewInventory([
        ...firstRows, ...secondRows,
        { ...bootstrap, relayNode: singleton.node, rebuildExit: pin }, { ...bootstrap, relayNode: neighbor, rebuildExit: pin },
        { ...bootstrap, relayNode: oid('f'), rebuildExit: pin },
    ], { states: new Map([[String(neighbor), classic({ status: 'installed', desiredState: 'installed' })], [source, modern],
        [String(singleton.node), singleton], [String(second.node), second]]),
        bindings: new Map([[source, admitted(modern)], [String(second.node), admitted(second)],
            [String(singleton.node), { ...admitted(singleton), listMode: false }]]),
        onFind(filter, options) {
            assert.deepEqual(filter.relayNode.$in.map(String), [String(second.node), String(second.node), source, source]);
            assert.equal(options.limit, 4097);
        },
    });
    assert.deepEqual([...await f.read()], [[String(second.node), secondRows.map(row => ({ ipAddress: row.ip, exit: null }))], [source, [
        { ipAddress: bootstrap.ip, exit: pin }, { ipAddress: '10.77.0.11', exit: null },
        { ipAddress: '10.77.0.12', exit: { ...pin, relayGeo: false } }, { ipAddress: '10.77.0.13', exit: null },
        { ipAddress: '10.77.0.14', exit: null },
    ]]]);
    assert.deepEqual(f.calls, ['verify', 'probe', 'verify', 'read', 'directory', 'verify']);
});

test('Preview checks raw selector types and the public directory before using a pin', async () => {
    const malformed = { ...bootstrap, rebuildExit: [null] };
    await assert.rejects(previewInventory([malformed]).read(), { code: 'REBUILD_L2TP_ACCOUNTS_EXIT_INVALID' });
    const pinned = { ...bootstrap, rebuildExit: pin };
    const directory = { _id: 'directory', version: 1, generation: '12345678-1234-4123-8123-123456781234',
        accounts: [{ id: String(bootstrap._id), login: bootstrap.login, enabled: true }] };
    assert.equal((await previewInventory([pinned], { directory }).read()).size, 1);
    await assert.rejects(previewInventory([pinned, replica('1', {})], { directory }).read(),
        { code: 'REBUILD_L2TP_ACCOUNT_SOURCE_CONFLICT' });
});

test('Preview refuses uncertain ownership, stale replicas and invalid policies instead of silently inheriting', async () => {
    const pinned = { ...bootstrap, rebuildExit: pin };
    for (const state of [owned({ replacementFence: 1 }), owned({ status: 'installing' }), owned({ installedAt: null }),
        owned({ rebuildMachineId: 'e'.repeat(32) })]) {
        const f = previewInventory([pinned], { states: new Map([[source, state]]) });
        await assert.rejects(f.read(), err => ['REBUILD_L2TP_ACCOUNT_SOURCE_BUSY', 'REBUILD_L2TP_ACCOUNT_INVENTORY_INVALID',
            'REBUILD_L2TP_ACCOUNT_SOURCE_NOT_ENROLLED'].includes(err.code));
        assert.deepEqual(f.calls, ['verify', 'probe', 'verify']);
    }
    await assert.rejects(previewInventory([pinned], { bindings: new Map() }).read(), { code: 'REBUILD_L2TP_ACCOUNT_SOURCE_NOT_ENROLLED' });
    const lockLost = { code: 'REBUILD_LOCK_LOST' };
    await assert.rejects(previewInventory([bootstrap], { onVerify: () => false }).read(), lockLost);
    await assert.rejects(previewInventory([bootstrap], { onVerify: step => step !== 3 }).read(), lockLost);
    await assert.rejects(previewInventory([bootstrap], { readError: new Error('not exposed') }).read(),
        { code: 'REBUILD_L2TP_ACCOUNT_INVENTORY_UNAVAILABLE', message: 'REBUILD_L2TP_ACCOUNT_INVENTORY_UNAVAILABLE' });
    for (const row of [replica('1', { ip: bootstrap.ip }), replica('1', { ip: '10.77.0.254', enabled: false }),
        replica('1', { relayNode: source }), replica('1', { relayNode: [sourceId] })]) {
        await assert.rejects(previewInventory([pinned, row]).read(), invalid);
    }
    assert.deepEqual(await previewInventory([]).read(), new Map());
    await assert.rejects(previewInventory([pinned, replica('1', { syncStatus: 'pending' })]).read(), busy);
    await assert.rejects(previewInventory([bootstrap, replica('1', { rebuildExit: { ...pin, relayGeo: 'false' } })]).read(),
        { code: 'REBUILD_L2TP_ACCOUNTS_EXIT_INVALID' });
    const legacy = previewInventory([bootstrap], { states: new Map(), bindings: new Map() });
    assert.deepEqual(await legacy.read(), new Map());
    assert.deepEqual(legacy.calls, ['verify']);
    const nullMode = classic({ status: 'installed', desiredState: 'installed', routingMode: null });
    const legacyState = previewInventory([bootstrap], { states: new Map([[String(neighbor), nullMode]]) });
    assert.deepEqual(await legacyState.read(), new Map());
    assert.deepEqual(legacyState.calls, ['verify', 'probe', 'verify']);
    const overlap = owned({ node: neighbor, rebuildMachineId: 'a'.repeat(32) });
    await assert.rejects(previewInventory([pinned], { states: new Map([[source, owned()], [String(neighbor), overlap]]),
        bindings: new Map([[source, admitted(owned())], [String(neighbor), admitted(overlap)]]) }).read(), invalid);
});

test('existing Rebuild ownership, replica and fence predicates still apply', () => {
    const state = owned();
    const inventory = inspect([classic(), state], [operation('failed')], [bootstrap]);
    assert.deepEqual(inventory.occupied, [state]);
    assert.deepEqual(inventory.allocations, [state.localAddress, bootstrap.ip]);
    assert.deepEqual(inventory.legacy, [{ id: String(bootstrap._id), login: bootstrap.login, enabled: true,
        passwordEncrypted: bootstrap.passwordEncrypted }]);
    for (const patch of [{ rebuildMachineId: '4'.repeat(32) }, { rebuildInstallToken: state.rebuildInstallToken },
        { routingMode: 'follow-relay', routingVersion: 1 }, { replacementFence: 1 }, { pppDriftQueueFence: 1 }]) {
        assert.equal(isDormantClassicState(classic(patch)), false);
        assert.throws(() => inspect(classic(patch), []));
    }
    for (const patch of [{ replacementFence: 1 }, { pppDriftQueueFence: 1 }, { operationId: pointer }]) {
        assert.throws(() => inspect(owned(patch), [], [bootstrap]), invalid);
    }
    assert.throws(() => inspect(state, [], [{ ...bootstrap, syncStatus: 'pending' }]), busy);
    assert.throws(() => inspect(state, [], []), invalid);
});

// Model only the collection boundary. Keep persisted string and BSON equality
// distinct and apply the emitted scope, result limit and inclusion projection.
function matches(row, query) {
    return Object.entries(query).every(([key, filter]) => {
        if (key === '$or') return filter.some(part => matches(row, part));
        if (key === '$expr') {
            const { $in: [field, statuses] } = filter.$not[0];
            assert.equal(field, '$status');
            return !statuses.includes(row.status);
        }
        const values = Array.isArray(row[key]) ? row[key] : [row[key]];
        return filter.$in.some(wanted => values.some(value => wanted instanceof ObjectId
            ? value instanceof ObjectId && wanted.equals(value) : wanted === value));
    });
}

function operationDb(operations, { error, onFind } = {}) {
    return { collection(name) {
        assert.equal(name, 'l2tpoperations');
        return { find(filter, options) {
            onFind?.(filter, options);
            return { async toArray() {
                if (error) throw error;
                return operations.filter(row => matches(row, filter)).slice(0, options.limit)
                    .map(row => Object.fromEntries(Object.entries(row).filter(([key]) => options.projection[key] === 1)));
            } };
        } };
    } };
}

test('authoritative read projects only _id/node/status and detects newer operations despite an idle or absent pointer', async () => {
    const historical = operation('failed');
    const newer = operation('queued', { _id: oid('f') });
    const db = operationDb([newer, { ...historical, plan: 'not projected' }, operation('cancelled', { _id: oid('7') }),
        operation('running', { _id: oid('8'), node: sourceId })], { onFind: (_, options) => {
        assert.equal(options.readPreference, 'primary');
        assert.deepEqual(options.readConcern, { level: 'majority' });
        assert.ok(options.maxTimeMS > 0 && Number.isSafeInteger(options.limit));
    } });
    assert.deepEqual(await readClassicOperations(db, [classic()]), [historical, newer]);
    const noPointer = classic({ operationId: null });
    const evidence = await readClassicOperations(db, [noPointer]);
    assert.deepEqual(evidence, [newer]);
    assert.throws(() => inspect(noPointer, evidence), busy);
    assert.deepEqual(await readClassicOperations(undefined, [owned()]), []);
    const stringState = classic({ node: String(neighbor), operationId: String(pointer) });
    const stringOp = operation('rolled_back', { node: String(neighbor), _id: String(pointer) });
    assert.deepEqual(await readClassicOperations(operationDb([stringOp]), [stringState]), [stringOp]);
});

test('a verified absent operation differs from a failed read and malformed database evidence', async () => {
    const state = classic();
    const noRows = await readClassicOperations(operationDb([]), [state]);
    assert.deepEqual(inspect(state, noRows).occupied, []);
    const error = new Error('modeled read failed');
    await assert.rejects(readClassicOperations(operationDb([], { error }), [state]), err => err === error);
    await assert.rejects(readClassicOperations(operationDb([]), [state], { inTransaction: () => false }), invalid);
    for (const evidence of [operation('failed', { node: sourceId }), operation('failed', { _id: String(pointer) }),
        operation(['failed'], { _id: oid('7') }), operation('running', { _id: oid('7'), node: String(neighbor) })]) {
        await assert.rejects(readClassicOperations(operationDb([evidence]), [state]), invalid);
    }
    const tooMany = Array.from({ length: 4097 }, (_, i) => operation('queued', { _id: new ObjectId(i.toString(16).padStart(24, '0')) }));
    await assert.rejects(readClassicOperations(operationDb(tooMany), [state]), invalid);
});

test('reservation reads operation evidence again in the original snapshot transaction before any write', async () => {
    const calls = [];
    let active = false;
    const session = {
        startTransaction(options) { assert.equal(options.readConcern.level, 'snapshot'); active = true; },
        inTransaction: () => active,
        transaction: { transition: () => assert.fail('no commit attempted') },
        async abortTransaction() { assert.ok(active); active = false; calls.push('abort'); },
        async endSession() { assert.equal(active, false); calls.push('end'); },
    };
    const history = [operation('cancelled')];
    const operationDatabase = operationDb(history, { onFind: (_, options) => {
        calls.push(options.session ? 'txn operations' : 'preview operations');
        if (options.session) {
            assert.equal(options.session, session);
            assert.ok(active);
            assert.equal(Object.hasOwn(options, 'readConcern'), false);
            assert.equal(Object.hasOwn(options, 'readPreference'), false);
        }
    } });
    const db = { startSession: async () => session, collection(name) {
        if (name !== 'c3_rebuild_relay_accounts') return operationDatabase.collection(name);
        return { async findOne(_, options) {
            assert.equal(options.session, active ? session : undefined);
            return null;
        } };
    } };
    const query = rows => ({ select() { return this; }, read() { assert.equal(active, false); return this; },
        readConcern() { return this; }, session(s) { assert.equal(s, session); assert.ok(active); return this; },
        async lean() { return [...rows]; } });
    const unexpectedWrite = () => assert.fail('no reservation or replica writes on evidence drift');
    const State = { db, find: () => query([classic()]), updateMany: unexpectedWrite };
    const User = { db, find: () => query([]), updateMany: unexpectedWrite };
    const store = createStore(State, User, true);
    const sourceSnapshot = await store.sourceRows(targetId);
    assert.deepEqual(sourceSnapshot.classicOperations, history);
    history.push(operation('running', { _id: oid('f') }));
    await assert.rejects(store.reserve({ nodeId: targetId, machineId: '4'.repeat(32), backupId: '5'.repeat(32),
        state: {}, accounts: [bootstrap], sourceSnapshot }, unexpectedWrite), { code: 'REBUILD_L2TP_RESERVATION_CHANGED' });
    assert.deepEqual(calls, ['preview operations', 'txn operations', 'abort', 'end']);
});
