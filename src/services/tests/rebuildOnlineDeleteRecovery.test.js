'use strict';

const assert = require('node:assert/strict');
const { fork } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { existsSync, readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { makeLocks, onlineDeleteOwner, withNodes, REBUILD_LOCK_COLLECTION } = require('../rebuildLocks');
const { deleteReleaseTickets, processPin } = require('../rebuildOnlineDeleteRecovery');
const { createRebuildOperationStore } = require('../rebuildOperationStore');
const { transactOnce } = require('../rebuildRelayInstallTransaction');

const root = resolve(__dirname, '../../..');
const childFlag = '--disposable-online-delete-writer';
const journalName = 'rebuild_operations', linkName = 'cascadelinks';
const lockId = { _id: 'apply' };
const majority = { writeConcern: { w: 'majority' } };
const read = { readPreference: 'primary', readConcern: { level: 'majority' } };
const busy = { code: 'REBUILD_BUSY' }, unproved = { code: 'REBUILD_DELETE_RECOVERY_UNPROVED' };
const oldClock = () => Date.now() - 3_600_000;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const birth = pid => readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ').at(-1).split(' ')[19];

function ownerRun(db, request, work) {
    const locks = makeLocks(db.collection(REBUILD_LOCK_COLLECTION), oldClock);
    return locks.run((_verify, retain) => withNodes(request.nodes.map(node => node.nodeId), async () => {
        const pin = onlineDeleteOwner(retain);
        assert.equal(typeof pin, 'function');
        const writer = await pin(db, { ...request, writer: processPin(), drained: false, db: 'open' });
        return work(writer, retain);
    }), { onlineDelete: true, allowStaleUnlock: false });
}

async function holdUntilCrash({ port, database, replicaSet, replicaSetId, request }) {
    assert.equal(typeof process.send, 'function');
    process.once('disconnect', () => process.exit(1));
    assert.equal(existsSync(resolve(root, '.env')), false);
    assert.match(database, /^c3_installed_edit_[a-f0-9]{32}$/);
    assert.equal(replicaSet, `c3_edit_${process.ppid}`);
    assert.match(replicaSetId, /^[a-f0-9]{24}$/);
    assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
    const host = `127.0.0.1:${port}`;
    const db = await require('mongoose').createConnection(`mongodb://${host}/${database}?replicaSet=${replicaSet}`, {
        autoCreate: false, autoIndex: false, serverSelectionTimeoutMS: 5000,
    }).asPromise();
    try {
        const hello = await db.db.admin().command({ hello: 1 });
        assert.equal(hello.setName, replicaSet);
        assert.deepEqual(hello.hosts, [host]);
        assert.equal(db.name, database);
        const rs = await db.getClient().db('local').collection('system.replset').findOne({ _id: replicaSet });
        assert.equal(String(rs?.settings?.replicaSetId), replicaSetId);
        await ownerRun(db, request, async () => {
            // Acknowledged native intent, no simulated host dispatch yet. Stay
            // inside the original lock callback until the parent kills us.
            process.send({ writer: processPin() });
            await new Promise(() => {});
        });
    } finally { await db.close(); }
}

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

async function bounded(promise, label) {
    let timer;
    try {
        return await Promise.race([promise, new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(label)), 10_000);
        })]);
    } finally { clearTimeout(timer); }
}

async function withOwnedChild(mongo, request, work) {
    mongo.guarded();
    assert.equal(existsSync(resolve(root, '.env')), false);
    const { port, database, replicaSet, replicaSetId } = mongo.lifecycle;
    // No inherited application configuration, NODE_OPTIONS, or test context.
    // NODE_PATH is a local module search path from the private matrix runner.
    const child = fork(__filename, [childFlag, JSON.stringify({ port, database, replicaSet, replicaSetId, request })], {
        cwd: root, env: { NODE_PATH: process.env.NODE_PATH || '' }, execArgv: [],
        stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
    });
    const exit = new Promise(done => {
        child.once('exit', (code, signal) => done({ code, signal }));
        child.once('error', error => done({ error }));
    });
    let start;
    const kill = async () => {
        if (child.pid && child.exitCode === null && child.signalCode === null) {
            let current;
            try { current = birth(child.pid); } catch (error) { if (error.code !== 'ENOENT') throw error; }
            if (current !== undefined) {
                assert.ok(start && start === current, 'signal only the exact spawned writer');
                assert.equal(child.kill('SIGKILL'), true);
            }
        }
        return bounded(exit, 'disposable writer did not exit');
    };
    try {
        if (child.pid) start = birth(child.pid);
        const message = await bounded(Promise.race([
            once(child, 'message').then(([message]) => message),
            exit.then(result => { throw new Error(`disposable writer exited during setup: ${JSON.stringify(result)}`); }),
        ]), 'disposable writer did not acknowledge the intent');
        assert.deepEqual(message.writer, { ...processPin(), pid: child.pid, birth: start });
        assert.equal(child.exitCode, null);
        assert.equal(child.signalCode, null);
        return await work(message.writer, async () => {
            assert.deepEqual(await kill(), { code: null, signal: 'SIGKILL' });
            try { assert.notEqual(birth(child.pid), start, 'original process still exists after reap'); }
            catch (error) { if (error.code !== 'ENOENT') throw error; }
        });
    } finally { await kill(); }
}

// Substitute only the raw commit delivery. The original command, session,
// snapshot, write concern, and storage effects still go through native Mongo.
function loseCommitReply(db, lost) {
    return { db: {
        startSession: () => db.startSession(),
        getClient: () => ({ db: name => ({ async command(document, options) {
            assert.equal(name, 'admin');
            assert.equal(document.commitTransaction, 1);
            const reply = await db.getClient().db(name).command(document, options);
            assert.equal(reply.ok, 1);
            assert.equal(reply.writeConcernError, undefined);
            assert.ok(!reply.errorLabels?.length && !reply.writeErrors?.length);
            throw lost;
        } }) }),
    } };
}

function registerTests() {
    const { after, afterEach, before, test } = require('node:test');
    const { Types } = require('mongoose');
    const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const mongo = fixture({ registerModels: false });
    let db, lockStore, links, journal, operations, owner;
    const locks = () => makeLocks(lockStore);
    const lockRow = session => lockStore.findOne(lockId, session ? { session } : read);
    const operation = (id, session) => journal.findOne({ _id: id }, session ? { session } : read);
    const link = (id, session) => links.findOne({ _id: id }, session ? { session } : read);
    const model = () => ({ db });
    const locked = (f, mutate, work) => locks().withOnlineDeleteRecovery(db, f.intent.operationId, mutate, work);
    const nativeWrites = commands => commands.filter(row => ['insert', 'update', 'delete', 'findAndModify',
        'commitTransaction', 'abortTransaction'].includes(row.name));
    const assertOneTransaction = (since, terminal, expected, { noLinkDelete = false } = {}) => {
        const writes = nativeWrites(mongo.commands.slice(since));
        const transactional = writes.filter(row => row.autocommit === false);
        assert.deepEqual(transactional.map(row => [row.name, row.collection]), [...expected, [terminal, 1]]);
        const end = transactional.at(-1);
        assert.ok(end.lsid && end.txnNumber !== undefined);
        for (const command of transactional) {
            assert.equal(command.lsid, end.lsid);
            assert.equal(command.txnNumber, end.txnNumber);
        }
        if (terminal === 'commitTransaction') assert.equal(end.writeConcern?.w, 'majority');
        assert.equal(writes.filter(row => row.name === 'delete' && row.collection === REBUILD_LOCK_COLLECTION).length,
            expected.filter(([name, collection]) => name === 'delete' && collection === REBUILD_LOCK_COLLECTION).length,
            'no nontransactional or repeated singleton delete');
        if (noLinkDelete) assert.ok(!writes.some(command => command.name === 'delete' && command.collection === linkName));
    };

    before(async () => {
        await mongo.start();
        db = mongo.connection;
        lockStore = db.collection(REBUILD_LOCK_COLLECTION);
        links = db.db.collection(linkName);
        journal = db.db.collection(journalName);
        operations = createRebuildOperationStore({ connect: () => ({ db: db.db, collection: journal }) });
        owner = 'fixture-original-admin-session';
    });
    after(() => mongo.stop());
    afterEach(async () => {
        // Test teardown only, after every owned callback/child is joined.
        if (lockStore) {
            mongo.guarded();
            await lockStore.deleteOne(lockId, majority);
        }
    });

    async function setup() {
        const [id, neighbor, portal, relay] = Array.from({ length: 4 }, () => new Types.ObjectId());
        const original = { _id: id, portalNode: portal, bridgeNode: relay, active: true };
        const survivor = { ...original, _id: neighbor, active: false };
        await links.insertMany([original, survivor], majority);
        const nodes = [portal, relay].map((node, index) => ({ nodeId: String(node), bound: index === 1,
            before: digest(['before', String(node)]), after: digest(['after', String(node)]),
            card: digest(['card', String(node)]), phase: 'ready', ...(index===0&&{peerBefore:digest(['peerBefore',String(node)])}) }));
        const stage = { nodeId: String(relay), stageId: randomUUID(), authority: digest(['authority', String(relay)]) };
        const operationId = randomUUID(), tracking = operations.track(operationId, owner, 'delete');
        try { assert.equal(await tracking.saveOrdinaryStages([stage]), true); }
        finally { await tracking.finish('unknown'); }
        assert.deepEqual((await operations.readOrdinaryRecovery(operationId, 'delete')).nodes, [stage]);
        return { intent: { operationId, linkId: String(id), linkVersion: digest([original, survivor]),
            stageDigest: digest([stage]), nodes }, original, survivor };
    }

    async function leaveRetained(f, work = async () => {}) {
        const retained = new Error('fixture leaves the original owner retained');
        await assert.rejects(ownerRun(db, f.intent, async (writer, retain) => {
            try { await work(writer); throw retained; }
            finally { retain(); }
        }), error => error === retained);
        assert.equal((await lockRow()).onlineDelete.drained, true);
    }

    async function advance(writer, f) {
        for (const { nodeId, bound } of f.intent.nodes) {
            const phases = bound ? ['ready', 'staging', 'staged', 'preparing', 'prepared', 'sending', 'done'] :
                ['ready', 'staging', 'staged', 'sending', 'done'];
            for (let i = 1; i < phases.length; i++) await writer.step(nodeId, phases[i - 1], phases[i],
                !bound&&phases[i]==='done'?digest(['peerAfter',nodeId]):undefined);
        }
    }

    const settleRelease = async (f, fence, outcome, { transaction = model(), staged } = {}) => {
        await fence.claim(()=>true);
        await transactOnce(transaction, transaction, async session => {
            await fence.verify(session);
            assert.equal(await operations.recordDeleteRelease(f.intent.operationId, outcome, session, db), true);
            await fence.remove(session);
            await staged?.(session);
        });
        return outcome;
    };

    test('live child is refused; reaping that exact writer permits read-only recovery of its old retained lock', async () => {
        const f = await setup();
        await withOwnedChild(mongo, f.intent, async (pin, reap) => {
            const retained = await lockRow();
            assert.deepEqual(retained.onlineDelete, { ...f.intent, writer: pin, drained: false, db: 'open' });
            assert.equal(retained.allowStaleUnlock, false);
            assert.ok(+retained.heartbeat < Date.now() - 120_000);
            assert.equal((await locks().status()).stale, false);
            await assert.rejects(locks().unlock(retained.token), { code: 'REBUILD_LOCK_NOT_STALE' });
            for (const mutate of [false, true]) await assert.rejects(locked(f, mutate, () => assert.fail('live writer admitted')), busy);
            assert.deepEqual(await lockRow(), retained);
            await reap();
            const since = mongo.commands.length;
            assert.equal(await locked(f, false, async fence => {
                await fence.verify();
                assert.equal(fence.now(), true);
                assert.deepEqual(fence.intent, retained.onlineDelete);
                return 'observed';
            }), 'observed');
            const inspected = mongo.commands.slice(since);
            assert.deepEqual(nativeWrites(inspected), []);
            const lockReads = inspected.filter(row => row.name === 'find' && row.collection === REBUILD_LOCK_COLLECTION);
            assert.ok(lockReads.length >= 2);
            assert.ok(lockReads.every(row => row.readConcern?.level === 'majority' &&
                (row.readPreference === undefined || row.readPreference.mode === 'primary')));
            assert.deepEqual(await lockRow(), retained);
            assert.deepEqual(await link(f.original._id), f.original);

            // Raw corruption fixture: death in this PID namespace does not
            // prove the stored owner is dead in a different namespace.
            const foreignPin = { ...pin, namespace: pin.namespace === 'pid:[1]' ? 'pid:[2]' : 'pid:[1]' };
            const foreign = { ...retained, onlineDelete: { ...retained.onlineDelete, writer: foreignPin } };
            assert.equal((await lockStore.replaceOne({ ...lockId, token: retained.token }, foreign, majority)).modifiedCount, 1);
            await assert.rejects(locked(f, true, () => assert.fail('foreign namespace admitted')), busy);
            assert.deepEqual(await lockRow(), foreign);
        });
    });

    test('a stale unrelated singleton is not an online DELETE recovery lock', async () => {
        const f = await setup();
        const unrelated = { ...lockId, token: randomUUID(), heartbeat: new Date(oldClock()), allowStaleUnlock: true };
        await lockStore.insertOne(unrelated, majority);
        assert.equal((await locks().status()).stale, true);
        const pending = await operation(f.intent.operationId), since = mongo.commands.length;
        for (const mutate of [false, true]) assert.equal(await locked(f, mutate, () => assert.fail('foreign owner adopted')), null);
        assert.deepEqual(nativeWrites(mongo.commands.slice(since)), []);
        assert.deepEqual(await lockRow(), unrelated);
        assert.deepEqual(await operation(f.intent.operationId), pending);
        assert.deepEqual(await link(f.original._id), f.original);
    });

    test('two admin release requests compete; only one publishes release and removes the exact owner, without deleting the link', async () => {
        const f = await setup();
        await leaveRetained(f);
        const id = f.intent.operationId, pending = await operation(id);
        const retained = await lockRow();
        const otherId = randomUUID();
        assert.equal(await locks().withOnlineDeleteRecovery(db, otherId, true, () => assert.fail('wrong id admitted')), null);
        const entered = deferred(), proceed = deferred();
        const a = 'fixture-admin-A', b = 'fixture-admin-B';
        // The release handler below models the panel's proved host census;
        // tickets, lock competition, record write, and exact delete are real.
        const proof = { outcome: 'not-committed' };
        const tickets = deleteReleaseTickets({
            inspect: async () => ({ linkState: proof.outcome, proof }),
            release: (op, selected, current, _isCurrent, binding) => locks().withOnlineDeleteRecovery(db, op, true, async fence => {
                assert.equal(binding, a, 'second admin must not enter the release worker');
                assert.equal(await current(), true);
                await fence.claim(()=>true);
                entered.resolve();
                await proceed.promise;
                return settleRelease(f, fence, selected.outcome);
            }),
        });
        const previewA = await tickets.inspect(id, a), previewB = await tickets.inspect(id, b);
        assert.equal(Object.hasOwn(previewA, 'proof'), false);
        assert.ok(previewA.releaseConfirmation && previewB.releaseConfirmation);
        const act = (binding, confirmation) => tickets.act(id, binding, confirmation, async () => true, () => true);
        const stale = { state: 'stop', reason: 'CONFIRMATION_STALE' };
        assert.deepEqual(await act(b, previewA.releaseConfirmation), stale);
        const first = act(a, previewA.releaseConfirmation);
        // Reject/resolve of the first request before the barrier is an error,
        // not a race win; make it observable without stranding the callback.
        try {
            await bounded(Promise.race([entered.promise, first.then(() => assert.fail('first release did not reach barrier'))]),
                'first release never entered');
            const claimed = await lockRow();
            assert.deepEqual(claimed.onlineDelete.recoverer, processPin());
            assert.equal(claimed.token, retained.token);
            await assert.rejects(bounded(act(b, previewB.releaseConfirmation), 'second admin did not settle'), busy);
            assert.deepEqual(await bounded(act(a, previewA.releaseConfirmation), 'consumed ticket did not settle'), stale);
            assert.deepEqual(await lockRow(), claimed);
            assert.deepEqual(await operation(id), pending);
            const since = mongo.commands.length;
            proceed.resolve();
            assert.equal(await first, 'not-committed');
            assertOneTransaction(since, 'commitTransaction', [['update', journalName], ['delete', REBUILD_LOCK_COLLECTION]],
                { noLinkDelete: true });
        } finally { proceed.resolve(); await first.catch(() => {}); }
        assert.equal(await lockRow(), null);
        const { ordinaryRecoverySlot, ...expected } = pending;
        assert.ok(Number.isInteger(ordinaryRecoverySlot));
        assert.deepEqual(await operation(id), { ...expected, deleteRelease: 'not-committed' });
        assert.deepEqual(await link(f.original._id), f.original);
        assert.deepEqual(await link(f.survivor._id), f.survivor);
    });

    test('precommit fault rolls back both the release record and exact lock removal', async () => {
        const f = await setup();
        await leaveRetained(f);
        const id = f.intent.operationId, pending = await operation(id), originalOwner = await lockRow();
        const fault = new Error('fixture interrupts release before COMMIT');
        let claimed;
        const since = mongo.commands.length;
        await assert.rejects(locked(f, true, async fence => {
            await fence.claim(()=>true);
            claimed = await lockRow();
            return settleRelease(f, fence, 'not-committed', { async staged(session) {
                assert.equal(await lockRow(session), null);
                assert.equal((await operation(id, session)).deleteRelease, 'not-committed');
                assert.deepEqual(await lockRow(), claimed);
                assert.deepEqual(await operation(id), pending);
                throw fault;
            } });
        }), error => error === fault);
        assertOneTransaction(since, 'abortTransaction', [['update', journalName], ['delete', REBUILD_LOCK_COLLECTION]],
            { noLinkDelete: true });
        assert.equal(claimed.token, originalOwner.token);
        assert.deepEqual(await lockRow(), claimed);
        assert.deepEqual(await operation(id), pending);
        assert.deepEqual(await link(f.original._id), f.original);
    });

    test('same-token lock drift refuses removal and rolls back the companion release record', async () => {
        const f = await setup();
        await leaveRetained(f);
        const id = f.intent.operationId, pending = await operation(id);
        let replacement;
        const since = mongo.commands.length;
        await assert.rejects(locked(f, true, async fence => {
            await fence.claim(()=>true);
            const claimed = await lockRow();
            replacement = { ...claimed, heartbeat: new Date(+claimed.heartbeat + 1) };
            assert.equal((await lockStore.replaceOne({ ...lockId, token: claimed.token }, replacement, majority)).modifiedCount, 1);
            const scope = model();
            return transactOnce(scope, scope, async session => {
                assert.equal(await operations.recordDeleteRelease(id, 'not-committed', session, db), true);
                await fence.remove(session);
            });
        }), error => [busy.code, unproved.code].includes(error.code));
        assertOneTransaction(since, 'abortTransaction', [['update', journalName]], { noLinkDelete: true });
        assert.deepEqual(await lockRow(), replacement);
        assert.deepEqual(await operation(id), pending);
        assert.deepEqual(await link(f.original._id), f.original);
    });

    for (const committed of [false, true]) test(committed ?
        'lost original settlement ACK leaves a committed marker with link absence, then releases without another link delete' :
        'precommit settlement fault keeps the link and committing marker in the retained owner', async () => {
        const f = await setup();
        const id = f.intent.operationId, pending = await operation(id);
        const fault = new Error(committed ? 'fixture drops the acknowledged original COMMIT reply' : 'fixture stops before original COMMIT');
        let since;
        await assert.rejects(ownerRun(db, f.intent, async (writer, retain) => {
            try {
                await assert.rejects(writer.arm(), unproved);
                await advance(writer, f);
                await writer.arm();
                assert.equal((await lockRow()).onlineDelete.db, 'committing');
                const scope = committed ? loseCommitReply(db, fault) : model();
                since = mongo.commands.length;
                await transactOnce(scope, scope, async session => {
                    assert.equal((await links.deleteMany({ _id: f.original._id }, { session })).deletedCount, 1);
                    await writer.commit(session);
                    assert.equal(await link(f.original._id, session), null);
                    assert.equal((await lockRow(session)).onlineDelete.db, 'committed');
                    assert.deepEqual(await link(f.original._id), f.original);
                    assert.equal((await lockRow()).onlineDelete.db, 'committing');
                    if (!committed) throw fault;
                }, undefined, () => assert.fail('fixture did not deliver COMMIT ACK'));
            } finally { retain(); }
        }), error => error === fault);
        assertOneTransaction(since, committed ? 'commitTransaction' : 'abortTransaction',
            [['delete', linkName], ['update', REBUILD_LOCK_COLLECTION]]);
        const held = await lockRow();
        assert.equal(held.onlineDelete.db, committed ? 'committed' : 'committing');
        assert.deepEqual(held.onlineDelete.nodes.map(node => node.phase), ['done', 'done']);
        assert.equal(held.onlineDelete.drained, true);
        assert.deepEqual(await operation(id), pending);
        assert.deepEqual(await link(f.original._id), committed ? null : f.original);
        if (committed) {
            const releaseSince = mongo.commands.length;
            assert.equal(await locked(f, true, fence => settleRelease(f, fence, 'committed')), 'committed');
            assertOneTransaction(releaseSince, 'commitTransaction', [['update', journalName], ['delete', REBUILD_LOCK_COLLECTION]],
                { noLinkDelete: true });
            assert.equal(await lockRow(), null);
            assert.equal((await operation(id)).deleteRelease, 'committed');
            assert.equal(await link(f.original._id), null);
        }
        assert.deepEqual(await link(f.survivor._id), f.survivor);
    });

    test('lost release COMMIT ACK stays rejected even when both release writes are visible', async () => {
        const f = await setup();
        await leaveRetained(f);
        const since = mongo.commands.length;
        const fault = new Error('fixture drops the acknowledged release COMMIT reply');
        await assert.rejects(locked(f, true, fence => settleRelease(f, fence, 'not-committed', {
            transaction: loseCommitReply(db, fault),
        })), error => error === fault);
        assertOneTransaction(since, 'commitTransaction', [['update', journalName], ['delete', REBUILD_LOCK_COLLECTION]],
            { noLinkDelete: true });
        assert.equal(await lockRow(), null);
        assert.equal((await operation(f.intent.operationId)).deleteRelease, 'not-committed');
        assert.deepEqual(await link(f.original._id), f.original);
        const afterLoss = mongo.commands.length;
        assert.equal(await locked(f, true, () => assert.fail('unknown release was replayed')), null);
        assert.deepEqual(nativeWrites(mongo.commands.slice(afterLoss)), []);
    });
}

if (require.main === module && process.argv[2] === childFlag) {
    holdUntilCrash(JSON.parse(process.argv[3])).catch(error => {
        console.error(error);
        process.exit(1);
    });
} else {
    registerTests();
}
