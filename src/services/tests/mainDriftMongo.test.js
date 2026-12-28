'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

// Opt-in: run only in a separate loopback-only network namespace with a
// disposable MongoDB replica set. Never accept an arbitrary URI.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readlinkSync } = require('node:fs');
const test = require('node:test');
const { MongoClient, MongoNetworkError, MongoOperationTimeoutError, ObjectId } = require('mongoose').mongo;
const drift = require('../mainDrift');

const parentNetwork = process.env.C3_MAIN_DRIFT_FIXTURE_PARENT;
const host = '127.0.0.1:27357';
const replica = 'main-drift-fixture';
const database = 'c3_main_drift_fixture';
const uri = `mongodb://${host}/${database}?replicaSet=${replica}`;
const image = tag => ({ routing: { rules: [{ outboundTag: tag }] } });
const majority = { readConcern: { level: 'majority' }, readPreference: 'primary', timeoutMS: 1_000 };
const collectionName = drift.MAIN_DRIFT_COLLECTION;
const markError = { code: drift.MARK_UNCONFIRMED };

test('MAIN drift against an isolated native Mongo replica set', { skip: !parentNetwork, timeout: 20_000 }, async t => {
    assert.match(parentNetwork, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parentNetwork);
    const ip = (...args) => JSON.parse(execFileSync('/usr/sbin/ip', ['-j', ...args]));
    const links = ip('link', 'show');
    assert.deepEqual(links.map(link => link.ifname), ['lo']);
    assert.ok(links[0].flags.includes('UP'));
    assert.deepEqual(ip('-4', 'route', 'show'), []);
    assert.deepEqual(ip('-6', 'route', 'show'), []);

    const client = new MongoClient(uri, {
        appName: 'c3-main-drift-native', monitorCommands: true, retryWrites: true, serverSelectionTimeoutMS: 1_800,
    });
    const observer = new MongoClient(uri, { serverSelectionTimeoutMS: 1_800 });
    t.after(async () => {
        drift.configureMainDrift(undefined, { enabled: false });
        await Promise.all([client.close(), observer.close()]);
    });
    const db = client.db();
    const observerDb = observer.db();
    const hello = await observerDb.command({ hello: 1 });
    assert.deepEqual(hello.hosts, [host]);
    assert.equal(hello.setName, replica);
    assert.equal(hello.isWritablePrimary, true);
    const { version } = await observerDb.command({ buildInfo: 1 });
    t.diagnostic(`MongoDB ${version}`);
    assert.deepEqual(await observerDb.listCollections().toArray(), []);
    const rows = observerDb.collection(collectionName);
    const read = _id => rows.findOne({ _id }, majority);
    const admin = observerDb.admin();
    const withUpdateFault = async (fault, run) => {
        const { count } = await admin.command({ configureFailPoint: 'failCommand', mode: { times: 1 },
            data: { failCommands: ['update'], appName: 'c3-main-drift-native', ...fault } });
        try { await run(() => admin.command({ waitForFailPoint: 'failCommand', timesEntered: count + 1, maxTimeMS: 1_500 })); }
        finally { await admin.command({ configureFailPoint: 'failCommand', mode: 'off' }); }
    };
    const commands = [], replies = new Map();
    client.on('commandStarted', event => {
        if (event.command.update === collectionName || event.command.find === collectionName) commands.push(event);
    });
    client.on('commandSucceeded', ({ requestId, reply }) => replies.set(requestId, reply));
    const updates = since => commands.slice(since).filter(event => event.commandName === 'update');
    const assertWrite = (event, id, upsert) => {
        const { command } = event;
        assert.equal(command.updates.length, 1);
        assert.equal(command.updates[0].q._id, id);
        assert.equal(command.updates[0].multi, true);
        assert.equal(command.updates[0].upsert, upsert);
        assert.deepEqual(command.writeConcern, { w: 'majority' });
        assert.ok(command.maxTimeMS > 0 && command.maxTimeMS <= 2_000);
        assert.equal(Object.hasOwn(command, 'txnNumber'), false);
    };
    drift.configureMainDrift(db, { enabled: true });
    const withUpdateHook = async (hook, run) => {
        const native = db.collection(collectionName);
        drift.configureMainDrift({ collection(name) {
            assert.equal(name, collectionName);
            return {
                findOne: native.findOne.bind(native),
                updateMany: (...args) => hook(() => native.updateMany(...args), ...args),
            };
        } }, { enabled: true });
        try { await run(); }
        finally { drift.configureMainDrift(db, { enabled: true }); }
    };

    await t.test('first write marks BSON string _id with original native majority ACK', async () => {
        const id = '0123456789abcdef01234567';
        const start = commands.length;
        const result = await drift.beginMainWrite([new ObjectId(id)], { source: 'fixture', operationId: 'first-mark' })
            .then(ticket => ({ ticket }), error => ({ error }));
        assert.deepEqual(commands.slice(start).map(event => event.commandName), ['find', 'update']);
        const { command: find } = commands[start];
        assert.deepEqual(find.filter, { _id: id });
        assert.equal(find.readConcern?.level, 'majority');
        assert.equal(find.$readPreference?.mode ?? 'primary', 'primary');
        assert.ok(find.maxTimeMS > 0 && find.maxTimeMS <= 750);
        const [event, extra] = updates(start);
        assert.equal(extra, undefined);
        assertWrite(event, id, true);
        const ack = replies.get(event.requestId);
        assert.deepEqual({ ok: ack.ok, n: ack.n, nModified: ack.nModified, upserted: ack.upserted }, {
            ok: 1, n: 1, nModified: 0, upserted: [{ index: 0, _id: id }],
        });
        assert.equal(ack.writeConcernError, undefined);
        assert.ifError(result.error);
        assert.equal(Object.getPrototypeOf(result.ticket), null);
        const row = await read(id);
        assert.equal(row._id, id);
        assert.equal(row.status, 'unknown');
        assert.equal(row.operationId, 'first-mark');
        assert.equal(Object.hasOwn(row, 'expected'), false);
        assert.equal(await read(new ObjectId(id)), null);

        await drift.confirmMainWrite(result.ticket, id, image('first'), 'readback');
        await drift.readMainForDrift(id, () => image('first'));
        assert.equal((await read(id)).status, 'matched');
    });

    await t.test('first failed read inserts BSON string _id and preserves original error', async () => {
        const id = '1234567890abcdef12345678';
        const failure = new Error('fixture MAIN read failure');
        const start = commands.length;
        await assert.rejects(drift.readMainForDrift(id, () => { throw failure; }), error => error === failure);
        const [event, extra] = updates(start);
        assert.equal(extra, undefined);
        assertWrite(event, id, true);
        assert.deepEqual(replies.get(event.requestId).upserted, [{ index: 0, _id: id }]);
        const row = await read(id);
        assert.equal(row._id, id);
        assert.equal(row.status, 'read_failed');
        assert.equal(Object.hasOwn(row, 'expected'), false);
        assert.equal((await drift.listMainDrift([id]))[0].status, 'read_failed');
        assert.equal(await read(new ObjectId(id)), null);
    });

    await t.test('a concurrent successful comparison cannot veto a pending business mark', async () => {
        const id = 'concurrent-mark';
        const entered = withResolversForTest(), release = withResolversForTest();
        await withUpdateHook(async (send, _filter, update) => {
            if (update.$set.operationId === 'next-writer') {
                entered.resolve();
                await release.promise;
            }
            return send();
        }, async () => {
            const ticket = await drift.beginMainWrite([id]);
            await drift.confirmMainWrite(ticket, id, image('old'));
            const before = await read(id);
            assert.equal(before.status, 'awaiting');
            const start = commands.length;
            const pending = drift.beginMainWrite([id], { operationId: 'next-writer' });
            const atMark = Promise.race([entered.promise, pending.then(() => assert.fail('mark did not pause'))]);
            try {
                await atMark;
                await drift.readMainForDrift(id, () => image('old'));
                assert.equal((await read(id)).status, 'matched');
            } finally { release.resolve(); }
            const next = await pending;
            const markEvents = updates(start).filter(event => event.command.updates[0].u.$set.operationId === 'next-writer');
            assert.equal(markEvents.length, 1);
            assertWrite(markEvents[0], id, false);
            const ack = replies.get(markEvents[0].requestId);
            assert.deepEqual({ ok: ack.ok, n: ack.n, nModified: ack.nModified, upserted: ack.upserted }, {
                ok: 1, n: 1, nModified: 1, upserted: undefined,
            });
            const marked = await read(id);
            assert.equal(marked.operationId, 'next-writer');
            assert.equal(marked.status, 'unknown');
            assert.equal(Object.hasOwn(marked, 'expected'), false);
            assert.notEqual(marked.revision, before.revision);
            await drift.confirmMainWrite(next, id, image('new'));
            assert.equal((await read(id)).status, 'awaiting');
        });
    });

    await t.test('stale observations cannot overwrite a newer observation or write generation', async () => {
        const id = 'concurrent-observations';
        const ticket = await drift.beginMainWrite([id]);
        await drift.confirmMainWrite(ticket, id, image('baseline'));
        for (const [status, advance] of [
            ['matched', () => drift.readMainForDrift(id, () => image('baseline'))],
            ['drift', () => drift.readMainForDrift(id, () => image('out-of-band'))],
            ['awaiting', async () => drift.confirmMainWrite(await drift.beginMainWrite([id]), id, image('new-baseline'))],
        ]) {
            const opened = withResolversForTest(), release = withResolversForTest();
            const old = drift.readMainForDrift(id, () => { opened.resolve(); return release.promise; });
            try {
                await opened.promise;
                await advance();
                const winner = await read(id);
                assert.equal(winner.status, status);
                const start = commands.length;
                release.resolve(image('stale'));
                assert.deepEqual(await old, image('stale'));
                const [event, extra] = updates(start);
                assert.equal(extra, undefined);
                assertWrite(event, id, false);
                assert.equal(replies.get(event.requestId).n, 0);
                assert.deepEqual(await read(id), winner);
            } finally { release.resolve(image('stale')); await old; }
        }
    });

    await t.test('native update deadline refuses the mark without retry', async () => {
        const id = 'timed-out-mark';
        const start = commands.length;
        let driverError, elapsed;
        await withUpdateHook(async send => {
            try { return await send(); }
            catch (error) { driverError = error; throw error; }
        }, async () => withUpdateFault({ blockConnection: true, blockTimeMS: 4_000, errorCode: 2 }, async entered => {
            const started = performance.now();
            const denied = assert.rejects(drift.beginMainWrite([id]), markError).then(() => { elapsed = performance.now() - started; });
            await entered();
            await denied;
        }));
        assert.ok(driverError instanceof MongoOperationTimeoutError, driverError?.name);
        assert.ok(elapsed < 3_250, `mark refusal took ${elapsed} ms`);
        assert.deepEqual(commands.slice(start).map(event => event.commandName), ['find', 'update']);
        const [event] = updates(start);
        assertWrite(event, id, true);
        assert.equal(replies.has(event.requestId), false);
        assert.equal(await read(id), null);
    });

    await t.test('retryable server rejection still sends exactly one update', async () => {
        const id = 'retryable-mark';
        const start = commands.length;
        let driverError;
        await withUpdateHook(async send => {
            try { return await send(); }
            catch (error) { driverError = error; throw error; }
        }, async () => withUpdateFault({ errorCode: 6, errorLabels: ['RetryableWriteError'] }, async () => {
            await assert.rejects(drift.beginMainWrite([id]), markError);
        }));
        assert.equal(driverError?.code, 6);
        assert.equal(driverError.hasErrorLabel('RetryableWriteError'), true);
        assert.deepEqual(commands.slice(start).map(event => event.commandName), ['find', 'update']);
        assertWrite(updates(start)[0], id, true);
        assert.equal(await read(id), null);
    });

    for (const priorRow of [false, true]) await t.test(`a delayed mark cannot overwrite ${priorRow ? 'a newer revision' : 'a winning insert'}`, async () => {
        const id = priorRow ? 'delay-existing' : 'delay-first';
        const entered = withResolversForTest(), release = withResolversForTest();
        let driverError;
        await withUpdateHook(async (send, _filter, update) => {
            if (update.$set.operationId !== 'delayed-mark') return send();
            entered.resolve();
            await release.promise;
            try { return await send(); }
            catch (error) { driverError = error; throw error; }
        }, async () => {
            if (priorRow) await drift.beginMainWrite([id]);
            const delayed = drift.beginMainWrite([id], { operationId: 'delayed-mark' });
            const denied = assert.rejects(delayed, markError);
            try {
                await Promise.race([entered.promise, delayed.then(() => assert.fail('mark did not pause'))]);
                const winner = await drift.beginMainWrite([id], { operationId: 'winner' });
                await drift.confirmMainWrite(winner, id, image('winner'));
                await drift.readMainForDrift(id, () => image('winner'));
                const row = await read(id);
                assert.equal(row.status, 'matched');
                assert.equal(row.operationId, 'winner');
                const start = commands.length;
                release.resolve();
                await denied;
                assert.deepEqual(commands.slice(start).map(event => event.commandName), ['update']);
                const [event] = updates(start);
                assertWrite(event, id, !priorRow);
                if (priorRow) {
                    assert.equal(driverError, undefined);
                    assert.equal(replies.get(event.requestId).n, 0);
                } else assert.equal(driverError?.code, 11000);
                assert.deepEqual(await read(id), row);
            } finally { release.resolve(); await denied; }
        });
    });

    await t.test('losing the original ACK after native commit does not issue a ticket or retry', async () => {
        const id = 'lost-mark-ack';
        const ticket = await drift.beginMainWrite([id]);
        await drift.confirmMainWrite(ticket, id, image('before'));
        assert.equal((await read(id)).status, 'awaiting');
        const committed = withResolversForTest(), delivery = withResolversForTest();
        const start = commands.length;
        let durable;
        await withUpdateHook(async send => {
            const ack = await send();
            committed.resolve(ack);
            await delivery.promise;
            // Only delivery to the service is faulted: the real server ACK
            // and independent majority-visible postimage already exist.
            throw new MongoNetworkError('fixture lost original ACK');
        }, async () => {
            let dispatches = 0;
            const attempt = drift.beginMainWrite([id], { operationId: 'lost-ack' }).then(() => { dispatches++; });
            const denied = assert.rejects(attempt, markError);
            try {
                assert.deepEqual(await Promise.race([committed.promise, attempt.then(() => assert.fail('ACK not held'))]), {
                    acknowledged: true, matchedCount: 1, modifiedCount: 1, upsertedCount: 0, upsertedId: null,
                });
                durable = await read(id);
                assert.equal(durable.status, 'unknown');
                assert.equal(durable.operationId, 'lost-ack');
                assert.equal(Object.hasOwn(durable, 'expected'), false);
            } finally { delivery.resolve(); await denied; }
            assert.equal(dispatches, 0);
        });
        assert.deepEqual(commands.slice(start).map(event => event.commandName), ['find', 'update']);
        const [event] = updates(start);
        assertWrite(event, id, false);
        assert.equal(replies.get(event.requestId).nModified, 1);
        assert.deepEqual(await read(id), durable);
        await drift.readMainForDrift(id, () => image('later-unproved'));
        assert.equal((await drift.listMainDrift([id]))[0].status, 'unknown');
    });
});
