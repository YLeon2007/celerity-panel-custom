'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHash, randomBytes } = require('node:crypto');
const { mkdtemp, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { mongo: { BSON, Db, MongoClient, ObjectId } } = require('mongoose');
const { makeLocks, withNodes, REBUILD_LOCK_COLLECTION } = require('../rebuildLocks');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { publicationField, prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const field = 'rebuildAppliedMainSha256';
const product = () => require('../rebuildExtraInboundSettlement');

test('no selected membership authority without the two private read-only verifiers', async () => {
    await assert.rejects(product().beginExtraInboundSettlement({}), { code: 'REBUILD_EXTRA_SETTLEMENT_REFUSED' });
});

// Deliberately no host adapter, transport, agent or cache import. The fixture
// supplies synthetic host verification; Mongo and the artifact store are real.
test('owned Mongo separates commit ACK, session cleanup and handback ACK',
    { skip: !process.env.C3_MONGOD, timeout: 55_000 }, async t => {
        const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
        t.after(() => mongo.stop());
        await mongo.start();
        const db = mongo.connection;
        const lock = db.collection(REBUILD_LOCK_COLLECTION), locks = makeLocks(lock);
        const Node = mongo.models.HyNode, Link = mongo.models.CascadeLink;
        const rawNodes = db.db.collection(Node.collection.name), rawLinks = db.db.collection(Link.collection.name);
        const remote = new MongoClient(`mongodb://127.0.0.1:${db.port}/${db.name}?directConnection=true`, { serverSelectionTimeoutMS: 2500 });
        t.after(() => remote.close());
        await remote.connect();
        const competing = makeLocks(remote.db(db.name).collection(REBUILD_LOCK_COLLECTION));
        const directory = await mkdtemp(path.join(tmpdir(), 'extra-terminal-'));
        t.after(() => rm(directory, { recursive: true, force: true }));
        const key = randomBytes(32), artifacts = createCutoverArtifactStore({ directory, key });

        for (const fault of ['ok', 'drop', 'no-proof', 'foreign-proof', 'foreign-bridge', 'foreign-card', 'foreign-pin', 'owner-race',
            'lost-commit', 'session-cleanup', 'cache', 'late-proof', 'blocked-handback', 'lost-handback']) await t.test(fault, async st => {
            await lock.deleteMany({});
            await rawNodes.deleteMany({});
            await rawLinks.deleteMany({});
            const id = new ObjectId(), peer = new ObjectId(), downstream = new ObjectId();
            const tag = 'extra-vless', extra = { tag, port: 444, protocol: 'vless', streamSettings: { security: 'tls' }, settings: { clients: [] } };
            const main = { inbounds: [{ tag: 'vless-in', port: 443, protocol: 'vless' }] };
            const withExtra = { inbounds: [...main.inbounds, extra] };
            const drop = fault === 'drop';
            const beforeMain = Buffer.from(JSON.stringify(drop ? withExtra : main));
            const afterMain = Buffer.from(JSON.stringify(drop ? main : withExtra));
            const bridge = Buffer.from('{"inbounds":[]}');
            const card = { _id: id, ip: '192.0.2.1', active: true, type: 'xray', cascadeRole: 'portal',
                xray: { extraInbounds: [{ inboundTag: tag, port: 444, security: 'tls' }] } };
            const add = { nodeId: String(id), added: [tag], removed: [], edited: [] };
            const change = drop ? { ...add, added: [], removed: [tag] } : add;
            const expected = prepareExtraPublication(card, withExtra, add).update.$set[publicationField];
            if (drop) { card[publicationField] = expected; card.xray.extraInbounds = []; }
            const tunnelUuid = 'bdecd6a5-7989-4baa-80e8-8bbad7f6d376';
            const selected = { _id: new ObjectId(), portalNode: id, bridgeNode: peer, active: true, mode: 'reverse',
                tunnelPort: 9500, tunnelUuid, rebuildApplied: { mode: 'reverse', protocol: 'vless', port: 9500, uuid: tunnelUuid, listener: id },
                rebuildApplyEpoch: 'a'.repeat(32), [field]: sha(beforeMain) };
            const untouched = { ...selected, _id: new ObjectId(), portalNode: peer, bridgeNode: downstream,
                rebuildApplied: { ...selected.rebuildApplied, listener: peer }, [field]: 'd'.repeat(64) };
            await rawNodes.insertOne(card);
            await rawLinks.insertMany([selected, untouched]);
            const beforeCard = await rawNodes.findOne({ _id: id }, { raw: true });
            const agentBefore = '1'.repeat(64), agentAfter = '2'.repeat(64), estateSha256 = '3'.repeat(64);
            let pin, issued, conflict, commits = 0, handbacks = 0, invalidations = 0, admissions = 0, competingOutcomes = 0;
            const writeStart = mongo.commands.length;
            const command = Db.prototype.command;
            st.mock.method(Db.prototype, 'command', async function (cmd, options) {
                const result = await command.call(this, cmd, options);
                if (cmd.commitTransaction === 1) {
                    commits++;
                    assert.equal(result.ok, 1);
                    if (fault === 'lost-commit') throw Error('synthetic loss after native server ACK');
                }
                return result;
            });
            if (fault === 'session-cleanup') {
                const start = db.startSession.bind(db);
                st.mock.method(db, 'startSession', async () => {
                    const session = await start();
                    const end = session.endSession.bind(session);
                    session.endSession = async () => {
                        await end();
                        throw Error('synthetic loss after session cleanup');
                    };
                    return session;
                });
            }
            const del = lock.deleteMany.bind(lock);
            st.mock.method(lock, 'deleteMany', async (...args) => {
                handbacks++;
                if (fault === 'blocked-handback') throw Error('synthetic loss before native delete');
                const result = await del(...args);
                assert.equal(result.deletedCount, 1);
                if (fault === 'lost-handback') throw Error('synthetic loss after native server ACK');
                return result;
            });
            if (fault === 'owner-race') {
                const update = lock.updateMany.bind(lock);
                st.mock.method(lock, 'updateMany', async (filter, mutation, options) => {
                    if (options?.session) {
                        const ack = await remote.db(db.name).collection(REBUILD_LOCK_COLLECTION)
                            .updateOne({ _id: 'apply' }, { $set: { heartbeat: new Date(1) } }, { writeConcern: { w: 'majority' } });
                        assert.equal(ack.modifiedCount, 1);
                        competingOutcomes++;
                    }
                    try { return await update(filter, mutation, options); }
                    catch (error) { conflict = error.code; throw error; }
                });
            }
            const run = () => locks.run((verify, retain) => withNodes([id, peer, downstream], async () => {
                const hold = await product().beginExtraInboundSettlement({ Node, Link, retain, nodeId: String(id),
                    nodeIds: [id, peer, downstream].map(String), beforeCard, beforeMain, afterMain,
                    bridge: fault === 'foreign-bridge' ? Buffer.from(JSON.stringify({ inbounds: [extra] })) : bridge,
                    change, estateSha256, agentBefore, agentAfter, directory, key,
                    verifyEstate: async () => true,
                    readTerminal: async identity => {
                        assert.deepEqual(identity, issued);
                        return fault === 'no-proof' ? null : { ...pin, hostHead: '4'.repeat(64) };
                    },
                    invalidate: async () => {
                        invalidations++;
                        if (fault === 'cache') throw Error('synthetic cache failure');
                        if (fault === 'late-proof') await rm(path.join(directory, `${pin.id}.sealed`));
                    },
                });
                issued = hold.identity;
                await hold.verify();
                const owner = await lock.findOne({ _id: 'apply' });
                assert.equal(owner.allowStaleUnlock, false);
                assert.deepEqual(owner.cutover, issued);
                await assert.rejects(competing.run(() => { admissions++; }), { code: 'REBUILD_BUSY' });
                if (fault === 'foreign-card') await rawNodes.updateOne({ _id: id }, { $set: { ip: '192.0.2.2' } });
                if (fault === 'foreign-pin') await rawLinks.updateOne({ _id: selected._id }, { $set: { [field]: 'e'.repeat(64) } });
                const host = ['rebuild-extra-terminal-v1', String(id), sha(beforeMain), sha(afterMain), agentBefore, agentAfter,
                    '4'.repeat(64), 'applied-and-drained'];
                if (fault === 'foreign-proof') host[3] = '0'.repeat(64);
                pin = artifacts.seal({ plan: issued, step: { id: 'terminal-extra' } }, 'confirmed', Buffer.from(JSON.stringify(host)));
                try { return await hold.settle(); }
                finally { await assert.rejects(hold.settle(), { code: 'REBUILD_EXTRA_SETTLEMENT_REFUSED' }); }
            }), { allowStaleUnlock: false });

            const expectedError = {
                'no-proof': 'REBUILD_EXTRA_SETTLEMENT_REFUSED', 'foreign-proof': 'REBUILD_EXTRA_SETTLEMENT_REFUSED',
                'foreign-card': 'REBUILD_EXTRA_SETTLEMENT_REFUSED', 'foreign-pin': 'REBUILD_EXTRA_SETTLEMENT_REFUSED',
                'foreign-bridge': 'REBUILD_EXTRA_SETTLEMENT_REFUSED', 'owner-race': 'REBUILD_EXTRA_SETTLEMENT_REFUSED',
                'lost-commit': 'REBUILD_EXTRA_COMMIT_UNCONFIRMED', 'session-cleanup': 'REBUILD_EXTRA_COMMITTED_CLEANUP_FAILED',
                cache: 'REBUILD_EXTRA_COMMITTED_CLEANUP_FAILED',
                'late-proof': 'REBUILD_LOCK_RELEASE_UNCONFIRMED', 'blocked-handback': 'REBUILD_LOCK_RELEASE_UNCONFIRMED',
                'lost-handback': 'REBUILD_LOCK_RELEASE_UNCONFIRMED',
            }[fault];
            if (expectedError) await assert.rejects(run(), { code: expectedError,
                ...(expectedError === 'REBUILD_LOCK_RELEASE_UNCONFIRMED' ? { settledMain: true } : { retryAllowed: false }) });
            else assert.equal(await run(), true);
            st.mock.restoreAll();

            const committed = ['ok', 'drop', 'lost-commit', 'session-cleanup', 'cache', 'late-proof', 'blocked-handback', 'lost-handback'].includes(fault);
            const deleted = ['ok', 'drop', 'lost-handback', 'foreign-bridge'].includes(fault);
            assert.equal(commits, Number(committed));
            assert.equal(handbacks, Number(deleted || fault === 'blocked-handback'));
            assert.equal(invalidations, Number(committed && !['lost-commit', 'session-cleanup'].includes(fault)));
            assert.equal(competingOutcomes, Number(fault === 'owner-race'));
            if (fault === 'owner-race') assert.equal(conflict, 112);
            const majority = { readConcern: { level: 'majority' } };
            const reader = remote.db(db.name);
            const stored = await reader.collection(Node.collection.name).findOne({ _id: id }, majority);
            const nodeAfter = { ...card, ...(fault === 'foreign-card' && { ip: '192.0.2.2' }) };
            if (committed && !drop) nodeAfter[publicationField] = expected;
            if (committed && drop) delete nodeAfter[publicationField];
            assert.deepEqual(stored, nodeAfter);
            const pins = reader.collection(Link.collection.name);
            assert.deepEqual(await pins.findOne({ _id: selected._id }, majority), { ...selected,
                [field]: committed ? sha(afterMain) : fault === 'foreign-pin' ? 'e'.repeat(64) : sha(beforeMain) });
            assert.deepEqual(await pins.findOne({ _id: untouched._id }, majority), untouched);
            const owner = await reader.collection(REBUILD_LOCK_COLLECTION).findOne({ _id: 'apply' }, majority);
            if (deleted) assert.equal(owner, null);
            else {
                assert.deepEqual(owner.cutover, issued);
                assert.equal(owner.allowStaleUnlock, false);
                await assert.rejects(competing.run(() => { admissions++; }), { code: 'REBUILD_BUSY' });
            }
            assert.equal(admissions, 0);
            const terminal = mongo.commands.slice(writeStart);
            const writes = terminal.filter(c => c.name === 'update' && c.autocommit === false);
            const commitCommands = terminal.filter(c => c.name === 'commitTransaction');
            assert.equal(commitCommands.length, Number(committed));
            const deleteCommands = terminal.filter(c => c.name === 'delete');
            assert.equal(deleteCommands.length, Number(deleted));
            if (deleted && fault !== 'foreign-bridge') {
                assert.equal(deleteCommands[0].writeConcern.w, 'majority');
                assert.equal(deleteCommands[0].txnNumber, undefined);
            }
            if (committed) {
                assert.deepEqual(writes.map(c => c.collection), [REBUILD_LOCK_COLLECTION, Node.collection.name, Link.collection.name, REBUILD_LOCK_COLLECTION]);
                const [commit] = commitCommands;
                assert.equal(commit.autocommit, false);
                assert.equal(commit.writeConcern.w, 'majority');
                assert.ok(writes.every(c => c.lsid === commit.lsid && c.txnNumber === commit.txnNumber));
                assert.ok(terminal.every(c => c.name !== 'abortTransaction'));
            }
        });
    });
