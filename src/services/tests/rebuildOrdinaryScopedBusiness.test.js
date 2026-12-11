'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { makeLocks, REBUILD_LOCK_COLLECTION, withNodes } = require('../rebuildLocks');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { prepareExtraPublication, publicationField } = require('../rebuildExtraInboundPublication');
const { confirmedRelayExitPins, PIN_FIELD } = require('../rebuildExtraInboundExitStore');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { kcpApplyFingerprint } = require('../rebuildReverseLinkHealth');
const { stockFixture, P, Q, R, S, EAST, THIRD, FIRST, EAST_EDGE, tag, sha } = require('./helpers/stockOrdinaryScoped');

const MAIN = '/usr/local/etc/xray/config.json', BRIDGE = '/usr/local/etc/xray-bridge/config.json';
const load = Module._load;
let prepareOrdinaryScopedBusiness, verifyPublishedOrdinaryScopedBusiness, BUSINESS_COLLECTION;
try {
    Module._load = function (name, parent, ...args) {
        if (name === './classicAppliedConfig' && parent.filename === require.resolve('../rebuildOrdinaryLifecycle')) return { MAIN, BRIDGE };
        return load.call(this, name, parent, ...args);
    };
    ({ prepareOrdinaryScopedBusiness, verifyPublishedOrdinaryScopedBusiness, BUSINESS_COLLECTION } = require('../rebuildOrdinaryScopedBusiness'));
} finally { Module._load = load; }

const { dbModel, clone, copy, raw, same } = require('./helpers/scopedBusinessModel');

function fixture(t, { fault, prior = EAST, desired = THIRD, options, mongo } = {}) {
    const stageInput = stockFixture(prior, desired, options);
    for (const link of [...stageInput.links, ...stageInput.composition.links]) {
        for (const field of ['_id', 'portalNode', 'bridgeNode']) link[field] = new ObjectId(link[field]);
        if (link.rebuildApplied) link.rebuildApplied.listener = new ObjectId(link.rebuildApplied.listener);
    }
    const card = stageInput.composition.nodes.find(node => node._id === P);
    card._id = new ObjectId(P);
    const previous = { ...card, xray: { ...card.xray, extraInbounds: stageInput.previousExtras } };
    const previousComposition = { ...stageInput.composition, nodes: stageInput.composition.nodes.map(node => node === card ? previous : node) };
    card[PIN_FIELD] = [...new Set([previousComposition, stageInput.composition]
        .flatMap(composition => confirmedRelayExitPins(compileRebuildGraph(composition), P)))].sort();
    const root = fs.mkdtempSync(path.join(process.env.TMPDIR, 'c3-scoped-business-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    for (const dir of ['journal', 'artifacts']) fs.mkdirSync(path.join(root, dir), { mode: 0o700 });
    const journal = createFileCutoverJournal({ directory: path.join(root, 'journal') });
    const artifacts = createCutoverArtifactStore({ directory: path.join(root, 'artifacts'), key: randomBytes(32) });
    const store = mongo ? {
        Node: mongo.models.HyNode, Link: mongo.models.CascadeLink,
        locks: makeLocks(mongo.connection.collection(REBUILD_LOCK_COLLECTION)), trace: [],
    } : dbModel([card], stageInput.links, fault);
    const originalLinks = clone(new Map(stageInput.links.map(link => [String(link._id), link]))), trace = store.trace;
    const files = new Map();
    const createFile = ({ nodeId, profile }) => `${root}/${nodeId}-${profile}`;
    for (const file of stageInput.current) {
        const filename = createFile(file);
        fs.writeFileSync(filename, file.bytes, { mode: 0o600 });
        files.set(`${file.nodeId}:${file.profile}`, filename);
    }
    const image = (id, profile, xray) => {
        const filename = files.get(`${id}:${profile}`), bytes = fs.readFileSync(filename), s = fs.statSync(filename, { bigint: true });
        return { data: bytes.toString('base64'), metadata: [384, 0, 0], generation: [s.dev, s.ino, s.ctimeNs].map(String), ...(xray && { xray }) };
    };
    stageInput.before = stageInput.current.map(f => ({ nodeId: f.nodeId, profile: f.profile, sha256: f.sha256,
        generation: image(f.nodeId, f.profile).generation.join(':') }));
    stageInput.current = stageInput.current.map((f, i) => ({ ...f, generation: stageInput.before[i].generation }));
    const peers = new Map(stageInput.nodes.map(({ id, direct }) => [id, { direct: direct ?? null, transport: {
        async verifyMainConnection() { return true; },
        async observeMain(command) {
            const withMetadata = command.endsWith(` --metadata ${MAIN}`);
            assert.ok(withMetadata || command.endsWith(` ${BRIDGE}`));
            const profiles = withMetadata ? ['main'] : command.endsWith(` ${MAIN} ${BRIDGE}`) ? ['main', 'bridge'] : ['bridge'];
            return { code: 0, stderr: '', stdout: JSON.stringify(profiles.map(profile => {
                const { data, generation, metadata } = image(id, profile);
                return [sha(Buffer.from(data, 'base64')), generation, ...(withMetadata ? [metadata] : [])];
            })) };
        },
    } }]));
    let prepared, commitChecks = 0;
    const run = () => store.locks.run((verify, retain) => withNodes(stageInput.nodes.map(node => node.id), async () => {
        prepared = await prepareOrdinaryScopedBusiness({ ...store, stageInput, verify, retain,
            async verifyScope({ identity, session }) {
                if (session) {
                    if (mongo) {
                        assert.equal(session.client, mongo.connection.getClient());
                        assert.equal(session.inTransaction(), true);
                    } else assert.equal(session, store.session);
                    trace.push('transaction-scope');
                }
                return !identity || fault !== 'before-open-verification';
            },
            async invalidate({ subscriberPublication }) { assert.equal(subscriberPublication, true); trace.push('invalidate'); },
        });
        if (fault === 'before-open') store.current.links.get(FIRST).foreign = true;
        if (fault === 'opening-telemetry') {
            Object.assign(store.current.nodes.get(P), {
                agentLastSeen: new Date(1700000000000), updatedAt: new Date(1700000000001),
            });
            store.current.links.get(FIRST).latencyMs = new BSON.Int32(72);
        }
        const result = await prepared.run({ journal, artifacts, peers, timeout: 30000,
            readDirectAuthority: async id => peers.get(id).direct,
            async openGuardedWindow(id, transport, opts) {
                trace.push(`open:${id}`);
                assert.equal(transport, peers.get(id).transport);
                assert.equal(await opts.verifyOwner(), true);
                let original, target, guarded, read, agent = [101, '2'.repeat(32)], runtime = [100, '1'.repeat(32)];
                return {
                    async request(frame) {
                        assert.equal(await opts.verifyBeforeFrame(JSON.stringify(frame)), true);
                        let value = null;
                        switch (frame.action) {
                            case 'read': {
                                const { data, metadata, generation } = image(id, 'bridge');
                                const bridge = { sha256: sha(Buffer.from(data, 'base64')), metadata, generation, invocationId: null };
                                guarded = { ...image(id, 'main', runtime), agent, bridge };
                                read = frame;
                                value = guarded;
                                break;
                            }
                            case 'stop': {
                                const { data, metadata, generation, xray, bridge } = guarded;
                                const before = sha(JSON.stringify(['rebuild-main-stop-before-v1',
                                    [sha(Buffer.from(data, 'base64')), metadata, generation, xray],
                                    [bridge.sha256, bridge.metadata, bridge.generation, bridge.invocationId], agent]));
                                assert.equal(frame.beforeSha256, before);
                                trace.push(`stop:${id}`);
                                if (fault === 'refused' || fault === 'rollback' && id === P && read.direction === 'forward') {
                                    const { scope, operationId, fenceId, planDigest } = opts.bootstrap.scopedStop;
                                    const bindingSha256 = sha(JSON.stringify(['rebuild-main-stop-no-effect-v1', scope,
                                        operationId, fenceId, planDigest, id, read.stepId, read.direction, before]));
                                    return { ok: false, reason: 'REBUILD_MAIN_STOP_NO_EFFECT', bindingSha256 };
                                }
                                break;
                            }
                            case 'capture':
                                original = image(id, 'main'); target = frame.target;
                                value = { before: original, desired: target }; break;
                            case 'publish': {
                                const filename = files.get(`${id}:main`);
                                assert.equal(frame.beforeSha256, sha(JSON.stringify(original)));
                                fs.writeFileSync(filename + '.stage', Buffer.from(target, 'base64'));
                                fs.renameSync(filename + '.stage', filename);
                                value = image(id, 'main'); break;
                            }
                            case 'restart': runtime = [runtime[0] + 1, (runtime[0] + 1).toString(16).padStart(32, '0')];
                                value = image(id, 'main', runtime); break;
                            case 'start': agent = [agent[0] + 1, (agent[0] + 1).toString(16).padStart(32, '0')]; break;
                            case 'reconcile': case 'verify': value = image(id, 'main', runtime); break;
                            case 'release': trace.push(`release:${id}`); break;
                        }
                        return { ok: true, value };
                    },
                    async finish() { if (fault === 'release') throw Error('missing writer exit'); },
                    async abortAndDrain() { trace.push(`abort-writer:${id}`); },
                };
            },
            async verifyReconciled() { return Buffer.from('modeled runtime and users'); },
            async proveRoute(phase) { trace.push(phase); return Buffer.from('modeled route'); },
            async verifyRelease() { return true; },
            verifyCommitConnections() { return fault !== 'precommit' && (++commitChecks !== 2 || fault !== 'connections-at-ack'); },
        });
        if (fault === 'handback') store.current.nodes.get(P).foreign = true;
        return result;
    }), { allowStaleUnlock: fault === 'stale-owner' });
    return { stageInput, store, trace, run, journal, artifacts, get prepared() { return prepared; }, originalLinks, card, files };
}

function assertApplied(f, recovered = false) {
    const { stageInput, store, card, trace, originalLinks } = f;
    const actualCard = BSON.deserialize(raw(store.current.nodes.get(P)));
    const actualMain = fs.readFileSync(f.files.get(`${P}:main`));
    const expected = prepareExtraPublication(card, JSON.parse(actualMain), { nodeId: P, added: [], removed: [], edited: [tag] });
    assert.deepEqual(actualCard[publicationField], expected.update.$set[publicationField]);
    assert.deepEqual(actualCard[PIN_FIELD] ?? [], confirmedRelayExitPins(compileRebuildGraph(stageInput.composition), P));
    assert.deepEqual(actualCard.xray, card.xray);
    for (const [linkId, stored] of store.current.links) {
        const before = originalLinks.get(linkId), source = String(stored.portalNode);
        const final = sha(fs.readFileSync(f.files.get(`${source}:main`)));
        assert.equal(stored.rebuildAppliedMainSha256, final);
        if (final === before.rebuildAppliedMainSha256) { assert.ok(same(stored, before)); continue; }
        assert.notEqual(stored.rebuildApplyEpoch, before.rebuildApplyEpoch);
        if (stored.tunnelTransport === 'kcp') assert.equal(stored.rebuildKcpApplied,
            kcpApplyFingerprint(BSON.deserialize(raw(stored)), stored.rebuildApplyEpoch));
    }
    assert.equal(store.commits.length, 1);
    if (recovered) return;
    assert.ok(trace.indexOf('transaction-scope') < trace.indexOf('commit'));
    assert.ok(trace.indexOf('commit') < trace.indexOf('invalidate'));
    assert.ok(trace.indexOf('invalidate') < trace.indexOf(`release:${P}`));
    assert.ok(trace.indexOf(`release:${P}`) < trace.indexOf('release-owner'));
    assert.equal(store.owner, undefined);
    assert.deepEqual(trace.filter(item => item.startsWith('open:')).sort(), [P, R, S].map(id => `open:${id}`));
    assert.ok(!trace.includes(`write:${[...originalLinks].find(([, link]) => String(link.portalNode) === Q)[0]}`));
}

test('settles the exact selected receipt, guard and changed source pins through the original owner', async t => {
    const previous = process.env.ENCRYPTION_KEY;
    process.env.ENCRYPTION_KEY = 'fixture-only-ordinary-scoped-kcp-root';
    t.after(() => { if (previous === undefined) delete process.env.ENCRYPTION_KEY; else process.env.ENCRYPTION_KEY = previous; });
    const f = fixture(t, { options: { terminalTransport: 'kcp', first: 'reverse', middle: 'reverse' } });
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assertApplied(f);
    await assert.rejects(f.prepared.run({}), { code: 'REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED' });
});

test('local replica set: ordinary scoped Apply commits the business receipt and restores the owner before handback',
    { skip: !process.env.C3_MONGOD, timeout: 55_000 }, async t => {
        const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
        t.after(() => mongo.stop());
        await mongo.start();
        const f = fixture(t, { mongo });
        const { Node, Link } = f.store;
        const db = mongo.connection;
        const locks = db.collection(REBUILD_LOCK_COLLECTION), receipts = db.collection(BUSINESS_COLLECTION);
        await db.createCollection(BUSINESS_COLLECTION);
        await Node.collection.insertOne(f.card);
        await Link.collection.insertMany(f.stageInput.links);

        // Observe the stock Mongo transaction while the shared fixture models
        // the host windows. No Mongo operation is intercepted.
        const wire = [], pending = new Map();
        const client = db.getClient();
        client.on('commandStarted', ({ commandName, command, requestId }) => {
            const collection = command[commandName];
            if (command.autocommit !== false || !(commandName === 'update' ||
                collection === BUSINESS_COLLECTION || ['commitTransaction', 'abortTransaction'].includes(commandName))) return;
            const entry = { name: commandName, collection, command };
            wire.push(entry);
            pending.set(requestId, entry);
        });
        client.on('commandSucceeded', ({ requestId, reply }) => {
            const entry = pending.get(requestId);
            if (entry) entry.reply = reply;
        });
        client.on('commandFailed', ({ requestId, failure }) => {
            const entry = pending.get(requestId);
            if (entry) entry.failure = failure;
        });

        let result;
        try { result = await f.run(); }
        finally {
            t.diagnostic(JSON.stringify(wire.map(({ name, collection, command, reply, failure }) => {
                const error = failure ?? reply?.writeErrors?.[0];
                return { name, collection, collation: command.collation, ok: reply?.ok,
                    n: reply?.n, nModified: reply?.nModified,
                    ...(error && { code: error.code, codeName: error.codeName, message: error.errmsg ?? error.message }) };
            })));
        }
        assert.deepEqual(result, { status: 'applied', retryAllowed: false });

        const majority = { readConcern: { level: 'majority' } };
        const [receipt, ...extra] = await receipts.find({}, majority).toArray();
        assert.ok(receipt);
        assert.deepEqual(extra, []);
        const terminal = f.journal.read(receipt.identity.scope);
        assert.equal(terminal.status, 'applied');
        assert.equal(receipt.head, terminal.head);
        assert.equal(await verifyPublishedOrdinaryScopedBusiness({ Node, Link, identity: receipt.identity,
            head: terminal.head, portalId: P, linkIds: [...f.originalLinks.keys()] }), true);
        assert.equal(await locks.findOne({ _id: 'apply' }, majority), null);

        const card = await Node.collection.findOne({ _id: new ObjectId(P) }, majority);
        const finalMain = JSON.parse(fs.readFileSync(f.files.get(`${P}:main`), 'utf8'));
        const publication = prepareExtraPublication(f.card, finalMain, { nodeId: P, added: [], removed: [], edited: [tag] });
        assert.deepEqual(card[publicationField], publication.update.$set[publicationField]);
        assert.deepEqual(card[PIN_FIELD], confirmedRelayExitPins(compileRebuildGraph(f.stageInput.composition), P));
        assert.deepEqual(card.xray, f.card.xray);
        const changed = [];
        for (const link of await Link.collection.find({}, majority).toArray()) {
            const id = String(link._id), before = f.originalLinks.get(id);
            const main = fs.readFileSync(f.files.get(`${link.portalNode}:main`));
            assert.equal(link.rebuildAppliedMainSha256, sha(main));
            if (link.rebuildAppliedMainSha256 !== before.rebuildAppliedMainSha256) {
                assert.notEqual(link.rebuildApplyEpoch, before.rebuildApplyEpoch);
                changed.push(id);
            } else assert.ok(same(link, before));
        }
        assert.ok(changed.length > 0);

        assert.deepEqual(wire.map(({ name, collection }) => [name, collection]), [
            ['update', locks.collectionName], ['update', Node.collection.collectionName],
            ...changed.map(() => ['update', Link.collection.collectionName]),
            ['insert', receipts.collectionName], ['find', receipts.collectionName],
            ['update', locks.collectionName], ['commitTransaction', 1],
        ]);
        const [touch] = wire;
        const [insert, readback, restore, commit] = wire.slice(-4);
        assert.ok(touch.command.lsid && touch.command.txnNumber);
        for (const { command, reply } of wire) {
            assert.deepEqual(command.lsid, touch.command.lsid);
            assert.deepEqual(command.txnNumber, touch.command.txnNumber);
            assert.equal(reply.ok, 1);
        }
        assert.equal(touch.reply.nModified, 1);
        assert.equal(restore.reply.nModified, 1);
        const heartbeat = entry => +entry.command.updates[0].u.$set.heartbeat;
        assert.equal(heartbeat(touch), heartbeat(restore) + 1);
        assert.equal(heartbeat(restore), +touch.command.updates[0].q.$expr.$eq[1].$literal.heartbeat);
        assert.equal(insert.reply.n, 1);
        assert.equal(Object.hasOwn(insert.command, 'collation'), false);
        assert.deepEqual(readback.command.collation, { locale: 'simple' });
        assert.equal(commit.command.writeConcern.w, 'majority');
    });

test('withdrawal clears stale guards while the published listener persists', async t => {
    const f = fixture(t, { desired: null });
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assertApplied(f);
    assert.equal(Object.hasOwn(f.store.current.nodes.get(P), PIN_FIELD), false);
});

test('acknowledged commit admits an independent health sample', async t => {
    const f = fixture(t, { fault: 'health' });
    assert.equal((await f.run()).status, 'applied');
    assertApplied(f);
    assert.equal(f.store.current.links.get(FIRST).latencyMs.valueOf(), 96);
});

test('opening admits newer telemetry and settles against exact transaction rows', async t => {
    const f = fixture(t, { fault: 'opening-telemetry' });
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false });
    assert.equal(f.store.commits.length, 1);
    assert.equal(f.store.owner, undefined);
    const card = f.store.current.nodes.get(P);
    assert.equal(card.agentLastSeen.getTime(), 1700000000000);
    assert.equal(card.updatedAt.getTime(), 1700000000001);
    assert.equal(f.store.current.links.get(FIRST).latencyMs.valueOf(), 72);
});

for (const fault of ['cas', 'commit', 'connections-at-ack', 'postimage', 'release', 'handback']) {
    test(`${fault} withholds owner handback`, async t => {
        const f = fixture(t, { fault });
        await assert.rejects(f.run(), { code: fault === 'handback' ? 'REBUILD_LOCK_RELEASE_UNCONFIRMED' : 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
        assert.ok(f.store.owner?.cutover && f.store.owner.allowStaleUnlock === false);
        assert.ok(!f.trace.includes('release-owner'));
        assert.equal(f.store.commits.length, Number(fault !== 'cas'));
        assert.equal(f.trace.includes('abort'), fault === 'cas');
        assert.equal(f.trace.includes('invalidate'), fault === 'release' || fault === 'handback');
        if (fault === 'cas') assert.ok(same(f.store.current.nodes.get(P), copy(f.card)));
        if (fault === 'commit') assert.notEqual(f.store.current.links.get(FIRST).rebuildApplyEpoch, f.originalLinks.get(FIRST).rebuildApplyEpoch);
    });
}

for (const [fault, status] of [['refused', 'refused'], ['rollback', 'rolled-back']]) {
    test(`unchanged private business readback settles ${status} without business writes`, async t => {
        const f = fixture(t, { fault });
        assert.deepEqual(await f.run(), { status, retryAllowed: false });
        assert.equal(f.store.commits.length, 0);
        assert.equal(f.store.owner, undefined);
        assert.ok(!f.trace.includes('invalidate'));
        assert.ok(same(f.store.current.nodes.get(P), copy(f.card)));
        for (const [id, row] of f.originalLinks) assert.ok(same(f.store.current.links.get(id), row));
    });
}

for (const [fault, description] of [['before-open', 'exact preimage drift'], ['before-open-verification', 'scope verifier refusal']]) {
    test(`${description} after prepare refuses before any held windows open`, async t => {
        const f = fixture(t, { fault });
        assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false,
            transitRefusal: { code: 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', detail: { code: 'SCOPE:BUSINESS_VERIFY' } } });
        assert.ok(!f.trace.some(item => item.startsWith('open:')));
        assert.equal(f.store.commits.length, 0);
    });
}

test('a stale-unlockable original owner supplies no business authority', async t => {
    const f = fixture(t, { fault: 'stale-owner' });
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED' });
    assert.ok(!f.trace.some(item => item.startsWith('open:')));
});

test('applied recovery computes and verifies the stock business publication after a precommit failure', async t => {
    const f = fixture(t, { fault: 'precommit' });
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    const identity = f.store.owner.cutover;
    const state = f.journal.read(identity.scope);
    assert.equal(state.status, 'applied');
    const proof = f.artifacts.read({ plan: state.plan, step: { id: 'terminal' } }, 'confirmed', state.terminalProof);
    const pins = JSON.parse(proof.subarray(0, proof.indexOf(10)));
    const recovery = { identity, steps: state.plan.steps, mainPins: Object.fromEntries(f.stageInput.nodes.map(({ id }) =>
        [id, pins[`${id}:main`].sha256])), proveBusiness: async ids => ids.length === f.originalLinks.size };
    const { transactOnce } = require('../rebuildRelayInstallTransaction');
    await withNodes(f.stageInput.nodes.map(({ id }) => id), async () => {
        const { settleBusiness } = await prepareOrdinaryScopedBusiness({ ...f.store, stageInput: f.stageInput,
            verify: async () => true, verifyScope: async () => true, recovery });
        assert.equal(await transactOnce(f.store.Node, f.store.Link, settleBusiness), true);
    });
    assertApplied(f, true);
    assert.equal(f.journal.read(identity.scope).head, state.head);
});

test('majority business receipt verifies an already committed applied operation without republishing', async t => {
    const f = fixture(t, { fault: 'commit' });
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN' });
    const identity = f.store.owner.cutover;
    const state = f.journal.read(identity.scope);
    assert.equal(state.status, 'applied');
    const { Node, Link } = f.store;
    const input = { Node, Link, identity, head: state.head, portalId: P, linkIds: [...f.originalLinks.keys()] };
    const seen = [...f.trace];
    const epoch = f.store.current.links.get(FIRST).rebuildApplyEpoch;
    assert.equal(await verifyPublishedOrdinaryScopedBusiness(input), true);
    assert.deepEqual(f.trace, seen);
    assert.equal(f.store.current.links.get(FIRST).rebuildApplyEpoch, epoch);
    f.store.current.links.get(FIRST).rebuildAppliedMainSha256 = sha('drifted business');
    await assert.rejects(verifyPublishedOrdinaryScopedBusiness(input), { code: 'REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED' });
});
