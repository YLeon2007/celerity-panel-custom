'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const { tmpdir } = require('node:os');
const { createHash, randomUUID } = require('node:crypto');
const { mongo: { BSON, ObjectId, Int32, Double } } = require('mongoose');
const { createMainPublicationEvidence, mainPublicationImage, COLLECTION } = require('../rebuildMainPublicationEvidence');
const { createFileCutoverJournal, createScopedCutoverExecutor } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { transactOnce } = require('../rebuildRelayInstallTransaction');

const sha = value => createHash('sha256').update(value).digest('hex');
const refused = { code: 'REBUILD_MAIN_PUBLICATION_UNPROVED' };
const nodeIds = ['1'.repeat(24), '2'.repeat(24)];
const linkId = '3'.repeat(24);
const main = sha('published MAIN');
const row = { _id: new ObjectId(linkId), portalNode: new ObjectId(nodeIds[0]), bridgeNode: new ObjectId(nodeIds[1]),
    active: true, rebuildAppliedMainSha256: main, rebuildApplyEpoch: 'a'.repeat(32), status: 'deployed',
    foreign: { count: new Int32(7), nested: [null, { b: 1, a: 2 }] } };
const state = { _id: new ObjectId('4'.repeat(24)), node: new ObjectId(nodeIds[1]), desiredState: 'installed', status: 'installed',
    routingMode: 'follow-relay', routingVersion: new Int32(1), rebuildInstallToken: 'synthetic owner', lastVerifiedAt: new Date(1) };
const clone = value => BSON.deserialize(BSON.serialize(value), { promoteValues: false });

async function fixture(t) {
    const root = fs.mkdtempSync(path.join(tmpdir(), 'rebuild-main-publication-'));
    t.after(() => fs.rmSync(root, { recursive: true }));
    for (const dir of ['journal', 'artifacts']) fs.mkdirSync(path.join(root, dir), { mode: 0o700 });
    const key = Buffer.alloc(32, 42);
    const stores = () => ({ journal: createFileCutoverJournal({ directory: path.join(root, 'journal') }),
        artifacts: createCutoverArtifactStore({ directory: path.join(root, 'artifacts'), key }) });
    const { journal, artifacts } = stores();
    const operationId = randomUUID();
    const identity = { scope: operationId, operationId, fenceId: randomUUID(), planDigest: sha('original plan') };
    const plan = { ...identity, steps: [{ id: 'relay', phase: 'prepare', window: 'main-agent' }] };
    const manifest = nodeIds.map(id => [id, sha(id), id === nodeIds[0] ? main : sha('unchanged MAIN')]);
    const proof = Buffer.from(JSON.stringify(['rebuild-panel-main-v1', 'forward', manifest]) + '\nprivate synthetic proof');
    const fakePin = () => ({ id: randomUUID(), sha256: sha('synthetic step reply') });
    const adapter = {
        verifyFence: () => true,
        capture: () => ({ before: fakePin(), desired: fakePin() }),
        captureMainPublication: () => ({ before: fakePin(), desired: fakePin() }),
        dispatch: (_, submit) => submit(async checkpoint => {
            let prior = null;
            for (const phase of ['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile']) {
                prior = await checkpoint(phase, prior, () => true);
            }
            return prior;
        }),
        verify: fakePin,
        prove: () => true,
        verifyTerminal: ctx => artifacts.seal(ctx, 'confirmed', proof),
        observe() { assert.fail('read-only recovery must not observe or dispatch on hosts'); },
    };
    assert.equal((await createScopedCutoverExecutor({ journal, adapter }).execute(plan)).status, 'applied');
    const final = journal.read(plan.scope);
    const journalFile = path.join(root, 'journal', `cutover-${sha(plan.scope)}.jsonl`);
    const proofFile = path.join(root, 'artifacts', `${final.terminalProof.id}.sealed`);

    // Model only the Mongo wire boundary. Use real typed BSON, actual files,
    // and stock transactOnce; committed rows become visible together or not at all.
    let committed = { links: [{ ...clone(row), rebuildApplyEpoch: 'b'.repeat(32) }], states: [clone(state)], receipts: new Map() };
    const count = { insert: 0, commit: 0, abort: 0 };
    const fault = {};
    let currentSession;
    const client = { db: () => ({ async command(command, { session }) {
        assert.equal(command.commitTransaction, 1);
        assert.equal(command.writeConcern.w, 'majority');
        assert.equal(session, currentSession);
        assert(session.inTransaction());
        count.commit++;
        committed = session.staged;
        if (fault.commitReplyLost) throw Error('synthetic lost commit reply');
        return { ok: 1 };
    } }) };
    function selected(opts) {
        assert.equal(opts.raw, true);
        if (!opts.session) {
            assert.equal(opts.readPreference, 'primary');
            assert.equal(opts.readConcern.level, 'majority');
            return committed;
        }
        assert.equal(opts.session, currentSession);
        assert(opts.session.inTransaction());
        assert(!opts.readConcern);
        return opts.session.staged;
    }
    const db = {
        getClient: () => client,
        async startSession() {
            let active = false;
            return currentSession = {
                client,
                transaction: { transition() { active = false; } },
                inTransaction: () => active,
                startTransaction(opts) {
                    assert.equal(opts.readConcern.level, 'snapshot');
                    assert.equal(opts.writeConcern.w, 'majority');
                    this.staged = { links: committed.links.map(clone), states: committed.states.map(clone), receipts: new Map(committed.receipts) };
                    active = true;
                },
                async abortTransaction() { count.abort++; active = false; },
                async endSession() { assert(!active); },
            };
        },
        collection(name) {
            assert.equal(name, COLLECTION);
            return {
                async insertOne(receipt, opts) {
                    assert.equal(opts.session, currentSession);
                    assert(opts.session.inTransaction());
                    assert(!opts.writeConcern);
                    const rows = opts.session.staged.receipts;
                    count.insert++;
                    assert(!committed.receipts.has(receipt._id));
                    if (rows.has(receipt._id)) throw Object.assign(Error('fixture duplicate'), { code: 11000 });
                    rows.set(receipt._id, BSON.serialize(receipt));
                    return { acknowledged: !fault.insertAckLost, insertedId: receipt._id };
                },
                async findOne({ _id }, opts) {
                    const found = selected(opts).receipts.get(_id);
                    return found ? Buffer.from(found) : null;
                },
            };
        },
    };
    const cursor = rows => ({ async *[Symbol.asyncIterator]() { for (const item of rows) yield BSON.serialize(item); } });
    const Link = { db, collection: { find(filter, opts) {
        assert.deepEqual(filter, { $or: [{ active: true }, { rebuildDelete: true }] });
        return cursor(selected(opts).links.filter(row => row.active || row.rebuildDelete));
    } } };
    const State = { db, collection: { find(filter, opts) {
        assert.deepEqual(filter.node.$in.map(String), nodeIds);
        assert.equal(opts.projection.rebuildInstallToken, 1);
        assert.equal(opts.projection.lastVerifiedAt, undefined);
        return cursor(selected(opts).states.map(row => Object.fromEntries(Object.entries(row).filter(([key]) => opts.projection[key]))));
    } } };
    const fresh = () => createMainPublicationEvidence({ Link, State });
    const evidence = fresh();
    const recovery = () => ({ ...stores(), identity, nodeIds, head: final.head });
    const verify = (override = {}) => fresh().verify({ ...recovery(), ...override });
    const stateSnapshot = await evidence.snapshotStates(nodeIds);
    const business = new Map([[linkId, { bytes: mainPublicationImage(clone(row)) }]]);
    const stage = async (override = {}) => transactOnce(Link, State, async session => {
        session.staged.links[0] = clone(row); // modeled Link.collection transactional publication
        fault.afterLinkWrite?.(session.staged);
        await evidence.stage({ session, journal, artifacts, plan, head: final.head, proofSha256: sha(proof),
            linkId, nodeIds, business, stateSnapshot, ...override });
        assert.equal(committed.receipts.size, 0);
        assert.equal(committed.links[0].rebuildApplyEpoch, 'b'.repeat(32));
        if (fault.beforeCommit) throw Error('synthetic veto after staged receipt');
    });
    return { stage, verify, count, fault, proofFile, journalFile, identity, committed: () => committed };
}

test('fresh reader requires exact terminal proof and same-commit typed publication; health is advisory', async t => {
    const f = await fixture(t);
    // A matching terminal journal and current business image are not a receipt.
    f.committed().links[0] = clone(row);
    await assert.rejects(f.verify(), refused);
    assert.equal(f.count.insert, 0);
    f.committed().links[0].rebuildApplyEpoch = 'b'.repeat(32);
    await f.stage();
    const committed = f.committed();
    assert.equal(committed.links[0].rebuildApplyEpoch, row.rebuildApplyEpoch);
    assert.equal(committed.receipts.size, 1);
    assert(![...committed.receipts.values()][0].includes(Buffer.from(state.rebuildInstallToken)));
    Object.assign(committed.links[0], { status: 'offline', lastError: 'advisory', updatedAt: new Date(3), rebuildReverseObservation: { sample: true } });
    committed.states[0].lastVerifiedAt = new Date(4);
    assert.equal(await f.verify(), true);
    committed.links[0].foreign.count = new Double(7); // same promoted JS value, different persisted type
    await assert.rejects(f.verify(), refused);
    committed.links[0].foreign.count = new Int32(7);
    committed.links[0].rebuildAppliedMainSha256 = sha('wrong published MAIN');
    await assert.rejects(f.verify(), refused);
    committed.links[0].rebuildAppliedMainSha256 = main;
    committed.states[0].routingVersion = new Double(1);
    await assert.rejects(f.verify(), refused);
    assert.deepEqual(f.count, { insert: 1, commit: 1, abort: 0 });
});

test('wrong plan, damaged proof and missing finish cannot authorize readback', async t => {
    const f = await fixture(t);
    await assert.rejects(f.stage({ proofSha256: sha('unrelated proof') }), refused);
    await f.stage();
    await assert.rejects(f.verify({ identity: { ...f.identity, planDigest: sha('another plan') } }), refused);
    const sealed = fs.readFileSync(f.proofFile);
    fs.writeFileSync(f.proofFile, Buffer.concat([sealed, Buffer.from('x')]));
    await assert.rejects(f.verify(), refused);
    fs.writeFileSync(f.proofFile, sealed);
    assert.equal(await f.verify(), true);
    const lines = fs.readFileSync(f.journalFile, 'utf8').trimEnd().split('\n');
    assert.equal(JSON.parse(lines.pop()).event.type, 'finish');
    fs.writeFileSync(f.journalFile, lines.join('\n') + '\n');
    await assert.rejects(f.verify({ head: undefined }), refused);
    await assert.rejects(f.stage(), refused);
    assert.equal(f.count.insert, 1);
});

test('receipt insert refusal or later veto aborts link publication too', async t => {
    const f = await fixture(t);
    f.fault.insertAckLost = true;
    await assert.rejects(f.stage(), refused);
    assert.equal(f.committed().receipts.size, 0);
    assert.equal(f.committed().links[0].rebuildApplyEpoch, 'b'.repeat(32));
    f.fault.insertAckLost = false;
    f.fault.beforeCommit = true;
    await assert.rejects(f.stage(), /veto after staged receipt/);
    await assert.rejects(f.verify(), refused);
    assert.deepEqual(f.count, { insert: 2, commit: 0, abort: 2 });
});

test('refuses a wrong in-session business or state image before storing evidence', async t => {
    const f = await fixture(t);
    f.fault.afterLinkWrite = ({ links }) => { links[0].foreign.count = new Double(7); };
    await assert.rejects(f.stage(), refused);
    f.fault.afterLinkWrite = ({ states }) => { states[0].rebuildInstallToken = 'different owner'; };
    await assert.rejects(f.stage(), refused);
    assert.equal(f.committed().receipts.size, 0);
    assert.deepEqual(f.count, { insert: 0, commit: 0, abort: 2 });
});

test('majority read rejects altered receipt plan/proof or over-limit evidence', async t => {
    const f = await fixture(t);
    await f.stage();
    const entries = f.committed().receipts;
    const id = f.identity.operationId;
    const original = BSON.deserialize(entries.get(id));
    for (const change of [
        { planDigest: sha('wrong recorded plan') },
        { proof: { ...original.proof, plaintextSha256: sha('wrong recorded proof') } },
        { excess: 'a'.repeat(64 * 1024) },
    ]) {
        entries.set(id, BSON.serialize({ ...original, ...change }));
        await assert.rejects(f.verify(), refused);
    }
    entries.set(id, BSON.serialize(original));
    assert.equal(await f.verify(), true);
});

test('lost commit reply is not retried; later read-only verification can see both committed images', async t => {
    const f = await fixture(t);
    f.fault.commitReplyLost = true;
    await assert.rejects(f.stage(), /lost commit reply/);
    assert.equal(await f.verify(), true);
    assert.deepEqual(f.count, { insert: 1, commit: 1, abort: 0 });
});
