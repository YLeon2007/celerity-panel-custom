'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { makeLocks, withNodes, REBUILD_LOCK_COLLECTION } = require('../rebuildLocks');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { prepareExtraPublication, publicationField } = require('../rebuildExtraInboundPublication');
const { confirmedRelayExitPins, PIN_FIELD } = require('../rebuildExtraInboundExitStore');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { kcpApplyFingerprint } = require('../rebuildReverseLinkHealth');
const { stockFixture, P, Q, R, S, EAST, THIRD, FIRST, EAST_EDGE, tag, sha } = require('./helpers/stockOrdinaryScoped');

const MAIN = '/usr/local/etc/xray/config.json', BRIDGE = '/usr/local/etc/xray-bridge/config.json';
const load = Module._load;
let prepareOrdinaryScopedBusiness;
try {
    Module._load = function (name, parent, ...args) {
        if (name === './classicAppliedConfig' && parent.filename === require.resolve('../rebuildOrdinaryLifecycle')) return { MAIN, BRIDGE };
        return load.call(this, name, parent, ...args);
    };
    ({ prepareOrdinaryScopedBusiness } = require('../rebuildOrdinaryScopedBusiness'));
} finally { Module._load = load; }

const raw = value => BSON.serialize(value);
const typed = value => BSON.deserialize(value, { promoteValues: false, bsonRegExp: true });
const same = (a, b) => raw({ a }).equals(raw({ a: b }));
const matches = (doc, filter) => Object.entries(filter).every(([k, v]) => {
    if (k === '$or') return v.some(clause => matches(doc, clause));
    if (k === '$expr') { assert.equal(v.$eq[0], '$$ROOT'); return same(doc, v.$eq[1].$literal); }
    if (v?.$in) return Array.isArray(doc[k]) ? doc[k].some(x => v.$in.some(item => same(item, x))) : v.$in.some(item => same(item, doc[k]));
    if (v?.$exists !== undefined) return Object.hasOwn(doc, k) === v.$exists;
    return same(doc[k], v);
});
const copy = row => typed(raw(row));
const clone = map => new Map([...map].map(([id, row]) => [id, copy(row)]));
const update = (doc, { $set, $unset }) => {
    const next = { ...doc, ...copy($set ?? {}) };
    for (const key of Object.keys($unset ?? {})) delete next[key];
    return next;
};

function dbModel(card, links, fault) {
    const current = { nodes: new Map([[String(card._id), copy(card)]]), links: new Map(links.map(row => [String(row._id), copy(row)])),
        [REBUILD_LOCK_COLLECTION]: new Map() };
    const trace = [], commits = [], session = {
        inTransaction: () => session.active,
        startTransaction(options) { assert.deepEqual(options, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' }, readPreference: 'primary' });
            session.active = true; session.rows = Object.fromEntries(Object.entries(current).map(([k, rows]) => [k, clone(rows)])); },
        transaction: { transition(status) { assert.equal(status, 'TRANSACTION_COMMITTED'); session.active = false; } },
        async abortTransaction() { trace.push('abort'); session.active = false; },
        async endSession() { assert.equal(session.active, false); trace.push('end'); },
    };
    let faulted = false;
    const collections = Object.fromEntries(Object.keys(current).map(name => {
        const table = options => {
            if (options?.session) { assert.equal(options.session, session); assert.ok(session.active); return session.rows[name]; }
            return current[name];
        };
        const results = (filter, options) => {
            if (name !== REBUILD_LOCK_COLLECTION) {
                assert.equal(options.raw, true);
                if (!options.session) {
                    assert.equal(options.readPreference, 'primary'); assert.deepEqual(options.readConcern, { level: 'majority' });
                    if (commits.length && !faulted && name === 'links') {
                        faulted = true;
                        if (fault === 'health') current.links.get(FIRST).latencyMs = new BSON.Int32(96);
                        if (fault === 'postimage') current.links.get(FIRST).rebuildAppliedMainSha256 = sha('wrong business postimage');
                    }
                }
            }
            return [...table(options).values()].filter(doc => matches(doc, filter)).map(doc => options?.raw ? raw(doc) : BSON.deserialize(raw(doc)));
        };
        return [name, {
            name, async findOne(filter, opts) { return results(filter, opts)[0] ?? null; },
            find(filter, opts) { return { async *[Symbol.asyncIterator]() { yield* results(filter, opts); }, async close() {} }; },
            async insertOne(doc, opts) {
                const rows = table(opts);
                if (rows.has(doc._id)) throw Object.assign(Error('duplicate fixture row'), { code: 11000 });
                rows.set(doc._id, copy(doc));
                return { acknowledged: true };
            },
            async updateMany(filter, delta, opts) {
                if (opts.session && name === 'links' && fault === 'cas' && String(filter._id) === EAST_EDGE) {
                    session.rows.links.get(EAST_EDGE).foreign = true;
                }
                let count = 0, modifiedCount = 0;
                const rows = table(opts);
                for (const [key, doc] of rows) if (matches(doc, filter)) {
                    const result = update(doc, delta);
                    rows.set(key, result); count++; modifiedCount += Number(!same(doc, result));
                    trace.push(opts?.session ? `write:${key}` : 'promote');
                }
                return { acknowledged: true, matchedCount: count, modifiedCount };
            },
            async deleteMany(filter, opts) {
                const rows = table(opts), keys = [...rows].filter(([, doc]) => matches(doc, filter)).map(([key]) => key);
                for (const key of keys) rows.delete(key);
                if (keys.length) trace.push('release-owner');
                return { acknowledged: true, deletedCount: keys.length };
            },
        }];
    }));
    const client = { db(name) { assert.equal(name, 'admin'); return { async command(cmd, opts) {
        assert.equal(opts.session, session); assert.deepEqual(cmd.writeConcern, { w: 'majority', wtimeout: 5000 });
        assert.equal(cmd.commitTransaction, 1); assert.equal(commits.length, 0);
        for (const name of Object.keys(current)) current[name] = session.rows[name];
        commits.push(cmd); trace.push('commit');
        if (fault === 'commit') throw Error('commit reply lost');
        return { ok: 1 };
    } }; } };
    session.client = client;
    const db = { collection: name => collections[name], getClient: () => client, startSession: async () => session };
    return { trace, commits, current, session, Node: { db, collection: collections.nodes }, Link: { db, collection: collections.links },
        locks: makeLocks(collections[REBUILD_LOCK_COLLECTION]), get owner() { return current[REBUILD_LOCK_COLLECTION].get('apply'); } };
}

function fixture(t, { fault, prior = EAST, desired = THIRD, options } = {}) {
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
    const store = dbModel(card, stageInput.links, fault);
    const originalLinks = clone(store.current.links), trace = store.trace;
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
            assert.ok(command.endsWith(` ${BRIDGE}`));
            const profiles = command.endsWith(` ${MAIN} ${BRIDGE}`) ? ['main', 'bridge'] : ['bridge'];
            return { code: 0, stderr: '', stdout: JSON.stringify(profiles.map(profile => {
                const { data, generation } = image(id, profile);
                return [sha(Buffer.from(data, 'base64')), generation];
            })) };
        },
    } }]));
    let prepared, commitChecks = 0;
    const run = () => store.locks.run((verify, retain) => withNodes(stageInput.nodes.map(node => node.id), async () => {
        prepared = await prepareOrdinaryScopedBusiness({ ...store, stageInput, verify, retain,
            async verifyScope({ session }) { if (session) { assert.equal(session, store.session); trace.push('transaction-scope'); } return true; },
            async invalidate({ subscriberPublication }) { assert.equal(subscriberPublication, true); trace.push('invalidate'); },
        });
        if (fault === 'before-open') store.current.links.get(FIRST).foreign = true;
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
            verifyCommitConnections() { return ++commitChecks !== 2 || fault !== 'connections-at-ack'; },
        });
        if (fault === 'handback') store.current.nodes.get(P).foreign = true;
        return result;
    }), { allowStaleUnlock: fault === 'stale-owner' });
    return { stageInput, store, trace, run, get prepared() { return prepared; }, originalLinks, card, files };
}

function assertApplied(f) {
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

test('exact preimage drift after prepare refuses before any held windows open', async t => {
    const f = fixture(t, { fault: 'before-open' });
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false });
    assert.ok(!f.trace.some(item => item.startsWith('open:')));
    assert.equal(f.store.commits.length, 0);
});

test('a stale-unlockable original owner supplies no business authority', async t => {
    const f = fixture(t, { fault: 'stale-owner' });
    await assert.rejects(f.run(), { code: 'REBUILD_ORDINARY_SCOPED_BUSINESS_UNPROVED' });
    assert.ok(!f.trace.some(item => item.startsWith('open:')));
});
