'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash, randomBytes } = require('node:crypto');
const { request } = require('node:http');
const { once } = require('node:events');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const { createRebuildService } = require('../rebuildService');
const { makeLocks, nodeLockVerifier } = require('../rebuildLocks');
const { createFileCutoverJournal } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { COLLECTION: publicationCollection } = require('../rebuildMainPublicationEvidence');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { buildTransitChannels } = require('../../modules/relay-l2tp/services/rebuildTransitChannels');
const { createSerialApply } = require('../rebuildSerialApply');
const { createSerialMainAuthority } = require('../rebuildMainAuthority');
const { admitLifecycle } = require('../rebuildClientChanges');
const { prepareExtraPublication, managedInboundSha256, publicationField } = require('../rebuildExtraInboundPublication');
const { fingerprintLinks } = require('../rebuildCoordinator');

const id = n => n.toString(16).padStart(24, '0');
const oid = n => new ObjectId(id(n));
const sha = data => createHash('sha256').update(data).digest('hex');
const json = data => Buffer.from(JSON.stringify(data));
const clone = value => BSON.deserialize(BSON.serialize(value));
const nodes = ['portal', 'relay', 'relay', 'bridge', 'bridge'].map((cascadeRole, i) => ({ _id: oid(i + 1), cascadeRole,
    type: 'xray', active: true, ip: `192.0.2.${i + 1}`, port: 22001 + i, xray: { security: 'none', apiPort: 61000 } }));
const links = [1, 2, 3, 4].map(n => ({ _id: oid(100 + n), portalNode: oid(n === 4 ? 3 : n), bridgeNode: oid(n + 1), active: true,
    priority: n, mode: n === 2 ? 'forward' : 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelPort: 24000 + n,
    tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none',
    ...(n === 1 && { rebuildExit: { nodeId: oid(5), relayGeo: false }, rebuildAppliedExit: null }),
    rebuildDesiredEdited: true, rebuildAppliedMainSha256: 'd'.repeat(64), foreign: { value: n } }));
const anchor = String(links[0]._id);
const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
    session() { return this; }, lean: async () => rows.map(clone) });
const unknown = { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false };
const terminalLogs = t => {
    const records = [];
    t.mock.method(require('../../utils/logger'), 'warn', line => {
        if (line.startsWith('{"event":"rebuild.main_terminal.refused"')) records.push(JSON.parse(line));
    });
    return (...ids) => assert.deepEqual(records, ids.map(checkId => ({ event: 'rebuild.main_terminal.refused', checkId })));
};
test.after(() => require.cache[require.resolve('../sshPoolService')]?.exports.closeAll());

// Real service, planner, adapter, local locks, journal, artifacts and BSON.
// Native-host observation is modeled. Optional native store executes the exact
// transaction, command and BSON CAS against a disposable real replica set.
function fixture(t, fault, native, mounted = false, { cards = nodes, desired = links, drainChanges = true, rollover } = {}) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'c3-panel-serial.'));
    t.after(() => fs.rmSync(root, { recursive: true }));
    for (const dir of ['journal', 'artifacts']) fs.mkdirSync(path.join(root, dir), { mode: 0o700 });
    const journal = createFileCutoverJournal({ directory: path.join(root, 'journal') });
    const artifactStore = createCutoverArtifactStore({ directory: path.join(root, 'artifacts'), key: randomBytes(32) });
    const artifacts = { ...artifactStore, seal(ctx, side, bytes) {
        const pin = artifactStore.seal(ctx, side, bytes);
        if (side === 'confirmed') {
            confirmationSealed = true;
            if (fault === 'pre-ack-peer') peerLost = true;
        }
        return pin;
    } };
    const events = [], frames = [], counts = { open: 0, begin: 0, write: 0, commit: 0, abort: 0, invalidate: 0 };
    const receiptsById = new Map();
    let lock, stored = desired.map(clone), storedCard = rollover && clone(cards[0]), scope, releaseFinished = 0, confirmationSealed = false;
    const match = q => lock && Object.entries(q).every(([k, v]) => k === '$expr' ?
        (assert.equal(v.$eq[0], '$$ROOT'), BSON.serialize(lock).equals(BSON.serialize(v.$eq[1].$literal))) : lock[k] === v);
    const locks = makeLocks({
        async insertOne(row) {
            if (lock) throw Object.assign(new Error('duplicate'), { code: 11000 });
            lock = clone(row); return { acknowledged: true };
        },
        async findOne(q) { return match(q) ? clone(lock) : null; },
        async updateMany(q, { $set }) {
            assert(match(q)); Object.assign(lock, $set);
            if (lock.cutover) scope = lock.cutover.scope;
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
        async deleteMany(q) {
            assert(match(q));
            if (lock.cutover) {
                events.push('release');
                if (fault === 'delete-cas') return { acknowledged: true, deletedCount: 0 };
                if (['release-ack', 'not-dispatched-ack', 'first-fence-ack'].includes(fault)) return { acknowledged: false };
                if (fault === 'delete-reply') { lock = null; throw Error('fixture-private delete reply'); }
            }
            lock = null; return { acknowledged: true, deletedCount: 1 };
        },
    }, Date.now, { cutoverJournalDirectory: path.join(root, 'journal') });
    const state = () => scope && journal.read(scope);
    const fenced = () => lock?.cutover?.scope === scope && lock?.allowStaleUnlock === false &&
        cards.every(({ _id }) => nodeLockVerifier(String(_id))());
    let peerLost = false;
    class Session {
        client = client;
        transaction = { transition: value => { assert.equal(value, 'TRANSACTION_COMMITTED'); this.active = false; } };
        startTransaction(opts) {
            assert(fenced()); assert.equal(state().status, 'applied'); assert.equal(opts.readConcern.level, 'snapshot');
            counts.begin++; this.active = true; this.rows = stored.map(clone);
            if (rollover) this.card = clone(storedCard);
        }
        inTransaction() { return this.active; }
        async abortTransaction() { counts.abort++; this.active = false; }
        async endSession() {
            assert(!this.active);
            if (fault === 'post-commit-peer') peerLost = true;
        }
        async commitTransaction() { assert.fail('retryable driver helper'); }
    }
    let session;
    const client = { db(name) {
            assert.equal(name, 'admin');
            return { async command(command, opts) {
                assert.equal(command.commitTransaction, 1); assert.equal(command.writeConcern.w, 'majority');
                assert.equal(opts.session, session); assert(fenced()); assert(session.inTransaction());
                counts.commit++; stored = session.rows;
                if (rollover) storedCard = session.card;
                if (session.receipt) receiptsById.set(session.receipt.id, session.receipt.bytes);
                if (fault === 'pending-commit-peer') peerLost = true;
                if (fault === 'commit') throw Error('modeled lost reply after commit');
                if (fault === 'postread') stored[0].rebuildAppliedExit.relayGeo = true;
                if (fault === 'post-commit-health') {
                    Object.assign(stored[1], { status: 'offline', lastError: 'fixture health result',
                        lastHealthCheck: new Date(10), latencyMs: 3, updatedAt: new Date(11) });
                    stored[0].rebuildReverseObservation = { version: 1, generation: '1'.repeat(64),
                        observedAt: new Date(12), established: true };
                }
                return { ok: 1 };
            } };
    } };
    const db = {
        async startSession() { session = new Session(); return session; },
        transaction() { assert.fail('retryable body'); },
        getClient: () => client,
        collection(name) {
            assert.equal(name, publicationCollection);
            return { async insertOne(row, opts) {
                assert.equal(opts.session, session);
                assert(session.inTransaction() && !session.receipt && !receiptsById.has(row._id));
                session.receipt = { id: row._id, bytes: BSON.serialize(row) };
                return { acknowledged: true, insertedId: row._id };
            }, async findOne(filter, opts) {
                if (opts.session) assert.equal(opts.session, session);
                else assert.equal(opts.readConcern.level, 'majority');
                if (opts.session && session.receipt?.id === filter._id) return session.receipt.bytes;
                return receiptsById.get(filter._id) ?? null;
            } };
        },
    };
    const Link = { db, find: filter => query(filter._id ? stored.filter(row => filter._id.$in.some(id => row._id.equals(id))) : stored), collection: {
        find(filter, opts) {
            assert.deepEqual(filter, { $or: [{ active: true }, { rebuildDelete: true }] });
            assert.equal(opts.raw, true);
            if (opts.session) assert.equal(opts.session, session);
            else assert.equal(opts.readConcern.level, 'majority');
            return { async *[Symbol.asyncIterator]() {
                for (const row of (opts.session ? session.rows : stored)) yield BSON.serialize(row);
            } };
        },
        async updateMany(filter, update, opts) {
            counts.write++;
            assert(fenced()); assert.equal(opts.session, session); assert(session.inTransaction());
            const row = session.rows.find(v => v._id.equals(filter._id));
            assert.equal(filter.$expr.$eq[0], '$$ROOT');
            assert(BSON.serialize(row).equals(BSON.serialize(filter.$expr.$eq[1].$literal)));
            if (fault === 'cas' && counts.write === 2) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            Object.assign(row, clone(update.$set));
            for (const key of Object.keys(update.$unset)) delete row[key];
            if (fault === 'write-ack' && counts.write === 2) return { acknowledged: false, matchedCount: 1, modifiedCount: 1 };
            if (fault === 'readback' && counts.write === 2) row.rebuildApplied.uuid = 'wrong';
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    } };
    const nodeModel = { db, find: () => query(rollover ? [storedCard, ...cards.slice(1)] : cards), collection: {
        async findOne(filter, opts) {
            assert.equal(String(filter._id), id(1)); assert.equal(opts.raw, true);
            if (opts.session) assert.equal(opts.session, session);
            else assert.equal(opts.readConcern.level, 'majority');
            const card = opts.session ? session.card : storedCard;
            return BSON.serialize(card);
        },
        async updateMany(filter, update, opts) {
            assert(fenced()); assert.equal(opts.session, session); assert(session.inTransaction());
            counts.cardWrites = (counts.cardWrites ?? 0) + 1;
            assert.equal(String(filter._id), id(1));
            assert.equal(filter.$expr.$eq[0], '$$ROOT');
            assert(BSON.serialize(session.card).equals(BSON.serialize(filter.$expr.$eq[1].$literal)));
            assert.equal(opts.collation.locale, 'simple');
            if (fault === 'card-cas') return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            Object.assign(session.card, update.$set);
            for (const key of Object.keys(update.$unset ?? {})) delete session.card[key];
            if (fault === 'card-readback') session.card[publicationField] = null;
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    } };
    const before = rollover?.before ?? composeRebuildProfiles({ nodes: cards, links: desired.map(({ rebuildExit, ...link }) => link) });
    const after = composeRebuildProfiles({ nodes: cards, links: desired });
    const current = new Map(before.filter(row => row.profile === 'main').map(({ nodeId, config }) =>
        [nodeId, { data: Buffer.from(JSON.stringify(config, null, 2)).toString('base64'), metadata: [0, 0, 416],
            generation: ['1', '1', '1'], xray: [10, '1'.repeat(32)] }]));
    const bytes = data => Buffer.from(data, 'base64');
    const frame = value => ({ ok: true, value: structuredClone(value) });
    const managed = 'vless-in';
    const oldTags = rollover?.drop ? [managed, 'extra-one'] : [managed];
    const newTags = rollover?.drop ? [managed] : [managed, 'extra-one'];
    const agentBytes = tags => json({ inbound_tag: managed, token: 'fixture-agent-private-marker',
        inbounds: tags.map(tag => ({ tag, flow: '' })) });
    let agent = agentBytes(oldTags);
    if (rollover) current.get(id(1)).agentConfig = { sha256: sha(agent), metadata: [0, 0, 384], generation: ['1', '10', '1'] };
    const clientList = config => config.inbounds.find(i => i.tag === managed).settings.clients;
    const authority = async ({ ids, verify }) => {
        await verify();
        const peers = new Map(ids.map(n => [n, { authoritySha256: sha(n), managed: rollover && n === id(1) ? oldTags : [managed],
            ...(rollover && n === id(1) && { agentConfig: { tag: 'extra-one', beforeSha256: sha(agent), after: agentBytes(newTags) } }),
            mainConnectionIssue() {
                return n === id(1) && (peerLost || fault === 'post-release-peer' && releaseFinished)
                    ? 'connection' : undefined;
            },
            async readMainSha256() { return sha(bytes(current.get(n).data)); }, async verify(target, digest, plan, note) {
                assert.equal(target, n); assert.equal(digest, sha(n));
                if (state() && n === id(1) && fault === 'first-fence-peer') {
                    note?.('connection');
                    throw Error('fixture-private original socket');
                }
                if (n === id(1) && fault?.startsWith('pre-ack-peer') && peerLost) {
                    note?.('connection');
                    throw Error('fixture-private original socket');
                }
                return !(n === id(1) && (fault === 'peer' || peerLost ||
                    fault === 'post-release-peer' && releaseFinished));
        } }]));
        return { before: fault === 'admission-profile' ? before.map((p, i) => i ? p :
            { ...p, config: { ...p.config, log: { loglevel: 'error' } } }) : before, peers, journal, artifacts,
            async verifyFence(plan) {
                scope = plan.scope;
                return !(state() && ['first-fence', 'first-fence-ack'].includes(fault));
            },
            async openWindow(n, { verifyOwner, verifyBeforeFrame, verifyCommittedRelease }) {
                if (rollover) assert.equal(n, id(1), 'only the selected portal has a writer');
                else if (mounted !== 'stock') assert.notEqual(n, id(1), 'untouched portal must not have a writer');
                assert(fenced()); counts.open++;
                let staged, targetAgent, captureBefore, held = false, releasing = false;
                return { async request({ action, target, beforeSha256, desiredSha256, agentConfigTag, agentConfigBeforeSha256, agentConfigTarget }) {
                    frames.push([n, action]);
                    if (action === 'release' && state().status === 'applied') assert.equal(await verifyCommittedRelease(), true);
                    else {
                        assert.equal(await verifyCommittedRelease(), undefined);
                        if (fault === 'pre-ack-peer-owner' && action === 'check' && confirmationSealed) {
                            events.push('pre-ack-owner-check');
                            peerLost = true;
                            // The stock transport asks for the owner proof first.
                            await verifyOwner();
                        }
                        assert(await verifyBeforeFrame());
                    }
                    if (action === 'hold') {
                        assert(!held);
                        if (['not-dispatched', 'not-dispatched-ack', 'journal-drift'].includes(fault))
                            return { ok: false, reason: 'REBUILD_MAIN_AUTHORITY_UNPROVED' };
                        held = true;
                        return frame(null);
                    }
                    assert(held && !releasing);
                    if (action === 'release') {
                        if (fault === 'host-release-ack') throw Error('fixture-private release reply');
                        releasing = true; return frame(null);
                    }
                    if (['check', 'discard-read'].includes(action)) return frame(null);
                    const snap = current.get(n);
                    if (rollover && action === 'read') {
                        assert.equal(agentConfigTag, 'extra-one');
                        assert.equal(agentConfigBeforeSha256, sha(agent));
                        targetAgent = bytes(agentConfigTarget);
                    }
                    if (action === 'stop' && drainChanges) {
                        const config = JSON.parse(bytes(snap.data));
                        clientList(config).splice(0, Infinity, { id: 'drained-fixture-user', email: 'fixture@example.invalid' });
                        snap.data = json(config).toString('base64');
                    }
                    if (action === 'capture') {
                        const config = JSON.parse(bytes(target));
                        clientList(config).splice(0, Infinity, ...clientList(JSON.parse(bytes(snap.data))));
                        const { xray, ...preimage } = snap;
                        if (rollover) {
                            for (const { tag } of JSON.parse(targetAgent).inbounds) {
                                if (tag === managed) continue;
                                const old = JSON.parse(bytes(snap.data)).inbounds.find(row => row.tag === tag);
                                config.inbounds.find(row => row.tag === tag).settings.clients = old ? old.settings.clients :
                                    clientList(config).map(({ id, email }) => ({ id, email, level: 0 }));
                            }
                            staged = { data: json(config).toString('base64'), agentConfig: targetAgent.toString('base64') };
                            const { sha256, ...pin } = preimage.agentConfig;
                            captureBefore = { ...preimage, agentConfig: { data: agent.toString('base64'), ...pin } };
                            return frame({ before: captureBefore, desired: staged });
                        }
                        staged = json(config);
                        return frame({ before: preimage, desired: staged.toString('base64') });
                    }
                    if (action === 'publish') {
                        assert.equal(sha(rollover ? json(staged) : staged), desiredSha256);
                        snap.data = rollover ? staged.data : staged.toString('base64');
                        if (rollover) {
                            assert.equal(beforeSha256, sha(json(captureBefore)));
                            agent = targetAgent;
                            snap.agentConfig = { ...snap.agentConfig, sha256: sha(agent),
                                generation: ['1', String(Number(snap.agentConfig.generation[1]) + 1), '1'] };
                        }
                        snap.generation[1] = String(Number(snap.generation[1]) + 1);
                        if (fault === 'progress-publish-reply') throw Error('fixture-private publish ACK');
                        const { xray, ...out } = snap;
                        return frame(out);
                    }
                    if (action === 'restart') {
                        const pid = snap.xray[0] + 1;
                        snap.xray = [pid, pid.toString(16).padStart(32, '0')];
                    }
                    return frame(['stop', 'start'].includes(action) ? null : snap);
                }, async finish() {
                    assert(fenced() && held && releasing);
                    if (fault === 'host-release-finish') throw Error('fixture-private release EOF');
                    held = false; releaseFinished++;
                    if (fault === 'late-postimage') stored[0].rebuildAppliedExit.relayGeo = true;
                    if (fault === 'late-card-postimage') storedCard[publicationField] = null;
                }, async abortAndDrain() { held = false; } };
            },
            async verifySnapshot(n, phase, snap, ctx) {
                if (rollover) {
                    assert.equal(ctx.step.phase, 'prepare');
                    events.push(`snapshot:${ctx.direction}:${phase}`);
                    if (fault === 'native-readback' && phase === 'after') return false;
                }
                return fenced() && snap.data === current.get(n).data;
            },
            async verifyAgentEndpoint(n, target) { return fenced() && n === target; },
            async readAgentManagedFlows(n, target, snap) {
                assert.equal(n, target);
                assert.equal(snap.data, current.get(n).data);
                return new Map((rollover ? JSON.parse(agent).inbounds.map(row => row.tag) : [managed]).map(tag => [tag, '']));
            },
            async syncNodeUsers() { assert.fail('host authority must not supply the panel sync dispatcher'); },
            async prove() { return fenced() && fault !== 'rollback'; },
            async verifyTerminal(ctx, latest) {
                for (const [n, snap] of latest) assert.deepEqual(snap, current.get(n));
                if (fault === 'drift') stored[0].foreign = { added: true };
                if (fault === 'card-drift') storedCard[publicationField] = null;
                if (fault === 'terminal-rollover-refusal') throw Error('fixture-private verifier fault');
                if (fault === 'terminal-rollover-mismatch' && ctx.direction === 'forward') return false;
                // The adapter must hash its original snapshot, not this copy.
                for (const snap of latest.values()) snap.data = 'bad';
                return { evidence: Buffer.from(`modeled-${ctx.direction}-route-proof`),
                    unchangedMainPins: fault === 'no-pin' ? new Map() : new Map(ids.filter(n => !latest.has(n)).map(n => [n, sha(bytes(current.get(n).data))])) };
            },
            async observe() { assert.fail('must not auto-reconcile'); },
        };
    };
    const sync = { async _getUsersForNode() { assert(mounted); return []; }, async syncRebuildNodeUsersAfterResume(n, { verifyFence, verifyPayload }) {
        const target = mounted === 'stock' || rollover?.stock ?
            { nodeId: n, ip: nodes.find(row => String(row._id) === n).ip, agentTls: true, agentPort: 62080 } : n;
        assert(await verifyFence(target));
        const users = Object.freeze(clientList(JSON.parse(bytes(current.get(n).data))).map(row => Object.freeze({ ...row, flow: '' })));
        assert(await verifyPayload(target, users)); assert(await verifyPayload(target, users));
        return { added: 0, removed: 0, errors: 0, total: users.length };
    } };
    const selectedDb = native?.db ?? db;
    function reader(node) {
        assert(mounted, 'ordinary SSH must not enter');
        const n = String(node._id);
        return { async requireSupportedCore() {}, async close() {
            if (fault === 'reader-close' && n === String(nodes[0]._id) && counts.closeArmed) throw new Error('modeled reader close');
        },
            async read(profile) {
                if (profile === 'main') return JSON.parse(bytes(current.get(n).data));
                return structuredClone(before.find(p => p.nodeId === n && p.profile === profile).config);
            },
            async checkMainRoutingService() { return true; },
            async stagePair() { assert.fail('scoped MAIN must never enter legacy staging'); },
            async putPair() { assert.fail('scoped MAIN must never enter legacy activation'); },
        };
    }
    const make = (serialMainAuthority, factory = createRebuildService, overrides = {}) => factory({ Link: native ?? Link,
        Node: { db: selectedDb, find: () => query(cards) }, State: { db: selectedDb, find: () => query([]),
            collection: native?.stateCollection ?? { find: () => ({ async *[Symbol.asyncIterator]() {} }) } },
        L2tpUser: { db: selectedDb }, sync, locks, env: { C3_REBUILD_ENABLED: 'true',
            ...(mounted && serialMainAuthority && { C3_REBUILD_CHAIN_APPLY: '1' }) }, assertNoRelayAccountIntent: async () => {},
        connect: reader, serialMainAuthority,
        cache: { async invalidateAllSubscriptions() { assert(fenced()); counts.invalidate++; events.push('invalidate'); } },
        ...overrides,
    });
    return { service: make(authority), ordinary: make(), current, after, counts, events, frames, state, artifacts, journal,
        make, reader, authority, db: selectedDb, root, nodeModel, locks, Link, sync, before,
        card: () => clone(storedCard), receipt: () => receiptsById.get(scope),
        agentFlows: () => JSON.parse(agent).inbounds.map(({ tag, flow }) => [tag, flow]),
        targetAgent: () => ({ tag: 'extra-one', beforeSha256: sha(agent), after: agentBytes(newTags) }),
        lock: () => lock, stored: () => stored.map(clone), releaseFinished: () => releaseFinished,
        draftExit(exit) { stored[0].rebuildExit = exit; stored[0].rebuildDesiredEdited = true; },
        driftPublication() { stored[0].rebuildApplyEpoch = 'e'.repeat(32); } };
}

async function seedLifecycle(native, cards, desired) {
    const opts = { writeConcern: { w: 'majority' } };
    await native.collection.insertMany(desired, opts);
    await native.nodeModel.collection.insertMany(cards.map((card, i) => i === 0 ?
        { ...card, foreign: { typeWitness: new BSON.Long(7), nullable: null } } : card), opts);
}

function lifecycleFixture(t, fault, drop = false, native, stock = false) {
    const cards = [clone(nodes[0]), clone(nodes[3])];
    const desired = [{ ...clone(links[0]), bridgeNode: cards[1]._id }];
    delete desired[0].rebuildExit;
    const extra = { inboundTag: 'extra-one', port: 24443, security: 'none' };
    const nodeId = id(1), card = cards[0];
    if (stock) card.xray.agentToken = 'fixture-agent-private-marker';
    const main = rows => rows.find(row => row.nodeId === nodeId && row.profile === 'main').config;
    card.xray.extraInbounds = drop ? [extra] : [];
    const before = composeRebuildProfiles({ nodes: cards, links: desired });
    const priorChange = { nodeId, added: ['extra-one'], removed: [], edited: [] };
    if (drop) card[publicationField] = prepareExtraPublication(card, main(before), priorChange).update.$set[publicationField];
    card.xray.extraInbounds = drop ? [] : [extra];
    const f = fixture(t, fault, native, false, { cards, desired, rollover: { before, drop, stock } });
    const ids = cards.map(n => String(n._id));
    const confirmation = { ids, linkVersion: fingerprintLinks(desired), before, after: f.after, coreIdentities: new Map(),
        lifecycle: admitLifecycle({ request: { nodeSelection: true, nodeId }, nodes: ids, links: desired,
            preimages: before, candidates: f.after, card, membershipChanged: true, ordinaryMain: true }) };
    assert.ok(confirmation.lifecycle);
    const selectedMainTransition = { id: 'selected-main', nodeId, phase: 'prepare', before: main(before), after: main(f.after),
        agentConfig: f.targetAgent() };
    const env = stock ? { C3_REBUILD_CHAIN_APPLY: '1', ENCRYPTION_KEY: 'fixture-artifact-key'.repeat(3) } : {};
    const admit = stock ? async args => {
        const receiver = await f.authority(args);
        const transports = new Map(ids.map(n => [n, {
            async verifyMainConnection() { await args.verify(); return true; },
            async read() { return JSON.parse(Buffer.from(f.current.get(n).data, 'base64')); },
            async readMainSha256() { return sha(Buffer.from(f.current.get(n).data, 'base64')); },
            async observeMain(command) {
                assert.equal(n, nodeId);
                assert.match(command, / agent-config-pin$/);
                const { data, metadata, generation, xray, agentConfig } = f.current.get(n);
                const currentAgent = [xray[0] + 100, xray[1], 100];
                const pin = { ...agentConfig };
                if (fault === 'stock-agent-generation' && Number(xray[0]) > 10) pin.generation = ['1', '999', '1'];
                return { code: 0, stderr: '', stdout: JSON.stringify({ main: sha(Buffer.from(data, 'base64')),
                    metadata, generation, xray, agent: currentAgent, agentConfig: pin.generation, agentConfigPin: pin,
                    token: sha(card.xray.agentToken), tls: true, flows: f.agentFlows() }) };
            },
            openMainWindow(options) {
                assert.deepEqual(options.bootstrap.agentConfig.managed, drop ? ['vless-in'] : ['extra-one', 'vless-in']);
                return receiver.openWindow(n, options);
            },
        }]));
        return createSerialMainAuthority({ env, transports, bindings: new Map(), composition: {}, admittedNodes: cards,
            admittedStates: new Map(), verifyApply: async () => true, confirmation, selectedMainTransition,
            stores: { journal: f.journal, artifacts: f.artifacts } })(args);
    } : f.authority;
    const State = { db: f.db, collection: native?.stateCollection ?? { find: () => ({ async *[Symbol.asyncIterator]() {} }) } };
    const apply = createSerialApply({ Link: native ?? f.Link, Node: native?.nodeModel ?? f.nodeModel, State,
        env, locks: f.locks, gate() {}, compose: composeRebuildProfiles, readStates: async () => new Map(),
        publishedKeyMismatch: () => false, admit, syncNodeUsers: f.sync.syncRebuildNodeUsersAfterResume,
        async invalidate(selection) { assert.deepEqual(selection, { subscriberPublication: true }); f.counts.invalidate++; },
    });
    const run = (overrides = {}) => f.locks.run((verify, retain) => apply(anchor, { confirmation, selectedMainTransition,
        ...overrides, run: fn => fn(verify, retain) }), { allowStaleUnlock: false });
    return { ...f, run, main, cards, desired, confirmation, selectedMainTransition };
}

for (const drop of [false, true]) test(`selected MAIN ${drop ? 'last Drop' : 'first Add'} uses one journaled writer and one settlement`, async t => {
    const f = lifecycleFixture(t, undefined, drop);
    const result = await f.run().catch(err => assert.fail(JSON.stringify({ failure: err.failure,
        phase: f.state()?.status, checkpoint: f.state()?.pending?.checkpoint, events: f.events, counts: f.counts })));
    assert.equal(result.status, 'applied');
    assert(!JSON.stringify(result).includes('fixture-agent-private-marker'));
    assert.equal(f.counts.open, 1);
    assert.equal(f.counts.cardWrites, 1);
    assert.equal(f.counts.commit, 1);
    assert.equal(f.counts.invalidate, 1);
    assert.equal(f.releaseFinished(), 1);
    assert.equal(f.lock(), null);
    assert.deepEqual(f.events.filter(s => s.startsWith('snapshot:')), ['snapshot:forward:before', 'snapshot:forward:after']);
    const actual = Buffer.from(f.current.get(id(1)).data, 'base64');
    assert.notEqual(sha(actual), sha(json(f.main(f.after))), 'post-drain MAIN is not the confirmation template');
    assert.equal(f.stored()[0].rebuildAppliedMainSha256, sha(actual));
    if (drop) assert(!Object.hasOwn(f.card(), publicationField));
    else assert.equal(f.card()[publicationField].extras[0].inboundSha256,
        managedInboundSha256(JSON.parse(actual).inbounds.find(row => row.tag === 'extra-one')));
    assert(!f.receipt().includes('fixture-agent-private-marker'));
    assert(!f.receipt().includes('extra-one'));
});

test('selected MAIN stock authority verifies Add and Drop and refuses a divergent host generation', async t => {
    for (const drop of [false, true]) {
        const f = lifecycleFixture(t, undefined, drop, undefined, true);
        const result = await f.run();
        assert.equal(result.status, 'applied');
        assert.equal(f.counts.open, 1);
        assert.equal(f.counts.commit, 1);
        assert.equal(Object.hasOwn(f.card(), publicationField), !drop);
    }
    const stale = lifecycleFixture(t, 'stock-agent-generation', false, undefined, true);
    await assert.rejects(stale.run(), unknown);
    assert.equal(stale.state().status, 'unknown');
    assert.equal(stale.counts.commit, 0);
    assert.equal(stale.lock().allowStaleUnlock, false);
});

test('selected MAIN independently rejects incomplete or stale private evidence before opening a writer', async t => {
    const f = lifecycleFixture(t);
    const { confirmation, selectedMainTransition: step } = f;
    for (const override of [
        { selectedMainTransition: undefined },
        { confirmation: { ...confirmation, lifecycle: undefined } },
        { confirmation: { ...confirmation, lifecycle: { ...confirmation.lifecycle, binding: '0'.repeat(64) } } },
        { confirmation: { ...confirmation, before: confirmation.before.slice(1) } },
        { selectedMainTransition: { ...step, after: { ...step.after, foreign: true } } },
        { selectedMainTransition: { ...step, phase: 'withdraw-main' } },
        { selectedMainTransition: { ...step, agentConfig: { ...step.agentConfig, beforeSha256: '0'.repeat(64) } } },
    ]) {
        await assert.rejects(f.run(override), { code: 'REBUILD_PREVIEW_CHANGED' });
        assert.equal(f.counts.open, 0);
        assert.equal(f.counts.begin, 0);
        assert.equal(f.state(), undefined);
        assert.equal(f.lock(), null);
    }
});

test('selected MAIN acknowledged inverse restores the agent roster without publishing', async t => {
    const f = lifecycleFixture(t, 'terminal-rollover-mismatch');
    assert.equal((await f.run()).status, 'rolled-back');
    assert.equal(f.counts.open, 1);
    assert.equal(f.releaseFinished(), 1);
    assert.equal(f.counts.begin, 0);
    assert.equal(f.counts.invalidate, 0);
    assert.equal(f.receipt(), undefined);
    assert.equal(Object.hasOwn(f.card(), publicationField), false);
    assert.deepEqual(f.agentFlows(), [['vless-in', '']]);
    assert.deepEqual(f.events.filter(s => s.startsWith('snapshot:')),
        ['snapshot:forward:before', 'snapshot:forward:after', 'snapshot:rollback:before', 'snapshot:rollback:after']);
    assert.equal(f.lock(), null);
});

// Optional rehearsal with C3_STOCK_MAIN_JOURNAL pointing to the older journal
// module, exported alongside its stock sibling rebuildMainStorage.js.
test('stock v1.6.49 decoder reads selected MAIN journals except enriched fence refusals',
    { skip: !process.env.C3_STOCK_MAIN_JOURNAL }, async t => {
        const file = process.env.C3_STOCK_MAIN_JOURNAL;
        assert.equal(sha(fs.readFileSync(file)), 'c29cbcc9707a9b0c2c0fb907bdf7cedc923b0320d6cc82ff18698fbe9f3dca86');
        assert.equal(sha(fs.readFileSync(path.join(path.dirname(file), 'rebuildMainStorage.js'))),
            'aa6740ebb07f0fd62e4a93431d003b49bc1e666cea80da5abe005fab52ff09f3');
        const stock = require(file);
        for (const [fault, drop, phase] of [
            [undefined, false, 'applied'], [undefined, true, 'applied'],
            ['native-readback', false, 'unknown'], ['terminal-rollover-refusal', false, 'blocked'],
            ['terminal-rollover-mismatch', false, 'rolled-back'],
            ['first-fence-peer', false, 'not-dispatched'],
        ]) {
            const f = lifecycleFixture(t, fault, drop);
            if (fault) {
                try { await f.run(); } catch (err) { assert.equal(err.retryAllowed, false); }
            } else assert.equal((await f.run()).status, 'applied');
            const current = f.state();
            assert.equal(current.status, phase);
            const old = stock.createFileCutoverJournal({ directory: path.join(f.root, 'journal') });
            if (fault === 'first-fence-peer') {
                assert.equal(current.refusal.fencePredicate, 'panel-peer-connection-unproved');
                assert.throws(() => old.read(current.plan.scope), { code: 'REBUILD_CUTOVER_JOURNAL_UNCERTAIN' });
            } else {
                const decoded = old.read(current.plan.scope, true);
                for (const key of ['plan', 'pending', 'confirmed', 'terminalProof', 'terminalFailure', 'status', 'head']) {
                    assert.deepEqual(decoded[key], current[key]);
                }
            }
        }
    });

for (const [fault, phase, begin, commit, invalidate] of [
    ['native-readback', 'unknown', 0, 0, 0],
    ['terminal-rollover-refusal', 'blocked', 0, 0, 0],
    ['card-drift', 'applied', 1, 0, 0],
    ['card-cas', 'applied', 1, 0, 0],
    ['card-readback', 'applied', 1, 0, 0],
    ['commit', 'applied', 1, 1, 0],
    ['late-card-postimage', 'applied', 1, 1, 1],
]) test(`selected MAIN ${fault} retains the original fence without replay`, async t => {
    const f = lifecycleFixture(t, fault);
    await assert.rejects(f.run(), error => {
        assert.equal(error.retryAllowed, false);
        assert(!JSON.stringify(error).includes('fixture-private'));
        return true;
    });
    assert.equal(f.state().status, phase);
    assert.equal(f.lock().allowStaleUnlock, false);
    assert.equal(f.counts.open, 1);
    assert.equal(f.counts.begin, begin);
    assert.equal(f.counts.commit, commit);
    assert.equal(f.counts.abort, begin - commit);
    assert.equal(f.counts.invalidate, invalidate);
    assert.equal(!!f.receipt(), !!commit);
    assert.equal(f.stored()[0].rebuildAppliedMainSha256 === 'd'.repeat(64), !commit);
});

test('selected MAIN Add and last Drop settle against a real replica set', { skip: !process.env.C3_MONGOD }, async t => {
    const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: nodeModel } = mongo.models;
    const native = { db: Link.db, collection: Link.collection, find: Link.find.bind(Link), nodeModel,
        stateCollection: Link.db.collection('fixture_empty_l2tp_states') };
    for (const drop of [false, true]) {
        const f = lifecycleFixture(t, undefined, drop, native, true);
        await seedLifecycle(native, f.cards, f.desired);
        const start = mongo.commands.length;
        const result = await f.run().catch(err => assert.fail(JSON.stringify({ code: err.code, failure: err.failure,
            phase: f.state()?.status, at: err.stack?.split('\n').slice(1, 4) })));
        assert.equal(result.status, 'applied');
        const calls = mongo.commands.slice(start);
        const commits = calls.filter(c => c.name === 'commitTransaction');
        assert.equal(commits.length, 1);
        const [commit] = commits;
        assert.equal(commit.writeConcern.w, 'majority');
        const writes = calls.filter(c => ['update', 'insert'].includes(c.name));
        assert.equal(writes.length, 3);
        assert.deepEqual(new Set(writes.map(c => c.collection)), new Set([
            Link.collection.collectionName, nodeModel.collection.collectionName, publicationCollection,
        ]));
        assert(writes.every(c => c.lsid === commit.lsid && c.txnNumber === commit.txnNumber && c.autocommit === false));
        const row = await nodeModel.collection.findOne({ _id: oid(1) }, { readConcern: { level: 'majority' }, promoteValues: false });
        assert.equal(row.foreign.typeWitness._bsontype, 'Long');
        assert.equal(row.foreign.nullable, null);
        assert.equal(Object.hasOwn(row, publicationField), !drop);
        if (!drop) assert.equal(row[publicationField].extras[0].inboundSha256,
            managedInboundSha256(JSON.parse(Buffer.from(f.current.get(id(1)).data, 'base64')).inbounds.find(row => row.tag === 'extra-one')));
        const receipt = await native.db.collection(publicationCollection).findOne({ _id: f.state().plan.operationId });
        assert.equal(receipt.version, 'rebuild-main-publication-v2');
        assert.equal(receipt.card[0], id(1));
        assert.match(receipt.card[1], /^[a-f0-9]{64}$/);
        assert.equal(f.lock(), null);
        await mongo.reset();
    }
});

test('standalone serial entry refuses an account exit before even admitting host authority', async t => {
    const f = fixture(t);
    const id = f.stored()[0].bridgeNode;
    let probe = 0;
    const service = f.make(() => assert.fail('must not admit host authority'), createRebuildService, {
        State: { db: f.db, find: () => query([{ node: id, routingMode: 'follow-relay', routingVersion: 1,
            status: 'installed', desiredState: 'installed' }]) },
        L2tpUser: { collection: { name: 'l2tpusers' }, db: { collection(name) {
            assert.equal(name, 'l2tpusers');
            return { async findOne(filter, options) {
                assert.ok(nodeLockVerifier(String(id))());
                assert.ok(f.lock());
                assert.deepEqual(filter.relayNode.$in.map(String), [String(id), String(id)]);
                assert.deepEqual(options.projection, { _id: 1 });
                probe++;
                return { _id: new ObjectId() };
            } };
        } } },
    });
    await assert.rejects(service.applySerialMain(anchor), { code: 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY' });
    assert.equal(probe, 1);
    assert.equal(f.counts.open, 0);
    assert.equal(f.counts.commit, 0);
    assert.equal(f.lock(), null);
});

for (const fault of ['pre-ack-peer', 'pre-ack-peer-owner']) {
    test(`loss of a peer after sealing confirmed logs the pre-ACK predicate (${fault})`, async t => {
        const lines = [];
        t.mock.method(require('../../utils/logger'), 'warn', line => lines.push(line));
        const f = fixture(t, fault);
        await assert.rejects(f.service.applySerialMain(anchor), unknown);
        assert(!lines.some(line => line.includes('fixture-private')));
        const records = lines.filter(line => line.startsWith('{"event":"rebuild.main_pre_ack.peer_refused"')).map(JSON.parse);
        assert.deepEqual(records, [
            { event: 'rebuild.main_pre_ack.peer_refused', checkId: 'panel-peer-authority',
                nodeTail: id(1).slice(-4), predicate: 'connection' },
        ]);
        assert.equal(f.events.includes('pre-ack-owner-check'), fault === 'pre-ack-peer-owner');
        assert.equal(lines.some(line => line.includes('"checkId":"pre-ack-held-frames"')), fault === 'pre-ack-peer-owner');
        const state = f.state();
        assert.equal(state.status, 'unknown');
        assert.equal(state.pending.checkpoint, 'agent-reconcile');
        assert.equal(state.confirmed.length, 0);
        assert.equal(state.terminalProof, null);
        assert.equal(f.counts.begin, 0);
        assert.equal(f.counts.commit, 0);
        assert.equal(f.lock().allowStaleUnlock, false);
        assert.deepEqual(f.stored(), links);
    });
}

test('real replica set proves exact business BSON after independent post-commit health writes', { skip: !process.env.C3_MONGOD }, async t => {
    const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(() => mongo.stop());
    await mongo.start();
    const realLink = mongo.models.CascadeLink;
    const collection = realLink.collection;
    const seed = links.map(clone);
    seed[0].foreign.typeWitness = new BSON.Long(7);
    await collection.insertMany(seed, { writeConcern: { w: 'majority' } });
    const countBefore = mongo.commands.length;
    let healthWrites = 0;
    const f = fixture(t, undefined, { db: realLink.db, find: realLink.find.bind(realLink),
        stateCollection: realLink.db.collection('fixture_empty_l2tp_states'), collection: {
        updateMany: collection.updateMany.bind(collection),
        find(filter, opts) {
            return { async *[Symbol.asyncIterator]() {
                if (!opts.session && healthWrites === 0 && mongo.commands.slice(countBefore).some(c => c.name === 'commitTransaction')) {
                    assert.equal(opts.readConcern.level, 'majority');
                    const w = { writeConcern: { w: 'majority' } };
                    const observed = await collection.updateOne({ _id: seed[0]._id, rebuildAppliedMainSha256: { $ne: 'd'.repeat(64) } },
                        { $set: { rebuildReverseObservation: { version: 1, generation: '1'.repeat(64), observedAt: new Date(), established: true } } }, w);
                    const forward = await collection.updateOne({ _id: seed[1]._id, status: 'deployed' },
                        { $set: { status: 'offline', lastError: 'fixture health result', lastHealthCheck: new Date(), latencyMs: 3, updatedAt: new Date(1) } }, w);
                    assert.equal(observed.modifiedCount, 1); assert.equal(forward.modifiedCount, 1);
                    healthWrites = 2;
                }
                yield* collection.find(filter, opts);
            } };
        },
    } });
    assert.equal((await f.service.applySerialMain(anchor)).status, 'applied');
    assert.equal(f.lock(), null);
    const calls = mongo.commands.slice(countBefore);
    const writes = calls.filter(c => c.name === 'update' && c.collection === collection.collectionName && c.autocommit === false);
    assert.equal(writes.length, links.length);
    const commit = calls.filter(c => c.name === 'commitTransaction');
    assert.equal(commit.length, 1);
    assert.equal(commit[0].writeConcern.w, 'majority');
    assert(writes.every(c => c.lsid === commit[0].lsid && c.txnNumber === commit[0].txnNumber && c.autocommit === false));
    const receipts = calls.filter(c => c.name === 'insert' && c.collection === publicationCollection);
    assert.equal(receipts.length, 1);
    assert(receipts[0].lsid === commit[0].lsid && receipts[0].txnNumber === commit[0].txnNumber && receipts[0].autocommit === false);
    assert.equal(calls.filter(c => c.name === 'abortTransaction').length, 0);
    assert.equal(healthWrites, 2);
    assert.equal(f.releaseFinished(), f.counts.open);
    const stored = await collection.find({}, { readPreference: 'primary', readConcern: { level: 'majority' }, promoteValues: false })
        .sort({ _id: 1 }).toArray();
    assert.equal(stored[0].foreign.typeWitness._bsontype, 'Long');
    assert.equal(stored[0].rebuildReverseObservation.established, true);
    assert.equal(stored[1].status, 'offline');
    for (const row of stored) {
        assert.equal(row.rebuildAppliedMainSha256, sha(Buffer.from(f.current.get(String(row.portalNode)).data, 'base64')));
        assert.equal(Object.hasOwn(row, 'rebuildDesiredEdited'), false);
    }
});

test('request flags cannot install serial authority or bypass confirmation', async t => {
    const f = fixture(t);
    assert.equal(f.ordinary.applySerialMain, undefined);
    await assert.rejects(f.ordinary.execute({ linkId: anchor, serialMainAuthority: true }), { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' });
    assert.equal(f.counts.open, 0); assert.equal(f.counts.begin, 0);
});

test('ordinary Apply consumes the same preview and uses only the joined MAIN path with trusted admission', async t => {
    const f = fixture(t, undefined, undefined, true);
    const preview = await f.service.execute({ linkId: anchor, preview: true });
    assert.equal(preview.allowed, true);
    assert(preview.nodes.some(node => node.mainRestartCount > 0));
    assert.equal(f.counts.open, 0);
    await assert.rejects(f.service.execute({ linkId: anchor, serialMainAuthority: true }), { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' });
    await assert.rejects(f.service.execute({ linkId: anchor, expectedPreview: preview.previewId.slice(0, 64) + 'd'.repeat(64) }),
        { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.equal(f.counts.open, 0); assert.equal(f.counts.begin, 0);
    assert.equal((await f.service.execute({ linkId: anchor, expectedPreview: preview.previewId })).previewId, preview.previewId);
    assert.equal(f.state().status, 'applied');
    assert.equal(f.counts.commit, 1);
    assert.equal(f.lock(), null);
});

test('ordinary serial Apply requires all MAIN mark ACKs before the first STOP', async t => {
    for (const mode of ['owned', 'borrowed', 'release-ack-lost']) await t.test(mode, async t => {
        const lostRelease = mode === 'release-ack-lost';
        const f = fixture(t, lostRelease ? 'release-ack' : undefined, undefined, true);
        const { configureMainDrift, MARK_UNCONFIRMED } = require('../mainDrift');
        const { previewId: expectedPreview, nodes } = await f.service.execute({ linkId: anchor, preview: true });
        const writers = nodes.filter(n => n.mainRestartCount).map(n => n.nodeId).sort();
        assert.ok(writers.length > 1);
        const before = structuredClone(f.current), attempts = [];
        configureMainDrift({ collection() { return {
            async findOne() { return null; },
            async updateMany({ _id }, { $set }, options) {
                if (!($set.status === 'unknown' && $set.source === 'apply')) return { acknowledged: true, matchedCount: 0 };
                const firstReader = f.frames.find(([, action]) => action === 'read')?.[0];
                attempts.push({ id: _id, source: $set.source, operationId: $set.operationId, majority: options.writeConcern.w,
                    reads: f.frames.filter(([, action]) => action === 'read').length,
                    stopped: f.frames.some(([, action]) => action === 'stop'), pending: !!f.state().pending });
                if (_id !== firstReader) throw Error('fixture lost a different writer’s majority ACK');
                return { acknowledged: true, matchedCount: 0, modifiedCount: 0, upsertedCount: 1, upsertedId: _id };
            },
        }; } }, { enabled: true });
        t.after(() => configureMainDrift());
        const apply = verify => f.service.execute({ linkId: anchor, expectedPreview }, verify);
        const checkRefusal = result => {
            assert.equal(result.status, 'not-dispatched');
            assert.deepEqual(result.failure, { phase: null, reason: MARK_UNCONFIRMED });
        };
        if (mode === 'owned') await assert.rejects(apply(), { code: MARK_UNCONFIRMED, message: MARK_UNCONFIRMED });
        else {
            const run = () => f.service.locks.run(async verify => {
                const result = await apply(verify);
                checkRefusal(result);
                return result;
            });
            if (lostRelease) await assert.rejects(run(), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
            else checkRefusal(await run());
        }
        assert.deepEqual(attempts.sort((a, b) => a.id.localeCompare(b.id)), writers.map(id => ({ id, source: 'apply',
            operationId: f.state().plan.operationId, majority: 'majority', reads: 1, stopped: false, pending: false })));
        assert.equal(f.frames.filter(([, action]) => action === 'read').length, 1);
        assert.equal(f.frames.filter(([, action]) => action === 'discard-read').length, 1);
        assert.ok(!f.frames.some(([, action]) => ['stop', 'capture', 'publish', 'restart', 'start'].includes(action)));
        assert.equal(f.state().status, 'not-dispatched');
        assert.equal(f.counts.commit, 0);
        assert.deepEqual(f.current, before);
        if (lostRelease) assert.ok(f.lock()?.cutover);
        else assert.equal(f.lock(), null);
    });
});

test('two portals on the same relay hop with different terminal exits still use serial Apply', async t => {
    const cards = [...nodes, { ...nodes[0], _id: oid(6), ip: '192.0.2.6', port: 22006 }];
    const shared = { ...links[0], _id: oid(106), portalNode: oid(6), tunnelPort: 24006,
        tunnelUuid: '00000000-0000-4000-8000-000000000006', rebuildExit: { nodeId: oid(4), relayGeo: false } };
    const desired = [...links, shared];
    const before = desired.map(({ rebuildExit, ...link }) => link);
    const channels = rows => buildTransitChannels(compileRebuildGraph({ nodes: cards, links: rows }));
    assert.deepEqual(channels(before).artifacts, []);
    const { artifacts, policies } = channels(desired);
    assert.equal(artifacts.length, 1);
    assert.equal(artifacts[0].physicalId, String(links[1]._id));
    assert.deepEqual(policies.get(id(2)).map(({ policy }) => policy.defaultLink.id), [artifacts[0].id, String(links[1]._id)]);

    const f = fixture(t, undefined, undefined, true, { cards, desired });
    const off = await f.ordinary.execute({ linkId: anchor, preview: true });
    assert.equal(off.transitBlocked, true);
    await assert.rejects(f.ordinary.execute({ linkId: anchor, expectedPreview: off.previewId }),
        { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' });
    const preview = await f.service.execute({ linkId: anchor, preview: true });
    assert.equal(preview.allowed, true);
    assert.ok(preview.nodes.some(node => node.mainRestartCount > 0));
    assert.equal(f.counts.open, 0);
    const applied = await f.service.execute({ linkId: anchor, expectedPreview: preview.previewId });
    assert.equal(applied.allowed, true);
    assert.equal(f.state().status, 'applied');
    assert.equal(f.counts.commit, 1);
    assert.ok(f.counts.open > 0);
    assert.equal(f.lock(), null);
});

test('ordinary Apply drains Preview readers before it can dispatch a held write', async t => {
    const f = fixture(t, 'reader-close', undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    f.counts.closeArmed = true;
    await assert.rejects(f.service.execute({ linkId: anchor, expectedPreview }), { code: 'REBUILD_TRANSPORT_CLEANUP_FAILED' });
    assert.equal(f.state(), undefined);
    assert.equal(f.counts.open, 0);
    assert.equal(f.lock(), null);
});

test('stock Preview and Apply join one SSH owner per node through add, withdraw and re-add', async t => {
    const desired = links.map(clone);
    desired[0].rebuildExit.nodeId = oid(4);
    Object.assign(desired[3], { bridgeNode: oid(4), mode: 'forward',
        geoRouting: { enabled: true, domains: ['category-ru'], geoip: ['ru'] } });
    const cards = nodes.slice(0, 4).map(node => ({ ...clone(node), xray: { ...node.xray, agentToken: 'fixture-agent-token' } }));
    const f = fixture(t, 'post-commit-health', undefined, 'stock', { cards, desired, drainChanges: false });
    cards[0].ssh = { hostKeySha256: 'a'.repeat(64) };
    cards[3].ssh = { machineId: 'b'.repeat(32) };
    const env = { C3_REBUILD_ENABLED: 'true', ENCRYPTION_KEY: 'fixture-artifact-key'.repeat(3) };
    const roster = new Map(), writers = new Set(), observations = new Set(), fingerprints = new Set();
    const transport = require('../rebuildTransport');
    const readOnly = node => {
        const n = String(node._id), reader = f.reader(node);
        assert(!roster.has(n));
        roster.set(n, reader);
        return reader;
    };
    const receiver = await f.authority({ ids: cards.map(node => String(node._id)), async verify() {} });
    t.mock.method(transport, 'createTransport', readOnly);
    t.mock.method(transport, 'createMainApplyTransport', (node, identity, verify) => {
        const n = String(node._id), reader = readOnly(node), read = reader.read;
        assert.deepEqual(identity, { machineId: n === id(4) ? 'b'.repeat(32) : null,
            sshHostKeySha256: n === id(1) ? 'a'.repeat(64) : null });
        let live = false;
        return Object.assign(reader, {
            async attest() { assert(!live); await verify(); live = true; },
            async verifyMainConnection() { assert(live); await verify(); return true; },
            async read(profile) { assert(live); return read(profile); },
            async readMainSha256() {
                assert(live); fingerprints.add(n);
                return sha(Buffer.from(f.current.get(n).data, 'base64'));
            },
            async observeMain() {
                assert(live); observations.add(n);
                const { data, xray, metadata, generation } = f.current.get(n);
                return { code: 0, stderr: '', stdout: JSON.stringify({ xray, metadata, generation,
                    main: sha(Buffer.from(data, 'base64')), agent: [xray[0] + 100, xray[1], 100],
                    agentConfig: ['5','6','7'], token: sha(node.xray.agentToken), tls: true, flows: [['vless-in', '']] }) };
            },
            async openMainWindow(options) {
                assert(live && roster.get(n) === reader && !writers.has(n) && await options.verifyOwner());
                assert.deepEqual(options.bootstrap.managed, ['vless-in']);
                assert.equal(options.bootstrap.direct, null);
                writers.add(n);
                return receiver.openWindow(n, options);
            },
            async close() { live = false; },
        });
    });
    t.mock.method(require('../rebuildTransitCutoverJournal'), 'createFileCutoverJournal', () => f.journal);
    t.mock.method(require('../rebuildTransitCutoverArtifacts'), 'createCutoverArtifactStore', () => f.artifacts);
    const fresh = name => {
        const key = require.resolve(name), previous = require.cache[key];
        delete require.cache[key];
        t.after(() => { if (previous) require.cache[key] = previous; else delete require.cache[key]; });
        return require(name);
    };
    fresh('../rebuildMainAuthority');
    const { createRebuildService: factory } = fresh('../rebuildService');
    const Node = { db: f.db, find: () => query(cards), findOne({ _id }) {
        const row = cards.find(node => String(node._id) === _id);
        return { select(fields) {
            const picked = { _id: row._id };
            for (const field of fields.split(' ')) {
                const [key, child] = field.split('.');
                if (!child && Object.hasOwn(row, key)) picked[key] = row[key];
                if (child && Object.hasOwn(row[key] ?? {}, child)) (picked[key] ??= {})[child] = row[key][child];
            }
            return { ...query([]), lean: async () => clone(picked) };
        } };
    } };
    const service = f.make(undefined, factory, { env, connect: undefined, Node });
    assert.equal(service.applySerialMain, undefined);
    const off = await service.execute({ linkId: anchor, preview: true });
    assert.equal(off.allowed, false);
    assert.equal(off.transitBlocked, true);
    roster.clear();
    await assert.rejects(service.execute({ linkId: anchor, expectedPreview: off.previewId }),
        { code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' });
    assert.equal(roster.size, cards.length, 'a confirmed flag-off request can classify a read-only no-op');
    assert.equal(writers.size, 0);
    roster.clear();
    env.C3_REBUILD_CHAIN_APPLY = '1';
    const preview = await service.execute({ linkId: anchor, preview: true });
    assert.equal(preview.allowed, true);
    assert.equal(writers.size, 0);
    assert.equal(observations.size, 0);
    roster.clear();
    await assert.rejects(service.execute({ linkId: anchor, expectedPreview: off.previewId }), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.equal(writers.size, 0);
    roster.clear();
    assert.equal((await service.execute({ linkId: anchor, expectedPreview: preview.previewId })).allowed, true);
    assert.deepEqual(writers, new Set(preview.nodes.filter(row => row.mainRestartCount).map(row => row.nodeId)));
    assert.deepEqual(observations, writers);
    assert.deepEqual(fingerprints, new Set(cards.map(node => String(node._id)).filter(n => !writers.has(n))));
    assert.equal(f.counts.commit, 1);
    assert.equal(f.releaseFinished(), writers.size);
    assert.equal(f.lock(), null);

    const prior = f.state().plan.scope;
    const desiredExit = f.stored()[0].rebuildExit;
    const run = async (linkId = anchor) => {
        roster.clear(); writers.clear();
        const preview = await service.execute({ linkId, preview: true });
        assert.equal(preview.allowed, true);
        assert.equal(writers.size, 0);
        roster.clear();
        const result = await service.execute({ linkId, expectedPreview: preview.previewId });
        assert.equal(result.allowed, true);
        assert.equal(f.lock(), null);
        return result;
    };
    delete env.C3_REBUILD_CHAIN_APPLY;
    const idle = await run(String(desired[1]._id));
    assert.equal(idle.noChanges, true);
    assert.equal(f.state().plan.scope, prior);
    assert.equal(f.counts.commit, 1);
    assert.equal(writers.size, 0);

    env.C3_REBUILD_CHAIN_APPLY = '1';
    f.draftExit(null);
    await run();
    const withdrawn = f.state();
    assert.equal(withdrawn.status, 'applied');
    assert.notEqual(withdrawn.plan.scope, prior);
    assert.equal(withdrawn.proved, true);
    assert.deepEqual([...new Set(withdrawn.confirmed.map(row => row.step.phase))],
        ['withdraw-portal', 'withdraw-selector', 'withdraw-transit', 'withdraw-dialers', 'withdraw-listeners']);
    assert.equal(f.stored()[0].rebuildAppliedExit, null);
    for (const {nodeId, profile, config} of composeRebuildProfiles({nodes: cards, links: f.stored()})) {
        if (profile === 'main') assert.deepEqual(JSON.parse(Buffer.from(f.current.get(nodeId).data, 'base64')), config);
    }

    f.draftExit(desiredExit);
    await run();
    assert.equal(f.state().status, 'applied');
    assert.equal(f.stored()[0].rebuildAppliedExit.relayGeo, false);
    assert.equal(f.counts.commit, 3);
});

for (const outer of [false, true]) test(`ordinary Apply classifies lost lock handback after verified commit (outer=${outer})`, async t => {
    const f = fixture(t, 'release-ack', undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    const apply = verify => f.service.execute({ linkId: anchor, expectedPreview }, verify);
    await assert.rejects(outer ? f.service.locks.run(apply) : apply(),
        { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
    assert.equal(f.state().status, 'applied');
    assert.equal(f.counts.commit, 1);
    assert.equal(f.lock()?.allowStaleUnlock, false);
    await assert.rejects(apply(), { code: 'REBUILD_BUSY' });
    assert.equal(f.counts.commit, 1);
});

test('outer handback refuses business drift after the joined serial writer has returned', async t => {
    const logs = terminalLogs(t);
    const f = fixture(t, undefined, undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    await assert.rejects(f.service.locks.run(async verify => {
        const result = await f.service.execute({ linkId: anchor, expectedPreview }, verify);
        assert.equal(result.allowed, true);
        assert.equal(f.releaseFinished(), f.counts.open);
        assert(f.lock()?.cutover);
        f.driftPublication();
        return result;
    }), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
    assert.equal(f.state().status, 'applied');
    assert.equal(f.counts.commit, 1);
    assert(f.lock()?.cutover);
    logs('mongo-handback-postimage');
});

test('ordinary Apply rebinds the authority baseline before opening the journaled writer', async t => {
    const f = fixture(t, 'admission-profile', undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    await assert.rejects(f.service.execute({ linkId: anchor, expectedPreview }), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.equal(f.counts.open, 0);
    assert.equal(f.lock(), null);
});

for (const [fault, fencePredicate] of [
    ['not-dispatched', 'host-hold'], ['not-dispatched-ack', 'host-hold'],
    ['first-fence', 'panel-provider-authority'], ['first-fence-ack', 'panel-provider-authority'],
    ['first-fence-peer', 'panel-peer-connection-unproved'], ['commit', undefined], ['journal-drift', 'host-hold'],
])
    test(`Apply route ${fault}: retry copy requires zero effects and acknowledged exact handback`, async t => {
        const f = fixture(t, fault, undefined, true);
        const initial = structuredClone(f.current);
        const { previewId } = await f.service.execute({ linkId: anchor, preview: true });
        const express = require('express');
        const admin = require('./helpers/panelAdminFixture').panelAdminFixture('fixture-admin');
        admin.mockLookup(t);
        const app = express(), session = { ...admin.session };
        const token = require('../../routes/panel/csrf').issuePanelCsrfToken({ session });
        const { routerForRebuild } = require('../../routes/cascadeRebuild');
        // Actual HTTP and service on a private Unix socket. The outer wrapper
        // models a journal fault after adapter return but before the final CAS.
        const service = fault !== 'journal-drift' ? f.service : { ...f.service, execute: input => f.service.locks.run(async verify => {
            const outcome = await f.service.execute(input, verify);
            assert.equal(outcome.status, 'not-dispatched');
            fs.appendFileSync(path.join(f.root, 'journal', `cutover-${sha(f.state().plan.scope)}.jsonl`), '{');
            return outcome;
        }) };
        app.use(express.json(), (req, res, next) => { Object.assign(req, { session, sessionID: 'fixture-session' }); next(); });
        app.use('/api/cascade', require('../../middleware/auth'), routerForRebuild({ service, Link: {}, Node: {} }));
        const socketPath = path.join(f.root, 'apply.sock');
        const server = app.listen(socketPath);
        await once(server, 'listening');
        let response;
        try {
            response = await new Promise((resolve, reject) => {
                const req = request({ socketPath, path: `/api/cascade/links/${anchor}/deploy`, method: 'POST', agent: false, headers: {
                    host: 'fixture.invalid', origin: 'http://fixture.invalid', 'content-type': 'application/json',
                    'x-csrf-token': token, 'accept-language': 'ru',
                } }, res => {
                    let text = '';
                    res.setEncoding('utf8').on('data', chunk => text += chunk);
                    res.once('error', reject).once('end', () => resolve({ status: res.statusCode, text }));
                });
                req.once('error', reject).end(JSON.stringify({ expectedPreview: previewId }));
            });
        } finally { await new Promise(resolve => server.close(resolve)); }
        assert.equal(response.status, 409);
        const { error } = JSON.parse(response.text);
        const retry = 'ничего не изменено, можно повторить';
        assert.equal(error.retryAllowed, false);
        if (['not-dispatched', 'first-fence', 'first-fence-peer'].includes(fault)) {
            assert.equal(error.code, 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED');
            assert.equal(error.handbackConfirmed, true);
            assert(error.message.includes(retry));
            assert.equal(f.lock(), null);
        } else {
            assert.equal(error.code, fault === 'commit' ? unknown.code : 'REBUILD_MAIN_CUTOVER_HANDBACK_UNCONFIRMED');
            assert.equal(error.handbackConfirmed, undefined);
            assert(!error.message.includes(retry));
            assert(f.lock()?.cutover);
        }
        const applied = fault === 'commit';
        assert.equal(error.fencePredicate, fencePredicate);
        if (applied) assert.deepEqual(error.failure, { phase: null, reason: 'REBUILD_MAIN_PROOF_UNCONFIRMED' });
        assert.equal(f.counts.commit, Number(applied));
        assert.equal(f.counts.write, applied ? links.length : 0);
        if (!applied) {
            assert.deepEqual(initial, f.current);
            assert.deepEqual(f.stored(), links);
        }
        assert.deepEqual(f.events, ['not-dispatched', 'not-dispatched-ack', 'first-fence', 'first-fence-ack', 'first-fence-peer'].includes(fault)
            ? ['release'] : []);
        if (applied || fault === 'journal-drift') {
            const phase = applied ? 'applied' : 'unavailable';
            assert.deepEqual(await f.service.locks.status({ inspectCutover: true }), { locked: true, stale: false, cutover: { phase } });
            await assert.rejects(f.service.locks.releaseCutover('e'.repeat(64)), { code: 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' });
        }
    });

test('ordinary Apply under the original outer owner reports inverse only after successful handback', async t => {
    const f = fixture(t, 'rollback', undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    const result = await f.service.locks.run(async verify => {
        const outcome = await f.service.execute({ linkId: anchor, expectedPreview }, verify);
        assert(f.lock()?.cutover);
        return outcome;
    });
    assert.equal(result.status, 'rolled-back');
    assert.equal(result.allowed, false);
    assert.equal(f.state().status, 'rolled-back');
    assert.equal(f.counts.commit, 0);
    assert.equal(f.lock(), null);
});

for (const fault of [undefined, 'progress-publish-reply', 'commit', 'rollback'])
    test(`mounted serial progress: ${fault ?? 'acknowledged success'}`, async t => {
        const { randomUUID } = require('node:crypto');
        const { base, mount, persistence } = require('./helpers/rebuildOperationFixture');
        const phases = ['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile', 'verify'];
        const cards = nodes.map((node, i) => ({ ...node, name: `Node ${i + 1}` }));
        const f = fixture(t, fault, undefined, true, { cards });
        const store = persistence(), id = randomUUID();
        const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
        const app = await mount(t, f.service, store.operations);
        const apply = () => app.send(base + `/links/${anchor}/deploy`, { id, method: 'POST', body: { expectedPreview } }).result;
        const write = await apply();
        let polled;
        for (let i = 0; i < 50; i++) {
            polled = (await app.poll(id)).body;
            if (['succeeded', 'failed', 'unknown'].includes(polled.status)) break;
        }
        const status = fault === 'rollback' ? 'failed' : fault ? 'unknown' : 'succeeded';
        assert.equal(write.status, fault ? 409 : 200);
        assert.equal(polled.status, status);
        assert(polled.total > 9);
        const completed = polled.events.filter(e => e.result === 'succeeded' && e.count > 1 && phases.includes(e.step));
        if (fault === 'progress-publish-reply') {
            assert.deepEqual(completed.map(e => e.step), ['agent-stop']);
            assert.deepEqual(polled.current, { step: 'main-publication', nodeName: completed[0].nodeName, index: 1,
                count: completed[0].count });
            assert.equal(f.counts.commit, 0);
        } else if (!fault || fault === 'commit') {
            const count = completed[0].count;
            assert.equal(polled.total, polled.work.stepCount);
            assert.equal(polled.total - Number(fault === 'commit'), polled.events.filter(e => e.result === 'started').length);
            assert.equal(completed.length, count * phases.length);
            assert(new Set(completed.map(e => e.nodeName)).size > 1);
            assert(!completed.some(e => e.nodeName === 'Node 1')); // untouched portal
            for (let i = 1; i <= count; i++) assert.deepEqual(completed.filter(e => e.index === i).map(e => e.step), phases);
            assert.equal(polled.current.step, fault === 'commit' ? 'settle' : 'finish');
            assert.equal(polled.events.some(e => e.step === 'settle' && e.result === 'succeeded'), !fault);
            assert.equal(f.counts.commit, 1);
        } else {
            assert(polled.events.some(e => e.step === 'rollback' && e.result === 'succeeded'));
            assert.equal(f.counts.commit, 0);
        }
        assert.equal(polled.percent === 100, !fault);
        assert.equal(polled.work.percent === 100, !fault);
        const opened = f.counts.open;
        assert.equal((await apply()).body.error.code, 'REBUILD_APPLY_ID_IN_USE');
        assert.equal(f.counts.open, opened);
        assert.doesNotMatch(JSON.stringify([polled, ...store.rows.values()]), /fixture-private|drained-fixture-user|fixture@example|00000000-0000-4000-8000/);
    });

test('serial settlement publishes independently confirmed changed and unchanged MAIN pins in one transaction', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.service.applySerialMain(anchor), { status: 'applied', retryAllowed: false, failure: null });
    const stored = f.stored();
    assert.equal(f.state().status, 'applied'); assert.equal(f.lock(), null);
    assert.deepEqual(f.events, ['invalidate', 'release']);
    assert.equal(f.counts.begin, 1); assert.equal(f.counts.commit, 1); assert.equal(f.counts.abort, 0);
    assert.equal(f.counts.write, links.length); assert.equal(f.counts.invalidate, 1);
    assert.deepEqual(stored[0].rebuildAppliedExit, links[0].rebuildExit);
    const { plan, terminalProof } = f.state();
    const evidence = f.artifacts.read({ plan, step: { id: 'terminal-forward' } }, 'confirmed', terminalProof).toString();
    assert.deepEqual(JSON.parse(evidence.split('\n')[0]), ['rebuild-panel-main-v1', 'forward', nodes.map(({ _id }) => {
        const n = String(_id);
        return [n, sha(n), sha(Buffer.from(f.current.get(n).data, 'base64'))];
    })]);
    for (const [i, link] of stored.entries()) {
        const n = String(link.portalNode), candidate = f.after.find(row => row.nodeId === n && row.profile === 'main').config;
        assert.equal(link.rebuildAppliedMainSha256, sha(Buffer.from(f.current.get(n).data, 'base64')));
        assert.notEqual(link.rebuildAppliedMainSha256, sha(json(candidate)));
        assert.equal(link.rebuildApplied.uuid, links[i].tunnelUuid); assert.match(link.rebuildApplyEpoch, /^[a-f0-9]{32}$/);
        assert.equal(Object.hasOwn(link, 'rebuildDesiredEdited'), false); assert.deepEqual(link.foreign, links[i].foreign);
    }
});

test('committed publication is proved by business state despite a concurrent health update', async t => {
    const logs = terminalLogs(t);
    const f = fixture(t, 'post-commit-health', undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    const result = await f.service.execute({ linkId: anchor, expectedPreview });
    assert.equal(result.allowed, true);
    assert.equal(f.state().status, 'applied');
    assert(f.state().terminalProof);
    assert.deepEqual(f.events, ['invalidate', 'release']);
    assert.equal(f.lock(), null);
    assert.equal(f.counts.commit, 1);
    assert.equal(f.releaseFinished(), f.counts.open);
    assert(f.stored()[0].rebuildReverseObservation.established);
    assert.equal(f.stored()[1].status, 'offline');
    logs();
});

test('missing independent proof for an untouched portal refuses before opening a writer', async t => {
    const f = fixture(t, 'peer');
    await assert.rejects(f.service.applySerialMain(anchor), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    assert.equal(f.counts.open, 0); assert.equal(f.counts.begin, 0); assert.equal(f.lock(), null);
});

test('confirmed rollback writes no panel business state', async t => {
    const f = fixture(t, 'rollback');
    assert.equal((await f.service.applySerialMain(anchor)).status, 'rolled-back');
    assert.equal(f.counts.begin, 0); assert.deepEqual(f.stored(), links); assert.equal(f.lock(), null);
});

for (const fault of ['post-commit-peer', 'post-release-peer']) {
    test(`serial ${fault}: confirmed COMMIT releases all writers and the exact lock once`, async t => {
        const log = t.mock.method(require('../../utils/logger'), 'warn', () => {});
        const f = fixture(t, fault);
        assert.equal((await f.service.applySerialMain(anchor)).status, 'applied');
        assert.equal(f.counts.commit, 1);
        assert.equal(f.releaseFinished(), f.counts.open);
        assert.deepEqual(f.events, ['invalidate', 'release']);
        assert.equal(f.lock(), null);
        const actual = log.mock.calls.map(call => JSON.parse(call.arguments[0]));
        assert.deepEqual(actual.filter(row => row.event === 'rebuild.main_terminal.peer_unconfirmed'), [
            { event: 'rebuild.main_terminal.peer_unconfirmed', checkId: 'panel-peer-authority', nodeTail: id(1).slice(-4), predicate: 'connection' },
        ]);
    });
}

for (const [fault, checkId, begins, writes, commits, aborts] of [
    ['no-pin', 'panel-terminal-pin-roster', 0, 0, 0, 0], ['drift', 'mongo-transaction-preimage', 1, 0, 0, 1],
    ['cas', 'mongo-publication-write', 1, 2, 0, 1], ['write-ack', 'mongo-publication-write', 1, 2, 0, 1],
    ['readback', 'mongo-transaction-postimage', 1, links.length, 0, 1],
    ['commit', 'mongo-commit-ack', 1, links.length, 1, 0], ['postread', 'mongo-majority-postimage', 1, links.length, 1, 0],
    ['pending-commit-peer', 'mongo-commit-peer-authority', 1, links.length, 1, 0],

    ['host-release-ack', 'terminal-host-release-ack', 1, links.length, 1, 0],
    ['host-release-finish', 'terminal-host-release-finish', 1, links.length, 1, 0],
    ['late-postimage', 'mongo-handback-postimage', 1, links.length, 1, 0],
]) test(`serial ${fault}: unknown, exact retained fence, no replay`, async t => {
    const logs = terminalLogs(t);
    const f = fixture(t, fault);
    await assert.rejects(f.service.applySerialMain(anchor), err => {
        assert.equal(err.code, unknown.code);
        assert.equal(err.retryAllowed, false);
        assert(!JSON.stringify(err).includes(checkId));
        return true;
    });
    assert(f.counts.open > 0);
    const lock = f.lock();
    assert.equal(lock.allowStaleUnlock, false); assert.equal(lock.cutover.scope, f.state().plan.scope);
    assert.deepEqual([f.counts.begin, f.counts.write, f.counts.commit, f.counts.abort], [begins, writes, commits, aborts]);
    assert.equal(f.counts.invalidate, Number(['host-release-ack', 'host-release-finish', 'late-postimage'].includes(fault)));
    assert.equal(f.releaseFinished(), fault === 'late-postimage' ? f.counts.open : 0);
    assert(!f.events.includes('release'));
    for (const row of f.stored()) assert.equal(row.rebuildAppliedMainSha256 === 'd'.repeat(64), !commits);
    const after = { ...f.counts };
    await assert.rejects(f.service.applySerialMain(anchor), { code: 'REBUILD_BUSY' });
    assert.deepEqual(f.counts, after); assert.deepEqual(f.lock(), lock);
    logs(checkId);
});

for (const [fault, checkId] of [['delete-cas', 'lock-delete-exact-row'], ['delete-reply', 'lock-delete-reply']])
    test(`terminal lock ${fault}: never claim handback or resubmit delete`, async t => {
        const logs = terminalLogs(t), f = fixture(t, fault, undefined, true);
        const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
        const apply = () => f.service.execute({ linkId: anchor, expectedPreview });
        await assert.rejects(apply(), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
        assert.equal(f.releaseFinished(), f.counts.open);
        assert.deepEqual(f.events, ['invalidate', 'release']);
        await assert.rejects(apply(), { code: fault === 'delete-cas' ? 'REBUILD_BUSY' : 'REBUILD_LINK_CHANGED' });
        assert.equal(f.counts.commit, 1);
        assert.deepEqual(f.events, ['invalidate', 'release']);
        logs(checkId);
    });

test('an applied journal must still be exact at the original outer lock deletion', async t => {
    const logs = terminalLogs(t), f = fixture(t, undefined, undefined, true);
    const { previewId: expectedPreview } = await f.service.execute({ linkId: anchor, preview: true });
    await assert.rejects(f.service.locks.run(async verify => {
        assert.equal((await f.service.execute({ linkId: anchor, expectedPreview }, verify)).allowed, true);
        assert.equal(f.state().status, 'applied');
        fs.appendFileSync(path.join(f.root, 'journal', `cutover-${sha(f.state().plan.scope)}.jsonl`), '{');
    }), { code: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', settledMain: true });
    assert.deepEqual(f.events, ['invalidate']);
    assert.equal(f.counts.commit, 1);
    assert(f.lock()?.cutover);
    logs('terminal-journal-proof');
});
