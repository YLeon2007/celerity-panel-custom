'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const test = require('node:test');
const { makeLocks, withNode, nodeLockVerifier } = require('../rebuildLocks');
const { createFileCutoverJournal, readMainCutover } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { runJournaledMainApply } = require('../rebuildTransitMainApply');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');

const id = '0'.repeat(24), hash = input => createHash('sha256').update(input).digest('hex');
const config = (route, user) => ({ inbounds: [
    { tag: 'vless-in', protocol: 'vless', settings: { decryption: 'none', clients: [{ id: user, email: 'fixture@example.invalid' }] } },
    { tag: 'transit', protocol: 'vless', settings: { clients: [{ id: 'static' }] } },
], routing: { rules: [{ inboundTag: ['transit'], outboundTag: route }] }, outbounds: [{ tag: 'a' }, { tag: 'b' }] });

// Only persistence is modeled at the panel lock boundary; original lock
// promotion, journal, seal/open, and a separate Python host run unchanged.
function lockStore() {
    let row;
    function matches(q) {
        return row && Object.entries(q).every(([k, v]) => k === '$expr' ?
            (assert.deepEqual(v.$eq[0], '$$ROOT'), JSON.stringify(row) === JSON.stringify(v.$eq[1].$literal)) :
            k === 'cutover' && v.$exists === false ? !Object.hasOwn(row, k) : row[k] === v);
    }
    const copy = () => structuredClone(row);
    return { copy,
        async insertOne(value) {
            if (row) throw Object.assign(new Error('fixture duplicate'), { code: 11000 });
            row = structuredClone(value);
            return { acknowledged: true };
        },
        async findOne(q) { return matches(q) ? copy() : null; },
        async updateMany(q, change) {
            const count = Number(!!matches(q));
            if (count) Object.assign(row, structuredClone(change.$set));
            return { acknowledged: true, matchedCount: count, modifiedCount: count };
        },
        async deleteMany(q) {
            const count = Number(!!matches(q));
            if (count) row = null;
            return { acknowledged: true, deletedCount: count };
        },
    };
}

function fixture(t, { fault = '', loseSync = false, rejectBefore = false, rejectAgentFence = false, rotated = false, changedFlow = false,
    replaceBeforeInverse = false, refusalAction = 'stop', refusalReply, drain, rollover = false, remove = false,
    inverse = false, replaceAgentBeforeInverse = false, repeated = false } = {}) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'c3-main-join.'));
    const journalPath = path.join(root, 'journal'), artifactPath = path.join(root, 'artifacts');
    const main = path.join(root, 'MAIN'), agent = path.join(root, 'agent.json');
    for (const dir of [journalPath, artifactPath, path.join(root, 'slice'), path.join(root, 'lock')]) fs.mkdirSync(dir, { mode: 0o700 });
    const before = config('a', 'initial'), after = config('b', 'obsolete');
    const plain = { tag: 'vless-in', flow: '' }, extra = { tag: 'extra', flow: 'xtls-rprx-vision' };
    const added = { tag: extra.tag, protocol: 'vless', settings: { clients: [{ id: 'initial', email: 'fixture@example.invalid', flow: extra.flow }] } };
    const agentBytes = rows => JSON.stringify({ inbound_tag: plain.tag, inbounds: rows });
    const oldAgent = Buffer.from(agentBytes(remove ? [plain, extra] : [plain]) + '\n');
    const newAgent = Buffer.from(agentBytes(remove ? [plain] : [plain, extra]));
    if (rollover) {
        (remove ? before : after).inbounds.push(added);
        fs.writeFileSync(agent, oldAgent, { mode: 0o600 });
    }
    fs.writeFileSync(main, JSON.stringify(before), { mode: 0o640 });
    const store = lockStore(), journal = createFileCutoverJournal({ directory: journalPath });
    const fresh = () => makeLocks(store, Date.now, { cutoverJournalDirectory: journalPath });
    const locks = fresh();
    const artifacts = createCutoverArtifactStore({ directory: artifactPath, key: randomBytes(32) });
    let scope;
    const events = [], children = [];
    const savedError = [];
    t.after(async () => {
        for (const { child, done } of children) { if (child.exitCode === null) child.kill(); await done; }
        fs.rmSync(root, { recursive: true });
    });
    const state = () => journal.read(scope);
    const verifyLock = () => nodeLockVerifier(id)() && store.copy()?.cutover?.scope === scope;
    const mainStep = { nodeId: id, phase: 'prepare', managed: rollover && remove ? ['extra', 'vless-in'] : ['vless-in'],
        authoritySha256: 'c'.repeat(64) };
    const opts = {
        journal, artifacts, heldNodeIds: [id], transitions: [{ ...mainStep, id: 'relay-a', before, after,
            ...(rollover ? { agentConfig: { tag: 'extra', beforeSha256: hash(oldAgent), after: newAgent } } : {}) },
        ...(repeated ? [{ ...mainStep, id: 'relay-b', before: after, after: before }] : [])],
        async verifyFence(plan) { scope = plan.scope; return nodeLockVerifier(id)(); },
        async openWindow(target, { verifyBeforeFrame }) {
            assert.equal(target, id);
            assert(verifyLock());
            const child = spawn('/usr/bin/python3', ['-B', path.join(__dirname, 'rebuildTransitMainWireHost.py'), '--fixture', root, fault, '10', 'held'],
                { stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', TMPDIR: root, HOME: root, C3_SYNTHETIC_SYNC_USERS: '1' } });
            const done = once(child, 'close');
            children.push({ child, done });
            child.stderr.on('data', chunk => savedError.push(chunk.toString()));
            const lines = readline.createInterface({ input: child.stdout })[Symbol.asyncIterator]();
            const phases = { stop: 'agent-stop', capture: 'agent-stop', publish: 'main-publication', restart: 'xray-restart', start: 'agent-start',
                reconcile: 'agent-reconcile', verify: 'agent-reconcile' };
            return {
                async request(frame) {
                    assert(await verifyBeforeFrame());
                    assert(verifyLock());
                    if (Object.hasOwn(phases, frame.action) || frame.action === 'read') {
                        assert.equal(state().pending?.checkpoint ?? undefined, phases[frame.action]);
                        events.push(frame.action);
                    }
                    if (frame.action === refusalAction && refusalReply) return refusalReply;
                    child.stdin.write(`${JSON.stringify(frame)}\n`);
                    const next = await lines.next();
                    assert.equal(next.done, false, savedError.join(''));
                    return JSON.parse(next.value);
                },
                async finish() {
                    child.stdin.end();
                    assert.deepEqual(await done, [0, null], savedError.join(''));
                    assert((await lines.next()).done);
                },
                async abortAndDrain() { child.kill(); if (drain) await drain(done); await done; },
            };
        },
        async verifySnapshot(target, phase, snap) {
            assert.equal(target, id);
            if (phase === 'before' && rejectBefore) return false;
            if (rollover) {
                const s = fs.statSync(agent, { bigint: true });
                assert.deepEqual(snap.agentConfig, { sha256: hash(fs.readFileSync(agent)), metadata: [0o600, Number(s.uid), Number(s.gid)],
                    generation: [s.dev, s.ino, s.ctimeNs].map(String) });
            }
            return fs.readFileSync(main).equals(Buffer.from(snap.data, 'base64'));
        },
        async verifyAgentEndpoint(node, target) {
            if (rejectAgentFence) throw new Error('synthetic-private-marker');
            return node === id && target === id && verifyLock();
        },
        async readAgentManagedFlows(node, target, snapshot) {
            assert(verifyLock());
            assert.equal(node, id);
            assert.equal(target, id);
            assert(fs.readFileSync(main).equals(Buffer.from(snapshot.data, 'base64')));
            return new Map(rollover ? JSON.parse(fs.readFileSync(agent)).inbounds.map(({ tag, flow }) => [tag, flow]) :
                [['vless-in', changedFlow ? 'xtls-rprx-vision' : '']]);
        },
        async syncNodeUsers(node, { verifyFence, verifyPayload }) {
            assert.equal(node, id);
            let authorized;
            try { authorized = await verifyFence(id); } catch { /* Match the stock sync caller's refusal. */ }
            if (!authorized) throw Object.assign(new Error('refused before POST'), { code: 'REBUILD_NODE_USER_SYNC_FENCE_UNPROVED' });
            const users = Object.freeze([Object.freeze({ id: rotated ? 'rotated' : 'drained', email: 'fixture@example.invalid', flow: '' })]);
            if (!await verifyPayload(id, users)) throw Object.assign(new Error('refused before POST'), { code: 'REBUILD_NODE_USER_SYNC_PAYLOAD_UNPROVED' });
            events.push('sync');
            if (loseSync) throw Object.assign(new Error('fixture-private'), { code: 'REBUILD_NODE_USER_SYNC_UNCONFIRMED' });
            assert(await verifyPayload(id, users));
            assert(await verifyFence(id));
            return { added: 0, removed: 0, total: 1, errors: 0 };
        },
        async prove() {
            if (replaceAgentBeforeInverse) {
                fs.writeFileSync(`${agent}.new`, fs.readFileSync(agent), { mode: 0o600 });
                fs.renameSync(`${agent}.new`, agent);
                return false;
            }
            if (replaceBeforeInverse) {
                const other = `${main}.identical`;
                fs.copyFileSync(main, other);
                fs.renameSync(other, main);
                return false; // known transit proof failure calls for inverse
            }
            return !inverse && verifyLock();
        },
        async verifyTerminal(ctx, latest) {
            assert(verifyLock());
            assert.equal(ctx.direction, inverse ? 'rollback' : 'forward');
            assert(fs.readFileSync(main).equals(Buffer.from(latest.get(id).data, 'base64')));
            if (rollover) assert.equal(latest.get(id).agentConfig.sha256, hash(inverse ? oldAgent : newAgent));
            return Buffer.from('synthetic verified causal evidence');
        },
        async settle(status, pins) {
            assert(verifyLock());
            if (inverse) {
                assert.equal(status, 'rolled-back');
                assert.equal(pins.get(id), hash(fs.readFileSync(main)));
                return true;
            }
            assert.equal(status, 'applied'); // Inverse never publishes business state.
            assert.equal(pins.get(id), hash(fs.readFileSync(main)));
            assert.notEqual(pins.get(id), hash(JSON.stringify(config('b', 'obsolete'))));
            assert.equal(state().confirmed.length, opts.transitions.length);
            const contender = spawn('/usr/bin/flock', ['--nonblock', path.join(root, 'lock'), '/usr/bin/true'], { stdio: 'ignore' });
            assert.deepEqual(await once(contender, 'close'), [1, null]);
            events.push('settle');
            return true;
        },
        async verifyPublication(status) {
            // Outside the node callback, only the durable singleton remains
            // held. Publication readback must not use a closed SSH reader or
            // claim that the in-memory node fence is still live.
            assert.equal(status, inverse ? 'rolled-back' : 'applied');
            assert.equal(state().status, status);
            assert.equal(store.copy()?.cutover?.scope, scope);
        },
        async observe() { assert.fail('must not auto-reconcile'); },
    };
    return { store, main, agent, oldAgent, newAgent, artifacts, root, events, state, fresh,
        run: progress => locks.run((_, retain) => withNode(id, () => runJournaledMainApply({ ...opts, retain, progress, displayName: () => 'Portal' }))) };
}

const forwardFrames = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile', 'sync', 'verify'];

for (const [remove, inverse] of [[false, false], [true, false], [false, true], [true, true]]) {
    test(`joined paired publication: ${remove ? 'remove' : 'add'}, ${inverse ? 'acknowledged inverse' : 'forward'}`, async t => {
        const f = fixture(t, { rollover: true, remove, inverse });
        assert.equal((await f.run()).status, inverse ? 'rolled-back' : 'applied');
        const state = f.state();
        assert.equal(state.status, inverse ? 'rolled-back' : 'applied');
        assert.deepEqual(f.events, [...forwardFrames, ...(inverse ? forwardFrames : []), ...(!inverse ? ['settle'] : [])]);
        assert(fs.readFileSync(f.agent).equals(inverse ? f.oldAgent : f.newAgent));
        const { inbounds } = JSON.parse(fs.readFileSync(f.main));
        assert.equal(inbounds[0].settings.clients[0].id, 'drained');
        const changed = inbounds.find(row => row.tag === 'extra');
        assert.equal(!!changed, inverse === remove);
        if (changed) assert.deepEqual(changed.settings.clients, [{ id: 'drained', email: 'fixture@example.invalid', level: 0, flow: 'xtls-rprx-vision' }]);
        const ack = state.confirmed[0];
        const pre = JSON.parse(f.artifacts.read({ plan: state.plan, step: ack.step }, 'publication-forward-before', ack.publication.before));
        assert(Buffer.from(pre.agentConfig.data, 'base64').equals(f.oldAgent));
        assert.equal(JSON.parse(Buffer.from(pre.data, 'base64')).inbounds[0].settings.clients[0].id, 'drained');
        assert.equal(f.store.copy(), null);
    });
}

for (const [fault, hasMain, hasAgent, reason] of [
    ['pair-invalid-main', false, false, 'REBUILD_MAIN_CAS_UNPROVED'],
    ['pair-second-rename', true, false, 'REBUILD_MAIN_PUBLICATION_UNCONFIRMED'],
    ['pair-second-fsync', true, true, 'REBUILD_MAIN_PUBLICATION_UNCONFIRMED'],
]) test(`joined paired publication: ${fault} retains intent without inverse`, async t => {
    const f = fixture(t, { rollover: true, fault });
    await assert.rejects(f.run(), err => !err.retryAllowed && err.failure?.reason === reason);
    assert.deepEqual(f.events, forwardFrames.slice(0, 4));
    const state = f.state();
    assert.equal(state.pending.checkpoint, 'main-publication');
    assert.equal(state.confirmed.length, 0);
    assert.equal(JSON.parse(fs.readFileSync(f.main)).inbounds.some(row => row.tag === 'extra'), hasMain);
    assert(fs.readFileSync(f.agent).equals(hasAgent ? f.newAgent : f.oldAgent));
    const scratch = fs.readdirSync(f.root).filter(name => name.startsWith('.c3-main-'));
    assert.equal(scratch.length, Number(fault === 'pair-second-rename'));
    assert(f.store.copy().cutover);
});

test('joined paired publication: inverse refuses a same-byte agent generation replacement', async t => {
    const f = fixture(t, { rollover: true, replaceAgentBeforeInverse: true });
    await assert.rejects(f.run());
    assert.deepEqual(f.events, [...forwardFrames, 'read']);
    assert.equal(f.state().confirmed.length, 1);
    assert(fs.readFileSync(f.agent).equals(f.newAgent));
    assert(f.store.copy().cutover);
});

for (const [fault, expected, frames, retained] of [
    ['provider-false', 'panel-cutover-authority', [], false],
    ['provider-throw', 'panel-cutover-authority-unavailable', [], false],
    ['reservation-missing', 'lock-cutover-reservation', [], true],
    ['reservation-throw', 'lock-cutover-reservation-unavailable', [], true],
    ['open-throw', 'host-window-open-unavailable', [], false],
    ['hold-refused', 'host-hold', ['hold'], false],
    ['check-refused', 'host-held-check', ['hold', 'check'], false],
    ['check-throw', 'host-held-check-unavailable', ['hold', 'check'], false],
    ['frame-journal-read', 'host-frame-journal-unavailable', [], false],
    ['nested-provider-false', 'panel-cutover-authority', ['hold', 'check'], false],
    ['capture-refused', undefined, ['hold', 'check', 'read'], false],
]) test(`Withdraw first fence: ${fault}`, async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'withdraw-fence.'));
    t.after(() => fs.rmSync(root, { recursive: true }));
    const main = path.join(root, 'MAIN');
    fs.writeFileSync(main, JSON.stringify(config('a', 'initial')));
    const original = fs.readFileSync(main);
    const generation = fs.statSync(main, { bigint: true });
    const dir = path.join(root, 'journal');
    fs.mkdirSync(dir, { mode: 0o700 });
    const journal = createFileCutoverJournal({ directory: dir });
    const store = lockStore();
    const locks = makeLocks(store, Date.now, { cutoverJournalDirectory: dir });
    const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});
    let calls = 0, deniedEffects = 0, drains = 0, opens = 0, identity;
    const observed = [];
    const unavailable = () => { throw Object.assign(new Error('synthetic-private-marker'), { fencePredicate: 'host-hold' }); };
    const deny = () => { deniedEffects++; return unavailable(); };
    const originalFind = store.findOne;
    let cutoverReads = 0;
    store.findOne = async (q, options) => {
        if (q.$expr && ++cutoverReads === 2) {
            if (fault === 'reservation-missing') return null;
            if (fault === 'reservation-throw') return unavailable();
        }
        return originalFind(q, options);
    };
    const refusal = { ok: false, reason: 'REBUILD_MAIN_LOCK_UNPROVED' };
    const run = locks.run((_, retain) => withNode(id, () => runJournaledMainApply({
        journal, artifacts: { seal: deny, read: deny }, retain, heldNodeIds: [id],
        transitions: ['withdraw-portal', 'withdraw-selector', 'withdraw-transit', 'withdraw-dialers', 'withdraw-listeners'].map(phase => ({
            id: phase, nodeId: id, phase, before: config('a', 'initial'), after: config('b', 'initial'),
            managed: ['vless-in'], authoritySha256: 'c'.repeat(64),
        })),
        async verifyFence(plan) {
            const { scope, operationId, fenceId, planDigest } = plan;
            identity = { scope, operationId, fenceId, planDigest };
            if (++calls === 2 && fault === 'provider-throw') return unavailable();
            return !(calls === 2 && fault === 'provider-false' || observed.at(-1) === 'check' && fault === 'nested-provider-false');
        },
        async openWindow(_, { verifyOwner, verifyBeforeFrame }) {
            opens++;
            assert(await verifyOwner());
            if (fault === 'open-throw') return unavailable();
            return {
                async request({ action }) {
                    if (fault === 'frame-journal-read') {
                        const realOpen = fs.openSync;
                        const read = t.mock.method(fs, 'openSync', (file, flags, ...args) => {
                            if (String(file).endsWith('.jsonl')) return unavailable();
                            return realOpen(file, flags, ...args);
                        });
                        try { await verifyBeforeFrame(); } finally { read.mock.restore(); }
                    }
                    if (fault === 'nested-provider-false') observed.push(action);
                    if (!await verifyOwner() || !await verifyBeforeFrame()) return unavailable();
                    if (fault !== 'nested-provider-false') observed.push(action);
                    if (action === 'hold') return fault === 'hold-refused' ? refusal : { ok: true, value: null };
                    if (action === 'check') {
                        if (fault === 'check-throw') return unavailable();
                        return fault === 'check-refused' ? refusal : { ok: true, value: null };
                    }
                    if (action === 'read' && fault === 'capture-refused') return refusal;
                    return deny();
                },
                async abortAndDrain() { drains++; },
            };
        },
        verifySnapshot: deny, verifyAgentEndpoint: deny, readAgentManagedFlows: deny, syncNodeUsers: deny,
        prove: deny, verifyTerminal: deny, observe: deny, settle: deny, verifyPublication: deny,
    })));
    let result;
    if (retained) {
        await assert.rejects(run, err => {
            assert.equal(err.code, 'REBUILD_MAIN_CUTOVER_UNRESOLVED');
            assert.equal(err.retryAllowed, false);
            result = err;
            return true;
        });
    } else {
        result = await run;
        assert.equal(result.status, 'not-dispatched');
        assert.equal(result.retryAllowed, false);
    }
    assert.equal(!!store.copy(), retained);
    const [file, ...extra] = fs.readdirSync(dir);
    assert.deepEqual(extra, []);
    const entries = fs.readFileSync(path.join(dir, file), 'utf8').trimEnd().split('\n').map(line => JSON.parse(line).event);
    assert.deepEqual(entries.map(row => row.type), ['start', 'stop', 'finish']);
    assert.deepEqual(entries[1], { type: 'stop', reason: expected ? 'fence' : 'capture', ...(expected && { fencePredicate: expected }) });
    assert.equal(entries[2].status, 'not-dispatched');
    const proof = readMainCutover(createFileCutoverJournal({ directory: dir }), identity, true);
    assert.equal(proof.noDispatch, true);
    assert.equal(proof.fencePredicate, expected);
    assert.equal(result.fencePredicate, expected);
    const reports = warn.mock.calls.flatMap(call => {
        const event = JSON.parse(call.arguments[0]);
        return Object.hasOwn(event, 'fencePredicate') ? [event] : [];
    });
    assert.deepEqual(reports, expected ? [{ event: 'rebuild.main_fence.refused', checkId: expected, fencePredicate: expected }] : []);
    assert.deepEqual(observed, frames);
    assert.equal(deniedEffects, 0);
    assert.equal(drains, opens - Number(fault === 'open-throw'));
    assert(fs.readFileSync(main).equals(original));
    assert.equal(fs.statSync(main, { bigint: true }).ctimeNs, generation.ctimeNs);
    assert.equal(fs.statSync(main, { bigint: true }).ino, generation.ino);
});

const complete = ['read', 'stop', 'capture', 'publish', 'restart', 'start', 'reconcile'];
for (const changed of ['rotated', 'changedFlow']) test(`joined MAIN wire: ${changed} cannot be admitted as no-op sync`, async t => {
    const f = fixture(t, { [changed]: true });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
        failure: { phase: 'agent-reconcile', reason: 'REBUILD_NODE_USER_SYNC_PAYLOAD_UNPROVED' } });
    assert.deepEqual(f.events, complete);
    assert.equal(f.store.copy().allowStaleUnlock, false);
});
test('joined MAIN wire: panel ACK and exact final pin follow one fenced sync, not the candidate hash', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.run(), { status: 'applied', retryAllowed: false, failure: null });
    assert.deepEqual(f.events, [...complete, 'sync', 'verify', 'settle']);
    assert.equal(f.state().status, 'applied');
    assert.deepEqual(JSON.parse(fs.readFileSync(f.main)), config('b', 'drained'));
    assert.equal(f.store.copy(), null);
});
for (const lostDrain of [false, true])
    test(`serial membership marks after its held read and before STOP; drain loss=${lostDrain}`, async t => {
        const f = fixture(t, { rollover: true, ...(lostDrain && { async drain(done) {
            await done;
            throw Error('fixture lost drain acknowledgement');
        } }) });
        const beforeMark = [];
        const { drift, events } = mainDriftWriterFixture(t, { loseMarkAck: true, beforeMark() { beforeMark.push([...f.events]); } });
        const failure = { phase: null, reason: drift.MARK_UNCONFIRMED };
        if (lostDrain) {
            await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false, failure });
            assert.ok(f.store.copy()?.cutover);
        } else {
            const outcome = await f.run();
            assert.equal(outcome.status, 'not-dispatched');
            assert.deepEqual(outcome.failure, failure);
            assert.equal(f.store.copy(), null);
        }
        assert.deepEqual(beforeMark, [['read']]);
        const marks = events.filter(event => event.kind === 'mark');
        assert.deepEqual(marks.map(({ id, source, operationId }) => [id, source, operationId]),
            [[id, 'membership', f.state().plan.operationId]]);
        assert.deepEqual(f.events, ['read']);
        assert.equal(f.state().status, 'not-dispatched');
    });

test('serial repeated MAIN: preserve the first actual drift comparison and confirm only the last readback', async t => {
    const f = fixture(t, { repeated: true });
    const { drift, events, rows } = mainDriftWriterFixture(t);
    const seed = await drift.beginMainWrite([id], { source: 'fixture' });
    await drift.confirmMainWrite(seed, id, config('b', 'fixture'), 'readback');
    events.length = 0;

    assert.equal((await f.run()).status, 'applied');
    assert.deepEqual(f.events, [...forwardFrames, ...forwardFrames, 'settle']);
    assert.deepEqual(events.map(({ kind, status }) => [kind, status]), [
        ['observe', undefined], ['status', 'drift'], ['mark', 'unknown'],
        ['observe', undefined], ['status', 'unknown'], ['confirm', 'awaiting'],
    ]);
    assert.equal(rows.get(id).basis, 'readback');
    await drift.readMainForDrift(id, () => fs.readFileSync(f.main));
    assert.equal(rows.get(id).status, 'matched');
});

test('joined MAIN wire: refusal after reconcile retains intent and never replays sync', async t => {
    const f = fixture(t, { loseSync: true });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
        failure: { phase: 'agent-reconcile', reason: 'REBUILD_NODE_USER_SYNC_UNCONFIRMED' } });
    assert.deepEqual(f.events, [...complete, 'sync']);
    assert.equal(f.state().status, 'unknown');
    assert.equal(f.state().pending.checkpoint, 'agent-reconcile');
    assert.equal(f.store.copy().allowStaleUnlock, false);
});
test('joined MAIN wire: pre-POST endpoint refusal leaves UNKNOWN with no ACK, settlement or release ticket', async t => {
    const warn = t.mock.method(require('../../utils/logger'), 'warn', () => {});
    const f = fixture(t, { rejectAgentFence: true });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
        failure: { phase: 'agent-reconcile', reason: 'REBUILD_NODE_USER_SYNC_FENCE_UNPROVED' } });
    assert.deepEqual(f.events, complete);
    assert.equal(f.state().confirmed.length, 0);
    assert.equal(f.state().terminalProof, null);
    const retained = f.store.copy();
    const fresh = f.fresh();
    assert.deepEqual(await fresh.status({ inspectCutover: true }), {
        locked: true, stale: false, cutover: { phase: 'unknown', checkpoint: 'agent-reconcile' },
    });
    await assert.rejects(fresh.releaseCutover('e'.repeat(64)), { code: 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' });
    assert.deepEqual(f.store.copy(), retained);
    assert.deepEqual(warn.mock.calls.map(call => call.arguments), [[JSON.stringify({
        event: 'rebuild.main_fence.refused', checkId: 'sync-agent-endpoint',
    })]]);
});
test('joined MAIN wire: no-effect refusal before stop releases the promoted owner', async t => {
    const f = fixture(t, { rejectBefore: true });
    const { events } = mainDriftWriterFixture(t, { loseMarkAck: true });
    const outcome = await f.run();
    assert.equal(outcome.status, 'not-dispatched');
    assert.deepEqual(outcome.failure, { phase: null, reason: 'REBUILD_MAIN_PROOF_UNCONFIRMED' });
    assert.deepEqual(events.map(event => event.kind), ['observe']);
    assert.deepEqual(f.events, ['read']);
    assert.equal(f.state().status, 'not-dispatched');
    assert.equal(f.store.copy(), null);
});
test('joined MAIN wire: only exact authority refusal frames carry manager check IDs', async t => {
    const reason = 'REBUILD_MAIN_AUTHORITY_UNPROVED';
    const checks = ['cc-agent.service:RequiredBy', 'xray.service:ActiveState', 'list-jobs',
        'active-invocations', 'shutdown.target:ActiveState'];
    for (const [refusalReply, expected] of [
        [{ ok: false, reason, checks }, { reason, checks }],
        [{ ok: false, reason }, { reason }],
        ...[
            { ok: false, reason, checks: [...checks, 'xray.service:Requires=private.target'] },
            { ok: false, reason, checks: ['list-jobs\n'] },
            { ok: false, reason, checks: [] },
            { ok: false, reason, checks, stderr: '/etc/private' },
            { ok: false, reason: 'REBUILD_AGENT_STOP_UNCONFIRMED', checks },
        ].map(reply => [reply, { reason: 'REBUILD_MAIN_PROOF_UNCONFIRMED' }]),
    ]) {
        const f = fixture(t, { refusalReply });
        await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
            failure: { phase: 'agent-stop', ...expected } });
        assert.deepEqual(f.events, ['read', 'stop']);
        assert.equal(f.state().status, 'unknown');
        assert.equal(f.store.copy().allowStaleUnlock, false);
    }
});
test('joined MAIN wire: allowlisted DIRECT check IDs go only to the panel log', async t => {
    const loggerPath = require.resolve('../../utils/logger');
    const previous = require.cache[loggerPath], logs = [];
    require.cache[loggerPath] = { exports: { warn: json => logs.push(JSON.parse(json)) } };
    t.after(() => { if (previous) require.cache[loggerPath] = previous; else delete require.cache[loggerPath]; });
    const reason = 'REBUILD_DIRECT_RECEIPT_UNPROVED', checkId = 'bridge-unit';
    for (const [refusalAction, reply, logged] of [
        ['capture', { ok: false, reason, checkId }, true],
        ['capture', { ok: false, reason, checkId: 'fixture-private-marker' }, false],
        ['capture', { ok: false, reason, checkId: `${checkId}\n` }, false],
        ['capture', { ok: false, reason, checkId, stderr: 'fixture-private-marker' }, false],
        ['capture', { ok: false, reason: 'REBUILD_MAIN_AUTHORITY_UNPROVED', checkId }, false],
        ['stop', { ok: false, reason, checkId }, false],
    ]) {
        logs.length = 0;
        const f = fixture(t, { refusalAction, refusalReply: reply });
        await assert.rejects(f.run(), err => {
            assert.equal(err.code, 'REBUILD_MAIN_CUTOVER_UNRESOLVED');
            assert.equal(err.retryAllowed, false);
            assert.deepEqual(err.failure, { phase: 'agent-stop', reason: logged ? reason : 'REBUILD_MAIN_PROOF_UNCONFIRMED' });
            return true;
        });
        assert.deepEqual(logs, logged ? [{ event: 'rebuild.direct_receipt.refused', action: 'capture', checkId }]
            : refusalAction === 'stop' ? [{ event: 'rebuild.main_stop.unknown', phase: 'agent-stop', reason: 'invalid-reply' }] : []);
        assert.equal(f.store.copy().allowStaleUnlock, false);
    }
});
test('joined MAIN wire: native reconcile check reaches panel without accepting private diagnostics', async t => {
    const loggerPath = require.resolve('../../utils/logger');
    const previous = require.cache[loggerPath], logs = [];
    require.cache[loggerPath] = { exports: { warn: json => logs.push(JSON.parse(json)) } };
    t.after(() => { if (previous) require.cache[loggerPath] = previous; else delete require.cache[loggerPath]; });
    const reason = 'REBUILD_AGENT_RECONCILE_UNPROVED';
    const checkId = 'journal-timeout';
    for (const [options, expectedReason, expectedId] of [
        [{ fault: 'reconcile-journal-timeout' }, reason, checkId],
        [{ refusalReply: { ok: false, reason } }, reason],
        [{ refusalReply: { ok: false, reason, checkId: 'denied:6' } }, 'REBUILD_MAIN_PROOF_UNCONFIRMED'],
        [{ refusalReply: { ok: false, reason, checkId, stderr: 'fixture-private-marker' } }, 'REBUILD_MAIN_PROOF_UNCONFIRMED'],
        [{ refusalAction: 'start', refusalReply: { ok: false, reason, checkId } }, 'REBUILD_MAIN_PROOF_UNCONFIRMED'],
    ]) {
        logs.length = 0;
        const f = fixture(t, { refusalAction: 'reconcile', ...options });
        const phase = options.refusalAction === 'start' ? 'agent-start' : 'agent-reconcile';
        await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
            failure: { phase, reason: expectedReason, ...(expectedId && { checkId: expectedId }) } });
        assert.deepEqual(logs.filter(log => log.event === 'rebuild.main_reconcile.refused'),
            expectedId ? [{ event: 'rebuild.main_reconcile.refused', action: 'reconcile', checkId }] : []);
        assert.equal(f.store.copy().allowStaleUnlock, false);
        assert.equal(f.state().pending.checkpoint, phase);
    }
});
test('joined MAIN wire: initial hold refusal preserves check IDs and releases after local close', async t => {
    const reason = 'REBUILD_MAIN_AUTHORITY_UNPROVED', checks = ['xray.service:PartOf'];
    const f = fixture(t, { refusalAction: 'hold', refusalReply: { ok: false, reason, checks } });
    assert.deepEqual(await f.run(), { status: 'not-dispatched', retryAllowed: false, fencePredicate: 'host-hold',
        failure: { phase: null, reason, checks } });
    assert.deepEqual(f.events, []);
    assert.equal(f.state().status, 'not-dispatched');
    assert.equal(f.store.copy(), null);
});
test('joined MAIN wire: even a terminal certificate cannot release during live adapter drain', async t => {
    const draining = withResolversForTest(), finish = withResolversForTest();
    const f = fixture(t, { refusalAction: 'hold', refusalReply: { ok: false, reason: 'REBUILD_MAIN_AUTHORITY_UNPROVED' },
        async drain(done) { draining.resolve(); await finish.promise; await done; } });
    const running = f.run();
    await draining.promise;
    const locks = f.fresh();
    try {
        assert.deepEqual(await locks.status({ inspectCutover: true }), { locked: true, stale: false,
            cutover: { phase: 'not-dispatched', fencePredicate: 'host-hold' } });
        await assert.rejects(locks.run(() => assert.fail('entered during drain')), { code: 'REBUILD_BUSY' });
        await assert.rejects(locks.releaseCutover('d'.repeat(64)), { code: 'REBUILD_MAIN_CUTOVER_RELEASE_BLOCKED' });
    } finally { finish.resolve(); }
    assert.equal((await running).status, 'not-dispatched');
    assert.deepEqual(f.events, []);
    assert.equal(f.state().status, 'not-dispatched');
    assert.equal(f.store.copy(), null);
    assert.equal(await locks.run(() => 'new explicit Apply'), 'new explicit Apply');
});
test('joined MAIN wire: a rejected local drain retains the certified row and vetoes operator handback', async t => {
    const f = fixture(t, { rejectBefore: true, async drain(done) { await done; throw new Error('unconfirmed cleanup'); } });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED' });
    assert.deepEqual(f.events, ['read']);
    assert.deepEqual(await f.fresh().status({ inspectCutover: true }), { locked: true, stale: false, cutover: { phase: 'not-dispatched' } });
});
test('joined MAIN wire: inverse refuses a byte-identical replacement before its second stop', async t => {
    const f = fixture(t, { replaceBeforeInverse: true });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
        failure: { phase: null, reason: 'REBUILD_MAIN_CAS_UNPROVED' } });
    assert.deepEqual(f.events, [...complete, 'sync', 'verify', 'read']);
    assert.equal(f.state().confirmed.length, 1);
    assert.equal(f.state().restored.length, 0);
    assert.equal(f.store.copy().allowStaleUnlock, false);
});
test('joined MAIN wire: a restart timeout after native effect remains pending without start or promotion cleanup', async t => {
    const f = fixture(t, { fault: 'restart-ack' });
    await assert.rejects(f.run(), { code: 'REBUILD_MAIN_CUTOVER_UNRESOLVED', retryAllowed: false,
        failure: { phase: 'xray-restart', reason: 'REBUILD_MAIN_RESTART_UNCONFIRMED' } });
    assert.deepEqual(f.events, complete.slice(0, 5));
    assert.equal(f.state().pending.checkpoint, 'xray-restart');
    assert.equal(f.store.copy().allowStaleUnlock, false);
});


test('serial progress covers native checkpoints, readback and settlement without new wire effects', async t => {
    const plain = fixture(t), tracked = fixture(t);
    const stages = [], plans = [];
    const progress = { advance: (...stage) => stages.push(stage), plan: plan => plans.push(plan) };
    assert.deepEqual(await tracked.run(progress), await plain.run());
    assert.deepEqual(tracked.events, plain.events);
    assert.deepEqual(fs.readFileSync(tracked.main), fs.readFileSync(plain.main));
    assert.equal(tracked.store.copy(), null);
    assert.equal(plain.store.copy(), null);
    assert.deepEqual(stages, [
        ...['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile', 'verify']
            .map(step => [step, 'Portal', 1, 1]), ['traffic'], ['verify'], ['settle'], ['finish'],
    ]);
    assert.deepEqual(plans, [['prepare', ...stages.map(([step]) => step)]]);
});
