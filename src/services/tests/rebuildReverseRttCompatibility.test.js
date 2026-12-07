'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const { Mongoose, Types: { ObjectId }, mongo: { BSON } } = require('mongoose');
const Link = require('../../models/cascadeLinkModel');
const current = require('../rebuildReverseLinkHealth');
const { publicCascadeLink } = require('../cascadeDraftTransport');

const old = 'bd130c6a7f175ff01e4cb56fbb7bbd600ffe99f3'; // stock 1.6.52
const root = path.resolve(__dirname, '../../..');
const healthFile = 'src/services/rebuildReverseLinkHealth.js';
const plain = doc => BSON.deserialize(BSON.serialize(doc));
const ordered = (a, b) => BSON.serialize({ value: a }).equals(BSON.serialize({ value: b }));

function load(file, rev, mongoose) {
    const filename = path.join(root, file);
    const mod = new Module(filename, module);
    const requireAt = Module.createRequire(filename);
    mod.require = spec => spec === 'mongoose' && mongoose ? mongoose : requireAt(spec);
    mod._compile(rev ? execFileSync('git', ['--no-replace-objects', 'show', `${rev}:${file}`], { cwd: root, encoding: 'utf8' })
        : readFileSync(filename, 'utf8'), filename);
    return mod.exports;
}

// Collection seam only: real Mongoose find/projection, validation and cast;
// BSON round-trip and order-sensitive whole-proof equality at the wire boundary.
test('stock 1.6.52 can cast, CAS, rewrite and project a candidate RTT proof', async t => {
    assert.equal(process.env.C3_REBUILD_REMOVE_UNREACHABLE, undefined);
    const OldLink = load('src/models/cascadeLinkModel.js', old, new Mongoose());
    const oldHealth = load(healthFile, old);
    const oldPublic = load('src/services/cascadeDraftTransport.js', old).publicCascadeLink;
    const [_id, portalNode, bridgeNode] = [new ObjectId(), new ObjectId(), new ObjectId()];
    const port = 43119, uuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    let now = 1_800_000_000_000;
    t.mock.method(Date, 'now', () => now);
    const original = { _id, portalNode, bridgeNode, name: 'fixture', mode: 'reverse', status: 'deployed', active: true,
        updatedAt: new Date(now - 1000), tunnelPort: port, tunnelUuid: uuid, tunnelTransport: 'tcp',
        tunnelSecurity: 'reality', tunnelProtocol: 'vless', latencyMs: null,
        rebuildApplied: { mode: 'reverse', protocol: 'vless', port, uuid, listener: portalNode } };
    let row = original;
    const receiver = { _id: portalNode, ip: '192.0.2.1', active: true, type: 'xray', cascadeRole: 'portal',
        xray: { agentToken: 'synthetic-agent' }, ssh: { port: 22, username: 'fixture', password: 'synthetic-ssh' } };
    const Node = { findOne: ({ _id }) => ({ select() { return this; }, maxTimeMS() { return this; },
        lean: async () => _id === String(portalNode) ? plain(receiver) : { ip: '192.0.2.2' } }) };
    let established = true, beforeCandidateWrite;
    const request = async (_node, url) => ({ status: 200, headers: { 'content-type': 'application/json' }, data: JSON.stringify({
        version: 1, linkId: String(_id), port, established, challenge: new URL(url, 'http://localhost').searchParams.get('challenge'),
    }) });
    for (const Model of [OldLink, Link]) {
        t.mock.method(Model.collection, 'findOne', async (filter, { projection } = {}) => {
            assert.equal(String(filter._id), String(_id));
            const include = Object.values(projection ?? {}).includes(1);
            return plain(Object.fromEntries(Object.entries(row).filter(([key]) => key === '_id' ||
                (include ? projection[key] === 1 : projection?.[key] !== 0))));
        });
        t.mock.method(Model.collection, 'updateOne', async (filter, update) => {
            if (Model === Link) await beforeCandidateWrite?.();
            const { rebuildReverseObservation: preimage } = plain(filter);
            if (preimage?.$exists === false ? Object.hasOwn(row, 'rebuildReverseObservation') :
                !ordered(preimage, row.rebuildReverseObservation)) return { acknowledged: true, matchedCount: 0 };
            assert.equal(String(filter._id), String(_id));
            if (filter.rebuildApplied) assert.ok(ordered(filter.rebuildApplied, row.rebuildApplied));
            row = { ...row, ...plain(update.$set) };
            return { acknowledged: true, matchedCount: 1 };
        });
    }
    const oldObserver = oldHealth.createReverseObserver({ Link: OldLink, Node, request, readLatency: async () => 12.25 });
    let ms = 12.25;
    const candidate = current.createReverseObserver({ Link, Node, request,
        readLatency: async () => ms == null ? null : { latencyMs: ms, latencyObservedAt: new Date(now) } });
    const regularRead = async (Model, health) => Model.findById(_id).select(health.observationSelect).lean();
    const oldRead = () => regularRead(OldLink, oldHealth);
    const newRead = () => regularRead(Link, current);
    const oldView = async () => oldPublic(oldHealth.projectLinkHealth(await oldRead(), true));
    const newView = async () => publicCascadeLink(current.projectLinkHealth(await newRead(), true));
    const oldCAS = proof => OldLink.updateOne({ _id, rebuildReverseObservation: proof },
        { $set: { rebuildReverseObservation: proof } }, { timestamps: false });

    assert.equal(await oldObserver.manual(_id), true);
    const baseline = row.rebuildReverseObservation;
    assert.equal(baseline.latencyMs, 12.25);
    assert.ok(ordered(oldCAS(baseline).cast().rebuildReverseObservation, baseline));
    now += 1000;
    assert.equal(await candidate.manual(_id), true);
    const proof = (await oldRead()).rebuildReverseObservation;
    assert.ok(ordered(oldCAS(proof).cast().rebuildReverseObservation, proof), 'OLD casts the exact candidate BSON in order');
    assert.ok(ordered(proof, { ...baseline, observedAt: new Date(now) }), 'same ordered shape as the real 1.6.52 producer');
    assert.equal((await oldCAS(proof)).matchedCount, 1);
    assert.deepEqual(await oldView(), await newView());
    assert.equal((await newView()).latencyMs, 12.25);
    assert.deepEqual(Object.keys(await OldLink.findById(_id).lean()),
        Object.keys(original).filter(key => key !== 'rebuildApplied'), 'OLD unscoped lean cannot pick up any new root fields');
    for (const view of [await newView(), await oldView(), Link.hydrate(await newRead()).toJSON()]) {
        assert.ok(!Object.hasOwn(view, 'rebuildReverseObservation'));
        assert.ok(!Object.keys(view).some(key => /latency(ObservedAt|Binding)/.test(key)));
    }
    const cold = load(healthFile);
    const coldReading = cold.projectLinkHealth(await newRead(), true);
    assert.equal(coldReading.status, 'online');
    assert.equal(coldReading.latencyMs, null, 'empty process-local state never treats a persisted RTT as proved');

    ms = null;
    now += 2000;
    assert.equal(await candidate.manual(_id), true);
    assert.equal((await newView()).latencyMs, 12.25, 'same-process retention');
    assert.equal((await oldView()).latencyMs, null, 'no stale sample as a fresh number for OLD');
    now += 1000;
    assert.equal(await oldObserver.manual(_id), true);
    assert.equal((await oldView()).latencyMs, 12.25);
    assert.equal((await newView()).latencyMs, null, 'a separately published OLD proof does not inherit affinity');
    now += 1000;
    assert.equal(await candidate.manual(_id), true);
    assert.equal((await newView()).latencyMs, null, 'unchanged SSH card and no sample cannot recover a superseded RTT');

    // The restart case also exercises a writer: same generation and positive
    // durable proof, but an empty module cache and no successful RTT capture.
    now += 1000;
    ms = 8.5;
    assert.equal(await candidate.manual(_id), true);
    now += 1000;
    assert.equal(await cold.createReverseObserver({ Link, Node, request, readLatency: async () => null }).manual(_id), true);
    assert.equal(row.rebuildReverseObservation.latencyMs, null);
    assert.equal((await newView()).latencyMs, null);

    now += 1000;
    assert.equal(await candidate.manual(_id), true);
    const beforeApply = row;
    row = { ...row, rebuildApplyEpoch: 'e'.repeat(32) };
    assert.equal((await newView()).status, 'deployed');
    assert.equal((await newView()).latencyMs, null);
    assert.equal((await oldView()).latencyMs, null);
    ms = null;
    now += 1000;
    assert.equal(await candidate.manual(_id), true);
    assert.equal((await newView()).latencyMs, null);
    assert.notEqual(row.rebuildReverseObservation.generation, beforeApply.rebuildReverseObservation.generation);

    // The optional key of a confirmed negative must also retain stock order.
    established = false;
    now += 1000;
    assert.equal(await oldObserver.manual(_id), false);
    const oldNegative = row.rebuildReverseObservation;
    now += 1000;
    assert.equal(await candidate.manual(_id), false);
    const negative = (await oldRead()).rebuildReverseObservation;
    assert.equal(negative.confirmed, true);
    assert.ok(ordered(negative, { ...oldNegative, observedAt: new Date(now) }));
    // Mongoose can reorder the null RTT after `confirmed`. Compare against
    // the cast of the actual stock negative, not an invented wire order.
    const castOldNegative = plain({ proof: oldCAS(oldNegative).cast().rebuildReverseObservation }).proof;
    const castNegative = oldCAS(negative).cast().rebuildReverseObservation;
    assert.ok(ordered(castNegative, { ...castOldNegative, observedAt: new Date(now) }));
    // The stock observer's whole-proof CAS is native, including negatives.
    established = true;
    now += 1000;
    assert.equal(await oldObserver.manual(_id), true);

    // OLD wins after candidate readback but before the candidate's native CAS.
    now += 1000;
    let winner;
    beforeCandidateWrite = async () => {
        now += 1000;
        assert.equal(await oldObserver.manual(_id), true);
        winner = row.rebuildReverseObservation;
    };
    ms = 8.5;
    assert.equal(await candidate.manual(_id), false);
    assert.equal(row.rebuildReverseObservation, winner);
    assert.equal((await oldView()).latencyMs, 12.25);
    assert.equal((await newView()).latencyMs, null);
});
