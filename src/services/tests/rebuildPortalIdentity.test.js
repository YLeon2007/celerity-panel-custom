'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const { connection, Types } = require('mongoose');
const Node = require('../../models/hyNodeModel');
const { nodeLockVerifier } = require('../rebuildLocks');
const { collectionName: accounts } = require('../rebuildRelayDirectory');
const sshProbe = require('../rebuildRelayIdentityProbe');
const servicePath = require.resolve('../rebuildPortalIdentity');

const nodeId = 'a'.repeat(24);
const oldPin = '18'.repeat(32), newPin = '27'.repeat(32);
const oldMachine = '3a'.repeat(16), newMachine = '4b'.repeat(16);
const fingerprint = pin => `SHA256:${Buffer.from(pin, 'hex').toString('base64').slice(0, -1)}`;
const replacement = { replace: true, expectedPin: fingerprint(oldPin), sshHostKeySha256: fingerprint(newPin) };
const refusal = suffix => ({ code: `PORTAL_IDENTITY_${suffix}` });
const secret = 'stored-card-credential';
const endpoint = { ip: '192.0.2.30', ssh: { port: 2222, username: 'ops' } };
const pathValue = (row, path) => path.split('.').reduce((value, key) => value?.[key], row);
const safeError = code => Object.assign(new Error(code), { code });

function fixture(t) {
    const enabled = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (enabled === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = enabled;
    });
    const _id = new Types.ObjectId(nodeId);
    const f = { row: { _id, type: 'xray', active: true, cascadeRole: 'portal', ip: endpoint.ip,
        ssh: { ...endpoint.ssh, password: secret } }, events: [], key: newPin };
    f.useLegacyIdentity = () => {
        f.machine = oldMachine;
        Object.assign(f.row.ssh, { machineId: oldMachine, hostKeySha256: oldPin });
    };
    let lock;
    const held = () => {
        assert.equal(lock?.allowStaleUnlock, false);
        assert.ok(nodeLockVerifier(nodeId)());
    };
    const locks = {
        async insertOne(row) {
            f.events.push('lock');
            if (f.busy) throw safeError(11000);
            lock = row;
            return { acknowledged: true };
        },
        async findOne(filter) {
            if (filter.healthOnly || filter.token !== lock?.token) return null;
            return lock;
        },
        async deleteMany({ token }) {
            assert.equal(token, lock.token);
            lock = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const cards = {
        async findOne(filter, { projection, readConcern }) {
            assert.equal(String(filter._id), nodeId);
            assert.equal(readConcern.level, 'majority');
            if (projection['ssh.password']) held();
            if (f.readbackFails && f.events.includes('cas')) throw new Error('read unavailable');
            const result = { _id };
            for (const key of Object.keys(projection)) {
                const value = pathValue(f.row, key);
                if (value === undefined) continue;
                if (key.startsWith('ssh.')) (result.ssh ??= {})[key.slice(4)] = value;
                else result[key] = value;
            }
            return result;
        },
        async updateOne(filter, { $set, $unset }, options) {
            held();
            f.events.push('cas');
            assert.equal(options.writeConcern.w, 'majority');
            assert.equal(String(filter._id), nodeId);
            f.beforeCas?.();
            const matches = filter.$expr.$and.every(({ $eq: [lhs, rhs] }) => typeof lhs === 'string'
                ? pathValue(f.row, lhs.slice(1)) === rhs.$literal
                : pathValue(f.row, lhs.$type.slice(1)) === undefined);
            if (!matches) return { acknowledged: true, matchedCount: 0, modifiedCount: 0 };
            Object.assign(f.row, $set);
            for (const key of Object.keys($unset ?? {})) delete f.row.ssh[key.slice(4)];
            if (f.loseWriteAck) throw new Error('uncertain write');
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    };
    t.mock.method(connection, 'collection', name => {
        if (name === 'c3_rebuild_locks') return locks;
        if (name === Node.collection.name) return cards;
        assert.equal(name, accounts);
        return { async findOne() { held(); return f.pending ? { _id: 'pending' } : null; } };
    });
    t.mock.method(sshProbe, 'createRelayIdentityProbe', () => ({
        async probeKey(node) {
            assert.deepEqual(node, endpoint);
            f.events.push('probe');
            f.afterProbe?.();
            return { sshHostKeySha256: f.key };
        },
        async readMachine(node, pin) {
            held();
            assert.equal(node.ssh.password, secret);
            assert.equal(pin, newPin);
            f.events.push('machine');
            if (f.machineError) throw f.machineError;
            f.afterMachine?.();
            return f.machine ?? newMachine;
        },
    }));
    const load = Module._load;
    t.mock.method(Module, '_load', function (name, parent, ...args) {
        if (parent?.filename === servicePath) {
            if (name === './rebuildPortalIdentityReferences') return { async assertReplaceAllowed(db, identity) {
                held();
                assert.equal(db, connection);
                assert.deepEqual(identity, { nodeId, machineId: oldMachine, sshHostKeySha256: oldPin });
                f.events.push('guard');
                if (f.guardError && f.events.filter(event => event === 'guard').length === f.guardAt) throw f.guardError;
            } };
            if (name === './nodeSSH') return { invalidateIdentityConnections(id, pin) {
                assert.equal(id, nodeId);
                assert.equal(pin, oldPin);
                assert.equal(f.row.sshHostKeySha256, newPin);
                f.events.push('invalidate');
            } };
        }
        return load.call(this, name, parent, ...args);
    });
    delete require.cache[servicePath];
    t.after(() => { delete require.cache[servicePath]; });
    const { readPortalIdentity, probePortalIdentity, enrollPortalIdentity } = require('../rebuildPortalIdentity');
    f.read = () => readPortalIdentity(nodeId);
    f.probe = () => probePortalIdentity(nodeId);
    f.enroll = async (body, tag) => enrollPortalIdentity(nodeId, tag === undefined ? (await f.read()).endpointTag : tag, body);
    return f;
}

test('a public-key observation never takes a writer, sends credentials or pins a card', async t => {
    const f = fixture(t);
    f.busy = true;
    const { endpointTag } = await f.read();
    assert.deepEqual(await f.probe(), { fingerprint: fingerprint(newPin), endpointTag, pinnedFingerprint: null, changed: false });
    f.useLegacyIdentity();
    assert.equal((await f.read()).pinnedFingerprint, fingerprint(oldPin));
    assert.deepEqual(await f.probe(), { fingerprint: fingerprint(newPin), endpointTag,
        pinnedFingerprint: fingerprint(oldPin), changed: true });
    assert.deepEqual(f.events, ['probe', 'probe']);
});

test('a probe refuses to report an observation after the stored endpoint changes', async t => {
    const f = fixture(t);
    f.afterProbe = () => { f.row.ssh.port++; };
    await assert.rejects(f.probe(), refusal('ENDPOINT_CHANGED'));
    assert.deepEqual(f.events, ['probe']);
});

test('TOFU uses a fresh probe to pin the exact authenticated machine identity', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.enroll({}), { nodeId, status: 'pinned' });
    assert.deepEqual(f.events, ['lock', 'probe', 'machine', 'cas']);
    assert.equal(f.row.machineId, newMachine);
    assert.equal((await f.read()).pinnedFingerprint, fingerprint(newPin));
});

test('an explicit first-use fingerprint also accepts the legacy direct-call string form', async t => {
    const f = fixture(t);
    await assert.rejects(f.enroll(fingerprint(oldPin)), refusal('KEY_MISMATCH'));
    assert.deepEqual(f.events, ['lock', 'probe']);
    assert.deepEqual(await f.enroll(fingerprint(newPin)), { nodeId, status: 'pinned' });
});

test('populated TOFU reports the two fingerprints and preserves the previous identity', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    await assert.rejects(f.enroll({ sshHostKeySha256: fingerprint(oldPin) }), { ...refusal('KEY_CHANGED'),
        detail: { pinnedFingerprint: fingerprint(oldPin), observedFingerprint: fingerprint(newPin) } });
    f.key = oldPin;
    await assert.rejects(f.enroll({}), refusal('ALREADY_SET'));
    assert.deepEqual(f.events, ['lock', 'probe', 'lock', 'probe']);
    assert.equal(f.row.ssh.hostKeySha256, oldPin);
});

test('explicit SSH key rotation cannot rebind a legacy card to a different machine', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.machine = newMachine;
    const before = structuredClone(f.row.ssh);
    await assert.rejects(f.enroll(replacement), refusal('MACHINE_MISMATCH'));
    assert.deepEqual(f.events, ['lock', 'probe', 'guard', 'machine']);
    assert.deepEqual(f.row.ssh, before);
    assert.equal(f.row.machineId, undefined);
    assert.equal(f.row.sshHostKeySha256, undefined);
});

test('rotation checks both old and fresh pins, moves legacy fields atomically, and invalidates the old cached pin', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    await assert.rejects(f.enroll({ ...replacement, expectedPin: fingerprint(newPin) }), refusal('KEY_MISMATCH'));
    assert.deepEqual(f.events, ['lock']);
    f.events.length = 0;
    f.key = oldPin;
    await assert.rejects(f.enroll(replacement), refusal('KEY_MISMATCH'));
    assert.deepEqual(f.events, ['lock', 'probe']);
    f.events.length = 0;
    f.key = newPin;
    assert.deepEqual(await f.enroll(replacement), { nodeId, status: 'pinned' });
    assert.deepEqual(f.events, ['lock', 'probe', 'guard', 'machine', 'guard', 'cas', 'invalidate']);
    assert.equal(f.row.machineId, oldMachine);
    assert.equal(f.row.sshHostKeySha256, newPin);
    assert.equal(Object.hasOwn(f.row.ssh, 'hostKeySha256'), false);
    assert.equal(Object.hasOwn(f.row.ssh, 'machineId'), false);
});

test('loss of the replacement write acknowledgement still invalidates the old pin after majority readback', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.loseWriteAck = true;
    await assert.rejects(f.enroll(replacement), refusal('UNAVAILABLE'));
    assert.equal(f.events.at(-1), 'invalidate');
    assert.equal((await f.read()).pinnedFingerprint, fingerprint(newPin));
});

test('rotation discards old sessions after a committed update even when readback fails', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.readbackFails = true;
    await assert.rejects(f.enroll(replacement), refusal('UNAVAILABLE'));
    assert.equal(f.events.at(-1), 'invalidate');
});

test('an ambiguous write with the previous pin still in storage leaves its cached entry alone', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.beforeCas = () => { throw new Error('uncertain write'); };
    await assert.rejects(f.enroll(replacement), refusal('UNAVAILABLE'));
    assert.equal(f.events.at(-1), 'cas');
    assert.equal((await f.read()).pinnedFingerprint, fingerprint(oldPin));
});

test('replacement refuses busy acquisition, pending accounts, late references and SSH pin changes', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.busy = true;
    await assert.rejects(f.enroll(replacement), refusal('BUSY'));
    assert.deepEqual(f.events, ['lock']);
    f.busy = false;
    f.pending = true;
    await assert.rejects(f.enroll(replacement), { code: 'REBUILD_L2TP_ACCOUNTS_BLOCKED' });
    assert.deepEqual(f.events, ['lock', 'lock']);
    f.pending = false;
    f.machineError = safeError('REBUILD_L2TP_IDENTITY_CHANGED');
    await assert.rejects(f.enroll(replacement), refusal('KEY_MISMATCH'));
    assert.equal(f.events.at(-1), 'machine');
    f.machineError = undefined;
    f.events.length = 0;
    f.guardAt = 2;
    f.guardError = safeError('PORTAL_IDENTITY_IN_USE');
    await assert.rejects(f.enroll(replacement), refusal('IN_USE'));
    assert.deepEqual(f.events, ['lock', 'probe', 'guard', 'machine', 'guard']);
    assert.equal(f.row.ssh.hostKeySha256, oldPin);
});

test('replacement fences credential changes during probe and legacy alias changes at CAS', async t => {
    const f = fixture(t);
    f.useLegacyIdentity();
    f.afterProbe = () => { f.row.ssh.password = 'drift'; };
    await assert.rejects(f.enroll(replacement), refusal('ENDPOINT_CHANGED'));
    assert.ok(!f.events.includes('machine'));
    f.afterProbe = undefined;
    f.row.ssh.password = secret;
    f.beforeCas = () => { f.row.ssh.machineId = null; };
    await assert.rejects(f.enroll(replacement), refusal('ENDPOINT_CHANGED'));
    assert.ok(!f.events.includes('invalidate'));
    assert.equal(f.row.ssh.hostKeySha256, oldPin);
});

test('noncanonical bodies, absent If-Match and conflicting old aliases fail before SSH', async t => {
    const f = fixture(t);
    for (const body of [undefined, null, [], { replace: false }, { expectedPin: fingerprint(oldPin) },
        { ...replacement, host: 'elsewhere' }, { ...replacement, replace: 'true' }, { sshHostKeySha256: undefined },
        { get sshHostKeySha256() { assert.fail('must not invoke an accessor'); } }]) {
        await assert.rejects(f.enroll(body), refusal('INVALID'));
    }
    await assert.rejects(f.enroll({}, null), refusal('INVALID'));
    assert.deepEqual(f.events, []);
    f.useLegacyIdentity();
    f.row.sshHostKeySha256 = newPin;
    assert.equal((await f.read()).status, 'review');
    await assert.rejects(f.probe(), refusal('ALREADY_SET'));
    await assert.rejects(f.enroll({}), refusal('ALREADY_SET'));
    await assert.rejects(f.enroll(replacement), refusal('KEY_MISMATCH'));
    assert.deepEqual(f.events, ['lock', 'lock']);
});
