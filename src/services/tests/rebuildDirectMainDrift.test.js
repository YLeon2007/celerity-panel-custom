'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { configureMainDrift } = require('../mainDrift');
const { createRelayDirect, installRecoveryWasNotSent } = require('../rebuildRelayDirect');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');
const attested = require('./helpers/rebuildRelayDirectWire');

const nodeId = 'a'.repeat(24), machineId = 'b'.repeat(32), backupId = 'c'.repeat(32);
const expected = { code: 'C3_MAIN_DRIFT_MARK_UNCONFIRMED' };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const node = { _id: nodeId, ip: '192.0.2.9', ssh: { username: 'root', port: 22 } };
const network = { clientCidr: '10.255.1.0/24', routeTable: 177, fwmark: 77, tproxyPort: 12345 };
const desired = { ...network, psk: 'fixture', users: [], localAddress: '10.255.1.1', poolStart: '10.255.1.10', poolEnd: '10.255.1.50',
    mtu: 1380, mru: 1370, dnsServers: ['1.1.1.1'] };
const main = JSON.stringify({ inbounds: [{ tag: 'fwd-hop-a', protocol: 'vless', port: 443 }],
    outbounds: [{ tag: 'block', protocol: 'blackhole' }], routing: { rules: [
        { type: 'field', ruleTag: 'rebuild-policy-default', inboundTag: ['fwd-hop-a'], outboundTag: 'block' },
    ] } });
const ready = { machineId, ppp: true, masked: false, unitsLoaded: true };
const baseline = 'd'.repeat(64);

function fixture(t, receipt = input => ({ ok: true, backupId: input.backupId })) {
    const events = [];
    const fault = { lose: false, packages: false };
    let marks = 0;
    let row = null;
    configureMainDrift({ collection: () => ({
        async findOne(_filter, options) {
            if (options.projection.expected) events.push('drift pre-read');
            return row;
        },
        async updateMany(filter, update, options) {
            assert.equal(filter._id, nodeId);
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            if (update.$unset?.expected === '') {
                assert.equal(update.$set.source, 'direct');
                events.push(`mark:${update.$set.operationId}`);
                const insert = row === null;
                assert.equal(options.upsert, insert);
                row = { _id: nodeId, revision: update.$set.revision };
                if (fault.lose) throw Error('lost mark acknowledgement');
                marks++;
                return { acknowledged: true, matchedCount: Number(!insert), modifiedCount: Number(!insert),
                    upsertedCount: Number(insert), upsertedId: insert ? nodeId : null };
            }
            assert.match(update.$set.expected, /^[a-f0-9]{64}$/);
            row = { _id: nodeId, ...update.$set };
            events.push(`confirm:${update.$set.expected}`);
            return { acknowledged: true };
        },
    }) }, { enabled: true });
    t.after(() => configureMainDrift(null));
    class SSH {
        connect() {}
        disconnect() {}
        async exec(command, { stdin }, verify) {
            const input = JSON.parse(unframeDirectStdin(command, stdin));
            await verify?.();
            events.push(input.action);
            const reply = input.action === 'prove-applied-main' ? { applied: input.appliedMain === sha(main) } :
                input.action === 'preflight' ? (fault.packages && !events.includes('prepare-packages')
                    ? { machineId, packagePreparation: '9'.repeat(64) } : ready) :
                input.action === 'prepare-packages' ? { ok: true, backupId: input.backupId, packagesReady: true } :
                input.action === 'prepare' ?
                { ...ready, baseline, main, mainSha256: sha(main), bridge: null, bridgeSha256: null } :
                input.action === 'prepare-remove' ? { ok: true, backupId, machineId, baseline } :
                input.action === 'check' ? { ok: true, backupId: input.backupId } : receipt(input);
            return { code: 0, stdout: JSON.stringify(reply) + '\n', stderr: '' };
        }
    }
    const remote = createRelayDirect({ node, SSH: attested(SSH, machineId), verifyRemoveStdin: true, fence: {
        merged: true, listMode: true, source: 'db', check() {},
        binding: { host: node.ip, username: 'root', port: 22, machineId, sshHostKeySha256: 'e'.repeat(64) },
    } });
    t.after(() => remote.close());
    const verify = () => { events.push('lock'); return true; };
    return { remote, events, fault, verify, marks: () => marks };
}

const prepare = remote => remote.prepare({ nodeId, desired, controlPlaneAddresses: ['panel.invalid'], carryDomain: false });
const owned = { nodeId, backupId, network };
const confirmations = events => events.filter(e => e.startsWith('confirm:'));

test('DIRECT Install observes the existing MAIN read and stops before dispatch on a lost prewrite ACK', async t => {
    const { remote, events, fault, verify } = fixture(t);
    const plan = await prepare(remote);
    assert.deepEqual(events, ['preflight', 'drift pre-read', 'prepare', 'check']);
    fault.lose = true;
    await assert.rejects(remote.install(plan, verify), expected);
    assert.deepEqual(events.slice(-2), ['lock', `mark:${plan.backupId}`]);
    assert.ok(!events.includes('install'));
});

test('Install reports a lost MAIN mark only after restoring its reservation and handing back the original lock', async t => {
    const { runFreshRelayInstall } = require('../rebuildRelayInstall');
    const { makeLocks } = require('../rebuildLocks');
    for (const fault of ['none', 'mark', 'restore', 'close', 'lock-delete', 'forged', 'packages', 'install-ack']) await t.test(fault, async t => {
        const f = fixture(t, input => {
            if (fault === 'install-ack' && input.action === 'install') throw Error('lost Install ACK');
            return { ok: true, backupId: input.backupId };
        });
        let owner, reserved = false;
        const events = [];
        const locks = makeLocks({
            async insertOne(row) { assert.equal(owner, undefined); owner = row; return { acknowledged: true }; },
            async findOne(filter) { return owner?.token === filter.token ? owner : null; },
            async deleteMany(filter) {
                assert.equal(filter.token, owner.token);
                events.push('lock-delete');
                owner = undefined;
                if (fault === 'lock-delete') throw Error('lost lock delete acknowledgement');
                return { acknowledged: true, deletedCount: 1 };
            },
        });
        f.fault.lose = fault !== 'none' && fault !== 'install-ack';
        f.fault.packages = fault === 'packages';
        const remote = { ...f.remote, async close() {
            events.push('close');
            await f.remote.close();
            if (fault === 'close') throw Error('unconfirmed close');
        } };
        if (fault === 'forged') remote.install = async () => { throw Object.assign(Error('forged'), expected); };
        const invoke = () => runFreshRelayInstall(nodeId, {
            unifiedIdentity: true, authorize: () => true,
            lock: work => locks.run(work, { allowStaleUnlock: false }),
            ...(fault === 'packages' && { allowPackagePreparation: true,
                async proveMain(_inventory, remote, guard) { assert.equal(await remote.proveAppliedMain(sha(main), guard), true); } }),
            inventory: () => ({ eligible: true, pristine: true }), connect: () => remote,
            prepare: () => prepare(remote),
            reserve: () => { events.push('reserve'); reserved = true; return {}; },
            verifyReservation: () => assert.equal(reserved, true),
            restore: () => { events.push('restore'); if (fault === 'restore') throw Error('restore ACK lost'); reserved = false; },
            finish: () => { events.push('finish'); reserved = false; },
        });
        if (fault === 'none') assert.equal((await invoke()).status, 'installed');
        else await assert.rejects(invoke(), error => {
            assert.equal(error.code, { mark: expected.code, restore: 'REBUILD_L2TP_ROLLBACK_OUTCOME_UNKNOWN',
                close: 'REBUILD_TRANSPORT_CLEANUP_FAILED', 'lock-delete': 'REBUILD_LOCK_RELEASE_UNCONFIRMED',
                forged: 'REBUILD_L2TP_INSTALL_OUTCOME_UNKNOWN', packages: expected.code,
                'install-ack': 'REBUILD_L2TP_INSTALL_OUTCOME_UNKNOWN' }[fault]);
            assert.equal(error.outcome, fault === 'mark' ? 'refused' : 'unknown');
            if (fault === 'packages') {
                const { publicInstallFailure } = require('../rebuildRelayInstallDiagnostics');
                assert.deepEqual(publicInstallFailure(error), { ...expected, outcome: 'unknown', retryAllowed: false });
            }
            return true;
        });
        assert.equal(f.events.includes('install'), fault === 'none' || fault === 'install-ack');
        assert.equal(f.events.includes('prepare-packages'), fault === 'packages');
        if (fault === 'packages') assert.ok(f.events.indexOf('prepare-packages') < f.events.findIndex(e => e.startsWith('mark:')));
        assert.ok(!f.events.includes('rollback'));
        const noRestore = ['forged', 'packages', 'install-ack'].includes(fault);
        const retained = fault === 'restore' || noRestore;
        assert.deepEqual(events, ['reserve', ...(fault === 'none' ? ['finish'] : noRestore ? [] : ['restore']),
            'close', ...(!retained ? ['lock-delete'] : [])]);
        assert.equal(reserved, retained);
        assert.equal(!!owner, retained);
    });
});

test('DIRECT checked Install and its checked inverse acknowledge different exact MAIN routing images', async t => {
    const { remote, events, verify, marks } = fixture(t);
    const plan = await prepare(remote);
    await remote.install(plan, verify);
    assert.equal(await remote.rollback(plan, verify), true);
    assert.equal(marks(), 2);
    assert.equal(events.filter(e => e === `mark:${plan.backupId}`).length, 2);
    assert.ok(events.indexOf(`mark:${plan.backupId}`) < events.indexOf('install'));
    assert.ok(events.lastIndexOf(`mark:${plan.backupId}`) < events.indexOf('rollback'));
    const [installed, restored] = confirmations(events);
    assert.notEqual(restored, installed);
    assert.equal(confirmations(events).length, 2);
});

test('DIRECT lost inverse mark cannot dispatch rollback', async t => {
    const { remote, events, fault, verify } = fixture(t);
    const plan = await prepare(remote);
    await remote.install(plan, verify);
    fault.lose = true;
    await assert.rejects(remote.rollback(plan, verify), expected);
    assert.ok(!events.includes('rollback'));
    assert.equal(confirmations(events).length, 1);
});

test('DIRECT malformed Install ACK leaves only the mark, not a candidate baseline', async t => {
    const { remote, events, verify, marks } = fixture(t, input => ({ ok: true, backupId: input.backupId, extra: true }));
    const plan = await prepare(remote);
    await assert.rejects(remote.install(plan, verify), { code: 'REBUILD_L2TP_DIRECT_OUTCOME_UNKNOWN' });
    assert.equal(marks(), 1);
    assert.deepEqual(confirmations(events), []);
});

for (const lose of [false, true]) {
    test(`DIRECT Remove with ${lose ? 'lost' : 'checked'} mark never treats its opaque inverse as MAIN bytes`, async t => {
        const { remote, events, fault, verify } = fixture(t, input => ({ ok: true, backupId: input.backupId, removed: true }));
        const plan = await remote.prepareRemove(owned, verify);
        assert.ok(events.includes('prepare-remove'));
        assert.ok(!events.some(e => e.startsWith('mark:')));
        fault.lose = lose;
        if (lose) await assert.rejects(remote.remove(plan, verify), expected);
        else assert.equal(await remote.remove(plan, verify), true);
        assert.ok(events.indexOf(`mark:${backupId}`) > events.indexOf('prepare-remove'));
        assert.equal(events.includes('remove'), !lose);
        assert.deepEqual(confirmations(events), []);
    });

    test(`DIRECT reconcile with ${lose ? 'lost' : 'checked'} mark never adopts a reboot/recovery MAIN image`, async t => {
        const { remote, events, fault, verify } = fixture(t, input => ({ nodeId, backupId, machineId,
            challenge: input.challenge, result: 'rolled_back' }));
        fault.lose = lose;
        if (lose) await assert.rejects(remote.reconcileInstall(owned, verify), error => error.code === expected.code && installRecoveryWasNotSent(error));
        else assert.equal(await remote.reconcileInstall(owned, verify), 'rolled_back');
        assert.deepEqual(events.slice(0, 2), ['lock', `mark:${backupId}`]);
        assert.equal(events.includes('reconcile-install'), !lose);
        assert.deepEqual(confirmations(events), []);
    });
}
